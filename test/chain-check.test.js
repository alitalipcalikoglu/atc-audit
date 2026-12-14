import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { NetGuard, Signer } from '@atc-web/atc-service-core/http';
import { AlertWebhook } from '../src/alert-webhook.js';
import { ChainCheck } from '../src/chain-check.js';
import { ChainCheckState } from '../src/store/chain-check-state.js';
import { READ_KEY, bearer, buildApp, record, testAnchorSigner } from './helpers.js';

const json = (/** @type {import('light-my-request').Response} */ r) => JSON.parse(r.body);
const SECRET = 's'.repeat(40);

function silentLog() {
  /** @type {any[]} */
  const lines = [];
  const log = /** @type {any} */ ({ info: (/** @type {any} */ o, /** @type {any} */ m) => lines.push(['info', m]), warn: (/** @type {any} */ o, /** @type {any} */ m) => lines.push(['warn', m]), error: (/** @type {any} */ o, /** @type {any} */ m) => lines.push(['error', m, o]) });
  return { log, lines };
}

/** A local receiver for the alert webhook. */
async function receiver() {
  /** @type {{ headers: import('node:http').IncomingHttpHeaders, body: string, url: string }[]} */
  const got = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push({ headers: req.headers, body, url: String(req.url) }); res.writeHead(204).end(); });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', () => r(undefined)));
  const port = /** @type {import('node:net').AddressInfo} */ (server.address()).port;
  return { got, url: `http://127.0.0.1:${port}/hooks/audit?env=test`, close: () => new Promise((r) => server.close(() => r(undefined))) };
}

/** @param {any} built @param {{ alert?: AlertWebhook|null, chunkRows?: number }} [o] */
function checker(built, { alert = null, chunkRows = 2 } = {}) {
  const { log, lines } = silentLog();
  const check = new ChainCheck({ service: built.service, state: new ChainCheckState(built.db), alert, log, options: { intervalMs: 3_600_000, chunkRows } });
  built.health.chainCheck = check;
  return { check, lines };
}

test('ChainCheck: verifies in chunks, resumes from the last verified seq across instances, and /ready + /metrics report it', async (t) => {
  const built = await buildApp();
  t.after(() => built.app.close());
  built.events.append([record(), record(), record(), record(), record()]);
  const { check } = checker(built);
  const before = json(await built.app.inject({ url: '/ready' }));
  assert.deepEqual(before, { status: 'ok' }, 'no chain field before the first check');
  const r = await check.run(1000);
  assert.deepEqual(r, { ok: true, at: 1000, seq: 5 });
  assert.deepEqual(new ChainCheckState(built.db).get(), { seq: 5, hash: built.events.head().hash, checkedAt: 1000 });
  const ready = json(await built.app.inject({ url: '/ready' }));
  assert.deepEqual(ready, { status: 'ok', chain: { ok: true, at: new Date(1000).toISOString(), seq: 5 } });

  built.events.append([record()]);
  /** @type {unknown[]} */
  const verified = [];
  const orig = built.service.verify.bind(built.service);
  built.service.verify = (/** @type {any} */ range) => { verified.push(range); return orig(range); };
  const second = checker(built).check; // a fresh instance (a restart) continues from the stored position
  assert.equal((await second.run(2000))?.seq, 6);
  assert.deepEqual(verified, [{ fromSeq: 6, toSeq: 6 }], 'only the new row');
  verified.length = 0;
  await second.run(3000);
  assert.deepEqual(verified, [{ fromSeq: 6, toSeq: 6 }], 'nothing new: the head row alone, which also runs the anchor-truncation check');
  const m = (await built.app.inject({ url: '/metrics', headers: bearer(READ_KEY) })).body;
  assert.match(m, /^audit_chain_check_failures_total 0$/m);
  assert.match(m, /^audit_chain_check_ok 1$/m);
});

test('ChainCheck: a tampered row degrades /ready, counts the failure, alerts once per episode with a v2 signature, and recovers', async (t) => {
  const built = await buildApp();
  const rx = await receiver();
  t.after(async () => { await built.app.close(); await rx.close(); });
  built.events.append([record(), record(), record()]);
  const alert = new AlertWebhook({ url: rx.url, secret: SECRET, guard: new NetGuard({ allowHttp: true, allowPrivate: true, allowedHosts: ['127.0.0.1'] }), timeoutMs: 2000 });
  const { check } = checker(built, { alert });
  const good = built.db.raw.prepare('SELECT hash FROM events WHERE seq = 2').get();
  built.db.raw.prepare("UPDATE events SET action = 'forged.action' WHERE seq = 2").run();
  const r = await check.run(5000);
  assert.deepEqual([r?.ok, r?.seq], [false, 2]);
  const ready = await built.app.inject({ url: '/ready' });
  assert.equal(ready.statusCode, 200);
  assert.deepEqual(json(ready), { status: 'degraded', chain: { ok: false, at: new Date(5000).toISOString(), seq: 2 } });
  assert.equal(rx.got.length, 1);
  const sent = rx.got[0];
  assert.equal(sent.url, '/hooks/audit?env=test');
  assert.deepEqual(JSON.parse(sent.body), { type: 'audit.chain_check_failed', service: 'atc-audit', at: new Date(5000).toISOString(), seq: 2, reason: 'hash mismatch at seq 2' });
  const header = String(sent.headers['x-audit-signature']);
  assert.match(header, /^t=\d+,v2=[0-9a-f]{64}$/);
  assert.ok(Signer.verify([SECRET], sent.body, header, { scope: { method: 'POST', path: '/hooks/audit?env=test' } }), 'v2 over t.POST\\npath?query\\nbody');
  assert.equal(Signer.verify([SECRET], sent.body, header, { scope: { method: 'POST', path: '/other' } }), false);

  await check.run(6000);
  assert.equal(rx.got.length, 1, 'the same episode does not alert again');
  assert.equal(built.service.counters.get('chain_check_failures'), 2);
  assert.match((await built.app.inject({ url: '/metrics', headers: bearer(READ_KEY) })).body, /^audit_chain_check_failures_total 2$/m);
  assert.equal(new ChainCheckState(built.db).get(), null, 'a failed check does not advance the stored position');

  built.db.raw.prepare("UPDATE events SET action = 'order.create' WHERE seq = 2").run();
  assert.equal(built.db.raw.prepare('SELECT hash FROM events WHERE seq = 2').get()?.hash, good?.hash);
  assert.equal((await check.run(7000))?.ok, true);
  assert.equal(json(await built.app.inject({ url: '/ready' })).status, 'ok');
});

test('ChainCheck: a verified row rewritten later, a head shorter than the verified position, and a head shorter than its latest anchor all fail', async (t) => {
  const built = await buildApp({}, testAnchorSigner());
  t.after(() => built.app.close());
  built.events.append([record(), record(), record()]);
  const { check } = checker(built);
  assert.equal((await check.run(1))?.ok, true);
  built.db.raw.prepare("UPDATE events SET hash = 'x' WHERE seq = 3").run();
  assert.match(String((await check.run(2))?.reason), /seq 3 no longer has the hash it was verified with/);

  const b2 = await buildApp({}, testAnchorSigner());
  t.after(() => b2.app.close());
  b2.events.append([record(), record(), record()]);
  const c2 = checker(b2).check;
  await c2.run(1);
  b2.db.raw.prepare('DELETE FROM events WHERE seq = 3').run();
  assert.match(String((await c2.run(2))?.reason), /seq 3 was verified before: events were removed from the end/);

  // After a restore, the self-check state goes back with the database, so only the anchor gives the truncation away.
  const b3 = await buildApp({}, testAnchorSigner());
  t.after(() => b3.app.close());
  b3.events.append([record(), record(), record()]);
  b3.service.anchor(1);
  b3.db.raw.prepare('DELETE FROM events WHERE seq = 3').run();
  const r3 = await checker(b3).check.run(2);
  assert.deepEqual([r3?.ok, r3?.seq], [false, 3]);
  assert.match(String(r3?.reason), /anchor seq 3 exists: events were removed from the end/);
});

test('ChainCheck: stop() waits for a run in progress and the run ends at its next chunk; start() runs once and arms the timer', async (t) => {
  const built = await buildApp();
  t.after(() => built.app.close());
  built.events.append(Array.from({ length: 10 }, () => record()));
  const { check } = checker(built, { chunkRows: 1 });
  check.start();
  assert.ok(check.timer);
  assert.ok(check.running);
  await check.stop();
  assert.equal(check.timer, null);
  assert.equal(check.running, null);
  assert.equal(check.status, null, 'stopped mid-run: no verdict recorded');
});

test('AlertWebhook: refused by the SSRF guard when the host is not allowlisted', async () => {
  const alert = new AlertWebhook({ url: 'https://evil.example/hook', secret: SECRET, guard: new NetGuard({ allowedHosts: ['alerts.example'] }), timeoutMs: 1000 });
  await assert.rejects(() => alert.post({ type: 'x' }), /not in TARGET_ALLOWED_HOSTS/);
});
