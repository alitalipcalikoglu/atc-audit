import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Database } from '../src/db.js';
import { ChainCheck } from '../src/chain-check.js';
import { ChainCheckState } from '../src/store/chain-check-state.js';
import { bearer, buildApp, READ_KEY, record, RW_KEY, WRITE_KEY } from './helpers.js';

const ADMIN_KEY = 'a'.repeat(40);
const KEYS = { AUDIT_API_KEYS: `shop:${RW_KEY},console:${READ_KEY}:read,worker:${WRITE_KEY}:write,ops:${ADMIN_KEY}:admin` };
const log = /** @type {any} */ ({ info() {}, warn() {}, error() {} });

/** @param {import('node:test').TestContext} t */
async function setup(t) {
  const s = await buildApp(KEYS);
  t.after(() => s.app.close());
  const verify = async (query = '') => (await s.app.inject({ url: `/v1/chain/verify${query}`, headers: bearer(READ_KEY) })).json();
  const acknowledge = (/** @type {object} */ payload, key = ADMIN_KEY) => s.app.inject({ method: 'POST', url: '/v1/chain/acknowledgements', headers: bearer(key), payload });
  /** Events as a version that did not check their text stored them. @param {Partial<import('../src/types.js').EventRecord>[]} list */
  const old = (...list) => {
    s.events.append(list.map((r) => record(r)));
    s.db.raw.exec('UPDATE unchecked_text SET until_seq = (SELECT MAX(seq) FROM events)');
  };
  return { ...s, verify, acknowledge, old };
}

test('ingest refuses a NUL and half a surrogate pair in every hashed text, one event or a batch, and stores nothing', async (t) => {
  const { app, events, verify } = await setup(t);
  for (const bad of ['a\u0000b', 'a\ud800b', '\udc00']) {
    for (const [field, extra] of /** @type {[string, object][]} */ ([
      ['actor.id', { actor: { type: 'user', id: bad } }], ['actor.name', { actor: { type: 'user', id: 'u', name: bad } }],
      ['target.id', { target: { type: 'order', id: bad } }], ['target.name', { target: { type: 'order', id: 'o', name: bad } }],
      ['userAgent', { userAgent: bad }], ['requestId', { requestId: bad }],
    ])) {
      const event = { action: 'order.create', ...extra };
      const headers = { ...bearer(WRITE_KEY), 'content-type': 'application/json' };
      const one = await app.inject({ method: 'POST', url: '/v1/events', headers, payload: JSON.stringify(event) });
      assert.equal(one.statusCode, 400, field);
      assert.equal(one.json().error.code, 'INVALID_EVENT');
      assert.deepEqual(one.json().error.details, { index: 0, field });
      const batch = await app.inject({ method: 'POST', url: '/v1/events/batch', headers, payload: JSON.stringify({ events: [{ action: 'order.create' }, event] }) });
      assert.equal(batch.statusCode, 400);
      assert.deepEqual(batch.json().error.details, { index: 1, field });
    }
  }
  assert.equal(events.head().seq, 0);

  // Everything else reads back as written, and metadata may hold any character: its JSON escapes them.
  const texts = ['', '\ufeffx', '\ufffe\uffff', '\ufffd', '\u0001\u007f', '\u{1f600}', 'e\u0301', '1.0', '0x1F', ' '];
  const payload = { events: texts.map((text) => ({ action: 'order.create', userAgent: text, meta: { text, bad: 'a\u0000\ud800', ['k\u0000']: 1 } })) };
  const ok = await app.inject({ method: 'POST', url: '/v1/events/batch', headers: { ...bearer(WRITE_KEY), 'content-type': 'application/json' }, payload: JSON.stringify(payload) });
  assert.equal(ok.statusCode, 201);
  assert.deepEqual([(await verify()).ok, (await verify()).exceptions], [true, []]);
});

test('a legal hold refuses the same text in its reason', async (t) => {
  const { app } = await setup(t);
  const res = await app.inject({ method: 'POST', url: '/v1/holds', headers: { ...bearer(ADMIN_KEY), 'content-type': 'application/json' }, payload: JSON.stringify({ from: '2026-01-01T00:00:00Z', to: '2026-02-01T00:00:00Z', reason: 'a\u0000b' }) });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error.code, 'INVALID_HOLD');
});

test('an event stored with a NUL verifies from its stored bytes and is named with the full text', async (t) => {
  const { db, verify, acknowledge, old } = await setup(t);
  old({}, { target: { type: 'flag', id: 'a\u0000b' } }, {});
  const v = await verify();
  assert.equal(v.ok, true);
  assert.equal(v.checked, 3);
  assert.deepEqual(v.exceptions.map((/** @type {any} */ e) => [e.seq, e.kind, e.text]), [[2, 'nul_text', { target_id: 'a\u0000b' }]]);
  assert.equal((await acknowledge({ seq: 2, reason: 'x' })).statusCode, 409, 'nothing to acknowledge');
  db.raw.prepare('UPDATE events SET target_id = ? WHERE seq = 2').run('a\u0000c');
  assert.equal((await verify()).firstBroken, 2, 'a change behind the NUL is found');
});

test('changes a plain read does not show are found: text behind a NUL, bytes that are not UTF-8, a blob instead of text', async (t) => {
  const { db, verify, old } = await setup(t);
  old({ target: { type: 'order', id: 'o\ufffd' } });
  const set = db.raw.prepare('UPDATE events SET target_id = ? WHERE seq = 1');
  assert.equal((await verify()).ok, true);
  set.run('o\ufffd\u0000hidden');
  assert.equal((await verify()).firstBroken, 1);
  db.raw.exec("UPDATE events SET target_id = CAST(x'6fff' AS TEXT) WHERE seq = 1");
  assert.equal((await verify()).firstBroken, 1);
  set.run(Buffer.from('o\ufffd'));
  assert.equal((await verify()).firstBroken, 1);
  set.run('o\ufffd');
  assert.equal((await verify()).ok, true);
});

test('an event stored with half a surrogate pair is acknowledged by an admin: recorded in the chain, listed by every verification, still protected', async (t) => {
  const { db, app, events, service, health, verify, acknowledge, old } = await setup(t);
  old({}, { actor: { type: 'user', id: 'u1', name: 'a\ud800b' } }, { id: undefined, userAgent: 'x\udc00' }, {});
  const chainCheck = new ChainCheck({ service, state: new ChainCheckState(db), log, options: { intervalMs: 1e9, chunkRows: 100, fullMs: 0 } });
  health.chainCheck = /** @type {any} */ (chainCheck);
  await chainCheck.trigger();
  assert.equal(chainCheck.degraded, true);
  assert.equal((await verify()).firstBroken, 2);

  assert.equal((await acknowledge({ seq: 2, reason: 'x' }, RW_KEY)).statusCode, 403);
  assert.equal((await acknowledge({ seq: 99, reason: 'x' })).statusCode, 404);
  assert.equal((await acknowledge({ seq: 1, reason: 'x' })).json().error.code, 'NOT_ACKNOWLEDGEABLE', 'an intact event');
  const res = await acknowledge({ seq: 2, reason: 'known defect, compared with the shop log' });
  assert.equal(res.statusCode, 201);
  const { acknowledgement } = res.json();
  assert.equal((await verify()).firstBroken, 3, 'each event on its own');
  assert.equal((await acknowledge({ seq: 3, reason: 'same' })).statusCode, 201);

  const v = await verify();
  assert.equal(v.ok, true);
  assert.equal(v.checked, 6, 'two acknowledgements joined the chain');
  assert.deepEqual(v.exceptions[0], acknowledgement);
  assert.deepEqual([acknowledgement.seq, acknowledgement.kind, acknowledgement.by, acknowledgement.reason], [2, 'acknowledged', 'ops', 'known defect, compared with the shop log']);
  assert.deepEqual((await verify('?fromSeq=2&toSeq=2')).exceptions, [acknowledgement], 'also when the range ends before the acknowledgement');
  const recorded = events.byId(acknowledgement.eventId);
  assert.deepEqual([recorded?.source, recorded?.action, recorded?.target_id], ['atc-audit', 'atc-audit.chain.acknowledge', acknowledgement.id]);
  await chainCheck.recheck();
  assert.equal(chainCheck.degraded, false, '/ready recovers without waiting for the next scheduled check');
  assert.match((await app.inject({ url: '/metrics', headers: bearer(READ_KEY) })).body, /audit_breaks_acknowledged_total 2/);

  // A later change of the event, or of its acknowledgement, fails again and cannot be acknowledged away.
  db.raw.exec("UPDATE events SET actor_name = 'evil' || char(65533) WHERE seq = 2");
  assert.equal((await verify()).firstBroken, 2);
  assert.match((await acknowledge({ seq: 2, reason: 'again' })).json().error.message, /acknowledged before/);
  db.raw.prepare('UPDATE events SET actor_name = ? WHERE seq = 2').run('a\ufffdb');
  assert.equal((await verify()).ok, true);
  db.raw.prepare("UPDATE events SET meta = replace(meta, 'known defect', 'nothing') WHERE id = ?").run(acknowledgement.eventId);
  assert.equal((await verify()).firstBroken, 2);
});

test('an acknowledgement is refused for what the defect cannot have caused', async (t) => {
  const { db, events, acknowledge, old } = await setup(t);
  old({}, {}, {}, { userAgent: 'x\ud800' });
  const refused = async (/** @type {number} */ seq, /** @type {RegExp} */ why) => {
    const res = await acknowledge({ seq, reason: 'x' });
    assert.equal(res.statusCode, 409);
    assert.match(res.json().error.message, why);
  };
  db.raw.exec("UPDATE events SET target_id = 'other' WHERE seq = 2");
  await refused(2, /no replaced character/);
  events.append([record({ userAgent: 'y\ud800' })]);
  await refused(5, /after such text was refused/);
  db.raw.exec('DELETE FROM events WHERE seq = 3');
  await refused(4, /not linked/);
  await refused(2, /not linked/);
  assert.equal(events.head().seq, 5, 'a refusal records nothing');
});

test('migration v5 -> v6 remembers the last event stored before text was checked', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-db-v5v6-'));
  const path = join(dir, 'audit.db');
  try {
    class V5Only extends Database {
      static MIGRATIONS = Database.MIGRATIONS.slice(0, 5);
    }
    const v5 = new V5Only(path);
    v5.prepare(`INSERT INTO events (seq, id, source, action, outcome, at, received_at, prev_hash, hash) VALUES (7, 'e1', 'shop', 'a.b', 'success', 0, 0, ?, 'h1')`).run('0'.repeat(64));
    v5.close();
    const v6 = new Database(path);
    assert.equal(v6.schemaVersion, Database.MIGRATIONS.length);
    assert.equal(/** @type {any} */ (v6.prepare('SELECT until_seq AS n FROM unchecked_text').get()).n, 7);
    v6.close();
    const fresh = new Database(':memory:');
    assert.equal(/** @type {any} */ (fresh.prepare('SELECT until_seq AS n FROM unchecked_text').get()).n, 0);
    fresh.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
