import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Database } from '../src/db.js';
import { ChainCheck } from '../src/chain-check.js';
import { ChainCheckState } from '../src/store/chain-check-state.js';
import { HashChain } from '../src/chain.js';
import { AnchorSigner } from '../src/crypto/anchor-signer.js';
import { LostText } from '../src/lost-text.js';
import { bearer, buildApp, READ_KEY, record, RW_KEY, testAnchorSigner, WRITE_KEY } from './helpers.js';

const ADMIN_KEY = 'a'.repeat(40);
const KEYS = { AUDIT_API_KEYS: `shop:${RW_KEY},console:${READ_KEY}:read,worker:${WRITE_KEY}:write,ops:${ADMIN_KEY}:admin` };
const log = /** @type {any} */ ({ info() {}, warn() {}, error() {} });

/** @param {import('node:test').TestContext} t @param {import('../src/crypto/anchor-signer.js').AnchorSigner|null} [signer] */
async function setup(t, signer = testAnchorSigner()) {
  const s = await buildApp(KEYS, signer);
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

test('an event stored with a NUL is proven by its stored bytes and named with the full text', async (t) => {
  const { db, verify, acknowledge, old } = await setup(t);
  old({}, { target: { type: 'flag', id: 'a\u0000b' } }, {});
  const v = await verify();
  assert.equal(v.ok, true);
  assert.equal(v.checked, 3);
  assert.deepEqual(v.exceptions.map((/** @type {any} */ e) => [e.seq, e.kind, e.text]), [[2, 'proven', { target_id: 'a\u0000b' }]]);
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

test('an event stored with half a surrogate pair is proven by finding the character its hash was made with, without any key', async (t) => {
  const { db, verify, acknowledge, old } = await setup(t, null);
  old({}, { actor: { type: 'user', id: 'u1', name: 'a\ud800b' } }, { userAgent: 'x\udfff' }, { target: { type: 'order', id: 'o\ufffd', name: 'n\udabc' }, requestId: 'r\u0000\ufffd' }, { userAgent: '\ud83d-\ud83d-\ud83d' }, {});
  const v = await verify();
  assert.equal(v.ok, true);
  assert.deepEqual(v.exceptions.map((/** @type {any} */ e) => [e.seq, e.kind, e.text]), [
    [2, 'proven', { actor_name: 'a\ud800b' }],
    [3, 'proven', { user_agent: 'x\udfff' }],
    [4, 'proven', { request_id: 'r\u0000\ufffd', target_id: 'o\ufffd', target_name: 'n\udabc' }],
    [5, 'proven', { user_agent: '\ud83d-\ud83d-\ud83d' }],
  ]);
  assert.equal((await acknowledge({ seq: 2, reason: 'x' })).statusCode, 409, 'nothing to acknowledge');

  // Any other change of such an event is not proven, and with one replaced character nobody can accept it.
  db.raw.exec("UPDATE events SET actor_id = 'someone else' WHERE seq = 2");
  assert.equal((await verify()).firstBroken, 2);
  assert.match((await acknowledge({ seq: 2, reason: 'x' })).json().error.message, /content was changed/);
});

test('the search is bounded', () => {
  const row = /** @type {any} */ ({ prev_hash: '0', hash: 'none', user_agent: '\ufffd'.repeat(LostText.MAX_SEARCHED + 1) });
  assert.equal(LostText.count(row), LostText.MAX_SEARCHED + 1);
  assert.equal(LostText.search(row), null);
});

test('an event nothing can prove is acknowledged by an admin: signed, recorded in the chain, listed by every verification, still protected', async (t) => {
  const signer = testAnchorSigner();
  const { db, app, events, service, health, verify, acknowledge, old } = await setup(t, signer);
  old({}, { actor: { type: 'user', id: 'u1', name: 'a\ud800b\udc01' } }, { userAgent: '\ud801 \ud802' }, {});
  const chainCheck = new ChainCheck({ service, state: new ChainCheckState(db), log, options: { intervalMs: 1e9, chunkRows: 100, fullMs: 0 } });
  health.chainCheck = /** @type {any} */ (chainCheck);
  await chainCheck.trigger();
  assert.equal(chainCheck.degraded, true);
  assert.equal((await verify()).firstBroken, 2);

  assert.equal((await acknowledge({ seq: 2, reason: 'x' }, RW_KEY)).statusCode, 403);
  assert.equal((await acknowledge({ seq: 99, reason: 'x' })).statusCode, 404);
  assert.equal((await acknowledge({ seq: 1, reason: 'x' })).json().error.code, 'NOT_ACKNOWLEDGEABLE', 'an intact event');
  service.anchorSigner = null;
  assert.match((await acknowledge({ seq: 2, reason: 'x' })).json().error.message, /ANCHOR_PRIVATE_KEY_PATH/);
  service.anchorSigner = signer;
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

  service.anchorSigner = null;
  assert.equal((await verify()).firstBroken, 2, 'without a key to check the signature it counts for nothing');
  service.anchorSigner = signer;

  // A later change of the event, or of its acknowledgement, fails again and cannot be acknowledged away.
  db.raw.exec("UPDATE events SET actor_name = 'evil' || char(65533, 65533) WHERE seq = 2");
  assert.equal((await verify()).firstBroken, 2);
  assert.match((await acknowledge({ seq: 2, reason: 'again' })).json().error.message, /acknowledged before/);
  db.raw.prepare('UPDATE events SET actor_name = ? WHERE seq = 2').run('a\ufffdb\ufffd');
  assert.equal((await verify()).ok, true);
  db.raw.prepare("UPDATE events SET meta = replace(meta, 'known defect', 'nothing') WHERE id = ?").run(acknowledgement.eventId);
  assert.equal((await verify()).firstBroken, 2);
});

test('no row in the database makes a changed event stand: forged, foreign and copied signatures are refused', async (t) => {
  const { db, events, service, verify, acknowledge, old } = await setup(t);
  old({}, { userAgent: '\ud801 \ud802' }, { userAgent: '\ud803 \ud804' }, {});
  assert.equal((await acknowledge({ seq: 2, reason: 'genuine' })).statusCode, 201);
  const genuine = JSON.parse(String(events.bySeq(5)?.meta));
  assert.equal((await verify()).firstBroken, 3);

  db.raw.exec("UPDATE events SET target_id = 'changed' WHERE seq = 3");
  const row = /** @type {import('../src/types.js').EventRow} */ (events.bySeq(3));
  const contentHash = HashChain.hash(row.prev_hash, row);
  const mallory = testAnchorSigner();
  const at = events.bySeq(5)?.at;
  const forge = (/** @type {object} */ meta) => {
    // Appended with correct chain hashes, as someone who can write the database would.
    events.append([record({ source: 'atc-audit', action: 'atc-audit.chain.acknowledge', actor: { type: 'key', id: 'ops' }, target: { type: 'event', id: row.id }, at, meta: JSON.stringify(meta) })]);
  };
  const claim = { seq: 3, eventHash: row.hash, contentHash, reason: 'genuine' };
  forge(claim);
  forge({ ...claim, keyId: 'x', signature: '' });
  forge({ ...claim, keyId: mallory.keyId, signature: mallory.signBytes(Buffer.from('anything')) });
  forge({ ...claim, keyId: genuine.keyId, signature: mallory.signBytes(Buffer.from('anything')) });
  forge({ ...claim, keyId: genuine.keyId, signature: genuine.signature }); // of another event
  forge([]);
  assert.equal((await verify()).firstBroken, 3);
  assert.equal((await verify('?fromSeq=4')).ok, true, 'the forged rows themselves are well-formed chain links');

  // An anchor signature is made with the same key over something else and is no acknowledgement either.
  const anchor = service.anchor();
  forge({ ...claim, keyId: anchor?.key_id, signature: anchor?.signature });
  assert.equal((await verify()).firstBroken, 3);

  // The genuine signature does not cover other content of its own event.
  db.raw.exec("UPDATE events SET target_id = 'changed' WHERE seq = 2");
  const second = /** @type {import('../src/types.js').EventRow} */ (events.bySeq(2));
  db.raw.prepare('UPDATE events SET meta = ? WHERE seq = 5').run(JSON.stringify({ ...genuine, contentHash: HashChain.hash(second.prev_hash, second) }));
  assert.equal((await verify('?toSeq=2')).firstBroken, 2);
});

test('an acknowledgement signed with a rotated-out anchor key keeps counting while that key is accepted', async (t) => {
  const first = testAnchorSigner();
  const { service, verify, acknowledge, old } = await setup(t, first);
  old({ userAgent: '\ud801 \ud802' });
  assert.equal((await acknowledge({ seq: 1, reason: 'x' })).statusCode, 201);
  const next = testAnchorSigner();
  service.anchorSigner = new AnchorSigner({ privateKey: /** @type {any} */ (next.privateKey), publicKey: next.publicKey, previousPublicKeys: [first.publicKey] });
  assert.equal((await verify()).ok, true);
  service.anchorSigner = next;
  assert.equal((await verify()).firstBroken, 1);
});

test('an acknowledgement is refused, and a signed one does not count, for what the defect cannot have caused', async (t) => {
  const { db, events, verify, acknowledge, old } = await setup(t);
  const two = '\ufffd \ufffd';
  old({}, { meta: '{"a":1}' }, { ip: '10.0.0.1' }, {}, {}, { userAgent: '\ud801 \ud802' });
  const refused = async (/** @type {number} */ seq, /** @type {RegExp} */ why) => {
    const res = await acknowledge({ seq, reason: 'x' });
    assert.equal(res.statusCode, 409);
    assert.match(res.json().error.message, why);
  };
  db.raw.exec("UPDATE events SET target_id = 'other' WHERE seq = 2");
  await refused(2, /no replaced character/);
  // Planted where the defect never reached.
  db.raw.prepare('UPDATE events SET meta = ? WHERE seq = 2').run(JSON.stringify({ a: two }));
  await refused(2, /no replaced character/);
  for (const column of ['ip', 'action', 'source', 'client_id', 'actor_type', 'target_type']) {
    db.raw.prepare(`UPDATE events SET ${column} = ? WHERE seq = 3`).run(two);
    await refused(3, /no replaced character/);
  }
  db.raw.exec("UPDATE events SET target_id = 'x' || char(65533) WHERE seq = 4");
  await refused(4, /one replaced character/);

  assert.equal((await acknowledge({ seq: 6, reason: 'x' })).statusCode, 201);
  assert.equal((await verify('?fromSeq=6')).ok, true);
  db.raw.exec('UPDATE unchecked_text SET until_seq = 5');
  assert.equal((await verify('?fromSeq=6')).firstBroken, 6, 'the limits are applied again on every check');
  db.raw.exec('UPDATE unchecked_text SET until_seq = 6');

  events.append([record({ userAgent: '\ud801 \ud802' })]);
  await refused(8, /after text that cannot be stored was refused/);
  db.raw.exec('DELETE FROM events WHERE seq = 5');
  await refused(4, /not linked/);
  await refused(6, /not linked/);
  assert.equal(events.head().seq, 8, 'a refusal records nothing');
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
