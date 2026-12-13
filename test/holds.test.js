import assert from 'node:assert/strict';
import { test } from 'node:test';
import { HashChain } from '../src/chain.js';
import { RetentionPolicy } from '../src/retention.js';
import { EventStore } from '../src/store/event-store.js';
import { READ_KEY, RW_KEY, bearer, buildApp, memoryDb, record } from './helpers.js';

const json = (/** @type {import('light-my-request').Response} */ r) => JSON.parse(r.body);
const DAY = 86_400_000;
const ADMIN_KEY = 'a'.repeat(40);
const ENV = { AUDIT_API_KEYS: `shop:${RW_KEY},console:${READ_KEY}:read,ops:${ADMIN_KEY}:admin`, AT_SKEW_PAST_MS: '0' };

/** @param {EventStore} store @param {number} [fromSeq] */
function chainOk(store, fromSeq = /** @type {number} */ (store.minSeq())) {
  return HashChain.verify(store.range(fromSeq, Number.MAX_SAFE_INTEGER, 10_000), /** @type {string} */ (store.trustedPrevHash(fromSeq))).firstBroken === null;
}

test('retention: a legal hold keeps its first matching row and everything after it; the chain stays verifiable', () => {
  const store = new EventStore(memoryDb());
  const now = 1_800_000_000_000;
  store.append([
    record({ receivedAt: now - 30 * DAY, at: now - 30 * DAY }),
    record({ receivedAt: now - 20 * DAY, at: now - 20 * DAY, source: 'pay' }),
    record({ receivedAt: now - 15 * DAY, at: now - 15 * DAY }),
    record({ receivedAt: now - 1 * DAY, at: now - 1 * DAY }),
  ]);
  const policy = new RetentionPolicy(7);
  const hold = { source: 'pay', from_at: now - 21 * DAY, to_at: now - 19 * DAY };
  assert.deepEqual(store.purge(policy, [hold], now), { deleted: 1, checkpointSeq: 1 }, 'only the prefix before the held row goes');
  assert.equal(store.minSeq(), 2);
  assert.ok(chainOk(store));
  assert.deepEqual(store.retentionStats(policy, [hold], now), { held: 1, retainedLonger: 0, expiredKept: 2 }, 'seq 2 held, seq 3 kept behind it');
  assert.deepEqual(store.purge(policy, [{ ...hold, source: 'shop' }], now), { deleted: 2, checkpointSeq: 3 }, 'a hold of another source does not protect pay');
  assert.ok(chainOk(store));
});

test('retention: RETENTION_DAYS_BY_SOURCE keeps a longer-retained source (and what follows it), a shorter one cannot punch holes', () => {
  const store = new EventStore(memoryDb());
  const now = 1_800_000_000_000;
  store.append([
    record({ receivedAt: now - 40 * DAY }),
    record({ receivedAt: now - 30 * DAY, source: 'atc-payments' }),
    record({ receivedAt: now - 20 * DAY }),
    record({ receivedAt: now - 2 * DAY, source: 'chatty' }),
    record({ receivedAt: now - 1 * DAY }),
  ]);
  const policy = new RetentionPolicy(7, { 'atc-payments': 3650, chatty: 1 });
  assert.deepEqual(store.retentionStats(policy, [], now), { held: 0, retainedLonger: 1, expiredKept: 3 });
  assert.deepEqual(store.purge(policy, [], now), { deleted: 1, checkpointSeq: 1 });
  assert.deepEqual(store.retentionStats(policy, [], now), { held: 0, retainedLonger: 1, expiredKept: 2 }, 'seq 3 (shop, 20 days) and seq 4 (chatty, 1 day override) stay behind the payments row');
  assert.ok(chainOk(store));
  const shorter = new RetentionPolicy(7, { 'atc-payments': 10, chatty: 1 });
  assert.deepEqual(store.purge(shorter, [], now), { deleted: 3, checkpointSeq: 4 }, 'once payments lets go, the prefix up to the last expired row goes at once');
  assert.ok(chainOk(store));
});

test('API: holds are admin-only to write, cursor-paged to read, recorded in the chain without the reason, and counted in /v1/stats', async (t) => {
  const { app, service, events } = await buildApp({ ...ENV, RETENTION_DAYS_BY_SOURCE: 'atc-auth:365,atc-payments:3650' });
  t.after(() => app.close());
  const body = { source: 'shop', from: '2026-01-01T00:00:00.000Z', to: '2026-02-01T00:00:00.000Z', reason: 'case 2026-17, do not delete' };
  const denied = await app.inject({ method: 'POST', url: '/v1/holds', headers: bearer(RW_KEY), payload: { nonsense: true } });
  assert.deepEqual([denied.statusCode, json(denied).error.code], [403, 'FORBIDDEN'], 'readwrite is not admin; the role check precedes validation');
  const bad = await app.inject({ method: 'POST', url: '/v1/holds', headers: bearer(ADMIN_KEY), payload: { ...body, to: body.from } });
  assert.deepEqual([bad.statusCode, json(bad).error.code], [400, 'INVALID_HOLD']);
  const unknown = await app.inject({ method: 'POST', url: '/v1/holds', headers: bearer(ADMIN_KEY), payload: { ...body, extra: 1 } });
  assert.equal(unknown.statusCode, 400);

  const ids = [];
  for (let i = 0; i < 3; i++) {
    const r = await app.inject({ method: 'POST', url: '/v1/holds', headers: bearer(ADMIN_KEY), payload: i === 2 ? { from: body.from, to: body.to, reason: 'all sources' } : body });
    assert.equal(r.statusCode, 201);
    assert.equal(r.headers.location, `/v1/holds/${json(r).hold.id}`);
    ids.push(json(r).hold.id);
  }
  const created = json(await app.inject({ url: `/v1/events?source=atc-audit&action=atc-audit.hold.create`, headers: bearer(READ_KEY) })).items;
  assert.equal(created.length, 3);
  assert.deepEqual(created[0].actor, { type: 'key', id: 'ops' });
  assert.equal(created[0].target.id, ids[2]);
  assert.deepEqual(created[0].meta, { from: body.from, holdSource: null, to: body.to }, 'the free-text reason is not in the chain');
  assert.ok(service.verify().ok);

  const page1 = json(await app.inject({ url: '/v1/holds?limit=2', headers: bearer(READ_KEY) }));
  assert.deepEqual(page1.items.map((/** @type {any} */ h) => h.id), [ids[2], ids[1]]);
  assert.equal(page1.items[1].reason, body.reason);
  const page2 = json(await app.inject({ url: `/v1/holds?limit=2&cursor=${page1.nextCursor}`, headers: bearer(READ_KEY) }));
  assert.deepEqual([page2.items.map((/** @type {any} */ h) => h.id), page2.nextCursor], [[ids[0]], null]);
  const badCursor = await app.inject({ url: '/v1/holds?cursor=nope', headers: bearer(READ_KEY) });
  assert.deepEqual([badCursor.statusCode, json(badCursor).error.code], [400, 'INVALID_CURSOR']);

  events.append([record({ source: 'shop', at: Date.parse('2026-01-15T00:00:00Z'), receivedAt: Date.now() - 400 * DAY })]);
  const stats = json(await app.inject({ url: '/v1/stats', headers: bearer(READ_KEY) }));
  assert.deepEqual(stats.retention, { days: 365, bySource: { 'atc-auth': 365, 'atc-payments': 3650 }, holds: 3, held: 1, retainedLonger: 0, expiredKept: 1 });

  assert.equal((await app.inject({ method: 'DELETE', url: `/v1/holds/${ids[0]}`, headers: bearer(READ_KEY) })).statusCode, 403);
  const del = await app.inject({ method: 'DELETE', url: `/v1/holds/${ids[0]}`, headers: bearer(ADMIN_KEY) });
  assert.deepEqual([del.statusCode, json(del).hold.id], [200, ids[0]]);
  const again = await app.inject({ method: 'DELETE', url: `/v1/holds/${ids[0]}`, headers: bearer(ADMIN_KEY) });
  assert.deepEqual([again.statusCode, json(again).error.code], [404, 'HOLD_NOT_FOUND']);
  const badId = await app.inject({ method: 'DELETE', url: '/v1/holds/nope', headers: bearer(ADMIN_KEY) });
  assert.equal(badId.statusCode, 400);
  assert.equal(json(await app.inject({ url: '/v1/events?action=atc-audit.hold.delete', headers: bearer(READ_KEY) })).items.length, 1);
});

test('API: the hold count is capped with 429 QUOTA_EXCEEDED', async (t) => {
  const { app, service } = await buildApp(ENV);
  t.after(() => app.close());
  service.maxHolds = 1;
  const body = { from: '2026-01-01T00:00:00.000Z', to: '2026-02-01T00:00:00.000Z', reason: 'r' };
  assert.equal((await app.inject({ method: 'POST', url: '/v1/holds', headers: bearer(ADMIN_KEY), payload: body })).statusCode, 201);
  const r = await app.inject({ method: 'POST', url: '/v1/holds', headers: bearer(ADMIN_KEY), payload: body });
  assert.deepEqual([r.statusCode, json(r).error.code], [429, 'QUOTA_EXCEEDED']);
});

test('AuditService.purge applies the configured policy and the stored holds', async (t) => {
  const { app, service, events, holds } = await buildApp({ ...ENV, RETENTION_DAYS: '7' });
  t.after(() => app.close());
  const now = Date.now();
  events.append([record({ receivedAt: now - 30 * DAY, at: now - 30 * DAY }), record({ receivedAt: now - 20 * DAY, at: now - 20 * DAY }), record({ receivedAt: now })]);
  service.createHold({ from: new Date(now - 21 * DAY).toISOString(), to: new Date(now - 19 * DAY).toISOString(), reason: 'r' }, 'ops', now);
  assert.equal(holds.count(), 1);
  assert.deepEqual(service.purge(now), { deleted: 1, checkpointSeq: 1 });
  assert.ok(service.verify().ok, 'the remaining chain, including the hold event, verifies');
});
