import assert from 'node:assert/strict';
import { request } from 'node:http';
import { test } from 'node:test';
import { AuditService } from '../src/domain/audit-service.js';
import { EventStore } from '../src/store/event-store.js';
import { READ_KEY, RW_KEY, bearer, buildApp, memoryDb, record } from './helpers.js';

const json = (/** @type {import('light-my-request').Response} */ r) => JSON.parse(r.body);

/**
 * GET over a real socket, so the `X-Next-Cursor` trailer arrives as it would for a client.
 * @param {number} port @param {string} path @param {() => void} [onFirstChunk]
 * @returns {Promise<{ status: number, body: string, headers: import('node:http').IncomingHttpHeaders, trailers: NodeJS.Dict<string> }>}
 */
function get(port, path, onFirstChunk) {
  return new Promise((resolve, reject) => {
    request({ host: '127.0.0.1', port, path, headers: bearer(READ_KEY) }, (res) => {
      let body = '';
      let first = true;
      res.setEncoding('utf8');
      res.on('data', (c) => { body += c; if (first) { first = false; onFirstChunk?.(); } });
      res.on('end', () => resolve({ status: Number(res.statusCode), body, headers: res.headers, trailers: res.trailers }));
    }).on('error', reject).end();
  });
}

test('export: the X-Next-Cursor trailer continues a capped export by seq, with the filters and format kept', async (t) => {
  const { app, events } = await buildApp({ EXPORT_MAX_ROWS: '100' });
  t.after(() => app.close());
  events.append(Array.from({ length: 250 }, (_, i) => record({ action: i % 2 ? 'a.odd' : 'a.even' })));
  await app.listen({ port: 0, host: '127.0.0.1' });
  const port = /** @type {import('node:net').AddressInfo} */ (app.server.address()).port;
  const seqs = [];
  let cursor = '';
  for (let page = 0; page < 4; page++) {
    const r = await get(port, `/v1/events/export?action=a.odd${cursor ? `&cursor=${cursor}` : ''}`);
    assert.equal(r.status, 200);
    const rows = r.body.trim() ? r.body.trim().split('\n').map((l) => JSON.parse(l)) : [];
    seqs.push(...rows.map((e) => e.seq));
    cursor = String(r.trailers['x-next-cursor']);
    if (rows.length < 100) break;
  }
  assert.equal(seqs.length, 125);
  assert.deepEqual(seqs, Array.from({ length: 125 }, (_, i) => 2 * i + 2), 'every odd-action row once, in seq order');
  const end = await get(port, `/v1/events/export?action=a.odd&cursor=${cursor}`);
  assert.deepEqual([end.body, end.trailers['x-next-cursor']], ['', cursor], 'nothing new: empty body, the same cursor back');
  const csv = await get(port, '/v1/events/export?format=csv');
  assert.equal(csv.body.trim().split('\n').length, 101);
  assert.equal(csv.trailers['x-next-cursor'], AuditService.eventCursor(/** @type {any} */ (events.bySeq(100))));
  const none = await get(port, '/v1/events/export?source=nobody');
  assert.equal(none.trailers['x-next-cursor'], '', 'no rows and no cursor: an empty trailer');
});

test('export: with limit the X-Next-Cursor is a plain header too, equal to the trailer, and pages by seq without gaps', async (t) => {
  const { app, events } = await buildApp({ EXPORT_MAX_ROWS: '100' });
  t.after(() => app.close());
  events.append(Array.from({ length: 23 }, () => record({ action: 'a.page' })));
  await app.listen({ port: 0, host: '127.0.0.1' });
  const port = /** @type {import('node:net').AddressInfo} */ (app.server.address()).port;
  const seqs = [];
  let cursor = '';
  for (let page = 0; page < 5; page++) {
    const r = await get(port, `/v1/events/export?action=a.page&limit=10${cursor ? `&cursor=${cursor}` : ''}`);
    const rows = r.body.trim() ? r.body.trim().split('\n').map((l) => JSON.parse(l)) : [];
    assert.equal(r.headers['x-next-cursor'], r.trailers['x-next-cursor'], 'header and trailer agree');
    assert.ok(rows.length <= 10);
    seqs.push(...rows.map((e) => e.seq));
    cursor = String(r.headers['x-next-cursor']);
    if (rows.length < 10) break;
  }
  assert.deepEqual(seqs, Array.from({ length: 23 }, (_, i) => i + 1));
  const again = await get(port, `/v1/events/export?action=a.page&limit=10&cursor=${cursor}`);
  assert.deepEqual([again.body, again.headers['x-next-cursor']], ['', cursor], 'nothing new: the same cursor back in the header');
  const none = await get(port, '/v1/events/export?source=nobody&limit=10');
  assert.equal(none.headers['x-next-cursor'], '', 'no rows and no cursor: an empty header');
  const capped = await get(port, '/v1/events/export?limit=9999999');
  assert.equal(capped.body.trim().split('\n').length, 23, 'limit above EXPORT_MAX_ROWS is capped, not refused');
  assert.equal((await get(port, '/v1/events/export?limit=0')).status, 400);
});

test('export: a bad cursor is 400 INVALID_CURSOR; order=at continues by (at, seq)', async (t) => {
  const { app, events } = await buildApp({ AT_SKEW_PAST_MS: '0' });
  t.after(() => app.close());
  const bad = await app.inject({ url: '/v1/events/export?cursor=bm9wZQ', headers: bearer(READ_KEY) });
  assert.deepEqual([bad.statusCode, json(bad).error.code], [400, 'INVALID_CURSOR']);
  events.append([record({ at: 300 }), record({ at: 100 }), record({ at: 200 })]);
  const after = AuditService.eventCursor(/** @type {any} */ (events.bySeq(2)));
  const r = await app.inject({ url: `/v1/events/export?order=at&cursor=${after}`, headers: bearer(READ_KEY) });
  assert.deepEqual(r.body.trim().split('\n').map((l) => JSON.parse(l).seq), [3, 1]);
});

test('export: paged by seq under concurrent ingest, no row is skipped or repeated across continuation pages', async (t) => {
  const { app, events, service } = await buildApp({ EXPORT_MAX_ROWS: '100' });
  t.after(() => app.close());
  events.append(Array.from({ length: 150 }, () => record()));
  await app.listen({ port: 0, host: '127.0.0.1' });
  const port = /** @type {import('node:net').AddressInfo} */ (app.server.address()).port;
  const seqs = [];
  let cursor = '';
  let written = 0;
  for (let page = 0; page < 10; page++) {
    // While each page streams, a producer keeps writing.
    const r = await get(port, `/v1/events/export${cursor ? `?cursor=${cursor}` : ''}`, () => {
      if (written < 120) { service.ingest('shop', Array.from({ length: 40 }, () => ({ action: 'a.live' }))); written += 40; }
    });
    const rows = r.body.trim() ? r.body.trim().split('\n').map((l) => JSON.parse(l)) : [];
    seqs.push(...rows.map((e) => e.seq));
    cursor = String(r.trailers['x-next-cursor']);
    if (rows.length === 0) break;
  }
  assert.equal(written, 120);
  assert.equal(seqs.length, 270);
  assert.deepEqual(seqs, Array.from({ length: 270 }, (_, i) => i + 1), 'strictly 1..270');
});

test('EventStore.iterate: rows appended while an iterator is open come after the ones already read, never before', () => {
  const store = new EventStore(memoryDb());
  store.append(Array.from({ length: 5 }, () => record()));
  const it = store.iterate({}, 100, 'seq');
  const seen = [Number(it.next().value?.seq), Number(it.next().value?.seq)];
  store.append(Array.from({ length: 3 }, () => record()));
  for (const r of it) seen.push(Number(r.seq));
  for (let i = 1; i < seen.length; i++) assert.ok(seen[i] > seen[i - 1], `increasing: ${seen.join(',')}`);
  const resumed = [...store.iterate({}, 100, 'seq', { at: 0, seq: seen.at(-1) ?? 0 })].map((r) => Number(r.seq));
  assert.deepEqual([...seen, ...resumed], Array.from({ length: 8 }, (_, i) => i + 1));
});

test('list: default order is seq (ingestion), order=at stays available; receivedFrom/receivedTo filter export too', async (t) => {
  const { app } = await buildApp({ AT_SKEW_PAST_MS: '86400000' });
  t.after(() => app.close());
  const now = Date.now();
  const post = (/** @type {object} */ e) => app.inject({ method: 'POST', url: '/v1/events', headers: bearer(RW_KEY), payload: e });
  await post({ action: 'a.first', at: new Date(now - 1000).toISOString() });
  await post({ action: 'a.second', at: new Date(now - 3_600_000).toISOString() });
  const list = (/** @type {string} */ qs) => app.inject({ url: `/v1/events?${qs}`, headers: bearer(READ_KEY) }).then(json);
  assert.deepEqual((await list('')).items.map((/** @type {any} */ e) => e.action), ['a.second', 'a.first'], 'newest received first');
  assert.deepEqual((await list('order=at')).items.map((/** @type {any} */ e) => e.action), ['a.first', 'a.second']);
  const exp = await app.inject({ url: `/v1/events/export?receivedTo=${new Date(now - 60_000).toISOString()}`, headers: bearer(READ_KEY) });
  assert.equal(exp.body, '');
});
