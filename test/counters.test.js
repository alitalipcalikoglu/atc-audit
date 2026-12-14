import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { AnchorExport } from '../src/anchor-export.js';
import { Anchorer } from '../src/anchorer.js';
import { Database } from '../src/db.js';
import { EventPublisher } from '../src/events/event-publisher.js';
import { Counters } from '../src/store/counters.js';
import { READ_KEY, bearer, buildApp, memoryDb, record, testAnchorSigner } from './helpers.js';

const silent = /** @type {any} */ ({ info() {}, warn() {}, error() {} });
const DAY = 86_400_000;

/** @param {import('node:test').TestContext} t */
function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), 'audit-counters-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('Counters: unknown names and negative steps are refused; 0 is a no-op; values start at 0', () => {
  const c = new Counters(memoryDb());
  assert.equal(c.get('anchors_written'), 0);
  c.add('anchors_written', 0);
  c.add('anchors_written');
  c.add('anchors_written', 41);
  assert.equal(c.get('anchors_written'), 42);
  assert.throws(() => c.add('nope'), /unknown counter/);
  assert.throws(() => c.get('nope'), /unknown counter/);
  assert.throws(() => c.add('anchors_written', -1), /cannot move/);
  assert.throws(() => c.add('anchors_written', 1.5), /cannot move/);
});

test('metrics: every *_total counter survives a restart (the store is reopened from the same file)', async (t) => {
  const dir = scratch(t);
  const env = { DB_PATH: join(dir, 'audit.db') };
  const signer = testAnchorSigner();
  const first = await buildApp(env, signer);
  const { service, events } = first;
  events.append([record(), record()]);
  const anchorer = new Anchorer({ service, webhook: null, exporter: AnchorExport.prepare(join(dir, 'anchors')), log: silent, options: { intervalMs: 60_000 } });
  assert.equal(anchorer.run(1000)?.seq, 2);
  const hold = service.createHold({ from: '2026-01-01T00:00:00Z', to: '2026-02-01T00:00:00Z', reason: 'case 1' }, 'ops');
  service.createHold({ from: '2026-03-01T00:00:00Z', to: '2026-04-01T00:00:00Z', reason: 'case 2' }, 'ops');
  service.deleteHold(hold.id, 'ops');
  const purged = service.purge(Date.now() + 400 * DAY);
  assert.ok(purged.deleted >= 4, `retention removed the events (${purged.deleted})`);
  const publisher = new EventPublisher({ source: 'atc-audit', target: { url: 'http://hook', apiKey: 'k', timeoutMs: 1000 }, fetchImpl: async () => new Response('{}', { status: 202 }), backoffMs: 1, counters: service.counters });
  publisher.publish('audit.x');
  await publisher.close(2000);
  await first.app.close();
  first.db.close();

  const second = await buildApp(env, signer);
  t.after(async () => { await second.app.close(); second.db.close(); });
  const m = (await second.app.inject({ url: '/metrics', headers: bearer(READ_KEY) })).body;
  for (const [name, n] of /** @type {[string, number][]} */ ([
    ['audit_anchors_written_total', 1], ['audit_anchor_exports_total', 1], ['audit_anchor_export_failures_total', 0],
    ['audit_holds_created_total', 2], ['audit_holds_deleted_total', 1], ['audit_retention_deleted_total', purged.deleted],
    ['audit_chain_check_failures_total', 0], ['audit_anchor_already_anchored_total', 0],
  ])) {
    assert.match(m, new RegExp(`^# TYPE ${name} counter$`, 'm'));
    assert.match(m, new RegExp(`^${name} ${n}$`, 'm'), name);
  }
  const reopened = new EventPublisher({ source: 'atc-audit', target: null, counters: second.service.counters });
  assert.deepEqual(reopened.stats, { published: 1, sent: 1, dropped: 0, failed: 0 }, 'publisher totals too');
});

test('counters move in the same transaction as the row they count', async (t) => {
  const built = await buildApp({});
  t.after(() => built.app.close());
  const { service, holds, db } = built;
  const add = service.counters.add.bind(service.counters);
  service.counters.add = (name, n) => { if (name === 'holds_created') throw new Error('disk full'); add(name, n); };
  assert.throws(() => service.createHold({ from: '2026-01-01T00:00:00Z', to: '2026-02-01T00:00:00Z', reason: 'r' }, 'ops'), /disk full/);
  assert.equal(holds?.count(), 0, 'the hold rolled back with its counter');
  assert.equal(built.events.head().seq, 0, 'and so did its chain event');
  service.counters.add = add;
  assert.ok(db instanceof Database);
});
