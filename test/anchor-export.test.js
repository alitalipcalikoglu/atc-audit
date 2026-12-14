import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { AnchorExport } from '../src/anchor-export.js';
import { Anchorer } from '../src/anchorer.js';
import { AnchorSigner } from '../src/crypto/anchor-signer.js';
import { READ_KEY, bearer, buildApp, record, testAnchorSigner } from './helpers.js';

const silent = /** @type {any} */ ({ info() {}, warn() {}, error() {} });

/** @param {import('node:test').TestContext} t */
function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), 'audit-anchor-export-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('AnchorExport: each new anchor lands as one signed JSON file that verifies with only the public key; nothing is rewritten', async (t) => {
  const dir = join(scratch(t), 'nested', 'anchors');
  const signer = testAnchorSigner();
  const built = await buildApp({}, signer);
  t.after(() => built.app.close());
  const exporter = AnchorExport.prepare(dir);
  const anchorer = new Anchorer({ service: built.service, webhook: null, exporter, log: silent, options: { intervalMs: 60_000 } });
  built.events.append([record(), record()]);
  const a = anchorer.run(1000);
  assert.equal(a?.seq, 2);
  assert.deepEqual(readdirSync(dir), ['anchor-0000000000000002.json'], 'no temporary file left behind');
  const doc = JSON.parse(readFileSync(join(dir, 'anchor-0000000000000002.json'), 'utf8'));
  assert.deepEqual(Object.keys(doc), ['format', 'service', 'seq', 'hash', 'at', 'atMs', 'algorithm', 'keyId', 'payload', 'signature']);
  assert.deepEqual([doc.format, doc.seq, doc.hash, doc.atMs, doc.keyId], ['atc-audit-anchor/1', 2, built.events.head().hash, 1000, signer.keyId]);
  const verifier = new AnchorSigner({ publicKey: signer.publicKey });
  assert.deepEqual(verifier.verify({ seq: doc.seq, hash: doc.hash, at: doc.atMs, keyId: doc.keyId, signature: doc.signature }), { ok: true, reason: null });
  assert.equal(doc.payload, AnchorSigner.payload({ seq: 2, hash: doc.hash, at: 1000 }).toString());

  writeFileSync(join(dir, 'anchor-0000000000000002.json'), 'kept as is');
  assert.equal(anchorer.run(2000), null, 'unchanged head');
  assert.equal(readFileSync(join(dir, 'anchor-0000000000000002.json'), 'utf8'), 'kept as is', 'an existing file is never overwritten');
  rmSync(join(dir, 'anchor-0000000000000002.json'));
  anchorer.run(3000);
  assert.deepEqual(readdirSync(dir), ['anchor-0000000000000002.json'], 'a missing file for the latest anchor is written again on the next tick');
});

test('AnchorExport: an unwritable directory fails startup preparation, and a failed write is counted, not thrown', async (t) => {
  const dir = scratch(t);
  const file = join(dir, 'not-a-dir');
  writeFileSync(file, '');
  assert.throws(() => AnchorExport.prepare(file));
  const ro = join(dir, 'ro');
  AnchorExport.prepare(ro);
  chmodSync(ro, 0o500);
  try {
    if (process.getuid?.() !== 0) assert.throws(() => AnchorExport.prepare(ro), /EACCES/);
  } finally {
    chmodSync(ro, 0o700);
  }

  const built = await buildApp({}, testAnchorSigner());
  t.after(() => built.app.close());
  const anchorer = new Anchorer({ service: built.service, webhook: null, exporter: new AnchorExport(file), log: silent, options: { intervalMs: 60_000 } });
  built.health.anchorer = anchorer;
  built.events.append([record()]);
  assert.equal(anchorer.run(1)?.seq, 1, 'the anchor is recorded even when the export fails');
  assert.equal(built.service.counters.get('anchor_export_failures'), 1);
  assert.match((await built.app.inject({ url: '/metrics', headers: bearer(READ_KEY) })).body, /^audit_anchor_export_failures_total 1$/m);
});

test('anchor(): after a restart or restore, a head that is already anchored is treated as anchored and counted once', async (t) => {
  const signer = testAnchorSigner();
  const built = await buildApp({}, signer);
  t.after(() => built.app.close());
  built.events.append([record(), record()]);
  assert.equal(built.service.anchor(1)?.seq, 2);
  assert.equal(built.service.anchor(2), null);
  assert.equal(built.service.counters.get('anchor_already_anchored'), 0, 'its own anchor seen again on an idle tick is not counted');

  const { AuditService } = await import('../src/domain/audit-service.js');
  const restarted = new AuditService({ events: built.events, redactor: built.service.redactor, options: built.service.options, anchorSigner: signer });
  assert.equal(restarted.anchor(3), null, 'treated as anchored, no conflict, no error');
  assert.equal(restarted.anchor(4), null);
  assert.equal(restarted.counters.get('anchor_already_anchored'), 1);

  // A stored anchor at the head seq that the latest-anchor check did not see (inserted out of band): the insert conflict is handled the same way.
  built.events.append([record()]);
  const head = built.events.head();
  const sig = signer.sign({ seq: head.seq, hash: head.hash, at: 5 });
  const orig = built.events.latestAnchor.bind(built.events);
  built.events.recordAnchor({ seq: head.seq, hash: head.hash, at: 5, keyId: signer.keyId, signature: sig });
  built.events.latestAnchor = () => ({ seq: 2, hash: 'x', at: 1, key_id: signer.keyId, signature: 's' });
  assert.equal(restarted.anchor(6), null);
  assert.equal(restarted.counters.get('anchor_already_anchored'), 2);
  built.events.latestAnchor = orig;
  const m = (await built.app.inject({ url: '/metrics', headers: bearer(READ_KEY) })).body;
  assert.match(m, /^audit_anchor_already_anchored_total 2$/m, 'the count lives in the database, so every instance over it reports the same total');
});

test('AnchorExport: an empty chain is never anchored or exported (no anchor-0000000000000000.json)', async (t) => {
  const dir = scratch(t);
  const built = await buildApp({}, testAnchorSigner());
  t.after(() => built.app.close());
  const exporter = AnchorExport.prepare(dir);
  const anchorer = new Anchorer({ service: built.service, webhook: null, exporter, log: silent, options: { intervalMs: 60_000 } });
  assert.equal(anchorer.run(1000), null, 'nothing to attest to');
  assert.equal(built.events.latestAnchor(), null, 'no anchor row for seq 0');
  assert.deepEqual(readdirSync(dir), []);
  assert.equal(exporter.write({ seq: 0, hash: '0'.repeat(64), at: 1000, key_id: 'k', signature: 's' }), false, 'a seq 0 anchor (written by an earlier release) is not exported either');
  assert.deepEqual(readdirSync(dir), []);
  assert.equal(built.service.counters.get('anchor_exports'), 0);
  built.events.append([record()]);
  assert.equal(anchorer.run(2000)?.seq, 1);
  assert.deepEqual(readdirSync(dir), ['anchor-0000000000000001.json'], 'the first event is anchored and exported as usual');
  assert.equal(built.service.counters.get('anchor_exports'), 1);
});
