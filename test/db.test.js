import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Database } from '../src/db.js';
import { ChainCheckState } from '../src/store/chain-check-state.js';

test('Stage 4 migration v1 -> v2: an existing database gains the anchors table on upgrade, with its v1 events intact', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-db-v1v2-'));
  const path = join(dir, 'audit.db');
  try {
    class V1Only extends Database {
      static MIGRATIONS = [Database.MIGRATIONS[0]];
    }
    const v1 = new V1Only(path);
    assert.equal(v1.schemaVersion, 1);
    v1.prepare(`INSERT INTO events (id, client_id, source, action, outcome, at, received_at, prev_hash, hash)
      VALUES ('e1', null, 'shop', 'a.b', 'success', 0, 0, ?, 'h1')`).run('0'.repeat(64));
    v1.close();

    const v2 = new Database(path); // this checkout's real MIGRATIONS: v1 events/checkpoints + v2 anchors
    assert.equal(v2.schemaVersion, Database.MIGRATIONS.length);
    assert.equal(/** @type {any} */ (v2.prepare("SELECT COUNT(*) n FROM events").get()).n, 1, 'v1 event survived the upgrade');
    assert.equal(/** @type {any} */ (v2.prepare("SELECT COUNT(*) n FROM anchors").get()).n, 0, 'anchors table exists, empty (no historical anchor retrofitted)');
    v2.prepare(`INSERT INTO anchors (seq, hash, at, key_id, signature) VALUES (1, 'h1', 1000, 'kid1', 'sig1')`).run();
    assert.equal(/** @type {any} */ (v2.prepare("SELECT COUNT(*) n FROM anchors").get()).n, 1, 'usable immediately after the upgrade');
    v2.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('migration v2 -> v3: holds, chain_check and the per-source receipt index arrive with v2 events and anchors intact', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-db-v2v3-'));
  const path = join(dir, 'audit.db');
  try {
    class V2Only extends Database {
      static MIGRATIONS = Database.MIGRATIONS.slice(0, 2);
    }
    const v2 = new V2Only(path);
    v2.prepare(`INSERT INTO events (id, client_id, source, action, outcome, at, received_at, prev_hash, hash)
      VALUES ('e1', null, 'shop', 'a.b', 'success', 0, 0, ?, 'h1')`).run('0'.repeat(64));
    v2.prepare(`INSERT INTO anchors (seq, hash, at, key_id, signature) VALUES (1, 'h1', 1000, 'kid1', 'sig1')`).run();
    v2.close();
    const v3 = new Database(path);
    assert.equal(v3.schemaVersion, Database.MIGRATIONS.length);
    assert.equal(/** @type {any} */ (v3.prepare('SELECT COUNT(*) n FROM events').get()).n, 1);
    assert.equal(/** @type {any} */ (v3.prepare('SELECT COUNT(*) n FROM anchors').get()).n, 1);
    assert.equal(/** @type {any} */ (v3.prepare('SELECT COUNT(*) n FROM holds').get()).n, 0);
    assert.equal(/** @type {any} */ (v3.prepare('SELECT COUNT(*) n FROM chain_check').get()).n, 0);
    assert.ok(v3.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'events_source_received'").get());
    assert.throws(() => v3.prepare(`INSERT INTO holds (id, source, from_at, to_at, reason, created_by, created_at) VALUES ('h', null, 5, 5, 'r', 'k', 0)`).run(), /CHECK constraint/);
    v3.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('migration v3 -> v4: the settings table (persistent counters) arrives with v3 data intact', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-db-v3v4-'));
  const path = join(dir, 'audit.db');
  try {
    class V3Only extends Database {
      static MIGRATIONS = Database.MIGRATIONS.slice(0, 3);
    }
    const v3 = new V3Only(path);
    v3.prepare(`INSERT INTO events (id, client_id, source, action, outcome, at, received_at, prev_hash, hash)
      VALUES ('e1', null, 'shop', 'a.b', 'success', 0, 0, ?, 'h1')`).run('0'.repeat(64));
    v3.close();
    const v4 = new Database(path);
    assert.equal(v4.schemaVersion, Database.MIGRATIONS.length);
    assert.equal(/** @type {any} */ (v4.prepare('SELECT COUNT(*) n FROM events').get()).n, 1);
    assert.equal(/** @type {any} */ (v4.prepare('SELECT COUNT(*) n FROM settings').get()).n, 0, 'counters start at 0 (no row)');
    v4.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('migration v4 -> v5: the self-check keeps its position; the pass over the whole chain is due', () => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-db-v4v5-'));
  const path = join(dir, 'audit.db');
  try {
    class V4Only extends Database {
      static MIGRATIONS = Database.MIGRATIONS.slice(0, 4);
    }
    const v4 = new V4Only(path);
    v4.prepare('INSERT INTO chain_check (id, seq, hash, checked_at) VALUES (1, 9, ?, 1000)').run('h9');
    v4.close();
    const v5 = new Database(path);
    assert.deepEqual(new ChainCheckState(v5).get(), { seq: 9, hash: 'h9', checkedAt: 1000, fullSeq: 0, fullAt: null });
    v5.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
