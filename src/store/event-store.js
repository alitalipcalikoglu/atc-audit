import { HashChain } from '../chain.js';

/** @typedef {import('../db.js').Database} Database */
/** @typedef {import('../types.js').EventRow} EventRow */
/** @typedef {import('../types.js').EventRecord} EventRecord */
/** @typedef {import('../types.js').EventFilter} EventFilter */

/** Translates an {@link EventFilter} into a SQL `WHERE` fragment plus bound parameters. */
export class FilterSql {
  /** @type {readonly [keyof EventFilter, string][]} */
  static EQUALS = [
    ['source', 'source = ?'], ['action', 'action = ?'], ['outcome', 'outcome = ?'],
    ['actorType', 'actor_type = ?'], ['actorId', 'actor_id = ?'],
    ['targetType', 'target_type = ?'], ['targetId', 'target_id = ?'],
    ['ip', 'ip = ?'], ['requestId', 'request_id = ?'],
  ];

  /**
   * @param {EventFilter} f
   * @returns {{ where: string, params: (string|number)[] }}
   */
  static build(f) {
    /** @type {string[]} */
    const clauses = [];
    /** @type {(string|number)[]} */
    const params = [];
    for (const [key, sql] of FilterSql.EQUALS) {
      const v = f[key];
      if (v !== undefined) { clauses.push(sql); params.push(/** @type {string} */ (v)); }
    }
    if (f.actionPrefix !== undefined) {
      // Range scan on the action index instead of LIKE, so a prefix such as "auth." stays indexed.
      clauses.push('action >= ? AND action < ?');
      params.push(f.actionPrefix, `${f.actionPrefix}￿`);
    }
    if (f.from !== undefined) { clauses.push('at >= ?'); params.push(f.from); }
    if (f.to !== undefined) { clauses.push('at < ?'); params.push(f.to); }
    if (f.receivedFrom !== undefined) { clauses.push('received_at >= ?'); params.push(f.receivedFrom); }
    if (f.receivedTo !== undefined) { clauses.push('received_at < ?'); params.push(f.receivedTo); }
    return { where: clauses.length ? `WHERE ${clauses.join(' AND ')}` : '', params };
  }
}

/**
 * Append-only event log with a hash chain. All writes go through {@link append}, which runs in
 * one transaction so the chain head can never fork inside a process.
 */
export class EventStore {
  static COLUMNS = 'seq, id, client_id, source, action, outcome, actor_type, actor_id, actor_name, target_type, target_id, target_name, ip, user_agent, request_id, meta, at, received_at, prev_hash, hash';
  /** The text columns the hash covers. @type {readonly (keyof EventRow)[]} */
  static TEXT = Object.freeze(['id', 'client_id', 'source', 'action', 'outcome', 'actor_type', 'actor_id', 'actor_name', 'target_type', 'target_id', 'target_name', 'ip', 'user_agent', 'request_id', 'meta']);

  /** @param {Database} db */
  constructor(db) {
    this.db = db;
    const C = EventStore.COLUMNS;
    this.stmt = {
      insert: db.prepare(`INSERT INTO events (id, client_id, source, action, outcome, actor_type, actor_id, actor_name, target_type, target_id, target_name, ip, user_agent, request_id, meta, at, received_at, prev_hash, hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
      head: db.prepare(`SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1`),
      lastCheckpoint: db.prepare(`SELECT seq, hash FROM checkpoints ORDER BY seq DESC LIMIT 1`),
      checkpointAt: db.prepare(`SELECT seq, hash FROM checkpoints WHERE seq = ?`),
      byClientId: db.prepare(`SELECT ${C} FROM events WHERE source = ? AND client_id = ?`),
      byId: db.prepare(`SELECT ${C} FROM events WHERE id = ?`),
      bySeq: db.prepare(`SELECT ${C} FROM events WHERE seq = ?`),
      bytesOf: db.prepare(`SELECT ${EventStore.TEXT.map((c) => `CAST(${c} AS BLOB) AS ${c}`).join(', ')} FROM events WHERE seq = ?`),
      about: db.prepare(`SELECT ${C} FROM events WHERE target_type = ? AND target_id = ? AND source = ? AND action = ? ORDER BY seq ASC LIMIT ?`),
      uncheckedTextUntil: db.prepare(`SELECT until_seq AS seq FROM unchecked_text WHERE id = 1`),
      range: db.prepare(`SELECT ${C}, instr(CAST(concat_ws('', ${EventStore.TEXT.join(', ')}) AS BLOB), x'00') AS nul FROM events WHERE seq >= ? AND seq <= ? ORDER BY seq ASC LIMIT ?`),
      minSeq: db.prepare(`SELECT MIN(seq) AS seq FROM events`),
      maxSeq: db.prepare(`SELECT MAX(seq) AS seq FROM events`),
      deleteUpTo: db.prepare(`DELETE FROM events WHERE seq <= ?`),
      insertCheckpoint: db.prepare(`INSERT OR REPLACE INTO checkpoints (seq, hash, created_at) VALUES (?, ?, ?)`),
      total: db.prepare(`SELECT COUNT(*) AS n FROM events`),
      since: db.prepare(`SELECT COUNT(*) AS n FROM events WHERE received_at >= ?`),
      bySource: db.prepare(`SELECT source, COUNT(*) AS n FROM events GROUP BY source ORDER BY n DESC`),
      oldest: db.prepare(`SELECT MIN(received_at) AS t FROM events`),
      statsOutcome: db.prepare(`SELECT outcome, COUNT(*) AS n FROM events WHERE at >= ? GROUP BY outcome`),
      statsSource: db.prepare(`SELECT source, COUNT(*) AS n FROM events WHERE at >= ? GROUP BY source ORDER BY n DESC LIMIT 10`),
      statsAction: db.prepare(`SELECT action, COUNT(*) AS n FROM events WHERE at >= ? GROUP BY action ORDER BY n DESC LIMIT 10`),
      statsActor: db.prepare(`SELECT actor_type, actor_id, actor_name, COUNT(*) AS n FROM events WHERE at >= ? AND actor_id IS NOT NULL GROUP BY actor_type, actor_id ORDER BY n DESC LIMIT 10`),
      statsFailures: db.prepare(`SELECT action, COUNT(*) AS n FROM events WHERE at >= ? AND outcome <> 'success' GROUP BY action ORDER BY n DESC LIMIT 10`),
      insertAnchor: db.prepare(`INSERT INTO anchors (seq, hash, at, key_id, signature) VALUES (?, ?, ?, ?, ?) ON CONFLICT (seq) DO NOTHING`),
      anchorAt: db.prepare(`SELECT seq, hash, at, key_id, signature FROM anchors WHERE seq = ?`),
      latestAnchor: db.prepare(`SELECT seq, hash, at, key_id, signature FROM anchors ORDER BY seq DESC LIMIT 1`),
      anchorsRange: db.prepare(`SELECT seq, hash, at, key_id, signature FROM anchors WHERE seq >= ? AND seq <= ? ORDER BY seq ASC`),
      anchorsPage: db.prepare(`SELECT seq, hash, at, key_id, signature FROM anchors WHERE seq < ? ORDER BY seq DESC LIMIT ?`),
    };
    /** @type {Map<string, import('node:sqlite').StatementSync>} */
    this.filterCache = new Map();
  }

  /** Current chain head: the last stored event, else the last checkpoint, else genesis. */
  head() {
    const row = /** @type {{ seq: number, hash: string }|undefined} */ (this.stmt.head.get());
    if (row) return { seq: Number(row.seq), hash: row.hash };
    const cp = /** @type {{ seq: number, hash: string }|undefined} */ (this.stmt.lastCheckpoint.get());
    return cp ? { seq: Number(cp.seq), hash: cp.hash } : { seq: 0, hash: HashChain.GENESIS };
  }

  /**
   * Store records in order inside one transaction. A record whose `clientId` was already
   * seen for the same source is not stored again; the existing row is returned instead. Joins the
   * caller's transaction when one is open (a hold written together with the event recording it).
   * @param {EventRecord[]} records
   * @returns {{ row: EventRow, duplicate: boolean }[]}
   */
  append(records) {
    const run = () => {
      let { hash: prev } = this.head();
      return records.map((r) => {
        if (r.clientId !== null) {
          const existing = /** @type {EventRow|undefined} */ (this.stmt.byClientId.get(r.source, r.clientId));
          if (existing) return { row: existing, duplicate: true };
        }
        const row = /** @type {EventRow} */ ({
          seq: 0, id: r.id, client_id: r.clientId, source: r.source, action: r.action, outcome: r.outcome,
          actor_type: r.actor?.type ?? null, actor_id: r.actor?.id ?? null, actor_name: r.actor?.name ?? null,
          target_type: r.target?.type ?? null, target_id: r.target?.id ?? null, target_name: r.target?.name ?? null,
          ip: r.ip, user_agent: r.userAgent, request_id: r.requestId, meta: r.meta, at: r.at, received_at: r.receivedAt,
          prev_hash: prev, hash: '',
        });
        row.hash = HashChain.hash(prev, row);
        const res = this.stmt.insert.run(row.id, row.client_id, row.source, row.action, row.outcome, row.actor_type, row.actor_id, row.actor_name,
          row.target_type, row.target_id, row.target_name, row.ip, row.user_agent, row.request_id, row.meta, row.at, row.received_at, row.prev_hash, row.hash);
        row.seq = Number(res.lastInsertRowid);
        prev = row.hash;
        return { row, duplicate: false };
      });
    };
    return this.db.inTransaction ? run() : this.db.transaction(run);
  }

  /** @param {string} id */
  byId(id) {
    return /** @type {EventRow|undefined} */ (this.stmt.byId.get(id));
  }

  /** @param {number} seq */
  bySeq(seq) {
    return /** @type {EventRow|undefined} */ (this.stmt.bySeq.get(seq));
  }

  /**
   * A row with its text decoded from the stored bytes: a plain read ends a text at its first NUL.
   * @param {EventRow} row
   * @returns {EventRow|null} null when a text column holds something other than UTF-8 text, which this service never writes.
   */
  exact(row) {
    const bytes = /** @type {Record<string, Uint8Array|null>} */ (this.stmt.bytesOf.get(row.seq));
    /** @type {Record<string, unknown>} */
    const out = { ...row };
    for (const column of EventStore.TEXT) {
      const raw = bytes[column];
      if (raw === null) { out[column] = null; continue; }
      if (typeof row[column] !== 'string') return null;
      const text = Buffer.from(raw).toString('utf8');
      if (!Buffer.from(text, 'utf8').equals(raw)) return null;
      out[column] = text;
    }
    return /** @type {EventRow} */ (/** @type {unknown} */ (out));
  }

  /**
   * The oldest events of one source and action about a target.
   * @param {{ type: string, id: string }} target @param {string} source @param {string} action @param {number} limit
   * @returns {EventRow[]}
   */
  about(target, source, action, limit) {
    return /** @type {EventRow[]} */ (this.stmt.about.all(target.type, target.id, source, action, limit));
  }

  /** Last seq stored before ingest refused text that does not read back as written; 0 = none. */
  uncheckedTextUntil() {
    return Number(/** @type {{ seq: number }} */ (this.stmt.uncheckedTextUntil.get()).seq);
  }

  /**
   * Rows `fromSeq..toSeq` inclusive in chain order, at most `limit`, each with `nul`: where its stored
   * text holds a NUL byte (0 = nowhere).
   * @param {number} fromSeq
   * @param {number} toSeq
   * @param {number} limit
   * @returns {(EventRow & { nul: number })[]}
   */
  range(fromSeq, toSeq, limit) {
    return /** @type {(EventRow & { nul: number })[]} */ (this.stmt.range.all(fromSeq, toSeq, limit));
  }

  /**
   * Trusted hash preceding `seq`: the previous row's hash, or a checkpoint left by a purge,
   * or genesis for the very first event. `null` when the predecessor is gone and no
   * checkpoint covers it (the chain cannot be verified from that point).
   * @param {number} seq
   * @returns {string|null}
   */
  trustedPrevHash(seq) {
    if (seq === 1) return HashChain.GENESIS;
    const prevRow = this.bySeq(seq - 1);
    if (prevRow) return prevRow.hash;
    const cp = /** @type {{ seq: number, hash: string }|undefined} */ (this.stmt.checkpointAt.get(seq - 1));
    return cp ? cp.hash : null;
  }

  /** Smallest stored seq, or null when empty. */
  minSeq() {
    const r = /** @type {{ seq: number|null }} */ (this.stmt.minSeq.get());
    return r.seq === null ? null : Number(r.seq);
  }

  /** Largest stored seq, or null when empty. */
  maxSeq() {
    const r = /** @type {{ seq: number|null }} */ (this.stmt.maxSeq.get());
    return r.seq === null ? null : Number(r.seq);
  }

  /**
   * Newest first by event time (`order: 'at'`, keyset on (at, seq)) or by ingestion (`order: 'seq'`,
   * which a writer cannot influence by choosing `at`).
   * @param {EventFilter} filter
   * @param {{ limit: number, before?: { at: number, seq: number }, order?: 'at'|'seq' }} page
   * @returns {EventRow[]}
   */
  list(filter, { limit, before, order = 'at' }) {
    const { where, params } = FilterSql.build(filter);
    const bySeq = order === 'seq';
    const cursor = before ? `${where ? `${where} AND` : 'WHERE'} ${bySeq ? 'seq < ?' : '(at < ? OR (at = ? AND seq < ?))'}` : where;
    const stmt = this.#cached(`SELECT ${EventStore.COLUMNS} FROM events ${cursor} ORDER BY ${bySeq ? 'seq DESC' : 'at DESC, seq DESC'} LIMIT ?`);
    const bounds = before ? (bySeq ? [before.seq] : [before.at, before.at, before.seq]) : [];
    return /** @type {EventRow[]} */ (stmt.all(...params, ...bounds, limit));
  }

  /**
   * Stream matching rows oldest first without loading them all; stops after `maxRows`. Prepares
   * its own statement rather than going through {@link #cached}: `StatementSync#iterate()`
   * shares one cursor per statement object, so two concurrent exports with the same filter would
   * otherwise reset each other's iterator mid-stream (one caller's `.next()` rewinds the other's).
   * A fresh statement per call keeps each export's cursor independent.
   * @param {EventFilter} filter
   * @param {number} maxRows
   * @param {'at'|'seq'} [order]  `seq` (default): ingestion order, complete and stable for a consumer that keeps the last seq; `at`: event time.
   * @param {{ at: number, seq: number }} [after]  Continue strictly after this row (an export continuation cursor).
   * @returns {IterableIterator<EventRow>}
   */
  iterate(filter, maxRows, order = 'seq', after) {
    const { where, params } = FilterSql.build(filter);
    const bySeq = order === 'seq';
    const sql = after ? `${where ? `${where} AND` : 'WHERE'} ${bySeq ? 'seq > ?' : '(at > ? OR (at = ? AND seq > ?))'}` : where;
    const bounds = after ? (bySeq ? [after.seq] : [after.at, after.at, after.seq]) : [];
    const stmt = this.db.prepare(`SELECT ${EventStore.COLUMNS} FROM events ${sql} ORDER BY ${bySeq ? 'seq ASC' : 'at ASC, seq ASC'} LIMIT ?`);
    return /** @type {IterableIterator<EventRow>} */ (stmt.iterate(...params, ...bounds, maxRows));
  }

  /**
   * The row a page of `limit` rows ends on (the last row when fewer remain, null when none): lets
   * `/events/export?limit=` name its continuation cursor in a header before the body streams.
   * @param {EventFilter} filter
   * @param {number} limit
   * @param {'at'|'seq'} [order]
   * @param {{ seq: number, at: number }} [after]
   * @returns {EventRow|null}
   */
  pageEnd(filter, limit, order = 'seq', after) {
    const { where, params } = FilterSql.build(filter);
    const bySeq = order === 'seq';
    const sql = after ? `${where ? `${where} AND` : 'WHERE'} ${bySeq ? 'seq > ?' : '(at > ? OR (at = ? AND seq > ?))'}` : where;
    const bounds = after ? (bySeq ? [after.seq] : [after.at, after.at, after.seq]) : [];
    const sort = bySeq ? 'seq' : 'at, seq';
    const stmt = this.db.prepare(`SELECT ${EventStore.COLUMNS} FROM (SELECT * FROM events ${sql} ORDER BY ${sort} ASC LIMIT ?) ORDER BY ${sort} DESC LIMIT 1`);
    return /** @type {EventRow|null} */ (stmt.get(...params, ...bounds, limit) ?? null);
  }

  /**
   * @param {EventFilter} filter
   * @returns {number}
   */
  count(filter) {
    const { where, params } = FilterSql.build(filter);
    const stmt = this.#cached(`SELECT COUNT(*) AS n FROM events ${where}`);
    return Number(/** @type {{ n: number }} */ (stmt.get(...params)).n);
  }

  /**
   * Retention: delete the longest prefix of the chain in which every row has outlived its retention
   * (the global cutoff, or its source's own one) and no row is under a legal hold, keeping the hash of
   * the last removed row as a checkpoint so the remaining chain still verifies. Only a prefix is ever
   * removed, never rows in the middle: a row that must stay (held, or of a source retained longer)
   * also keeps every row after it, which `retentionStats().expiredKept` reports.
   * @param {import('../retention.js').RetentionPolicy} policy
   * @param {import('../types.js').HoldRange[]} holds
   * @param {number} [now]
   * @returns {{ deleted: number, checkpointSeq: number|null }}
   */
  purge(policy, holds, now = Date.now()) {
    const run = () => {
      const firstKept = this.#firstKeptSeq(policy, holds, now);
      const lastSeq = firstKept === null ? this.maxSeq() : firstKept - 1;
      if (lastSeq === null || lastSeq < 1) return { deleted: 0, checkpointSeq: null };
      const last = this.bySeq(lastSeq);
      if (!last) return { deleted: 0, checkpointSeq: null };
      const deleted = Number(this.stmt.deleteUpTo.run(lastSeq).changes);
      if (deleted === 0) return { deleted: 0, checkpointSeq: null };
      this.stmt.insertCheckpoint.run(lastSeq, last.hash, now);
      return { deleted, checkpointSeq: lastSeq };
    };
    return this.db.inTransaction ? run() : this.db.transaction(run);
  }

  /**
   * Smallest seq that retention must keep, or null when nothing must stay.
   * @param {import('../retention.js').RetentionPolicy} policy
   * @param {import('../types.js').HoldRange[]} holds
   * @param {number} now
   */
  #firstKeptSeq(policy, holds, now) {
    const { global, sources } = policy.cutoffs(now);
    const others = sources.length ? ` AND source NOT IN (${sources.map(() => '?').join(', ')})` : '';
    /** @type {(number|null)[]} */
    const seqs = [this.#minSeq(`received_at >= ?${others}`, [global, ...sources.map((s) => s.source)])];
    for (const s of sources) seqs.push(this.#minSeq('source = ? AND received_at >= ?', [s.source, s.cutoff]));
    for (const h of holds) seqs.push(h.source === null ? this.#minSeq('at >= ? AND at < ?', [h.from_at, h.to_at]) : this.#minSeq('source = ? AND at >= ? AND at < ?', [h.source, h.from_at, h.to_at]));
    const kept = seqs.filter((n) => n !== null);
    return kept.length ? Math.min(...kept) : null;
  }

  /** @param {string} where @param {(string|number)[]} params @returns {number|null} */
  #minSeq(where, params) {
    const r = /** @type {{ seq: number|null }} */ (this.#cached(`SELECT MIN(seq) AS seq FROM events WHERE ${where}`).get(...params));
    return r.seq === null ? null : Number(r.seq);
  }

  /** @param {string} where @param {(string|number)[]} params */
  #countWhere(where, params) {
    return Number(/** @type {{ n: number }} */ (this.#cached(`SELECT COUNT(*) AS n FROM events WHERE ${where}`).get(...params)).n);
  }

  /**
   * What retention is keeping beyond the global window, for `/v1/stats`: `held` rows inside any
   * legal hold, `retainedLonger` rows past `RETENTION_DAYS` kept because their source's own retention
   * is longer, and `expiredKept` rows past their own retention still stored (held, or behind a row
   * that must stay, since retention only removes a prefix of the chain).
   * @param {import('../retention.js').RetentionPolicy} policy
   * @param {import('../types.js').HoldRange[]} holds
   * @param {number} now
   */
  retentionStats(policy, holds, now) {
    const { global, sources } = policy.cutoffs(now);
    const held = holds.length === 0 ? 0 : this.#countWhere(holds.map((h) => (h.source === null ? '(at >= ? AND at < ?)' : '(source = ? AND at >= ? AND at < ?)')).join(' OR '),
      holds.flatMap((h) => (h.source === null ? [h.from_at, h.to_at] : [h.source, h.from_at, h.to_at])));
    let retainedLonger = 0;
    let expiredKept = 0;
    for (const s of sources) {
      if (s.cutoff < global) retainedLonger += this.#countWhere('source = ? AND received_at >= ? AND received_at < ?', [s.source, s.cutoff, global]);
      expiredKept += this.#countWhere('source = ? AND received_at < ?', [s.source, s.cutoff]);
    }
    const others = sources.length ? ` AND source NOT IN (${sources.map(() => '?').join(', ')})` : '';
    expiredKept += this.#countWhere(`received_at < ?${others}`, [global, ...sources.map((s) => s.source)]);
    return { held, retainedLonger, expiredKept };
  }

  /** Numbers for /metrics. */
  counts(now = Date.now()) {
    const oldest = /** @type {{ t: number|null }} */ (this.stmt.oldest.get()).t;
    return {
      total: Number(/** @type {{ n: number }} */ (this.stmt.total.get()).n),
      lastHour: Number(/** @type {{ n: number }} */ (this.stmt.since.get(now - 3_600_000)).n),
      bySource: /** @type {{ source: string, n: number }[]} */ (this.stmt.bySource.all()).map((r) => ({ source: r.source, n: Number(r.n) })),
      oldestAgeSec: oldest === null ? 0 : Math.max(0, Math.floor((now - Number(oldest)) / 1000)),
    };
  }

  /**
   * Aggregates over events with `at >= since`, for dashboards.
   * @param {number} since Epoch ms.
   */
  stats(since) {
    const n = (/** @type {any} */ r) => Number(r.n);
    return {
      byOutcome: Object.fromEntries(/** @type {{ outcome: string, n: number }[]} */ (this.stmt.statsOutcome.all(since)).map((r) => [r.outcome, n(r)])),
      bySource: /** @type {{ source: string, n: number }[]} */ (this.stmt.statsSource.all(since)).map((r) => ({ source: r.source, count: n(r) })),
      topActions: /** @type {{ action: string, n: number }[]} */ (this.stmt.statsAction.all(since)).map((r) => ({ action: r.action, count: n(r) })),
      topActors: /** @type {{ actor_type: string, actor_id: string, actor_name: string|null, n: number }[]} */ (this.stmt.statsActor.all(since)).map((r) => ({ type: r.actor_type, id: r.actor_id, name: r.actor_name, count: n(r) })),
      topFailures: /** @type {{ action: string, n: number }[]} */ (this.stmt.statsFailures.all(since)).map((r) => ({ action: r.action, count: n(r) })),
    };
  }

  /**
   * Insert an anchor. An anchor already stored for that seq (a restored database whose head reached a
   * seq it had anchored before) is not overwritten: `{ conflict }` returns the stored one instead.
   * @param {{ seq: number, hash: string, at: number, keyId: string, signature: string }} a
   * @returns {import('../types.js').AnchorRow|{ conflict: import('../types.js').AnchorRow }}
   */
  recordAnchor(a) {
    const changes = Number(this.stmt.insertAnchor.run(a.seq, a.hash, a.at, a.keyId, a.signature).changes);
    if (changes === 0) return { conflict: /** @type {import('../types.js').AnchorRow} */ (this.stmt.anchorAt.get(a.seq)) };
    return { seq: a.seq, hash: a.hash, at: a.at, key_id: a.keyId, signature: a.signature };
  }

  /** Most recently written anchor, or null when none exist yet. */
  latestAnchor() {
    return /** @type {import('../types.js').AnchorRow|undefined} */ (this.stmt.latestAnchor.get()) ?? null;
  }

  /**
   * Anchors covering `[fromSeq, toSeq]`, chain order — for `verify()` to cross-check against the
   * hashes it recomputes for those same seqs.
   * @param {number} fromSeq @param {number} toSeq
   * @returns {import('../types.js').AnchorRow[]}
   */
  anchorsRange(fromSeq, toSeq) {
    return /** @type {import('../types.js').AnchorRow[]} */ (this.stmt.anchorsRange.all(fromSeq, toSeq));
  }

  /**
   * Newest first, keyset pagination on seq — for `GET /v1/chain/anchors`.
   * @param {{ limit: number, beforeSeq?: number }} page
   * @returns {import('../types.js').AnchorRow[]}
   */
  anchorsList({ limit, beforeSeq = Number.MAX_SAFE_INTEGER }) {
    return /** @type {import('../types.js').AnchorRow[]} */ (this.stmt.anchorsPage.all(beforeSeq, limit));
  }

  /** @param {string} sql */
  #cached(sql) {
    let stmt = this.filterCache.get(sql);
    if (!stmt) {
      stmt = this.db.prepare(sql);
      this.filterCache.set(sql, stmt);
    }
    return stmt;
  }
}
