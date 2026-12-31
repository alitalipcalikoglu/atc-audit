import { Ids } from '@atc-web/atc-service-core/ids';
import { Cursor } from '@atc-web/atc-service-core/pagination';
import { isIP } from 'node:net';
import { Canonical, HashChain } from '../chain.js';
import { LostText } from '../lost-text.js';
import { Counters } from '../store/counters.js';
import { EventStore } from '../store/event-store.js';
import { AuditError } from './errors.js';

/** @typedef {import('../redactor.js').Redactor} Redactor */
/** @typedef {import('../types.js').EventInput} EventInput */
/** @typedef {import('../types.js').EventRecord} EventRecord */
/** @typedef {import('../types.js').EventRow} EventRow */
/** @typedef {import('../types.js').EventFilter} EventFilter */
/** @typedef {import('../types.js').Party} Party */

/**
 * @typedef {object} ServiceOptions
 * @property {number} maxBatch
 * @property {number} metaMaxBytes
 * @property {number} clockSkewMs
 * @property {number} atSkewPastMs  0 = unlimited.
 * @property {number} verifyMaxRows
 */

/** Use-cases: ingest with normalisation and redaction, query, chain verification, anchors, legal holds, retention, stats. */
export class AuditService {
  /** Source of the events this service records about its own operator actions (legal holds); `Config` refuses a caller key with this id. */
  static SELF_SOURCE = 'atc-audit';
  /** Action of the event that acknowledges a broken row; see {@link acknowledge}. */
  static ACKNOWLEDGE = 'atc-audit.chain.acknowledge';
  /** Acknowledgements looked at per event; only one can be genuine. */
  static MAX_ACKNOWLEDGEMENTS = 100;
  /** Results of {@link LostText.search} kept in memory. */
  static MAX_PROOFS = 10_000;
  /** What SQLite does not give back as written: a NUL (the text ends there) and half a surrogate pair (stored as U+FFFD). */
  static UNSTORABLE = /[\0\p{Surrogate}]/u;

  /**
   * @param {object} deps
   * @param {EventStore} deps.events
   * @param {Redactor} deps.redactor
   * @param {ServiceOptions} deps.options
   * @param {import('../crypto/anchor-signer.js').AnchorSigner|null} [deps.anchorSigner] Only when
   *   configured (`ANCHOR_PRIVATE_KEY_PATH` set) does `verify()` also check anchors in range —
   *   without it, verification is exactly the Stage-2 hash-chain check, unchanged.
   * @param {import('../denied-spike.js').DeniedSpike|null} [deps.spike]
   * @param {{ publish: (type: string, data?: unknown) => boolean }} [deps.publisher]
   * @param {import('../store/hold-store.js').HoldStore|null} [deps.holds]  Legal holds; without it the hold use-cases are unavailable.
   * @param {import('../retention.js').RetentionPolicy|null} [deps.retention]  For the retention block of {@link stats}.
   * @param {number} [deps.maxHolds]
   * @param {Counters} [deps.counters]  Persistent `/metrics` counters; defaults to the events database.
   */
  constructor({ events, redactor, options, anchorSigner = null, spike = null, publisher, holds = null, retention = null, maxHolds = 100, counters }) {
    this.events = events;
    this.counters = counters ?? new Counters(events.db);
    this.holds = holds;
    this.retention = retention;
    this.maxHolds = maxHolds;
    /** @type {number|null} Head seq this process last saw anchored. */
    this.lastAnchoredSeq = null;
    this.redactor = redactor;
    this.options = options;
    this.anchorSigner = anchorSigner;
    this.spike = spike;
    this.publisher = publisher ?? { publish: () => false };
  }

  /**
   * Validate, normalise and store a batch for one source. `source` is the caller's key id and
   * cannot be chosen by the caller, so no writer can forge another service's events.
   * @param {string} source
   * @param {EventInput[]} inputs
   * @param {number} [now]
   * @returns {{ row: EventRow, duplicate: boolean }[]}
   */
  ingest(source, inputs, now = Date.now()) {
    if (inputs.length > this.options.maxBatch) throw new AuditError('BATCH_TOO_LARGE', `at most ${this.options.maxBatch} events per request`, { max: this.options.maxBatch, got: inputs.length });
    const records = inputs.map((input, i) => this.#normalise(source, input, now, i));
    const stored = this.events.append(records);
    const denied = stored.filter((s) => !s.duplicate && s.row.outcome === 'denied').length;
    const spike = this.spike?.observe(source, denied, now);
    if (spike) this.publisher.publish('ops.audit.denied_spike', spike);
    return stored;
  }

  /**
   * @param {string} source
   * @param {EventInput} e
   * @param {number} now
   * @param {number} index  Position in the batch, for error details.
   * @returns {EventRecord}
   */
  #normalise(source, e, now, index) {
    let at = now;
    if (e.at !== undefined) {
      at = Date.parse(e.at);
      if (Number.isNaN(at)) throw new AuditError('TIMESTAMP_INVALID', `events[${index}].at is not a valid ISO 8601 timestamp`, { index });
      if (at > now + this.options.clockSkewMs) throw new AuditError('TIMESTAMP_INVALID', `events[${index}].at is more than ${this.options.clockSkewMs / 1000}s in the future`, { index });
      // Bounded below as well: a writer must not be able to date an event into the past so that recent views and exports never show it.
      if (this.options.atSkewPastMs > 0 && at < now - this.options.atSkewPastMs) throw new AuditError('TIMESTAMP_INVALID', `events[${index}].at is more than ${this.options.atSkewPastMs / 1000}s in the past (AT_SKEW_PAST_MS)`, { index });
    }
    if (e.ip !== undefined && !isIP(e.ip)) throw new AuditError('INVALID_EVENT', `events[${index}].ip is not an IP address`, { index });
    /** @type {string|null} */
    let meta = null;
    if (e.meta !== undefined) {
      try {
        meta = Canonical.stringify(this.redactor.apply(e.meta));
      } catch (err) {
        throw new AuditError('INVALID_EVENT', `events[${index}].meta: ${err instanceof Error ? err.message : String(err)}`, { index });
      }
      const bytes = Buffer.byteLength(meta);
      if (bytes > this.options.metaMaxBytes) throw new AuditError('META_TOO_LARGE', `events[${index}].meta is ${bytes} bytes, limit ${this.options.metaMaxBytes}`, { index, bytes, max: this.options.metaMaxBytes });
    }
    /** @type {EventRecord} */
    const record = {
      id: Ids.create('evt'),
      clientId: e.id ?? null,
      source,
      action: e.action,
      outcome: e.outcome ?? 'success',
      actor: AuditService.#party(e.actor),
      target: AuditService.#party(e.target),
      ip: e.ip ?? null,
      userAgent: e.userAgent ?? null,
      requestId: e.requestId ?? null,
      meta,
      at,
      receivedAt: now,
    };
    // The hash covers the text as received, so text that reads back differently would break the chain for good.
    // Metadata cannot: its canonical JSON carries these characters as escapes.
    const field = AuditService.#unstorable(record);
    if (field) throw new AuditError('INVALID_EVENT', `events[${index}].${field} contains a NUL or half a surrogate pair`, { index, field });
    return record;
  }

  /** Path of the first text in `value` that does not read back from SQLite as written. @param {object} value @returns {string|null} */
  static #unstorable(value) {
    for (const [key, v] of Object.entries(value)) {
      if (typeof v === 'string' && AuditService.UNSTORABLE.test(v)) return key;
      const inner = v !== null && typeof v === 'object' ? AuditService.#unstorable(v) : null;
      if (inner) return `${key}.${inner}`;
    }
    return null;
  }

  /** @param {Party|undefined} p */
  static #party(p) {
    if (!p) return null;
    return p.name === undefined ? { type: p.type, id: p.id } : { type: p.type, id: p.id, name: p.name };
  }

  /** @param {string} id */
  get(id) {
    const row = this.events.byId(id);
    if (!row) throw new AuditError('EVENT_NOT_FOUND', 'event not found');
    return row;
  }

  /**
   * Newest first. Returns one extra row's worth of knowledge as `nextCursor`.
   * @param {EventFilter} filter
   * @param {{ limit: number, cursor?: string, order?: 'at'|'seq' }} page  `order`: `seq` (default, ingestion order, which a writer cannot influence) or `at` (event time).
   */
  list(filter, { limit, cursor, order = 'seq' }) {
    const before = cursor === undefined ? undefined : AuditService.decodeEventCursor(cursor);
    const rows = this.events.list(filter, { limit: limit + 1, before, order });
    const items = rows.slice(0, limit);
    const last = items.at(-1);
    return { items, nextCursor: rows.length > limit && last ? AuditService.eventCursor(last) : null };
  }

  /** Opaque keyset position of an event row (list and export continuation). @param {{ at: number, seq: number }} row */
  static eventCursor(row) {
    return Cursor.encode({ at: Number(row.at), seq: Number(row.seq) });
  }

  /** @param {string} raw @returns {{ at: number, seq: number }} Throws core `CursorError` (400 INVALID_CURSOR). */
  static decodeEventCursor(raw) {
    const p = Cursor.decode(raw, AuditService.#isEventPosition);
    return { at: p.at, seq: p.seq };
  }

  /** @param {Record<string, unknown>} p @returns {p is { at: number, seq: number }} */
  static #isEventPosition(p) {
    return Number.isSafeInteger(p.at) && Number(p.at) >= 0 && Number.isSafeInteger(p.seq) && Number(p.seq) >= 0;
  }

  /** @param {Record<string, unknown>} p @returns {p is { r: number }} */
  static #isHoldPosition(p) {
    return Number.isSafeInteger(p.r) && Number(p.r) > 0;
  }

  /**
   * Recompute hashes over `[fromSeq, toSeq]` in chunks. Verification needs a trusted
   * predecessor: the previous row, a purge checkpoint, or genesis. When anchors are configured
   * (`this.anchorSigner`), every anchor whose `seq` falls in range is additionally checked against
   * the hash `verify()` itself just recomputed for that seq (catches a tampered/forged anchor even
   * if the live chain around it is untouched) and its signature (catches a forged or corrupted
   * signature, or one from an unrecognised key). `exceptions` lists the rows that stand although
   * they do not hash as read: see {@link acknowledge} and `ChainException`.
   * @param {{ fromSeq?: number, toSeq?: number }} range
   */
  verify({ fromSeq, toSeq } = {}) {
    const head = this.events.head();
    const min = this.events.minSeq();
    /** @type {import('../types.js').ChainException[]} */
    const exceptions = [];
    const judge = (/** @type {EventRow & { nul?: number }} */ row) => {
      const { stands, exception } = this.#judge(row);
      if (exception) exceptions.push(exception);
      return stands;
    };
    const anchors = { checked: 0, invalid: /** @type {{ seq: number, reason: string }[]} */ ([]) };
    // A chain shorter than its latest anchor lost events from the end (a restore of an older snapshot
    // takes the anchors table with it, so a copy of the anchors kept off-host is what catches that case).
    const latest = this.events.latestAnchor();
    if (latest && latest.seq > head.seq) return { ok: false, checked: 0, fromSeq: fromSeq ?? min, toSeq: toSeq ?? head.seq, firstBroken: head.seq + 1, head, reason: `chain head is seq ${head.seq} but anchor seq ${latest.seq} exists: events were removed from the end`, anchors, exceptions };
    if (min === null) return { ok: true, checked: 0, fromSeq: null, toSeq: null, firstBroken: null, head, anchors, exceptions };
    const from = fromSeq ?? min;
    const to = toSeq ?? head.seq;
    if (to < from) throw new AuditError('RANGE_TOO_LARGE', 'toSeq must be >= fromSeq');
    if (to - from + 1 > this.options.verifyMaxRows) throw new AuditError('RANGE_TOO_LARGE', `verify at most ${this.options.verifyMaxRows} events per request`, { max: this.options.verifyMaxRows });
    const startPrev = this.events.trustedPrevHash(from);
    if (startPrev === null) return { ok: false, checked: 0, fromSeq: from, toSeq: to, firstBroken: from, head, reason: `no trusted predecessor for seq ${from}`, anchors, exceptions };
    let prev = startPrev;
    let checked = 0;
    let expectedSeq = from;
    const anchorBySeq = this.anchorSigner ? new Map(this.events.anchorsRange(from, to).map((a) => [a.seq, a])) : null;
    for (let cursor = from; cursor <= to;) {
      const rows = this.events.range(cursor, to, 1_000);
      if (rows.length === 0) break;
      for (const row of rows) {
        // A gap in seq means a row was deleted; the hash check below would also catch it, but report it precisely.
        if (row.seq !== expectedSeq) return { ok: false, checked, fromSeq: from, toSeq: to, firstBroken: expectedSeq, head, reason: `seq ${expectedSeq} is missing`, anchors, exceptions };
        expectedSeq++;
      }
      const r = HashChain.verify(rows, prev, judge);
      checked += r.checked;
      if (r.firstBroken !== null) return { ok: false, checked, fromSeq: from, toSeq: to, firstBroken: r.firstBroken, head, reason: `hash mismatch at seq ${r.firstBroken}`, anchors, exceptions };
      if (anchorBySeq) {
        for (const row of rows) {
          const a = anchorBySeq.get(row.seq);
          if (!a) continue;
          anchors.checked++;
          if (a.hash !== row.hash) { anchors.invalid.push({ seq: a.seq, reason: 'anchor hash does not match the chain at that seq' }); continue; }
          const v = /** @type {import('../crypto/anchor-signer.js').AnchorSigner} */ (this.anchorSigner).verify({ seq: a.seq, hash: a.hash, at: a.at, keyId: a.key_id, signature: a.signature });
          if (!v.ok) anchors.invalid.push({ seq: a.seq, reason: `anchor signature invalid: ${v.reason}` });
        }
      }
      prev = /** @type {string} */ (r.lastHash);
      cursor = /** @type {number} */ (r.lastSeq) + 1;
    }
    if (expectedSeq <= to) return { ok: false, checked, fromSeq: from, toSeq: to, firstBroken: expectedSeq, head, reason: `seq ${expectedSeq} is missing`, anchors, exceptions };
    if (anchors.invalid.length > 0) {
      return { ok: false, checked, fromSeq: from, toSeq: to, firstBroken: anchors.invalid[0].seq, head, reason: `seq ${anchors.invalid[0].seq}: ${anchors.invalid[0].reason}`, anchors, exceptions };
    }
    return { ok: true, checked, fromSeq: from, toSeq: to, firstBroken: null, head, anchors, exceptions };
  }

  /**
   * A row that does not hash as read, or whose text may not read back as stored. `proven`: its stored
   * bytes, or those with the one character SQLite replaced put back, give its hash, so nothing in it was
   * changed. `acknowledged`: that cannot be shown, and an administrator accepted exactly the content it
   * has now, signed with an anchor key. Nothing the database alone says makes a row stand.
   * @param {EventRow & { nul?: number }} row
   * @returns {{ stands: boolean, exception?: import('../types.js').ChainException }}
   */
  #judge(row) {
    const exact = this.events.exact(row);
    if (exact === null) return { stands: false };
    const contentHash = HashChain.hash(row.prev_hash, exact);
    if (contentHash === row.hash && !row.nul) return { stands: true };
    const text = this.#originalText(exact, contentHash);
    if (text) return { stands: true, exception: { seq: row.seq, id: row.id, kind: 'proven', text } };
    if (this.#unacknowledgeable(exact) !== null) return { stands: false };
    const ack = this.#acknowledgements(row).find((a) => a.contentHash === contentHash);
    return ack ? { stands: true, exception: ack.exception } : { stands: false };
  }

  /**
   * What the row's text was when it was hashed, in the columns a plain read gets wrong; null when nothing
   * proves it. Remembered by both hashes, because a search hashes thousands of candidates.
   * @param {EventRow} exact @param {string} contentHash
   */
  #originalText(exact, contentHash) {
    const key = `${exact.hash}:${contentHash}`;
    const known = this.#proofs.get(key);
    if (known !== undefined) return known;
    const lost = contentHash === exact.hash ? {} : LostText.search(exact);
    const text = lost && Object.fromEntries(EventStore.TEXT.filter((c) => c in lost || String(exact[c]).includes('\0')).map((c) => [c, lost[c] ?? String(exact[c])]));
    if (this.#proofs.size >= AuditService.MAX_PROOFS) this.#proofs.clear();
    this.#proofs.set(key, text);
    return text;
  }

  /** @type {Map<string, Record<string, string>|null>} */
  #proofs = new Map();

  /**
   * Why no acknowledgement can count for a row whose hash is not proven, or null when one can.
   * @param {EventRow} exact
   */
  #unacknowledgeable(exact) {
    if (exact.seq > this.events.uncheckedTextUntil()) return 'was received after text that cannot be stored was refused, so its content was changed';
    const lost = LostText.count(exact);
    if (lost === 0) return 'holds no replaced character where one can come from, so its content was changed';
    if (lost === 1) return 'holds one replaced character and no original gives its hash, so its content was changed';
    return null;
  }

  /**
   * The acknowledgements of a row that an anchor key signed for this very event.
   * @param {EventRow} row
   */
  #acknowledgements(row) {
    const signer = this.anchorSigner;
    if (!signer) return [];
    return this.events.about({ type: 'event', id: row.id }, AuditService.SELF_SOURCE, AuditService.ACKNOWLEDGE, AuditService.MAX_ACKNOWLEDGEMENTS).flatMap((a) => {
      /** @type {{ contentHash: string, reason: string, keyId: string, signature: string }} */
      let meta;
      try { meta = JSON.parse(String(a.meta)); } catch { return []; }
      const { contentHash, reason, keyId, signature } = meta ?? {};
      if (![contentHash, reason, keyId, signature, a.actor_id].every((v) => typeof v === 'string')) return [];
      const by = String(a.actor_id);
      const signed = AuditService.#acknowledgementBytes({ seq: row.seq, eventHash: row.hash, contentHash, at: a.at, by, reason });
      if (!signer.verifyBytes(signed, { keyId, signature }).ok) return [];
      return [{ contentHash, exception: AuditService.#acknowledged(row, a, by, reason) }];
    });
  }

  /** What the anchor key signs; `type` keeps it apart from an anchor. @param {{ seq: number, eventHash: string, contentHash: string, at: number, by: string, reason: string }} a */
  static #acknowledgementBytes(a) {
    return Buffer.from(Canonical.stringify({ type: AuditService.ACKNOWLEDGE, seq: a.seq, eventHash: a.eventHash, contentHash: a.contentHash, at: a.at, by: a.by, reason: a.reason }), 'utf8');
  }

  /** @param {EventRow} row @param {EventRow} ack @param {string} by @param {string} reason @returns {import('../types.js').ChainException} */
  static #acknowledged(row, ack, by, reason) {
    return { seq: row.seq, id: row.id, kind: 'acknowledged', eventId: ack.id, by, at: new Date(ack.at).toISOString(), reason };
  }

  /**
   * Recovery for an event an older version broke itself and whose original text cannot be proven: it
   * hashed several different halves of surrogate pairs, which SQLite stores as U+FFFD. The acknowledgement
   * is an event in the chain (`atc-audit.chain.acknowledge`) signed with the anchor key over the row's
   * place, its hash, the hash of what it holds now, the time, the key id and the reason; nothing stored is
   * changed. {@link verify} checks the signature and these limits every time, goes on past the row and
   * lists it under `exceptions`; any later change of the row fails again. Refused for whatever that defect
   * cannot have caused.
   * @param {{ seq: number, reason: string }} input
   * @param {string} keyId
   * @param {number} [now]
   * @returns {import('../types.js').ChainException}
   */
  acknowledge({ seq, reason }, keyId, now = Date.now()) {
    return this.events.db.transaction(() => {
      const row = this.events.bySeq(seq);
      if (!row) throw new AuditError('EVENT_NOT_FOUND', `no event has seq ${seq}`);
      const refuse = (/** @type {string} */ why) => new AuditError('NOT_ACKNOWLEDGEABLE', `seq ${seq} ${why}`, { seq });
      const next = this.events.bySeq(seq + 1);
      const linked = this.events.trustedPrevHash(seq) === row.prev_hash && (next ? next.prev_hash === row.hash : seq === this.events.head().seq);
      if (!linked) throw refuse('is not linked to the events next to it: rows were changed, moved or removed');
      const exact = this.events.exact(row);
      if (exact === null) throw refuse('holds text this service cannot have written');
      const contentHash = HashChain.hash(row.prev_hash, exact);
      if (this.#originalText(exact, contentHash)) throw refuse('is proven by its hash, there is nothing to acknowledge');
      const why = this.#unacknowledgeable(exact);
      if (why !== null) throw refuse(why);
      const signer = this.anchorSigner;
      if (!signer?.privateKey) throw refuse('needs a signed acknowledgement, and no anchor key is configured (ANCHOR_PRIVATE_KEY_PATH)');
      if (this.#acknowledgements(row).length > 0) throw refuse('was acknowledged before; an event is acknowledged once');
      const signature = signer.signBytes(AuditService.#acknowledgementBytes({ seq, eventHash: row.hash, contentHash, at: now, by: keyId, reason }));
      const ack = this.#selfEvent(AuditService.ACKNOWLEDGE, keyId, { type: 'event', id: row.id }, { seq, eventHash: row.hash, contentHash, reason, keyId: signer.keyId, signature }, now);
      this.counters.add('breaks_acknowledged');
      return AuditService.#acknowledged(row, ack, keyId, reason);
    });
  }

  /**
   * Sign and record an anchor over the current chain head. Returns `null`, writing nothing, when
   * the chain is empty (seq 0: nothing to attest to) or the head hasn't advanced since the last
   * anchor (`anchors.seq` is a `PRIMARY KEY`, so re-anchoring an unchanged head would conflict).
   * `anchors_written` moves in the same transaction as the anchor row.
   * @param {number} [now]
   * @returns {import('../types.js').AnchorRow|null}
   */
  anchor(now = Date.now()) {
    if (!this.anchorSigner) throw new Error('AuditService.anchor(): no anchorSigner configured (ANCHOR_PRIVATE_KEY_PATH)');
    const head = this.events.head();
    if (head.seq === 0) return null;
    const last = this.events.latestAnchor();
    if (last && last.seq > head.seq) throw new Error(`chain head is seq ${head.seq} but anchor seq ${last.seq} exists: events were removed from the end`);
    if (last && last.seq === head.seq) {
      if (last.hash !== head.hash) throw new Error(`anchor seq ${last.seq} does not match the chain head hash: the chain was rewritten after it was anchored`);
      this.#noteAnchored(head.seq);
      return null;
    }
    const signature = this.anchorSigner.sign({ seq: head.seq, hash: head.hash, at: now });
    const keyId = this.anchorSigner.keyId;
    const stored = this.events.db.transaction(() => {
      const r = this.events.recordAnchor({ seq: head.seq, hash: head.hash, at: now, keyId, signature });
      if (!('conflict' in r)) this.counters.add('anchors_written');
      return r;
    });
    if ('conflict' in stored) {
      // An anchor for this seq already exists (written before a restart or a restore): it is the anchor, unless it attests to another hash.
      if (stored.conflict.hash !== head.hash) throw new Error(`anchor seq ${head.seq} does not match the chain head hash: the chain was rewritten after it was anchored`);
      this.#noteAnchored(head.seq);
      return null;
    }
    this.lastAnchoredSeq = head.seq;
    return stored;
  }

  /**
   * The head is already anchored. Idle ticks see their own anchor again and count nothing; the first
   * time this process meets an anchor it did not write (after a restart or a restore) is counted.
   * @param {number} seq
   */
  #noteAnchored(seq) {
    if (this.lastAnchoredSeq !== seq) this.counters.add('anchor_already_anchored');
    this.lastAnchoredSeq = seq;
  }

  /**
   * Place a legal hold: retention never deletes events whose `at` falls in `[from, to)` (of `source`,
   * or of every source). Recorded in the chain itself as `atc-audit.hold.create`; the free-text
   * reason stays in the hold, not in the event.
   * @param {{ source?: string, from: string, to: string, reason: string }} input
   * @param {string} keyId
   * @param {number} [now]
   */
  createHold(input, keyId, now = Date.now()) {
    const holds = this.#holds();
    const from = Date.parse(input.from);
    const to = Date.parse(input.to);
    if (!(to > from)) throw new AuditError('INVALID_HOLD', '`to` must be after `from`');
    if (AuditService.UNSTORABLE.test(input.reason)) throw new AuditError('INVALID_HOLD', '`reason` contains a NUL or half a surrogate pair');
    if (holds.count() >= this.maxHolds) throw new AuditError('QUOTA_EXCEEDED', `at most ${this.maxHolds} legal holds`, { max: this.maxHolds });
    /** @type {import('../types.js').HoldRow} */
    const row = { id: Ids.create('hld', now), source: input.source ?? null, from_at: from, to_at: to, reason: input.reason, created_by: keyId, created_at: now };
    this.events.db.transaction(() => {
      holds.insert(row);
      this.#selfEvent('atc-audit.hold.create', keyId, { type: 'hold', id: row.id }, AuditService.#holdMeta(row), now);
      this.counters.add('holds_created');
    });
    return row;
  }

  /**
   * @param {{ limit: number, cursor?: string }} page
   */
  listHolds({ limit, cursor }) {
    const holds = this.#holds();
    const beforeRid = cursor === undefined ? undefined : Cursor.decode(cursor, AuditService.#isHoldPosition).r;
    const rows = holds.list({ limit: limit + 1, beforeRid });
    const items = rows.slice(0, limit);
    const last = items.at(-1);
    return { items, nextCursor: rows.length > limit && last ? Cursor.encode({ r: last.rid }) : null };
  }

  /**
   * Release a hold; recorded in the chain as `atc-audit.hold.delete`.
   * @param {string} id
   * @param {string} keyId
   * @param {number} [now]
   */
  deleteHold(id, keyId, now = Date.now()) {
    const holds = this.#holds();
    const row = holds.byId(id);
    if (!row) throw new AuditError('HOLD_NOT_FOUND', 'hold not found');
    this.events.db.transaction(() => {
      holds.delete(id);
      this.#selfEvent('atc-audit.hold.delete', keyId, { type: 'hold', id: row.id }, AuditService.#holdMeta(row), now);
      this.counters.add('holds_deleted');
    });
    return row;
  }

  #holds() {
    if (!this.holds) throw new Error('AuditService: no hold store configured');
    return this.holds;
  }

  /**
   * What a hold's event says about it: its range, never the free-text reason.
   * @param {import('../types.js').HoldRow} hold
   */
  static #holdMeta(hold) {
    return { holdSource: hold.source, from: new Date(hold.from_at).toISOString(), to: new Date(hold.to_at).toISOString() };
  }

  /**
   * An event this service records about its own operator actions, source `atc-audit`.
   * @param {string} action
   * @param {string} keyId
   * @param {Party} target
   * @param {Record<string, unknown>} meta
   * @param {number} now
   */
  #selfEvent(action, keyId, target, meta, now) {
    const [{ row }] = this.events.append([{
      id: Ids.create('evt', now), clientId: null, source: AuditService.SELF_SOURCE, action, outcome: 'success',
      actor: { type: 'key', id: keyId }, target,
      ip: null, userAgent: null, requestId: null, meta: Canonical.stringify(meta), at: now, receivedAt: now,
    }]);
    return row;
  }

  /**
   * @param {number} hours
   * @param {number} [now]
   */
  stats(hours, now = Date.now()) {
    const since = now - hours * 3_600_000;
    const out = { windowHours: hours, since, total: this.events.count({ from: since }), ...this.events.stats(since) };
    if (!this.retention) return out;
    const holds = this.holds?.all() ?? [];
    return {
      ...out,
      retention: { days: this.retention.days, bySource: this.retention.bySource, holds: holds.length, ...this.events.retentionStats(this.retention, holds, now) },
    };
  }

  /**
   * Retention run: delete what every rule lets go of (see `EventStore.purge`); `retention_deleted`
   * moves in the same transaction as the delete.
   * @param {number} [now]
   */
  purge(now = Date.now()) {
    const retention = this.retention;
    if (!retention) throw new Error('AuditService: no retention policy configured');
    return this.events.db.transaction(() => {
      const r = this.events.purge(retention, this.holds?.all() ?? [], now);
      this.counters.add('retention_deleted', r.deleted);
      return r;
    });
  }
}
