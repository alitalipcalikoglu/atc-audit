/** @typedef {import('../db.js').Database} Database */

/**
 * Where the scheduled chain self-check stands, one row: the last verified seq and its hash, how far the
 * current pass over older events got, and when the last complete pass ended.
 */
export class ChainCheckState {
  /** @param {Database} db */
  constructor(db) {
    this.stmt = {
      get: db.prepare(`SELECT seq, hash, checked_at, full_seq, full_at FROM chain_check WHERE id = 1`),
      put: db.prepare(`INSERT INTO chain_check (id, seq, hash, checked_at) VALUES (1, ?, ?, ?)
        ON CONFLICT (id) DO UPDATE SET seq = excluded.seq, hash = excluded.hash, checked_at = excluded.checked_at`),
      fullProgress: db.prepare(`UPDATE chain_check SET full_seq = ? WHERE id = 1`),
      fullDone: db.prepare(`UPDATE chain_check SET full_seq = 0, full_at = ? WHERE id = 1`),
    };
  }

  /** @returns {{ seq: number, hash: string, checkedAt: number, fullSeq: number, fullAt: number|null }|null} */
  get() {
    const r = /** @type {{ seq: number, hash: string, checked_at: number, full_seq: number, full_at: number|null }|undefined} */ (this.stmt.get.get());
    return r ? { seq: Number(r.seq), hash: r.hash, checkedAt: Number(r.checked_at), fullSeq: Number(r.full_seq), fullAt: r.full_at === null ? null : Number(r.full_at) } : null;
  }

  /** @param {number} seq @param {string} hash @param {number} at */
  put(seq, hash, at) {
    this.stmt.put.run(seq, hash, at);
  }

  /** The pass over older events reached `seq`. @param {number} seq */
  fullProgress(seq) {
    this.stmt.fullProgress.run(seq);
  }

  /** Every stored event has been verified since the pass began. @param {number} at */
  fullDone(at) {
    this.stmt.fullDone.run(at);
  }
}
