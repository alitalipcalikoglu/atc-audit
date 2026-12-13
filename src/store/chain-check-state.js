/** @typedef {import('../db.js').Database} Database */

/** Where the scheduled chain self-check stopped: the last verified seq and its hash, one row. */
export class ChainCheckState {
  /** @param {Database} db */
  constructor(db) {
    this.stmt = {
      get: db.prepare(`SELECT seq, hash, checked_at FROM chain_check WHERE id = 1`),
      put: db.prepare(`INSERT INTO chain_check (id, seq, hash, checked_at) VALUES (1, ?, ?, ?)
        ON CONFLICT (id) DO UPDATE SET seq = excluded.seq, hash = excluded.hash, checked_at = excluded.checked_at`),
    };
  }

  /** @returns {{ seq: number, hash: string, checkedAt: number }|null} */
  get() {
    const r = /** @type {{ seq: number, hash: string, checked_at: number }|undefined} */ (this.stmt.get.get());
    return r ? { seq: Number(r.seq), hash: r.hash, checkedAt: Number(r.checked_at) } : null;
  }

  /** @param {number} seq @param {string} hash @param {number} at */
  put(seq, hash, at) {
    this.stmt.put.run(seq, hash, at);
  }
}
