/** @typedef {import('../db.js').Database} Database */
/** @typedef {import('../types.js').HoldRow} HoldRow */

/** Legal holds: event-time ranges, optionally of one source, that retention never deletes. */
export class HoldStore {
  static COLUMNS = 'id, source, from_at, to_at, reason, created_by, created_at';

  /** @param {Database} db */
  constructor(db) {
    this.db = db;
    const C = HoldStore.COLUMNS;
    this.stmt = {
      insert: db.prepare(`INSERT INTO holds (${C}) VALUES (?, ?, ?, ?, ?, ?, ?)`),
      byId: db.prepare(`SELECT ${C} FROM holds WHERE id = ?`),
      delete: db.prepare(`DELETE FROM holds WHERE id = ?`),
      all: db.prepare(`SELECT ${C} FROM holds ORDER BY rowid DESC`),
      count: db.prepare(`SELECT COUNT(*) AS n FROM holds`),
      first: db.prepare(`SELECT rowid AS rid, ${C} FROM holds ORDER BY rowid DESC LIMIT ?`),
      after: db.prepare(`SELECT rowid AS rid, ${C} FROM holds WHERE rowid < ? ORDER BY rowid DESC LIMIT ?`),
    };
  }

  /** @param {HoldRow} h */
  insert(h) {
    this.stmt.insert.run(h.id, h.source, h.from_at, h.to_at, h.reason, h.created_by, h.created_at);
    return h;
  }

  /** @param {string} id */
  byId(id) {
    return /** @type {HoldRow|undefined} */ (this.stmt.byId.get(id));
  }

  /** @param {string} id @returns {boolean} whether a hold was removed */
  delete(id) {
    return Number(this.stmt.delete.run(id).changes) > 0;
  }

  /** Every hold, newest first; few by construction (`Config.MAX_HOLDS`). @returns {HoldRow[]} */
  all() {
    return /** @type {HoldRow[]} */ (this.stmt.all.all());
  }

  count() {
    return Number(/** @type {{ n: number }} */ (this.stmt.count.get()).n);
  }

  /**
   * Newest first, keyset on the insertion order (`rid`, SQLite's rowid).
   * @param {{ limit: number, beforeRid?: number }} page
   * @returns {(HoldRow & { rid: number })[]}
   */
  list({ limit, beforeRid }) {
    return /** @type {(HoldRow & { rid: number })[]} */ (beforeRid === undefined ? this.stmt.first.all(limit) : this.stmt.after.all(beforeRid, limit));
  }
}
