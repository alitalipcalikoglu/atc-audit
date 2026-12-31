/**
 * Monotonic counters behind the `/metrics` `*_total` lines, kept in the `settings` table (one row
 * per counter, key `counter.<name>`) so they survive restarts. {@link add} joins the caller's
 * transaction when one is open, so a counter moves together with the row it counts (an anchor, a
 * hold, a retention purge) or not at all.
 */
export class Counters {
  /** Every counter this service keeps; `/metrics` prints each one, 0 before its first increment. */
  static NAMES = Object.freeze([
    'chain_check_failures',
    'anchors_written',
    'anchor_already_anchored',
    'anchor_exports',
    'anchor_export_failures',
    'holds_created',
    'holds_deleted',
    'retention_deleted',
    'breaks_acknowledged',
    'events_publish_published',
    'events_publish_sent',
    'events_publish_dropped',
    'events_publish_failed',
  ]);

  static PREFIX = 'counter.';

  #add;
  #get;

  /** @param {import('../db.js').Database} db */
  constructor(db) {
    this.#add = db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?)
      ON CONFLICT (key) DO UPDATE SET value = CAST(CAST(settings.value AS INTEGER) + CAST(excluded.value AS INTEGER) AS TEXT)`);
    this.#get = db.prepare('SELECT CAST(value AS INTEGER) AS n FROM settings WHERE key = ?');
  }

  /** @param {string} name */
  static #check(name) {
    if (!Counters.NAMES.includes(name)) throw new Error(`Counters: unknown counter ${name}`);
  }

  /**
   * @param {string} name  One of {@link NAMES}.
   * @param {number} [n]  Non-negative integer; 0 is a no-op.
   */
  add(name, n = 1) {
    Counters.#check(name);
    if (!Number.isInteger(n) || n < 0) throw new Error(`Counters: ${name} cannot move by ${n}`);
    if (n === 0) return;
    this.#add.run(Counters.PREFIX + name, String(n));
  }

  /** @param {string} name @returns {number} */
  get(name) {
    Counters.#check(name);
    const row = /** @type {{ n: number }|undefined} */ (this.#get.get(Counters.PREFIX + name));
    return row ? Number(row.n) : 0;
  }
}
