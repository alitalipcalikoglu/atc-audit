import { createHash } from 'node:crypto';
import { HashChain } from './chain.js';

/** @typedef {import('./types.js').EventRow} EventRow */

/**
 * Finds the text an older version hashed but could not store. SQLite keeps U+FFFD in the place of half a
 * surrogate pair, so only the replaced characters are unknown, and the event's own hash tells when the
 * right ones are back: a match proves that nothing else in the event was changed.
 */
export class LostText {
  static REPLACED = '\uFFFD';
  /**
   * The columns that version accepted any text for, in the order the hashed form has them; every other
   * one was always held to a pattern or is escaped JSON. @type {readonly (keyof EventRow)[]}
   */
  static COLUMNS = Object.freeze(['actor_id', 'actor_name', 'request_id', 'target_id', 'target_name', 'user_agent']);
  /** Most replaced characters searched for; one search hashes at most (this + 1) x 2 048 candidates. */
  static MAX_SEARCHED = 8;

  /** Replaced characters in the columns the defect reaches. @param {EventRow} row */
  static count(row) {
    return LostText.COLUMNS.reduce((n, c) => n + String(row[c] ?? '').split(LostText.REPLACED).length - 1, 0);
  }

  /**
   * One replaced character is searched for exhaustively. With several, one of them may be lost and the
   * others genuine U+FFFD, or all may be the same lost one; other mixtures are not tried.
   * @param {EventRow} row  Decoded from its stored bytes.
   * @returns {Partial<Record<keyof EventRow, string>>|null} The affected columns as they were hashed; null when no candidate gives the hash.
   */
  static search(row) {
    const n = LostText.count(row);
    if (n === 0 || n > LostText.MAX_SEARCHED) return null;
    // A character the event does not contain marks the places in the hashed form.
    const plain = HashChain.payload(row);
    let mark = '\uE000';
    while (plain.includes(mark)) mark = String.fromCharCode(mark.charCodeAt(0) + 1);
    const parts = HashChain.payload(/** @type {EventRow} */ ({ ...row, ...LostText.#original(row, () => mark) })).split(mark);
    const start = createHash('sha256').update(row.prev_hash).update('\n').update(parts[0]);
    /** @type {((i: number) => boolean)[]} Which places hold the lost character. */
    const shapes = Array.from({ length: n }, (_, at) => (/** @type {number} */ i) => i === at);
    if (n > 1) shapes.push(() => true);
    for (const lost of shapes) {
      for (let unit = 0xd800; unit <= 0xdfff; unit++) {
        const half = String.fromCharCode(unit);
        const escaped = JSON.stringify(half).slice(1, -1);
        let rest = '';
        for (let i = 0; i < n; i++) rest += (lost(i) ? escaped : LostText.REPLACED) + parts[i + 1];
        if (start.copy().update(rest).digest('hex') !== row.hash) continue;
        return LostText.#original(row, (i) => (lost(i) ? half : LostText.REPLACED));
      }
    }
    return null;
  }

  /** The columns that hold a replaced character, each one filled in by its number. @param {EventRow} row @param {(i: number) => string} at */
  static #original(row, at) {
    let i = 0;
    /** @type {Partial<Record<keyof EventRow, string>>} */
    const out = {};
    for (const c of LostText.COLUMNS) {
      const text = row[c];
      if (typeof text === 'string' && text.includes(LostText.REPLACED)) out[c] = text.replaceAll(LostText.REPLACED, () => at(i++));
    }
    return out;
  }
}
