/**
 * Retention rules: the global `RETENTION_DAYS` and per-source overrides from
 * `RETENTION_DAYS_BY_SOURCE`. Pure; the store turns the cutoffs into SQL.
 */
export class RetentionPolicy {
  static DAY_MS = 86_400_000;

  /**
   * @param {number} days  Global retention.
   * @param {Record<string, number>} [bySource]  Overrides, longer or shorter than `days`.
   */
  constructor(days, bySource = {}) {
    this.days = days;
    this.bySource = Object.freeze({ ...bySource });
    Object.freeze(this);
  }

  /** Sources with their own retention. */
  get overridden() {
    return Object.keys(this.bySource);
  }

  /**
   * Receipt-time cutoffs at `now`: rows received before `global` (or before their source's own
   * cutoff) have outlived their retention.
   * @param {number} now
   * @returns {{ global: number, sources: { source: string, days: number, cutoff: number }[] }}
   */
  cutoffs(now) {
    return {
      global: now - this.days * RetentionPolicy.DAY_MS,
      sources: Object.entries(this.bySource).map(([source, days]) => ({ source, days, cutoff: now - days * RetentionPolicy.DAY_MS })),
    };
  }
}
