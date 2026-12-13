/**
 * Periodic retention job: removes events that outlived their retention (global or per source) and
 * are under no legal hold, leaving a chain checkpoint. Runs once at start and then hourly.
 */
export class Maintenance {
  static INTERVAL_MS = 3_600_000;

  /**
   * @param {object} deps
   * @param {{ purge: (now: number) => { deleted: number, checkpointSeq: number|null } }} deps.service  The audit service (retention policy and holds).
   * @param {import('./types.js').Logger} deps.log
   */
  constructor({ service, log }) {
    this.service = service;
    this.log = log;
    /** @type {NodeJS.Timeout|null} */
    this.timer = null;
  }

  start() {
    if (this.timer) return;
    this.run();
    this.timer = setInterval(() => this.run(), Maintenance.INTERVAL_MS);
    this.timer.unref();
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /** @param {number} [now] */
  run(now = Date.now()) {
    try {
      const result = this.service.purge(now);
      if (result.deleted) this.log.info(result, 'retention purge removed events');
      return result;
    } catch (err) {
      this.log.error({ err }, 'maintenance failed');
      return null;
    }
  }
}
