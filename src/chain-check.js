/** @typedef {{ ok: boolean, at: number, seq: number|null, reason?: string }} CheckResult */

/**
 * Scheduled chain self-check. Every `CHAIN_CHECK_HOURS` it runs `verify()` over the events appended
 * since the last successful check and confirms the last verified row still carries the hash it had.
 * Once per `CHAIN_FULL_CHECK_DAYS` the run goes on over everything verified before, so an event
 * changed after its first check is found too; that pass keeps its place across restarts. Both go
 * chunk by chunk, yielding in between. A failure turns `/ready` into `degraded`, counts
 * `audit_chain_check_failures_total` (persisted, see `Counters`) and posts one signed alert per failure
 * episode when `ALERT_WEBHOOK_URL` is set, repeated until the receiver has accepted it.
 */
export class ChainCheck {
  /** Most rows hashed without yielding to the event loop. */
  static CHUNK_ROWS = 2_000;
  /** Waits before an undelivered alert is posted again; the last one repeats. */
  static ALERT_RETRY_MS = Object.freeze([60_000, 300_000, 900_000, 3_600_000]);

  /**
   * @param {object} deps
   * @param {import('./domain/audit-service.js').AuditService} deps.service
   * @param {import('./store/chain-check-state.js').ChainCheckState} deps.state
   * @param {import('./alert-webhook.js').AlertWebhook|null} [deps.alert]
   * @param {import('./types.js').Logger} deps.log
   * @param {{ intervalMs: number, chunkRows: number, fullMs: number }} deps.options  `fullMs`: longest age of the last complete pass; 0 = no such pass.
   */
  constructor({ service, state, alert = null, log, options }) {
    this.service = service;
    this.state = state;
    this.alert = alert;
    this.log = log;
    this.options = options;
    /** @type {NodeJS.Timeout|null} */
    this.timer = null;
    /** @type {CheckResult|null} Result of the last check; null before the first. */
    this.status = null;
    /** @type {Promise<unknown>|null} */
    this.running = null;
    this.stopping = false;
    /** @type {CheckResult|null} The failure whose alert has not been accepted yet. */
    this.owed = null;
    /** @type {Promise<void>|null} The alert being posted. */
    this.posting = null;
    /** @type {NodeJS.Timeout|null} */
    this.retryTimer = null;
    this.retries = 0;
  }

  start() {
    if (this.timer) return;
    this.stopping = false;
    this.trigger();
    this.timer = setInterval(() => this.trigger(), this.options.intervalMs);
    this.timer.unref();
  }

  /** Stop the timers and wait for a check in progress (it ends at its next chunk; an alert in flight ends within its timeout). */
  async stop() {
    this.stopping = true;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    this.#cancelRetry();
    await this.running;
    await this.posting;
  }

  /** Start a run unless one is in progress. */
  trigger() {
    if (this.running) return this.running;
    this.running = this.run().finally(() => { this.running = null; });
    return this.running;
  }

  /** Check again now, after a run in progress. */
  async recheck() {
    while (this.running) await this.running;
    if (!this.stopping) await this.trigger();
  }

  /** @returns {boolean} whether `/ready` should report `degraded` */
  get degraded() {
    return this.status !== null && !this.status.ok;
  }

  /** End of the last pass over every stored event, epoch ms; null = none yet. */
  get fullAt() {
    return this.state.get()?.fullAt ?? null;
  }

  /**
   * @param {number} [now]
   * @returns {Promise<CheckResult|null>} null when stopped mid-run.
   */
  async run(now = Date.now()) {
    try {
      const result = await this.#check(now);
      if (result === null) return null;
      this.#record(result);
      if (this.owed) await this.#deliver();
      return result;
    } catch (err) {
      this.log.error({ err }, 'chain self-check failed to run');
      return null;
    }
  }

  /** @param {number} now @returns {Promise<CheckResult|null>} */
  async #check(now) {
    const events = this.service.events;
    const head = events.head();
    const last = this.state.get();
    const fail = (/** @type {number} */ seq, /** @type {string} */ reason) => ({ ok: false, at: now, seq, reason });
    if (last && last.seq > head.seq) return fail(head.seq + 1, `chain head is seq ${head.seq} but seq ${last.seq} was verified before: events were removed from the end`);
    if (last) {
      const row = events.bySeq(last.seq);
      if (row && row.hash !== last.hash) return fail(last.seq, `seq ${last.seq} no longer has the hash it was verified with: the chain was rewritten`);
    }
    if (events.minSeq() === null) {
      // Nothing stored (or everything purged): verify() still checks the head against the latest anchor.
      const r = this.service.verify({});
      if (!r.ok) return fail(r.firstBroken ?? head.seq + 1, r.reason ?? 'verification failed');
    } else {
      // Nothing new since the last check: re-verify the head row alone, which also runs the anchor-truncation check.
      const broken = await this.#walk(Math.min(last ? last.seq + 1 : 1, head.seq), head.seq);
      if (broken !== null) return broken === 'stopped' ? null : fail(broken.seq, broken.reason);
    }
    if (head.seq === 0) return { ok: true, at: now, seq: 0 };
    this.state.put(head.seq, head.hash, now);
    if (!last) this.state.fullDone(now); // the first check read everything there is
    else if (this.options.fullMs > 0 && (last.fullAt === null || now - last.fullAt >= this.options.fullMs)) {
      const broken = await this.#walk(last.fullSeq + 1, head.seq, (seq) => this.state.fullProgress(seq));
      if (broken !== null) return broken === 'stopped' ? null : fail(broken.seq, broken.reason);
      this.state.fullDone(now);
    }
    return { ok: true, at: now, seq: head.seq };
  }

  /**
   * Verify `from..to` in chunks. Rows that retention removes meanwhile are skipped: the chain then
   * starts at the checkpoint the purge left.
   * @param {number} from @param {number} to @param {(seq: number) => void} [onProgress]
   * @returns {Promise<{ seq: number, reason: string }|'stopped'|null>} null when everything verified.
   */
  async #walk(from, to, onProgress) {
    const step = Math.min(this.options.chunkRows, ChainCheck.CHUNK_ROWS);
    for (let next = from; ;) {
      if (this.stopping) return 'stopped';
      const min = this.service.events.minSeq();
      if (min === null || min > to) return null;
      next = Math.max(next, min);
      const end = Math.min(to, next + step - 1);
      const r = this.service.verify({ fromSeq: next, toSeq: end });
      if (!r.ok) return { seq: r.firstBroken ?? next, reason: r.reason ?? 'verification failed' };
      onProgress?.(end);
      if (end >= to) return null;
      next = end + 1;
      await new Promise((resolve) => setImmediate(resolve));
    }
  }

  /** @param {CheckResult} result */
  #record(result) {
    const wasOk = this.status?.ok !== false;
    this.status = result;
    if (result.ok) {
      if (!wasOk) this.log.info({ seq: result.seq }, 'chain self-check passes again');
      this.owed = null; // the episode is over; an alert nobody took would now be wrong
      this.#cancelRetry();
      return;
    }
    this.service.counters.add('chain_check_failures');
    this.log.error({ seq: result.seq, reason: result.reason }, 'chain self-check failed');
    if (this.alert && (wasOk || this.owed)) this.owed = result;
  }

  /** Post the owed alert; it stays owed, with another attempt scheduled, until the receiver accepts it. */
  #deliver() {
    this.posting ??= this.#post().finally(() => { this.posting = null; });
    return this.posting;
  }

  async #post() {
    const result = this.owed;
    if (!this.alert || !result) return;
    this.#cancelRetry(false);
    try {
      await this.alert.post({ type: 'audit.chain_check_failed', service: 'atc-audit', at: new Date(result.at).toISOString(), seq: result.seq, reason: result.reason });
      this.owed = null;
      this.retries = 0;
    } catch (err) {
      if (this.stopping || !this.owed) return;
      const retryInMs = ChainCheck.ALERT_RETRY_MS[Math.min(this.retries, ChainCheck.ALERT_RETRY_MS.length - 1)];
      this.retries += 1;
      this.log.warn({ err, retryInMs }, 'chain self-check alert could not be delivered');
      this.retryTimer = setTimeout(() => { this.#deliver(); }, retryInMs);
      this.retryTimer.unref();
    }
  }

  #cancelRetry(reset = true) {
    if (this.retryTimer) clearTimeout(this.retryTimer);
    this.retryTimer = null;
    if (reset) this.retries = 0;
  }
}
