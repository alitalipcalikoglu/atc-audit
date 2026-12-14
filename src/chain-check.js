/**
 * Scheduled chain self-check: every `CHAIN_CHECK_HOURS` it runs `verify()` over the events appended
 * since the last successful check, chunk by chunk (`VERIFY_MAX_ROWS` each, yielding between chunks),
 * and confirms the last verified row still carries the hash it had. A failure turns `/ready` into
 * `degraded`, counts `audit_chain_check_failures_total` (persisted, see `Counters`) and posts one signed alert per failure
 * episode when `ALERT_WEBHOOK_URL` is set. The position survives restarts (`chain_check` table).
 */
export class ChainCheck {
  /**
   * @param {object} deps
   * @param {import('./domain/audit-service.js').AuditService} deps.service
   * @param {import('./store/chain-check-state.js').ChainCheckState} deps.state
   * @param {import('./alert-webhook.js').AlertWebhook|null} [deps.alert]
   * @param {import('./types.js').Logger} deps.log
   * @param {{ intervalMs: number, chunkRows: number }} deps.options
   */
  constructor({ service, state, alert = null, log, options }) {
    this.service = service;
    this.state = state;
    this.alert = alert;
    this.log = log;
    this.options = options;
    /** @type {NodeJS.Timeout|null} */
    this.timer = null;
    /** Failed checks since start. */
    /** @type {{ ok: boolean, at: number, seq: number|null, reason?: string }|null} Result of the last check; null before the first. */
    this.status = null;
    /** @type {Promise<unknown>|null} */
    this.running = null;
    this.stopping = false;
    /** Whether the current failure episode still owes its alert. */
    this.notify = false;
  }

  start() {
    if (this.timer) return;
    this.stopping = false;
    this.trigger();
    this.timer = setInterval(() => this.trigger(), this.options.intervalMs);
    this.timer.unref();
  }

  /** Stop the timer and wait for a check in progress (it ends at its next chunk; an alert in flight ends within its timeout). */
  async stop() {
    this.stopping = true;
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await this.running;
  }

  /** Start a run unless one is in progress. */
  trigger() {
    if (this.running) return this.running;
    this.running = this.run().finally(() => { this.running = null; });
    return this.running;
  }

  /** @returns {boolean} whether `/ready` should report `degraded` */
  get degraded() {
    return this.status !== null && !this.status.ok;
  }

  /**
   * @param {number} [now]
   * @returns {Promise<{ ok: boolean, at: number, seq: number|null, reason?: string }|null>} null when stopped mid-run.
   */
  async run(now = Date.now()) {
    try {
      const result = await this.#check(now);
      if (result === null) return null;
      this.#record(result);
      if (!result.ok) await this.#alert(result);
      return result;
    } catch (err) {
      this.log.error({ err }, 'chain self-check failed to run');
      return null;
    }
  }

  /** @param {number} now */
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
    const min = events.minSeq();
    if (min === null) {
      // Nothing stored (or everything purged): verify() still checks the head against the latest anchor.
      const r = this.service.verify({});
      if (!r.ok) return fail(r.firstBroken ?? head.seq + 1, r.reason ?? 'verification failed');
    } else {
      // Nothing new since the last check: re-verify the head row alone, which also runs the anchor-truncation check.
      let from = Math.max(last ? last.seq + 1 : min, min);
      if (from > head.seq) from = head.seq;
      while (from <= head.seq) {
        if (this.stopping) return null;
        const to = Math.min(head.seq, from + this.options.chunkRows - 1);
        const r = this.service.verify({ fromSeq: from, toSeq: to });
        if (!r.ok) return fail(r.firstBroken ?? from, r.reason ?? 'verification failed');
        from = to + 1;
        if (from <= head.seq) await new Promise((resolve) => setImmediate(resolve));
      }
    }
    if (head.seq > 0) this.state.put(head.seq, head.hash, now);
    return { ok: true, at: now, seq: head.seq };
  }

  /** @param {{ ok: boolean, at: number, seq: number|null, reason?: string }} result */
  #record(result) {
    const wasOk = this.status?.ok !== false;
    this.status = result;
    if (result.ok) {
      if (!wasOk) this.log.info({ seq: result.seq }, 'chain self-check passes again');
      return;
    }
    this.service.counters.add('chain_check_failures');
    this.log.error({ seq: result.seq, reason: result.reason }, 'chain self-check failed');
    this.notify = wasOk;
  }

  /** @param {{ ok: boolean, at: number, seq: number|null, reason?: string }} result */
  async #alert(result) {
    if (!this.alert || !this.notify) return;
    this.notify = false;
    try {
      await this.alert.post({ type: 'audit.chain_check_failed', service: 'atc-audit', at: new Date(result.at).toISOString(), seq: result.seq, reason: result.reason });
    } catch (err) {
      this.log.warn({ err }, 'chain self-check alert could not be delivered');
    }
  }
}
