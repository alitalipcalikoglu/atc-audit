import { ApiKeyAuth as CoreApiKeyAuth } from '@atc-web/atc-service-core/auth';
import { EventPublisher } from './events/event-publisher.js';
import { ConfigError, EnvReader, parseApiKeys, parseTarget } from '@atc-web/atc-service-core/config';
import { NetGuard } from '@atc-web/atc-service-core/http';

/** @typedef {import('./types.js').ApiKey} ApiKey */
/** @typedef {import('./types.js').KeyRole} KeyRole */

export { ConfigError };

/** Validated service configuration. Build with {@link Config.fromEnv}. */
export class Config {
  static MIN_SECRET_LENGTH = 32;
  /** Source of the events this service records about itself; no caller key may carry it. */
  static SELF_SOURCE = 'atc-audit';
  static DEFAULT_REDACT_KEYS = ['password', 'passwd', 'secret', 'token', 'accesstoken', 'refreshtoken', 'authorization', 'cookie', 'apikey', 'privatekey', 'otp', 'totp', 'cardnumber', 'pan', 'cvv', 'iban', 'ssn'];

  /** @param {import('./types.js').ConfigValues} v */
  constructor(v) {
    this.port = v.port;
    this.host = v.host;
    this.logLevel = v.logLevel;
    this.trustProxy = v.trustProxy;
    this.tls = v.tls;
    this.bodyLimit = v.bodyLimit;
    this.dbPath = v.dbPath;
    this.dbBackupDir = v.dbBackupDir;
    this.apiKeys = v.apiKeys;
    this.rateLimitMax = v.rateLimitMax;
    this.retentionDays = v.retentionDays;
    this.deniedSpike = v.deniedSpike;
    this.webhookOut = v.webhookOut;
    this.maxBatch = v.maxBatch;
    this.metaMaxBytes = v.metaMaxBytes;
    this.redactKeys = v.redactKeys;
    this.clockSkewSec = v.clockSkewSec;
    this.atSkewPastMs = v.atSkewPastMs;
    this.retentionDaysBySource = v.retentionDaysBySource;
    this.chainCheckHours = v.chainCheckHours;
    this.alertWebhook = v.alertWebhook;
    this.anchorExportDir = v.anchorExportDir;
    this.exportMaxRows = v.exportMaxRows;
    this.verifyMaxRows = v.verifyMaxRows;
    this.anchorPrivateKeyPath = v.anchorPrivateKeyPath;
    this.anchorPreviousPublicKeyPath = v.anchorPreviousPublicKeyPath;
    this.anchorIntervalMin = v.anchorIntervalMin;
    this.anchorWebhookUrl = v.anchorWebhookUrl;
    this.anchorWebhookTimeoutMs = v.anchorWebhookTimeoutMs;
    this.outboundTarget = v.outboundTarget;
    Object.freeze(this);
  }

  /** Bound on the in-flight requests `app.close()` waits for; an export still streaming past it is cut and resumed by the client with its cursor. */
  static EXPORT_DRAIN_MS = 10_000;
  /** Room for the close calls (server, database) after the drains. */
  static SHUTDOWN_MARGIN_MS = 5_000;
  /** How long the event publisher may keep delivering at shutdown when no webhook-out target sets its own timeout. */
  static PUBLISHER_CLOSE_MS = 5_000;
  /** Default lower bound on a client `at`: seven days before receipt. */
  static AT_SKEW_PAST_MS = 7 * 86_400_000;
  /** Most active legal holds; one more is `429 QUOTA_EXCEEDED`. Each hold is one index range scan per retention run. */
  static MAX_HOLDS = 100;

  /** Bound on the chain self-check at shutdown: the alert it may be posting (`ALERT_WEBHOOK_TIMEOUT_MS`), 0 without a webhook. */
  get chainCheckCloseMs() { return this.alertWebhook?.timeoutMs ?? 0; }

  /** Bound on the event publisher's drain at shutdown: one delivery timeout. */
  get publisherCloseMs() { return this.webhookOut?.timeoutMs ?? Config.PUBLISHER_CLOSE_MS; }

  /**
   * Force-exit budget of a graceful shutdown: the request drain, the anchor webhook a tick may be
   * posting (`ANCHOR_WEBHOOK_TIMEOUT_MS`), the chain self-check's alert (`ALERT_WEBHOOK_TIMEOUT_MS`, 0
   * without `ALERT_WEBHOOK_URL`), the event publisher's drain and a margin for the close calls.
   * This service is the audit sink itself and forwards nothing, so there is no audit drain budget here.
   * PM2's `kill_timeout` in `ecosystem.config.cjs` must exceed it.
   */
  get forceExitMs() { return Config.EXPORT_DRAIN_MS + this.anchorWebhookTimeoutMs + this.chainCheckCloseMs + this.publisherCloseMs + Config.SHUTDOWN_MARGIN_MS; }

  /**
   * @param {NodeJS.ProcessEnv} [env]
   * @returns {Config}
   */
  static fromEnv(env = process.env) {
    const r = new EnvReader(env);

    const certPath = r.optional('TLS_CERT_PATH');
    const keyPath = r.optional('TLS_KEY_PATH');
    if (Boolean(certPath) !== Boolean(keyPath)) throw new ConfigError('TLS_CERT_PATH and TLS_KEY_PATH must be set together');

    const anchorWebhookUrl = r.url('ANCHOR_WEBHOOK_URL') || null; // https only, http with ALLOW_INSECURE_URLS=true (a local install)
    const anchorPrivateKeyPath = r.optional('ANCHOR_PRIVATE_KEY_PATH') || null;
    if (anchorWebhookUrl && !anchorPrivateKeyPath) throw new ConfigError('ANCHOR_WEBHOOK_URL requires ANCHOR_PRIVATE_KEY_PATH — there is nothing to push without anchors being enabled');
    const anchorExportDir = r.optional('ANCHOR_EXPORT_DIR') || null;
    if (anchorExportDir && !anchorPrivateKeyPath) throw new ConfigError('ANCHOR_EXPORT_DIR requires ANCHOR_PRIVATE_KEY_PATH — there are no anchors to export without it');
    const outboundTarget = parseTarget(r);
    const retentionDays = r.integer('RETENTION_DAYS', 365, { min: 1 });

    return new Config({
      port: r.port('PORT', 3005),
      host: r.optional('HOST') || '0.0.0.0',
      logLevel: r.optional('LOG_LEVEL') || 'info',
      trustProxy: r.boolean('TRUST_PROXY', false),
      tls: certPath ? { certPath, keyPath } : null,
      bodyLimit: r.integer('BODY_LIMIT', 1_048_576, { min: 4_096, max: 16_777_216 }),
      dbPath: r.optional('DB_PATH') || './data/audit.db',
      dbBackupDir: r.optional('DB_BACKUP_DIR') || undefined,
      apiKeys: Config.#parseApiKeys(r.required('AUDIT_API_KEYS')),
      rateLimitMax: r.integer('RATE_LIMIT_MAX', 1_200, { min: 1 }),
      retentionDays,
      retentionDaysBySource: Config.#parseRetentionBySource(r.optional('RETENTION_DAYS_BY_SOURCE')),
      deniedSpike: { threshold: r.integer('DENIED_SPIKE_THRESHOLD', 20, { min: 0, max: 1_000_000 }), windowMs: r.integer('DENIED_SPIKE_WINDOW_SEC', 60, { min: 5, max: 86_400 }) * 1000 },
      webhookOut: EventPublisher.parseEnv(r, ConfigError),
      maxBatch: r.integer('MAX_BATCH', 500, { min: 1, max: 5_000 }),
      metaMaxBytes: r.integer('META_MAX_BYTES', 8_192, { min: 256, max: 1_048_576 }),
      redactKeys: Config.#parseRedactKeys(r.optional('REDACT_KEYS')),
      clockSkewSec: r.integer('CLOCK_SKEW_SEC', 300, { min: 0, max: 86_400 }),
      atSkewPastMs: Config.#parseAtSkewPast(r),
      chainCheckHours: r.integer('CHAIN_CHECK_HOURS', 24, { min: 0, max: 720 }),
      alertWebhook: Config.#parseAlertWebhook(r, outboundTarget),
      anchorExportDir,
      exportMaxRows: r.integer('EXPORT_MAX_ROWS', 100_000, { min: 100 }),
      verifyMaxRows: r.integer('VERIFY_MAX_ROWS', 100_000, { min: 100 }),
      anchorPrivateKeyPath,
      anchorPreviousPublicKeyPath: r.optional('ANCHOR_PREVIOUS_PUBLIC_KEY_PATH') || null,
      anchorIntervalMin: r.integer('ANCHOR_INTERVAL_MIN', 60, { min: 1 }),
      anchorWebhookUrl,
      anchorWebhookTimeoutMs: r.integer('ANCHOR_WEBHOOK_TIMEOUT_MS', 5_000, { min: 500, max: 30_000 }),
      outboundTarget,
    });
  }

  /**
   * `AT_SKEW_PAST_MS` (default seven days, 0 = unlimited) bounds a client `at` below. The older
   * `MAX_BACKDATE_SEC` is still read when `AT_SKEW_PAST_MS` is unset, so an existing `.env` keeps its
   * bound; setting both is ambiguous and refused.
   * @param {EnvReader} r
   */
  static #parseAtSkewPast(r) {
    const ms = r.optional('AT_SKEW_PAST_MS');
    const legacy = r.optional('MAX_BACKDATE_SEC');
    if (ms !== '' && legacy !== '') throw new ConfigError('set AT_SKEW_PAST_MS or the older MAX_BACKDATE_SEC, not both');
    if (legacy !== '') return r.integer('MAX_BACKDATE_SEC', 0, { min: 0, max: 31_536_000 }) * 1000;
    return r.integer('AT_SKEW_PAST_MS', Config.AT_SKEW_PAST_MS, { min: 0, max: 31_536_000_000 });
  }

  /**
   * `source:days,source2:days`: per-source retention overriding `RETENTION_DAYS`.
   * @param {string} raw
   * @returns {Record<string, number>}
   */
  static #parseRetentionBySource(raw) {
    /** @type {Record<string, number>} */
    const out = {};
    if (raw === '') return out;
    for (const part of raw.split(',').map((s) => s.trim()).filter(Boolean)) {
      const m = /^([A-Za-z0-9_-]{1,64}):([1-9][0-9]{0,5})$/.exec(part);
      if (!m) throw new ConfigError(`RETENTION_DAYS_BY_SOURCE entry "${part}" must be source:days (days 1..999999)`);
      if (Object.hasOwn(out, m[1])) throw new ConfigError(`RETENTION_DAYS_BY_SOURCE lists "${m[1]}" twice`);
      out[m[1]] = Number(m[2]);
    }
    return out;
  }

  /**
   * Chain self-check alert target: https only (http with `ALLOW_INSECURE_URLS=true`), signed with
   * `ALERT_WEBHOOK_SECRET`, and its host must be listed in `TARGET_ALLOWED_HOSTS`.
   * @param {EnvReader} r
   * @param {{ allowHttp: boolean, allowPrivate: boolean, allowedHosts: string[] }} target
   */
  static #parseAlertWebhook(r, target) {
    const url = r.url('ALERT_WEBHOOK_URL');
    const secret = r.optional('ALERT_WEBHOOK_SECRET');
    const timeoutMs = r.integer('ALERT_WEBHOOK_TIMEOUT_MS', 5_000, { min: 500, max: 30_000 });
    if (!url) {
      if (secret) throw new ConfigError('ALERT_WEBHOOK_SECRET is set but ALERT_WEBHOOK_URL is not');
      return null;
    }
    if (secret.length < Config.MIN_SECRET_LENGTH) throw new ConfigError(`ALERT_WEBHOOK_URL requires ALERT_WEBHOOK_SECRET of at least ${Config.MIN_SECRET_LENGTH} characters`);
    if (target.allowedHosts.length === 0) throw new ConfigError('ALERT_WEBHOOK_URL requires TARGET_ALLOWED_HOSTS to list its host');
    try {
      new NetGuard({ ...target, allowHttp: true }).check(url);
    } catch (err) {
      throw new ConfigError(`ALERT_WEBHOOK_URL: ${err instanceof Error ? err.message : String(err)}`);
    }
    return { url, secret, timeoutMs, allowHttp: url.startsWith('http:') };
  }

  /**
   * Parse `id:secret[:role],id2:secret2[:role]`. Role defaults to `readwrite`.
   * @param {string} raw
   * @returns {ApiKey[]}
   */
  static #parseApiKeys(raw) {
    const keys = parseApiKeys(raw, 'AUDIT_API_KEYS', { roles: [...CoreApiKeyAuth.ROLES], minSecretLength: Config.MIN_SECRET_LENGTH })
      .map(({ id, secret, role }) => ({ id, secret, role: /** @type {KeyRole} */ (role) }));
    // The source of this service's own events (legal holds); a caller writing under it could pose as the service.
    if (keys.some((k) => k.id === Config.SELF_SOURCE)) throw new ConfigError(`AUDIT_API_KEYS: the key id "${Config.SELF_SOURCE}" is reserved for this service's own events`);
    return keys;
  }

  /**
   * Comma-separated key names; `-` disables redaction entirely. Names are normalised like
   * the redactor normalises meta keys, so `api_key`, `apiKey` and `API-KEY` all match.
   * @param {string} raw
   */
  static #parseRedactKeys(raw) {
    if (raw === '') return Config.DEFAULT_REDACT_KEYS;
    if (raw === '-') return [];
    const keys = raw.split(',').map((s) => s.trim().toLowerCase().replace(/[_-]/g, '')).filter(Boolean);
    if (keys.length === 0) throw new ConfigError('REDACT_KEYS must list at least one key, or be "-" to disable redaction');
    return [...new Set(keys)];
  }
}
