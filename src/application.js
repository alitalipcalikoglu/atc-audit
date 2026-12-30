import { EventPublisher } from '@atc-web/atc-service-core/events';
import { readServiceVersion } from '@atc-web/atc-service-core/fastify';
import { NetGuard } from '@atc-web/atc-service-core/http';
import { Lifecycle } from '@atc-web/atc-service-core/lifecycle';
import { AlertWebhook } from './alert-webhook.js';
import { AnchorExport } from './anchor-export.js';
import { AnchorWebhook } from './anchor-webhook.js';
import { ChainCheck } from './chain-check.js';
import { Anchorer } from './anchorer.js';
import { Config } from './config.js';
import { AnchorSigner } from './crypto/anchor-signer.js';
import { DeniedSpike } from './denied-spike.js';
import { Database } from './db.js';
import { AuditService } from './domain/audit-service.js';
import { AuditApi } from './http/audit-api.js';
import { Maintenance } from './maintenance.js';
import { Redactor } from './redactor.js';
import { RetentionPolicy } from './retention.js';
import { ChainCheckState } from './store/chain-check-state.js';
import { Counters } from './store/counters.js';
import { EventStore } from './store/event-store.js';
import { HoldStore } from './store/hold-store.js';

/**
 * Composition root: wires configuration, storage, domain, HTTP and maintenance, and owns the
 * process lifecycle.
 */
export class Application {
  /** @param {Config} config */
  constructor(config) {
    this.config = config;
    this.version = readServiceVersion(import.meta.url);
    this.db = new Database(config.dbPath, { backupDir: config.dbBackupDir });
    this.events = new EventStore(this.db);
    this.holds = new HoldStore(this.db);
    this.anchorSigner = config.anchorPrivateKeyPath
      ? AnchorSigner.fromFiles({ privateKeyPath: config.anchorPrivateKeyPath, previousPublicKeyPath: config.anchorPreviousPublicKeyPath })
      : null;
    this.counters = new Counters(this.db);
    this.publisher = new EventPublisher({ source: 'atc-audit', target: config.webhookOut, counters: this.counters });
    this.service = new AuditService({
      events: this.events,
      redactor: new Redactor(config.redactKeys),
      options: { maxBatch: config.maxBatch, metaMaxBytes: config.metaMaxBytes, clockSkewMs: config.clockSkewSec * 1000, atSkewPastMs: config.atSkewPastMs, verifyMaxRows: config.verifyMaxRows },
      anchorSigner: this.anchorSigner,
      spike: new DeniedSpike(config.deniedSpike),
      publisher: this.publisher,
      holds: this.holds,
      retention: new RetentionPolicy(config.retentionDays, config.retentionDaysBySource),
      maxHolds: Config.MAX_HOLDS,
      counters: this.counters,
    });
    /** @type {ChainCheck|null} */
    this.chainCheck = null;
    /** @type {import('fastify').FastifyInstance|null} */
    this.app = null;
    /** @type {Maintenance|null} */
    this.maintenance = null;
    /** @type {Anchorer|null} */
    this.anchorer = null;
    /** @type {(reason: string) => Promise<void>} */
    this.shutdown = async () => {};
  }

  /** Build from `process.env`; exits with a readable message on bad configuration. */
  static fromEnv() {
    try {
      return new Application(Config.fromEnv());
    } catch (err) {
      if (err instanceof Error && err.name === 'ConfigError') {
        console.error(`configuration error: ${err.message}`);
        process.exit(1);
      }
      throw err;
    }
  }

  async start() {
    const { config } = this;
    // Fails startup when ANCHOR_EXPORT_DIR cannot be created or written.
    const exporter = this.anchorSigner && config.anchorExportDir ? AnchorExport.prepare(config.anchorExportDir) : null;
    const api = new AuditApi({ config, service: this.service, events: this.events, publisher: this.publisher, db: this.db, anchorSigner: this.anchorSigner, version: this.version, health: this });
    const app = await api.build();
    this.app = app;
    this.publisher.logger = app.log;
    this.maintenance = new Maintenance({ service: this.service, log: app.log.child({ component: 'maintenance' }) });
    if (config.chainCheckHours > 0) {
      const alert = config.alertWebhook
        ? new AlertWebhook({
          url: config.alertWebhook.url,
          secret: config.alertWebhook.secret,
          guard: new NetGuard({ ...config.outboundTarget, allowHttp: config.outboundTarget.allowHttp || config.alertWebhook.allowHttp }),
          timeoutMs: config.alertWebhook.timeoutMs,
        })
        : null;
      this.chainCheck = new ChainCheck({
        service: this.service, state: new ChainCheckState(this.db), alert,
        log: app.log.child({ component: 'chain-check' }),
        options: { intervalMs: config.chainCheckHours * 3_600_000, chunkRows: config.verifyMaxRows, fullMs: config.chainFullCheckDays * 86_400_000 },
      });
    }
    if (this.anchorSigner) {
      const webhook = config.anchorWebhookUrl
        ? new AnchorWebhook({
          url: config.anchorWebhookUrl,
          guard: new NetGuard(config.outboundTarget),
          timeoutMs: config.anchorWebhookTimeoutMs,
        })
        : null;
      this.anchorer = new Anchorer({ service: this.service, webhook, exporter, log: app.log.child({ component: 'anchorer' }), options: { intervalMs: config.anchorIntervalMin * 60_000 } });
    }
    const { shutdown } = Lifecycle.install({
      // Order and budget: core README "Shutdown order"; forceExitMs is derived in Config, kill_timeout in ecosystem.config.cjs exceeds it.
      forceExitMs: config.forceExitMs,
      log: app.log,
      steps: [
        () => this.maintenance?.stop(),
        () => this.anchorer?.stop(),
        () => this.chainCheck?.stop(),
        () => this.app?.close(),
        () => this.publisher.close(config.publisherCloseMs),
        () => this.db.close(),
      ],
    });
    this.shutdown = shutdown;
    await app.listen({ port: config.port, host: config.host });
    app.log.info({ tls: config.tls !== null, head: this.events.head(), sources: config.apiKeys.map((k) => `${k.id}:${k.role}`), anchors: this.anchorSigner ? this.anchorSigner.keyId : 'disabled' }, config.tls ? 'serving HTTPS' : 'serving plain HTTP, terminate TLS at a reverse proxy');
    this.maintenance.start();
    this.anchorer?.start();
    this.chainCheck?.start();
    if (process.send) process.send('ready'); // PM2 wait_ready
  }

}
