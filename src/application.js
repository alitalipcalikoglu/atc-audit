import { readServiceVersion } from '@atc-web/atc-service-core/fastify';
import { NetGuard } from '@atc-web/atc-service-core/http';
import { Lifecycle } from '@atc-web/atc-service-core/lifecycle';
import { AnchorWebhook } from './anchor-webhook.js';
import { Anchorer } from './anchorer.js';
import { Config } from './config.js';
import { AnchorSigner } from './crypto/anchor-signer.js';
import { DeniedSpike } from './denied-spike.js';
import { Database } from './db.js';
import { EventPublisher } from './events/event-publisher.js';
import { AuditService } from './domain/audit-service.js';
import { AuditApi } from './http/audit-api.js';
import { Maintenance } from './maintenance.js';
import { Redactor } from './redactor.js';
import { EventStore } from './store/event-store.js';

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
    this.anchorSigner = config.anchorPrivateKeyPath
      ? AnchorSigner.fromFiles({ privateKeyPath: config.anchorPrivateKeyPath, previousPublicKeyPath: config.anchorPreviousPublicKeyPath })
      : null;
    this.publisher = new EventPublisher({ source: 'atc-audit', target: config.webhookOut });
    this.service = new AuditService({
      events: this.events,
      redactor: new Redactor(config.redactKeys),
      options: { maxBatch: config.maxBatch, metaMaxBytes: config.metaMaxBytes, clockSkewMs: config.clockSkewSec * 1000, maxBackdateMs: config.maxBackdateSec * 1000, verifyMaxRows: config.verifyMaxRows },
      anchorSigner: this.anchorSigner,
      spike: new DeniedSpike(config.deniedSpike),
      publisher: this.publisher,
    });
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
    const api = new AuditApi({ config, service: this.service, events: this.events, publisher: this.publisher, db: this.db, anchorSigner: this.anchorSigner, version: this.version });
    const app = await api.build();
    this.app = app;
    this.publisher.logger = app.log;
    this.maintenance = new Maintenance({ events: this.events, log: app.log.child({ component: 'maintenance' }), options: { retentionDays: config.retentionDays } });
    if (this.anchorSigner) {
      const webhook = config.anchorWebhookUrl
        ? new AnchorWebhook({
          url: config.anchorWebhookUrl,
          guard: new NetGuard(config.outboundTarget),
          timeoutMs: config.anchorWebhookTimeoutMs,
        })
        : null;
      this.anchorer = new Anchorer({ service: this.service, webhook, log: app.log.child({ component: 'anchorer' }), options: { intervalMs: config.anchorIntervalMin * 60_000 } });
    }
    const { shutdown } = Lifecycle.install({
      // Order and budget: core README "Shutdown order"; forceExitMs is derived in Config, kill_timeout in ecosystem.config.cjs exceeds it.
      forceExitMs: config.forceExitMs,
      log: app.log,
      steps: [
        () => this.maintenance?.stop(),
        () => this.anchorer?.stop(),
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
    if (process.send) process.send('ready'); // PM2 wait_ready
  }

}
