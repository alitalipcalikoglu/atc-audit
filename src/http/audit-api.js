import { readFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import rateLimit from '@fastify/rate-limit';
import Fastify from 'fastify';
import { createErrorHandler, registerInfo, registerOpenApi, registerProbes, registerRequestContext, requestOptions } from '@atc-web/atc-service-core/fastify';
import { Cursor } from '@atc-web/atc-service-core/pagination';
import { AuditService } from '../domain/audit-service.js';
import { AuditError } from '../domain/errors.js';
import { ApiKeyAuth } from './api-key-auth.js';
import { Exporter } from './exporter.js';
import { Schemas } from './schemas.js';
import { Views } from './views.js';

/** @typedef {import('../config.js').Config} Config */
/** @typedef {import('../types.js').EventInput} EventInput */
/** @typedef {import('fastify').FastifyInstance} FastifyInstance */

/**
 * HTTP surface. Callers are services and application backends holding an API key; the key's id
 * becomes the `source` of every event it writes.
 */
export class AuditApi {
  static READY_CACHE_MS = 10_000;

  /**
   * @param {object} deps
   * @param {Config} deps.config
   * @param {AuditService} deps.service
   * @param {import('../store/event-store.js').EventStore} deps.events
   * @param {import('../db.js').Database} deps.db
   * @param {import('../crypto/anchor-signer.js').AnchorSigner|null} [deps.anchorSigner]
   * @param {import('@atc-web/atc-service-core/events').EventPublisher} [deps.publisher]
   * @param {import('../types.js').Logger} [deps.logger]
   * @param {string} deps.version
   * @param {{ chainCheck: import('../chain-check.js').ChainCheck|null, anchorer: import('../anchorer.js').Anchorer|null }} [deps.health]
   *   Background jobs whose state `/ready` and `/metrics` report; read at request time (they start after the app is built).
   */
  constructor({ config, service, events, db, anchorSigner = null, publisher, logger, version, health }) {
    this.health = health ?? { chainCheck: null, anchorer: null };
    this.config = config;
    this.publisher = publisher ?? null;
    this.service = service;
    this.events = events;
    this.db = db;
    this.anchorSigner = anchorSigner;
    this.logger = logger;
    this.version = version;
    this.auth = new ApiKeyAuth(config.apiKeys);
  }

  /** @returns {Promise<FastifyInstance>} */
  async build() {
    const { config } = this;
    const app = Fastify({
      ...(config.tls ? { https: { cert: readFileSync(config.tls.certPath), key: readFileSync(config.tls.keyPath), minVersion: 'TLSv1.2' } } : {}),
      ...requestOptions({ trustedProxies: config.trustedProxies, logger: this.logger, logLevel: config.logLevel }),
      bodyLimit: config.bodyLimit,
      ajv: { customOptions: { removeAdditional: false, coerceTypes: false } },
    });
    registerRequestContext(app, { trustedProxies: config.trustedProxies });
    app.decorateRequest('apiKeyId', '');
    app.decorateRequest('apiKeyRole', 'read');
    app.setErrorHandler(createErrorHandler(AuditError));
    app.setNotFoundHandler((_request, reply) => {
      reply.code(404).send({ error: { code: 'NOT_FOUND', message: 'route not found' } });
    });
    app.addHook('onSend', async (_request, reply) => {
      if (!reply.hasHeader('cache-control')) reply.header('cache-control', 'no-store');
    });
    registerProbes(app, () => this.db.ping(), { cacheMs: AuditApi.READY_CACHE_MS, extra: () => this.#chainReadiness() });
    registerOpenApi(app, new URL('../../openapi.yaml', import.meta.url));
    registerInfo(app, {
      service: 'atc-audit',
      version: this.version,
      capabilities: ['chain-verification', 'anchors', 'export', 'legal-holds', 'chain-self-check'],
      schemaVersion: this.db.schemaVersion,
    });
    app.get('/.well-known/audit-anchor-key', { logLevel: 'warn' }, async (_request, reply) => {
      if (!this.anchorSigner) return reply.code(404).send({ error: { code: 'NOT_FOUND', message: 'anchors are not configured on this service' } });
      reply.header('cache-control', 'public, max-age=300');
      const signer = this.anchorSigner;
      return {
        current: { keyId: signer.keyId, algorithm: 'Ed25519', publicKey: signer.publicKeyPem() },
        previous: signer.previousKeyId ? { keyId: signer.previousKeyId, algorithm: 'Ed25519', publicKey: signer.previousPublicKeyPem() } : null,
      };
    });
    await app.register((api) => this.#registerV1(api), { prefix: '/v1' });
    await app.register((ops) => this.#registerMetrics(ops));
    return app;
  }

  /**
   * `/ready` stays `200` with the chain self-check's last result; a failed check makes it `degraded`
   * (the database still answers, but the log can no longer be trusted as is).
   */
  #chainReadiness() {
    const st = this.health.chainCheck?.status;
    if (!st) return {};
    const chain = { ok: st.ok, at: new Date(st.at).toISOString(), seq: st.seq };
    return st.ok ? { chain } : { status: 'degraded', chain };
  }

  /** @param {FastifyInstance} api */
  async #registerV1(api) {
    api.addHook('onRequest', this.auth.hook);
    await api.register(rateLimit, {
      max: this.config.rateLimitMax,
      timeWindow: '1 minute',
      keyGenerator: (request) => request.apiKeyId,
      errorResponseBuilder: (_request, context) => Object.assign(new Error(`rate limit exceeded, retry in ${context.after}`), { statusCode: 429, code: 'RATE_LIMITED' }),
    });
    const s = this.service;
    const read = { preValidation: ApiKeyAuth.require('read') };
    const write = { preValidation: ApiKeyAuth.require('write') };
    const admin = { preValidation: ApiKeyAuth.require('admin') };

    // ---- ingest
    api.post('/events', { ...write, schema: { body: Schemas.event } }, async (request, reply) => {
      const [out] = s.ingest(request.apiKeyId, [/** @type {EventInput} */ (request.body)]);
      reply.header('location', `/v1/events/${out.row.id}`);
      return reply.code(out.duplicate ? 200 : 201).send({ event: Views.event(out.row), duplicate: out.duplicate });
    });

    api.post('/events/batch', { ...write, schema: { body: Schemas.batch } }, async (request, reply) => {
      const { events } = /** @type {{ events: EventInput[] }} */ (request.body);
      const out = s.ingest(request.apiKeyId, events);
      const accepted = out.filter((o) => !o.duplicate).length;
      // 200 when nothing new was stored, as for a duplicate single event.
      return reply.code(accepted === 0 ? 200 : 201).send({
        accepted,
        duplicates: out.filter((o) => o.duplicate).length,
        items: out.map((o) => ({ id: o.row.id, seq: Number(o.row.seq), clientId: o.row.client_id, duplicate: o.duplicate })),
      });
    });

    // ---- query
    api.get('/events', { ...read, schema: { querystring: Schemas.listQuery } }, async (request) => {
      const q = /** @type {Record<string, string|undefined>} */ (request.query);
      const { items, nextCursor } = s.list(Views.filter(q), { limit: q.limit ? Number(q.limit) : 50, cursor: q.cursor, order: /** @type {'at'|'seq'|undefined} */ (q.order) });
      return { items: items.map(Views.event), nextCursor };
    });

    api.get('/events/export', { ...read, schema: { querystring: Schemas.exportQuery } }, async (request, reply) => {
      const q = /** @type {Record<string, string|undefined>} */ (request.query);
      const format = /** @type {'ndjson'|'csv'} */ (q.format ?? 'ndjson');
      const after = q.cursor === undefined ? undefined : AuditService.decodeEventCursor(q.cursor);
      const order = /** @type {'at'|'seq'|undefined} */ (q.order) ?? 'seq';
      const limit = q.limit ? Math.min(Number(q.limit), this.config.exportMaxRows) : this.config.exportMaxRows;
      const rows = this.events.iterate(Views.filter(q), limit, order, after);
      // The continuation cursor names the last row streamed, so it is only known at the end: an HTTP trailer.
      // With `limit` the page end is looked up first and sent as a plain header too, for clients that
      // cannot read trailers (browser fetch, proxies): by seq the page cannot change under the lookup.
      if (q.limit) {
        const end = this.events.pageEnd(Views.filter(q), limit, order, after);
        reply.header('x-next-cursor', end ? AuditService.eventCursor(end) : (q.cursor ?? ''));
      }
      /** @type {import('../types.js').EventRow|null} */
      let last = null;
      const tracked = (function* track() {
        for (const r of rows) { last = r; yield r; }
      })();
      reply.type(Exporter.contentType(format));
      reply.header('content-disposition', `attachment; filename="audit-${new Date().toISOString().slice(0, 10)}.${format}"`);
      reply.header('x-export-max-rows', String(this.config.exportMaxRows));
      reply.trailer('x-next-cursor', async () => {
        const end = /** @type {import('../types.js').EventRow|null} */ (last);
        return end ? AuditService.eventCursor(end) : (q.cursor ?? '');
      });
      return reply.send(Readable.from(Exporter.lines(tracked, format)));
    });

    api.get('/events/:id', { ...read, schema: { params: Schemas.idParams } }, async (request) => ({
      event: Views.event(s.get(/** @type {{ id: string }} */ (request.params).id)),
    }));

    // ---- chain
    api.get('/chain/head', read, async () => this.events.head());

    api.get('/chain/verify', { ...read, schema: { querystring: Schemas.verifyQuery } }, async (request) => {
      const q = /** @type {{ fromSeq?: string, toSeq?: string }} */ (request.query);
      return s.verify({ fromSeq: q.fromSeq ? Number(q.fromSeq) : undefined, toSeq: q.toSeq ? Number(q.toSeq) : undefined });
    });

    // Recorded in the chain itself, like the legal holds below.
    api.post('/chain/acknowledgements', { ...admin, schema: { body: Schemas.acknowledge } }, async (request, reply) => {
      const acknowledgement = s.acknowledge(/** @type {{ seq: number, reason: string }} */ (request.body), request.apiKeyId);
      void this.health.chainCheck?.recheck(); // `/ready` need not wait for the next scheduled check
      return reply.code(201).send({ acknowledgement });
    });

    api.get('/chain/anchors', { ...read, schema: { querystring: Schemas.anchorsQuery } }, async (request) => {
      const q = /** @type {{ limit?: string, cursor?: string }} */ (request.query);
      const limit = q.limit ? Number(q.limit) : 50;
      const beforeSeq = q.cursor === undefined ? undefined : Cursor.decode(q.cursor, AuditApi.#isAnchorPosition).seq;
      const rows = this.events.anchorsList({ limit: limit + 1, beforeSeq });
      const items = rows.slice(0, limit);
      const last = items.at(-1);
      return { items: items.map(Views.anchor), nextCursor: rows.length > limit && last ? Cursor.encode({ seq: Number(last.seq) }) : null };
    });

    api.get('/chain/anchors/latest', read, async (_request, reply) => {
      const a = this.events.latestAnchor();
      if (!a) return reply.code(404).send({ error: { code: 'NOT_FOUND', message: 'no anchor has been written yet' } });
      return { anchor: Views.anchor(a) };
    });

    // ---- legal holds. This service is the audit sink, so it does not forward these writes through an
    // AuditClient route config like the other services: it appends them to its own chain instead
    // (source `atc-audit`, actions `atc-audit.hold.create` / `atc-audit.hold.delete`).
    api.post('/holds', { ...admin, schema: { body: Schemas.holdCreate } }, async (request, reply) => {
      const hold = s.createHold(/** @type {{ source?: string, from: string, to: string, reason: string }} */ (request.body), request.apiKeyId);
      reply.header('location', `/v1/holds/${hold.id}`);
      return reply.code(201).send({ hold: Views.hold(hold) });
    });

    api.get('/holds', { ...read, schema: { querystring: Schemas.holdsQuery } }, async (request) => {
      const q = /** @type {{ limit?: string, cursor?: string }} */ (request.query);
      const { items, nextCursor } = s.listHolds({ limit: q.limit ? Number(q.limit) : 50, cursor: q.cursor });
      return { items: items.map(Views.hold), nextCursor };
    });

    api.delete('/holds/:id', { ...admin, schema: { params: Schemas.holdParams } }, async (request) => ({
      hold: Views.hold(s.deleteHold(/** @type {{ id: string }} */ (request.params).id, request.apiKeyId)),
    }));

    // ---- stats
    api.get('/stats', { ...read, schema: { querystring: Schemas.statsQuery } }, async (request) => {
      const q = /** @type {{ hours?: string }} */ (request.query);
      const st = s.stats(q.hours ? Number(q.hours) : 24);
      return { ...st, since: new Date(st.since).toISOString() };
    });
  }

  /** @param {Record<string, unknown>} p @returns {p is { seq: number }} */
  static #isAnchorPosition(p) {
    return Number.isSafeInteger(p.seq) && Number(p.seq) > 0;
  }

  /** HELP text of each persistent counter, printed as `audit_<name>_total`. */
  static COUNTER_HELP = Object.freeze({
    chain_check_failures: 'Failed scheduled chain self-checks.',
    anchors_written: 'Anchors signed and recorded.',
    anchor_already_anchored: 'Times the chain head was found already anchored by an anchor the running process had not written (restart or restore).',
    anchor_exports: 'Anchor files written to ANCHOR_EXPORT_DIR.',
    anchor_export_failures: 'Anchors that could not be written to ANCHOR_EXPORT_DIR.',
    holds_created: 'Legal holds placed.',
    holds_deleted: 'Legal holds released.',
    retention_deleted: 'Events deleted by retention.',
    breaks_acknowledged: 'Broken events acknowledged by an administrator.',
  });

  /**
   * `*_total` lines of the persistent counters: totals since the database was created, kept across
   * restarts in the `settings` table (the `events_publish_*` counters print through the publisher).
   * @param {import('../store/counters.js').Counters} counters
   */
  static counterLines(counters) {
    return Object.entries(AuditApi.COUNTER_HELP).flatMap(([name, help]) => [
      `# HELP audit_${name}_total ${help} Kept across restarts.`,
      `# TYPE audit_${name}_total counter`,
      `audit_${name}_total ${counters.get(name)}`,
    ]);
  }

  /** @param {FastifyInstance} ops */
  #registerMetrics(ops) {
    ops.addHook('onRequest', this.auth.hook);
    ops.get('/metrics', { logLevel: 'warn', preValidation: ApiKeyAuth.require('read') }, async (_request, reply) => {
      const c = this.events.counts();
      const head = this.events.head();
      reply.type('text/plain; version=0.0.4; charset=utf-8');
      return [
        '# HELP audit_events_total Stored events.',
        '# TYPE audit_events_total gauge',
        `audit_events_total ${c.total}`,
        '# HELP audit_events_by_source Stored events per source.',
        '# TYPE audit_events_by_source gauge',
        ...c.bySource.map((r) => `audit_events_by_source{source="${String(r.source).replace(/[\\"\n]/g, '\\$&')}"} ${r.n}`),
        '# HELP audit_events_received_last_hour Events received in the last hour.',
        '# TYPE audit_events_received_last_hour gauge',
        `audit_events_received_last_hour ${c.lastHour}`,
        '# HELP audit_oldest_event_age_seconds Age of the oldest stored event.',
        '# TYPE audit_oldest_event_age_seconds gauge',
        `audit_oldest_event_age_seconds ${c.oldestAgeSec}`,
        '# HELP audit_chain_head_seq Sequence number at the head of the hash chain.',
        '# TYPE audit_chain_head_seq gauge',
        `audit_chain_head_seq ${head.seq}`,
        '# HELP audit_db_bytes Database size.',
        '# TYPE audit_db_bytes gauge',
        `audit_db_bytes ${this.db.sizeBytes()}`,
        '# HELP audit_chain_check_ok 1 when the last scheduled chain self-check passed, 0 when it failed, absent before the first.',
        '# TYPE audit_chain_check_ok gauge',
        ...(this.health.chainCheck?.status ? [`audit_chain_check_ok ${this.health.chainCheck.status.ok ? 1 : 0}`] : []),
        ...(this.health.chainCheck?.fullAt ? [`audit_chain_full_check_age_seconds ${Math.max(0, Math.floor((Date.now() - this.health.chainCheck.fullAt) / 1000))}`] : []),
        ...AuditApi.counterLines(this.service.counters),
        ...(this.publisher?.metricLines() ?? []),
        '# HELP audit_process_uptime_seconds Process uptime.',
        '# TYPE audit_process_uptime_seconds gauge',
        `audit_process_uptime_seconds ${process.uptime().toFixed(0)}`,
        '',
      ].join('\n');
    });
  }
}
