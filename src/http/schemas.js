import { Ids } from '@atc-web/atc-service-core/ids';
/** JSON Schemas for the HTTP surface. */
export class Schemas {
  static eventId = { type: 'string', pattern: Ids.pattern('evt') };
  /** The producer's own id for its event (core AuditClient sends `aud_…`); it deduplicates repeats per source. */
  static clientId = { type: 'string', pattern: '^[A-Za-z0-9._:-]{8,128}$' };
  /** Dotted, lower-case: `atc-auth.login`, `order.item.remove`. */
  static action = { type: 'string', pattern: '^[a-z0-9][a-z0-9-]*(\\.[a-z0-9_-]+){1,5}$', maxLength: 120 };
  static outcome = { type: 'string', enum: ['success', 'failure', 'denied'] };
  static kind = { type: 'string', pattern: '^[a-z][a-z0-9_-]{0,31}$' };
  static shortId = { type: 'string', minLength: 1, maxLength: 128 };
  static party = {
    type: 'object', additionalProperties: false, required: ['type', 'id'],
    properties: { type: Schemas.kind, id: Schemas.shortId, name: { type: 'string', minLength: 1, maxLength: 200 } },
  };

  static event = {
    type: 'object',
    additionalProperties: false,
    required: ['action'],
    properties: {
      id: Schemas.clientId,
      action: Schemas.action,
      outcome: Schemas.outcome,
      actor: Schemas.party,
      target: Schemas.party,
      ip: { type: 'string', minLength: 2, maxLength: 45 },
      userAgent: { type: 'string', maxLength: 512 },
      requestId: Schemas.shortId,
      meta: { type: 'object' },
      at: { type: 'string', format: 'date-time' },
    },
  };

  static batch = {
    type: 'object', additionalProperties: false, required: ['events'],
    properties: { events: { type: 'array', minItems: 1, maxItems: 5_000, items: Schemas.event } },
  };

  static idParams = { type: 'object', properties: { id: Schemas.eventId }, required: ['id'] };

  static filter = {
    source: { type: 'string', pattern: '^[A-Za-z0-9_-]{1,64}$' },
    action: Schemas.action,
    actionPrefix: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]*(\\.[a-z0-9_-]*){0,5}$', maxLength: 120 },
    outcome: Schemas.outcome,
    actorType: Schemas.kind,
    actorId: Schemas.shortId,
    targetType: Schemas.kind,
    targetId: Schemas.shortId,
    ip: { type: 'string', minLength: 2, maxLength: 45 },
    requestId: Schemas.shortId,
    from: { type: 'string', format: 'date-time' },
    to: { type: 'string', format: 'date-time' },
    receivedFrom: { type: 'string', format: 'date-time' },
    receivedTo: { type: 'string', format: 'date-time' },
  };

  static order = { type: 'string', enum: ['at', 'seq'] };

  static listQuery = {
    type: 'object', additionalProperties: false,
    properties: { ...Schemas.filter, order: Schemas.order, limit: { type: 'string', pattern: '^([1-9]|[1-9][0-9]|1[0-9][0-9]|200)$' }, cursor: { type: 'string', minLength: 1, maxLength: 512 } },
  };

  static exportQuery = {
    type: 'object', additionalProperties: false,
    properties: { ...Schemas.filter, order: Schemas.order, format: { type: 'string', enum: ['ndjson', 'csv'] }, cursor: { type: 'string', minLength: 1, maxLength: 512 }, limit: { type: 'string', pattern: '^[1-9][0-9]{0,6}$' } },
  };

  static verifyQuery = {
    type: 'object', additionalProperties: false,
    properties: { fromSeq: { type: 'string', pattern: '^[1-9][0-9]{0,15}$' }, toSeq: { type: 'string', pattern: '^[1-9][0-9]{0,15}$' } },
  };

  static acknowledge = {
    type: 'object', additionalProperties: false, required: ['seq', 'reason'],
    properties: { seq: { type: 'integer', minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, reason: { type: 'string', minLength: 1, maxLength: 500 } },
  };

  static statsQuery = {
    type: 'object', additionalProperties: false,
    properties: { hours: { type: 'string', pattern: '^([1-9]|[1-9][0-9]|[1-6][0-9][0-9]|7[01][0-9]|720)$' } },
  };

  static holdId = { type: 'string', pattern: Ids.pattern('hld') };

  static holdCreate = {
    type: 'object', additionalProperties: false, required: ['from', 'to', 'reason'],
    properties: {
      source: Schemas.filter.source,
      from: { type: 'string', format: 'date-time' },
      to: { type: 'string', format: 'date-time' },
      reason: { type: 'string', minLength: 1, maxLength: 500 },
    },
  };

  static holdParams = { type: 'object', properties: { id: Schemas.holdId }, required: ['id'] };

  static holdsQuery = {
    type: 'object', additionalProperties: false,
    properties: { limit: { type: 'string', pattern: '^([1-9]|[1-9][0-9]|1[0-9][0-9]|200)$' }, cursor: { type: 'string', minLength: 1, maxLength: 512 } },
  };

  static anchorsQuery = {
    type: 'object', additionalProperties: false,
    properties: { limit: { type: 'string', pattern: '^([1-9]|[1-9][0-9]|1[0-9][0-9]|200)$' }, cursor: { type: 'string', minLength: 1, maxLength: 512 } },
  };
}
