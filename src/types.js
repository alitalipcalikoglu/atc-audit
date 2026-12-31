/**
 * Shared JSDoc typedefs for the audit service. No runtime exports.
 */

/** @typedef {'read'|'write'|'readwrite'|'admin'} KeyRole */

/**
 * @typedef {object} ApiKey
 * @property {string} id      Also the `source` recorded on every event written with this key.
 * @property {string} secret
 * @property {KeyRole} role
 */

/**
 * Plain values accepted by the `Config` constructor.
 * @typedef {object} ConfigValues
 * @property {number} port
 * @property {string} host
 * @property {string} logLevel
 * @property {string[]} trustedProxies  Reverse proxies whose forwarding headers count (`TRUSTED_PROXIES`); [] = none.
 * @property {{ certPath: string, keyPath: string }|null} tls
 * @property {number} bodyLimit
 * @property {string} dbPath
 * @property {string} [dbBackupDir]
 * @property {ApiKey[]} apiKeys
 * @property {number} rateLimitMax
 * @property {number} retentionDays
 * @property {{ threshold: number, windowMs: number }} deniedSpike  `denied` events per source in the window that raise ops.audit.denied_spike; threshold 0 = off.
 * @property {{ url: string, apiKey: string, timeoutMs: number }|null} webhookOut  atc-webhook-out target for events; null = off.
 * @property {number} maxBatch
 * @property {number} metaMaxBytes
 * @property {string[]} redactKeys       Lower-case, normalised (no `_` or `-`).
 * @property {number} clockSkewSec       How far in the future a client `at` may be.
 * @property {number} atSkewPastMs       How far in the past a client `at` may be; 0 = unlimited.
 * @property {Record<string, number>} retentionDaysBySource  Per-source retention overriding `retentionDays`.
 * @property {number} chainCheckHours    Chain self-check interval; 0 = off.
 * @property {number} chainFullCheckDays Longest time between two self-checks of the whole chain; 0 = only what is new.
 * @property {{ url: string, secret: string, timeoutMs: number, allowHttp: boolean }|null} alertWebhook  Chain self-check alert target; null = off.
 * @property {string|null} anchorExportDir  Where each new anchor is written as a signed JSON file; null = off.
 * @property {number} exportMaxRows
 * @property {number} verifyMaxRows
 * @property {string|null} anchorPrivateKeyPath        PEM, PKCS#8, Ed25519. Anchors are off when null.
 * @property {string|null} anchorPreviousPublicKeyPath  PEM file with the SPKI public key of every rotated-out key that still has anchors stored.
 * @property {number} anchorIntervalMin
 * @property {string|null} anchorWebhookUrl
 * @property {number} anchorWebhookTimeoutMs
 * @property {{ allowHttp: boolean, allowPrivate: boolean, allowedHosts: string[] }} outboundTarget
 */

/** @typedef {import('./config.js').Config} Config */

/** @typedef {'success'|'failure'|'denied'} Outcome */

/**
 * @typedef {object} Party
 * @property {string} type
 * @property {string} id
 * @property {string} [name]
 */

/**
 * One event as accepted from a caller (after JSON-schema validation).
 * @typedef {object} EventInput
 * @property {string} [id]           Caller-side id for idempotency, unique per source.
 * @property {string} action
 * @property {Outcome} [outcome]
 * @property {Party} [actor]
 * @property {Party} [target]
 * @property {string} [ip]
 * @property {string} [userAgent]
 * @property {string} [requestId]
 * @property {Record<string, unknown>} [meta]
 * @property {string} [at]           ISO 8601; defaults to the time of receipt.
 */

/**
 * Normalised event ready to be hashed and stored.
 * @typedef {object} EventRecord
 * @property {string} id
 * @property {string|null} clientId
 * @property {string} source
 * @property {string} action
 * @property {Outcome} outcome
 * @property {Party|null} actor
 * @property {Party|null} target
 * @property {string|null} ip
 * @property {string|null} userAgent
 * @property {string|null} requestId
 * @property {string|null} meta      Canonical JSON.
 * @property {number} at
 * @property {number} receivedAt
 */

/**
 * @typedef {object} EventRow
 * @property {number} seq
 * @property {string} id
 * @property {string|null} client_id
 * @property {string} source
 * @property {string} action
 * @property {Outcome} outcome
 * @property {string|null} actor_type
 * @property {string|null} actor_id
 * @property {string|null} actor_name
 * @property {string|null} target_type
 * @property {string|null} target_id
 * @property {string|null} target_name
 * @property {string|null} ip
 * @property {string|null} user_agent
 * @property {string|null} request_id
 * @property {string|null} meta
 * @property {number} at
 * @property {number} received_at
 * @property {string} prev_hash
 * @property {string} hash
 */

/**
 * A signed periodic checkpoint of the chain head (Stage 4).
 * @typedef {object} AnchorRow
 * @property {number} seq        Chain head seq this anchor covers.
 * @property {string} hash       Chain hash at that seq.
 * @property {number} at         When the anchor was written, epoch ms.
 * @property {string} key_id     Which configured signing key produced `signature`.
 * @property {string} signature  base64url, over `{ seq, hash, at }` — see `AnchorSigner`.
 */

/**
 * Query filter; every field optional, all combined with AND.
 * @typedef {object} EventFilter
 * @property {string} [source]
 * @property {string} [action]
 * @property {string} [actionPrefix]
 * @property {Outcome} [outcome]
 * @property {string} [actorType]
 * @property {string} [actorId]
 * @property {string} [targetType]
 * @property {string} [targetId]
 * @property {string} [ip]
 * @property {string} [requestId]
 * @property {number} [from]        Inclusive lower bound on `at` (ms).
 * @property {number} [to]          Exclusive upper bound on `at` (ms).
 * @property {number} [receivedFrom]  Inclusive lower bound on `received_at` (ms): the server clock, which a writer cannot choose.
 * @property {number} [receivedTo]    Exclusive upper bound on `received_at` (ms).
 */

/**
 * An event `verify()` accepts although it does not hash as a plain read returns it.
 * `proven`: SQLite does not give some text back as it was hashed (a NUL cuts a read short, U+FFFD stands
 * for half a surrogate pair), and `text` has those columns as they were: with them the event gives its
 * hash, so it is unchanged. `acknowledged`: that cannot be shown, and an administrator accepted the
 * content, signed with the anchor key (event `eventId`).
 * @typedef {object} ChainException
 * @property {number} seq
 * @property {string} id
 * @property {'proven'|'acknowledged'} kind
 * @property {Record<string, string>} [text]
 * @property {string} [eventId]
 * @property {string} [by]      API key id.
 * @property {string} [at]      ISO 8601.
 * @property {string} [reason]
 */

/** @typedef {import('fastify').FastifyBaseLogger} Logger */

export {};

/**
 * @typedef {object} HoldRow
 * @property {string} id
 * @property {string|null} source   null = every source.
 * @property {number} from_at       Event time, epoch ms, inclusive.
 * @property {number} to_at         Event time, epoch ms, exclusive.
 * @property {string} reason
 * @property {string} created_by    API key id.
 * @property {number} created_at
 */

/**
 * @typedef {object} HoldRange
 * @property {string|null} source
 * @property {number} from_at
 * @property {number} to_at
 */
