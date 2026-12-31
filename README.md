# atc-audit

Central audit log for a set of services: every service pushes "who did what to which object" events over HTTP, the log stores them append-only behind a tamper-evident hash chain, and offers filtered queries, streaming export, verification, statistics and retention.

Runtime dependencies: `fastify`, `@fastify/rate-limit`. Storage is SQLite via `node:sqlite` (built into Node 22.13+). The folder is self-contained: copy it to any host with Node 22 and run.

## Run

```bash
cp .env.example .env        # set AUDIT_API_KEYS
npm ci
npm run dev
```

Production with PM2 (reads `./.env` through Node's `--env-file`):

```bash
npm ci --omit=dev
pm2 start ecosystem.config.cjs
pm2 save && pm2 startup
```

Production with Docker (mount the database directory):

```bash
docker build -t atc-audit .
docker run -p 3005:3005 -v atc-audit-data:/data --env-file .env atc-audit
```

Tests and type check:

```bash
npm test
npm run typecheck
```

## Model

- **An event** is `action` (`atc-auth.login`, `order.create`), `outcome` (`success`/`failure`/`denied`), `actor` and `target` (`{ type, id, name? }`), `ip`, `userAgent`, `requestId`, free-form `meta`, and `at`. The service adds `source`, `seq`, `receivedAt`, `prevHash`, `hash`.
- **Source is the key.** Callers authenticate with `Authorization: Bearer <secret>` from `AUDIT_API_KEYS`; the key's id is recorded as `source`. A caller cannot write events under another service's name.
- **Roles.** Keys are `write` (producers), `read` (dashboards, exporters), `readwrite`, or `admin` (everything, plus placing and releasing legal holds and acknowledging a broken event).
- **Hash chain.** `hash = SHA-256(prevHash + "\n" + canonical JSON of the event)`. Editing, removing or reordering a stored event breaks every later hash; `GET /v1/chain/verify` recomputes and reports the first broken position.
- **Signed anchors (optional; on in the stack's setup, which generates `keys/anchor-private.pem`).** With `ANCHOR_PRIVATE_KEY_PATH` set, a periodic job signs the current chain head (Ed25519) and records it in `anchors`; `verify()` checks any anchor in range against both the recomputed hash and its signature. See "Chain anchors" below.
- **Ids and lists.** Stored events are `evt_<time><random>` (the platform's one id format) and carry `seq` in the hash chain; lists answer `{ items, nextCursor }` with an opaque cursor (events, export, anchors and holds alike); an edited or foreign cursor is `400 INVALID_CURSOR`.
- **Idempotent writes.** An optional client `id` (8-128 characters; core's AuditClient sends `aud_<time><random>`) makes retries safe: the same `id` from the same source returns the stored event instead of a duplicate.
- **Redaction.** Values under keys like `password`, `token`, `authorization`, `cardNumber` are replaced with `[REDACTED]` inside `meta` before hashing and storage (`REDACT_KEYS`).
- **Retention without gaps.** `RETENTION_DAYS` (and per source `RETENTION_DAYS_BY_SOURCE`) purges only a prefix of the sequence and keeps a checkpoint hash, so the remaining chain still verifies. Legal holds (`/v1/holds`) mark event-time ranges retention never deletes.
- **Self-check.** Every `CHAIN_CHECK_HOURS` the service verifies what was appended since the last check, and every `CHAIN_FULL_CHECK_DAYS` the whole chain; a failure makes `/ready` report `degraded` and can post a signed alert.

## Boundaries

**Purpose:** durable, tamper-evident log of the platform's write and security events.

**Responsibilities:** event ingestion; hash-chain integrity; periodic signed anchors; filtered export; anchor key rotation.

**Non-responsibilities:** audit ≠ primary business datastore — no service in this workspace reads its own state back out of audit; it is a write-optimized, append-only sink, not a query/reporting store for business data. It does not decide whether an action was allowed, only records that it happened.

## API

Errors are JSON: `{ "error": { "code", "message", "details?" } }`.

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/health`, `/ready`, `/v1/info` | none | Liveness; readiness (database answers, cached 10 s; `status: degraded` with `chain: { ok: false, at, seq }` after a failed chain self-check); service identity (version, API version, capabilities, schema version, service-core version). |
| POST | `/v1/events` | write | Record one event. `201`, or `200` with `duplicate: true`. |
| POST | `/v1/events/batch` | write | `{ events: [...] }`, up to `MAX_BATCH`, one transaction. |
| GET | `/v1/events` | read | Newest first; filters `source`, `action`, `actionPrefix`, `outcome`, `actorType`, `actorId`, `targetType`, `targetId`, `ip`, `requestId`, `from`, `to`, `receivedFrom`, `receivedTo`; `order=seq` (default: ingestion order, which a writer cannot influence) or `order=at` (event time); `limit` ≤ 200, `cursor`. |
| GET | `/v1/events/:id` | read | One event. |
| GET | `/v1/events/export` | read | Same filters, oldest first by `seq` (`order=at` for event time), streamed as `format=ndjson` (default) or `csv`, capped by `EXPORT_MAX_ROWS`; the `X-Next-Cursor` trailer continues it with `cursor` (see "Export continuation"). |
| GET | `/v1/chain/head` | read | `{ seq, hash }` of the newest event. |
| GET | `/v1/chain/verify` | read | Recompute the chain over `fromSeq..toSeq` (default all, ≤ `VERIFY_MAX_ROWS`); also checks any anchor in range, if anchors are configured. |
| POST | `/v1/chain/acknowledgements` | admin | `{ seq, reason }`: accept an event an older version could not store as it hashed it and whose original cannot be proven, signed with the anchor key; see "Text that broke the chain". `201`. |
| GET | `/v1/chain/anchors` | read | Anchors, newest first (`limit` ≤ 200, `cursor`; `{ items, nextCursor }`). |
| GET | `/v1/chain/anchors/latest` | read | Most recent anchor; `404` if none written yet. |
| GET | `/.well-known/audit-anchor-key` | none | `{ current, previous: [...] }`: the current Ed25519 public key and every rotated-out one still accepted, PEM — verify an anchor with no database and no private key. `404` when anchors are not configured. |
| POST | `/v1/holds` | admin | Legal hold `{ source?, from, to, reason }`: events with `at` in `[from, to)` are never purged. `201`. |
| GET | `/v1/holds` | read | Holds, newest first (`limit` ≤ 200, `cursor`; `{ items, nextCursor }`). |
| DELETE | `/v1/holds/:id` | admin | Release a hold; the next retention run may delete what it protected. |
| GET | `/v1/stats` | read | Window aggregates for `hours` (default 24): outcomes, sources, top actions, actors, failures; plus `retention` (`held`, `retainedLonger`, `expiredKept`, whole store). |
| GET | `/metrics` | read | Prometheus text: totals, per source, last hour, oldest age, head seq, database size, chain self-check failures, anchor export failures, already-anchored heads, uptime. |

Error codes: `VALIDATION_FAILED`, `INVALID_EVENT`, `TIMESTAMP_INVALID`, `INVALID_CURSOR`, `RANGE_TOO_LARGE`, `INVALID_HOLD` (400); `UNAUTHORIZED` (401); `FORBIDDEN` (403); `EVENT_NOT_FOUND`, `HOLD_NOT_FOUND`, `NOT_FOUND` (404); `IDEMPOTENCY_MISMATCH`, `IDEMPOTENCY_IN_PROGRESS`, `NOT_ACKNOWLEDGEABLE` (409); `META_TOO_LARGE`, `BATCH_TOO_LARGE` (413); `QUOTA_EXCEEDED`, `RATE_LIMITED` (429). Full contract: [openapi.yaml](openapi.yaml).

### Recording from a service

```js
await fetch(`${process.env.AUDIT_URL}/v1/events`, {
  method: 'POST',
  headers: { authorization: `Bearer ${process.env.AUDIT_API_KEY}`, 'content-type': 'application/json' },
  body: JSON.stringify({
    id: `aud_${Date.now().toString(36)}${crypto.randomBytes(8).toString('hex')}`,
    action: 'user.disable',
    actor: { type: 'admin', id: adminId },
    target: { type: 'user', id: userId },
    ip: request.ip, requestId: request.id,
    meta: { reason },
  }),
});
```

A buffered, batching client with retries is in [examples/client-integration.md](examples/client-integration.md).

## Examples

Scenario walkthroughs for every feature live in [examples/](examples/README.md).

## Configuration

All settings come from environment variables and are validated at startup. See [.env.example](.env.example). Required: `AUDIT_API_KEYS` (`id:secret[:role]`, comma separated, secrets ≥ 32 chars; the platform roles `read`, `write`, `readwrite` (default), `admin`, which does everything `readwrite` does; a key without the role gets `403 FORBIDDEN` before the body is validated). `ANCHOR_WEBHOOK_URL` and `WEBHOOK_OUT_URL` must be `https`; `ALLOW_INSECURE_URLS=true` allows `http` for a local install.

`TRUSTED_PROXIES` (default empty) lists the reverse proxies whose `X-Forwarded-*` headers count: addresses and CIDR ranges, IPv4 and IPv6, comma separated, no host names. From a listed peer the client is the first address in `X-Forwarded-For`, from the right, that is not listed; the forwarding headers of any other peer are ignored and its socket address counts, so the service may be reachable directly and through a proxy. Behind atc-gateway list the address the gateway connects from (`127.0.0.1,::1` on one host, the container's fixed address in a Compose network), nothing in front of it, and never a range clients connect from. An unusable entry, or a leftover `TRUST_PROXY` or `TRUST_PROXY_HOPS`, stops the start.

| Variable | Default | Meaning |
|---|---|---|
| `AT_SKEW_PAST_MS` | `604800000` (7 days) | How far before receipt a client `at` may lie; older is `400 TIMESTAMP_INVALID`. `0` = unlimited. |
| `RETENTION_DAYS_BY_SOURCE` | empty | `source:days,...` overriding `RETENTION_DAYS` per source, e.g. `atc-auth:365,atc-payments:3650`. |
| `CHAIN_CHECK_HOURS` | `24` | Interval of the chain self-check (also run at start); `0` = off, max 720. |
| `CHAIN_FULL_CHECK_DAYS` | `7` | Once the last pass over the whole chain is this old, the next self-check reads every stored event again, not only the new ones; `0` = never, max 365. |
| `ALERT_WEBHOOK_URL` | empty | Where a failed self-check posts a signed alert. `https` (http only with `ALLOW_INSECURE_URLS=true`); its host must be in `TARGET_ALLOWED_HOSTS`. |
| `ALERT_WEBHOOK_SECRET` | empty | HMAC secret (≥ 32 chars) for the alert's `X-Audit-Signature`; required with the URL. |
| `ALERT_WEBHOOK_TIMEOUT_MS` | `5000` | Alert post budget (address lookup, connect and response together), 500-30 000. |
| `ANCHOR_EXPORT_DIR` | empty | Write each new anchor as a signed JSON file here (needs `ANCHOR_PRIVATE_KEY_PATH`); created at start, startup fails when it is not writable. |

Shutdown budget: the force-exit budget is 10 000 (request drain) + `ANCHOR_WEBHOOK_TIMEOUT_MS` + `ALERT_WEBHOOK_TIMEOUT_MS` (0 without `ALERT_WEBHOOK_URL`) + `WEBHOOK_OUT_TIMEOUT_MS` (5 000 when events are off) + 5 000 = 25 000 ms by default, 30 000 ms with the alert webhook on; PM2's `kill_timeout` (35 000) must stay above it when you raise any of these timeouts. This service is the audit sink and forwards nothing, so it has no `AUDIT_DRAIN_MS`. See [docs/READINESS.md](docs/READINESS.md).

## Security notes

- API keys compared in constant time; per-key rate limit; read/write separation; bodies capped at `BODY_LIMIT`; unknown fields rejected; `Cache-Control: no-store` on every response.
- `source` is derived from the key, never from the body. Client timestamps may not be more than `CLOCK_SKEW_SEC` in the future nor more than `AT_SKEW_PAST_MS` (seven days) in the past, so a writer cannot date an event out of the recent views; `receivedAt` is always the server clock and `receivedFrom`/`receivedTo` filter on it.
- Text SQLite does not give back as written, a NUL or half a surrogate pair, is refused with `400 INVALID_EVENT` in every id, name, `userAgent` and `requestId` (`details.field` names it), so no caller can break the chain. Inside `meta` it is allowed: the stored JSON escapes it.
- Hash chain over all stored fields with canonical JSON; verification detects modification, deletion and reordering. The chain has a single writer (one process per database).
- CSV export neutralises formula injection; exports and lists run under the read role only.
- Redaction is a safety net for accidental secrets in `meta`, not a substitute for not sending them. Meta nested deeper than 16 levels is refused with `400 INVALID_EVENT` while redaction is on (64 with it off), never stored half-redacted.
- Outbound calls (`ANCHOR_WEBHOOK_URL`, `ALERT_WEBHOOK_URL`) go through the SSRF guard: `https`, public addresses unless `TARGET_ALLOW_PRIVATE` (link-local and cloud metadata addresses are refused in every case), the alert host must be allowlisted. Each post is bounded by its timeout from the address lookup on, so a hanging DNS resolver cannot hold it (or shutdown) past the budget.
- Container runs as the unprivileged `node` user.

## Chain anchors

Optional, off by default (`ANCHOR_PRIVATE_KEY_PATH` unset). A periodic job (`ANCHOR_INTERVAL_MIN`,
default 60) signs the current chain head — `{ seq, hash, at }`, Ed25519 (`node:crypto`, no
dependency) — and records it in `anchors`. `GET /v1/chain/verify` then also checks every anchor in
its range against the hash it just recomputed for that seq (catches a tampered or forged anchor row
even if it doesn't check any live events itself) and the signature (catches a forged/corrupted
signature or one from a key this service doesn't recognise). Skips writing when the head hasn't
advanced since the last anchor — nothing new to attest to.

**Generate a key pair:** `npm run anchor-keygen -- keys/anchor` (writes `keys/anchor-private.pem`,
mode `0600`, and `keys/anchor-public.pem`; refuses to overwrite). Point `ANCHOR_PRIVATE_KEY_PATH` at
the private key; the service derives its own public key from it — the public file is for you to
publish, this service never reads it back.

**Verifying independently of this service:** `GET /.well-known/audit-anchor-key` returns the current
public key and the previous ones (`previous`, a list) as PEM, with each one's `keyId`. Given that,
an anchor's own fields (`seq`, `hash`, `at`, `keyId`, `signature`), and `node:crypto`'s `verify(null,
canonicalPayload, publicKey, signature)`, an external verifier needs neither this service's database
nor its private key — `AnchorSigner.fromPublicFiles` in this repo is exactly that, usable standalone.

**Key rotation:** generate a new pair under a new name, append the old public key to the file at
`ANCHOR_PREVIOUS_PUBLIC_KEY_PATH` (`cat keys/anchor-public.pem >> keys/anchor-previous.pem`), point
`ANCHOR_PRIVATE_KEY_PATH` at the new key and restart. That file holds one PEM block per rotated-out key,
as many as you need; it may hold Ed25519 public keys only, anything else stops the start. New anchors sign
with the new key; old anchors keep verifying as long as the key that signed them is in the file. Append,
do not replace. Verification reads the anchors and acknowledgements of stored events, so a key can go once
every event received before its rotation has been purged by retention (longer source windows and holds
included). Dropping it earlier makes every stored anchor it signed fail verification by this service
("unrecognised key", also in the self-check), though the signatures themselves remain valid against the old
public key file if you kept a copy.

**External anchoring — what `ANCHOR_WEBHOOK_URL` does and does not give you.** Setting it makes
`Anchorer` also `POST` each anchor to that URL, best-effort (a failure is logged, never blocks or
invalidates the anchor, which is already durably written to this service's own database first). `verify`
reports a chain that is shorter than its latest local anchor (events removed from the end), but a
restore of an older snapshot takes the anchors table back with it: only a copy of the anchors kept
outside this host catches that. This
is genuinely *a copy landing somewhere outside this service's own `DATA_DIR`* — not the SQLite file,
not a second file in the same directory, which is not an external trust boundary at all (anyone who
can tamper with the database can tamper with a second local file the same way, in the same
transaction, undetected). What it is **not**, automatically, is independent corroboration: if the
same operator (or the same compromised credentials) controls both this service and whatever answers
at `ANCHOR_WEBHOOK_URL`, an attacker who can rewrite the chain here can rewrite the copy there too,
in sync, and the anchor "confirms" a rewritten history just as confidently as a real one. Genuine
external trust needs a receiving system operated independently of whoever operates this service —
a separate team, a separate credential boundary, ideally a separate organisation (a public
transparency log, a customer's own system, a third-party attestation service). This codebase does
not provide, and does not claim to provide, such a destination; `ANCHOR_WEBHOOK_URL` is the
mechanism to reach one you already trust, not a source of trust by itself. There is no built-in
"external" destination and none is faked here.

## Export continuation

`GET /v1/events/export` streams at most `EXPORT_MAX_ROWS` rows in `seq` order and ends with an HTTP
trailer, `X-Next-Cursor`, naming the last row it sent. Send it back as `cursor` with the same filters to
get the next page; a page shorter than `X-Export-Max-Rows` reached the end at the time it ran, and a later
call with the same cursor picks up what arrived since. Events ingested while a page streams get higher
`seq`s, so pages never skip or repeat a row (`test/export.test.js`). With `order=at` the cursor continues
by `(at, seq)`, which can miss a late event dated before the cursor; use the default `order=seq` for
complete incremental exports. Trailers need HTTP/1.1 chunked responses end to end: a proxy that drops
them leaves the client with the rows only, and it restarts from the last cursor it received. Clients that
cannot read trailers (browser `fetch`, the console) send `limit=<rows>`: the page end is looked up first
and `X-Next-Cursor` comes as a plain header before the body as well (exact by `seq`; with `order=at` a
late backdated event can still slip between the lookup and the stream). See
[examples/export.md](examples/export.md).

## Legal holds and per-source retention

`RETENTION_DAYS` is the default; `RETENTION_DAYS_BY_SOURCE=atc-auth:365,atc-payments:3650` gives single
sources their own window (longer or shorter). An `admin` key places a legal hold with
`POST /v1/holds { source?, from, to, reason }`: events whose `at` lies in `[from, to)` (of that source, or of
every source) are never purged until `DELETE /v1/holds/:id` releases it. At most 100 holds exist at once
(`429 QUOTA_EXCEEDED`).

Retention still removes only a prefix of the chain, so nothing a hold or a longer window keeps can leave a
gap: the purge stops at the first event that must stay, and everything after it stays too. `/v1/stats`
reports the cost under `retention`: `held` (events inside a hold), `retainedLonger` (past
`RETENTION_DAYS`, kept by a longer source window) and `expiredKept` (past their own retention, still
stored). Placing and releasing a hold are recorded in the chain itself as `atc-audit.hold.create` /
`atc-audit.hold.delete` (source `atc-audit`, actor the key id, the range in `meta`; the free-text reason
stays in the hold). This service is the audit sink, so it records these in its own chain instead of
forwarding them through an `AuditClient` route config as the other services do. See
[examples/legal-holds.md](examples/legal-holds.md).

## Chain self-check

Every `CHAIN_CHECK_HOURS` (default 24, and once at start) the service runs `verify()` over the events
appended since the last passing check, in `VERIFY_MAX_ROWS` chunks, and confirms that the last row it
verified still has the same hash; the position is stored in the database (`chain_check`), so a restart
continues where it stopped. `verify()` also fails when the latest anchor is newer than the head (events
removed from the end, e.g. after restoring an old snapshot).

That alone would miss an event changed after it was verified. So once the last complete pass is
`CHAIN_FULL_CHECK_DAYS` old (default 7), the check goes on over every stored event from the oldest one. The
pass yields to other work every 2 000 rows and keeps its place in the database, so a restart continues it, and
one that failed fails again until the row is repaired. `audit_chain_full_check_age_seconds` is the time since
the last complete pass: a change to an old event is noticed at the latest that many days later, or at any
time with `GET /v1/chain/verify`. A failure:

- turns `/ready` into `200 { status: 'degraded', chain: { ok: false, at, seq } }` until a later check passes;
- increments `audit_chain_check_failures_total` (and sets `audit_chain_check_ok 0`);
- posts one alert per failure episode to `ALERT_WEBHOOK_URL` when set, again after 1, 5, 15 and then every 60 minutes until the receiver answers 2xx:
  `{ type: 'audit.chain_check_failed', service, at, seq, reason }` with
  `X-Audit-Signature: t=<unix seconds>,v2=<hex>`, `v2 = HMAC-SHA256(ALERT_WEBHOOK_SECRET, "<t>.POST\n<path?query>\n<body>")`.

See [examples/chain-self-check.md](examples/chain-self-check.md).

## Text that broke the chain

Versions before 1.50 accepted a NUL and half a surrogate pair in actor and target ids and names, `userAgent`
and `requestId`. The hash covered the text as received, but SQLite reads such text back differently, so
verification failed at that event and never looked past it. Verification now tells three cases apart:

- **Proven** (`exceptions`, kind `proven`). A text with a NUL is stored whole, only a plain read ends early.
  Half a surrogate pair was stored as U+FFFD, and the original is one of 2 048 characters: the service puts
  each back until the event gives its hash. A match proves the event unchanged; the entry shows the original
  `text`. One lost character is always found, several when they are the same one, among up to 8 U+FFFD. This
  needs no key and nobody has to do anything.
- **Acknowledged** (`exceptions`, kind `acknowledged`). With several different lost characters nothing can be
  proven. After comparing the event with the caller's own records, an `admin` key accepts it with
  `POST /v1/chain/acknowledgements { seq, reason }`.
- **Broken** (`ok: false`, `firstBroken`). Everything else.

An acknowledgement is an event in the chain (`atc-audit.chain.acknowledge`) signed with the anchor key over
`{ type, seq, eventHash, contentHash, at, by, reason }`, so it needs `ANCHOR_PRIVATE_KEY_PATH`; without an anchor
key such an event stays broken. Every verification checks the signature again, and the limits too: the event
was received before the upgrade and holds at least two U+FFFD in one of the columns named above (with one, a
failed search means that the content was changed). The hash chain has no key, so whoever can write the
database file could append an unsigned acknowledgement, or copy a signature from another event: neither counts.
A later change of an acknowledged event fails again, an event is acknowledged once, and it stays listed by
every verification that covers it. Whoever holds the anchor key can sign acknowledgements as they can sign
anchors. A rotated-out key must stay in `ANCHOR_PREVIOUS_PUBLIC_KEY_PATH` as long as an event acknowledged
with it is stored. Stored events are never rewritten. See [examples/chain-recovery.md](examples/chain-recovery.md).

## Anchor export

With `ANCHOR_EXPORT_DIR` set (anchors on), every new anchor is also written as
`anchor-<seq, 16 digits>.json`: `{ format, service, seq, hash, at, atMs, algorithm, keyId, payload, signature }`,
where `signature` is the Ed25519 signature made with the key at `ANCHOR_PRIVATE_KEY_PATH` over `payload`
(canonical `{"at","hash","seq"}`), verifiable with only the public key from
`/.well-known/audit-anchor-key`. Files are written atomically (temporary file, fsync, rename), never
rewritten, and the latest anchor's file is rewritten on the next tick if someone removed it. A failed
write is logged and counted (`audit_anchor_export_failures_total`, written files in `audit_anchor_exports_total`); the anchor itself is already stored. An empty chain (no event yet, head seq 0) is never anchored, so no `anchor-0000000000000000.json` is written.
`GET /v1/chain/anchors` lists the same anchors, cursor-paged.

Why an external copy matters: the anchors table lives in the same SQLite file as the events. Whoever can
rewrite the events can rewrite the anchors with them, and restoring an older snapshot rolls both back
together, so local anchors alone cannot prove that history was not replaced or cut short. The directory is
only the hand-off point: have a system you do not operate with the same credentials (a backup job into a
write-once bucket, another team's collector) pick the files up. Comparing those copies with
`GET /v1/chain/verify` and `/v1/chain/head` is what reveals a rewound or rewritten chain. See
[examples/chain-anchors.md](examples/chain-anchors.md).

## Code layout

Class-based; dependencies are injected through constructors, `src/application.js` is the composition root.

| Class | File | Role |
|---|---|---|
| `Application` | `src/application.js` | Wiring, startup, graceful shutdown |
| `Config` | `src/config.js` | Validated environment, key roles, redaction list |
| `Database` | `src/db.js` | SQLite connection, migrations, transactions |
| `Canonical`, `HashChain` | `src/chain.js` | Deterministic JSON and chain hashing/verification |
| `LostText` | `src/lost-text.js` | Search for the half surrogate pair SQLite replaced with U+FFFD |
| `Redactor` | `src/redactor.js` | Sensitive-key replacement in metadata |
| `EventStore`, `FilterSql` | `src/store/event-store.js` | Append, query, iterate, purge with checkpoints, aggregates |
| `AuditService` | `src/domain/audit-service.js` | Normalisation, ingest, listing, verification, stats |
| `Counters` | `src/store/counters.js` | Persistent `/metrics` `*_total` counters in the `settings` table |
| `AuditError` | `src/domain/errors.js` | Error codes and HTTP statuses |
| `AuditApi`, `ApiKeyAuth`, `Schemas`, `Views`, `Exporter` | `src/http/` | Fastify routes, roles, shapes, streaming export |
| `Maintenance` | `src/maintenance.js` | Hourly retention purge |
| `AnchorSigner` | `src/crypto/anchor-signer.js` | Ed25519 sign/verify for chain anchors and acknowledgements, key rotation |
| `Anchorer` | `src/anchorer.js` | Periodic job: sign and record an anchor over the current head |
| `AnchorWebhook` | `src/anchor-webhook.js` | Optional best-effort external push of each anchor |
| `AnchorExport` | `src/anchor-export.js` | Atomic, signed anchor files under `ANCHOR_EXPORT_DIR` |
| `ChainCheck`, `ChainCheckState` | `src/chain-check.js`, `src/store/chain-check-state.js` | Scheduled chain self-check (new events, periodically all) and its stored position |
| `AlertWebhook` | `src/alert-webhook.js` | v2-signed self-check alert to `ALERT_WEBHOOK_URL` |
| `RetentionPolicy` | `src/retention.js` | Global and per-source retention cutoffs |
| `HoldStore` | `src/store/hold-store.js` | Legal holds |
| `AnchorKeyGenerator` | `scripts/anchor-keygen.js` | Anchor signing key pair |

## Out of scope by design

- Alerting and forwarding beyond the chain self-check alert and `ops.audit.denied_spike` (per-event webhooks, SIEM push): consume `/v1/events` or `/v1/events/export` from your alerting tool, or schedule exports with the continuation cursor.
- Full-text search inside `meta`: index the identifiers you filter on as `actor`/`target`/`requestId`; run ad-hoc analysis on exports.
- Multi-writer or clustered storage: one process per SQLite file keeps the chain linear. Run one instance per environment.

## Audit events

This service is the sink, not a producer — see "Model" above for the event shape and "API" for how
callers record events (`POST /v1/events`, `POST /v1/events/batch`). It does not run an `AuditClient`
against itself; there is nowhere else to forward to. Every other service in the workspace
authenticates with a `write`-role key from `AUDIT_API_KEYS` and posts its own write and security
events here. Its own operator writes (legal holds) are appended to its own chain under source
`atc-audit`: `atc-audit.hold.create`, `atc-audit.hold.delete` (meta: `holdSource`, `from`, `to`; never the
reason) and `atc-audit.chain.acknowledge` (meta: `seq`, `eventHash`, `contentHash`, `reason`, `keyId`, `signature`). See [examples/audit-events.md](examples/audit-events.md).

## Events

With `WEBHOOK_OUT_URL` and `WEBHOOK_OUT_API_KEY` set, the service publishes `ops.audit.denied_spike` when one source records `DENIED_SPIKE_THRESHOLD` (default 20) or more `denied` events inside `DENIED_SPIKE_WINDOW_SEC` (default 60). Best effort; see [examples/events.md](examples/events.md).

## Scaling model

**B — single-node stateful.** One process owns the SQLite chain. The append path (`BEGIN IMMEDIATE`
around reading the current head and inserting) is what keeps the chain from forking within that
process; running two processes against the same file is not the deployment model this is built or
tested for.

## Observability

Accepts an inbound `X-Request-Id` of up to 128 characters (a longer one is replaced by a fresh id; an internal service, reached only from other
services) and logs it via Fastify's default request logging. Also parses an inbound `traceparent`,
trusted only from one of the `TRUSTED_PROXIES` — the caller's trace-id is continued with a fresh span-id for
this hop, both logged as `traceId`/`spanId` via `@atc-web/atc-service-core`'s `registerRequestContext`.
The outbound calls this service can make — `ANCHOR_WEBHOOK_URL` and `ALERT_WEBHOOK_URL`, when
configured — do not carry a trace header either, since they post a signed anchor record or a signed alert
to an external, operator-configured target, not a request being proxied (proven by a security-regression test — see
[OBSERVABILITY.md](../atc-stack/docs/OBSERVABILITY.md)).
`/metrics` is database-derived: the gauges are computed at request time, and every `*_total` counter (`audit_chain_check_failures_total`, `audit_anchors_written_total`, `audit_anchor_already_anchored_total`, `audit_anchor_exports_total`, `audit_anchor_export_failures_total`, `audit_holds_created_total`, `audit_holds_deleted_total`, `audit_retention_deleted_total`, `audit_breaks_acknowledged_total`, `events_publish_total{result}`) is a row in the `settings` table, so a restart does not reset it. Counters that count a row (anchors written, holds, retention deletions) move in the same transaction as that row. `audit_events_total` is a gauge of the stored events, not a counter.

## Backup / restore

Back up the database file; the whole point of the chain is that a restore from an incomplete
backup is detectable (`GET /v1/chain/verify` will report a gap) rather than silently wrong. Use
`stack backup`/`stack restore` from the workspace root (see `atc-stack/docs/UPGRADE.md`) to do this
consistently alongside the rest of the stack — when anchors are configured (`ANCHOR_PRIVATE_KEY_PATH`
set), `stack backup` includes the anchor signing key pair (and the file with the previous public
keys) in the same snapshot as the database, resolved from the real configured path, the same way
`atc-auth` backs up its JWT keys (see `atc-stack/docs/BACKUP.md`, "Anchor key backup semantics" — the exact
path is not assumed to be `keys/`, and a path pointing outside this service's own folder is
deliberately excluded rather than followed). On every start, before applying a pending migration to
an existing database, the service itself also snapshots the file to `DB_PATH.pre-v<N>-<timestamp>`
(directory overridable with `DB_BACKUP_DIR`) — a manual last resort if `stack restore` is unavailable.
Losing the private key entirely (outside a `stack backup`/`stack restore` round-trip — e.g. it was
never backed up, or anchoring was only enabled after the fact) means no *new* anchor can ever be
signed under that `keyId` again (generate a fresh pair and treat it as a rotation), though every
anchor already written and verified stays valid. **A `stack backup` snapshot with anchoring
configured contains real private key material — see `atc-stack/docs/BACKUP.md`'s security note before
treating it as an ordinary data export.**

**Rollback limitations:** none of the migrations are reversible; to roll back, restore the
pre-migration copy (or a `stack backup` snapshot taken before the upgrade) and run the previous
version of this service against it. A restore rewinds the chain — always re-run `/v1/chain/verify`
afterward; if it rewinds past the most recent anchor(s), those anchors now describe a head that no
longer exists — `verify()` only ever checks anchors inside the range you ask it to check, so this is
visible (the anchor simply won't be in range after a rewind to before it), not silently wrong.

See [docs/READINESS.md](docs/READINESS.md) for the full contract.

## License

MIT, see [LICENSE](LICENSE).
