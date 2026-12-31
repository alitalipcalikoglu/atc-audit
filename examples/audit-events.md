# Audit events

This service is the audit sink: other services post their write and security events to it, and it has no `AuditClient` of its own. Its own operator writes are appended to its own chain instead, under source `atc-audit`.

| Action | When | Actor | Target | Meta |
|---|---|---|---|---|
| `atc-audit.hold.create` | `POST /v1/holds` | `{ type: "key", id: <key id> }` | `{ type: "hold", id: "hld_…" }` | `{ holdSource, from, to }` |
| `atc-audit.hold.delete` | `DELETE /v1/holds/:id` | `{ type: "key", id: <key id> }` | `{ type: "hold", id: "hld_…" }` | `{ holdSource, from, to }` |
| `atc-audit.chain.acknowledge` | `POST /v1/chain/acknowledgements` | `{ type: "key", id: <key id> }` | `{ type: "event", id: "evt_…" }` | `{ seq, eventHash, contentHash, reason, keyId, signature }` |

```bash
rcurl "$AUDIT/v1/events?source=atc-audit&actionPrefix=atc-audit.hold." | jq '.items[] | {action, actor, target, meta, at}'
```

```json
{ "action": "atc-audit.hold.create", "actor": { "type": "key", "id": "atc-console" }, "target": { "type": "hold", "id": "hld_mxmj1k2a0f3c9e7b1d2a4c6e" }, "meta": { "from": "2026-03-01T00:00:00.000Z", "holdSource": "atc-payments", "to": "2026-07-01T00:00:00.000Z" }, "at": "2026-12-14T09:12:44.120Z" }
```

What to expect: the hold and its event are written in one transaction, so a hold never exists without its record. The free-text `reason` stays in the hold (`GET /v1/holds`), never in the event. These events are subject to retention like any other; a hold covering them keeps them.

Pitfall: no caller key may have the id `atc-audit` (startup refuses it), so nobody else can write under this source.
