# Legal holds

A legal hold keeps every event whose `at` lies in `[from, to)` (of one source, or of all) from being deleted by retention, until the hold is released. Placing and releasing need an `admin` key; listing needs `read`.

## Place a hold

```bash
acurl -X POST "$AUDIT/v1/holds" -d '{
  "source": "atc-payments",
  "from": "2026-03-01T00:00:00Z",
  "to": "2026-07-01T00:00:00Z",
  "reason": "Dispute 2026-117, counsel request of 2026-12-10"
}'
```

`201`, `Location: /v1/holds/hld_…`:

```json
{ "hold": { "id": "hld_mxmj1k2a0f3c9e7b1d2a4c6e", "source": "atc-payments", "from": "2026-03-01T00:00:00.000Z", "to": "2026-07-01T00:00:00.000Z", "reason": "Dispute 2026-117, counsel request of 2026-12-10", "createdBy": "atc-console", "createdAt": "2026-12-14T09:12:44.120Z" } }
```

Omit `source` to hold every source in the range. `reason` is required (1-500 characters).

## List and release

```bash
rcurl "$AUDIT/v1/holds?limit=50" | jq '.items[] | {id, source, from, to}'
rcurl "$AUDIT/v1/holds?limit=50&cursor=<nextCursor>"
acurl -X DELETE "$AUDIT/v1/holds/hld_mxmj1k2a0f3c9e7b1d2a4c6e"   # 200 { hold }
```

Releasing is final for what the hold protected: the next hourly retention run may delete it.

## What to expect

- Both actions land in the chain: `GET /v1/events?source=atc-audit` shows `atc-audit.hold.create` and `atc-audit.hold.delete` with actor `{ type: "key", id: "<key id>" }`, target `{ type: "hold", id }` and the range in `meta`. The reason is not copied into the event.
- `/v1/stats` → `retention.holds` (count) and `retention.held` (events inside any hold).
- Retention still removes only a prefix of the chain, so a hold also keeps every event after the first one it covers (`retention.expiredKept`). A long-standing hold on old data therefore pins everything newer: release holds you no longer need.

## Errors

| Status | Code | When |
|---|---|---|
| 400 | `INVALID_HOLD` | `to` is not after `from` |
| 400 | `VALIDATION_FAILED` | Unknown field, bad date, empty or too long `reason`, bad `source` |
| 403 | `FORBIDDEN` | The key is not `admin` (checked before the body) |
| 404 | `HOLD_NOT_FOUND` | Releasing an id that does not exist (or was already released) |
| 429 | `QUOTA_EXCEEDED` | 100 holds already exist |

Pitfall: the range is on the event time `at`, which producers set (bounded by `CLOCK_SKEW_SEC` and `AT_SKEW_PAST_MS`). To hold "what arrived during an incident", widen the range by those bounds.
