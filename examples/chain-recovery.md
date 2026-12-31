# Chain recovery

Versions before 1.50 accepted a NUL or half a surrogate pair in ids, names, `userAgent` and `requestId`. SQLite reads such text back differently from how it was hashed, so `GET /v1/chain/verify` reported tampering at that event and `/ready` stayed `degraded`. Today such an event is refused:

```bash
wcurl -X POST $AUDIT/v1/events -d '{"action":"order.create","actor":{"type":"user","id":"u1","name":"a\u0000b"}}'
```

```json
{ "error": { "code": "INVALID_EVENT", "message": "events[0].actor.name contains a NUL or half a surrogate pair", "details": { "index": 0, "field": "actor.name" } } }
```

## An event with a NUL: nothing to do

The stored bytes are complete, so the upgraded service proves the event intact and says which text a plain read cuts short:

```json
{ "ok": true, "checked": 903, "...": "…", "exceptions": [ { "seq": 412, "id": "evt_mxmj1k2a0f3c9e7b1d2a4c6e", "kind": "nul_text", "text": { "target_id": "a\u0000b" } } ] }
```

`/ready` returns to `ok` with the check at start.

## An event with half a surrogate pair: compare, then acknowledge

U+FFFD was stored in its place and the original is lost. Verification still stops there:

```bash
rcurl $AUDIT/v1/chain/verify | jq '{ok, firstBroken, reason}'
```

```json
{ "ok": false, "firstBroken": 517, "reason": "hash mismatch at seq 517" }
```

1. Read the event and compare it with the caller's own records (its database, its log for the `requestId`). Everything but the `�` must be right.

   ```bash
   rcurl $AUDIT/v1/events/export | jq 'select(.seq == 517)'
   ```

2. Acknowledge it with an `admin` key. The reason stays in the chain for good.

   ```bash
   acurl -X POST $AUDIT/v1/chain/acknowledgements -d '{"seq":517,"reason":"surrogate in the user name, compared with the shop database"}'
   ```

   ```json
   { "acknowledgement": { "seq": 517, "id": "evt_mxmk7h3b1a4d0f8c2e3b5d7f", "kind": "acknowledged", "eventId": "evt_mxzq2c5d3e6f1a9b4c7d8e0f", "by": "atc-console", "at": "2026-12-31T10:00:00.000Z", "reason": "surrogate in the user name, compared with the shop database" } }
   ```

3. Verify again. The next such event, if any, is the new `firstBroken`; repeat until `ok` is `true`. The chain self-check runs again after each acknowledgement, so `/ready` follows by itself.

Every verification that covers the event lists the acknowledgement under `exceptions` from now on, and the chain holds it as `atc-audit.chain.acknowledge` (see [audit events](audit-events.md)).

## What cannot be acknowledged

```json
{ "error": { "code": "NOT_ACKNOWLEDGEABLE", "message": "seq 88 holds no replaced character, so its content was changed", "details": { "seq": 88 } } }
```

`409` means the defect does not explain the mismatch: no U+FFFD in the event, received after the upgrade, neighbours changed or removed, or acknowledged before and changed since. Treat it as tampering and compare with a backup and your exported [anchors](chain-anchors.md).

## Pitfalls

- Do not acknowledge without comparing: the acknowledgement says that you accept the content the event has now.
- An entry in `exceptions` that nobody on your team made deserves the same attention as a failed verification.
- The event itself is never rewritten; its text keeps the U+FFFD, and exports show text with a NUL up to the NUL.
