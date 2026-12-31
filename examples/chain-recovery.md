# Chain recovery

Versions before 1.50 accepted a NUL or half a surrogate pair in ids, names, `userAgent` and `requestId`. SQLite reads such text back differently from how it was hashed, so `GET /v1/chain/verify` reported tampering at that event and `/ready` stayed `degraded`. Today such an event is refused:

```bash
wcurl -X POST $AUDIT/v1/events -d '{"action":"order.create","actor":{"type":"user","id":"u1","name":"a\u0000b"}}'
```

```json
{ "error": { "code": "INVALID_EVENT", "message": "events[0].actor.name contains a NUL or half a surrogate pair", "details": { "index": 0, "field": "actor.name" } } }
```

## Proven events: nothing to do

A NUL is stored but cuts a plain read short; half a surrogate pair was replaced by U+FFFD. The upgraded service reads the stored bytes and tries every character that U+FFFD can stand for until the event gives its hash. That proves the event unchanged, and `text` shows it as it was sent:

```json
{ "ok": true, "checked": 903, "...": "…", "exceptions": [
  { "seq": 412, "id": "evt_mxmj1k2a0f3c9e7b1d2a4c6e", "kind": "proven", "text": { "target_id": "a\u0000b" } },
  { "seq": 517, "id": "evt_mxmk7h3b1a4d0f8c2e3b5d7f", "kind": "proven", "text": { "actor_name": "Ada \ud83d" } } ] }
```

`/ready` returns to `ok` with the check at start.

## Several different lost characters: compare, then acknowledge

There the search cannot decide, and verification still stops:

```bash
rcurl $AUDIT/v1/chain/verify | jq '{ok, firstBroken, reason}'
```

```json
{ "ok": false, "firstBroken": 640, "reason": "hash mismatch at seq 640" }
```

1. Read the event and compare it with the caller's own records (its database, its log for the `requestId`). Everything but the `\ufffd` must be right.

   ```bash
   rcurl $AUDIT/v1/events/export | jq 'select(.seq == 640)'
   ```

2. Acknowledge it with an `admin` key. This needs a configured anchor key (`ANCHOR_PRIVATE_KEY_PATH`, see [chain anchors](chain-anchors.md)), which signs the acknowledgement. The reason stays in the chain for good.

   ```bash
   acurl -X POST $AUDIT/v1/chain/acknowledgements -d '{"seq":640,"reason":"cut emoji in the user agent, compared with the shop log"}'
   ```

   ```json
   { "acknowledgement": { "seq": 640, "id": "evt_mxmm0c2e4a6b8d1f3a5c7e9b", "kind": "acknowledged", "eventId": "evt_mxzq2c5d3e6f1a9b4c7d8e0f", "by": "atc-console", "at": "2026-12-31T10:00:00.000Z", "reason": "cut emoji in the user agent, compared with the shop log" } }
   ```

3. Verify again. The next such event, if any, is the new `firstBroken`; repeat until `ok` is `true`. The chain self-check runs again after each acknowledgement, so `/ready` follows by itself.

Every verification that covers the event checks the signature and lists the acknowledgement under `exceptions` from now on, and the chain holds it as `atc-audit.chain.acknowledge` (see [audit events](audit-events.md)).

## What cannot be acknowledged

```json
{ "error": { "code": "NOT_ACKNOWLEDGEABLE", "message": "seq 88 holds one replaced character and no original gives its hash, so its content was changed", "details": { "seq": 88 } } }
```

`409` also comes for an event that is proven or intact, that has no U+FFFD in an actor or target id or name, `userAgent` or `requestId`, that was received after the upgrade, whose neighbours were changed or removed, or that was acknowledged before and changed since. Unless the event is intact or proven, treat it as tampering and compare with a backup and your exported [anchors](chain-anchors.md). Without an anchor key the message names `ANCHOR_PRIVATE_KEY_PATH`.

## Pitfalls

- Do not acknowledge without comparing: the acknowledgement says that you accept the content the event has now.
- Rows written into the database by hand do not count as acknowledgements: only a signature by the current anchor key or one in `ANCHOR_PREVIOUS_PUBLIC_KEY_PATH` over this event and this content does.
- After an anchor key rotation keep the old public key in that file while events acknowledged with it are stored; without it they are broken again.
- The event itself is never rewritten; its text keeps the U+FFFD, and exports show text with a NUL up to the NUL.
