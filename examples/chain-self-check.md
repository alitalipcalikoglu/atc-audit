# Chain self-check

The service verifies its own chain on a schedule, so a tampered or truncated log is noticed without anyone calling `GET /v1/chain/verify`.

## Configure

```bash
CHAIN_CHECK_HOURS=24                      # 0 = off; also runs once at start
CHAIN_FULL_CHECK_DAYS=7                   # every event again once the last full pass is this old; 0 = never
ALERT_WEBHOOK_URL=https://alerts.example.com/hooks/audit?env=prod
ALERT_WEBHOOK_SECRET=<openssl rand -hex 32>
ALERT_WEBHOOK_TIMEOUT_MS=5000
TARGET_ALLOWED_HOSTS=alerts.example.com   # the alert host must be listed
```

Each run verifies the events appended since the last passing check (in `VERIFY_MAX_ROWS` chunks) and confirms the last verified row still has the hash it had. The position is stored in the database, so a restart continues where it left off.

An event edited after its first check is found by the pass over the whole chain, which follows the normal check once the last one is `CHAIN_FULL_CHECK_DAYS` old. It yields every 2 000 rows, survives restarts, and `audit_chain_full_check_age_seconds` says how long ago the last one completed. Lower the number of days to hear of a change sooner; a few million rows take minutes of background work.

## Healthy

```bash
curl -s $AUDIT/ready
```

```json
{ "status": "ok", "chain": { "ok": true, "at": "2026-12-14T03:00:00.004Z", "seq": 1204411 } }
```

## After a failure

```json
{ "status": "degraded", "chain": { "ok": false, "at": "2026-12-14T03:00:00.004Z", "seq": 88120 } }
```

`/ready` stays `200` (the database works) but says `degraded` until a later check passes. `/metrics` shows `audit_chain_check_failures_total` rising and `audit_chain_check_ok 0`; the log has `chain self-check failed` with the reason.

The alert, once per failure episode, posted again after 1, 5, 15 and then every 60 minutes until the receiver answers 2xx:

```http
POST /hooks/audit?env=prod HTTP/1.1
Content-Type: application/json
User-Agent: atc-audit-alert/1.0
X-Audit-Signature: t=1797217200,v2=5d1f…

{"type":"audit.chain_check_failed","service":"atc-audit","at":"2026-12-14T03:00:00.004Z","seq":88120,"reason":"hash mismatch at seq 88120"}
```

Verify it on the receiver (Node):

```js
import { createHmac, timingSafeEqual } from 'node:crypto';

function verify(secret, header, method, pathWithQuery, rawBody, toleranceSec = 300) {
  const [tPart, ...tags] = header.split(',');
  const t = Number(tPart.slice(2));
  if (!Number.isInteger(t) || Math.abs(Date.now() / 1000 - t) > toleranceSec) return false;
  const expected = createHmac('sha256', secret).update(`${t}.${method}\n${pathWithQuery}\n${rawBody}`).digest();
  return tags.some((p) => p.startsWith('v2=') && timingSafeEqual(Buffer.from(p.slice(3), 'hex'), expected));
}
```

## What fails a check

- A stored event was edited, deleted from the middle or reordered (`hash mismatch at seq N`, `seq N is missing`).
- The last verified row no longer has its hash (`the chain was rewritten`).
- The head is behind the last verified seq or behind the latest anchor (`events were removed from the end`), e.g. after restoring an old snapshot.
- An anchor in range does not match or its signature is invalid (anchors on).

## Pitfalls

- After an upgrade from a version before 1.50, a `hash mismatch` can come from text that version could not store faithfully instead of tampering: see [chain recovery](chain-recovery.md).
- An intentional restore of an older snapshot fails the next check by design. Confirm the restore was intended, then compare with your exported anchors ([chain anchors](chain-anchors.md)); `/ready` returns to `ok` once a check passes, which needs the head to grow past the latest anchor again.
- An undelivered alert is logged and repeated while the process runs and the chain still fails; a restart checks again and starts a new episode, so a receiver may see the same failure twice. Alert on `audit_chain_check_ok == 0` in your monitoring as well.
- `http://` alert URLs work only with `ALLOW_INSECURE_URLS=true` (a local install); private addresses need `TARGET_ALLOW_PRIVATE=true`.
