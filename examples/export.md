# Exporting

`GET /v1/events/export` streams every matching event oldest first by `seq` (ingestion order; `order=at` sorts by event time instead), using the same filters as [querying](query.md). Nothing is buffered server-side, so a million-row export uses constant memory.

## NDJSON (default)

One JSON object per line, the same shape as `GET /v1/events/:id`.

```bash
rcurl "$AUDIT/v1/events/export?from=2026-09-01T00:00:00Z&to=2026-10-01T00:00:00Z" -o audit-2026-09.ndjson
head -1 audit-2026-09.ndjson | jq .
```

## CSV

```bash
rcurl "$AUDIT/v1/events/export?format=csv&source=atc-auth" -o auth.csv
```

Columns: `seq,id,at,receivedAt,source,action,outcome,actorType,actorId,actorName,targetType,targetId,targetName,ip,userAgent,requestId,meta,prevHash,hash`. `meta` is the canonical JSON string. Cells that start with `=`, `+`, `-`, `@` are prefixed with `'` so the file cannot inject formulas when opened in a spreadsheet.

## Limits and continuation

The response carries `X-Export-Max-Rows` (`EXPORT_MAX_ROWS`, default 100 000); an export stops at that many rows. After the last row the server sends an HTTP trailer, `X-Next-Cursor`, naming the last row it streamed. Send it back as `cursor`, with the same filters, to continue:

```bash
cursor=""
while :; do
  rcurl -D headers.txt --raw "$AUDIT/v1/events/export?source=atc-auth${cursor:+&cursor=$cursor}" -o page.ndjson
  # curl prints trailers into the header dump after the body (curl >= 7.64).
  cat page.ndjson >> auth.ndjson
  rows=$(wc -l < page.ndjson)
  cursor=$(grep -i '^x-next-cursor:' headers.txt | tail -1 | cut -d' ' -f2 | tr -d '\r')
  [ "$rows" -lt 100000 ] && break
done
echo "resume later with cursor=$cursor"
```

In Node, read `res.trailers['x-next-cursor']` after the `end` event of `http.get`. `fetch` does not expose trailers: send `limit=<rows>` instead and read `X-Next-Cursor` from the plain response headers (the page end is looked up before the body streams; the trailer still follows):

```bash
rcurl -D headers.txt "$AUDIT/v1/events/export?source=atc-auth&limit=5000" -o page.ndjson
grep -i '^x-next-cursor:' headers.txt | head -1
```

What to expect:

- Pages never skip or repeat a row, even while producers keep writing: new events get higher `seq`s and land on a later page.
- A page with fewer rows than `X-Export-Max-Rows` reached the end at the time it ran; the same cursor later returns only what arrived since, so a nightly job can keep exporting incrementally.
- Nothing new: an empty body and the same cursor back. No rows and no cursor sent: an empty trailer.
- A cursor that does not decode is `400 INVALID_CURSOR`.

Pitfalls:

- With `order=at` the cursor continues by `(at, seq)`: an event arriving later with an earlier `at` falls before the cursor and is missed. Keep the default `order=seq` for complete exports.
- A reverse proxy that strips trailers (or turns the response into a non-chunked one) loses the cursor; the rows still arrive. Export directly against the service, or restart from the last cursor you stored.
- A connection cut mid-stream sends no trailer: keep the cursor from the previous page and drop rows whose `seq` you already have.

## Verifying an export offline

Every line carries `prevHash` and `hash`; with a contiguous `seq` range you can recompute the chain without the service. The hash input is documented in [chain verification](chain-verification.md).
