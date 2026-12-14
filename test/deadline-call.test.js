import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { NetGuard } from '@atc-web/atc-service-core/http';
import { AlertWebhook } from '../src/alert-webhook.js';
import { AnchorWebhook } from '../src/anchor-webhook.js';

/** A receiver counting requests, and a lookup that answers 127.0.0.1 only after `delayMs`. @param {number} delayMs */
async function slowDnsReceiver(delayMs) {
  let hits = 0;
  const server = createServer((_req, res) => { hits += 1; res.writeHead(200).end('ok'); });
  await new Promise((r) => server.listen(0, '127.0.0.1', () => r(undefined)));
  const port = /** @type {import('node:net').AddressInfo} */ (server.address()).port;
  const lookup = /** @type {any} */ (() => new Promise((r) => setTimeout(() => r([{ address: '127.0.0.1', family: 4 }]), delayMs)));
  const guard = new NetGuard({ allowHttp: true, allowPrivate: true, allowedHosts: ['hooks.example'], lookup });
  return { guard, url: `http://hooks.example:${port}/hook`, hits: () => hits, close: () => server.close() };
}

const anchor = { seq: 1, hash: 'a'.repeat(64), at: 1000, key_id: 'k', signature: 's' };

for (const [name, post] of /** @type {const} */ ([
  ['AnchorWebhook', (/** @type {NetGuard} */ guard, /** @type {string} */ url) => new AnchorWebhook({ url, guard, timeoutMs: 150 }).post(/** @type {any} */ (anchor))],
  ['AlertWebhook', (/** @type {NetGuard} */ guard, /** @type {string} */ url) => new AlertWebhook({ url, secret: 's'.repeat(32), guard, timeoutMs: 150 }).post({ type: 'audit.chain.broken' })],
])) {
  test(`${name}: a DNS lookup that outlives the timeout fails with TIMEOUT at the deadline and sends nothing`, async () => {
    const rx = await slowDnsReceiver(600);
    try {
      const started = performance.now();
      await assert.rejects(post(rx.guard, rx.url), (/** @type {any} */ err) => err.code === 'TIMEOUT' && err.retryable === true);
      const took = performance.now() - started;
      assert.ok(took >= 140 && took < 500, `ended at the 150 ms budget, took ${Math.round(took)} ms`);
      await new Promise((r) => setTimeout(r, 650)); // the lookup answers now; nothing may follow it
      assert.equal(rx.hits(), 0);
    } finally {
      rx.close();
    }
  });
}

test('DeadlineCall: a lookup inside the budget leaves the rest of it to the request, which is delivered', async () => {
  const rx = await slowDnsReceiver(20);
  try {
    await new AnchorWebhook({ url: rx.url, guard: rx.guard, timeoutMs: 1000 }).post(/** @type {any} */ (anchor));
    assert.equal(rx.hits(), 1);
  } finally {
    rx.close();
  }
});
