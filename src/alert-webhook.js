import { OutboundCall, Signer } from '@atc-web/atc-service-core/http';

/** @typedef {import('@atc-web/atc-service-core/http').NetGuard} NetGuard */

/**
 * Posts a chain self-check alert to `ALERT_WEBHOOK_URL`. The body is signed in the platform's v2
 * format: `X-Audit-Signature: t=<unix seconds>,v2=<hex>` where `v2 = HMAC-SHA256(ALERT_WEBHOOK_SECRET,
 * "<t>.POST\n<path?query>\n<body>")`, so a captured alert cannot be replayed against another route.
 * The target is checked by the SSRF guard (https, allowlisted host, public address unless allowed).
 */
export class AlertWebhook {
  static USER_AGENT = 'atc-audit-alert/1.0';
  static SIGNATURE_HEADER = 'x-audit-signature';

  /**
   * @param {object} o
   * @param {string} o.url
   * @param {string} o.secret
   * @param {NetGuard} o.guard
   * @param {number} o.timeoutMs  Budget of one post: address lookup, connect and response.
   */
  constructor({ url, secret, guard, timeoutMs }) {
    this.url = url;
    this.secret = secret;
    this.guard = guard;
    this.timeoutMs = timeoutMs;
  }

  /**
   * @param {Record<string, unknown>} payload
   * @param {number} [now]
   * @returns {Promise<void>} rejects on a refused target, a network error or a non-2xx answer.
   */
  async post(payload, now = Date.now()) {
    const body = JSON.stringify(payload);
    const u = new URL(this.url);
    const signature = Signer.sign(body, Math.floor(now / 1000), [this.secret], { method: 'POST', path: `${u.pathname}${u.search}` });
    const call = new OutboundCall({ timeoutMs: this.timeoutMs, label: 'alert destination' });
    await call.send(this.guard, this.url, { headers: { 'content-type': 'application/json', 'user-agent': AlertWebhook.USER_AGENT, [AlertWebhook.SIGNATURE_HEADER]: signature }, body });
  }
}
