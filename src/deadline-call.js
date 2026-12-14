import { HttpCaller, NetGuardError } from '@atc-web/atc-service-core/http';

/** @typedef {import('@atc-web/atc-service-core/http').NetGuard} NetGuard */

/**
 * One outbound call whose address lookup and request share a single time budget: the guard's DNS
 * lookup races `AbortSignal.timeout(timeoutMs)`, and whatever the lookup took is taken from the
 * request's own timeout. A resolver that never answers therefore ends the call at `timeoutMs` with a
 * retryable `NetGuardError` whose code is `TIMEOUT`, and nothing is sent.
 */
export class DeadlineCall {
  /**
   * @param {NetGuard} guard
   * @param {string} url
   * @param {string} method
   * @param {Record<string, string>} headers
   * @param {string} body
   * @param {number} timeoutMs  Budget of the whole call: lookup, connect and response.
   * @param {string} label      Noun used in error messages.
   * @returns {Promise<{ httpStatus: number, response: string }>}
   */
  static async send(guard, url, method, headers, body, timeoutMs, label) {
    const started = performance.now();
    const target = await guard.resolve(url, { signal: AbortSignal.timeout(timeoutMs) });
    const left = Math.floor(timeoutMs - (performance.now() - started));
    if (left <= 0) throw new NetGuardError('TIMEOUT', `${label}: the address lookup used the ${timeoutMs} ms budget`, { retryable: true, statusCode: 504 });
    return HttpCaller.send(target, method, headers, body, left, label);
  }
}
