import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Config, ConfigError } from '../src/config.js';
import { testEnv } from './helpers.js';

test('Config: defaults and key roles', () => {
  const c = Config.fromEnv(testEnv());
  assert.equal(c.port, 0);
  assert.equal(c.host, '0.0.0.0');
  assert.equal(c.retentionDays, 365);
  assert.equal(c.maxBatch, 500);
  assert.deepEqual(c.apiKeys.map((k) => [k.id, k.role]), [['shop', 'readwrite'], ['console', 'read'], ['worker', 'write']]);
  assert.deepEqual(c.redactKeys, Config.DEFAULT_REDACT_KEYS);
  assert.equal(c.anchorPrivateKeyPath, null, 'anchors are off by default — additive, not required');
  assert.equal(c.anchorPreviousPublicKeyPath, null);
  assert.equal(c.anchorIntervalMin, 60);
  assert.equal(c.anchorWebhookUrl, null);
  assert.deepEqual(c.outboundTarget, { allowHttp: false, allowPrivate: false, allowedHosts: [] });
  assert.ok(Object.isFrozen(c));
});

test('Config: anchors', () => {
  const withKey = Config.fromEnv(testEnv({ ANCHOR_PRIVATE_KEY_PATH: './keys/anchor-private.pem' }));
  assert.equal(withKey.anchorPrivateKeyPath, './keys/anchor-private.pem');
  const withRotation = Config.fromEnv(testEnv({ ANCHOR_PRIVATE_KEY_PATH: './keys/anchor-private.pem', ANCHOR_PREVIOUS_PUBLIC_KEY_PATH: './keys/anchor-2026-public.pem' }));
  assert.equal(withRotation.anchorPreviousPublicKeyPath, './keys/anchor-2026-public.pem');
  assert.throws(
    () => Config.fromEnv(testEnv({ ANCHOR_WEBHOOK_URL: 'https://collector.example.com/anchors' })),
    (/** @type {any} */ e) => e instanceof ConfigError && /requires ANCHOR_PRIVATE_KEY_PATH/.test(e.message),
    'ANCHOR_WEBHOOK_URL alone, with anchors otherwise off, is refused rather than silently ignored',
  );
  const withWebhook = Config.fromEnv(testEnv({ ANCHOR_PRIVATE_KEY_PATH: './keys/anchor-private.pem', ANCHOR_WEBHOOK_URL: 'https://collector.example.com/anchors' }));
  assert.equal(withWebhook.anchorWebhookUrl, 'https://collector.example.com/anchors');
});

test('Config: redact keys normalised, "-" disables', () => {
  assert.deepEqual(Config.fromEnv(testEnv({ REDACT_KEYS: 'Api_Key, card-number,pin' })).redactKeys, ['apikey', 'cardnumber', 'pin']);
  assert.deepEqual(Config.fromEnv(testEnv({ REDACT_KEYS: '-' })).redactKeys, []);
});

test('Config: rejects bad input', () => {
  const bad = (/** @type {Record<string,string>} */ o, /** @type {RegExp} */ re) => assert.throws(() => Config.fromEnv(testEnv(o)), (e) => e instanceof ConfigError && re.test(e.message));
  bad({ AUDIT_API_KEYS: '' }, /AUDIT_API_KEYS is required/);
  bad({ AUDIT_API_KEYS: 'shop:short' }, /at least 32/);
  bad({ AUDIT_API_KEYS: `shop:${'a'.repeat(40)}:owner` }, /must be one of/);
  bad({ PORT: '0', ALLOW_EPHEMERAL_PORT: '' }, /ALLOW_EPHEMERAL_PORT/);
  bad({ WEBHOOK_OUT_URL: 'http://h:3009', WEBHOOK_OUT_API_KEY: 'k', ALLOW_INSECURE_URLS: '' }, /ALLOW_INSECURE_URLS/);
  bad({ ANCHOR_PRIVATE_KEY_PATH: './keys/anchor-private.pem', ANCHOR_WEBHOOK_URL: 'http://collector.local/anchors', ALLOW_INSECURE_URLS: '' }, /ALLOW_INSECURE_URLS/);
  assert.deepEqual(Config.fromEnv(testEnv({ AUDIT_API_KEYS: `ops:${'z'.repeat(40)}:admin` })).apiKeys.map((k) => k.role), ['admin'], 'admin is a role');
  bad({ AUDIT_API_KEYS: `shop:${'a'.repeat(40)},shop:${'b'.repeat(40)}` }, /ids must be unique/);
  bad({ AUDIT_API_KEYS: `a:${'a'.repeat(40)},b:${'a'.repeat(40)}` }, /secrets must be unique/);
  bad({ TLS_CERT_PATH: '/x.pem' }, /must be set together/);
  bad({ PORT: 'abc' }, /must be an integer/);
  bad({ MAX_BATCH: '0' }, /must be >= 1/);
  bad({ TRUSTED_PROXIES: 'yes' }, /not an IP address/);
  bad({ AUDIT_API_KEYS: `atc-audit:${'a'.repeat(40)}` }, /reserved for this service's own events/);
});

test('Config: webhook-out target and denied-spike settings', () => {
  const c = Config.fromEnv(testEnv());
  assert.deepEqual([c.webhookOut, c.deniedSpike], [null, { threshold: 20, windowMs: 60_000 }]);
  assert.equal(Config.fromEnv(testEnv({ WEBHOOK_OUT_URL: 'http://h:3009/', WEBHOOK_OUT_API_KEY: 'k' })).webhookOut?.url, 'http://h:3009');
  assert.throws(() => Config.fromEnv(testEnv({ WEBHOOK_OUT_URL: 'http://h' })), ConfigError);
  assert.equal(Config.fromEnv(testEnv({ DENIED_SPIKE_THRESHOLD: '0' })).deniedSpike.threshold, 0);
});

test('Config: client `at` lower bound (AT_SKEW_PAST_MS only)', () => {
  assert.equal(Config.fromEnv(testEnv()).atSkewPastMs, 7 * 86_400_000, 'seven days by default');
  assert.equal(Config.fromEnv(testEnv({ AT_SKEW_PAST_MS: '0' })).atSkewPastMs, 0, '0 lifts the bound');
  assert.equal(Config.fromEnv(testEnv({ AT_SKEW_PAST_MS: '3600000' })).atSkewPastMs, 3_600_000);
  assert.equal(Config.fromEnv(testEnv({ MAX_BACKDATE_SEC: '60' })).atSkewPastMs, 7 * 86_400_000, 'the removed MAX_BACKDATE_SEC is not read');
  assert.throws(() => Config.fromEnv(testEnv({ AT_SKEW_PAST_MS: '-1' })), ConfigError);
});

test('Config: per-source retention', () => {
  assert.deepEqual(Config.fromEnv(testEnv()).retentionDaysBySource, {});
  assert.deepEqual(Config.fromEnv(testEnv({ RETENTION_DAYS_BY_SOURCE: 'atc-auth:365, atc-payments:3650' })).retentionDaysBySource, { 'atc-auth': 365, 'atc-payments': 3650 });
  for (const bad of ['atc-auth', 'atc-auth:0', 'atc-auth:x', 'a b:3', 'x:1,x:2']) {
    assert.throws(() => Config.fromEnv(testEnv({ RETENTION_DAYS_BY_SOURCE: bad })), ConfigError, bad);
  }
});

test('Config: chain self-check and its alert webhook', () => {
  const c = Config.fromEnv(testEnv());
  assert.deepEqual([c.chainCheckHours, c.alertWebhook, c.chainCheckCloseMs], [24, null, 0]);
  assert.equal(Config.fromEnv(testEnv({ CHAIN_CHECK_HOURS: '0' })).chainCheckHours, 0, '0 turns it off');
  assert.throws(() => Config.fromEnv(testEnv({ CHAIN_CHECK_HOURS: '721' })), ConfigError);
  const secret = 'x'.repeat(32);
  const ok = Config.fromEnv(testEnv({ ALERT_WEBHOOK_URL: 'https://alerts.example.com/hook', ALERT_WEBHOOK_SECRET: secret, TARGET_ALLOWED_HOSTS: 'example.com' }));
  assert.deepEqual(ok.alertWebhook, { url: 'https://alerts.example.com/hook', secret, timeoutMs: 5000, allowHttp: false });
  assert.equal(ok.chainCheckCloseMs, 5000);
  const bad = (/** @type {Record<string,string>} */ o, /** @type {RegExp} */ re) => assert.throws(() => Config.fromEnv(testEnv(o)), (e) => e instanceof ConfigError && re.test(e.message));
  bad({ ALERT_WEBHOOK_URL: 'https://alerts.example.com/hook', TARGET_ALLOWED_HOSTS: 'example.com' }, /ALERT_WEBHOOK_SECRET of at least 32/);
  bad({ ALERT_WEBHOOK_URL: 'https://alerts.example.com/hook', ALERT_WEBHOOK_SECRET: 'short', TARGET_ALLOWED_HOSTS: 'example.com' }, /at least 32/);
  bad({ ALERT_WEBHOOK_SECRET: secret }, /ALERT_WEBHOOK_URL is not/);
  bad({ ALERT_WEBHOOK_URL: 'https://alerts.example.com/hook', ALERT_WEBHOOK_SECRET: secret }, /requires TARGET_ALLOWED_HOSTS/);
  bad({ ALERT_WEBHOOK_URL: 'https://evil.example.org/hook', ALERT_WEBHOOK_SECRET: secret, TARGET_ALLOWED_HOSTS: 'example.com' }, /not in TARGET_ALLOWED_HOSTS/);
  bad({ ALERT_WEBHOOK_URL: 'http://alerts.example.com/hook', ALERT_WEBHOOK_SECRET: secret, TARGET_ALLOWED_HOSTS: 'example.com', ALLOW_INSECURE_URLS: '' }, /must use https/);
  bad({ ALERT_WEBHOOK_URL: 'https://alerts.example.com/hook', ALERT_WEBHOOK_SECRET: secret, TARGET_ALLOWED_HOSTS: 'example.com', ALERT_WEBHOOK_TIMEOUT_MS: '100' }, /ALERT_WEBHOOK_TIMEOUT_MS/);
  assert.equal(Config.fromEnv(testEnv({ ALERT_WEBHOOK_URL: 'http://alerts.example.com/hook', ALERT_WEBHOOK_SECRET: secret, TARGET_ALLOWED_HOSTS: 'example.com' })).alertWebhook?.allowHttp, true, 'http only with ALLOW_INSECURE_URLS=true (the test env sets it)');
});

test('Config: anchor export directory', () => {
  assert.equal(Config.fromEnv(testEnv()).anchorExportDir, null);
  assert.equal(Config.fromEnv(testEnv({ ANCHOR_PRIVATE_KEY_PATH: './k.pem', ANCHOR_EXPORT_DIR: './data/anchors' })).anchorExportDir, './data/anchors');
  assert.throws(() => Config.fromEnv(testEnv({ ANCHOR_EXPORT_DIR: './data/anchors' })), /requires ANCHOR_PRIVATE_KEY_PATH/);
});

test('Config: TRUSTED_PROXIES lists the proxies whose headers count, a leftover TRUST_PROXY or TRUST_PROXY_HOPS stops the start', () => {
  const load = (/** @type {Record<string, string>} */ o) => Config.fromEnv(testEnv(o));
  assert.deepEqual(load({}).trustedProxies, []);
  assert.deepEqual(load({ TRUSTED_PROXIES: '127.0.0.1, 10.0.0.0/24' }).trustedProxies, ['127.0.0.1', '10.0.0.0/24']);
  for (const [name, value] of [['TRUST_PROXY', 'true'], ['TRUST_PROXY', 'false'], ['TRUST_PROXY_HOPS', '1'], ['TRUST_PROXY_HOPS', '0'], ['TRUSTED_PROXIES', 'atc-gateway'], ['TRUSTED_PROXIES', '0.0.0.0/0']]) assert.throws(() => load({ [name]: value }), ConfigError);
});
