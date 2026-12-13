import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { Config } from '../src/config.js';
import { testConfig } from './helpers.js';

const ecosystem = createRequire(import.meta.url)('../ecosystem.config.cjs').apps[0];

test('shutdown: forceExitMs is derived from the longest in-flight operation and the audit drain budget; PM2 and Docker budgets exceed it', () => {
  const c = testConfig();
  assert.equal(c.forceExitMs, 25_000, 'the default budget (no ALERT_WEBHOOK_URL) the ecosystem comment and READINESS state');
  assert.equal(c.forceExitMs, Config.EXPORT_DRAIN_MS + c.anchorWebhookTimeoutMs + c.chainCheckCloseMs + c.publisherCloseMs + Config.SHUTDOWN_MARGIN_MS);
  assert.equal(testConfig({ ANCHOR_WEBHOOK_TIMEOUT_MS: '20000' }).forceExitMs, 40_000);
  const withAlert = testConfig({ ALERT_WEBHOOK_URL: 'https://alerts.example.com/h', ALERT_WEBHOOK_SECRET: 'x'.repeat(32), TARGET_ALLOWED_HOSTS: 'example.com' });
  assert.equal(withAlert.forceExitMs, 30_000, 'the chain self-check alert in flight adds ALERT_WEBHOOK_TIMEOUT_MS');
  assert.ok(ecosystem.kill_timeout > withAlert.forceExitMs, `kill_timeout ${ecosystem.kill_timeout} must also exceed the budget with the alert webhook on`);
  assert.ok(ecosystem.kill_timeout > c.forceExitMs, `kill_timeout ${ecosystem.kill_timeout} must exceed forceExitMs ${c.forceExitMs}`);
  assert.equal(ecosystem.wait_ready, true);
  const dockerfile = readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  assert.match(dockerfile, /^HEALTHCHECK /m);
  assert.match(dockerfile, /^STOPSIGNAL SIGTERM$/m);
  assert.match(dockerfile, new RegExp(`stop -t ${Math.ceil(ecosystem.kill_timeout / 1000)}`), 'the Dockerfile names the same stop budget as PM2');
});
