// PM2 process file for this service. CommonJS on purpose: PM2 loads config files with require().
//   pm2 start ecosystem.config.cjs
//   pm2 save && pm2 startup     # persist across reboots
// Environment comes from ./.env via Node's --env-file, so secrets never sit in this file.
const path = require('node:path');

module.exports = {
  apps: [
    {
      name: 'atc-audit',
      cwd: __dirname,
      script: 'src/index.js',
      node_args: ['--disable-warning=ExperimentalWarning', `--env-file=${path.join(__dirname, '.env')}`],
      exec_mode: 'fork',
      instances: 1,             // one process per SQLite file; the hash chain must have a single writer
      autorestart: true,
      exp_backoff_restart_delay: 200,
      max_restarts: 20,
      max_memory_restart: '300M',
      wait_ready: true,         // process.send('ready') after listen()
      listen_timeout: 10000,
      // SIGTERM → timers stop → chain self-check ends (its alert in flight within ALERT_WEBHOOK_TIMEOUT_MS) → finish in-flight
      // requests and exports → publisher drain → close. Must exceed the service's own force-exit (Config.forceExitMs = 10 000
      // request drain + ANCHOR_WEBHOOK_TIMEOUT_MS + ALERT_WEBHOOK_TIMEOUT_MS (0 without ALERT_WEBHOOK_URL) + WEBHOOK_OUT_TIMEOUT_MS
      // (5000 when events are off) + 5000 margin = 10 000 + 5 000 + 5 000 + 5 000 + 5 000 = 30 000 ms with the alert webhook on,
      // 25 000 ms without); raise it when you raise those.
      kill_timeout: 35000,
      merge_logs: true,
      env: { NODE_ENV: 'production' },
    },
  ],
};
