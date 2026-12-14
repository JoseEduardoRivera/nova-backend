import { pino } from 'pino';
import { createApp } from './app.js';
import { MockAiClient } from './aiClient.js';
import { AuditLog } from './auditLog.js';
import { CircuitBreaker } from './circuitBreaker.js';
import { loadConfig } from './config.js';

// Fail fast on bad configuration (missing keys, wrong key length...).
const config = loadConfig();

const logger = pino({
  level: config.logLevel,
  // Defense in depth: even if someone logs a request, secrets never reach the logs.
  redact: ['req.headers["x-api-key"]', 'message', 'originalMessage', '*.message'],
});

const app = createApp({
  config,
  logger,
  ai: new MockAiClient(config.aiDelayMs),
  breaker: new CircuitBreaker({
    failureThreshold: config.breakerFailureThreshold,
    cooldownMs: config.breakerCooldownMs,
  }),
  audit: new AuditLog(config.auditFile, config.auditKey),
});

const server = app.listen(config.port, () => {
  logger.info({ port: config.port, adminRoutes: config.enableAdminRoutes }, 'guardian-gateway listening');
});

function shutdown(signal: string) {
  logger.info({ signal }, 'shutting down');
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
