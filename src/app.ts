import { randomUUID } from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import type { Logger } from 'pino';
import { z } from 'zod';
import { AuditLog, type AuditStatus } from './auditLog.js';
import { MockAiClient, withTimeout } from './aiClient.js';
import { apiKeyAuth } from './auth.js';
import { CircuitBreaker, CircuitOpenError } from './circuitBreaker.js';
import type { Config } from './config.js';
import { sanitize } from './sanitizer.js';

export interface Deps {
  config: Config;
  ai: MockAiClient;
  breaker: CircuitBreaker;
  audit: AuditLog;
  logger: Logger;
}

const FALLBACK_MESSAGE = 'Service Busy';

export function createApp({ config, ai, breaker, audit, logger }: Deps) {
  const inquirySchema = z.strictObject({
    userId: z
      .string()
      .min(1)
      .max(128)
      .regex(/^[^\u0000-\u001F\u007F]+$/, 'userId contains control characters'),
    message: z.string().min(1).max(config.maxMessageChars),
  });

  const app = express();
  app.disable('x-powered-by');
  app.use(helmet());

  // Correlation id for every request (never trusts a client-supplied one).
  app.use((req, res, next) => {
    const id = randomUUID();
    res.locals.requestId = id;
    res.setHeader('x-request-id', id);
    next();
  });

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', breaker: breaker.state });
  });

  app.use(
    rateLimit({
      windowMs: 60_000,
      limit: config.rateLimitPerMinute,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      message: { error: 'Too many requests' },
    }),
  );

  app.use(express.json({ limit: '16kb' }));

  const auth = apiKeyAuth(config.apiKeys);

  app.post('/secure-inquiry', auth, async (req: Request, res: Response, next: NextFunction) => {
    const requestId: string = res.locals.requestId;
    try {
      const parsed = inquirySchema.safeParse(req.body);
      if (!parsed.success) {
        // Only field names / rule messages are returned, never the submitted values.
        res.status(400).json({
          error: 'Invalid request',
          details: parsed.error.issues.map((i) => ({ field: i.path.join('.'), message: i.message })),
        });
        return;
      }
      const { userId, message } = parsed.data;

      // Step 1: sanitize. From here on only the redacted text may leave this process.
      const { redacted, counts } = sanitize(message);

      // Step 2: mock AI call behind the circuit breaker.
      let answer: string | undefined;
      let status: AuditStatus;
      try {
        answer = await breaker.exec(() => withTimeout(ai.generate(redacted), config.aiTimeoutMs));
        status = 'ok';
      } catch (err) {
        status = err instanceof CircuitOpenError ? 'fallback' : 'ai_error';
        if (status === 'ai_error') {
          logger.warn({ requestId, err: (err as Error).message, breaker: breaker.state }, 'AI call failed');
        }
      }

      // Step 3: audit log. Fail closed: if we cannot record it, we do not answer.
      try {
        await audit.append({
          userId,
          requestId,
          status,
          redactions: counts,
          originalMessage: message,
          redactedMessage: redacted,
        });
      } catch (err) {
        logger.error({ requestId, err: (err as Error).message }, 'Audit write failed');
        res.status(500).json({ error: 'Internal error' });
        return;
      }

      logger.info({ requestId, status, redactions: counts, breaker: breaker.state }, 'inquiry handled');

      if (status === 'ok') {
        res.json({ requestId, answer, redactedMessage: redacted, redactions: counts });
      } else if (status === 'fallback') {
        res.status(503).json({ requestId, message: FALLBACK_MESSAGE });
      } else {
        res.status(502).json({ requestId, error: 'AI service failed' });
      }
    } catch (err) {
      next(err);
    }
  });

  if (config.enableAdminRoutes) {
    // Demo helper to force the mock AI to fail / hang so the breaker can be shown live.
    app.post('/admin/mock-ai', auth, (req, res) => {
      const parsed = z.strictObject({ mode: z.enum(['ok', 'fail', 'hang']) }).safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'mode must be one of: ok, fail, hang' });
        return;
      }
      ai.mode = parsed.data.mode;
      res.json({ mode: ai.mode, breaker: breaker.state });
    });
  }

  app.use((_req, res) => {
    res.status(404).json({ error: 'Not found' });
  });

  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const e = err as { type?: string; status?: number };
    if (e.type === 'entity.too.large') {
      res.status(413).json({ error: 'Payload too large' });
      return;
    }
    if (e.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'Malformed JSON' });
      return;
    }
    logger.error({ requestId: res.locals.requestId, err: (err as Error).message }, 'Unhandled error');
    res.status(500).json({ error: 'Internal error' });
  });

  return app;
}
