import { z } from 'zod';

const bool = z
  .enum(['true', 'false'])
  .default('false')
  .transform((v) => v === 'true');

const schema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  /** Comma separated list of accepted API keys (rotation friendly). */
  API_KEYS: z.string().min(1, 'API_KEYS is required'),
  /** 32 random bytes, base64 encoded. Used for AES-256-GCM. */
  AUDIT_ENCRYPTION_KEY: z.string().min(1, 'AUDIT_ENCRYPTION_KEY is required'),
  AUDIT_FILE: z.string().default('./data/audit.json'),
  AI_DELAY_MS: z.coerce.number().int().min(0).default(2000),
  AI_TIMEOUT_MS: z.coerce.number().int().min(1).default(5000),
  BREAKER_FAILURE_THRESHOLD: z.coerce.number().int().min(1).default(3),
  BREAKER_COOLDOWN_MS: z.coerce.number().int().min(1).default(30000),
  MAX_MESSAGE_CHARS: z.coerce.number().int().min(1).default(4000),
  RATE_LIMIT_PER_MINUTE: z.coerce.number().int().min(1).default(60),
  /** Exposes POST /admin/mock-ai to force failures. Demo only. */
  ENABLE_ADMIN_ROUTES: bool,
  LOG_LEVEL: z.string().default('info'),
});

export interface Config {
  port: number;
  apiKeys: string[];
  auditKey: Buffer;
  auditFile: string;
  aiDelayMs: number;
  aiTimeoutMs: number;
  breakerFailureThreshold: number;
  breakerCooldownMs: number;
  maxMessageChars: number;
  rateLimitPerMinute: number;
  enableAdminRoutes: boolean;
  logLevel: string;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Invalid configuration: ${issues}`);
  }
  const e = parsed.data;

  const apiKeys = e.API_KEYS.split(',').map((k) => k.trim()).filter(Boolean);
  if (apiKeys.length === 0 || apiKeys.some((k) => k.length < 16)) {
    throw new Error('Invalid configuration: every API key must be at least 16 characters');
  }

  const auditKey = Buffer.from(e.AUDIT_ENCRYPTION_KEY, 'base64');
  if (auditKey.length !== 32) {
    throw new Error('Invalid configuration: AUDIT_ENCRYPTION_KEY must decode to exactly 32 bytes');
  }

  return {
    port: e.PORT,
    apiKeys,
    auditKey,
    auditFile: e.AUDIT_FILE,
    aiDelayMs: e.AI_DELAY_MS,
    aiTimeoutMs: e.AI_TIMEOUT_MS,
    breakerFailureThreshold: e.BREAKER_FAILURE_THRESHOLD,
    breakerCooldownMs: e.BREAKER_COOLDOWN_MS,
    maxMessageChars: e.MAX_MESSAGE_CHARS,
    rateLimitPerMinute: e.RATE_LIMIT_PER_MINUTE,
    enableAdminRoutes: e.ENABLE_ADMIN_ROUTES,
    logLevel: e.LOG_LEVEL,
  };
}
