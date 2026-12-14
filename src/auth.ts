import { createHash, timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const sha256 = (s: string) => createHash('sha256').update(s).digest();

/**
 * API key auth via the `x-api-key` header. Keys are hashed before comparing so
 * timingSafeEqual always sees equal-length buffers and no early exit leaks key length/content.
 */
export function apiKeyAuth(validKeys: string[]) {
  const hashes = validKeys.map(sha256);
  return (req: Request, res: Response, next: NextFunction): void => {
    const provided = req.header('x-api-key');
    if (typeof provided === 'string' && provided.length > 0) {
      const h = sha256(provided);
      let ok = false;
      for (const valid of hashes) ok = timingSafeEqual(h, valid) || ok; // no short-circuit
      if (ok) return next();
    }
    res.status(401).json({ error: 'Unauthorized' });
  };
}
