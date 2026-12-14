export type BreakerState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

/** Thrown instantly (no waiting) while the circuit is open. */
export class CircuitOpenError extends Error {
  constructor() {
    super('Circuit is open');
    this.name = 'CircuitOpenError';
  }
}

export interface BreakerOptions {
  /** Consecutive failures that trip the breaker. */
  failureThreshold: number;
  /** How long the breaker stays OPEN before allowing one probe call. */
  cooldownMs: number;
  /** Injectable clock for tests. */
  now?: () => number;
}

/**
 * CLOSED    -> calls flow; consecutive failures are counted, any success resets the count.
 * OPEN      -> calls are rejected immediately with CircuitOpenError.
 * HALF_OPEN -> after the cooldown exactly one probe call is let through;
 *              success closes the circuit, failure re-opens it for another cooldown.
 */
export class CircuitBreaker {
  private failures = 0;
  private tripped = false;
  private openedAt = 0;
  private probing = false;
  private readonly now: () => number;

  constructor(private readonly opts: BreakerOptions) {
    this.now = opts.now ?? Date.now;
  }

  get state(): BreakerState {
    if (!this.tripped) return 'CLOSED';
    return this.now() - this.openedAt >= this.opts.cooldownMs ? 'HALF_OPEN' : 'OPEN';
  }

  get consecutiveFailures(): number {
    return this.failures;
  }

  async exec<T>(fn: () => Promise<T>): Promise<T> {
    const state = this.state;
    if (state === 'OPEN') throw new CircuitOpenError();
    if (state === 'HALF_OPEN') {
      if (this.probing) throw new CircuitOpenError(); // only one probe at a time
      this.probing = true;
    }

    try {
      const result = await fn();
      this.failures = 0;
      this.tripped = false;
      return result;
    } catch (err) {
      this.failures++;
      if (this.tripped || this.failures >= this.opts.failureThreshold) {
        this.tripped = true;
        this.openedAt = this.now();
      }
      throw err;
    } finally {
      if (state === 'HALF_OPEN') this.probing = false;
    }
  }
}
