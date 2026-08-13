/**
 * Circuit breaker — protects against poisoned intel feeds / FP storms.
 * Protects against poisoned intel feeds and false-positive storms.
 */

export type CircuitState = "closed" | "open" | "half_open";

export interface CircuitBreakerConfig {
  /** Max match rate (0-1) over the window before tripping */
  maxMatchRate: number;
  /** Minimum observations before rate is evaluated */
  minObservations: number;
  /** Sliding window size */
  windowSize: number;
  /** Cooldown ms before half-open probe */
  cooldownMs: number;
}

const DEFAULT_CONFIG: CircuitBreakerConfig = {
  maxMatchRate: 0.85,
  minObservations: 20,
  windowSize: 50,
  cooldownMs: 60_000,
};

export class CircuitBreaker {
  private readonly config: CircuitBreakerConfig;
  private observations: boolean[] = [];
  private trippedAt: number | null = null;
  private state: CircuitState = "closed";

  constructor(config: Partial<CircuitBreakerConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  getState(): CircuitState {
    this.refreshState();
    return this.state;
  }

  isOpen(): boolean {
    return this.getState() === "open";
  }

  /**
   * Record whether an external detector produced a match.
   * Returns true if the breaker is tripped after this observation.
   */
  observe(matched: boolean): boolean {
    if (this.state === "open") {
      this.refreshState();
      if (this.state === "open") return true;
    }

    this.observations.push(matched);
    if (this.observations.length > this.config.windowSize) {
      this.observations.shift();
    }

    if (this.observations.length < this.config.minObservations) {
      return false;
    }

    const matches = this.observations.filter(Boolean).length;
    const rate = matches / this.observations.length;
    if (rate >= this.config.maxMatchRate) {
      this.state = "open";
      this.trippedAt = Date.now();
      return true;
    }

    return false;
  }

  reset(): void {
    this.observations = [];
    this.trippedAt = null;
    this.state = "closed";
  }

  private refreshState(): void {
    if (this.state !== "open" || this.trippedAt === null) return;
    if (Date.now() - this.trippedAt >= this.config.cooldownMs) {
      this.state = "half_open";
      this.observations = [];
      this.trippedAt = null;
    }
  }
}
