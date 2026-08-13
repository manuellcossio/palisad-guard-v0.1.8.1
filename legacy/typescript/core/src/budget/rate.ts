/**
 * Per-agent / per-tenant rate budgets — prevent runaway agent loops.
 */

export interface BudgetConfig {
  /** Max invocations per window */
  maxInvocations: number;
  /** Max denies before soft-quarantine */
  maxDenies: number;
  windowMs: number;
}

interface WindowState {
  startedAt: number;
  invocations: number;
  denies: number;
}

export class RateBudget {
  private windows = new Map<string, WindowState>();
  private readonly config: BudgetConfig;

  constructor(config: Partial<BudgetConfig> = {}) {
    this.config = {
      maxInvocations: config.maxInvocations ?? 500,
      maxDenies: config.maxDenies ?? 50,
      windowMs: config.windowMs ?? 60_000,
    };
  }

  /**
   * Returns null if within budget, or a reason string if exceeded.
   */
  check(key: string): string | null {
    const state = this.getWindow(key);
    if (state.invocations >= this.config.maxInvocations) {
      return `Invocation budget exceeded (${this.config.maxInvocations}/${this.config.windowMs}ms)`;
    }
    if (state.denies >= this.config.maxDenies) {
      return `Deny budget exceeded — possible attack or misconfiguration`;
    }
    return null;
  }

  record(key: string, denied: boolean): void {
    const state = this.getWindow(key);
    state.invocations++;
    if (denied) state.denies++;
  }

  private getWindow(key: string): WindowState {
    const now = Date.now();
    let state = this.windows.get(key);
    if (!state || now - state.startedAt > this.config.windowMs) {
      state = { startedAt: now, invocations: 0, denies: 0 };
      this.windows.set(key, state);
    }
    return state;
  }
}
