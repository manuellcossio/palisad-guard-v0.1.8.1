/**
 * Palisad Guard — enterprise telemetry & metrics.
 * Designed for Prometheus scrape + SIEM export.
 */

export interface MetricLabels {
  [key: string]: string;
}

export class MetricsRegistry {
  private counters = new Map<string, number>();
  private gauges = new Map<string, number>();
  private histograms = new Map<string, number[]>();

  incr(name: string, labels: MetricLabels = {}, by = 1): void {
    const key = this.key(name, labels);
    this.counters.set(key, (this.counters.get(key) ?? 0) + by);
  }

  setGauge(name: string, value: number, labels: MetricLabels = {}): void {
    this.gauges.set(this.key(name, labels), value);
  }

  observe(name: string, value: number, labels: MetricLabels = {}): void {
    const key = this.key(name, labels);
    const series = this.histograms.get(key) ?? [];
    series.push(value);
    if (series.length > 1000) series.shift();
    this.histograms.set(key, series);
  }

  snapshot(): {
    counters: Record<string, number>;
    gauges: Record<string, number>;
    histograms: Record<string, { count: number; p50: number; p99: number; avg: number }>;
  } {
    const counters: Record<string, number> = {};
    for (const [k, v] of this.counters) counters[k] = v;

    const gauges: Record<string, number> = {};
    for (const [k, v] of this.gauges) gauges[k] = v;

    const histograms: Record<
      string,
      { count: number; p50: number; p99: number; avg: number }
    > = {};
    for (const [k, values] of this.histograms) {
      const sorted = [...values].sort((a, b) => a - b);
      const avg = sorted.reduce((s, v) => s + v, 0) / (sorted.length || 1);
      histograms[k] = {
        count: sorted.length,
        p50: percentile(sorted, 0.5),
        p99: percentile(sorted, 0.99),
        avg: Math.round(avg * 1000) / 1000,
      };
    }

    return { counters, gauges, histograms };
  }

  /** Prometheus text exposition format */
  toPrometheus(): string {
    const lines: string[] = [];
    const { counters, gauges, histograms } = this.snapshot();
    for (const [k, v] of Object.entries(counters)) {
      lines.push(`# TYPE ${baseName(k)} counter`);
      lines.push(`${promLine(k)} ${v}`);
    }
    for (const [k, v] of Object.entries(gauges)) {
      lines.push(`# TYPE ${baseName(k)} gauge`);
      lines.push(`${promLine(k)} ${v}`);
    }
    for (const [k, h] of Object.entries(histograms)) {
      lines.push(`# TYPE ${baseName(k)} summary`);
      lines.push(`${promLine(k, { quantile: "0.5" })} ${h.p50}`);
      lines.push(`${promLine(k, { quantile: "0.99" })} ${h.p99}`);
      lines.push(`${baseName(k)}_count ${h.count}`);
    }
    return lines.join("\n") + "\n";
  }

  private key(name: string, labels: MetricLabels): string {
    const parts = Object.entries(labels)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`);
    return parts.length ? `${name}{${parts.join(",")}}` : name;
  }
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * p));
  return sorted[idx];
}

function baseName(key: string): string {
  return key.replace(/\{.*\}$/, "");
}

function promLine(key: string, extra: MetricLabels = {}): string {
  const m = key.match(/^([^{]+)(?:\{(.+)\})?$/);
  if (!m) return key;
  const name = m[1];
  const existing: MetricLabels = {};
  if (m[2]) {
    for (const part of m[2].split(",")) {
      const [k, v] = part.split("=");
      existing[k] = v;
    }
  }
  Object.assign(existing, extra);
  const labelStr = Object.entries(existing)
    .map(([k, v]) => `${k}="${v}"`)
    .join(",");
  return labelStr ? `${name}{${labelStr}}` : name;
}

export const globalMetrics = new MetricsRegistry();
