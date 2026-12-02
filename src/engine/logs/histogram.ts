/**
 * Event-rate histogram over the per-minute counts collected by `loadLog`. The x axis is the order key `t`
 * (see syslog.ts): for classic syslog lines it is wall-clock time as written with a placeholder year, so only
 * differences are meaningful; for entries with a year and zone it is real UTC.
 */
export interface HistogramBin {
  /** First minute of the bin (minutes of the order key). */
  startMinute: number;
  count: number;
}

export interface Histogram {
  bins: HistogramBin[];
  binMinutes: number;
  startMinute: number;
  endMinute: number;
  max: number;
  total: number;
}

const STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440];

export function histogram(perMinute: Map<number, number>, maxBins = 60): Histogram | null {
  if (perMinute.size === 0 || maxBins < 1) return null;
  let lo = Infinity;
  let hi = -Infinity;
  let total = 0;
  for (const [m, c] of perMinute) {
    if (m < lo) lo = m;
    if (m > hi) hi = m;
    total += c;
  }
  const span = hi - lo + 1;
  let binMinutes = STEPS.find((s) => Math.ceil(span / s) <= maxBins);
  if (binMinutes === undefined) binMinutes = Math.ceil(span / maxBins / 1440) * 1440;
  const start = Math.floor(lo / binMinutes) * binMinutes;
  const n = Math.floor(hi / binMinutes) - Math.floor(lo / binMinutes) + 1;
  const bins: HistogramBin[] = Array.from({ length: n }, (_, i) => ({ startMinute: start + i * binMinutes!, count: 0 }));
  let max = 0;
  for (const [m, c] of perMinute) {
    const b = bins[Math.floor((m - start) / binMinutes)];
    b.count += c;
    if (b.count > max) max = b.count;
  }
  return { bins, binMinutes, startMinute: start, endMinute: start + n * binMinutes, max, total };
}
