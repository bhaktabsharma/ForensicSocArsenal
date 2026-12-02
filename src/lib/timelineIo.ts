import type { NewTimelineEvent } from '../db/repo';
import { parseCsv } from './csv';
import { parseUserDate, type ZoneChoice } from './time';

export interface TimelinePreview {
  events: NewTimelineEvent[];
  failed: { row: number; original: string; reason: string }[];
  format: 'json' | 'csv';
}

const pick = (r: Record<string, unknown>, ...keys: string[]) => {
  for (const k of keys) for (const rk of Object.keys(r)) if (rk.toLowerCase() === k && r[rk] != null) return String(r[rk]);
  return '';
};

/**
 * Turns CSV or JSON rows into timeline events. Every row keeps its ORIGINAL timestamp text and the zone it was
 * interpreted in; rows whose time cannot be normalised unambiguously are reported, never guessed.
 */
export function parseTimelineImport(text: string, defaultZone: ZoneChoice, defaults: { source: string; category: string }): TimelinePreview {
  const t = text.trim();
  const failed: TimelinePreview['failed'] = [];
  const events: NewTimelineEvent[] = [];
  let records: Record<string, unknown>[] = [];
  let format: TimelinePreview['format'] = 'csv';

  if (t.startsWith('[') || t.startsWith('{')) {
    format = 'json';
    try {
      const data = JSON.parse(t) as unknown;
      const arr = Array.isArray(data) ? data : (data as { events?: unknown[] }).events ?? [data];
      records = arr.filter((x): x is Record<string, unknown> => !!x && typeof x === 'object');
    } catch (e) {
      failed.push({ row: 0, original: t.slice(0, 60), reason: `Invalid JSON: ${(e as Error).message}` });
    }
  } else if (t) {
    const rows = parseCsv(t);
    const header = (rows[0] ?? []).map((h) => h.trim());
    records = rows.slice(1).map((r) => Object.fromEntries(header.map((h, i) => [h, r[i] ?? ''])));
    if (!header.some((h) => /^(timestamp|time|datetime|date)$/i.test(h))) failed.push({ row: 0, original: header.join(','), reason: 'No "timestamp" column found in the header row.' });
  }

  records.forEach((r, i) => {
    const original = pick(r, 'timestamp', 'time', 'datetime', 'date');
    const zone = pick(r, 'timezone', 'tz') || defaultZone;
    const parsed = parseUserDate(original, zone as ZoneChoice);
    if (!parsed.ok) {
      failed.push({ row: i + 1, original, reason: parsed.reason });
      return;
    }
    events.push({
      timestamp: parsed.value.date, originalTimestamp: original, timezone: parsed.value.zoneUsed,
      source: pick(r, 'source') || defaults.source, category: pick(r, 'category', 'type') || defaults.category,
      summary: pick(r, 'summary', 'message', 'event', 'description') || '(no summary)', details: pick(r, 'details', 'detail'),
    });
  });
  return { events, failed, format };
}
