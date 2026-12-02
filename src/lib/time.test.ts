import { describe, expect, it } from 'vitest';
import { formatOffset, parseOffset, parseUserDate } from './time';

const iso = (s: string, z?: string) => {
  const r = parseUserDate(s, z);
  if (!r.ok) throw new Error(r.reason);
  return r.value.date.toISOString();
};

describe('parseUserDate', () => {
  it('honours an explicit zone in the text', () => {
    expect(iso('2026-01-02T03:04:05Z')).toBe('2026-01-02T03:04:05.000Z');
    expect(iso('2026-01-02 08:34:05 +05:30')).toBe('2026-01-02T03:04:05.000Z');
    expect(iso('2026-01-02T03:04:05-0800')).toBe('2026-01-02T11:04:05.000Z');
  });

  it('applies the chosen zone to zone-less text and reports which was used', () => {
    expect(iso('2026-01-02 08:34:05', '+05:30')).toBe('2026-01-02T03:04:05.000Z');
    const r = parseUserDate('2026-01-02 08:34:05', 'UTC');
    expect(r.ok && r.value.zoneUsed).toBe('UTC');
    expect(r.ok && r.value.explicitZone).toBe(false);
  });

  it('keeps fractional seconds and accepts date-only and slash forms', () => {
    expect(iso('2026-01-02 03:04:05.123456')).toBe('2026-01-02T03:04:05.123Z');
    expect(iso('2026-01-02')).toBe('2026-01-02T00:00:00.000Z');
    expect(iso('2026/01/02 03:04')).toBe('2026-01-02T03:04:00.000Z');
  });

  it('accepts only unambiguous epoch lengths', () => {
    expect(iso('1767323045')).toBe('2026-01-02T03:04:05.000Z');
    expect(iso('1767323045123')).toBe('2026-01-02T03:04:05.123Z');
    expect(parseUserDate('17673230451').ok).toBe(false);
  });

  it('parses RFC 2822 dates with a zone', () => {
    expect(iso('Fri, 02 Jan 2026 08:34:05 +0530')).toBe('2026-01-02T03:04:05.000Z');
  });

  it('rejects ambiguous, impossible and garbage input with a reason', () => {
    for (const bad of ['01/02/2026', '2026-02-31 10:00:00', '2026-13-01', '2026-01-01 25:00:00', 'yesterday', '', '2026-01-01 10:00 +25:00']) {
      const r = parseUserDate(bad);
      expect(r.ok, bad).toBe(false);
      if (!r.ok) expect(r.reason.length).toBeGreaterThan(5);
    }
  });

  it('rejects leap day in a non-leap year but accepts it in a leap year', () => {
    expect(parseUserDate('2025-02-29').ok).toBe(false);
    expect(parseUserDate('2028-02-29').ok).toBe(true);
  });
});

describe('offsets', () => {
  it('parses and formats', () => {
    expect(parseOffset('+05:30')).toBe(330);
    expect(parseOffset('-0800')).toBe(-480);
    expect(parseOffset('+15:00')).toBeNull();
    expect(formatOffset(-480)).toBe('-08:00');
    expect(formatOffset(330)).toBe('+05:30');
  });
});
