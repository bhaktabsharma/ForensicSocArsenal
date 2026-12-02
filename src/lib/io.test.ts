import { describe, expect, it } from 'vitest';
import { parseIocImport, validateIoc } from './iocIo';
import { parseTimelineImport } from './timelineIo';

describe('IOC validation and import', () => {
  it('validates by type and accepts defanged input', () => {
    expect(validateIoc('ipv4', '203.0.113.9')).toBeNull();
    expect(validateIoc('ipv4', '999.1.1.1')).not.toBeNull();
    expect(validateIoc('domain', 'evil[.]example[.]com')).toBeNull();
    expect(validateIoc('domain', 'kernel32.dll')).not.toBeNull();
    expect(validateIoc('sha256', 'a'.repeat(63))).not.toBeNull();
    expect(validateIoc('sha256', 'a'.repeat(32) + 'b'.repeat(32))).toBeNull();
    expect(validateIoc('url', 'hxxp://evil[.]com/x')).toBeNull();
    expect(validateIoc('email', 'not-an-email')).not.toBeNull();
    expect(validateIoc('mutex', 'Global\\X1')).toBeNull();
  });

  it('imports CSV with type aliases, tags and verdicts, reporting bad rows', () => {
    const csv = 'type,value,tags,verdict\nip,203.0.113.9,c2;apt,malicious\ndomain,evil[.]com,,\nsha256,zzz,,\nbogus,x,,\n';
    const p = parseIocImport(csv);
    expect(p.format).toBe('csv');
    expect(p.items.map((i) => [i.type, i.value, i.verdict])).toEqual([['ipv4', '203.0.113.9', 'malicious'], ['domain', 'evil.com', undefined]]);
    expect(p.items[0].tags).toEqual(['c2', 'apt']);
    expect(p.invalid).toHaveLength(2);
  });

  it('imports JSON arrays of objects and plain strings, inferring type', () => {
    const p = parseIocImport(JSON.stringify([{ type: 'domain', value: 'a.example.com' }, '198.51.100.7', { value: 'nonsense value' }]));
    expect(p.format).toBe('json');
    expect(p.items.map((i) => i.type)).toEqual(['domain', 'ipv4']);
    expect(p.invalid).toHaveLength(1);
  });

  it('extracts indicators from free text and handles empty or broken input', () => {
    expect(parseIocImport('beacon to hxxp://evil[.]com/a and 203.0.113.9').items.map((i) => i.type).sort()).toEqual(['domain', 'ipv4', 'url']);
    expect(parseIocImport('   ').items).toEqual([]);
    expect(parseIocImport('{broken').invalid[0].reason).toMatch(/Invalid JSON/);
    expect(parseIocImport('nothing here at all').invalid[0].reason).toMatch(/No indicators/);
  });
});

describe('timeline import', () => {
  it('normalises each row, keeps original text and zone, and lists failures', () => {
    const csv = 'timestamp,source,category,summary\n2026-01-02 08:34:05 +05:30,evtx,logon,User logon\n2026-01-02 03:04:05,syslog,auth,sshd accepted\n01/02/2026 10:00,x,y,ambiguous\n';
    const p = parseTimelineImport(csv, 'UTC', { source: 'import', category: 'event' });
    expect(p.events).toHaveLength(2);
    expect(new Date(p.events[0].timestamp as Date).toISOString()).toBe('2026-01-02T03:04:05.000Z');
    expect(p.events[0].originalTimestamp).toBe('2026-01-02 08:34:05 +05:30');
    expect(p.events[0].timezone).toBe('+05:30');
    expect(p.events[1].timezone).toBe('UTC');
    expect(p.failed).toHaveLength(1);
    expect(p.failed[0].reason).toMatch(/ambiguous/i);
  });

  it('applies the chosen default zone and rejects files without a timestamp column', () => {
    const p = parseTimelineImport('timestamp,summary\n2026-01-02 08:34:05,a\n', '+05:30', { source: 's', category: 'c' });
    expect(new Date(p.events[0].timestamp as Date).toISOString()).toBe('2026-01-02T03:04:05.000Z');
    expect(parseTimelineImport('foo,bar\n1,2\n', 'UTC', { source: 's', category: 'c' }).failed[0].reason).toMatch(/timestamp/);
  });

  it('reads JSON events', () => {
    const p = parseTimelineImport(JSON.stringify([{ timestamp: '2026-01-02T03:04:05Z', summary: 'x', source: 'j' }]), 'UTC', { source: 's', category: 'c' });
    expect(p.format).toBe('json');
    expect(p.events[0].source).toBe('j');
  });
});
