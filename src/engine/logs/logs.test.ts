import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { analyzeAuth, AuthCollector, failedAttempts, recognizeAuth, type AuthEvent } from './auth';
import { detectJournalFormat, parseJournalExport, parseJournalJsonLine } from './journal';
import { detectEncoding, readLines } from './lines';
import { histogram } from './histogram';
import { ipInfo } from './ip';
import { loadLog, topN, topPatterns } from './load';
import { LogParser, messagePattern, repeatedCount, resolveTime, type LogEvent } from './syslog';

const blob = (s: string | Uint8Array) => new Blob([s as BlobPart]);
const collect = async (src: Blob | string, opts = {}) => {
  const lines: string[] = [];
  const res = await readLines(src, (l) => lines.push(l), opts);
  return { lines, res };
};

describe('readLines', () => {
  describe('UTF-16 input', () => {
    const u16le = (s: string, bom = true) => {
      const out = new Uint8Array((s.length + (bom ? 1 : 0)) * 2);
      let o = 0;
      if (bom) { out[o++] = 0xff; out[o++] = 0xfe; }
      for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[o++] = c & 0xff; out[o++] = c >> 8; }
      return out;
    };
    const u16be = (s: string, bom = true) => {
      const out = new Uint8Array((s.length + (bom ? 1 : 0)) * 2);
      let o = 0;
      if (bom) { out[o++] = 0xfe; out[o++] = 0xff; }
      for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[o++] = c >> 8; out[o++] = c & 0xff; }
      return out;
    };

    it('decodes UTF-16LE with a BOM and strips the BOM', async () => {
      const { lines, res } = await collect(blob(u16le('first line\r\nsecond \u00e9\r\n')));
      expect(lines).toEqual(['first line', 'second \u00e9']);
      expect(res.encoding).toBe('utf-16le');
    });
    it('decodes UTF-16BE with a BOM', async () => {
      const { lines, res } = await collect(blob(u16be('alpha\nbeta\n')));
      expect(lines).toEqual(['alpha', 'beta']);
      expect(res.encoding).toBe('utf-16be');
    });
    it('detects BOM-less UTF-16LE from the NUL pattern', async () => {
      const { lines, res } = await collect(blob(u16le('Task Name,Status\r\nUpdater,Ready\r\n', false)));
      expect(lines).toEqual(['Task Name,Status', 'Updater,Ready']);
      expect(res.encoding).toBe('utf-16le');
    });
    it('detects BOM-less UTF-16BE from the NUL pattern', async () => {
      const { lines } = await collect(blob(u16be('Task Name,Status\nUpdater,Ready\n', false)));
      expect(lines).toEqual(['Task Name,Status', 'Updater,Ready']);
    });
    it('keeps a code unit that is split across stream chunks intact', async () => {
      const bytes = u16le('abc\ndef\n'.repeat(400));
      const odd = new Blob([bytes.subarray(0, 1025) as BlobPart, bytes.subarray(1025) as BlobPart]);
      const { lines } = await collect(odd);
      expect(lines.length).toBe(800);
      expect(lines.every((l) => l === 'abc' || l === 'def')).toBe(true);
    });
    it('decodes UTF-16 inside gzip', async () => {
      const { lines, res } = await collect(blob(gzipSync(u16le('one\ntwo\n'))));
      expect(lines).toEqual(['one', 'two']);
      expect(res.gzip).toBe(true);
      expect(res.encoding).toBe('utf-16le');
    });
    it('does not mistake ordinary UTF-8 (or a short file) for UTF-16', () => {
      expect(detectEncoding(new TextEncoder().encode('plain ascii text with no nul bytes at all'))).toBe('utf-8');
      expect(detectEncoding(new TextEncoder().encode('\u00e9\u00e8\u00ea \u4e2d\u6587 text'))).toBe('utf-8');
      expect(detectEncoding(new Uint8Array([0x61, 0x00]))).toBe('utf-8');
      expect(detectEncoding(new Uint8Array(0))).toBe('utf-8');
      expect(detectEncoding(new Uint8Array([0xef, 0xbb, 0xbf, 0x61]))).toBe('utf-8');
    });
    it('reports utf-8 for plain input and for string sources', async () => {
      expect((await collect(blob('a\nb\n'))).res.encoding).toBe('utf-8');
      expect((await collect('a\nb\n')).res.encoding).toBe('utf-8');
    });
  });

  it('splits LF, CRLF and a final line without newline', async () => {
    const { lines, res } = await collect(blob('a\nb\r\nc'));
    expect(lines).toEqual(['a', 'b', 'c']);
    expect(res.lines).toBe(3);
    expect(res.stoppedEarly).toBeNull();
  });
  it('matches Node split() on a multi-chunk file', async () => {
    const rows = Array.from({ length: 120_000 }, (_, i) => `line ${i} ${'x'.repeat(i % 37)} é`);
    const text = rows.join('\n') + '\n';
    const { lines, res } = await collect(blob(text));
    expect(res.lines).toBe(rows.length);
    expect(lines.length).toBe(rows.length);
    expect(lines[0]).toBe(rows[0]);
    expect(lines[77_777]).toBe(rows[77_777]);
    expect(lines[rows.length - 1]).toBe(rows[rows.length - 1]);
    expect(res.bytes).toBe(Buffer.byteLength(text));
  });
  it('truncates over-long lines and keeps reading', async () => {
    const { lines, res } = await collect(blob(`short\n${'y'.repeat(200_000)}\nafter\n`), { maxLineChars: 1000 });
    expect(lines).toEqual(['short', 'y'.repeat(1000), 'after']);
    expect(res.truncatedLines).toBe(1);
  });
  it('reports a line cap only when more data follows', async () => {
    const five = '1\n2\n3\n4\n5\n';
    expect((await collect(blob(five), { maxLines: 5 })).res.stoppedEarly).toBeNull();
    const more = await collect(blob(five + '6\n'), { maxLines: 5 });
    expect(more.res.stoppedEarly).toBe('max-lines');
    expect(more.lines).toHaveLength(5);
    expect((await collect(five + '6\n', { maxLines: 5 })).res.stoppedEarly).toBe('max-lines');
    expect((await collect(five, { maxLines: 5 })).res.stoppedEarly).toBeNull();
  });
  it('reads gzip (checked against Node zlib) and caps inflated size', async () => {
    const text = Array.from({ length: 5000 }, (_, i) => `row ${i}`).join('\n') + '\n';
    const r = await collect(blob(gzipSync(Buffer.from(text))));
    expect(r.res.gzip).toBe(true);
    expect(r.lines).toHaveLength(5000);
    expect(r.lines[4999]).toBe('row 4999');
    const bomb = gzipSync(Buffer.alloc(40 * 1024 * 1024, 0x61));
    expect(bomb.length).toBeLessThan(200_000);
    const b = await collect(blob(bomb), { maxBytes: 1024 * 1024 });
    expect(b.res.stoppedEarly).toBe('max-bytes');
    expect(b.res.bytes).toBeLessThanOrEqual(1024 * 1024);
  });
  it('honours cancellation', async () => {
    const ac = new AbortController();
    ac.abort();
    await expect(readLines(blob('a\nb\n'), () => undefined, { signal: ac.signal })).rejects.toMatchObject({ name: 'AbortError' });
  });
  it('counts invalid UTF-8 instead of failing', async () => {
    const { lines, res } = await collect(blob(new Uint8Array([0x61, 0xff, 0xfe, 0x0a, 0x62])));
    expect(lines).toEqual(['a��', 'b']);
    expect(res.replacementChars).toBe(2);
  });
});

describe('syslog parsing and time handling', () => {
  const p = (line: string, parser = new LogParser()) => parser.parse(line, 1);

  it('parses a classic line without inventing a year or zone', () => {
    const e = p('Dec  1 09:00:00 web01 sshd[4242]: Failed password for root from 203.0.113.9 port 51234 ssh2')!;
    expect(e).toMatchObject({ format: 'classic', host: 'web01', tag: 'sshd', pid: 4242, tsText: 'Dec  1 09:00:00', exactMs: null });
    expect(e.message).toBe('Failed password for root from 203.0.113.9 port 51234 ssh2');
    expect(resolveTime(e).kind).toBe('unresolved');
    expect(resolveTime(e, { year: 2026 }).kind).toBe('unresolved');
    const r = resolveTime(e, { year: 2026, offsetMinutes: 330 });
    expect(r.kind).toBe('assumed');
    expect(r.ms).toBe(Date.parse('2026-12-01T09:00:00+05:30'));
    expect(r.zone).toBe('assumed UTC+05:30');
  });
  it('detects the December→January roll-over and anchors the year at the first or last line', () => {
    const parser = new LogParser();
    const a = parser.parse('Dec 31 23:59:59 h cron[1]: a', 1)!;
    const b = parser.parse('Jan  1 00:00:01 h cron[1]: b', 2)!;
    expect(parser.rollovers).toBe(1);
    expect(b.t - a.t).toBe(2000);
    const first = { year: 2026, anchor: 'first' as const, offsetMinutes: 0, totalRollovers: parser.rollovers };
    expect(resolveTime(a, first).ms).toBe(Date.parse('2026-12-31T23:59:59Z'));
    expect(resolveTime(b, first).ms).toBe(Date.parse('2027-01-01T00:00:01Z'));
    const last = { ...first, year: 2027, anchor: 'last' as const };
    expect(resolveTime(a, last).ms).toBe(Date.parse('2026-12-31T23:59:59Z'));
    expect(resolveTime(b, last).ms).toBe(Date.parse('2027-01-01T00:00:01Z'));
  });
  it('does not treat small out-of-order lines as a year roll-over', () => {
    const parser = new LogParser();
    parser.parse('Mar  2 10:00:00 h x[1]: a', 1);
    parser.parse('Mar  1 10:00:00 h x[1]: b', 2);
    parser.parse('Feb 28 10:00:00 h x[1]: c', 3);
    expect(parser.rollovers).toBe(0);
    expect(parser.backwards).toBe(2);
  });
  it('refuses 29 February in a non-leap year instead of rolling to 1 March', () => {
    const e = p('Feb 29 12:00:00 h x[1]: a')!;
    expect(resolveTime(e, { year: 2026, offsetMinutes: 0 })).toMatchObject({ kind: 'unresolved', ms: null });
    expect(resolveTime(e, { year: 2028, offsetMinutes: 0 }).ms).toBe(Date.parse('2028-02-29T12:00:00Z'));
  });
  it('parses rsyslog ISO and journalctl short-iso offsets exactly', () => {
    const a = p('2026-12-01T09:00:00.123456+05:30 host sshd[1]: x')!;
    expect(a).toMatchObject({ format: 'iso', exactMs: Date.parse('2026-12-01T09:00:00.123+05:30'), subMs: 456, zoneText: '+05:30' });
    expect(resolveTime(a)).toMatchObject({ kind: 'exact', zone: 'UTC+05:30' });
    const b = p('2026-12-01T09:00:00+0530 host sshd[1]: x')!;
    expect(b.exactMs).toBe(Date.parse('2026-12-01T09:00:00+05:30'));
    const z = p('2026-12-01T09:00:00Z host sshd[1]: x')!;
    expect(z.exactMs).toBe(Date.parse('2026-12-01T09:00:00Z'));
    expect(resolveTime(z).zone).toBe('UTC');
  });
  it('does not treat a zone-less ISO timestamp as UTC', () => {
    const e = p('2026-12-01 09:00:00 host app[1]: x')!;
    expect(e.exactMs).toBeNull();
    expect(resolveTime(e).kind).toBe('unresolved');
    expect(resolveTime(e, { offsetMinutes: 60 }).ms).toBe(Date.parse('2026-12-01T09:00:00+01:00'));
  });
  it('parses RFC 5424 with structured data, escapes and NILVALUE fields', () => {
    const e = p('<34>1 2026-12-01T09:00:00.003Z mymachine su 123 ID47 [exampleSDID@32473 iut="3" note="a\\]b"][x@1 k="v"] \'su root\' failed on /dev/pts/8')!;
    expect(e).toMatchObject({ format: 'rfc5424', host: 'mymachine', tag: 'su', pid: 123, facility: 'auth', severity: 'crit', exactMs: Date.parse('2026-12-01T09:00:00.003Z') });
    expect(e.message).toBe("'su root' failed on /dev/pts/8");
    expect(e.fields?.msgid).toBe('ID47');
    const n = p('<165>1 2026-12-01T09:00:00Z host - - - - plain')!;
    expect(n).toMatchObject({ tag: '', pid: null, message: 'plain', facility: 'local4', severity: 'notice' });
    expect(p('<34>1 - host app 1 - - msg')).toBeNull();
  });
  it('parses PRI-prefixed classic (RFC 3164) lines', () => {
    const e = p('<38>Dec  1 09:00:00 host sshd[1]: x')!;
    expect(e).toMatchObject({ format: 'rfc3164', pri: 38, facility: 'auth', severity: 'info' });
  });
  it('splits tags and handles messages without one', () => {
    expect(p('Dec  1 09:00:00 h kernel: [  12.5] eth0 up')).toMatchObject({ tag: 'kernel', pid: null });
    const r = p('Dec  1 09:00:00 h last message repeated 3 times')!;
    expect(r.tag).toBe('');
    expect(repeatedCount(r.message)).toBe(3);
    expect(p('Dec  1 09:00:00 h systemd-logind[880]: New session 5 of user alice.')).toMatchObject({ tag: 'systemd-logind', pid: 880 });
  });
  it('rejects lines it cannot place and says why', () => {
    const parser = new LogParser();
    expect(parser.parse('not a syslog line at all', 1)).toBeNull();
    expect(parser.lastReason).toMatch(/timestamp/);
    expect(parser.parse('<999>Dec  1 09:00:00 h x: y', 2)).toBeNull();
    expect(parser.parse('2026-13-45T25:61:61Z host x: y', 3)).toMatchObject({ exactMs: null });
  });
  it('groups messages by pattern', () => {
    expect(messagePattern('Failed password for root from 203.0.113.9 port 51234 ssh2')).toBe('Failed password for root from <ip> port <n> ssh<n>');
    expect(messagePattern('session deadbeefcafe opened')).toBe('session <hex> opened');
  });
  it('is linear on hostile input', () => {
    const t0 = performance.now();
    const parser = new LogParser();
    parser.parse('Dec  1 09:00:00 h ' + 'a '.repeat(30_000), 1);
    parser.parse('<34>1 2026-12-01T09:00:00Z h a 1 - [' + 'a\\]'.repeat(20_000), 2);
    parser.parse('2026-12-01T09:00:00Z ' + ' '.repeat(50_000) + 'x', 3);
    for (let i = 0; i < 20_000; i++) parser.parse(`Dec  1 09:00:${String(i % 60).padStart(2, '0')} host sshd[${i}]: Failed password for u${i} from 10.0.0.${i % 255} port ${i} ssh2`, i + 4);
    expect(performance.now() - t0).toBeLessThan(1500);
  });
});

describe('journal exports', () => {
  const enc = new TextEncoder();
  const text = (name: string, value: string) => enc.encode(`${name}=${value}\n`);
  const binary = (name: string, value: string) => {
    const v = enc.encode(value);
    const len = new Uint8Array(8);
    new DataView(len.buffer).setBigUint64(0, BigInt(v.length), true);
    return Buffer.concat([enc.encode(`${name}\n`), len, v, enc.encode('\n')]);
  };
  const cat = (...parts: (Uint8Array | Buffer)[]) => new Uint8Array(Buffer.concat(parts));
  const run = async (b: Uint8Array) => {
    const events: LogEvent[] = [];
    const stats = await parseJournalExport(b, (e) => events.push(e));
    return { events, stats };
  };

  it('parses text and binary fields, keeping multi-line messages and microsecond time', async () => {
    const us = '1764579600123456';
    const b = cat(
      text('__CURSOR', 's=abc'), text('__REALTIME_TIMESTAMP', us), text('__MONOTONIC_TIMESTAMP', '1000'), text('_BOOT_ID', 'b1'), text('_HOSTNAME', 'web01'),
      text('SYSLOG_IDENTIFIER', 'sshd'), text('_PID', '4242'), text('PRIORITY', '6'), text('SYSLOG_FACILITY', '4'), text('MESSAGE', 'Failed password for root from 203.0.113.9 port 1 ssh2'), enc.encode('\n'),
      text('__REALTIME_TIMESTAMP', '1764579601000000'), text('_BOOT_ID', 'b1'), binary('MESSAGE', 'line one\nline two'), text('_COMM', 'prog'), enc.encode('\n'),
    );
    const { events, stats } = await run(b);
    expect(stats.entries).toBe(2);
    expect(stats.bootIds.get('b1')).toBe(2);
    expect(events[0]).toMatchObject({ format: 'journal', host: 'web01', tag: 'sshd', pid: 4242, facility: 'auth', severity: 'info', exactMs: 1764579600123, subMs: 456, zoneText: 'UTC' });
    expect(new Date(events[0].exactMs!).toISOString()).toBe(new Date(Number(us) / 1000).toISOString());
    expect(events[1].message).toBe('line one\nline two');
    expect(events[1].tag).toBe('prog');
  });
  it('keeps earlier entries when the export is cut inside a binary field', async () => {
    const good = cat(text('__REALTIME_TIMESTAMP', '1764579600000000'), text('MESSAGE', 'ok'), enc.encode('\n'));
    const cut = binary('MESSAGE', 'x'.repeat(100)).subarray(0, 40);
    const { events, stats } = await run(cat(good, text('__REALTIME_TIMESTAMP', '1764579602000000'), cut));
    expect(stats.malformed).toBe(true);
    expect(stats.partialEntryDropped).toBe(true);
    expect(events.map((e) => e.message)).toEqual(['ok']);
  });
  it('flags an export whose last text field has no line break (possibly cut off) but keeps the entry', async () => {
    const whole = cat(text('__REALTIME_TIMESTAMP', '1764579600000000'), text('MESSAGE', 'complete'), enc.encode('\n'));
    expect((await run(whole)).stats.unterminated).toBe(false);
    const cut = cat(text('__REALTIME_TIMESTAMP', '1764579600000000'), enc.encode('MESSAGE=compl'));
    const { events, stats } = await run(cut);
    expect(stats.unterminated).toBe(true);
    expect(stats.malformed).toBe(false);
    expect(events.map((e) => e.message)).toEqual(['compl']);
  });
  it('skips entries without a timestamp and counts them', async () => {
    const { events, stats } = await run(cat(text('MESSAGE', 'no time'), enc.encode('\n'), text('__REALTIME_TIMESTAMP', '1764579600000000'), text('MESSAGE', 'timed'), enc.encode('\n')));
    expect(events).toHaveLength(1);
    expect(stats.noTimestamp).toBe(1);
  });
  it('parses journalctl -o json including byte-array messages', () => {
    const e = parseJournalJsonLine(JSON.stringify({ __REALTIME_TIMESTAMP: '1764579600123456', MESSAGE: [104, 105, 0xc3, 0xa9], _HOSTNAME: 'h', SYSLOG_IDENTIFIER: 'x', _PID: '7' }), 1)!;
    expect(e.message).toBe('hié');
    expect(e.pid).toBe(7);
    expect(e.exactMs).toBe(1764579600123);
    expect(parseJournalJsonLine('not json', 2)).toBeNull();
    expect(parseJournalJsonLine('{"MESSAGE":"x"}', 3)).toBeNull();
  });
  it('detects the three input formats', () => {
    expect(detectJournalFormat(enc.encode('{"__REALTIME_TIMESTAMP":"1"}'))).toBe('json');
    expect(detectJournalFormat(enc.encode('__CURSOR=s=1\n__REALTIME_TIMESTAMP=1\n'))).toBe('export');
    expect(detectJournalFormat(enc.encode('2026-12-01T09:00:00+0530 host sshd[1]: x\n'))).toBe('text');
  });
});

// ---------------------------------------------------------------------------

describe('auth recognition', () => {
  let n = 0;
  const parser = new LogParser();
  const A = (msg: string, tag = 'sshd', pid = 100): AuthEvent | null => {
    n++;
    const e = parser.parse(`Dec  1 09:00:${String(n % 60).padStart(2, '0')} host ${tag}[${pid}]: ${msg}`, n);
    return e ? recognizeAuth(e) : null;
  };

  it('recognises sshd accepted logins with key fingerprints', () => {
    expect(A('Accepted password for alice from 198.51.100.7 port 40022 ssh2')).toMatchObject({ kind: 'ssh-accepted', outcome: 'success', user: 'alice', srcIp: '198.51.100.7', port: 40022, method: 'password' });
    expect(A('Accepted publickey for bob from 2001:db8::5 port 22 ssh2: ED25519 SHA256:abcDEF123+/xyz')).toMatchObject({ user: 'bob', srcIp: '2001:db8::5', method: 'publickey', keyType: 'ED25519', fingerprint: 'SHA256:abcDEF123+/xyz' });
    expect(A('Accepted keyboard-interactive/pam for carol from 192.0.2.1 port 22 ssh2')).toMatchObject({ method: 'keyboard-interactive/pam' });
  });
  it('recognises failures, invalid users and pre-auth closes', () => {
    expect(A('Failed password for root from 203.0.113.9 port 51234 ssh2')).toMatchObject({ kind: 'ssh-failed', outcome: 'failure', user: 'root', invalidUser: false });
    expect(A('Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2')).toMatchObject({ kind: 'ssh-failed', user: 'admin', invalidUser: true });
    expect(A('Failed publickey for git from 203.0.113.9 port 1 ssh2: RSA SHA256:zzz')).toMatchObject({ kind: 'ssh-failed', method: 'publickey' });
    expect(A('Invalid user test from 203.0.113.9 port 4444')).toMatchObject({ kind: 'ssh-invalid-user', user: 'test', srcIp: '203.0.113.9', port: 4444 });
    expect(A('Invalid user test from 203.0.113.9')).toMatchObject({ kind: 'ssh-invalid-user', port: undefined });
    expect(A('Connection closed by invalid user test 203.0.113.9 port 4444 [preauth]')).toMatchObject({ kind: 'ssh-preauth-close', invalidUser: true });
    expect(A('Disconnected from authenticating user root 203.0.113.9 port 4444 [preauth]')).toMatchObject({ kind: 'ssh-preauth-close', invalidUser: false, user: 'root' });
    expect(A('error: maximum authentication attempts exceeded for root from 203.0.113.9 port 4444 ssh2 [preauth]')).toMatchObject({ kind: 'ssh-maxauth' });
  });
  it('recognises scanner/probe lines and the sshd-session split', () => {
    expect(A('Connection closed by 203.0.113.9 port 4444 [preauth]')).toMatchObject({ kind: 'ssh-probe', srcIp: '203.0.113.9' });
    expect(A('Did not receive identification string from 203.0.113.9 port 4444')).toMatchObject({ kind: 'ssh-probe' });
    expect(A("Bad protocol version identification 'GET / HTTP/1.1' from 203.0.113.9 port 4444")).toMatchObject({ kind: 'ssh-probe' });
    expect(A('Unable to negotiate with 203.0.113.9 port 4444: no matching key exchange method found.')).toMatchObject({ kind: 'ssh-probe' });
    expect(A('Failed password for root from 203.0.113.9 port 51234 ssh2', 'sshd-session')).toMatchObject({ kind: 'ssh-failed' });
    expect(A('Server listening on 0.0.0.0 port 22.')).toMatchObject({ kind: 'service-event' });
  });
  it('recognises PAM, sudo, su, login and account changes', () => {
    expect(A('pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root')).toMatchObject({ kind: 'pam-auth-failure', user: 'root', srcIp: '203.0.113.9' });
    expect(A('pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)')).toMatchObject({ kind: 'session-opened', user: 'alice' });
    expect(A('pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)', 'sudo')).toMatchObject({ kind: 'session-opened', user: 'root', actor: 'alice' });
    expect(A('alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow', 'sudo')).toMatchObject({ kind: 'sudo-command', actor: 'alice', user: 'root', command: '/usr/bin/cat /etc/shadow', tty: 'pts/0' });
    expect(A('mallory : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash', 'sudo')).toMatchObject({ kind: 'sudo-not-allowed', actor: 'mallory', command: '/bin/bash' });
    expect(A('bob : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/bin/ls', 'sudo')).toMatchObject({ kind: 'sudo-failure', actor: 'bob' });
    expect(A('alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo a ; b', 'sudo')?.command).toBe('/bin/echo a ; b');
    expect(A('(to root) alice on pts/0', 'su')).toMatchObject({ kind: 'su-success', user: 'root', actor: 'alice' });
    expect(A('FAILED SU (to root) alice on pts/0', 'su')).toMatchObject({ kind: 'su-failure' });
    expect(A("FAILED LOGIN (1) on '/dev/tty1' FOR 'bob', Authentication failure", 'login')).toMatchObject({ kind: 'login-failed', user: 'bob' });
    expect(A('new user: name=toor, UID=0, GID=0, home=/root, shell=/bin/bash', 'useradd')).toMatchObject({ kind: 'user-added', user: 'toor', command: '0' });
    expect(A("add 'eve' to group 'sudo'", 'usermod')).toMatchObject({ kind: 'group-membership', user: 'eve', command: 'sudo' });
    expect(A('pam_unix(passwd:chauthtok): password changed for eve', 'passwd')).toMatchObject({ kind: 'password-changed', user: 'eve' });
    expect(A('New session 5 of user alice.', 'systemd-logind')).toMatchObject({ kind: 'session-opened', user: 'alice' });
  });
  it('leaves unrelated lines alone', () => {
    expect(A('Started Daily apt download activities.', 'systemd')).toBeNull();
    expect(A('something unexpected happened', 'sshd')).toBeNull();
  });
  it('reports unrecognised sshd lines instead of hiding them', () => {
    const c = new AuthCollector();
    const p = new LogParser();
    for (const [i, m] of ['Failed password for root from 1.2.3.4 port 1 ssh2', 'weird new message 17', 'weird new message 18', 'Disconnecting: Too many authentication failures [preauth]'].entries()) {
      c.add(p.parse(`Dec  1 09:00:0${i} h sshd[1]: ${m}`, i + 1)!);
    }
    expect(c.sshdLines).toBe(4);
    expect(c.sshdRecognised).toBe(1);
    expect(c.unrecognised()[0]).toMatchObject({ pattern: 'weird new message <n>', count: 2 });
  });
});

// ---------------------------------------------------------------------------

describe('auth analysis', () => {
  const mk = (rows: { t: string; msg: string; pid?: number; tag?: string }[]) => {
    const parser = new LogParser();
    const col = new AuthCollector();
    rows.forEach((r, i) => col.add(parser.parse(`${r.t} host ${r.tag ?? 'sshd'}[${r.pid ?? 1000 + i}]: ${r.msg}`, i + 1)!));
    return col.events;
  };
  const ts = (sec: number, day = 1) => `Dec ${String(day).padStart(2)} ${String(Math.floor(sec / 3600) % 24).padStart(2, '0')}:${String(Math.floor(sec / 60) % 60).padStart(2, '0')}:${String(sec % 60).padStart(2, '0')}`;
  const fail = (sec: number, ip: string, user = 'root', pid?: number) => ({ t: ts(sec), msg: `Failed password for ${user} from ${ip} port 4000 ssh2`, pid });

  it('counts one attempt per connection however many lines it produced', () => {
    const pid = 777;
    const rows = [
      { t: ts(1), msg: 'Invalid user admin from 203.0.113.9 port 4000', pid },
      { t: ts(1), msg: 'pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=admin', pid },
      { t: ts(2), msg: 'Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2', pid },
      { t: ts(3), msg: 'Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2', pid },
      { t: ts(4), msg: 'Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2', pid },
      { t: ts(5), msg: 'Connection closed by invalid user admin 203.0.113.9 port 4000 [preauth]', pid },
      // A key-only server logs no "Failed" lines: the connection still counts once.
      { t: ts(10), msg: 'Invalid user oracle from 203.0.113.10 port 5000', pid: 888 },
      { t: ts(11), msg: 'Connection closed by invalid user oracle 203.0.113.10 port 5000 [preauth]', pid: 888 },
    ];
    const att = failedAttempts(mk(rows));
    expect(att).toHaveLength(4);
    expect(att.filter((a) => a.srcIp === '203.0.113.9')).toHaveLength(3);
    expect(att.filter((a) => a.srcIp === '203.0.113.10')).toHaveLength(1);
  });
  it('flags brute force at the threshold inside the window, and not outside it', () => {
    const burst = Array.from({ length: 10 }, (_, i) => fail(100 + i * 10, '203.0.113.9'));
    const f = analyzeAuth(mk(burst)).findings.find((x) => x.code === 'brute-force')!;
    expect(f).toMatchObject({ ip: '203.0.113.9', count: 10, severity: 'high', firstLine: 1, lastLine: 10 });
    expect(analyzeAuth(mk(burst.slice(0, 9))).findings.some((x) => x.code === 'brute-force')).toBe(false);
    const slow = Array.from({ length: 30 }, (_, i) => fail(i * 700, '203.0.113.9'));
    expect(analyzeAuth(mk(slow)).findings.some((x) => x.code === 'brute-force')).toBe(false);
    // Exactly 600 s apart is still inside a 600 s window.
    const edge = Array.from({ length: 4 }, (_, i) => fail(i * 200, '203.0.113.9'));
    expect(analyzeAuth(mk(edge), { bruteForceAttempts: 4 }).findings.some((x) => x.code === 'brute-force')).toBe(true);
    expect(analyzeAuth(mk(edge), { bruteForceAttempts: 4, windowSeconds: 599 }).findings.some((x) => x.code === 'brute-force')).toBe(false);
  });
  it('matches a brute-force O(n²) reference on seeded random data', () => {
    let seed = 12345;
    const rnd = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff);
    const times: Record<string, number[]> = { '198.51.100.1': [], '198.51.100.2': [], '198.51.100.3': [] };
    const rows: ReturnType<typeof fail>[] = [];
    for (let i = 0; i < 400; i++) {
      const ip = Object.keys(times)[Math.floor(rnd() * 3)];
      const s = Math.floor(rnd() * 3600);
      times[ip].push(s);
      rows.push(fail(s, ip, `u${i % 7}`, 5000 + i));
    }
    rows.sort((a, b) => a.t.localeCompare(b.t));
    const report = analyzeAuth(mk(rows), { bruteForceAttempts: 3, windowSeconds: 120 });
    for (const [ip, list] of Object.entries(times)) {
      let best = 0;
      for (const a of list) best = Math.max(best, list.filter((b) => b >= a && b - a <= 120).length);
      const f = report.findings.find((x) => x.code === 'brute-force' && x.ip === ip)!;
      expect(f.count).toBe(best);
    }
  });
  it('works across the December→January roll-over', () => {
    const parser = new LogParser();
    const col = new AuthCollector();
    for (let i = 0; i < 10; i++) {
      const line = i < 5 ? `Dec 31 23:59:${String(50 + i).padStart(2, '0')}` : `Jan  1 00:00:0${i - 5}`;
      col.add(parser.parse(`${line} h sshd[${i}]: Failed password for root from 203.0.113.9 port 1 ssh2`, i + 1)!);
    }
    expect(analyzeAuth(col.events).findings.find((f) => f.code === 'brute-force')?.count).toBe(10);
  });
  it('flags password spraying and user enumeration', () => {
    const rows = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank'].map((u, i) => ({ t: ts(10 + i), msg: `Failed password for invalid user ${u} from 203.0.113.50 port 1 ssh2` }));
    const codes = analyzeAuth(mk(rows)).findings.map((f) => f.code);
    expect(codes).toContain('password-spraying');
    expect(codes).toContain('user-enumeration');
    expect(codes).not.toContain('brute-force');
  });
  it('flags a login that follows repeated failures from the same address only', () => {
    const fails = (n: number) => Array.from({ length: n }, (_, i) => fail(100 + i, '203.0.113.9', 'admin'));
    const win = { t: ts(200), msg: 'Accepted password for admin from 203.0.113.9 port 4000 ssh2' };
    const a = analyzeAuth(mk([...fails(6), win])).findings.find((f) => f.code === 'success-after-failures')!;
    expect(a).toMatchObject({ severity: 'high', count: 6, user: 'admin', ip: '203.0.113.9' });
    expect(analyzeAuth(mk([...fails(12), win])).findings.find((f) => f.code === 'success-after-failures')?.severity).toBe('critical');
    expect(analyzeAuth(mk([...fails(6), { ...win, msg: win.msg.replace('203.0.113.9', '198.51.100.9') }])).findings.some((f) => f.code === 'success-after-failures')).toBe(false);
    expect(analyzeAuth(mk([...fails(4), win])).findings.some((f) => f.code === 'success-after-failures')).toBe(false);
  });
  it('flags distributed attacks on one account', () => {
    const rows = Array.from({ length: 12 }, (_, i) => fail(10 + i, `198.51.100.${i + 1}`, 'root'));
    expect(analyzeAuth(mk(rows)).findings.find((f) => f.code === 'distributed-attack')).toMatchObject({ user: 'root', count: 12 });
  });
  it('flags root logins, UID 0 accounts, privileged-group additions and denied sudo', () => {
    const f = analyzeAuth(mk([
      { t: ts(1), msg: 'Accepted password for root from 198.51.100.4 port 1 ssh2' },
      { t: ts(2), msg: 'Accepted publickey for root from 198.51.100.4 port 1 ssh2: ED25519 SHA256:k' },
      { t: ts(3), msg: 'new user: name=toor, UID=0, GID=0, home=/root, shell=/bin/bash', tag: 'useradd' },
      { t: ts(4), msg: "add 'eve' to group 'docker'", tag: 'usermod' },
      { t: ts(5), msg: "add 'eve' to group 'users'", tag: 'usermod' },
      { t: ts(6), msg: 'mallory : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash', tag: 'sudo' },
    ])).findings;
    const by = (code: string) => f.filter((x) => x.code === code);
    expect(by('root-ssh-login').map((x) => x.severity).sort()).toEqual(['high', 'medium']);
    expect(by('new-uid0-account')[0].severity).toBe('critical');
    expect(by('privileged-group-add')).toHaveLength(1);
    expect(by('privileged-group-add')[0].message).toMatch(/effectively root/);
    expect(by('sudo-denied')).toHaveLength(1);
    expect(f[0].severity).toBe('critical');
  });
  it('summarises per address, per account, sudo use and key fingerprints', () => {
    const r = analyzeAuth(mk([
      { t: ts(1), msg: 'Accepted publickey for alice from 198.51.100.4 port 1 ssh2: ED25519 SHA256:key1' },
      { t: ts(2), msg: 'Accepted publickey for alice from 198.51.100.5 port 1 ssh2: ED25519 SHA256:key1' },
      fail(3, '203.0.113.9', 'root'),
      { t: ts(4), msg: 'Connection closed by 203.0.113.9 port 1 [preauth]' },
      { t: ts(5), msg: 'alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls', tag: 'sudo' },
      { t: ts(6), msg: 'alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls', tag: 'sudo' },
    ]));
    expect(r.byIp.find((x) => x.ip === '203.0.113.9')).toMatchObject({ attempts: 1, probes: 1, successes: 0 });
    expect(r.byUser.find((x) => x.user === 'alice')).toMatchObject({ successes: 2, methods: ['publickey'] });
    expect(r.keys).toEqual([{ user: 'alice', keyType: 'ED25519', fingerprint: 'SHA256:key1', logins: 2, ips: ['198.51.100.4', '198.51.100.5'] }]);
    expect(r.sudo[0]).toMatchObject({ actor: 'alice', target: 'root', commands: 2, samples: ['/bin/ls'] });
  });
});

describe('loadLog', () => {
  const sshFail = (i: number) => `Dec  1 09:${String(Math.floor(i / 60)).padStart(2, '0')}:${String(i % 60).padStart(2, '0')} web01 sshd[${1000 + i}]: Failed password for root from 203.0.113.9 port ${2000 + i} ssh2`;

  it('streams everything but retains only the cap, and says so', async () => {
    const text = Array.from({ length: 50 }, (_, i) => sshFail(i)).join('\n') + '\n';
    const r = await loadLog(blob(text), { maxRetained: 10, wantAuth: true });
    expect(r.eventCount).toBe(50);
    expect(r.events).toHaveLength(10);
    expect(r.capped).toBe(true);
    expect(r.auth!.events).toHaveLength(50);
    expect([...r.stats.perMinute.values()].reduce((a, b) => a + b, 0)).toBe(50);
    expect(topN(r.stats.byTag, 1)).toEqual([['sshd', 50]]);
    expect(topPatterns(r.stats, 1)[0]).toMatchObject({ pattern: 'Failed password for root from <ip> port <n> ssh<n>', count: 50 });
    expect(r.first?.line).toBe(1);
    expect(r.last?.line).toBe(50);
  });
  it('separates events, unparsed lines, blank lines and journalctl markers', async () => {
    const text = ['-- Logs begin at Mon 2026-11-30 --', '', sshFail(1), '    at continuation of a stack trace', sshFail(2), '-- Boot 0123456789abcdef --'].join('\n');
    const r = await loadLog(text);
    expect(r.eventCount).toBe(2);
    expect(r.metaLines).toBe(2);
    expect(r.unparsedCount).toBe(1);
    expect(r.unparsed[0]).toMatchObject({ line: 4, reason: expect.stringMatching(/timestamp/) });
  });
  it('mixes journal JSON lines with text lines and flags the format mix', async () => {
    const j = JSON.stringify({ __REALTIME_TIMESTAMP: '1764579600000000', MESSAGE: 'from json', _HOSTNAME: 'h', SYSLOG_IDENTIFIER: 'x' });
    const r = await loadLog(`${j}\n2026-12-01T09:00:00Z h x[1]: from text\n`);
    expect(r.eventCount).toBe(2);
    expect(r.formats.journal).toBe(1);
    expect(r.formats.iso).toBe(1);
    expect(r.input).toBe('journal-json');
  });
  it('loads a journal export from a Blob and from a string', async () => {
    const enc = new TextEncoder();
    const entry = (us: string, msg: string) => `__CURSOR=s\n__REALTIME_TIMESTAMP=${us}\n_BOOT_ID=b1\n_HOSTNAME=h\nSYSLOG_IDENTIFIER=sshd\n_PID=9\nMESSAGE=${msg}\n\n`;
    const body = entry('1764579600000000', 'Failed password for root from 203.0.113.9 port 1 ssh2') + entry('1764579601000000', 'Failed password for root from 203.0.113.9 port 2 ssh2');
    for (const src of [blob(enc.encode(body)), body]) {
      const r = await loadLog(src, { wantAuth: true });
      expect(r.input).toBe('journal-export');
      expect(r.eventCount).toBe(2);
      expect(r.journal?.bootIds.get('b1')).toBe(2);
      expect(r.auth!.events.map((a) => a.kind)).toEqual(['ssh-failed', 'ssh-failed']);
      expect(r.events[0].exactMs).toBe(1764579600000);
    }
  });
  it('refuses a gzip-compressed journal export with an actionable message', async () => {
    const gz = gzipSync(Buffer.from('__CURSOR=s=1\n__REALTIME_TIMESTAMP=1764579600000000\nMESSAGE=x\n\n'));
    await expect(loadLog(blob(gz))).rejects.toThrow(/Decompress/);
  });
  it('tracks events that go backwards in time', async () => {
    const r = await loadLog(['Dec  1 10:00:00 h a[1]: x', 'Dec  1 09:00:00 h a[1]: y'].join('\n'));
    expect(r.backwards).toBe(1);
  });
});

describe('histogram', () => {
  it('returns null for no data', () => {
    expect(histogram(new Map())).toBeNull();
  });
  it('keeps every event, uses one-minute bins for a short span and includes empty bins', () => {
    const h = histogram(new Map([[100, 3], [102, 5]]), 60)!;
    expect(h.binMinutes).toBe(1);
    expect(h.bins.map((b) => b.count)).toEqual([3, 0, 5]);
    expect(h.total).toBe(8);
    expect(h.max).toBe(5);
  });
  it('widens bins so there are never more than maxBins, without losing counts', () => {
    const m = new Map<number, number>();
    let total = 0;
    for (let i = 0; i < 5000; i += 7) {
      m.set(1_000_000 + i, i % 5 + 1);
      total += i % 5 + 1;
    }
    const h = histogram(m, 40)!;
    expect(h.bins.length).toBeLessThanOrEqual(40);
    expect(h.bins.reduce((s, b) => s + b.count, 0)).toBe(total);
    expect(h.bins[0].startMinute % h.binMinutes).toBe(0);
  });
  it('handles spans of years with whole-day bins', () => {
    const h = histogram(new Map([[0, 1], [60 * 24 * 365 * 5, 2]]), 30)!;
    expect(h.binMinutes % 1440).toBe(0);
    expect(h.bins.length).toBeLessThanOrEqual(30);
    expect(h.total).toBe(3);
  });
});

describe('ipInfo', () => {
  it('classifies public, private and invalid addresses', () => {
    expect(ipInfo('203.0.113.5')?.scope.isPublic).toBe(false); // documentation range
    expect(ipInfo('8.8.8.8')).toMatchObject({ ip: '8.8.8.8', version: 4, scope: { isPublic: true } });
    expect(ipInfo('10.1.2.3')?.scope).toMatchObject({ isPublic: false, scope: 'private' });
    expect(ipInfo('2606:4700:4700::1111')).toMatchObject({ version: 6, scope: { isPublic: true } });
    expect(ipInfo('fe80::1')?.scope.isPublic).toBe(false);
    expect(ipInfo('999.1.1.1')).toBeNull();
    expect(ipInfo('not-an-ip')).toBeNull();
  });
});
