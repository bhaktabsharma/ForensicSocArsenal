import { describe, expect, it } from 'vitest';
import { analyzeFileMeta, buildMacb, cmpInstant, DEFAULT_FM_CONFIG, FM_RULES, fmtInstant, sensitiveKind, type FmAssume, type FmConfig } from './fileMeta';
import { modeFromSymbolic, parseFileMetaText, parseFullIso, type FmParse, type FmParseOptions } from './fileMetaParse';

// Epoch values below come from `date -u -d ... +%s`, not from the code under test.
const E_1201_0900 = 1796115600; // 2026-12-01 09:00:00 UTC
const E_1130_1200 = 1796040000; // 2026-11-30 12:00:00 UTC
const E_1201_1430 = 1796135400; // 2026-12-01 14:30:00 UTC
const E_1201_0000 = 1796083200; // 2026-12-01 00:00:00 UTC
const E_2025_1220 = 1766224800; // 2025-12-20 10:00:00 UTC

const OPTS: FmParseOptions = { lsKey: 'm', baseDir: null };
const parse = (s: string, o = OPTS): FmParse => parseFileMetaText(s.split('\n'), o);
const UTC: FmAssume = { year: 2026, offsetMinutes: 0 };
const run = (s: string, assume = UTC, cfg: FmConfig = DEFAULT_FM_CONFIG) => analyzeFileMeta(parse(s), assume, cfg);
const ruleIds = (s: string, assume = UTC, cfg: FmConfig = DEFAULT_FM_CONFIG) => run(s, assume, cfg).findings.map((f) => f.rule);

const stat = (path: string, o: { mode?: string; sym?: string; user?: string; a?: string; m?: string; c?: string; b?: string; type?: string; size?: number } = {}) => `  File: ${path}
  Size: ${o.size ?? 100}      \tBlocks: 8          IO Block: 4096   ${o.type ?? 'regular file'}
Device: 801h/2049d\tInode: 131074      Links: 1
Access: (${o.mode ?? '0644'}/${o.sym ?? '-rw-r--r--'})  Uid: (    0/    ${o.user ?? 'root'})   Gid: (    0/    root)
Access: ${o.a ?? '2026-12-01 09:00:00.123456789 +0000'}
Modify: ${o.m ?? '2026-11-30 12:00:00.250000000 +0000'}
Change: ${o.c ?? '2026-12-01 09:00:00.123456789 +0000'}
 Birth: ${o.b ?? '2026-11-01 08:00:00.111111111 +0000'}`;

describe('parsing', () => {
  it('reads a GNU stat block with every field', () => {
    const p = parse(`  File: /etc/passwd
  Size: 2345      \tBlocks: 8          IO Block: 4096   regular file
Device: 801h/2049d\tInode: 131074      Links: 1
Access: (0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (    0/    root)
Access: 2026-12-01 09:00:00.123456789 +0000
Modify: 2026-11-30 12:00:00.000000000 +0000
Change: 2026-12-01 09:00:00.123456789 +0000
 Birth: 2026-11-01 08:00:00.111111111 +0000`);
    expect(p.entries).toHaveLength(1);
    const e = p.entries[0];
    expect(e).toMatchObject({ source: 'stat', path: '/etc/passwd', type: 'file', size: 2345, inode: 131074, links: 1, mode: 0o644, user: 'root', group: 'root', uid: 0, gid: 0 });
    expect(e.times.m?.frac).toBe('000000000');
    expect(e.times.a?.offsetMin).toBe(0);
    expect(p.unparsedCount).toBe(0);
  });

  it('splits several stat blocks and reads symlinks, quoted names and "Birth: -"', () => {
    const p = parse(`  File: /bin -> usr/bin
  Size: 7         \tBlocks: 0          IO Block: 4096   symbolic link
Device: 801h/2049d\tInode: 12      Links: 1
Access: (0777/lrwxrwxrwx)  Uid: (    0/    root)   Gid: (    0/    root)
Access: 2026-12-01 09:00:00.000000000 +0000
Modify: 2026-11-30 12:00:00.000000000 +0000
Change: 2026-11-30 12:00:00.000000000 +0000
 Birth: -
  File: ‘/tmp/a b’
  Size: 0         \tBlocks: 0          IO Block: 4096   regular empty file
Device: 801h/2049d\tInode: 13      Links: 1
Access: (0600/-rw-------)  Uid: ( 1000/     bob)   Gid: ( 1000/     bob)
Access: 2026-12-01 09:00:00.000000000 +0000
Modify: 2026-11-30 12:00:00.000000000 +0000
Change: 2026-11-30 12:00:00.000000000 +0000
 Birth: 2026-11-30 12:00:00.000000000 +0000`);
    expect(p.entries).toHaveLength(2);
    expect(p.entries[0]).toMatchObject({ path: '/bin', target: 'usr/bin', type: 'symlink', birthUnavailable: true });
    expect(p.entries[0].times.b).toBeUndefined();
    expect(p.entries[1]).toMatchObject({ path: '/tmp/a b', type: 'file', size: 0, user: 'bob', uid: 1000 });
  });

  it('turns symbolic modes into numbers', () => {
    expect(modeFromSymbolic('-rwsr-xr-x')).toEqual({ type: 'file', mode: 0o4755 });
    expect(modeFromSymbolic('-rwSr-xr-x').mode).toBe(0o4655);
    expect(modeFromSymbolic('drwxrwsr-x')).toEqual({ type: 'dir', mode: 0o2775 });
    expect(modeFromSymbolic('drwxrwxrwt').mode).toBe(0o1777);
    expect(modeFromSymbolic('drwxrwxrwT').mode).toBe(0o1776);
    expect(modeFromSymbolic('crw-rw-rw-')).toEqual({ type: 'char', mode: 0o666 });
  });

  it('reads ls -l in full-iso, long-iso, iso and default styles', () => {
    const p = parse(`-rw-r--r-- 1 root root 2345 2026-11-30 12:00:00.000000000 +0100 /etc/passwd
-rw-r--r-- 1 root root 2345 2026-11-30 12:00 /etc/group
-rw-r--r-- 1 root root 2345 11-30 12:00 /etc/hosts
-rw-r--r-- 1 root root 2345 2024-11-30 /etc/fstab
-rw-r--r-- 1 root root 2345 Nov 30 12:00 /etc/shells
-rw-r--r-- 1 root root 2345 Nov 30  2024 /etc/motd`);
    expect(p.entries.map((e) => e.path)).toEqual(['/etc/passwd', '/etc/group', '/etc/hosts', '/etc/fstab', '/etc/shells', '/etc/motd']);
    expect(p.entries[0].times.m?.offsetMin).toBe(60);
    expect(p.entries[1].times.m).toMatchObject({ y: 2026, h: 12, mi: 0, s: null, offsetMin: null });
    expect(p.entries[2].times.m).toMatchObject({ y: null, mo: 11, d: 30 });
    expect(p.entries[3].times.m).toMatchObject({ y: 2024, h: null });
    expect(p.entries[4].times.m).toMatchObject({ y: null, mo: 11, d: 30, h: 12 });
    expect(p.entries[5].times.m).toMatchObject({ y: 2024, h: null });
  });

  it('keeps spaces in names, symlink targets, -R directory headers, inode and find -ls columns', () => {
    const p = parse(`/etc/cron.d:
total 8
-rw-r--r-- 1 root root 120 Nov 30 12:00 job one
lrwxrwxrwx 1 root root 9 Nov 30 12:00 link -> /tmp/target
131074 -rw-r--r-- 1 root root 2345 Nov 30 12:00 passwd
131074      8 -rw-r--r--   1 root     root         2345 Nov 30 12:00 /etc/passwd`);
    expect(p.entries[0].path).toBe('/etc/cron.d/job one');
    expect(p.entries[1]).toMatchObject({ path: '/etc/cron.d/link', target: '/tmp/target', type: 'symlink' });
    expect(p.entries[2]).toMatchObject({ source: 'ls', inode: 131074 });
    expect(p.entries[3]).toMatchObject({ source: 'find-ls', inode: 131074, path: '/etc/passwd' });
    expect(p.skippedLines).toBe(2);
  });

  it('stores a plain ls time under the key the analyst chose (find -ls is always mtime)', () => {
    const c = parse('-rw-r--r-- 1 root root 1 Nov 30 12:00 /x', { lsKey: 'c', baseDir: null }).entries[0];
    expect(Object.keys(c.times)).toEqual(['c']);
    const f = parse('1 8 -rw-r--r-- 1 root root 1 Nov 30 12:00 /x', { lsKey: 'c', baseDir: null }).entries[0];
    expect(Object.keys(f.times)).toEqual(['m']);
  });

  it('reads device numbers, applies a base directory and counts what it cannot read', () => {
    const p = parse(`crw-rw-rw- 1 root root 1, 3 Nov 30 12:00 null
-rw-r--r-- 1 root root 2.3K Nov 30 12:00 human
-rw-r--r-- 1 root root 12 Zzz 30 12:00 badmonth
random text`, { lsKey: 'm', baseDir: '/dev/' });
    expect(p.entries.map((e) => [e.path, e.type, e.size])).toEqual([['/dev/null', 'char', null], ['/dev/human', 'file', null]]);
    expect(p.unparsedCount).toBe(2);
  });

  it('rejects impossible dates instead of guessing', () => {
    expect(parseFullIso('2026-02-30 10:00:00.000000000 +0000')).toBeNull();
    expect(parseFullIso('2026-12-01 25:00:00.000000000 +0000')).toBeNull();
    expect(parseFullIso('2026-12-01 09:00:00.123456789 +0000')).not.toBeNull();
  });

  it('stays fast on hostile input', () => {
    const t = Date.now();
    const lines = [' '.repeat(8000) + 'x', '-rw-r--r-- 1 ' + ' '.repeat(8000) + 'x', '  File: ' + 'a'.repeat(8000), 'Access: ' + ' '.repeat(8000), '-rwxrwxrwx ' + '1 '.repeat(3000), 'y'.repeat(20000)];
    for (let i = 0; i < 300; i++) parseFileMetaText(lines, OPTS);
    expect(Date.now() - t).toBeLessThan(4000);
  });
});

describe('time resolution', () => {
  it('uses the zone printed by stat and the exact fractions', () => {
    const r = run(stat('/etc/passwd')).rows[0];
    expect(r.t.m).toEqual({ sec: E_1130_1200, ns: 250000000 });
    expect(r.t.a).toEqual({ sec: E_1201_0900, ns: 123456789 });
    expect(r.assumed).toBe(false);
  });

  it('leaves ls default times unresolved until the analyst supplies year and zone', () => {
    const line = '-rw-r--r-- 1 root root 2345 Nov 30 12:00 /etc/passwd';
    expect(run(line, {}).rows[0].unresolved).toEqual(['m']);
    expect(run(line, { year: 2026 }).rows[0].unresolved).toEqual(['m']);
    const r = run(line, UTC).rows[0];
    expect(r.t.m).toEqual({ sec: E_1130_1200, ns: null });
    expect(r.assumed).toBe(true);
  });

  it('applies the analyst offset (UTC+5:30 means 06:30 UTC)', () => {
    const r = run('-rw-r--r-- 1 root root 2345 Nov 30 12:00 /x', { year: 2026, offsetMinutes: 330 }).rows[0];
    expect(r.t.m?.sec).toBe(E_1130_1200 - 330 * 60);
  });

  it('never places a date-only time on the axis', () => {
    expect(run('-rw-r--r-- 1 root root 2345 Nov 30  2024 /x', UTC).rows[0].unresolved).toEqual(['m']);
  });

  it('moves a year-less date that would lie after the collection time to the previous year (the ls six-month rule)', () => {
    const cfg = { ...DEFAULT_FM_CONFIG, collectedMs: E_1201_0900 * 1000 };
    expect(run('-rw-r--r-- 1 root root 1 Dec 20 10:00 /x', UTC, cfg).rows[0].t.m?.sec).toBe(E_2025_1220);
    expect(run('-rw-r--r-- 1 root root 1 Dec 20 10:00 /x', UTC).rows[0].t.m?.sec).toBe(E_2025_1220 + 365 * 86400); // no collection time: the analyst year is used as given
  });

  it('compares nanoseconds only when both sides have them', () => {
    expect(cmpInstant({ sec: 5, ns: 1 }, { sec: 5, ns: 2 })).toBe(-1);
    expect(cmpInstant({ sec: 5, ns: null }, { sec: 5, ns: 2 })).toBe(0);
    expect(cmpInstant({ sec: 6, ns: null }, { sec: 5, ns: 9 })).toBe(1);
    expect(fmtInstant({ sec: E_1201_0900, ns: 5 })).toBe('2026-12-01 09:00:00.000000005 UTC');
  });
});

describe('permission and location rules', () => {
  it('rates setuid files by where they are, and lowers the severity of well-known system ones', () => {
    const by = (l: string) => run(l).findings.find((f) => f.rule === 'fm.suid-sgid')?.severity;
    expect(by('-rwsr-xr-x 1 root root 1 Nov 30 12:00 /usr/bin/sudo')).toBe('info');
    expect(by('-rwsr-xr-x 1 root root 1 Nov 30 12:00 /usr/bin/pwn')).toBe('medium');
    expect(by('-rwsr-xr-x 1 root root 1 Nov 30 12:00 /tmp/pwn')).toBe('high');
    expect(by('-rwsr-xr-x 1 root root 1 Nov 30 12:00 /home/bob/sudo')).toBe('high');
    expect(by('-rwxr-sr-x 1 root root 1 Nov 30 12:00 /usr/bin/odd')).toBe('low');
    expect(by('-rwxr-xr-x 1 root root 1 Nov 30 12:00 /usr/bin/ok')).toBeUndefined();
    expect(by('drwxr-sr-x 2 root root 1 Nov 30 12:00 /srv/share')).toBeUndefined();
  });

  it('reports world-writable directories without the sticky bit but not /tmp', () => {
    const r = ruleIds(`drwxrwxrwx 2 www www 4096 Nov 30 12:00 /var/www/uploads
drwxrwxrwt 9 root root 4096 Nov 30 12:00 /tmp
drwxrwxrwx 2 root root 4096 Nov 30 12:00 /etc/conf.d`);
    expect(r.filter((x) => x === 'fm.world-writable')).toHaveLength(2);
    const f = run('drwxrwxrwx 2 root root 4096 Nov 30 12:00 /etc/conf.d').findings[0];
    expect(f.severity).toBe('high');
  });

  it('flags world-writable files in system locations, and only mildly elsewhere', () => {
    expect(run('-rwxrwxrwx 1 root root 1 Nov 30 12:00 /usr/local/bin/tool').findings.find((f) => f.rule === 'fm.world-writable')?.severity).toBe('high');
    expect(run('-rw-rw-rw- 1 bob bob 1 Nov 30 12:00 /home/bob/notes.txt').findings.find((f) => f.rule === 'fm.world-writable')?.severity).toBe('low');
    expect(ruleIds('-rw-rw-rw- 1 bob bob 1 Nov 30 12:00 /tmp/notes.txt')).not.toContain('fm.world-writable');
  });

  it('checks account, sudo, ssh and key files', () => {
    const sev = (l: string) => run(l).findings.find((f) => f.rule === 'fm.sensitive-perms')?.severity;
    expect(sev('-rw-rw-rw- 1 root shadow 1 Nov 30 12:00 /etc/shadow')).toBe('critical');
    expect(sev('-rw-r----- 1 root shadow 1 Nov 30 12:00 /etc/shadow')).toBeUndefined();
    expect(sev('-rw-r--r-- 1 root root 1 Nov 30 12:00 /etc/passwd')).toBeUndefined();
    expect(sev('-rw-rw-rw- 1 root root 1 Nov 30 12:00 /etc/passwd')).toBe('critical');
    expect(sev('-rw-rw-r-- 1 root root 1 Nov 30 12:00 /etc/passwd')).toBe('high');
    expect(sev('-rw-r--r-- 1 bob bob 1 Nov 30 12:00 /etc/passwd')).toBe('high');
    expect(sev('-r--r----- 1 root root 1 Nov 30 12:00 /etc/sudoers')).toBeUndefined();
    expect(sev('-rw-r--r-- 1 root root 1 Nov 30 12:00 /home/bob/.ssh/id_ed25519')).toBe('medium');
    expect(sev('-rw------- 1 bob bob 1 Nov 30 12:00 /home/bob/.ssh/id_ed25519')).toBeUndefined();
    expect(sev('-rw-rw-r-- 1 bob bob 1 Nov 30 12:00 /home/bob/.ssh/authorized_keys')).toBe('high');
  });

  it('reports executables and hidden names in temporary directories but not the standard X11 entries', () => {
    const r = ruleIds(`-rwxr-xr-x 1 www www 1 Nov 30 12:00 /tmp/.x/kworker
drwxrwxrwt 2 root root 1 Nov 30 12:00 /tmp/.X11-unix
-rw-r--r-- 1 www www 1 Nov 30 12:00 /tmp/readme.txt
-rwxr-xr-x 1 www www 1 Nov 30 12:00 /dev/shm/run.sh`);
    expect(r.filter((x) => x === 'fm.exec-in-tmp')).toHaveLength(2);
    expect(r.filter((x) => x === 'fm.hidden-in-tmp')).toHaveLength(1);
  });

  it('flags non-root owners of system binaries, devices outside /dev and nulled history', () => {
    const r = ruleIds(`-rwxr-xr-x 1 bob bob 1 Nov 30 12:00 /usr/bin/ls
-rwxr-xr-x 1 root root 1 Nov 30 12:00 /usr/local/bin/mine
brw-rw---- 1 root disk 8, 0 Nov 30 12:00 /var/lib/x/sda
crw-rw-rw- 1 root root 1, 3 Nov 30 12:00 /dev/null
lrwxrwxrwx 1 bob bob 9 Nov 30 12:00 /home/bob/.bash_history -> /dev/null
-rw------- 1 alice alice 0 Nov 30 12:00 /home/alice/.bash_history`);
    expect(r).toContain('fm.nonroot-system-binary');
    expect(r.filter((x) => x === 'fm.nonroot-system-binary')).toHaveLength(1);
    expect(r.filter((x) => x === 'fm.device-outside-dev')).toHaveLength(1);
    expect(r).toContain('fm.history-nulled');
    expect(r).toContain('fm.history-empty');
  });

  it('spots names built to be overlooked or misread', () => {
    const f = run('-rwxr-xr-x 1 bob bob 1 Nov 30 12:00 /home/bob/invoice‮fdp.exe').findings.find((x) => x.rule === 'fm.deceptive-name');
    expect(f?.severity).toBe('high');
    expect(ruleIds('-rwxr-xr-x 1 bob bob 1 Nov 30 12:00 /var/tmp/...')).toContain('fm.deceptive-name');
    expect(ruleIds('-rwxr-xr-x 1 bob bob 1 Nov 30 12:00 /srv/a. ')).toContain('fm.deceptive-name');
    expect(ruleIds('-rwxr-xr-x 1 bob bob 1 Nov 30 12:00 /srv/plain.txt')).not.toContain('fm.deceptive-name');
  });

  it('does not judge relative paths by location', () => {
    expect(ruleIds('-rwsr-xr-x 1 root root 1 Nov 30 12:00 sudo')).toContain('fm.suid-sgid');
    expect(ruleIds('-rwxr-xr-x 1 bob bob 1 Nov 30 12:00 ls')).not.toContain('fm.nonroot-system-binary');
    expect(run('-rwxr-xr-x 1 bob bob 1 Nov 30 12:00 ls').stats.relativePaths).toBe(1);
  });
});

describe('timestamp rules', () => {
  it('flags a modification time later than the change time', () => {
    const f = run(stat('/srv/a', { m: '2026-12-01 14:30:00.500000000 +0000', c: '2026-12-01 09:00:00.100000000 +0000' })).findings.find((x) => x.rule === 'fm.ctime-before-mtime');
    expect(f).toBeDefined();
    expect(ruleIds(stat('/srv/a', { m: '2026-11-30 12:00:00.500000000 +0000', c: '2026-12-01 09:00:00.100000000 +0000' }))).not.toContain('fm.ctime-before-mtime');
    expect(ruleIds(stat('/srv/a', { m: '2026-12-01 09:00:00.100000000 +0000', c: '2026-12-01 09:00:00.100000000 +0000' }))).not.toContain('fm.ctime-before-mtime');
  });

  it('flags a birth time after the change time', () => {
    expect(ruleIds(stat('/srv/a', { b: '2026-12-02 00:00:00.000000000 +0000' }))).toContain('fm.birth-after-change');
    expect(ruleIds(stat('/srv/a'))).not.toContain('fm.birth-after-change');
  });

  it('flags a whole-second mtime next to a change time with nanoseconds', () => {
    expect(ruleIds(stat('/srv/a', { m: '2026-11-30 12:00:00.000000000 +0000' }))).toContain('fm.zero-nanos');
    expect(ruleIds(stat('/srv/a', { m: '2026-11-30 12:00:00.000000000 +0000', c: '2026-12-01 09:00:00.000000000 +0000' }))).not.toContain('fm.zero-nanos');
  });

  it('reports one summary instead of many when most of the listing has whole-second times', () => {
    const many = Array.from({ length: 12 }, (_, i) => stat(`/usr/lib/f${i}`, { m: '2026-11-30 12:00:00.000000000 +0000' })).join('\n');
    const a = run(many);
    const z = a.findings.filter((f) => f.rule === 'fm.zero-nanos');
    expect(z).toHaveLength(1);
    expect(z[0].severity).toBe('info');
    expect(z[0].match).toBe('12 of 12');
  });

  it('flags times of 1970 and 1980 and times after the collection time', () => {
    expect(ruleIds('-rw-r--r-- 1 root root 1 1970-01-01 00:00:00.000000000 +0000 /x')).toContain('fm.epoch-time');
    expect(ruleIds('-rw-r--r-- 1 root root 1 1980-01-01 00:00 /x')).toContain('fm.epoch-time');
    const cfg = { ...DEFAULT_FM_CONFIG, collectedMs: E_1201_0900 * 1000 };
    expect(ruleIds(stat('/srv/a', { m: '2026-12-01 14:30:00.000000000 +0000' }), UTC, cfg)).toContain('fm.future-time');
    expect(ruleIds(stat('/srv/a'), UTC, cfg)).not.toContain('fm.future-time');
    expect(ruleIds(stat('/srv/a', { m: '2026-12-01 14:30:00.000000000 +0000' }))).not.toContain('fm.future-time');
  });

  it('judges clusters of identical mtimes by how far apart the change times are', () => {
    const same = '2026-11-30 12:00:00.500000000 +0000';
    const spreadOut = Array.from({ length: 22 }, (_, i) => stat(`/srv/f${i}`, { m: same, c: `2026-12-0${1 + (i % 2)} 0${i % 9}:00:00.100000000 +0000` })).join('\n');
    const f = run(spreadOut).findings.find((x) => x.rule === 'fm.mtime-cluster');
    expect(f?.severity).toBe('medium');
    expect(f?.match).toContain('22 entries share mtime 2026-11-30 12:00:00.500000000 UTC');
    const tight = Array.from({ length: 22 }, (_, i) => stat(`/srv/f${i}`, { m: same, c: '2026-12-01 09:00:00.100000000 +0000' })).join('\n');
    expect(run(tight).findings.find((x) => x.rule === 'fm.mtime-cluster')?.severity).toBe('info');
    const lsOnly = Array.from({ length: 22 }, (_, i) => `-rw-r--r-- 1 root root 1 2026-11-30 12:00:00.000000000 +0000 /srv/g${i}`).join('\n');
    const g = run(lsOnly).findings.find((x) => x.rule === 'fm.mtime-cluster');
    expect(g?.severity).toBe('info');
    expect(g?.match).toContain('cannot be checked');
    expect(ruleIds(lsOnly.split('\n').slice(0, 5).join('\n'))).not.toContain('fm.mtime-cluster');
  });
});

describe('analyst window', () => {
  const cfg: FmConfig = { ...DEFAULT_FM_CONFIG, fromMs: E_1201_0000 * 1000, toMs: (E_1201_0000 + 86400) * 1000 };

  it('reports security-relevant files whose time is inside the window and rates them by kind', () => {
    const f = run(stat('/etc/passwd'), UTC, cfg).findings.find((x) => x.rule === 'fm.sensitive-in-window');
    expect(f?.severity).toBe('high');
    expect(f?.match).toContain('account database');
    expect(f?.match).toContain('status changed');
    expect(run(stat('/etc/cron.d/job'), UTC, cfg).findings.find((x) => x.rule === 'fm.sensitive-in-window')?.severity).toBe('medium');
    expect(run(stat('/usr/bin/foo'), UTC, cfg).findings.find((x) => x.rule === 'fm.sensitive-in-window')?.severity).toBe('low');
  });

  it('ignores files outside the window, ordinary files and access times', () => {
    const outside = stat('/etc/passwd', { m: '2026-11-01 00:00:00.500000000 +0000', c: '2026-11-01 00:00:00.500000000 +0000', b: '2026-11-01 00:00:00.500000000 +0000' });
    expect(ruleIds(outside, UTC, cfg)).not.toContain('fm.sensitive-in-window');
    expect(ruleIds(stat('/srv/data/file'), UTC, cfg)).not.toContain('fm.sensitive-in-window');
    expect(ruleIds('-rw-r--r-- 1 root root 1 2026-12-01 09:00:00.100000000 +0000 /etc/passwd', UTC, { ...cfg }).includes('fm.sensitive-in-window')).toBe(true);
    const lsAccess = analyzeFileMeta(parse('-rw-r--r-- 1 root root 1 2026-12-01 09:00 /etc/passwd', { lsKey: 'a', baseDir: null }), UTC, cfg);
    expect(lsAccess.findings.map((f) => f.rule)).not.toContain('fm.sensitive-in-window');
  });

  it('classifies sensitive paths', () => {
    expect(sensitiveKind('/etc/ld.so.preload')).toBe('library loader');
    expect(sensitiveKind('/home/bob/.ssh/authorized_keys')).toBe('ssh');
    expect(sensitiveKind('/root/.bashrc')).toBe('shell start-up');
    expect(sensitiveKind('/etc/systemd/system/x.service')).toBe('service or init');
    expect(sensitiveKind('/etc/cron.d/')).toBeNull();
    expect(sensitiveKind('/home/bob/notes')).toBeNull();
  });
});

describe('MACB timeline', () => {
  it('merges times that coincide into one row with letters, oldest first', () => {
    const a = run(stat('/srv/a', { a: '2026-12-01 09:00:00.100000000 +0000', m: '2026-11-30 12:00:00.000000000 +0000', c: '2026-12-01 09:00:00.100000000 +0000', b: '2026-11-30 12:00:00.000000000 +0000' }));
    const t = buildMacb(a.rows);
    expect(t.rows.map((r) => [r.sec, r.flags])).toEqual([[E_1130_1200, 'M..B'], [E_1201_0900, '.A C.'.replace(' ', '')]]);
    expect(t.capped).toBe(false);
  });

  it('skips unresolved times and honours the cap', () => {
    expect(buildMacb(run('-rw-r--r-- 1 root root 1 Nov 30 12:00 /x', {}).rows).rows).toHaveLength(0);
    const many = Array.from({ length: 10 }, (_, i) => `-rw-r--r-- 1 root root 1 2026-11-30 12:00:0${i}.000000000 +0000 /x${i}`).join('\n');
    const t = buildMacb(run(many).rows, 4);
    expect(t.rows).toHaveLength(4);
    expect(t.capped).toBe(true);
  });
});

describe('catalogue', () => {
  it('has a why and an innocent explanation for every rule and unique ids', () => {
    expect(new Set(FM_RULES.map((r) => r.id)).size).toBe(FM_RULES.length);
    for (const r of FM_RULES) {
      expect(r.why.length).toBeGreaterThan(40);
      expect(r.benign.length).toBeGreaterThan(30);
      expect(r.id.startsWith('fm.')).toBe(true);
    }
  });

  it('counts stats and duplicate paths', () => {
    const a = run(`${stat('/etc/passwd')}\n${stat('/etc/passwd')}\n-rwsr-xr-x 1 root root 1 Nov 30 12:00 /usr/bin/sudo`);
    expect(a.stats).toMatchObject({ entries: 3, withCtime: 2, duplicatePaths: 1, setid: 1, absolutePaths: 3 });
  });

  it('caps findings per rule and says so', () => {
    const lines = Array.from({ length: 250 }, (_, i) => `-rwxr-xr-x 1 www www 1 Nov 30 12:00 /tmp/p${i}`).join('\n');
    const a = run(lines);
    expect(a.findings.filter((f) => f.rule === 'fm.exec-in-tmp')).toHaveLength(200);
    expect(a.matched['fm.exec-in-tmp']).toBe(250);
    expect(a.capped).toContain('fm.exec-in-tmp');
  });
});
