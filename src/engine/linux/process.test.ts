import { describe, expect, it } from 'vitest';
import { analyzeProcesses, PROC_RULES } from './process';
import { decodeCaps, decodeProcNetAddr, escapeControls, parseProcessText, type ProcParse } from './processParse';

const parse = (s: string): ProcParse => parseProcessText(s.split('\n'));
const rules = (s: string) => analyzeProcesses(parse(s)).findings.map((f) => f.rule);
const pid = (p: ProcParse, n: number) => p.processes.find((x) => x.pid === n)!;

const PS_AUX = `USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.1 169436 11876 ?        Ss   Nov30   0:03 /sbin/init splash
root           2  0.0  0.0      0     0 ?        S    Nov30   0:00 [kthreadd]
www-data    4321  1.5  0.0   2420   580 ?        S    09:00   0:12 /tmp/.x/kworker -o stratum+tcp://pool.example:3333`;

describe('decoders', () => {
  it('reads /proc/net addresses as the kernel prints them (little-endian words)', () => {
    expect(decodeProcNetAddr('0100007F')).toBe('127.0.0.1');
    expect(decodeProcNetAddr('0500000A')).toBe('10.0.0.5');
    expect(decodeProcNetAddr('00000000000000000000000001000000')).toBe('::1');
    expect(decodeProcNetAddr('xyz')).toBeNull();
  });

  it('decodes capability sets by bit number', () => {
    const c = decodeCaps('0000000000000021')!; // bits 0 and 5
    expect(c.names).toEqual(['CAP_CHOWN', 'CAP_KILL']);
    expect(c.full).toBe(false);
    const root = decodeCaps('000001ffffffffff')!; // bits 0-40
    expect(root.count).toBe(41);
    expect(root.full).toBe(true);
    expect(decodeCaps('0000000000200000')!.names).toEqual(['CAP_SYS_ADMIN']); // bit 21
    expect(decodeCaps('nothex')).toBeNull();
  });

  it('makes control and bidirectional characters visible', () => {
    expect(escapeControls('a\u0001b')).toBe('a␁b');
    expect(escapeControls('x‮y')).toContain('<U+202E>');
  });
});

describe('ps listings', () => {
  it('parses ps aux columns and keeps COMMAND whole', () => {
    const p = parse(PS_AUX);
    expect(p.processes).toHaveLength(3);
    const w = pid(p, 4321);
    expect(w.user).toBe('www-data');
    expect(w.command).toBe('/tmp/.x/kworker -o stratum+tcp://pool.example:3333');
    expect(w.ps?.start).toBe('09:00');
    expect(w.ps?.rss).toBe(580);
    expect(p.unparsedCount).toBe(0);
  });

  it('reads PPID from ps -ef and builds parent links', () => {
    const p = parse(`UID          PID    PPID  C STIME TTY          TIME CMD
root           1       0  0 Nov30 ?        00:00:03 /sbin/init
alice       900       1  0 09:00 pts/0    00:00:00 -bash
root       1000     900  0 09:01 pts/0    00:00:00 sudo -i`);
    expect(pid(p, 1000).ppid).toBe(900);
    expect(p.psHasPpid).toBe(true);
    expect(pid(p, 900).user).toBe('alice');
  });

  it('counts rows that do not fit the header instead of dropping them', () => {
    const p = parse(`${PS_AUX}\nroot 99`);
    expect(p.unparsedCount).toBe(1);
    expect(p.unparsed[0].line).toBe(5);
  });
});

describe('/proc artefacts', () => {
  it('parses /proc/<pid>/status with decoded capabilities and uids', () => {
    const p = parse(`Name:\tsshd
State:\tS (sleeping)
Pid:\t812
PPid:\t1
TracerPid:\t0
Uid:\t0\t0\t0\t0
Gid:\t0\t0\t0\t0
CapEff:\t000001ffffffffff
NoNewPrivs:\t0`);
    const s = pid(p, 812).status!;
    expect(s.name).toBe('sshd');
    expect(s.ppid).toBe(1);
    expect(s.uids).toEqual([0, 0, 0, 0]);
    expect(s.capEff?.full).toBe(true);
    expect(pid(p, 812).euid).toBe(0);
  });

  it('splits cmdline on NUL marks and environ into variables', () => {
    const p = parse('==> /proc/55/cmdline <==\nbash\\0-c\\0id\n==> /proc/55/environ <==\nLD_PRELOAD=/tmp/x.so\\0PATH=/usr/bin\\0');
    const r = pid(p, 55);
    expect(r.argv).toEqual(['bash', '-c', 'id']);
    expect(r.env?.map((e) => e.name)).toEqual(['LD_PRELOAD', 'PATH']);
  });

  it('ends an exe link block after its one line so the next artefact needs no blank line', () => {
    const p = parse(`==> /proc/3001/exe <==
lrwxrwxrwx 1 root root 0 Dec  1 09:30 /proc/3001/exe -> /tmp/.x/kworker (deleted)
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   ESTAB  0      0      10.0.0.5:51234     45.33.32.156:4444  users:(("bash",pid=2210,fd=3))`);
    expect(pid(p, 3001).exeDeleted).toBe(true);
    expect(p.sockets).toHaveLength(1);
    expect(p.sockets[0].remoteAddr).toBe('45.33.32.156');
    expect(p.unparsedCount).toBe(0);
  });
  it('marks a deleted executable and memfd link', () => {
    const p = parse('lrwxrwxrwx 1 root root 0 Dec  1 09:00 /proc/4321/exe -> /tmp/.x/kworker (deleted)\nlrwxrwxrwx 1 root root 0 Dec  1 09:00 /proc/4400/exe -> /memfd:payload (deleted)');
    expect(pid(p, 4321).exeDeleted).toBe(true);
    expect(pid(p, 4321).exe).toBe('/tmp/.x/kworker');
  });

  it('decodes /proc/net/tcp rows', () => {
    const p = parse(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0500000A:B3A4 05050A5B:115C 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0000000000000000 100 0 0 10 0`);
    expect(p.sockets).toHaveLength(2);
    expect(p.sockets[0]).toMatchObject({ localAddr: '127.0.0.1', localPort: 53, state: 'LISTEN', uid: 101, inode: 12345 });
    expect(p.sockets[1]).toMatchObject({ localAddr: '10.0.0.5', localPort: 0xb3a4, remoteAddr: '91.10.5.5', remotePort: 4444, state: 'ESTABLISHED' });
  });

  it('maps ss -tunp sockets to their owning process', () => {
    const p = parse(`Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   ESTAB 0      0      10.0.0.5:44444     91.121.5.5:4444 users:(("bash",pid=777,fd=3))`);
    expect(p.sockets[0].owners).toEqual([{ pid: 777, name: 'bash', fd: 3 }]);
    expect(p.sockets[0].remoteAddr).toBe('91.121.5.5');
  });

  it('is linear on hostile input', () => {
    const t0 = performance.now();
    parse('USER PID COMMAND\n' + 'a '.repeat(100_000));
    parse('Name:\t' + 'x'.repeat(200_000));
    parse('==> ' + '/proc/1/'.repeat(30_000));
    parse('\\0'.repeat(100_000));
    expect(performance.now() - t0).toBeLessThan(2000);
  });
});

describe('analysis', () => {
  it('flags a miner running from a hidden /tmp directory', () => {
    const r = rules(PS_AUX);
    expect(r).toContain('proc.writable-exec');
    expect(r).toContain('proc.miner');
  });

  it('does not flag ordinary system processes', () => {
    expect(rules(`USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND
root 1 0.0 0.1 1 1 ? Ss Nov30 0:03 /sbin/init
root 600 0.0 0.1 1 1 ? Ss Nov30 0:00 /usr/sbin/sshd -D`)).toEqual([]);
  });

  it('flags deleted and memfd executables', () => {
    expect(rules('lrwxrwxrwx 1 root root 0 Dec  1 09:00 /proc/4321/exe -> /usr/bin/foo (deleted)')).toContain('proc.deleted-exe');
    expect(rules('lrwxrwxrwx 1 root root 0 Dec  1 09:00 /proc/4400/exe -> /memfd:x (deleted)')).toContain('proc.memfd-exe');
  });

  it('flags a kernel-thread name whose parent is not kthreadd, but only with PPID data', () => {
    const ef = (ppid: number) => `UID PID PPID C STIME TTY TIME CMD\nroot 2 0 0 Nov30 ? 00:00:00 [kthreadd]\nbob 3000 ${ppid} 0 09:00 ? 00:00:00 [kworker/0:1]`;
    expect(rules(ef(900))).toContain('proc.kthread-masquerade');
    expect(rules(ef(2))).not.toContain('proc.kthread-masquerade');
    expect(rules(PS_AUX.replace('/tmp/.x/kworker -o stratum+tcp://pool.example:3333', '[kworker/0:1]'))).not.toContain('proc.kthread-masquerade');
  });

  it('flags a daemon name outside system directories', () => {
    const t = (cmd: string) => rules(`USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\nroot 700 0.0 0.1 1 1 ? Ss 09:00 0:00 ${cmd}`);
    expect(t('/var/lib/.cache/sshd -D')).toContain('proc.daemon-wrong-path');
    expect(t('/usr/sbin/sshd -D')).not.toContain('proc.daemon-wrong-path');
  });

  it('flags LD_PRELOAD, writable PATH and disabled history from environ', () => {
    const r = rules('==> /proc/9/environ <==\nLD_PRELOAD=/tmp/x.so\\0PATH=/tmp/bin:/usr/bin\\0HISTFILE=/dev/null\\0');
    expect(r).toEqual(expect.arrayContaining(['proc.env-preload', 'proc.env-path', 'proc.env-history']));
  });

  it('flags capabilities only for non-root processes and not for a full root set', () => {
    const st = (uid: number, cap: string) => `Name:\tfoo\nPid:\t9\nPPid:\t1\nUid:\t${uid}\t${uid}\t${uid}\t${uid}\nCapEff:\t${cap}`;
    expect(rules(st(1000, '0000000000200000'))).toContain('proc.capabilities');
    expect(rules(st(0, '000001ffffffffff'))).not.toContain('proc.capabilities');
    expect(rules(st(1000, '0000000000000000'))).not.toContain('proc.capabilities');
  });

  it('flags a traced process', () => {
    expect(rules('Name:\tfoo\nPid:\t9\nTracerPid:\t77')).toContain('proc.traced');
    expect(rules('Name:\tfoo\nPid:\t9\nTracerPid:\t0')).not.toContain('proc.traced');
  });

  it('flags a shell with an established public connection, using ps and ss together', () => {
    const r = rules(`USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND
bob 777 0.0 0.0 1 1 ? S 09:00 0:00 bash -i
Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   ESTAB 0      0      10.0.0.5:44444     91.121.5.5:4444 users:(("bash",pid=777,fd=3))`);
    expect(r).toContain('proc.shell-socket');
    expect(rules(`USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND
bob 777 0.0 0.0 1 1 ? S 09:00 0:00 bash -i
Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   ESTAB 0      0      10.0.0.5:44444     10.0.0.9:22 users:(("bash",pid=777,fd=3))`)).not.toContain('proc.shell-socket');
  });

  it('flags a root process started from another user\'s shell', () => {
    const t = (user: string) => `UID PID PPID C STIME TTY TIME CMD\n${user} 900 1 0 09:00 pts/0 00:00:00 -bash\nroot 1000 900 0 09:01 pts/0 00:00:00 /opt/tool`;
    expect(rules(t('alice'))).toContain('proc.root-from-user-shell');
    expect(rules(t('root'))).not.toContain('proc.root-from-user-shell');
  });

  it('every rule has a why and an innocent explanation, and ids are unique', () => {
    expect(new Set(PROC_RULES.map((r) => r.id)).size).toBe(PROC_RULES.length);
    for (const r of PROC_RULES) expect(r.why.length > 20 && r.benign.length > 20).toBe(true);
  });
});
