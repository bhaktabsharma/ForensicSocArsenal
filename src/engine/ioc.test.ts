import { describe, expect, it } from 'vitest';
import { defangText, defangValue, extractIocs, refangText, type IocType } from './ioc';
import { calcCidr, classifyIPv4, expandIPv6, formatIPv6, inspectIp, ipInCidr, parseIPv4, parseIPv6, parseInetAton } from './net';

const values = (text: string, type: IocType, opts = {}) => extractIocs(text, { includeLowConfidence: true, ...opts }).filter((m) => m.type === type).map((m) => m.value);

describe('IP parsing', () => {
  it('parses strict IPv4 and rejects ambiguous forms', () => {
    expect(parseIPv4('192.168.1.10')).toBe(3232235786);
    expect(parseIPv4('256.1.1.1')).toBeNull();
    expect(parseIPv4('01.2.3.4')).toBeNull();
    expect(parseIPv4('1.2.3')).toBeNull();
    expect(parseIPv4('1.2.3.4.5')).toBeNull();
    expect(parseIPv4('')).toBeNull();
  });

  it('parses and formats IPv6 per RFC 5952', () => {
    expect(formatIPv6(parseIPv6('2001:0db8:0000:0000:0000:0000:0000:0001')!.value)).toBe('2001:db8::1');
    expect(formatIPv6(parseIPv6('::')!.value)).toBe('::');
    expect(formatIPv6(parseIPv6('::1')!.value)).toBe('::1');
    expect(formatIPv6(parseIPv6('1:0:0:2:0:0:0:3')!.value)).toBe('1:0:0:2::3'); // longest run compressed
    expect(formatIPv6(parseIPv6('1:0:2:3:4:5:6:7')!.value)).toBe('1:0:2:3:4:5:6:7'); // single zero group is not compressed
    expect(formatIPv6(parseIPv6('::ffff:192.0.2.128')!.value)).toBe('::ffff:c000:280');
    expect(expandIPv6(parseIPv6('fe80::1')!.value)).toBe('fe80:0000:0000:0000:0000:0000:0000:0001');
    expect(parseIPv6('fe80::1%eth0')?.zone).toBe('eth0');
  });

  it('rejects malformed IPv6', () => {
    for (const bad of ['1::2::3', '12345::1', 'g::1', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', ':1:2:3:4:5:6:7', 'aa:bb:cc:dd:ee:ff', '1.2.3.4']) {
      expect(parseIPv6(bad), bad).toBeNull();
    }
  });

  it('parses legacy inet_aton notations used to evade filters', () => {
    expect(parseInetAton('2130706433')).toBe(parseIPv4('127.0.0.1'));
    expect(parseInetAton('0x7f.1')).toBe(parseIPv4('127.0.0.1'));
    expect(parseInetAton('0177.0.0.01')).toBe(parseIPv4('127.0.0.1'));
    expect(parseInetAton('127.1')).toBe(parseIPv4('127.0.0.1'));
    expect(parseInetAton('1.2.3.256')).toBeNull();
  });

  it('classifies address scopes', () => {
    expect(classifyIPv4(parseIPv4('10.1.2.3')!).scope).toBe('private');
    expect(classifyIPv4(parseIPv4('172.31.255.255')!).scope).toBe('private');
    expect(classifyIPv4(parseIPv4('172.32.0.1')!).scope).toBe('public');
    expect(classifyIPv4(parseIPv4('100.64.0.1')!).scope).toBe('cgnat');
    expect(classifyIPv4(parseIPv4('169.254.1.1')!).scope).toBe('link-local');
    expect(classifyIPv4(parseIPv4('8.8.8.8')!).isPublic).toBe(true);
    expect(classifyIPv4(parseIPv4('255.255.255.255')!).scope).toBe('broadcast');
  });

  it('inspects addresses (validator)', () => {
    const v4 = inspectIp('8.8.4.4');
    expect(v4).toMatchObject({ valid: true, version: 4, decimal: '134743044', hex: '0x08080404', reverseDns: '4.4.8.8.in-addr.arpa' });
    const v6 = inspectIp('2001:db8::1');
    expect(v6.valid).toBe(true);
    expect(v6.reverseDns!.endsWith('.ip6.arpa')).toBe(true);
    expect(v6.reverseDns!.startsWith('1.0.0.0.')).toBe(true);
    const legacy = inspectIp('2130706433');
    expect(legacy.valid).toBe(false);
    expect(legacy.canonical).toBe('127.0.0.1');
    expect(inspectIp('300.1.1.1').error).toMatch(/greater than 255/);
    expect(inspectIp('').valid).toBe(false);
  });
});

describe('CIDR', () => {
  it('computes a /24', () => {
    const r = calcCidr('192.168.10.77/24');
    expect(r.version).toBe(4);
    if (r.version !== 4) return;
    expect(r).toMatchObject({ network: '192.168.10.0', broadcast: '192.168.10.255', netmask: '255.255.255.0', wildcard: '0.0.0.255', firstHost: '192.168.10.1', lastHost: '192.168.10.254', totalAddresses: 256, usableHosts: 254 });
    expect(r.notes.join(' ')).toMatch(/Host bits are set/);
  });

  it('handles /31, /32 and /0 edge cases', () => {
    const p2p = calcCidr('10.0.0.0/31');
    expect(p2p.version === 4 && p2p.usableHosts).toBe(2);
    const host = calcCidr('10.0.0.5/32');
    expect(host.version === 4 && host.usableHosts).toBe(1);
    const all = calcCidr('0.0.0.0/0');
    expect(all.version === 4 && all.totalAddresses).toBe(4294967296);
  });

  it('accepts dotted netmasks and rejects non-contiguous masks', () => {
    const r = calcCidr('172.16.5.4/255.255.252.0');
    expect(r.version === 4 && r.prefix).toBe(22);
    expect(() => calcCidr('10.0.0.0/255.0.255.0')).toThrow();
    expect(() => calcCidr('10.0.0.0/33')).toThrow();
    expect(() => calcCidr('nonsense/8')).toThrow();
  });

  it('computes IPv6 blocks with BigInt precision', () => {
    const r = calcCidr('2001:db8:abcd::/48');
    expect(r.version).toBe(6);
    if (r.version !== 6) return;
    expect(r.network).toBe('2001:db8:abcd::');
    expect(r.lastAddress).toBe('2001:db8:abcd:ffff:ffff:ffff:ffff:ffff');
    expect(r.totalAddresses).toBe((2n ** 80n).toString());
  });

  it('tests membership', () => {
    expect(ipInCidr('10.1.2.3', '10.0.0.0/8')).toBe(true);
    expect(ipInCidr('11.1.2.3', '10.0.0.0/8')).toBe(false);
    expect(ipInCidr('2001:db8::5', '2001:db8::/32')).toBe(true);
    expect(ipInCidr('2001:db9::5', '2001:db8::/32')).toBe(false);
    expect(ipInCidr('not-an-ip', '10.0.0.0/8')).toBe(false);
  });
});

describe('IOC extraction', () => {
  const sample = [
    'Beacon to 203.0.113.45 and 198.51.100.7:8080, fallback 2001:db8::1.',
    'C2: https://evil-domain.example.com/gate.php?id=1, mail admin@bad-actor.org.',
    'Dropped C:\\Users\\Public\\Documents\\payload.exe and /tmp/.x/backdoor.sh',
    'Persistence HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater',
    'md5 d41d8cd98f00b204e9800998ecf8427e sha256 ' + 'a'.repeat(32) + 'b'.repeat(32),
    'Mutex Global\\ZeusMutex123',
  ].join('\n');

  it('extracts every IOC type from realistic text', () => {
    const all = extractIocs(sample, { includeLowConfidence: true });
    const by = (t: IocType) => all.filter((m) => m.type === t).map((m) => m.value);
    expect(by('ipv4')).toEqual(['203.0.113.45', '198.51.100.7']);
    expect(by('ipv6')).toEqual(['2001:db8::1']);
    expect(by('url')).toEqual(['https://evil-domain.example.com/gate.php?id=1']);
    expect(by('email')).toEqual(['admin@bad-actor.org']);
    expect(by('domain')).toContain('evil-domain.example.com');
    expect(by('domain')).toContain('bad-actor.org');
    expect(by('filepath')).toContain('C:\\Users\\Public\\Documents\\payload.exe');
    expect(by('filepath')).toContain('/tmp/.x/backdoor.sh');
    expect(by('registry')[0]).toMatch(/^HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater/);
    expect(by('sha256')).toEqual(['a'.repeat(32) + 'b'.repeat(32)]);
    expect(by('mutex')).toEqual(['Global\\ZeusMutex123']);
  });

  it('filters version strings that look like IPv4 addresses', () => {
    const text = 'AssemblyVersion 4.0.0.0 and FileVersion 1.2.3.4 but real host 203.0.113.9';
    expect(values(text, 'ipv4', { includeLowConfidence: false })).toEqual(['203.0.113.9']);
    expect(values(text, 'ipv4')).toEqual(expect.arrayContaining(['4.0.0.0', '1.2.3.4', '203.0.113.9']));
  });

  it('does not treat dotted numbers inside longer sequences as IPs', () => {
    expect(values('v1.2.3.4.5 and x9.8.7.6', 'ipv4')).toEqual([]);
    expect(values('999.1.1.1 and 01.02.03.04', 'ipv4')).toEqual([]);
  });

  it('rejects file names and code identifiers as domains', () => {
    const text = 'loads kernel32.dll and config.json via System.IO.File; contact example.com';
    expect(values(text, 'domain', { includeLowConfidence: false })).toEqual(['example.com']);
    expect(values('System.IO', 'domain')).toEqual(['System.IO']); // present only with low confidence
    expect(values('System.IO', 'domain', { includeLowConfidence: false })).toEqual([]);
    expect(values('see script.py and notes.md', 'domain', { includeLowConfidence: false })).toEqual([]);
  });

  it('does not match MAC addresses or times as IPv6', () => {
    expect(values('aa:bb:cc:dd:ee:ff at 12:30:45', 'ipv6')).toEqual([]);
  });

  it('deduplicates, counts and normalises case', () => {
    const r = extractIocs('Example.COM example.com EXAMPLE.com', { includeLowConfidence: true }).filter((m) => m.type === 'domain');
    expect(r).toHaveLength(1);
    expect(r[0].count).toBe(3);
  });

  it('flags well-known empty-input hashes as low confidence', () => {
    const empty = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    expect(values(empty, 'sha256', { includeLowConfidence: false })).toEqual([]);
    expect(values(empty, 'sha256')).toEqual([empty]);
  });

  it('ignores all-zero hashes and hashes embedded in longer alphanumeric runs', () => {
    expect(values('0'.repeat(32), 'md5')).toEqual([]);
    expect(values('x' + 'a1'.repeat(16), 'md5')).toEqual([]);
    expect(values('a1'.repeat(16) + 'z', 'md5')).toEqual([]);
  });

  it('trims trailing punctuation from URLs but keeps balanced parentheses', () => {
    expect(values('(see http://a.example.com/x.)', 'url')).toEqual(['http://a.example.com/x']);
    expect(values('http://en.example.org/wiki/Foo_(bar)', 'url')).toEqual(['http://en.example.org/wiki/Foo_(bar)']);
  });

  it('refangs defanged input before extraction when requested', () => {
    const text = 'hxxps://evil[.]example[.]com/a and 192[.]0[.]2[.]55 mail bob[@]corp[.]example';
    expect(values(text, 'url', { refang: true })).toEqual(['https://evil.example.com/a']);
    expect(values(text, 'ipv4', { refang: true })).toEqual(['192.0.2.55']);
    expect(values(text, 'email', { refang: true })).toEqual(['bob@corp.example']);
    expect(values(text, 'url', { refang: false })).toEqual([]);
  });

  it('returns nothing for empty text', () => {
    expect(extractIocs('')).toEqual([]);
  });
});

describe('defang / refang', () => {
  it('defangs each type', () => {
    expect(defangValue('https://evil.example.com/path.php?a=1.2', 'url')).toBe('hxxps://evil[.]example[.]com/path.php?a=1.2');
    expect(defangValue('ftp://files.example.net', 'url')).toBe('fxp://files[.]example[.]net');
    expect(defangValue('http://1.2.3.4:8080/x', 'url')).toBe('hxxp://1[.]2[.]3[.]4:8080/x');
    expect(defangValue('a.b@mail.example.org', 'email')).toBe('a.b[@]mail[.]example[.]org');
    expect(defangValue('10.0.0.1', 'ipv4')).toBe('10[.]0[.]0[.]1');
  });

  it('defangs inside text without touching the rest', () => {
    const out = defangText('Visit http://bad.example.com/x and 8.8.8.8, contact a@b.example.org. Version 1.2 final.');
    expect(out).toBe('Visit hxxp://bad[.]example[.]com/x and 8[.]8[.]8[.]8, contact a[@]b[.]example[.]org. Version 1.2 final.');
  });

  it('round-trips defang then refang', () => {
    const original = 'C2 https://evil.example.com/a?b=1 at 203.0.113.50, mail ops@threat.example.org and host cdn.malware.example.net';
    expect(refangText(defangText(original))).toBe(original);
  });

  it('refangs common notations', () => {
    expect(refangText('hxxp[:]//evil(.)com')).toBe('http://evil.com');
    expect(refangText('user[at]example[dot]com')).toBe('user@example.com');
    expect(refangText('hXXps://x{.}y')).toBe('https://x.y');
  });
});
