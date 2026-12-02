import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { analyzeAuthentication, analyzeDkimSignature, parseAuthenticationResults, parseReceivedSpf, parseTagList } from './auth';
import { analyzeDomain, convertDomain, damerauLevenshtein, describeChars, domainsAligned, punycodeDecode, punycodeEncode, scriptsOf, skeleton, splitHost } from './domain';
import { analyzeHeaders } from './headers';
import { decodeEntities, inspectHtml, tokenize } from './htmlmail';
import { binaryString, decodeMimeBase64, decodeQuotedPrintable, inspectAttachment, parseMime, parseParameterized } from './mime';
import { extractEmailIocs } from './phishIocs';
import { analyzeDmarc, analyzeSpf, evaluateSpfOffline, extractTxtRecords } from './policy';
import { analyzeReceived, parseReceived } from './received';
import { decodeMimeWords, parseAddressList, parseHeaderBlock, parseRfc2822Date } from './text';
import { analyzeUrl, finalDestination, unwrapChain } from './urls';

const b64 = (s: string | Uint8Array) => Buffer.from(s as string).toString('base64');
const enc = (s: string) => new TextEncoder().encode(s);
const codes = (f: { code: string }[]) => f.map((x) => x.code);

describe('header block parsing', () => {
  it('unfolds continuation lines, keeps raw folding and stops at the blank line', () => {
    const t = 'Subject: Hello\r\n  world\r\nFrom: a@example.com\r\n\r\nBody: not a header\r\n';
    const b = parseHeaderBlock(t);
    expect(b.fields.map((f) => f.name)).toEqual(['Subject', 'From']);
    expect(b.fields[0].value).toBe('Hello  world');
    expect(b.fields[0].raw).toBe('Subject: Hello'.slice(9) + '\n  world');
    expect(t.slice(b.bodyStart)).toBe('Body: not a header\r\n');
  });
  it('ignores a leading mbox From line and leading blanks, and warns about junk lines', () => {
    const b = parseHeaderBlock('\n\nFrom bob@example.com Mon Jan  1 00:00:00 2024\nTo: x@example.org\nthis is not a header\nSubject: s\n');
    expect(b.fields.map((f) => f.key)).toEqual(['to', 'subject']);
    expect(b.warnings.length).toBe(2);
  });
  it('handles headers with no trailing blank line', () => {
    const b = parseHeaderBlock('A: 1\nB: 2');
    expect(b.fields.length).toBe(2);
    expect(b.bodyStart).toBe(9);
  });
});

describe('RFC 2047 encoded words', () => {
  it('decodes B and Q words with the declared charset', () => {
    expect(decodeMimeWords(`=?UTF-8?B?${b64('Hello 👋 World')}?=`).text).toBe('Hello 👋 World');
    expect(decodeMimeWords('=?ISO-8859-1?Q?Andr=E9_Dupont?=').text).toBe('André Dupont');
  });
  it('drops whitespace between adjacent encoded words only', () => {
    expect(decodeMimeWords('=?UTF-8?Q?a?= =?UTF-8?Q?b?=').text).toBe('ab');
    expect(decodeMimeWords('=?UTF-8?Q?a?= plain =?UTF-8?Q?b?=').text).toBe('a plain b');
  });
  it('reports unknown charsets and bad payloads without throwing', () => {
    const r = decodeMimeWords('=?x-bogus-charset?Q?abc?= and =?UTF-8?B?!!!?=');
    expect(r.issues.length).toBe(2);
    expect(r.text).toContain('=?x-bogus-charset?Q?abc?=');
  });
});

describe('address parsing', () => {
  it('handles quoted commas, comments, bare addresses and groups', () => {
    const l = parseAddressList('"Doe, John" <john@Example.com>, jane@example.org (Jane), Team: a@x.com, b@y.com;');
    expect(l.map((m) => m.address)).toEqual(['john@Example.com', 'jane@example.org', 'a@x.com', 'b@y.com']);
    expect(l[0].display).toBe('Doe, John');
    expect(l[0].domain).toBe('example.com');
    expect(l[1].display).toBe('Jane');
    expect(parseAddressList('Team: a@x.com, b@y.com;').map((m) => m.address)).toEqual(['a@x.com', 'b@y.com']);
    expect(parseAddressList('undisclosed-recipients:;')).toEqual([]);
    expect(parseAddressList('a@x.com, Friends: b@y.com;, c@z.com').map((m) => m.address)).toEqual(['a@x.com', 'b@y.com', 'c@z.com']);
    expect(parseAddressList('<u@[IPv6:2001:db8::1]>')[0].domain).toBe('ipv6:2001:db8::1');
  });
  it('decodes encoded display names', () => {
    expect(parseAddressList('=?UTF-8?Q?Andr=C3=A9?= <a@example.com>')[0].display).toBe('André');
  });
});

describe('RFC 5322 dates', () => {
  it('converts with the stated offset and keeps the zone text', () => {
    const d = parseRfc2822Date('Tue, 1 Jul 2003 10:52:37 +0200');
    expect(d.ok && d.iso).toBe('2003-07-01T08:52:37.000Z');
    expect(d.ok && d.zoneText).toBe('+0200');
    expect(d.ok && d.weekdayMismatch).toBe(false);
  });
  it('flags a wrong weekday and the unknown-zone marker', () => {
    const d = parseRfc2822Date('Mon, 1 Jul 2003 10:52:37 -0000');
    expect(d.ok && d.weekdayMismatch).toBe(true);
    expect(d.ok && d.unknownZone).toBe(true);
  });
  it('accepts comments, RFC US zone names and two-digit years', () => {
    const d = parseRfc2822Date('1 Jul 03 10:52 EST (Eastern)');
    expect(d.ok && d.iso).toBe('2003-07-01T15:52:00.000Z');
  });
  it('refuses ambiguous abbreviations, missing zones and impossible dates instead of guessing', () => {
    expect(parseRfc2822Date('Tue, 1 Jul 2003 10:52:37 IST').ok).toBe(false);
    expect(parseRfc2822Date('Tue, 1 Jul 2003 10:52:37').ok).toBe(false);
    expect(parseRfc2822Date('31 Feb 2003 10:00 +0000').ok).toBe(false);
    expect(parseRfc2822Date('garbage').ok).toBe(false);
  });
});

describe('Received parsing', () => {
  const gmail = 'from mail-wm1-f41.google.com (mail-wm1-f41.google.com [209.85.128.41])\n        by mx.example.org (Postfix) with ESMTPS id 4F2D83A0\n        for <bob@example.org>; Tue, 1 Jul 2003 10:52:40 +0200';
  it('extracts host, address, protocol, TLS, id, recipient and date', () => {
    const h = parseReceived(gmail.replace(/\n\s+/g, ' '), 0);
    expect(h.fromHost).toBe('mail-wm1-f41.google.com');
    expect(h.ips.find((i) => i.where === 'from')).toMatchObject({ ip: '209.85.128.41', isPublic: true });
    expect(h.by).toBe('mx.example.org');
    expect(h.protocol).toBe('ESMTPS');
    expect(h.tls).toBe(true);
    expect(h.id).toBe('4F2D83A0');
    expect(h.forAddress).toBe('bob@example.org');
    expect(h.date?.ok && h.date.iso).toBe('2003-07-01T08:52:40.000Z');
  });
  it('classifies loopback/private and IPv6 addresses', () => {
    const l = parseReceived('from localhost (localhost [127.0.0.1]) by mx.example.org with SMTP id 1; Tue, 1 Jul 2003 10:00:00 +0000', 0);
    expect(l.ips[0]).toMatchObject({ ip: '127.0.0.1', isPublic: false });
    expect(l.tls).toBeNull();
    const v6 = parseReceived('from mail.example.net (mail.example.net [IPv6:2001:db8::25]) by mx.example.org with ESMTP id 2; Tue, 1 Jul 2003 10:00:00 +0000', 0);
    expect(v6.ips[0]).toMatchObject({ ip: '2001:db8::25', version: 6 });
  });
  it('does not split on a semicolon inside a comment', () => {
    const h = parseReceived('from a.example (a.example [8.8.8.8]) by b.example (Postfix; relay) with ESMTP id 3; Tue, 1 Jul 2003 10:00:00 +0000', 0);
    expect(h.date?.ok).toBe(true);
  });
  it('orders hops oldest first and flags time going backwards and long delays', () => {
    const t = [
      'Received: from c by d with SMTP; Tue, 1 Jul 2003 09:59:00 +0000', // newest header, but earlier time than hop below
      'Received: from b by c with SMTP; Tue, 1 Jul 2003 10:00:05 +0000',
      'Received: from a by b with SMTP; Tue, 1 Jul 2003 07:00:00 +0000',
      '',
    ].join('\n');
    const r = analyzeReceived(parseHeaderBlock(t).fields);
    expect(r.hops.length).toBe(3);
    expect(r.chronological[0].index).toBe(2);
    expect(r.timings.map((x) => x.flag)).toEqual(['long', 'negative']);
    expect(r.totalSeconds).toBe(3 * 3600 + 5);
  });
});

describe('authentication headers', () => {
  const ar = 'Authentication-Results: mx.google.com;\n       dkim=pass header.i=@example.com header.s=sel header.b=abc123;\n       spf=pass (google.com: domain of a@example.com designates 1.2.3.4 as permitted sender) smtp.mailfrom=a@example.com;\n       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com\n';
  it('parses Authentication-Results methods, properties and comments', () => {
    const f = parseHeaderBlock(ar).fields[0];
    const r = parseAuthenticationResults(f);
    expect(r.authservId).toBe('mx.google.com');
    expect(r.results.map((x) => `${x.method}=${x.result}`)).toEqual(['dkim=pass', 'spf=pass', 'dmarc=pass']);
    expect(r.results[0].props['header.i']).toBe('@example.com');
    expect(r.results[1].props['smtp.mailfrom']).toBe('a@example.com');
    expect(r.results[2].comment).toBe('p=REJECT sp=REJECT dis=NONE');
  });
  it('recognises the "none" form', () => {
    const r = parseAuthenticationResults(parseHeaderBlock('Authentication-Results: mx.example.org; none\n').fields[0]);
    expect(r.noResults).toBe(true);
    expect(r.results).toEqual([]);
  });
  it('parses Received-SPF', () => {
    const r = parseReceivedSpf(parseHeaderBlock('Received-SPF: pass (google.com: domain of a@example.com designates 1.2.3.4 as permitted sender) client-ip=1.2.3.4; envelope-from=a@example.com;\n').fields[0]);
    expect(r.result).toBe('pass');
    expect(r.props['client-ip']).toBe('1.2.3.4');
    expect(r.props['envelope-from']).toBe('a@example.com');
  });
  it('parses DKIM tag lists with folding and reports duplicates', () => {
    const t = parseTagList('v=1; a=rsa-sha256;\n  d=example.com; s=sel; d=other.test; bad');
    expect(t.tags.d).toBe('example.com');
    expect(t.duplicates).toEqual(['d']);
    expect(t.malformed).toEqual(['bad']);
  });
  const sig = (tags: string) => analyzeDkimSignature(parseHeaderBlock(`DKIM-Signature: ${tags}\n`).fields[0], 'example.com', 1_700_000_000);
  const good = `v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=sel; h=from:to:subject:date; bh=${b64(Buffer.alloc(32))}; b=${b64(Buffer.alloc(256))}`;
  it('accepts a well-formed signature with only the not-verified note', () => {
    const s = sig(good);
    expect(s.findings.filter((f) => f.severity !== 'info')).toEqual([]);
    expect(s.canonicalization).toEqual({ header: 'relaxed', body: 'relaxed' });
    expect(s.headersSigned).toEqual(['from', 'to', 'subject', 'date']);
    expect(codes(s.findings)).toContain('not-verified');
  });
  it('flags SHA-1, unsigned From, tiny keys and a body-length limit', () => {
    const s = sig(`v=1; a=rsa-sha1; d=example.com; s=sel; h=to:subject; l=100; bh=${b64(Buffer.alloc(20))}; b=${b64(Buffer.alloc(64))}`);
    expect(codes(s.findings)).toEqual(expect.arrayContaining(['sha1', 'from-unsigned', 'weak-key', 'body-length']));
  });
  it('flags identity outside the domain, unrelated d=, expiry and wrong hash length', () => {
    const s = sig(`v=1; a=rsa-sha256; d=example.com; i=@elsewhere.test; s=sel; h=from; x=1600000000; bh=${b64(Buffer.alloc(20))}; b=${b64(Buffer.alloc(256))}`);
    expect(codes(s.findings)).toEqual(expect.arrayContaining(['identity-domain', 'expired', 'bh-length']));
    const t = analyzeDkimSignature(parseHeaderBlock(`DKIM-Signature: ${good.replace('d=example.com', 'd=mailer.test')}\n`).fields[0], 'example.com');
    expect(codes(t.findings)).toContain('not-aligned');
  });
  it('reports missing required tags', () => {
    expect(codes(sig('v=1; d=example.com').findings)).toContain('missing-tag');
  });
  it('treats several Authentication-Results headers and unbacked dkim=pass as findings', () => {
    const fields = parseHeaderBlock('Authentication-Results: mx.a.test; dkim=pass header.d=x.test\nAuthentication-Results: mx.b.test; spf=pass smtp.mailfrom=bounce@mailer.test\nFrom: a@example.com\n').fields;
    const a = analyzeAuthentication(fields, 'example.com');
    expect(codes(a.findings)).toEqual(expect.arrayContaining(['multiple-ar', 'dkim-pass-no-signature', 'spf-not-aligned']));
  });
});

describe('SPF', () => {
  it('parses terms, includes and lookup counts', () => {
    const s = analyzeSpf('v=spf1 ip4:192.0.2.0/24 include:_spf.google.com a mx ~all');
    expect(s.ok).toBe(true);
    expect(s.includes).toEqual(['_spf.google.com']);
    expect(s.dnsLookups).toBe(3);
    expect(s.allQualifier).toBe('~');
    expect(codes(s.findings)).toContain('softfail-all');
  });
  it('flags +all, ?all, ptr, missing all, wide ranges and syntax errors', () => {
    expect(codes(analyzeSpf('v=spf1 +all').findings)).toContain('plus-all');
    expect(codes(analyzeSpf('v=spf1 all').findings)).toContain('plus-all');
    expect(codes(analyzeSpf('v=spf1 ?all').findings)).toContain('neutral-all');
    expect(codes(analyzeSpf('v=spf1 a ptr -all').findings)).toContain('ptr');
    expect(codes(analyzeSpf('v=spf1 ip4:192.0.2.1').findings)).toContain('no-all');
    expect(codes(analyzeSpf('v=spf1 ip4:0.0.0.0/0 -all').findings)).toContain('ip4-all');
    expect(codes(analyzeSpf('v=spf1 ip4:10.0.0.0/8 -all').findings)).toContain('ip4-wide');
    expect(codes(analyzeSpf('v=spf1 foo:bar -all').findings)).toContain('syntax');
    expect(codes(analyzeSpf('v=spf1 ip4:999.1.1.1 -all').findings)).toContain('syntax');
    expect(codes(analyzeSpf('v=spf1 ip4:1.2.3.4/33 -all').findings)).toContain('syntax');
  });
  it('detects the 10-lookup limit and ignored terms after all', () => {
    const rec = 'v=spf1 ' + Array.from({ length: 11 }, (_, i) => `include:s${i}.example`).join(' ') + ' -all';
    expect(codes(analyzeSpf(rec).findings)).toContain('lookup-limit');
    const s = analyzeSpf('v=spf1 -all ip4:192.0.2.1');
    expect(codes(s.findings)).toContain('after-all');
    expect(s.terms[1].ignored).toBe(true);
  });
  it('joins split TXT strings WITHOUT inserting spaces and reads zone-file lines', () => {
    const r = extractTxtRecords('example.com. 3600 IN TXT "v=spf1 ip4:192.0.2." "1 -all"');
    expect(r).toEqual(['v=spf1 ip4:192.0.2.1 -all']);
    expect(analyzeSpf('"v=spf1 ip4:192.0.2.1 " "-all"').terms.length).toBe(2);
  });
  it('reports multiple records and absence of a record', () => {
    expect(codes(analyzeSpf('v=spf1 -all\nv=spf1 +all').findings)).toContain('multiple-records');
    expect(analyzeSpf('hello').ok).toBe(false);
  });
  it('evaluates ip4/ip6/all offline and stops honestly at DNS mechanisms', () => {
    const s = analyzeSpf('v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all');
    expect(evaluateSpfOffline(s, '192.0.2.5').result).toBe('pass');
    expect(evaluateSpfOffline(s, '198.51.100.1').result).toBe('fail');
    expect(evaluateSpfOffline(s, '2001:db8::1').result).toBe('pass');
    expect(evaluateSpfOffline(s, 'nonsense').result).toBe('undetermined');
    const d = analyzeSpf('v=spf1 include:_spf.google.com ip4:192.0.2.0/24 -all');
    expect(evaluateSpfOffline(d, '192.0.2.5').result).toBe('undetermined');
    expect(evaluateSpfOffline(analyzeSpf('v=spf1 ip4:192.0.2.1'), '198.51.100.1').result).toBe('neutral');
    expect(evaluateSpfOffline(analyzeSpf('v=spf1 redirect=_spf.example.com'), '198.51.100.1').result).toBe('undetermined');
  });
});

describe('DMARC', () => {
  it('summarises an enforcing policy', () => {
    const d = analyzeDmarc('v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100', 'example.com');
    expect(d.ok).toBe(true);
    expect(d.policy).toBe('reject');
    expect(d.rua).toEqual(['mailto:dmarc@example.com']);
    expect(codes(d.findings)).toContain('enforcing');
    expect(d.summary).toContain('reject');
  });
  it('flags monitor-only, weak subdomain policy, partial enforcement and missing reports', () => {
    expect(codes(analyzeDmarc('v=DMARC1; p=none; rua=mailto:a@example.com').findings)).toContain('monitor-only');
    const d = analyzeDmarc('v=DMARC1; p=quarantine; sp=none; pct=50');
    expect(codes(d.findings)).toEqual(expect.arrayContaining(['weak-subdomain-policy', 'partial', 'no-rua']));
  });
  it('handles missing p= with and without rua, invalid values and tag order', () => {
    expect(analyzeDmarc('v=DMARC1; rua=mailto:a@example.com').findings.find((f) => f.code === 'p-missing')?.severity).toBe('medium');
    expect(analyzeDmarc('v=DMARC1; fo=1').findings.find((f) => f.code === 'p-missing')?.severity).toBe('high');
    expect(codes(analyzeDmarc('v=DMARC1; p=block').findings)).toContain('p-invalid');
    expect(codes(analyzeDmarc('p=none; v=DMARC1').findings)).toContain('order');
    expect(codes(analyzeDmarc('v=DMARC1; p=none; pct=500; adkim=x').findings)).toEqual(expect.arrayContaining(['pct-invalid', 'adkim-invalid']));
  });
  it('notes external report destinations and bad URIs', () => {
    const d = analyzeDmarc('v=DMARC1; p=none; rua=mailto:r@reports.thirdparty.net,https://x.test/r', 'example.com');
    expect(codes(d.findings)).toEqual(expect.arrayContaining(['rua-external', 'rua-uri']));
  });
  it('reports a missing record', () => {
    expect(analyzeDmarc('v=spf1 -all').ok).toBe(false);
  });
});

describe('punycode and scripts', () => {
  it('matches the known RFC 3492 / IDNA vectors and round-trips', () => {
    expect(punycodeEncode('bücher')).toBe('bcher-kva');
    expect(punycodeDecode('bcher-kva')).toBe('bücher');
    expect(punycodeEncode('münchen')).toBe('mnchen-3ya');
    expect(punycodeEncode('💩')).toBe('ls8h');
    expect(punycodeEncode('почемужеонинеговорятпорусски')).toBe('b1abfaaepdrnnbgefbadotcwatmq2g4l');
    for (const s of ['аррӏе', '日本語', 'ab日本cd', 'ñandú', '3年B組金八先生']) expect(punycodeDecode(punycodeEncode(s))).toBe(s);
  });
  it('rejects malformed punycode', () => {
    expect(() => punycodeDecode('!!!')).toThrow();
    expect(() => punycodeDecode('a-é')).toThrow();
  });
  it('converts whole domains label by label', () => {
    expect(convertDomain('аррӏе.com').ascii).toBe('xn--80ak6aa92e.com');
    expect(convertDomain('xn--80ak6aa92e.com').unicode).toBe('аррӏе.com');
    expect(convertDomain('xn--!!.com').badLabels).toEqual(['xn--!!']);
  });
  it('identifies scripts and ignores digits and hyphens', () => {
    expect(scriptsOf('pаypal').sort()).toEqual(['Cyrillic', 'Latin']);
    expect(scriptsOf('paypal-123')).toEqual(['Latin']);
    expect(scriptsOf('аррӏе')).toEqual(['Cyrillic']);
  });
  it('folds look-alikes to a skeleton', () => {
    expect(skeleton('аррӏе')).toBe('apple');
    expect(skeleton('paypa1')).toBe('paypal');
    expect(skeleton('rnicrosoft')).toBe('microsoft');
    expect(skeleton('m1crosoft', 'i')).toBe('microsoft');
  });
  it('computes Damerau-Levenshtein distance', () => {
    expect(damerauLevenshtein('paypal', 'paypla')).toBe(1);
    expect(damerauLevenshtein('kitten', 'sitting')).toBe(3);
    expect(damerauLevenshtein('', 'abc')).toBe(3);
  });
  it('describes every code point with script and lookalike', () => {
    const rows = describeChars('аpple1.ｃom');
    expect(rows.map((r) => r.codepoint)).toEqual(['U+0430', 'U+0070', 'U+0070', 'U+006C', 'U+0065', 'U+0031', 'U+002E', 'U+FF43', 'U+006F', 'U+006D']);
    expect(rows[0]).toMatchObject({ script: 'Cyrillic', lookalike: 'a', nonAscii: true });
    expect(rows[1]).toMatchObject({ script: 'Latin', lookalike: null, nonAscii: false });
    expect(rows[5].script).toBe('Digit');
    expect(rows[6].script).toBe('Symbol');
    // Fullwidth "ｃ" is folded by NFKC, not by the hand-made table
    expect(rows[7]).toMatchObject({ script: 'Latin', lookalike: 'c', nonAscii: true });
    expect(describeChars('😀')).toHaveLength(1);
  });
});

describe('domain analysis', () => {
  const sev = (d: string) => analyzeDomain(d).findings.filter((f) => f.severity === 'high' || f.severity === 'medium').map((f) => f.code);
  it('splits registrable domains with two-level suffixes and shared hosting', () => {
    expect(splitHost('mail.example.co.uk')).toMatchObject({ registrable: 'example.co.uk', suffix: 'co.uk', subdomain: 'mail' });
    expect(splitHost('a.b.example.com')).toMatchObject({ registrable: 'example.com', subdomain: 'a.b' });
    expect(splitHost('paypal-login.github.io')).toMatchObject({ registrable: 'paypal-login.github.io', sharedHosting: true });
    expect(domainsAligned('mail.example.com', 'news.example.com')).toBe(true);
    expect(domainsAligned('mail.example.com', 'news.example.com', 'strict')).toBe(false);
    expect(domainsAligned('example.com', 'example.org')).toBe(false);
  });
  it('flags the famous Cyrillic apple.com homograph', () => {
    const a = analyzeDomain('xn--80ak6aa92e.com');
    expect(a.unicode).toBe('аррӏе.com');
    expect(a.skeleton).toBe('apple');
    expect(codes(a.findings)).toEqual(expect.arrayContaining(['idn', 'confusable', 'brand-lookalike']));
    expect(a.maxSeverity).toBe('high');
  });
  it('flags mixed-script labels', () => {
    expect(sev('pаypal.com')).toContain('mixed-script');
  });
  it('flags digit/letter look-alikes, typosquats and brand names under other registrations', () => {
    expect(sev('paypa1.com')).toContain('brand-lookalike');
    expect(sev('rnicrosoft.com')).toContain('brand-lookalike');
    expect(sev('m1crosoft.com')).toContain('brand-lookalike');
    expect(sev('microsfot.com')).toContain('typosquat');
    expect(sev('paypal-secure-login.com')).toContain('brand-in-name');
    expect(sev('paypal.com.evil.test')).toContain('brand-in-subdomain');
    expect(sev('login.paypal.com.evil.test')).toContain('brand-in-subdomain');
  });
  it('does not flag official domains, including cross-brand ones', () => {
    for (const d of ['paypal.com', 'www.paypal.com', 'login.microsoftonline.com', 'outlook.office365.com', 'accounts.google.com', 'github.com']) expect(sev(d)).toEqual([]);
  });
  it('does not flag ordinary unrelated domains at medium or above', () => {
    for (const d of ['example.org', 'wikipedia.org', 'mozilla.org', 'purchase.com', 'pineapple-recipes.com']) expect(sev(d)).toEqual([]);
  });
  it('adds structural low-severity signals', () => {
    const c = codes(analyzeDomain('secure-login.verify-account.paypal-help.example.xyz').findings);
    expect(c).toEqual(expect.arrayContaining(['lure-words', 'abused-tld', 'deep-subdomain']));
    expect(codes(analyzeDomain('paypal-login.github.io').findings)).toContain('shared-hosting');
  });
  it('rejects things that are not bare domains', () => {
    for (const d of ['', 'localhost', 'a..b.com', 'http://x.com', 'exa mple.com', `${'a'.repeat(64)}.com`]) expect(analyzeDomain(d).valid).toBe(false);
  });
  it('accepts a leading wildcard and a trailing dot', () => {
    expect(analyzeDomain('*.Example.COM.').ascii).toBe('example.com');
  });
});

describe('URL analysis', () => {
  const sev = (u: string) => analyzeUrl(u).findings.filter((f) => f.severity === 'high' || f.severity === 'medium').map((f) => f.code);
  it('refangs defanged input', () => {
    const a = analyzeUrl('hxxps://evil[.]example/login');
    expect(a.ok).toBe(true);
    expect(a.host).toBe('evil.example');
    expect(a.scheme).toBe('https:');
    expect(codes(a.findings)).toContain('defanged');
  });
  it('assumes http for a scheme-less input and says so', () => {
    const a = analyzeUrl('evil.example/login');
    expect(a.scheme).toBe('http:');
    expect(codes(a.findings)).toContain('no-scheme');
    expect(analyzeUrl('evil.example:8080/x').port).toBe('8080');
  });
  it('detects obfuscated and plain IP hosts', () => {
    const a = analyzeUrl('http://3232235777/');
    expect(a.hostKind).toBe('ip-obfuscated');
    expect(a.host).toBe('192.168.1.1');
    expect(codes(a.findings)).toEqual(expect.arrayContaining(['ip-host', 'private-ip']));
    expect(analyzeUrl('http://0xC0.0xA8.0x01.0x01/').hostKind).toBe('ip-obfuscated');
    expect(analyzeUrl('http://93.184.216.34/login.php').hostKind).toBe('ipv4');
    expect(analyzeUrl('http://[::1]/').hostKind).toBe('ipv6');
  });
  it('detects the userinfo trick', () => {
    const a = analyzeUrl('https://paypal.com@evil.example/signin');
    expect(a.host).toBe('evil.example');
    expect(a.findings.find((f) => f.code === 'userinfo')?.severity).toBe('high');
  });
  it('flags script, file, http and port issues', () => {
    expect(sev('javascript:alert(1)')).toContain('script-scheme');
    expect(sev('file://attacker.example/share/doc.docx')).toContain('file-scheme');
    expect(codes(analyzeUrl('http://example.org/').findings)).toContain('http');
    expect(codes(analyzeUrl('https://example.org:8443/').findings)).toContain('port');
    expect(codes(analyzeUrl('https://example.org:443/').findings)).not.toContain('port');
  });
  it('flags risky file names in the path', () => {
    expect(sev('https://cdn.example.org/files/invoice.pdf.exe').some((c) => c.startsWith('file:'))).toBe(true);
  });
  it('flags shorteners and look-alike hosts through the domain analysis', () => {
    expect(codes(analyzeUrl('https://bit.ly/abc123').findings)).toContain('shortener');
    expect(sev('https://paypa1.com/signin')).toContain('domain:brand-lookalike');
  });
  it('unwraps Microsoft Safe Links, Proofpoint v2, Google redirector and Base64 parameters', () => {
    const safe = analyzeUrl('https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fx%3Fa%3D1&data=05');
    expect(safe.embedded?.via).toContain('Safe Links');
    expect(safe.nested?.normalized).toBe('https://evil.example/x?a=1');
    const pp = analyzeUrl('https://urldefense.proofpoint.com/v2/url?u=http-3A__evil.example_path-3Fa-3D1-2B2&d=DwMF');
    expect(pp.nested?.normalized).toBe('http://evil.example/path?a=1+2');
    const g = analyzeUrl('https://www.google.com/url?q=https://evil.example/&sa=D');
    expect(g.embedded?.via).toBe('Google redirector');
    const dest = 'https://evil.example/';
    const b = analyzeUrl(`https://tracker.example/click?redirect=${b64(dest)}`);
    expect(b.embedded?.url).toBe(dest);
    expect(b.embedded?.via).toContain('Base64');
  });
  it('does not corrupt an already-decoded nested URL containing percent signs', () => {
    const a = analyzeUrl(`https://example.org/r?url=${encodeURIComponent('https://evil.example/a%2520b')}`);
    expect(a.embedded?.url).toBe('https://evil.example/a%2520b');
  });
  it('follows nested wrappers and reports the final destination', () => {
    const inner = 'https://evil.example/landing';
    const mid = `https://www.google.com/url?q=${encodeURIComponent(inner)}`;
    const outer = `https://eur01.safelinks.protection.outlook.com/?url=${encodeURIComponent(mid)}`;
    const a = analyzeUrl(outer);
    expect(unwrapChain(a).length).toBe(2);
    expect(finalDestination(a).normalized).toBe(inner);
    expect(a.findings.some((f) => f.code === 'wrapped')).toBe(true);
  });
  it('stops unwrapping at the depth limit instead of recursing forever', () => {
    let u = 'https://evil.example/end';
    for (let i = 0; i < 9; i++) u = `https://example.org/r?url=${encodeURIComponent(u)}`;
    const a = analyzeUrl(u);
    expect(unwrapChain(a).length).toBeLessThanOrEqual(6);
    expect(JSON.stringify(a)).toContain('"code":"depth"');
  });
  it('rejects empty input, whitespace and unparseable URLs without throwing', () => {
    expect(analyzeUrl('').ok).toBe(false);
    expect(analyzeUrl('http://a b/').ok).toBe(false);
    expect(analyzeUrl('http://').ok).toBe(false);
  });
});

describe('MIME parsing', () => {
  const crlf = (s: string) => s.replace(/\n/g, '\r\n');
  const html = '<p>Hi <a href="https://evil.example/">https://good.example/</a></p>';
  const exe = Uint8Array.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00]);
  const msg = crlf(
    `From: a@example.com
To: b@example.org
Subject: Test
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY"

preamble ignored
--BOUNDARY
Content-Type: multipart/alternative; boundary=ALT

--ALT
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: quoted-printable

Caf=C3=A9 soft=
break
--ALT
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: base64

${b64(html)}
--ALT--
--BOUNDARY
Content-Type: application/octet-stream; name="doc.exe"
Content-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.txt
Content-Transfer-Encoding: base64

${b64(exe)}
--BOUNDARY--
epilogue ignored
`,
  );
  it('walks the tree, decodes transfer encodings and finds bodies and attachments', () => {
    const m = parseMime(enc(msg));
    expect(m.parts.map((p) => p.path)).toEqual(['1', '1.1', '1.1.1', '1.1.2', '1.2']);
    expect(m.text).toBe('Café softbreak');
    expect(m.html).toBe(html);
    expect(m.attachments.length).toBe(1);
    const a = m.attachments[0];
    expect(a.filename).toBe('résumé.txt'); // RFC 2231 wins over name=
    expect([...a.data!]).toEqual([...exe]);
    expect(m.headers.find((h) => h.key === 'subject')?.value).toBe('Test');
    expect(m.issues).toEqual([]);
  });
  it('inspects an attachment whose content contradicts its extension', () => {
    const a = inspectAttachment(parseMime(enc(msg)).attachments[0]);
    expect(a.detected?.name).toMatch(/Windows|PE|executable|DOS/i);
    expect(a.validation.verdict).toBe('mismatch');
    expect(a.encryptedZip).toBe(false);
  });
  it('detects a password-protected ZIP from the local header flag', () => {
    const zip = Uint8Array.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x01, 0x00, 0x08, 0x00, 0, 0, 0, 0]);
    const m = parseMime(enc(crlf(`Content-Type: application/zip; name="a.zip"\nContent-Disposition: attachment; filename=a.zip\nContent-Transfer-Encoding: base64\n\n${b64(zip)}\n`)));
    expect(inspectAttachment(m.attachments[0]).encryptedZip).toBe(true);
  });
  it('reports a missing closing boundary and malformed multipart', () => {
    const m = parseMime(enc(crlf('Content-Type: multipart/mixed; boundary=X\n\n--X\nContent-Type: text/plain\n\nhello\n')));
    expect(m.root.issues.join(' ')).toMatch(/closing boundary/);
    expect(m.text).toBe('hello\r\n'); // no closing delimiter, so the final CRLF is data, not part of a delimiter
    const nb = parseMime(enc(crlf('Content-Type: multipart/mixed\n\nxyz\n')));
    expect(nb.root.issues.join(' ')).toMatch(/boundary/);
  });
  it('parses an attached message/rfc822 recursively', () => {
    const inner = 'From: inner@example.com\nSubject: inner\nContent-Type: text/plain\n\ninner body\n';
    const outer = crlf(`From: o@example.com\nContent-Type: multipart/mixed; boundary=B\n\n--B\nContent-Type: text/plain\n\nouter\n--B\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=fwd.eml\n\n${inner}--B--\n`);
    const m = parseMime(enc(outer));
    const att = m.attachments.find((p) => p.kind === 'message')!;
    expect(att.children[0].headers.find((h) => h.key === 'subject')?.value).toBe('inner');
    expect(m.parts.some((p) => p.path === `${att.path}.1`)).toBe(true);
  });
  it('enforces depth and part limits', () => {
    let body = 'Content-Type: text/plain\n\nx\n';
    for (let i = 0; i < 20; i++) body = `Content-Type: multipart/mixed; boundary=B${i}\n\n--B${i}\n${body}--B${i}--\n`;
    const m = parseMime(enc(crlf(body)), { maxDepth: 5 });
    expect(m.truncated).toBe(true);
    const many = crlf('Content-Type: multipart/mixed; boundary=B\n\n' + Array.from({ length: 50 }, () => '--B\nContent-Type: text/plain\n\nx\n').join('') + '--B--\n');
    const lim = parseMime(enc(many), { maxParts: 10 });
    expect(lim.truncated).toBe(true);
    expect(lim.parts.length).toBeLessThanOrEqual(11);
  });
  it('decodes charsets and keeps bytes exact for binary parts', () => {
    const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
    const m = parseMime(enc(crlf(`Content-Type: application/octet-stream\nContent-Disposition: attachment; filename=all.bin\nContent-Transfer-Encoding: base64\n\n${b64(bytes)}\n`)));
    expect([...m.attachments[0].data!]).toEqual([...bytes]);
    expect(binaryString(Uint8Array.from([0xe9])).charCodeAt(0)).toBe(0xe9);
  });
  it('decodes MIME Base64 leniently and counts skipped characters', () => {
    const r = decodeMimeBase64('SGVs bG8h!!\r\n');
    expect(new TextDecoder().decode(r.bytes)).toBe('Hello!');
    expect(r.ignored).toBe(2);
  });
  it('decodes quoted-printable including soft breaks and bad escapes', () => {
    expect(new TextDecoder().decode(decodeQuotedPrintable('a=3Db=\r\nc=ZZ'))).toBe('a=bc=ZZ');
  });
  it('reassembles RFC 2231 continuations and encoded values', () => {
    const p = parseParameterized("attachment; filename*0*=UTF-8''long%20na; filename*1*=me%E2%82%AC.txt");
    expect(p.main).toBe('attachment');
    expect(p.params.filename).toBe('long name€.txt');
    expect(parseParameterized('text/plain; charset="utf-8"; name="a;b.txt"').params.name).toBe('a;b.txt');
  });
});

describe('HTML email inspection', () => {
  it('decodes entities the way browsers do, including a missing semicolon', () => {
    expect(decodeEntities('java&#115;cript&colon;x')).toBe('javascript:x');
    expect(decodeEntities('&#106avascript:alert(1)')).toBe('javascript:alert(1)');
    expect(decodeEntities('a &amp b &lt; c &#x41; &bogus;')).toBe('a & b < c A &bogus;');
  });
  it('tokenizes attributes containing ">" and unquoted values, and treats script bodies as text', () => {
    const { tokens } = tokenize('<a title="a > b" href=x.html>t</a><script>if (a<b) { "<a href=evil>" }</script>');
    const a = tokens.find((t) => t.t === 'open' && t.name === 'a');
    expect(a && a.t === 'open' && a.attrs).toEqual({ title: 'a > b', href: 'x.html' });
    expect(tokens.filter((t) => t.t === 'open' && t.name === 'a').length).toBe(1);
  });
  it('flags a link whose text shows a different site', () => {
    const r = inspectHtml('<a href="https://evil.example/login">https://paypal.com/signin</a> <a href="https://tracker.example/c?1">bank.com</a><a href="https://tracker.example/c?2">www.bank.example</a>');
    expect(r.links[0].findings.find((f) => f.code === 'text-mismatch')?.severity).toBe('high');
    expect(r.links[1].findings.find((f) => f.code === 'text-mismatch')?.severity).toBe('medium'); // bare domain as text
    expect(r.links[2].findings.find((f) => f.code === 'text-mismatch')?.severity).toBe('high'); // "www." counts as showing a URL
    expect(r.findings.find((f) => f.code === 'text-mismatch')?.severity).toBe('high');
  });
  it('does not flag matching text, subdomain differences or plain words', () => {
    const r = inspectHtml('<a href="https://www.example.com/a">example.com/a</a><a href="https://mail.example.com/">Click here</a>');
    expect(r.links.every((l) => l.findings.length === 0)).toBe(true);
  });
  it('uses image alt text as link text and decodes obfuscated schemes', () => {
    const r = inspectHtml('<a href="https://evil.example/"><img alt="Visit https://bank.example/login" src="cid:1"></a><a href="java&#115;cript:alert(1)">x</a>');
    expect(r.links[0].text).toContain('bank.example');
    expect(codes(r.links[0].findings)).toContain('text-mismatch');
    expect(r.links[1].scheme).toBe('javascript');
    expect(codes(r.findings)).toContain('script-url');
  });
  it('separates hidden from visible text', () => {
    const r = inspectHtml('<p>shown</p><div style="display: none">hidden words here</div><span style="font-size:0">more</span>');
    expect(r.hiddenText.chars).toBe('hidden words here'.length + 'more'.length);
    expect(r.visibleTextLength).toBe('shown'.length);
    expect(codes(r.findings)).toContain('hidden-text');
  });
  it('finds tracking pixels and personalised image URLs', () => {
    const r = inspectHtml('<img src="https://t.example/p.gif?u=a%40b.com" width="1" height="1"><img src="https://cdn.example/logo.png" width="200"><img src="data:image/png;base64,AAAA"><img src=cid:logo>');
    expect(r.images.map((i) => i.kind)).toEqual(['remote', 'remote', 'data', 'cid']);
    expect(r.images[0]).toMatchObject({ tinyOrHidden: true, personalised: true, host: 't.example' });
    expect(r.images[1].tinyOrHidden).toBe(false);
    expect(codes(r.findings)).toEqual(expect.arrayContaining(['tracking-pixel', 'personalised-image']));
  });
  it('flags forms, password fields and off-domain posts', () => {
    const r = inspectHtml('<form action="https://collect.example/p" method=POST><input name=u><input type=password name=p></form>', { fromDomain: 'bank.example' });
    expect(r.forms[0]).toMatchObject({ hasPassword: true, method: 'post' });
    expect(codes(r.findings)).toEqual(expect.arrayContaining(['password-form', 'form-external']));
  });
  it('flags scripts, frames, meta refresh, base href and event handlers', () => {
    const r = inspectHtml('<base href="https://x.example/"><meta http-equiv="refresh" content="0; url=https://evil.example/"><iframe src="https://f.example"></iframe><script src="//cdn.example/a.js"></script><body onload="x()">');
    expect(codes(r.findings)).toEqual(expect.arrayContaining(['base-href', 'meta-refresh', 'frame', 'script', 'external-script', 'event-handlers']));
    expect(r.metaRefresh[0].url).toBe('https://evil.example/');
  });
  it('recognises HTML smuggling and redirect scripts', () => {
    const r = inspectHtml('<script>var d=atob("AAAA");var b=new Blob([d]);window.location = "https://evil.example/"</script>');
    expect(codes(r.findings)).toEqual(expect.arrayContaining(['html-smuggling', 'script-redirect']));
  });
  it('analyses link URLs and counts links hidden in Outlook conditional comments', () => {
    const r = inspectHtml('<a href="http://93.184.216.34/x">go</a><!--[if mso]><a href="https://c.example">c</a><![endif]-->');
    expect(r.links[0].analysis?.maxSeverity).toBe('high');
    expect(codes(r.findings)).toEqual(expect.arrayContaining(['risky-links', 'conditional-comments']));
  });
  it('survives hostile input in bounded time', () => {
    const t0 = Date.now();
    inspectHtml('<a href="x">'.repeat(100_000));
    inspectHtml('<a <a <a ='.repeat(50_000));
    inspectHtml('<'.repeat(200_000) + '<!--' + 'x'.repeat(100_000));
    expect(Date.now() - t0).toBeLessThan(4000);
  });
});

describe('hostile input stays fast in the other parsers', () => {
  it('handles huge header blocks, deep comments, encoded-word floods and record floods', () => {
    const t0 = Date.now();
    analyzeHeaders('Received: from a by b; Tue, 1 Jul 2003 10:00:00 +0000\n'.repeat(20_000));
    analyzeHeaders('X: ' + 'a\n '.repeat(100_000));
    parseAddressList('('.repeat(50_000) + 'a@b.c' + ')'.repeat(50_000));
    parseAddressList('"'.repeat(100_001));
    decodeMimeWords('=?'.repeat(100_000));
    decodeMimeWords('=?UTF-8?Q?' + 'a'.repeat(200_000) + '?=');
    analyzeSpf('v=spf1 ' + 'ip4:1.2.3.4 '.repeat(20_000) + '-all');
    analyzeDmarc('v=DMARC1; ' + 'x=1; '.repeat(50_000));
    analyzeDomain('a.'.repeat(120) + 'com');
    analyzeUrl('http://a/' + '%41'.repeat(100_000));
    parseMime(enc('Content-Type: multipart/mixed; boundary=B\n\n' + '--B\n\nx\n'.repeat(20_000)));
    expect(Date.now() - t0).toBeLessThan(6000);
  });
});

describe('header analysis (integration)', () => {
  const headers = [
    'Received: from edge.victim.test (edge.victim.test [10.1.1.1]) by mx.victim.test with ESMTPS id AAA; Tue, 1 Jul 2003 10:00:10 +0000',
    'Received: from evil.example (unknown [93.184.216.34]) by edge.victim.test with SMTP id BBB; Tue, 1 Jul 2003 10:00:05 +0000',
    'Received: from [8.8.8.8] (helo=laptop) by evil.example with SMTP id CCC; Tue, 1 Jul 2003 10:00:00 +0000',
    'From: "security@paypal.com" <attacker@evil.example>',
    'From: ceo@victim.test',
    'Reply-To: help@other.example',
    'Return-Path: <bounce@mailer.example>',
    'To: you@victim.test',
    'Subject: =?UTF-8?B?VXJnZW50?=',
    'Date: Tue, 1 Jul 2003 12:00:00 +0000',
    'X-Originating-IP: [198.51.100.9]',
    'Authentication-Results: mx.victim.test; spf=fail smtp.mailfrom=bounce@mailer.example; dkim=none; dmarc=fail header.from=evil.example',
    '',
    'body',
  ].join('\r\n');
  const a = analyzeHeaders(headers, { nowSec: 1_700_000_000 });
  it('summarises fields and decodes the subject', () => {
    expect(a.summary.subject).toBe('Urgent');
    expect(a.summary.from.length).toBe(2);
    expect(a.received.hops.length).toBe(3);
  });
  it('lists candidate sender IPs oldest first and picks the oldest public one as a claim', () => {
    expect(a.ips.map((i) => i.ip).slice(0, 3)).toEqual(['8.8.8.8', '93.184.216.34', '10.1.1.1']);
    expect(a.oldestPublicIp?.ip).toBe('8.8.8.8');
    expect(a.ips.find((i) => i.source === 'X-Originating-IP')?.ip).toBe('198.51.100.9');
  });
  it('raises the expected consistency findings', () => {
    const c = codes(a.findings);
    expect(c).toEqual(expect.arrayContaining(['duplicate-from', 'display-name-spoof', 'reply-to-mismatch', 'return-path-mismatch', 'date-after-receipt', 'dmarc-fail']));
    expect(a.findings.find((f) => f.code === 'duplicate-from')?.severity).toBe('high');
    expect(a.findings.find((f) => f.code === 'display-name-spoof')?.severity).toBe('high');
  });
  it('flags bidirectional controls and absent mandatory headers', () => {
    const b = analyzeHeaders('From: "Invoice ‮txt.exe" <a@example.com>\nSubject: hi\n');
    expect(codes(b.findings)).toEqual(expect.arrayContaining(['bidi-control', 'no-date', 'no-message-id']));
    expect(codes(analyzeHeaders('nothing useful here').findings)).toContain('no-headers');
  });
  it('propagates look-alike From domains', () => {
    const b = analyzeHeaders('From: Support <help@paypa1.com>\nDate: Tue, 1 Jul 2003 10:00:00 +0000\nMessage-ID: <x@paypa1.com>\n');
    expect(codes(b.findings)).toContain('from-domain:brand-lookalike');
  });
  it('stays quiet about a normal message', () => {
    const ok = analyzeHeaders('Received: from mail.example.com (mail.example.com [93.184.216.34]) by mx.example.org with ESMTPS id 1; Tue, 1 Jul 2003 10:00:05 +0000\nFrom: Alice <alice@example.com>\nTo: bob@example.org\nSubject: Lunch\nDate: Tue, 1 Jul 2003 10:00:00 +0000\nMessage-ID: <1@example.com>\n');
    expect(ok.findings.filter((f) => f.severity === 'high' || f.severity === 'medium')).toEqual([]);
  });
});

describe('email IOC extraction', () => {
  const att = Uint8Array.from({ length: 300 }, (_, i) => (i * 7) & 0xff);
  const html = '<a href="https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fpay">Pay</a><a href="http://93.184.216.34/x">ip</a>';
  const raw = `Received: from evil.example (unknown [93.184.216.34]) by mx.victim.test with SMTP id 1; Tue, 1 Jul 2003 10:00:00 +0000\r\nFrom: Boss <boss@evil.example>\r\nReply-To: r@other.example\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n${html}\r\n--B\r\nContent-Type: text/plain\r\n\r\nSee hxxps://drop[.]example/file now\r\n--B\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=inv.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n${b64(att)}\r\n--B--\r\n`;
  it('collects header, URL, hash and sender indicators with sources and sensible confidence', async () => {
    const r = await extractEmailIocs(enc(raw));
    const find = (type: string, value: string) => r.iocs.find((i) => i.type === type && i.value === value);
    expect(find('ipv4', '93.184.216.34')).toBeTruthy();
    expect(find('sha256', createHash('sha256').update(att).digest('hex'))?.confidence).toBe('high');
    expect(find('md5', createHash('md5').update(att).digest('hex'))).toBeTruthy();
    expect(find('url', 'https://evil.example/pay')?.note).toMatch(/hidden inside/);
    expect(find('domain', 'evil.example')).toBeTruthy();
    expect(find('url', 'https://drop.example/file')).toBeTruthy();
    expect(find('email', 'boss@evil.example')?.confidence).toBe('low');
    expect(find('email', 'r@other.example')?.confidence).toBe('medium');
    expect(find('filepath', 'inv.bin')).toBeTruthy();
    expect(new Set(r.iocs.map((i) => `${i.type}|${i.value.toLowerCase()}`)).size).toBe(r.iocs.length);
  });
  it('never offers the host of a security gateway or big-site redirector as a domain indicator', async () => {
    const r = await extractEmailIocs(enc(raw));
    const domains = r.iocs.filter((i) => i.type === 'domain').map((i) => i.value);
    expect(domains).toContain('evil.example');
    expect(domains.some((d) => d.endsWith('safelinks.protection.outlook.com'))).toBe(false);
    const wrapper = r.iocs.find((i) => i.type === 'url' && i.value.includes('safelinks.protection.outlook.com'));
    expect(wrapper?.confidence).toBe('low');
    expect(wrapper?.note).toMatch(/legitimate service/);
    const p = await extractEmailIocs(enc('From: a@b.example\r\nContent-Type: text/plain\r\n\r\nhttps://urldefense.com/v3/__https://bad.example/x__;!!k$ and https://open-redirect.example/go?url=https%3A%2F%2Fother.example%2Fz\r\n'));
    const pd = p.iocs.filter((i) => i.type === 'domain').map((i) => i.value);
    expect(pd).toContain('bad.example');
    expect(pd).not.toContain('urldefense.com');
    // An ordinary site with a redirect parameter is NOT a known-benign wrapper: it may itself be abused.
    expect(pd).toContain('open-redirect.example');
    expect(pd).toContain('other.example');
  });
  it('marks only named gateways and redirectors as benign wrappers', () => {
    expect(analyzeUrl('https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fx.example%2F').embedded?.benignHost).toBe(true);
    expect(analyzeUrl('https://www.google.com/url?q=https%3A%2F%2Fx.example%2F').embedded?.benignHost).toBe(true);
    expect(analyzeUrl('https://site.example/r?url=https%3A%2F%2Fx.example%2F').embedded?.benignHost).toBeUndefined();
  });
});
