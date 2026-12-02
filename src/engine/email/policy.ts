/**
 * SPF (RFC 7208) and DMARC (RFC 7489) record parsing and static analysis.
 *
 * The input is a record the analyst pasted. No DNS lookups are made (a lookup would send the domain to a resolver),
 * so anything that needs DNS (include, a, mx, exists, ptr, redirect, DMARC external-report authorisation) is listed
 * and counted but never evaluated. The offline SPF evaluator stops and says "undetermined" at the first such term.
 */
import { formatIPv4, ipInCidr, parseIPv4, parseIPv6 } from '../net';
import { parseTagList } from './auth';
import { registrableDomain } from './domain';

export type Severity = 'high' | 'medium' | 'low' | 'info';
export interface PolicyFinding {
  severity: Severity;
  code: string;
  message: string;
}

/** Accepts a bare record, a quoted TXT string, several quoted strings (joined WITHOUT spaces, as DNS does), or a zone-file line. */
export function extractTxtRecords(input: string): string[] {
  const records: string[] = [];
  for (const line of input.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    const quoted = [...t.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(.)/g, '$1'));
    records.push(quoted.length ? quoted.join('') : t.replace(/^[^\s]+\s+(?:\d+\s+)?(?:IN\s+)?TXT\s+/i, ''));
  }
  return records;
}

// ---------------------------------------------------------------------------
// SPF

export interface SpfTerm {
  raw: string;
  kind: 'directive' | 'modifier';
  qualifier?: '+' | '-' | '~' | '?';
  /** Mechanism (directive) or modifier name. */
  name: string;
  value?: string;
  cidr4?: number;
  cidr6?: number;
  /** Causes a DNS lookup that counts toward the limit of 10 (RFC 7208 §4.6.4). */
  dnsLookup: boolean;
  /** After "all": never evaluated. */
  ignored: boolean;
  error?: string;
}

export interface SpfAnalysis {
  ok: boolean;
  error?: string;
  record: string;
  terms: SpfTerm[];
  includes: string[];
  redirect?: string;
  dnsLookups: number;
  allQualifier?: '+' | '-' | '~' | '?';
  findings: PolicyFinding[];
}

const QUAL_RESULT = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' } as const;
const MECHANISMS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
const DNS_MECH = new Set(['include', 'a', 'mx', 'ptr', 'exists']);

export function analyzeSpf(input: string): SpfAnalysis {
  const findings: PolicyFinding[] = [];
  const add = (severity: Severity, code: string, message: string) => findings.push({ severity, code, message });
  const all = extractTxtRecords(input);
  const spfRecords = all.filter((r) => /^\s*v=spf1(\s|$)/i.test(r));
  const fail = (error: string): SpfAnalysis => ({ ok: false, error, record: all[0] ?? '', terms: [], includes: [], dnsLookups: 0, findings });
  if (spfRecords.length === 0) return fail('No SPF record found. An SPF record must start with "v=spf1".');
  if (spfRecords.length > 1) add('high', 'multiple-records', `${spfRecords.length} SPF records were pasted. A domain with more than one is a permanent error (permerror) under RFC 7208 §4.5; only the first is analysed here.`);

  const record = spfRecords[0].trim();
  const tokens = record.split(/\s+/);
  const terms: SpfTerm[] = [];
  let seenAll = false;
  let allQualifier: SpfTerm['qualifier'];
  let redirect: string | undefined;
  const includes: string[] = [];
  let dnsLookups = 0;

  for (const raw of tokens.slice(1)) {
    const mod = /^([A-Za-z][A-Za-z0-9._-]*)=(.*)$/.exec(raw);
    if (mod) {
      const name = mod[1].toLowerCase();
      const term: SpfTerm = { raw, kind: 'modifier', name, value: mod[2], dnsLookup: name === 'redirect', ignored: false };
      if (name === 'redirect') {
        if (!mod[2]) term.error = 'redirect= needs a domain.';
        redirect ??= mod[2];
        dnsLookups++;
      }
      terms.push(term);
      continue;
    }
    const d = /^([+\-~?])?([A-Za-z0-9]+)(.*)$/.exec(raw);
    if (!d) {
      terms.push({ raw, kind: 'directive', name: raw, dnsLookup: false, ignored: false, error: 'Not a valid SPF term.' });
      continue;
    }
    const qualifier = (d[1] as SpfTerm['qualifier']) ?? '+';
    const name = d[2].toLowerCase();
    const rest = d[3];
    const term: SpfTerm = { raw, kind: 'directive', qualifier, name, dnsLookup: DNS_MECH.has(name), ignored: seenAll };
    if (!MECHANISMS.has(name)) {
      term.error = `Unknown mechanism "${name}". An unrecognised mechanism makes the whole record a permerror (RFC 7208 §4.6).`;
      terms.push(term);
      continue;
    }
    if (name === 'all') {
      if (rest) term.error = '"all" takes no arguments.';
      if (!seenAll) allQualifier = qualifier;
      seenAll = true;
    } else if (name === 'ip4' || name === 'ip6') {
      const m = /^:([^/]+)(?:\/(\d+))?$/.exec(rest);
      if (!m) term.error = `${name} needs an address, e.g. ${name}:${name === 'ip4' ? '192.0.2.0/24' : '2001:db8::/32'}.`;
      else {
        term.value = m[1];
        const max = name === 'ip4' ? 32 : 128;
        const prefix = m[2] === undefined ? max : Number(m[2]);
        if (prefix > max) term.error = `Prefix length /${prefix} is out of range for ${name}.`;
        else if (name === 'ip4' && parseIPv4(m[1]) === null) term.error = `"${m[1]}" is not a valid IPv4 address.`;
        else if (name === 'ip6' && !parseIPv6(m[1])) term.error = `"${m[1]}" is not a valid IPv6 address.`;
        if (name === 'ip4') term.cidr4 = prefix;
        else term.cidr6 = prefix;
      }
    } else {
      const m = /^(?::([^/]+))?(?:\/(\d+))?(?:\/\/(\d+))?$/.exec(rest);
      if (!m) term.error = `Cannot parse the argument "${rest}".`;
      else {
        if (m[1]) term.value = m[1];
        if (m[2] !== undefined) term.cidr4 = Number(m[2]);
        if (m[3] !== undefined) term.cidr6 = Number(m[3]);
        if ((name === 'include' || name === 'exists') && !term.value) term.error = `${name} needs a domain.`;
        if (name === 'include' && term.value) includes.push(term.value);
        if ((term.cidr4 ?? 0) > 32 || (term.cidr6 ?? 0) > 128) term.error = 'CIDR length is out of range.';
      }
    }
    if (term.dnsLookup) dnsLookups++;
    terms.push(term);
  }

  for (const t of terms) if (t.error) add('high', 'syntax', `"${t.raw}": ${t.error}`);
  if (tokens[0] !== 'v=spf1' && tokens[0].toLowerCase() === 'v=spf1') add('info', 'case', 'The version tag is not lower-case; SPF is case-insensitive so this is valid.');

  if (allQualifier === '+') add('high', 'plus-all', '"+all" (or a bare "all") authorises every server on the internet to send as this domain. SPF gives no protection.');
  else if (allQualifier === '?') add('medium', 'neutral-all', '"?all" says nothing about unlisted servers (neutral), so SPF cannot be used to reject spoofed mail.');
  else if (allQualifier === '~') add('info', 'softfail-all', '"~all" (softfail): unlisted servers are suspicious but not rejected by SPF itself. Common during rollout; DMARC decides what happens.');
  else if (allQualifier === '-') add('info', 'fail-all', '"-all" (fail): unlisted servers are not authorised.');
  else if (!redirect) add('medium', 'no-all', 'No "all" mechanism and no redirect=: unlisted servers get the default result "neutral" (RFC 7208 §4.7), so SPF does not restrict anything.');
  if (seenAll && terms.some((t) => t.ignored)) add('low', 'after-all', 'Terms after "all" are never evaluated.');
  if (terms.filter((t) => t.name === 'all' && t.kind === 'directive').length > 1) add('low', 'multiple-all', 'More than one "all": only the first can ever match.');
  if (seenAll && redirect) add('low', 'redirect-ignored', 'redirect= is ignored when an "all" mechanism is present (RFC 7208 §6.1).');
  if (terms.some((t) => t.name === 'ptr' && t.kind === 'directive')) add('medium', 'ptr', 'The "ptr" mechanism is slow and unreliable; RFC 7208 §5.5 says it SHOULD NOT be used.');
  if (dnsLookups > 10) add('high', 'lookup-limit', `${dnsLookups} DNS-querying terms in this record alone exceeds the limit of 10 (RFC 7208 §4.6.4): evaluation ends in permerror.`);
  else if (dnsLookups >= 8) add('low', 'lookup-limit-close', `${dnsLookups} DNS-querying terms here. Included records add more; the limit is 10 in total. Include chains cannot be counted without DNS.`);
  else if (includes.length > 0) add('info', 'lookup-unknown', `${dnsLookups} DNS-querying term(s) counted in this record. Nested includes add to the limit of 10 and cannot be counted without DNS.`);
  for (const t of terms) {
    if (t.kind === 'directive' && t.qualifier !== '-' && t.qualifier !== '~' && t.qualifier !== '?') {
      if (t.name === 'ip4' && t.cidr4 === 0) add('high', 'ip4-all', `"${t.raw}" matches every IPv4 address.`);
      else if (t.name === 'ip4' && (t.cidr4 ?? 32) < 16 && !t.error) add('medium', 'ip4-wide', `"${t.raw}" authorises a very large block (/${t.cidr4}).`);
      if (t.name === 'ip6' && t.cidr6 === 0) add('high', 'ip6-all', `"${t.raw}" matches every IPv6 address.`);
      else if (t.name === 'ip6' && (t.cidr6 ?? 128) < 32 && !t.error) add('medium', 'ip6-wide', `"${t.raw}" authorises a very large block (/${t.cidr6}).`);
    }
  }
  if (record.includes('%{')) add('info', 'macros', 'The record uses SPF macros (%{...}); they are not expanded here.');
  if (new TextEncoder().encode(record).length > 450) add('low', 'long', `The record is ${record.length} characters. Over about 450 bytes the DNS response may not fit in one UDP packet, and a single TXT string is limited to 255 characters (longer records must be split into several strings).`);
  if (includes.length) add('info', 'includes', `Authorises third-party senders through: ${includes.join(', ')}. Each is trusted to keep its own record safe.`);

  return { ok: true, record, terms, includes, redirect, dnsLookups, allQualifier, findings };
}

export type SpfResult = 'pass' | 'fail' | 'softfail' | 'neutral' | 'undetermined';
export interface SpfEvaluation {
  result: SpfResult;
  /** The term that decided the result, or the one that stopped evaluation. */
  term?: string;
  explanation: string;
}

/** Evaluates only what needs no DNS (ip4, ip6, all). Stops with "undetermined" at the first term that would need a lookup. */
export function evaluateSpfOffline(spf: SpfAnalysis, ip: string): SpfEvaluation {
  const v4 = parseIPv4(ip.trim());
  const v6 = v4 === null ? parseIPv6(ip.trim()) : null;
  if (v4 === null && !v6) return { result: 'undetermined', explanation: `"${ip}" is not a valid IP address.` };
  if (!spf.ok) return { result: 'undetermined', explanation: 'There is no valid SPF record to evaluate.' };
  const canonical = v4 !== null ? formatIPv4(v4) : ip.trim();
  for (const t of spf.terms) {
    if (t.kind !== 'directive' || t.ignored || t.error) continue;
    const q = t.qualifier ?? '+';
    if (t.name === 'all') return { result: QUAL_RESULT[q], term: t.raw, explanation: `Reached "${t.raw}", which matches everything.` };
    if (t.name === 'ip4' && v4 !== null && t.value && ipInCidr(canonical, `${t.value}/${t.cidr4 ?? 32}`)) return { result: QUAL_RESULT[q], term: t.raw, explanation: `${canonical} is inside ${t.value}/${t.cidr4 ?? 32}.` };
    if (t.name === 'ip6' && v6 && t.value && ipInCidr(canonical, `${t.value}/${t.cidr6 ?? 128}`)) return { result: QUAL_RESULT[q], term: t.raw, explanation: `${canonical} is inside ${t.value}/${t.cidr6 ?? 128}.` };
    if (DNS_MECH.has(t.name)) return { result: 'undetermined', term: t.raw, explanation: `"${t.raw}" needs a DNS lookup, which this tool does not perform, so the result cannot be decided past this point. Earlier ip4/ip6 terms did not match.` };
  }
  if (spf.redirect) return { result: 'undetermined', term: `redirect=${spf.redirect}`, explanation: `No term matched and the record redirects to ${spf.redirect}, which needs a DNS lookup.` };
  return { result: 'neutral', explanation: 'No term matched and there is no redirect, so the default result is neutral (RFC 7208 §4.7).' };
}

// ---------------------------------------------------------------------------
// DMARC

export interface DmarcAnalysis {
  ok: boolean;
  error?: string;
  record: string;
  tags: Record<string, string>;
  policy?: 'none' | 'quarantine' | 'reject';
  subdomainPolicy?: 'none' | 'quarantine' | 'reject';
  pct: number;
  adkim: 'r' | 's';
  aspf: 'r' | 's';
  rua: string[];
  ruf: string[];
  summary: string;
  findings: PolicyFinding[];
}

const POLICIES = ['none', 'quarantine', 'reject'] as const;

function reportUris(value: string | undefined, label: string, add: (s: Severity, c: string, m: string) => void, policyDomain?: string): string[] {
  if (!value) return [];
  const out: string[] = [];
  for (const raw of value.split(',').map((x) => x.trim()).filter(Boolean)) {
    const m = /^mailto:([^!\s]+)(?:!(\d+)([kmgt]?))?$/i.exec(raw);
    if (!m) {
      add('medium', `${label}-uri`, `${label}= entry "${raw}" is not a mailto: URI. RFC 7489 defines only mailto:, so receivers will probably ignore it.`);
      continue;
    }
    const addr = m[1];
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(addr)) add('medium', `${label}-address`, `${label}= address "${addr}" is not a valid email address.`);
    else if (policyDomain) {
      const d = addr.split('@')[1].toLowerCase();
      if (registrableDomain(d) !== registrableDomain(policyDomain.toLowerCase())) add('info', `${label}-external`, `${label}= sends reports to ${d}, outside ${policyDomain}. Receivers only send them if ${d} publishes an authorisation record (<domain>._report._dmarc.${d}); that DNS record was not checked.`);
    }
    out.push(raw);
  }
  return out;
}

export function analyzeDmarc(input: string, policyDomain?: string): DmarcAnalysis {
  const findings: PolicyFinding[] = [];
  const add = (severity: Severity, code: string, message: string) => findings.push({ severity, code, message });
  const recs = extractTxtRecords(input).filter((r) => /(?:^|;)\s*v\s*=\s*DMARC1\b/i.test(r));
  const blank = { tags: {} as Record<string, string>, pct: 100, adkim: 'r' as const, aspf: 'r' as const, rua: [], ruf: [], summary: '' };
  if (recs.length === 0) return { ok: false, error: 'No DMARC record found. It must start with "v=DMARC1" and live in a TXT record at _dmarc.<domain>.', record: extractTxtRecords(input)[0] ?? '', ...blank, findings };
  if (recs.length > 1) add('high', 'multiple-records', `${recs.length} DMARC records were pasted. Receivers ignore DMARC when a domain publishes more than one (RFC 7489 §6.6.3); only the first is analysed.`);

  const record = recs[0].trim();
  const { tags, duplicates, malformed } = parseTagList(record);
  const order = record.split(';').map((p) => p.split('=')[0].trim().toLowerCase()).filter(Boolean);
  if (order[0] !== 'v') add('medium', 'order', 'The "v" tag must come first (RFC 7489 §6.3).');
  if (duplicates.length) add('medium', 'duplicate-tag', `Repeated tag(s): ${[...new Set(duplicates)].join(', ')}.`);
  if (malformed.length) add('low', 'malformed', `Unparseable fragment(s): ${malformed.join(', ')}.`);

  const pol = (name: 'p' | 'sp'): DmarcAnalysis['policy'] => {
    const v = tags[name]?.toLowerCase();
    if (v === undefined) return undefined;
    if ((POLICIES as readonly string[]).includes(v)) return v as DmarcAnalysis['policy'];
    add('high', `${name}-invalid`, `${name}= is "${tags[name]}"; allowed values are none, quarantine and reject.`);
    return undefined;
  };
  const policy = pol('p');
  const subdomainPolicy = pol('sp');
  const rua = reportUris(tags.rua, 'rua', add, policyDomain);
  const ruf = reportUris(tags.ruf, 'ruf', add, policyDomain);

  if (tags.p === undefined) {
    if (rua.length) add('medium', 'p-missing', 'No p= tag. Because a valid rua= is present, receivers treat this as p=none (RFC 7489 §6.6.3), i.e. monitoring only.');
    else add('high', 'p-missing', 'No p= tag and no valid rua=, so the record is invalid and receivers ignore DMARC for this domain.');
  } else if (order[1] !== undefined && order[1] !== 'p' && order[0] === 'v') add('low', 'p-order', 'RFC 7489 §6.3 puts p= directly after v=; some receivers are strict about that.');

  let pct = 100;
  if (tags.pct !== undefined) {
    if (/^\d+$/.test(tags.pct) && Number(tags.pct) <= 100) pct = Number(tags.pct);
    else add('medium', 'pct-invalid', `pct= is "${tags.pct}"; it must be an integer from 0 to 100 (default 100).`);
  }
  const mode = (name: 'adkim' | 'aspf'): 'r' | 's' => {
    const v = tags[name]?.toLowerCase();
    if (v === undefined) return 'r';
    if (v === 'r' || v === 's') return v;
    add('medium', `${name}-invalid`, `${name}= is "${tags[name]}"; it must be r (relaxed) or s (strict).`);
    return 'r';
  };
  const adkim = mode('adkim');
  const aspf = mode('aspf');
  if (tags.fo !== undefined && !tags.fo.split(':').every((x) => ['0', '1', 'd', 's'].includes(x.trim().toLowerCase()))) add('low', 'fo-invalid', `fo= is "${tags.fo}"; allowed values are 0, 1, d and s separated by colons.`);
  if (tags.ri !== undefined && !/^\d+$/.test(tags.ri)) add('low', 'ri-invalid', `ri= is "${tags.ri}"; it must be a number of seconds.`);
  const unknown = Object.keys(tags).filter((k) => !['v', 'p', 'sp', 'pct', 'adkim', 'aspf', 'rua', 'ruf', 'fo', 'ri', 'rf'].includes(k));
  if (unknown.length) add('info', 'unknown-tags', `Unknown tag(s) ignored by receivers: ${unknown.join(', ')}.`);

  if (policy === 'none') add('medium', 'monitor-only', 'p=none is monitoring only: receivers are not asked to quarantine or reject spoofed mail. Fine while collecting reports, not a protection.');
  else if (policy) add('info', 'enforcing', `p=${policy}: receivers are asked to ${policy === 'reject' ? 'reject' : 'quarantine'} mail that fails DMARC.`);
  const strength = (p?: string) => (p === 'reject' ? 2 : p === 'quarantine' ? 1 : 0);
  if (policy && subdomainPolicy && strength(subdomainPolicy) < strength(policy)) add('medium', 'weak-subdomain-policy', `sp=${subdomainPolicy} is weaker than p=${policy}, so spoofing a non-existent subdomain is easier than spoofing the domain.`);
  if (policy && policy !== 'none' && pct < 100) add('low', 'partial', `pct=${pct}: only ${pct}% of failing messages get the policy; the rest are treated as one level weaker.`);
  if (rua.length === 0 && tags.rua === undefined) add('low', 'no-rua', 'No rua= address: nobody receives aggregate reports, so failures go unnoticed.');
  if (ruf.length) add('info', 'ruf', 'ruf= requests failure (forensic) reports, which can include message content. Few receivers send them, for privacy reasons.');

  const aligned = (m: 'r' | 's') => (m === 's' ? 'exactly the same domain' : 'the same registrable domain (subdomains allowed)');
  const action = !policy ? 'no valid policy' : policy === 'none' ? 'take no action (monitor)' : policy === 'quarantine' ? 'quarantine (spam folder)' : 'reject';
  const summary = `Receivers are asked to ${action} mail that fails DMARC${policy && policy !== 'none' ? ` (applied to ${pct}% of failures)` : ''}. A message passes if SPF or DKIM passes AND the authenticated domain is ${aligned(adkim === aspf ? adkim : 'r')}${adkim !== aspf ? ` (DKIM alignment: ${adkim === 's' ? 'strict' : 'relaxed'}, SPF alignment: ${aspf === 's' ? 'strict' : 'relaxed'})` : ''} as the From domain. Subdomains ${subdomainPolicy ? `follow sp=${subdomainPolicy}` : 'inherit the main policy'}. ${rua.length ? `Aggregate reports go to ${rua.join(', ')}.` : 'No aggregate reports are requested.'}`;

  return { ok: true, record, tags, policy, subdomainPolicy, pct, adkim, aspf, rua, ruf, summary, findings };
}
