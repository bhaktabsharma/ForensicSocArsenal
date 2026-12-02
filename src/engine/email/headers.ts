/**
 * Whole-message header analysis: summary fields, Received chain, candidate sender IPs, authentication claims and
 * consistency findings. Findings are leads for the analyst; each one states what was seen and why it can matter,
 * and several (mailing lists, ESPs) have innocent explanations that the message says so.
 */
import { classifyIPv4, classifyIPv6, formatIPv4, formatIPv6, parseIPv4, parseIPv6 } from '../net';
import { analyzeAuthentication, type AuthSummary } from './auth';
import { analyzeDomain, domainsAligned } from './domain';
import { analyzeReceived, type ReceivedAnalysis } from './received';
import { decodeMimeWords, getAll, getFirst, normDomain, parseAddressList, parseHeaderBlock, parseRfc2822Date, type HeaderField, type Mailbox, type ParsedDate } from './text';

export type Severity = 'high' | 'medium' | 'low' | 'info';
export interface HeaderFinding {
  severity: Severity;
  code: string;
  message: string;
}

export interface SenderIp {
  ip: string;
  version: 4 | 6;
  scope: string;
  isPublic: boolean;
  /** Which header claimed it. */
  source: string;
  /** Index into `received.chronological` when the address came from a Received header. */
  hop?: number;
}

export interface HeaderSummary {
  from: Mailbox[];
  sender: Mailbox[];
  replyTo: Mailbox[];
  returnPath: Mailbox[];
  to: Mailbox[];
  cc: Mailbox[];
  subject: string;
  subjectRaw: string;
  dateText: string;
  date: ParsedDate | null;
  messageId: string;
  mimeVersion: string;
  contentType: string;
  mailer: string;
}

export interface HeaderAnalysis {
  fields: HeaderField[];
  warnings: string[];
  bodyStart: number;
  summary: HeaderSummary;
  received: ReceivedAnalysis;
  ips: SenderIp[];
  /** First public address claimed by the oldest Received hop that has one. Claimed, not proven. */
  oldestPublicIp: SenderIp | null;
  auth: AuthSummary;
  findings: HeaderFinding[];
}

const SINGLETON = ['from', 'sender', 'reply-to', 'to', 'cc', 'bcc', 'subject', 'date', 'message-id', 'in-reply-to', 'references'];
const BIDI = /[‪-‮⁦-⁩‎‏]/;

function ipRecord(raw: string, source: string, hop?: number): SenderIp | null {
  const t = raw.trim().replace(/^\[|\]$/g, '').replace(/^IPv6:/i, '');
  const v4 = parseIPv4(t);
  if (v4 !== null) {
    const c = classifyIPv4(v4);
    return { ip: formatIPv4(v4), version: 4, scope: c.scope, isPublic: c.isPublic, source, hop };
  }
  const v6 = parseIPv6(t);
  if (v6) {
    const c = classifyIPv6(v6.value);
    return { ip: formatIPv6(v6.value), version: 6, scope: c.scope, isPublic: c.isPublic, source, hop };
  }
  return null;
}

export function analyzeHeaders(text: string, opts: { nowSec?: number; longDelaySeconds?: number } = {}): HeaderAnalysis {
  const block = parseHeaderBlock(text);
  const fields = block.fields;
  const findings: HeaderFinding[] = [];
  const add = (severity: Severity, code: string, message: string) => findings.push({ severity, code, message });
  const val = (n: string) => getFirst(fields, n)?.value ?? '';
  const boxes = (n: string) => getAll(fields, n).flatMap((f) => parseAddressList(f.value));

  const subjectRaw = val('subject');
  const subjectDecoded = decodeMimeWords(subjectRaw);
  const dateText = val('date');
  const date = dateText ? parseRfc2822Date(dateText) : null;
  const summary: HeaderSummary = {
    from: boxes('from'), sender: boxes('sender'), replyTo: boxes('reply-to'), returnPath: boxes('return-path'), to: boxes('to'), cc: boxes('cc'),
    subject: subjectDecoded.text, subjectRaw, dateText, date, messageId: val('message-id'), mimeVersion: val('mime-version'), contentType: val('content-type'),
    mailer: val('x-mailer') || val('user-agent'),
  };

  const received = analyzeReceived(fields, opts.longDelaySeconds);

  // Candidate IPs, oldest hop first
  const ips: SenderIp[] = [];
  const seen = new Set<string>();
  const push = (r: SenderIp | null) => {
    if (r && !seen.has(`${r.ip}|${r.source}`)) {
      seen.add(`${r.ip}|${r.source}`);
      ips.push(r);
    }
  };
  received.chronological.forEach((h, i) => {
    const label = `Received #${h.index + 1}${h.index === 0 ? ' (newest)' : h.index === received.hops.length - 1 ? ' (oldest)' : ''}`;
    for (const x of h.ips) if (x.where === 'from') push({ ip: x.ip, version: x.version, scope: x.scope, isPublic: x.isPublic, source: `${label}, from`, hop: i });
  });
  for (const h of ['x-originating-ip', 'x-sender-ip']) for (const f of getAll(fields, h)) push(ipRecord(f.value, f.name));
  for (const f of getAll(fields, 'received-spf')) {
    const m = /client-ip\s*=\s*([^\s;]+)/i.exec(f.value);
    if (m) push(ipRecord(m[1], 'Received-SPF client-ip'));
  }
  const oldestPublicIp = ips.find((x) => x.hop !== undefined && x.isPublic) ?? null;

  // Structure
  for (const w of block.warnings) add('low', 'parse-warning', w);
  if (fields.length === 0) add('high', 'no-headers', 'No header fields were found in the input.');
  for (const name of SINGLETON) {
    const n = getAll(fields, name).length;
    if (n > 1) add(name === 'from' ? 'high' : 'medium', `duplicate-${name}`, `${n} "${name}" headers. RFC 5322 §3.6 allows at most one, and receivers disagree about which to show. Duplicate From/Sender headers are a known spoofing trick.`);
  }
  if (fields.length > 0) {
    if (summary.from.length === 0) add('high', 'no-from', 'No usable From header.');
    if (!dateText) add('medium', 'no-date', 'No Date header.');
    if (!summary.messageId) add('low', 'no-message-id', 'No Message-ID header. Mail from normal servers and clients almost always has one.');
  }
  if (date && !date.ok) add('low', 'bad-date', `The Date header cannot be parsed: ${date.reason}`);
  if (date?.ok && date.weekdayMismatch) add('low', 'weekday-mismatch', 'The weekday in the Date header does not match the calendar date, which suggests a hand-edited or generated header.');

  // Sender identity
  const from = summary.from[0];
  const fromDomain = from ? normDomain(from.domain) : '';
  if (from) {
    const emb = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.exec(from.display)?.[0];
    if (emb && emb.toLowerCase() !== from.address.toLowerCase()) add('high', 'display-name-spoof', `The display name contains an email address (${emb}) that is different from the real sender address (${from.address}). Mail clients often show only the display name.`);
    if (BIDI.test(from.display) || BIDI.test(subjectRaw) || BIDI.test(subjectDecoded.text)) add('high', 'bidi-control', 'Right-to-left or other bidirectional control characters appear in the display name or subject. They can make text display in a different order than it is stored.');
    if (from.domain) {
      const d = analyzeDomain(from.domain);
      for (const f of d.findings) if (f.severity === 'high' || f.severity === 'medium') add(f.severity, `from-domain:${f.code}`, `From domain ${from.domain}: ${f.message}`);
    }
    if (!from.domain) add('medium', 'from-no-domain', `The From address "${from.address}" has no domain part.`);
  }
  const rp = summary.replyTo[0];
  if (rp && from && rp.domain && fromDomain && !domainsAligned(rp.domain, fromDomain)) add('medium', 'reply-to-mismatch', `Replies go to ${rp.address}, a different domain from the sender (${fromDomain}). This is a business-email-compromise pattern, but mailing lists and ticketing systems do it legitimately.`);
  const ret = summary.returnPath[0];
  if (ret && ret.domain && fromDomain && !domainsAligned(ret.domain, fromDomain)) add('low', 'return-path-mismatch', `The envelope sender (Return-Path ${ret.address}) is in a different domain from the From address (${fromDomain}). Normal for newsletters and bulk senders; for other mail it can indicate spoofing.`);
  const snd = summary.sender[0];
  if (snd && from && snd.address.toLowerCase() !== from.address.toLowerCase()) add('info', 'sender-differs', `A Sender header (${snd.address}) differs from From (${from.address}); that happens when someone sends on behalf of another.`);
  const mid = /@([^>\s]+)/.exec(summary.messageId)?.[1];
  if (mid && fromDomain && !domainsAligned(mid, fromDomain)) add('info', 'msgid-domain', `The Message-ID domain (${mid}) differs from the From domain (${fromDomain}); common for hosted mail and bulk senders.`);
  for (const i of [...decodeMimeWords(from?.raw ?? '').issues, ...subjectDecoded.issues]) add('low', 'encoded-word', i);
  if (getFirst(fields, 'x-php-originating-script') || getFirst(fields, 'x-php-script')) add('low', 'php-mailer', 'An X-PHP-Originating-Script or X-PHP-Script header shows the message was sent by a PHP script on a web server (contact forms do this; so do compromised sites sending phishing).');

  // Received chain
  if (received.hops.length === 0 && fields.length > 0) add('info', 'no-received', 'No Received headers. The headers may have been trimmed, or the message was never relayed.');
  if (received.hops.length > 20) add('low', 'many-hops', `${received.hops.length} Received headers, which is unusually many and can indicate a mail loop.`);
  for (const t of received.timings) {
    const a = received.chronological[t.from];
    const b = received.chronological[t.to];
    const na = a.index + 1;
    const nb = b.index + 1;
    if (t.flag === 'negative') add('medium', 'time-backwards', `Received #${nb} is stamped ${Math.abs(Math.round(t.deltaSeconds))} s EARLIER than Received #${na}, which it should be later than. Causes: clock skew between servers, or a forged hop.`);
    else if (t.flag === 'long') add('low', 'long-delay', `${Math.round(t.deltaSeconds / 60)} minutes between Received #${na} and #${nb}: queueing, greylisting or a deliberately delayed send.`);
  }
  for (const h of received.hops) if (h.date && !h.date.ok) add('low', 'hop-date', `Received #${h.index + 1}: ${h.date.reason}`);
  if (date?.ok) {
    const first = received.chronological.find((h) => h.date?.ok);
    if (first?.date?.ok) {
      const diff = (date.ms - first.date.ms) / 1000;
      if (diff > 3600) add('low', 'date-after-receipt', `The Date header is ${Math.round(diff / 60)} minutes later than the oldest dated Received hop. A message cannot be received before it is sent, so the sender's clock is ahead or the Date was set by hand.`);
      else if (diff < -7 * 86400) add('info', 'date-long-before', `The Date header is ${Math.round(-diff / 86400)} days earlier than the oldest dated Received hop: the message was queued or delayed, or the Date was set by hand.`);
    }
  }

  const auth = analyzeAuthentication(fields, fromDomain || undefined, opts.nowSec);
  for (const f of auth.findings) add(f.severity, f.code, f.message);

  return { fields, warnings: block.warnings, bodyStart: block.bodyStart, summary, received, ips, oldestPublicIp, auth, findings };
}
