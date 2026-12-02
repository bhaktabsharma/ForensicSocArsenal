/**
 * Indicator extraction for a whole email: header IPs, sender identities, URLs in the text and HTML bodies (including
 * the destinations hidden inside security-gateway wrappers) and attachment hashes. Every indicator records where it
 * came from. Sender domains are deliberately low confidence: the From domain is often the VICTIM brand being spoofed.
 */
import { hashBytes } from '../hashing';
import { extractIocs, type IocConfidence, type IocType } from '../ioc';
import { analyzeHeaders, type HeaderAnalysis } from './headers';
import { inspectHtml } from './htmlmail';
import { parseMime, type MimePart, type ParsedMessage } from './mime';
import { analyzeUrl, finalDestination } from './urls';

export interface EmailIoc {
  type: IocType;
  value: string;
  /** Where it was found, e.g. "header: Received #3", "body: text/html link", "attachment: invoice.pdf". */
  source: string;
  confidence: IocConfidence;
  note?: string;
}

export interface EmailIocResult {
  iocs: EmailIoc[];
  message: ParsedMessage;
  headers: HeaderAnalysis;
  /** Attachments whose hashes were computed, in order. */
  attachments: { part: MimePart; sha256: string; md5: string }[];
}

const keyOf = (type: IocType, value: string) => `${type}|${['md5', 'sha1', 'sha256', 'domain', 'email', 'ipv6'].includes(type) ? value.toLowerCase() : value}`;

export async function extractEmailIocs(bytes: Uint8Array, opts: { includePrivateIps?: boolean } = {}): Promise<EmailIocResult> {
  const message = parseMime(bytes);
  const headerText = message.headers.map((h) => h.raw.includes('\n') ? `${h.name}: ${h.raw}` : `${h.name}: ${h.value}`).join('\n');
  const headers = analyzeHeaders(headerText);
  const iocs: EmailIoc[] = [];
  const seen = new Set<string>();
  const add = (type: IocType, value: string, source: string, confidence: IocConfidence, note?: string) => {
    const k = keyOf(type, value);
    if (!value || seen.has(k)) return;
    seen.add(k);
    iocs.push({ type, value, source, confidence, note });
  };

  for (const ip of headers.ips) {
    if (!ip.isPublic && !opts.includePrivateIps) continue;
    add(ip.version === 4 ? 'ipv4' : 'ipv6', ip.ip, `header: ${ip.source}`, ip.source.startsWith('Received') ? 'medium' : 'low', ip.source.startsWith('Received') ? 'Claimed by a Received header; only hops added by servers you trust are reliable.' : 'Claimed by a header the sender may control.');
  }
  const s = headers.summary;
  const spoofNote = 'The sender can choose this value. A spoofed From often names the victim brand, so confirm with authentication results before blocking.';
  for (const [label, list] of [['From', s.from], ['Reply-To', s.replyTo], ['Return-Path', s.returnPath], ['Sender', s.sender]] as const) {
    for (const m of list) {
      if (!m.address.includes('@')) continue;
      add('email', m.address, `header: ${label}`, label === 'Reply-To' ? 'medium' : 'low', spoofNote);
      if (m.domain && /\./.test(m.domain)) add('domain', m.domain, `header: ${label} domain`, 'low', spoofNote);
    }
  }

  const urlSources: { url: string; source: string }[] = [];
  if (message.text) for (const m of extractIocs(message.text, { types: ['url'], refang: true, includeLowConfidence: false })) urlSources.push({ url: m.value, source: 'body: text/plain' });
  if (message.html) {
    const report = inspectHtml(message.html, { maxAnalyzedLinks: 0 });
    for (const l of report.links) if (/^https?:/i.test(l.href)) urlSources.push({ url: l.href, source: 'body: text/html link' });
    for (const m of report.metaRefresh) if (m.url) urlSources.push({ url: m.url, source: 'body: meta refresh' });
    for (const f of report.forms) if (f.action) urlSources.push({ url: f.action, source: 'body: form action' });
  }
  for (const { url, source } of urlSources) {
    const a = analyzeUrl(url);
    if (!a.ok || !/^https?:$/.test(a.scheme)) continue;
    const wrapper = a.embedded?.benignHost === true;
    add('url', a.refanged.replace(/^(?!https?:\/\/)/i, 'http://'), source, wrapper ? 'low' : 'medium', wrapper ? `${a.embedded?.via.replace(/ \(.*$/, '')} wrapper: its host is a legitimate service, so only the destination inside it is an indicator.` : undefined);
    const dest = finalDestination(a);
    if (dest !== a && dest.ok && /^https?:$/.test(dest.scheme)) add('url', dest.normalized, `${source} (inside ${a.embedded?.via ?? 'wrapper'})`, 'high', 'The real destination hidden inside a link wrapper.');
    for (const x of [a, dest]) {
      if (x === a && wrapper && dest !== a) continue;
      if (x.hostKind === 'domain') add('domain', x.host, `${source} host`, 'medium');
      else if (x.hostKind === 'ipv4' || x.hostKind === 'ip-obfuscated') add('ipv4', x.host, `${source} host`, 'high', x.hostKind === 'ip-obfuscated' ? 'Written in an obfuscated form in the link.' : undefined);
    }
  }

  const attachments: EmailIocResult['attachments'] = [];
  for (const part of message.attachments) {
    if (!part.data || part.kind === 'message') continue;
    const h = await hashBytes(part.data, ['md5', 'sha256']);
    attachments.push({ part, sha256: h.sha256 ?? '', md5: h.md5 ?? '' });
    const src = `attachment: ${part.filename || part.path}`;
    if (h.sha256) add('sha256', h.sha256, src, 'high');
    if (h.md5) add('md5', h.md5, src, 'medium', 'MD5 is collision-prone; prefer the SHA-256.');
    if (part.filename) add('filepath', part.filename, `${src} (file name)`, 'low');
  }
  return { iocs, message, headers, attachments };
}
