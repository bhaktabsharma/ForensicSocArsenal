import { useState } from 'react';
import { Download, Save } from 'lucide-react';
import { ActionBar, Badge, Field, KV, Notice, Panel, type Tone } from '../../components/ui';
import type { Severity } from '../../db/schema';
import type { TypeValidation } from '../../engine/filetype';
import { downloadBlob, formatBytes, toHex } from '../../engine/bytes';
import { hashBytes } from '../../engine/hashing';
import { decodeMimeBase64, inspectAttachment, parseMime, type AttachmentReport, type MimePart } from '../../engine/email/mime';
import { useAnalysis } from '../../hooks/useAnalysis';
import type { ToolDef } from '../../registry/types';
import { RunStatus } from '../kit';
import { TextIn } from '../util/shared';
import { FindingList, saveIocs, useEmailInput } from './shared';

interface Item {
  part: MimePart;
  report: AttachmentReport;
  sha256: string;
  md5: string;
}

const MAX_ATTACHMENTS = 200;

const TONE: Record<TypeValidation['severity'], Tone> = { ok: 'ok', info: 'neutral', warning: 'warn', critical: 'danger' };
const AS_FINDING: Record<TypeValidation['severity'], Severity> = { ok: 'info', info: 'info', warning: 'medium', critical: 'high' };
const VERDICT_TEXT: Record<TypeValidation['verdict'], string> = { match: 'extension matches content', mismatch: 'extension does not match', unverifiable: 'cannot verify', 'no-extension': 'no extension', empty: 'empty' };

/** The saved copy always gets ".bin" appended, so that opening it by double-click cannot run it. */
function saveInert(data: Uint8Array, name: string) {
  const safe = (name || 'attachment').replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').slice(0, 150);
  downloadBlob(data as BlobPart, `${safe}.bin`);
}

export default function EmailAttachments({ tool }: { tool: ToolDef }) {
  return tool.params?.mode === 'base64' ? <Base64Decoder /> : <EmlAttachments />;
}

// ---------------------------------------------------------------------------

async function inspectPart(part: MimePart): Promise<Item> {
  const h = await hashBytes(part.data ?? new Uint8Array(0), ['md5', 'sha256']);
  return { part, report: inspectAttachment(part), sha256: h.sha256 ?? '', md5: h.md5 ?? '' };
}

function EmlAttachments() {
  const inp = useEmailInput({
    label: 'Email message (.eml source)',
    placeholder: 'Paste the full message source, including the MIME body and its attachments…',
    fileHint: 'A saved .eml / message source. Outlook .msg files (OLE format) are not supported.',
    rows: 10,
  });
  const a = useAnalysis<{ items: Item[]; skipped: number; issues: string[]; truncated: boolean; name: string }>();
  const run = () =>
    a.run(async (ctx) => {
      const { bytes, name } = await inp.bytes();
      const msg = parseMime(bytes);
      const list = msg.attachments.slice(0, MAX_ATTACHMENTS);
      const items: Item[] = [];
      for (let i = 0; i < list.length; i++) {
        if (ctx.signal.aborted) break;
        items.push(await inspectPart(list[i]));
        ctx.progress(i + 1, list.length);
      }
      return { items, skipped: msg.attachments.length - list.length, issues: msg.issues, truncated: msg.truncated, name };
    }, { input: inp.mode === 'file' ? 'file' : `${inp.text.length.toLocaleString()} characters` });
  const r = a.result;

  return (
    <div className="space-y-4">
      <Notice tone="danger" title="Attachments are never opened or run">
        They are decoded in memory and read as bytes only. Saving one writes a copy named <span className="mono">.bin</span> so a double-click cannot launch it; analyse it in an isolated environment.
      </Notice>
      <Panel title="Message">
        <div className="space-y-3">
          {inp.ui}
          <ActionBar onRun={run} runLabel="Inspect attachments" running={a.running} disabled={!inp.ready} onCancel={a.cancel} onReset={() => { a.reset(); inp.clear(); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (
        <>
          {(r.truncated || r.issues.length > 0) && (
            <Notice tone="warn" title="Parsing notes">
              <ul className="list-disc pl-4">{r.truncated && <li>The message hit a parser limit (too many parts or nesting too deep); some parts were not read.</li>}{r.issues.slice(0, 10).map((x, i) => <li key={i}>{x}</li>)}</ul>
            </Notice>
          )}
          {r.skipped > 0 && <Notice tone="warn">{r.skipped} more attachment{r.skipped === 1 ? '' : 's'} beyond the first {MAX_ATTACHMENTS} were not inspected.</Notice>}
          {r.items.length === 0 ? (
            <Panel title="Attachments (0)"><div className="text-[13px] text-muted">No attachments were found. Inline images and the message bodies are not counted as attachments; a message can still link to files hosted elsewhere.</div></Panel>
          ) : (
            <>
              <Panel
                title={`Attachments (${r.items.length})`}
                actions={<button className="btn btn-sm btn-primary" onClick={() => void saveIocs(r.items.flatMap((i) => [{ type: 'sha256' as const, value: i.sha256, confidence: 'medium' as const, notes: `Attachment "${i.report.filename}" (${formatBytes(i.report.size)}) from ${r.name}` }, { type: 'md5' as const, value: i.md5, confidence: 'low' as const, notes: `Attachment "${i.report.filename}" from ${r.name}` }]), `Email Attachment Inspector: ${r.name}`)}><Save size={13} /> Save {r.items.length * 2} hashes to IOC manager</button>}
              >
                <div className="overflow-auto">
                  <table className="w-full min-w-[720px] text-[13px]">
                    <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Part</th><th className="pr-3">File name</th><th className="pr-3">Size</th><th className="pr-3">Declared</th><th className="pr-3">Content says</th><th>Verdict</th></tr></thead>
                    <tbody>
                      {r.items.map((i) => (
                        <tr key={i.part.path} className="border-t border-line/50 align-top">
                          <td className="mono py-1 pr-3">{i.part.path}</td>
                          <td className="mono break-all pr-3">{i.report.filename}</td>
                          <td className="pr-3">{formatBytes(i.report.size)}</td>
                          <td className="mono pr-3 text-xs">{i.report.declaredType}</td>
                          <td className="pr-3">{i.report.detected ? i.report.detected.name : <span className="text-muted">no known signature</span>}</td>
                          <td><Badge tone={TONE[i.report.validation.severity]}>{VERDICT_TEXT[i.report.validation.verdict]}</Badge> {i.report.typeMismatch ? <Badge tone="warn">type mismatch</Badge> : null} {i.report.encryptedZip ? <Badge tone="warn">encrypted ZIP</Badge> : null}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
              {r.items.map((i) => <AttachmentCard key={i.part.path} i={i} />)}
            </>
          )}
        </>
      )}
    </div>
  );
}

function AttachmentCard({ i }: { i: Item }) {
  const rep = i.report;
  const findings = [
    { severity: AS_FINDING[rep.validation.severity], message: rep.validation.message },
    ...rep.nameFindings.map((f) => ({ severity: f.severity, message: f.detail })),
    ...rep.notes.map((n) => ({ severity: 'info' as const, message: n })),
  ].filter((f) => f.message);
  return (
    <Panel title={<span className="mono break-all">Part {i.part.path}: {rep.filename}</span>} actions={<button className="btn btn-sm" onClick={() => saveInert(i.part.data ?? new Uint8Array(0), rep.filename)}><Download size={13} /> Save as .bin</button>}>
      <div className="space-y-3">
        <KV rows={[
          ['SHA-256', <span key="s" className="mono break-all">{i.sha256}</span>],
          ['MD5', <span key="m" className="mono break-all">{i.md5}</span>],
          ['Size (decoded)', `${formatBytes(rep.size)} (${rep.size.toLocaleString()} bytes)`],
          ['Declared type', <span key="d" className="mono">{rep.declaredType}</span>],
          ['Content signature', rep.detected ? `${rep.detected.name} (${rep.detected.confidence} confidence, matched at offset ${rep.detected.offset})` : 'none matched'],
          ['Disposition', rep.disposition || 'not set'],
          ['Transfer encoding', i.part.transferEncoding || '7bit'],
        ]} />
        <FindingList findings={findings} empty="Nothing notable." />
        {i.part.issues.length > 0 && <div className="text-xs text-warn">Decoding notes: {i.part.issues.join(' ')}</div>}
        <p className="text-xs text-muted">Hashes are of the decoded bytes, which is what you would get by saving the file from a mail client. The type check compares the file name, the declared type and the first bytes; it does not scan for malware.</p>
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------------------

interface B64Out {
  item: Item;
  ignored: number;
  trailing: number;
  inputChars: number;
}

/** Accepts bare Base64, a data: URI, or a MIME part (headers, blank line, body). */
function cleanBase64Input(text: string): string {
  let t = text.trim();
  const data = /^data:[^,]*;base64,/i.exec(t);
  if (data) return t.slice(data[0].length);
  const head = t.slice(0, 2000);
  if (/^[A-Za-z][A-Za-z0-9-]*:\s*\S/.test(head) && /\r?\n\r?\n/.test(t)) t = t.slice(t.search(/\r?\n\r?\n/)).trim();
  return t;
}

function Base64Decoder() {
  const [text, setText] = useState('');
  const [name, setName] = useState('');
  const a = useAnalysis<B64Out>();
  const run = () =>
    a.run(async () => {
      const cleaned = cleanBase64Input(text);
      const { bytes, ignored } = decodeMimeBase64(cleaned);
      if (bytes.length === 0) throw new Error('Nothing decoded: the input contains no Base64 data.');
      const eq = cleaned.indexOf('=');
      const trailing = eq >= 0 ? cleaned.slice(eq).replace(/[=\s]/g, '').length : 0;
      const part: MimePart = {
        path: '1', depth: 0, headers: [], contentType: 'application/octet-stream', params: {}, charset: '', disposition: 'attachment',
        filename: name.trim(), contentId: '', transferEncoding: 'base64', kind: 'attachment', size: bytes.length, data: bytes, children: [], issues: [],
      };
      return { item: await inspectPart(part), ignored, trailing, inputChars: cleaned.length };
    }, { input: `${text.length.toLocaleString()} characters` });
  const r = a.result;

  return (
    <div className="space-y-4">
      <Notice tone="danger" title="Decoded in memory only">
        The decoded bytes are never executed or rendered. To keep a copy, use "Save as .bin" and open it only in an isolated environment.
      </Notice>
      <Panel title="Base64 data">
        <div className="space-y-3">
          <TextIn label="Base64 text, data: URI or a MIME part" value={text} onChange={setText} rows={9} placeholder={'UEsDBBQAAAAIA…\n\nor\n\nContent-Type: application/zip; name="invoice.zip"\nContent-Transfer-Encoding: base64\n\nUEsDBBQ…'} hint="Line breaks and spaces are ignored, as in email. If headers are included they are skipped." />
          <Field label="File name (optional)" hint="Used only for the extension check; a name hides nothing about the content.">
            <input className="input mono max-w-xs" value={name} onChange={(e) => setName(e.target.value)} placeholder="invoice.pdf" spellCheck={false} />
          </Field>
          <ActionBar onRun={run} runLabel="Decode and inspect" running={a.running} disabled={!text.trim()} onCancel={a.cancel} onReset={() => { a.reset(); setText(''); setName(''); }} />
          <RunStatus a={a} />
        </div>
      </Panel>
      {r && (
        <>
          {(r.ignored > 0 || r.trailing > 0) && (
            <Notice tone="warn" title="Input was not clean Base64">
              <ul className="list-disc pl-4">
                {r.ignored > 0 && <li>{r.ignored} character{r.ignored === 1 ? '' : 's'} outside the Base64 alphabet were skipped (as mail clients do), so the result may differ from what a strict decoder gives.</li>}
                {r.trailing > 0 && <li>{r.trailing} Base64 character{r.trailing === 1 ? '' : 's'} follow the first "=" padding and were not decoded. This happens when several encoded blocks are pasted together; decode them separately.</li>}
              </ul>
            </Notice>
          )}
          <AttachmentCard i={r.item} />
          <Panel title="First bytes">
            <pre className="mono max-h-48 overflow-auto whitespace-pre-wrap break-all text-xs">{hexPreview(r.item.part.data ?? new Uint8Array(0))}</pre>
          </Panel>
        </>
      )}
    </div>
  );
}

function hexPreview(b: Uint8Array): string {
  const lines: string[] = [];
  for (let o = 0; o < Math.min(b.length, 128); o += 16) {
    const row = b.subarray(o, Math.min(o + 16, b.length));
    const ascii = Array.from(row, (c) => (c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : '.')).join('');
    lines.push(`${o.toString(16).padStart(8, '0')}  ${toHex(row, ' ').padEnd(47, ' ')}  ${ascii}`);
  }
  return lines.join('\n');
}
