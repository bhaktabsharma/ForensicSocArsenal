import { FileDropzone } from '../../components/FileDropzone';
import { ActionBar, Badge, CopyButton, KV, Mono, Notice, Panel } from '../../components/ui';
import { useAnalysis } from '../../hooks/useAnalysis';
import { readSlice } from '../../engine/bytes';
import { detectMime, inspectFilename, type MimeDetection, type NameFinding } from '../../engine/filetype';
import type { HashResult } from '../../engine/hashing';
import { SIGNATURE_HEADER_BYTES } from '../../engine/signatures';
import { addTimelineEvents } from '../../db/repo';
import { formatBytes } from '../../lib/format';
import { notify } from '../../lib/notify';
import { getPrefs } from '../../lib/prefs';
import { runTask } from '../../workers/client';
import { RunStatus, useSingleFile } from '../kit';

interface Meta { name: string; size: number; modified: number; declared: string; hashes: HashResult; mime: MimeDetection; findings: NameFinding[] }

export default function FileMetadata() {
  const { api, file } = useSingleFile();
  const a = useAnalysis<Meta>();
  const run = () => a.run(async ({ signal, progress }) => {
    const f = file!;
    const [hashes, header] = await Promise.all([runTask('hash', { blob: f, algos: ['md5', 'sha1', 'sha256'] }, { signal, onProgress: progress }), readSlice(f, 0, SIGNATURE_HEADER_BYTES)]);
    return { name: f.name, size: f.size, modified: f.lastModified, declared: f.type, hashes, mime: detectMime(f.name, header, f.type), findings: inspectFilename(f.name) };
  }, { input: file!.name });
  const r = a.result;
  return (
    <div className="space-y-4">
      <Panel title="File"><div className="space-y-3">
        <FileDropzone api={api} hint="Any file" />
        <ActionBar onRun={run} runLabel="Extract metadata" running={a.running} disabled={!file} onCancel={a.cancel} onReset={() => { a.reset(); api.clear(); }} />
        <RunStatus a={a} />
      </div></Panel>
      {r && (
        <Panel title="Metadata" actions={<>
          <CopyButton text={() => JSON.stringify(r, null, 2)} label="Copy JSON" />
          <button className="btn btn-sm" onClick={async () => { await addTimelineEvents([{ caseId: getPrefs().currentCaseId, timestamp: r.modified, originalTimestamp: String(r.modified), timezone: 'UTC', source: 'file-metadata', category: 'file-modified', summary: `${r.name} last modified (browser-reported)`, details: `sha256 ${r.hashes.sha256}` }]); notify('success', 'Added to timeline', 'Last-modified time recorded as a timeline event.'); }}>Add modified time to timeline</button>
        </>}>
          <div className="space-y-3">
            <KV rows={[
              ['Name', r.name], ['Size', `${formatBytes(r.size)} (${r.size.toLocaleString()} bytes)`], ['Last modified (UTC)', <Mono key="m">{new Date(r.modified).toISOString()}</Mono>],
              ['Browser-declared type', r.declared || '(none)'], ['Detected format', r.mime.signature?.name ?? (r.mime.text.isText ? `Text (${r.mime.text.encoding})` : r.size === 0 ? 'Empty file' : 'Unknown binary')],
              ['Content MIME', r.mime.contentMime ?? '—'], ['Text/binary', r.mime.text.isText ? `Text, ${r.mime.text.encoding}` : 'Binary (or not recognisable text)'],
              ['MD5', <Mono key="1">{r.hashes.md5}</Mono>], ['SHA-1', <Mono key="2">{r.hashes.sha1}</Mono>], ['SHA-256', <Mono key="3">{r.hashes.sha256}</Mono>],
            ]} />
            {r.findings.length > 0 && <Notice tone="warn" title="File name findings">{r.findings.map((f) => <div key={f.rule}><Badge tone={f.severity === 'critical' || f.severity === 'high' ? 'danger' : 'warn'}>{f.severity}</Badge> {f.detail}</div>)}</Notice>}
            <p className="text-xs text-muted">Only the last-modified time is exposed by browsers; creation and access times and the full path are not available to web pages.</p>
          </div>
        </Panel>
      )}
    </div>
  );
}
