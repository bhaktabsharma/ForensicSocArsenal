import { useEffect, useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, Search } from 'lucide-react';
import { FileDropzone } from '../../components/FileDropzone';
import { CopyButton, ErrorBanner, Notice, Panel } from '../../components/ui';
import { readSlice } from '../../engine/bytes';
import { buildHexRows, formatHexdump, parseSearchQuery, type SearchMode, type SearchResult } from '../../engine/hexdump';
import { useAnalysis } from '../../hooks/useAnalysis';
import { errorMessage } from '../../lib/format';
import { runTask } from '../../workers/client';
import { hex, hexByte, RunStatus, Segmented, useSingleFile } from '../kit';

const COLS = 16;
const ROWS = 32;
const PAGE = COLS * ROWS;

/** Accepts decimal, 0x… hex, or a trailing "h" hex. Returns null when the text is not an offset. */
function parseOffset(text: string): number | null {
  const t = text.trim().replace(/_/g, '');
  if (/^0x[0-9a-f]+$/i.test(t)) return parseInt(t, 16);
  if (/^[0-9a-f]+h$/i.test(t)) return parseInt(t.slice(0, -1), 16);
  if (/^\d+$/.test(t)) return Number(t);
  return null;
}

type Found = SearchResult & { needleLen: number };

export default function HexViewer() {
  const { api, file } = useSingleFile();
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<Uint8Array | null>(null);
  const [readError, setReadError] = useState<string | null>(null);
  const [jump, setJump] = useState('');
  const [jumpError, setJumpError] = useState<string | null>(null);
  const [mode, setMode] = useState<SearchMode>('hex');
  const [query, setQuery] = useState('');
  const [searchError, setSearchError] = useState<string | null>(null);
  const [sel, setSel] = useState(0);
  const search = useAnalysis<Found>();

  useEffect(() => {
    setOffset(0);
    setSel(0);
    setJump('');
    search.reset();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [file]);

  useEffect(() => {
    if (!file) {
      setPage(null);
      return;
    }
    let alive = true;
    setReadError(null);
    readSlice(file, offset, offset + PAGE).then((b) => alive && setPage(b)).catch((e) => alive && setReadError(errorMessage(e)));
    return () => {
      alive = false;
    };
  }, [file, offset]);

  const size = file?.size ?? 0;
  const lastPage = Math.max(0, Math.floor((size - 1) / PAGE) * PAGE);
  const rows = useMemo(() => (page ? buildHexRows(page, offset, COLS) : []), [page, offset]);
  const found = search.result;
  const hitsHere = useMemo(() => (found ? found.offsets.filter((o) => o + found.needleLen > offset && o < offset + PAGE) : []), [found, offset]);
  const inHit = (abs: number) => !!found && hitsHere.some((h) => abs >= h && abs < h + found.needleLen);

  const go = (o: number) => setOffset(Math.max(0, Math.min(Math.floor(o / COLS) * COLS, Math.floor(Math.max(0, size - 1) / COLS) * COLS)));
  const doJump = () => {
    const o = parseOffset(jump);
    if (o === null) return setJumpError('Enter a decimal offset, 0x… hex, or hex with an "h" suffix.');
    if (o >= size) return setJumpError(`Offset ${o.toLocaleString()} is past the end of the file (${size.toLocaleString()} bytes).`);
    setJumpError(null);
    go(o);
  };
  const doSearch = () => {
    setSearchError(null);
    let needle: Uint8Array;
    try {
      needle = parseSearchQuery(query, mode);
    } catch (e) {
      return setSearchError(errorMessage(e));
    }
    setSel(0);
    void search.run(async ({ signal }) => ({ ...(await runTask('search', { blob: file!, needle, maxHits: 1000 }, { signal })), needleLen: needle.length }), { input: `${mode}: ${query}` });
  };
  const hitTo = (i: number) => {
    if (!found) return;
    const n = (i + found.offsets.length) % found.offsets.length;
    setSel(n);
    go(found.offsets[n] - COLS * 4);
  };

  return (
    <div className="space-y-4">
      <Panel title="File">
        <FileDropzone api={api} hint="Any file; only the visible 512-byte window is read" />
      </Panel>
      {file && file.size === 0 && <Notice tone="warn" title="Empty file">There are no bytes to show.</Notice>}
      {file && file.size > 0 && (
        <>
          <Panel title="Navigate and search">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <button className="btn btn-sm" onClick={() => go(offset - PAGE)} disabled={offset === 0} aria-label="Previous page"><ChevronLeft size={14} /> Prev</button>
                <button className="btn btn-sm" onClick={() => go(offset + PAGE)} disabled={offset >= lastPage} aria-label="Next page">Next <ChevronRight size={14} /></button>
                <input className="input mono !w-40" value={jump} onChange={(e) => setJump(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && doJump()} placeholder="Offset (0x1F40)" aria-label="Jump to offset" />
                <button className="btn btn-sm" onClick={doJump}>Go</button>
                <span className="text-xs text-muted">Showing 0x{hex(offset)} to 0x{hex(Math.min(offset + PAGE, size) - 1)} of {size.toLocaleString()} bytes</span>
              </div>
              {jumpError && <ErrorBanner message={jumpError} />}
              <div className="flex flex-wrap items-center gap-2">
                <Segmented label="Search type" value={mode} onChange={setMode} options={[{ id: 'hex', label: 'Hex' }, { id: 'ascii', label: 'ASCII' }, { id: 'utf16le', label: 'UTF-16LE' }]} />
                <input className="input mono min-w-48 flex-1" value={query} onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && doSearch()} placeholder={mode === 'hex' ? '4D 5A 90 00' : 'text to find (case-sensitive)'} aria-label="Search pattern" />
                <button className="btn btn-primary" onClick={doSearch} disabled={search.running || !query}><Search size={14} /> Search file</button>
                {search.running && <button className="btn" onClick={search.cancel}>Cancel</button>}
              </div>
              {searchError && <ErrorBanner message={searchError} />}
              <RunStatus a={search} />
              {found && (
                <div className="flex flex-wrap items-center gap-2 text-[13px]">
                  {found.offsets.length === 0 ? <span className="text-muted">No matches.</span> : (
                    <>
                      <span>Match {sel + 1} of {found.offsets.length.toLocaleString()}{found.truncated ? '+ (first 1,000 shown)' : ''} at 0x{found.offsets[sel].toString(16)}</span>
                      <button className="btn btn-sm" onClick={() => hitTo(sel - 1)}>Previous</button>
                      <button className="btn btn-sm" onClick={() => hitTo(sel + 1)}>Next</button>
                    </>
                  )}
                </div>
              )}
            </div>
          </Panel>
          <Panel title="Bytes" actions={page ? <CopyButton text={() => formatHexdump(page, offset, COLS)} label="Copy as hexdump" /> : undefined}>
            {readError && <ErrorBanner message={readError} />}
            <div className="overflow-x-auto">
              <pre className="mono leading-6" aria-label="Hex window">
                {rows.map((row) => (
                  <div key={row.offset}>
                    <span className="text-muted">{hex(row.offset)}  </span>
                    {row.bytes.map((b, i) => (
                      <span key={i} className={inHit(row.offset + i) ? 'rounded-sm bg-warn-soft text-warn-fg' : ''}>{hexByte(b)}{i === 7 ? '  ' : ' '}</span>
                    ))}
                    {' '.repeat((COLS - row.bytes.length) * 3 + (row.bytes.length <= 8 ? 1 : 0))}
                    <span className="text-muted"> |{row.ascii}|</span>
                  </div>
                ))}
              </pre>
            </div>
            <p className="mt-2 text-xs text-muted">Read-only view. Highlighted bytes are search matches.</p>
          </Panel>
        </>
      )}
    </div>
  );
}
