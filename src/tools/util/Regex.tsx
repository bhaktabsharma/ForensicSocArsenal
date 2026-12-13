import { useEffect, useMemo, useRef, useState } from 'react';
import { Download, Play, Square } from 'lucide-react';
import { Badge, ErrorBanner, KV, Notice, Panel, Stat } from '../../components/ui';
import { assessRegex, ALLOWED_FLAGS, MAX_REGEX_MATCHES, MAX_REGEX_TEXT_CHARS, MAX_REPLACED_CHARS, REGEX_PRESETS, type RegexRun } from '../../engine/regex';
import { inputSizeError } from '../../engine/util/textpos';
import { downloadCsv, fileStamp } from '../../lib/export';
import { errorMessage } from '../../lib/format';
import { runTask } from '../../workers/client';
import { OutBox, TextIn, useDebounced } from './shared';

const FLAG_HELP: Record<string, string> = { i: 'ignore case', m: '^ and $ match at each line', s: '. also matches newline', u: 'Unicode mode', v: 'Unicode sets mode (cannot combine with u)' };
const SHOW_CHARS = 100_000;
const SHOW_MARKS = 2_000;
const SHOW_ROWS = 500;

export default function RegexTester() {
  const [pattern, setPattern] = useState('');
  const [flags, setFlags] = useState<string[]>([]);
  const [text, setText] = useState('');
  const [replacement, setReplacement] = useState('');
  const [useReplace, setUseReplace] = useState(false);
  const [timeoutMs, setTimeoutMs] = useState(2000);
  const [running, setRunning] = useState(false);
  const [run, setRun] = useState<{ result: RegexRun; pattern: string; text: string } | null>(null);
  const [fail, setFail] = useState<{ kind: 'timeout' | 'other'; message: string } | null>(null);
  const ctl = useRef<AbortController | null>(null);
  const settled = useDebounced(pattern);
  const warnings = useMemo(() => assessRegex(settled), [settled]);
  useEffect(() => () => ctl.current?.abort(), []);

  const tooBig = inputSizeError(text.length, 'Test text');

  const go = async () => {
    if (running || pattern === '') return;
    ctl.current?.abort();
    const c = new AbortController();
    ctl.current = c;
    setRunning(true);
    setFail(null);
    const started = { pattern, text };
    try {
      const result = await runTask('regex', { pattern, flags: flags.join(''), text, replacement: useReplace ? replacement : undefined }, { signal: c.signal, timeoutMs, requireWorker: true });
      setRun({ result, ...started });
    } catch (e) {
      if ((e as Error).name === 'AbortError') setFail({ kind: 'other', message: 'Stopped.' });
      else setFail({ kind: (e as Error).name === 'TimeoutError' ? 'timeout' : 'other', message: errorMessage(e) });
    } finally {
      if (ctl.current === c) setRunning(false);
    }
  };
  const stop = () => ctl.current?.abort();

  const r = run?.result;
  const segments = useMemo(() => {
    if (!run || !r?.ok) return null;
    const src = run.text.slice(0, SHOW_CHARS);
    const out: { text: string; hit: boolean; n?: number }[] = [];
    let pos = 0;
    let n = 0;
    for (const m of r.matches) {
      if (m.end === m.index) continue;
      if (m.index >= src.length || n >= SHOW_MARKS) break;
      n++;
      if (m.index > pos) out.push({ text: src.slice(pos, m.index), hit: false });
      out.push({ text: src.slice(m.index, Math.min(m.end, src.length)), hit: true, n });
      pos = Math.min(m.end, src.length);
    }
    if (pos < src.length) out.push({ text: src.slice(pos), hit: false });
    return { out, marked: n, cut: run.text.length > SHOW_CHARS };
  }, [run, r]);

  const csv = () => r && downloadCsv(['n', 'index', 'length', 'match', ...Array.from({ length: r.groupCount }, (_, i) => `group_${i + 1}`)], r.matches.map((m, i) => [i + 1, m.index, m.end - m.index, m.text, ...Array.from({ length: r.groupCount }, (_, k) => m.groups[k] ?? '')]), `regex-matches-${fileStamp()}.csv`);

  return (
    <div className="space-y-4">
      <Notice tone="accent" title="How patterns are run">
        This uses your browser's JavaScript (ECMAScript) regular-expression engine, which differs from PCRE, Python and .NET (for example in lookbehind, named-group syntax and Unicode classes). Every run happens in a background worker that is ended after the time limit, so a pattern that backtracks without end cannot freeze this page. Nothing is sent anywhere.
      </Notice>

      <Panel title="Pattern">
        <div className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <label className="block min-w-[260px] flex-1 text-[13px]">
              <span className="label">Pattern</span>
              <input className="input mono mt-1" value={pattern} spellCheck={false} autoCapitalize="off" autoCorrect="off" onChange={(e) => setPattern(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && void go()} placeholder="Failed password for (?<user>\S+) from (?<ip>\S+)" />
            </label>
            <label className="block text-[13px]">
              <span className="label">Start from</span>
              <select className="input mt-1 !w-auto" value="" onChange={(e) => { const p = REGEX_PRESETS[Number(e.target.value)]; if (p) { setPattern(p.pattern); setFlags(p.flags.split('').filter(Boolean)); setText(p.sample); setRun(null); setFail(null); } }}>
                <option value="">Example…</option>
                {REGEX_PRESETS.map((p, i) => <option key={p.name} value={i}>{p.name}</option>)}
              </select>
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-[13px]">
            <span className="text-muted">Flags (g is always on)</span>
            {ALLOWED_FLAGS.map((f) => (
              <label key={f} className="flex items-center gap-1.5" title={FLAG_HELP[f]}>
                <input type="checkbox" checked={flags.includes(f)} onChange={(e) => setFlags(e.target.checked ? [...flags, f] : flags.filter((x) => x !== f))} /> <span className="mono">{f}</span> <span className="text-xs text-muted">{FLAG_HELP[f]}</span>
              </label>
            ))}
          </div>
          {warnings.length > 0 && (
            <div className="space-y-2">
              {warnings.map((w, i) => (
                <Notice key={i} tone={w.level === 'high' ? 'danger' : 'warn'} title={w.level === 'high' ? 'Likely to backtrack badly' : 'May be slow on some input'}>
                  {w.message} <span className="text-muted">(near position {w.at + 1})</span>
                </Notice>
              ))}
              <div className="text-xs text-muted">These warnings are a static check and can be wrong in both directions. The time limit is what keeps the page safe.</div>
            </div>
          )}
          <TextIn label="Test text" value={text} onChange={(v) => { setText(v); }} rows={8} placeholder="Paste log lines, a command line or any text to search" hint={`Up to ${MAX_REGEX_TEXT_CHARS.toLocaleString()} characters are tested; matches are listed up to ${MAX_REGEX_MATCHES.toLocaleString()}.`} />
          <div className="flex flex-wrap items-center gap-3 text-[13px]">
            <label className="flex items-center gap-1.5"><input type="checkbox" checked={useReplace} onChange={(e) => setUseReplace(e.target.checked)} /> Preview a replacement</label>
            {useReplace && <input aria-label="Replacement text" className="input mono !w-72" value={replacement} onChange={(e) => setReplacement(e.target.value)} placeholder="$<user> from $2 ($& = whole match)" />}
            <label className="ml-auto flex items-center gap-1.5">Time limit
              <select className="input !w-auto" value={timeoutMs} onChange={(e) => setTimeoutMs(Number(e.target.value))}>
                {[500, 1000, 2000, 5000, 10000].map((v) => <option key={v} value={v}>{v >= 1000 ? `${v / 1000} s` : `${v} ms`}</option>)}
              </select>
            </label>
          </div>
          <div className="flex gap-2">
            <button className="btn btn-primary" disabled={running || pattern === '' || !!tooBig} onClick={() => void go()}><Play size={13} /> {running ? 'Running…' : 'Test pattern'}</button>
            {running && <button className="btn" onClick={stop}><Square size={13} /> Stop</button>}
          </div>
        </div>
      </Panel>

      {fail?.kind === 'timeout' && (
        <Notice tone="danger" title="The pattern was stopped at the time limit">
          It was still running after {timeoutMs >= 1000 ? `${timeoutMs / 1000} s` : `${timeoutMs} ms`} on {text.length.toLocaleString()} characters, which usually means catastrophic backtracking: nested repeats such as (a+)+, or overlapping alternatives inside a repeat. Make the repeated parts unambiguous (for example [^,]* between commas instead of .*), anchor the pattern, or shorten the input. Do not use this pattern in a tool that has no time limit.
        </Notice>
      )}
      {fail && fail.kind === 'other' && <ErrorBanner message={fail.message} />}

      {r && !r.ok && <ErrorBanner message={`Invalid pattern: ${r.error}`} />}

      {r?.ok && run && (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Stat label="Matches" value={r.matches.length.toLocaleString()} sub={r.truncated ? `stopped at ${MAX_REGEX_MATCHES.toLocaleString()}` : undefined} tone={r.truncated ? 'warn' : undefined} />
            <Stat label="Capture groups" value={String(r.groupCount)} sub={r.groupNames.length ? r.groupNames.join(', ') : undefined} />
            <Stat label="Match time" value={`${r.elapsedMs} ms`} sub="inside the worker" />
            <Stat label="Text tested" value={Math.min(run.text.length, MAX_REGEX_TEXT_CHARS).toLocaleString()} sub={r.textCut ? 'cut at the limit' : 'characters'} tone={r.textCut ? 'warn' : undefined} />
          </div>
          {r.textCut && <Notice tone="warn">The text was longer than {MAX_REGEX_TEXT_CHARS.toLocaleString()} characters; only the start was tested.</Notice>}
          {r.matches.some((m) => m.end === m.index) && <Notice tone="accent">{r.matches.filter((m) => m.end === m.index).length.toLocaleString()} match{r.matches.filter((m) => m.end === m.index).length === 1 ? ' is' : 'es are'} empty (zero length). They are listed in the table but cannot be highlighted.</Notice>}

          <Panel title="Highlighted text">
            {r.matches.length === 0 ? <div className="text-[13px] text-muted">No match.</div> : (
              <>
                <pre className="mono max-h-80 overflow-auto rounded bg-bg2 p-2 text-xs whitespace-pre-wrap break-all">
                  {segments?.out.map((s, i) => (s.hit ? <mark key={i} className="rounded-sm bg-accent/30 px-px text-fg" title={`Match ${s.n}`}>{s.text}</mark> : <span key={i}>{s.text}</span>))}
                </pre>
                {(segments?.cut || (segments && segments.marked >= SHOW_MARKS)) && <div className="mt-1 text-xs text-muted">Highlighting shows the first {SHOW_CHARS.toLocaleString()} characters and {SHOW_MARKS.toLocaleString()} matches; the table and CSV list every collected match.</div>}
              </>
            )}
          </Panel>

          <Panel title={`Matches (${r.matches.length.toLocaleString()})`} actions={<button className="btn btn-sm" disabled={r.matches.length === 0} onClick={csv}><Download size={13} /> CSV</button>}>
            {r.matches.length === 0 ? <div className="text-[13px] text-muted">Nothing to list.</div> : (
              <div className="overflow-auto">
                <table className="w-full min-w-[560px] text-[13px]">
                  <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">#</th><th className="pr-3">Position</th><th className="pr-3">Match</th><th>Groups</th></tr></thead>
                  <tbody>
                    {r.matches.slice(0, SHOW_ROWS).map((m, i) => (
                      <tr key={i} className="border-t border-line/50 align-top">
                        <td className="py-1.5 pr-3">{i + 1}</td>
                        <td className="pr-3 mono whitespace-nowrap">{m.index}–{m.end}</td>
                        <td className="pr-3 mono break-all">{m.text === '' ? <span className="text-muted">(empty)</span> : JSON.stringify(m.text.slice(0, 300)).slice(1, -1)}</td>
                        <td className="mono break-all">
                          {m.groups.length === 0 ? <span className="text-muted">—</span> : (
                            <>
                              {m.groups.map((g, k) => <span key={k} className="mr-2 inline-block"><span className="text-xs text-muted">{k + 1}:</span> {g === null ? <span className="text-muted">∅</span> : JSON.stringify(g.slice(0, 200)).slice(1, -1)}</span>)}
                              {Object.entries(m.named).map(([nm, v]) => <span key={nm} className="mr-2 inline-block"><Badge tone="accent">{nm}</Badge> {v === null ? <span className="text-muted">∅</span> : JSON.stringify(v.slice(0, 200)).slice(1, -1)}</span>)}
                            </>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {r.matches.length > SHOW_ROWS && <div className="mt-2 text-xs text-muted">Showing the first {SHOW_ROWS} of {r.matches.length.toLocaleString()}; the CSV has all of them.</div>}
              </div>
            )}
          </Panel>

          {r.replaced !== undefined && (
            <OutBox label="Text after replacement" value={r.replaced} filename="regex-replaced.txt" rows={8} extra={r.replacedCut ? <span className="text-xs text-warn-fg">cut at {MAX_REPLACED_CHARS.toLocaleString()} characters</span> : undefined} />
          )}
          <KV rows={[['Flags used', <span key="f" className="mono">g{flags.join('')}</span>], ['Engine', 'ECMAScript (this browser)']]} />
        </>
      )}
    </div>
  );
}
