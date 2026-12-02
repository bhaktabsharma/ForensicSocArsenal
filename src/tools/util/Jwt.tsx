import { useMemo, useState } from 'react';
import { Badge, CopyButton, ErrorBanner, KV, Notice, Panel, type Tone } from '../../components/ui';
import { analyzeJwt, type FindingSeverity } from '../../engine/util/jwt';
import { inputSizeError } from '../../engine/util/textpos';
import { TextIn, useDebounced } from './shared';

const SEV: Record<FindingSeverity, { tone: Tone; label: string }> = { high: { tone: 'danger', label: 'high' }, medium: { tone: 'warn', label: 'medium' }, info: { tone: 'neutral', label: 'note' } };
const pretty = (v: unknown) => JSON.stringify(v, null, 2);

export default function JwtAnalyzer() {
  const [input, setInput] = useState('');
  const text = useDebounced(input);
  const evaluated = useMemo(() => ({ result: text.trim() && !inputSizeError(text.length) ? analyzeJwt(text) : null, at: new Date().toISOString() }), [text]);
  const r = evaluated.result;

  return (
    <div className="space-y-4">
      <Notice tone="warn" title="Decoding is not verification">
        This tool never checks the signature. Anyone can create a token that decodes cleanly with any claims they like; treat everything below as untrusted until the issuing system has verified it.
      </Notice>
      <Panel title="Token">
        <TextIn label="JWT" value={input} onChange={setInput} rows={5} placeholder="eyJhbGciOi…  (a leading “Bearer ” or quotes are removed)" hint="Decoded entirely in this tab. Tokens are never sent anywhere." />
      </Panel>
      {r && !r.ok && (
        <>
          <ErrorBanner message={r.error} />
          {r.header && <Panel title="Header (the only readable part)"><pre className="mono overflow-auto text-xs">{pretty(r.header)}</pre></Panel>}
        </>
      )}
      {r && r.ok && (
        <>
          <Panel title={`Findings (${r.findings.length})`}>
            {r.findings.length === 0 ? (
              <div className="text-[13px] text-muted">Nothing unusual in the text of this token. That says nothing about whether it is genuine.</div>
            ) : (
              <ul className="space-y-2">
                {r.findings.map((f, i) => (
                  <li key={i} className="flex items-start gap-2 text-[13px]"><Badge tone={SEV[f.severity].tone}>{SEV[f.severity].label}</Badge><span>{f.message}</span></li>
                ))}
              </ul>
            )}
            <div className="mt-2 text-xs text-muted">Time claims were judged against this device's clock at {evaluated.at}.</div>
          </Panel>
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="Header" actions={<CopyButton text={pretty(r.header)} />}><pre className="mono overflow-auto text-xs">{pretty(r.header)}</pre></Panel>
            <Panel title="Payload" actions={<CopyButton text={r.payloadIsJsonObject ? pretty(r.payload) : r.payloadText} />}>
              <pre className="mono overflow-auto text-xs break-all whitespace-pre-wrap">{r.payloadIsJsonObject || r.payload !== null ? pretty(r.payload) : r.payloadText}</pre>
            </Panel>
          </div>
          {r.claims.length > 0 && (
            <Panel title="Claims">
              <table className="w-full text-[13px]">
                <thead><tr className="text-left text-xs text-muted"><th className="py-1 pr-3">Claim</th><th className="pr-3">Meaning</th><th>Value</th></tr></thead>
                <tbody>
                  {r.claims.map((c) => (
                    <tr key={c.name} className="border-t border-line/50 align-top">
                      <td className="mono py-1 pr-3">{c.name}</td>
                      <td className="pr-3 text-muted">{c.meaning}</td>
                      <td className="mono break-all">
                        {typeof c.value === 'string' ? c.value : JSON.stringify(c.value)}
                        {c.time && <div className="font-sans text-xs text-muted">{c.time.iso ? `${c.time.iso} · ${c.time.relative}` : 'not a valid time'}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Panel>
          )}
          <Panel title="Signature">
            <KV rows={[
              ['Present', r.signature.present ? 'Yes' : 'No (empty)'],
              ['Length', `${r.signature.bytes} bytes`],
              ['Verified', <Badge key="v" tone="warn">not verified</Badge>],
              ...(r.signature.present ? ([['Hex', <span key="h" className="mono break-all">{r.signature.hex}</span>]] as [string, React.ReactNode][]) : []),
            ]} />
          </Panel>
        </>
      )}
    </div>
  );
}
