import { useMemo, useState } from 'react';
import { Badge, KV, Notice, Panel, Field, Mono } from '../../components/ui';
import { ALGO_LABEL, compareHashes, KNOWN_EMPTY_HASHES } from '../../engine/hashing';

function Diff({ a, b }: { a: string; b: string }) {
  return <span className="mono break-all">{[...a].map((c, i) => <span key={i} className={b[i] === c ? '' : 'rounded-sm bg-danger-soft text-danger'}>{c}</span>)}</span>;
}

export default function HashCompare() {
  const [a, setA] = useState('');
  const [b, setB] = useState('');
  const r = useMemo(() => compareHashes(a, b), [a, b]);
  const both = r.a.length > 0 && r.b.length > 0;
  const empty = [r.a, r.b].map((h) => KNOWN_EMPTY_HASHES[h]).filter(Boolean);
  return (
    <div className="space-y-4">
      <Panel title="Hashes to compare" actions={<button className="btn btn-sm" onClick={() => { setA(''); setB(''); }}>Reset</button>}>
        <div className="grid gap-3 md:grid-cols-2">
          <Field label="Hash A"><textarea className="input mono" rows={3} value={a} onChange={(e) => setA(e.target.value)} placeholder="e.g. sha256: e3b0c442… (prefixes, spaces and 0x are ignored)" /></Field>
          <Field label="Hash B"><textarea className="input mono" rows={3} value={b} onChange={(e) => setB(e.target.value)} /></Field>
        </div>
      </Panel>
      {both && (
        <Panel title="Result">
          <div className="space-y-3">
            {r.equal ? <Notice tone="ok" title="Identical">Both values normalise to the same {r.lengthA}-character digest.</Notice>
              : <Notice tone="danger" title="Different">{r.lengthA !== r.lengthB ? `The values have different lengths (${r.lengthA} vs ${r.lengthB}), so they cannot be the same algorithm.` : `They differ first at character ${(r.firstDifference ?? 0) + 1} of ${r.lengthA}.`}</Notice>}
            {(!r.validA || !r.validB) && <Notice tone="warn" title="Not valid hexadecimal">{!r.validA && 'Hash A '}{!r.validA && !r.validB && 'and '}{!r.validB && 'Hash B '}contain non-hex characters after normalisation.</Notice>}
            {!r.equal && r.lengthA === r.lengthB && r.validA && r.validB && <div className="space-y-1 text-[13px]"><div><span className="mr-2 text-xs text-muted">A</span><Diff a={r.a} b={r.b} /></div><div><span className="mr-2 text-xs text-muted">B</span><Diff a={r.b} b={r.a} /></div></div>}
            <KV rows={[
              ['Normalised A', <Mono key="a">{r.a}</Mono>], ['Normalised B', <Mono key="b">{r.b}</Mono>],
              ['Likely algorithm A', r.typesA.length ? r.typesA.map((t) => <Badge key={t}>{ALGO_LABEL[t]}</Badge>) : '—'], ['Likely algorithm B', r.typesB.length ? r.typesB.map((t) => <Badge key={t}>{ALGO_LABEL[t]}</Badge>) : '—'],
            ]} />
            {empty.length > 0 && <Notice tone="warn" title="Digest of empty input">{empty[0]}. It matches every empty file and is not specific to any sample.</Notice>}
            <p className="text-xs text-muted">Algorithm names come from the digest length only. A 32-hex value could be MD5 or NTLM; a 40-hex value could be SHA-1 or a Git object id.</p>
          </div>
        </Panel>
      )}
    </div>
  );
}
