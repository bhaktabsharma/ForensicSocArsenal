import { useMemo, useState } from 'react';
import { Badge, ErrorBanner, KV, Notice, Panel } from '../../components/ui';
import { calcCidr, ipInCidr, type CidrResult } from '../../engine/net';
import { useDebounced, TextIn } from './shared';

export default function CidrCalculator() {
  const [cidr, setCidr] = useState('');
  const [ips, setIps] = useState('');
  const c = useDebounced(cidr);
  const ipText = useDebounced(ips);

  const calc = useMemo<{ r?: CidrResult; error?: string }>(() => {
    if (!c.trim()) return {};
    try {
      return { r: calcCidr(c) };
    } catch (e) {
      return { error: e instanceof Error ? e.message : String(e) };
    }
  }, [c]);

  const tests = useMemo(() => {
    if (!calc.r) return [];
    return ipText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 2000).map((ip) => {
      try {
        return { ip, inside: ipInCidr(ip, calc.r!.cidr) };
      } catch {
        return { ip, inside: null };
      }
    });
  }, [calc.r, ipText]);

  const r = calc.r;
  return (
    <div className="space-y-4">
      <Panel title="Network">
        <div className="space-y-1.5">
          <label className="label" htmlFor="cidr-in">CIDR block, address with mask, or single address</label>
          <input id="cidr-in" className="input mono" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="10.0.0.0/22   ·   192.168.1.77/255.255.255.0   ·   2001:db8::/32" spellCheck={false} />
        </div>
      </Panel>
      {calc.error && <ErrorBanner message={calc.error} />}
      {r && (
        <Panel title={r.cidr} actions={<Badge tone="accent">IPv{r.version}</Badge>}>
          <div className="space-y-3">
            {r.version === 4 ? (
              <KV rows={[
                ['Address', <span key="a" className="mono">{r.address}</span>], ['Prefix length', `/${r.prefix}`], ['Netmask', <span key="m" className="mono">{r.netmask}</span>], ['Wildcard mask', <span key="w" className="mono">{r.wildcard}</span>],
                ['Network', <span key="n" className="mono">{r.network}</span>], ['Broadcast', <span key="b" className="mono">{r.broadcast ?? '— (none for /31 and /32)'}</span>],
                ['First host', <span key="f" className="mono">{r.firstHost ?? '—'}</span>], ['Last host', <span key="l" className="mono">{r.lastHost ?? '—'}</span>],
                ['Total addresses', r.totalAddresses.toLocaleString()], ['Usable hosts', r.usableHosts.toLocaleString()], ['Scope', `${r.scope.description}${r.scope.reference ? ` (${r.scope.reference})` : ''}`],
              ]} />
            ) : (
              <KV rows={[
                ['Address', <span key="a" className="mono">{r.address}</span>], ['Prefix length', `/${r.prefix}`], ['Network', <span key="n" className="mono">{r.network}</span>],
                ['First address', <span key="f" className="mono">{r.firstAddress}</span>], ['Last address', <span key="l" className="mono">{r.lastAddress}</span>],
                ['Total addresses', <span key="t" className="mono">{r.totalAddresses}</span>], ['Scope', `${r.scope.description}${r.scope.reference ? ` (${r.scope.reference})` : ''}`],
              ]} />
            )}
            {r.notes.map((n, i) => <Notice key={i}>{n}</Notice>)}
          </div>
        </Panel>
      )}
      {r && (
        <Panel title="Membership test">
          <div className="space-y-3">
            <TextIn label="Addresses to test, one per line" value={ips} onChange={setIps} rows={4} placeholder="10.0.1.5" />
            {tests.length > 0 && (
              <ul className="space-y-1 text-[13px]">
                {tests.map((t, i) => (
                  <li key={i} className="flex items-center gap-2"><span className="mono">{t.ip}</span>{t.inside === null ? <Badge tone="danger">not an address</Badge> : t.inside ? <Badge tone="ok">inside</Badge> : <Badge>outside</Badge>}</li>
                ))}
              </ul>
            )}
          </div>
        </Panel>
      )}
    </div>
  );
}
