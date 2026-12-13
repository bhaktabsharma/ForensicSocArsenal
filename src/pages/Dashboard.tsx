import { Link } from 'react-router-dom';
import { useLiveQuery } from 'dexie-react-hooks';
import { Archive, Briefcase, Crosshair, FolderPlus, GitCommitHorizontal, ShieldCheck, Wrench } from 'lucide-react';
import { db } from '../db/db';
import { useFavoriteTools, useRecentTools } from '../hooks/useToolData';
import { formatRelative } from '../lib/format';
import { TOOLS, TOOL_BY_ID, isWorking, toolRoute } from '../registry/tools';
import { EmptyState, Panel, SeverityBadge, Stat, Badge } from '../components/ui';
import { CoverageHero } from './CoverageHero';

const QUICK = ['multi-hash-generator', 'hex-viewer', 'strings-extractor', 'ioc-extractor', 'entropy-analyzer', 'timestamp-converter', 'file-signature-detector', 'cidr-calculator'];

export default function Dashboard() {
  const data = useLiveQuery(async () => {
    const [cases, evidence, iocs, timeline, audit] = await Promise.all([
      db.cases.orderBy('updatedAt').reverse().toArray(),
      db.evidence.toArray(),
      db.iocs.toArray(),
      db.timeline.count(),
      db.audit.orderBy('id').reverse().limit(40).toArray(),
    ]);
    return { cases, evidence, iocs, timeline, audit };
  }, []);
  const favs = useFavoriteTools();
  const recents = useRecentTools(6);

  const tools = TOOLS.filter((t) => t.kind === 'tool');
  const working = tools.filter(isWorking).length;

  if (!data) return <div className="p-6 text-muted">Loading local data…</div>;
  const { cases, evidence, iocs, timeline, audit } = data;

  const verifiedOk = evidence.filter((e) => e.verifications.at(-1)?.ok).length;
  const mismatched = evidence.filter((e) => e.verifications.length && !e.verifications.at(-1)!.ok).length;
  const neverVerified = evidence.length - verifiedOk - mismatched;
  const verdicts = { malicious: 0, suspicious: 0, benign: 0, unknown: 0 };
  iocs.forEach((i) => verdicts[i.verdict]++);
  const activity = audit.filter((a) => a.action === 'tool.run' || a.action.startsWith('evidence.') || a.action.startsWith('case.')).slice(0, 8);
  const quick = [...new Map([...favs, ...QUICK.map((id) => TOOL_BY_ID[id])].filter(Boolean).map((t) => [t.id, t])).values()].slice(0, 8);

  return (
    <div className="mx-auto max-w-6xl space-y-5 p-4 sm:p-6">
      <div>
        <h1 className="text-xl font-semibold">Overview</h1>
        <p className="text-[13px] text-muted">Everything here is read from this browser's local storage. Nothing is uploaded and no figures are simulated.</p>
      </div>

      <CoverageHero />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6">
        <Stat label="Tools available" value={working} sub={`of ${tools.length} registered`} />
        <Stat label="Cases" value={cases.length} sub={`${cases.filter((c) => c.status !== 'closed').length} open`} />
        <Stat label="Evidence files" value={evidence.length} sub="registered by hash" />
        <Stat label="IOC indicators" value={iocs.length} sub={iocs.length ? `${verdicts.malicious} malicious (analyst-set)` : 'none stored'} />
        <Stat label="Timeline events" value={timeline} />
        <Stat label="Integrity" value={mismatched ? `${mismatched} failed` : evidence.length ? `${verifiedOk}/${evidence.length}` : '—'} tone={mismatched ? 'danger' : verifiedOk && verifiedOk === evidence.length ? 'ok' : undefined} sub={evidence.length ? 'verified at last check' : 'no evidence yet'} />
      </div>

      <div className="grid gap-4 lg:grid-cols-5">
        <div className="lg:col-span-3">
          <Panel title="Recent investigations" actions={<Link className="btn btn-sm" to="/cases">All cases</Link>} pad={cases.length === 0}>
            {cases.length === 0 ? (
              <EmptyState icon={Briefcase} title="No investigations yet" action={<Link className="btn btn-primary" to="/cases?new=1"><FolderPlus size={14} /> Create a case</Link>}>
                A case groups evidence, IOCs, findings and a timeline, and feeds the report generator.
              </EmptyState>
            ) : (
              <ul>
                {cases.slice(0, 6).map((c) => (
                  <li key={c.id} className="border-b border-line/60 last:border-0">
                    <Link to={`/cases/${c.id}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-card-hover">
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-medium">{c.title}</div>
                        <div className="text-xs text-muted">{c.id} · {c.status} · updated {formatRelative(c.updatedAt)}</div>
                      </div>
                      <SeverityBadge severity={c.severity} />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
        <div className="lg:col-span-2">
          <Panel title="Evidence integrity">
            {evidence.length === 0 ? (
              <p className="text-[13px] text-muted">Register files as evidence to track their SHA-256 and re-verify them later.</p>
            ) : (
              <ul className="space-y-2 text-[13px]">
                <li className="flex items-center justify-between"><span>Verified, hash matches</span><Badge tone="ok">{verifiedOk}</Badge></li>
                <li className="flex items-center justify-between"><span>Mismatch (flagged)</span><Badge tone={mismatched ? 'danger' : 'neutral'}>{mismatched}</Badge></li>
                <li className="flex items-center justify-between"><span>Registered, not re-verified</span><Badge tone={neverVerified ? 'warn' : 'neutral'}>{neverVerified}</Badge></li>
              </ul>
            )}
            <Link to="/evidence" className="btn btn-sm mt-3"><Archive size={13} /> Open evidence register</Link>
          </Panel>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Recent analysis activity" pad={activity.length === 0}>
          {activity.length === 0 ? (
            <EmptyState icon={GitCommitHorizontal} title="No activity recorded">Runs of tools and changes to cases or evidence are logged here, locally.</EmptyState>
          ) : (
            <ul className="space-y-2 text-[13px]">
              {activity.map((a) => (
                <li key={a.id} className="flex gap-3">
                  <span className="w-16 shrink-0 text-xs text-muted">{formatRelative(a.at)}</span>
                  <span className="min-w-0 break-words"><span className="font-medium">{a.action}</span>{a.detail && <span className="text-muted"> — {a.detail}</span>}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Threat intelligence activity">
          <div className="flex items-start gap-3 text-[13px]">
            <Crosshair size={16} className="mt-0.5 text-accent" aria-hidden />
            <div>
              <p>{iocs.length ? `${iocs.length} stored indicators` : 'No indicators stored yet.'} Verdicts shown are the ones you assigned; the platform performs no lookups on its own.</p>
              {iocs.length > 0 && <p className="mt-1 text-muted">Malicious {verdicts.malicious} · suspicious {verdicts.suspicious} · benign {verdicts.benign} · unassessed {verdicts.unknown}</p>}
              <p className="mt-2 text-muted">Optional external integrations (VirusTotal, AbuseIPDB, …) are planned for a later phase and will be off by default.</p>
              <Link to="/iocs" className="btn btn-sm mt-3">Open IOC manager</Link>
            </div>
          </div>
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Quick access">
          <div className="grid grid-cols-2 gap-2">
            {quick.map((t) => (
              <Link key={t.id} to={toolRoute(t)} className="card-link flex items-center gap-2 rounded-lg border border-line px-3 py-2 text-[13px]">
                <Wrench size={14} className="shrink-0 text-accent" aria-hidden /> <span className="truncate">{t.name}</span>
              </Link>
            ))}
          </div>
        </Panel>
        <Panel title="Recently used tools" pad={recents.length === 0}>
          {recents.length === 0 ? (
            <EmptyState icon={ShieldCheck} title="No tools used yet">Tools you open are listed here so you can jump back to them.</EmptyState>
          ) : (
            <ul className="space-y-1.5">
              {recents.map((t) => <li key={t.id}><Link className="text-[13px] text-accent hover:underline" to={toolRoute(t)}>{t.name}</Link></li>)}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  );
}
