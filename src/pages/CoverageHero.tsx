import { Link } from 'react-router-dom';
import { CountUp } from '../components/CountUp';
import { CATEGORIES } from '../registry/categories';
import { TOOLS, isWorking, toolRoute } from '../registry/tools';

/**
 * Where the platform stands, drawn from the registry itself (the same source as the tool matrix), so the picture cannot
 * claim more than exists. This is the one orchestrated arrival on the dashboard: the ring draws, then the rows grow in turn.
 */
export function CoverageHero() {
  const tools = TOOLS.filter((t) => t.kind === 'tool');
  const rows = CATEGORIES.map((c) => {
    const list = tools.filter((t) => t.category === c.id);
    const full = list.filter((t) => t.status === 'implemented').length;
    const partial = list.filter((t) => t.status === 'partial').length;
    const first = list.find(isWorking) ?? list[0];
    return { c, total: list.length, full, partial, planned: list.length - full - partial, first };
  }).filter((r) => r.total > 0);

  const total = rows.reduce((n, r) => n + r.total, 0);
  const full = rows.reduce((n, r) => n + r.full, 0);
  const partial = rows.reduce((n, r) => n + r.partial, 0);
  const working = full + partial;
  const planned = total - working;
  const segs = [
    { n: full, color: 'var(--accent)', label: 'Implemented' },
    { n: partial, color: 'var(--warn)', label: 'Partial' },
    { n: planned, color: 'var(--line)', label: 'Planned' },
  ];
  let acc = 0;
  const arcs = segs.map((s) => {
    const seg = (s.n / total) * 100;
    const arc = { ...s, seg, off: -acc };
    acc += seg;
    return arc;
  });
  const GAP = 0.8; // percent of the circumference left open between segments

  return (
    <section className="card overflow-hidden" aria-label="Tool coverage">
      <div className="grid gap-6 p-5 md:grid-cols-[220px_1fr] md:items-center">
        <div className="mx-auto w-full max-w-[220px]">
          <div className="relative aspect-square">
            <svg viewBox="0 0 120 120" className="size-full -rotate-90" role="img" aria-label={`${working} of ${total} tools work: ${full} implemented, ${partial} partial, ${planned} planned`}>
              <circle cx="60" cy="60" r="48" fill="none" stroke="var(--line)" strokeWidth="9" opacity="0.5" />
              {arcs.filter((a) => a.n > 0 && a.label !== 'Planned').map((a, i) => (
                <circle
                  key={a.label}
                  className="ring-seg"
                  cx="60"
                  cy="60"
                  r="48"
                  fill="none"
                  stroke={a.color}
                  strokeWidth="9"
                  strokeLinecap="butt"
                  pathLength={100}
                  style={{ ['--seg' as string]: Math.max(0, a.seg - GAP), ['--off' as string]: a.off, ['--delay' as string]: `${120 + i * 160}ms` }}
                />
              ))}
            </svg>
            <div className="absolute inset-0 grid place-content-center text-center">
              <div className="text-4xl font-semibold tabular-nums"><CountUp value={working} /></div>
              <div className="text-xs text-muted">of {total} tools work</div>
            </div>
          </div>
          <ul className="mt-3 flex flex-wrap justify-center gap-x-4 gap-y-1 text-xs text-muted">
            {segs.map((s) => (
              <li key={s.label} className="flex items-center gap-1.5">
                <span className="size-2 rounded-full" style={{ background: s.color, opacity: s.label === 'Planned' ? 0.7 : 1 }} aria-hidden />
                {s.label} {s.n}
              </li>
            ))}
          </ul>
        </div>

        <div>
          <h2 className="mb-1 text-[15px] font-semibold">What you can do today</h2>
          <p className="mb-3 text-[13px] text-muted">Counts come straight from the tool registry. Planned tools are listed in the sidebar but never produce output.</p>
          <ul className="space-y-0.5">
            {rows.map((r, i) => (
              <li key={r.c.id}>
                <Link to={toolRoute(r.first)} className="group grid grid-cols-[minmax(120px,190px)_1fr_44px] items-center gap-3 rounded-md px-2 py-1 text-[13px] transition-colors hover:bg-card-hover" title={`${r.full} implemented, ${r.partial} partial, ${r.planned} planned`}>
                  <span className="truncate transition-colors group-hover:text-accent">{r.c.name}</span>
                  <span className="flex h-1.5 overflow-hidden rounded-full bg-line/70" aria-hidden>
                    <span className="bar-grow flex h-full w-full" style={{ ['--delay' as string]: `${300 + i * 45}ms` }}>
                      <span className="h-full bg-accent" style={{ width: `${(r.full / r.total) * 100}%` }} />
                      <span className="h-full bg-warn" style={{ width: `${(r.partial / r.total) * 100}%` }} />
                    </span>
                  </span>
                  <span className="text-right text-xs text-muted tabular-nums">{r.full + r.partial}/{r.total}</span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}
