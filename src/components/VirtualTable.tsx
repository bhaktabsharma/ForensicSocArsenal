import { useRef, useState, type ReactNode } from 'react';

export interface Column<T> {
  key: string;
  header: string;
  /** CSS grid track, e.g. "120px" or "1fr". */
  width: string;
  render: (row: T, index: number) => ReactNode;
  className?: string;
}

/**
 * Windowed table: only the rows in view are rendered, so 100,000-row result sets stay smooth.
 * Rows have a fixed height; long values are truncated with a tooltip rather than wrapping.
 */
export function VirtualTable<T>({ rows, columns, rowHeight = 28, height = 380, getKey, onRowClick, empty, scrollX = false }: {
  rows: T[]; columns: Column<T>[]; rowHeight?: number; height?: number; getKey: (row: T, index: number) => string | number; onRowClick?: (row: T) => void; empty?: ReactNode;
  /** Keep every column at its stated width (a `minmax(Npx, 1fr)` track at N) and scroll horizontally when the table is wider than its container, instead of squeezing the flexible columns. */
  scrollX?: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState(0);
  const overscan = 8;
  const start = Math.max(0, Math.floor(top / rowHeight) - overscan);
  const end = Math.min(rows.length, Math.ceil((top + height) / rowHeight) + overscan);
  const template = columns.map((c) => c.width).join(' ');
  const minWidth = scrollX ? columns.reduce((sum, c) => sum + Number(/(\d+)px/.exec(c.width)?.[1] ?? 80), 0) + 12 * (columns.length - 1) + 24 : undefined;

  return (
    <div className="overflow-hidden rounded-lg border border-line">
      <div className={scrollX ? 'overflow-x-auto' : undefined}>
      <div style={minWidth ? { minWidth } : undefined}>
      <div className="grid border-b border-line bg-bg2 px-3 py-2 text-[11px] font-semibold tracking-wide text-muted uppercase" style={{ gridTemplateColumns: template, columnGap: 12 }} role="row">
        {columns.map((c) => (
          <div key={c.key} role="columnheader">{c.header}</div>
        ))}
      </div>
      {rows.length === 0 ? (
        <div className="px-3 py-6 text-center text-[13px] text-muted">{empty ?? 'No rows.'}</div>
      ) : (
        <div ref={ref} style={{ height: Math.min(height, rows.length * rowHeight) }} className="overflow-auto" onScroll={(e) => setTop(e.currentTarget.scrollTop)} role="table" aria-rowcount={rows.length}>
          <div style={{ height: rows.length * rowHeight, position: 'relative' }}>
            {rows.slice(start, end).map((row, i) => {
              const idx = start + i;
              return (
                <div
                  key={getKey(row, idx)}
                  role="row"
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  className={`absolute inset-x-0 grid items-center border-b border-line/50 px-3 text-[13px] hover:bg-card-hover ${onRowClick ? 'cursor-pointer' : ''}`}
                  style={{ top: idx * rowHeight, height: rowHeight, gridTemplateColumns: template, columnGap: 12 }}
                >
                  {columns.map((c) => (
                    <div key={c.key} role="cell" className={`min-w-0 truncate ${c.className ?? ''}`}>
                      {c.render(row, idx)}
                    </div>
                  ))}
                </div>
              );
            })}
          </div>
        </div>
      )}
      </div>
      </div>
    </div>
  );
}
