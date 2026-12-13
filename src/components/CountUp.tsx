import { useEffect, useRef, useState, type ReactNode } from 'react';

const reduced = () => typeof window !== 'undefined' && !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

/** Integers shown as plain digits or with comma groups ("1,234"). Anything else (ranges, units, other locales) is left alone. */
function asInteger(v: ReactNode): { n: number; grouped: boolean } | null {
  if (typeof v === 'number') return Number.isSafeInteger(v) && v >= 0 ? { n: v, grouped: false } : null;
  if (typeof v === 'string' && (/^\d{1,3}(,\d{3})+$/.test(v) || /^\d+$/.test(v))) {
    const n = Number(v.replace(/,/g, ''));
    return Number.isSafeInteger(n) ? { n, grouped: v.includes(',') } : null;
  }
  return null;
}

const easeOut = (t: number) => 1 - Math.pow(1 - t, 3);

/**
 * Counts an integer up to its value when it first appears and between later values, so a result that just arrived is
 * noticed. The final text is always the exact value, and the animation is skipped under prefers-reduced-motion.
 */
export function CountUp({ value }: { value: ReactNode }) {
  const target = asInteger(value);
  const [shown, setShown] = useState<number | null>(target ? (reduced() ? target.n : 0) : null);
  const from = useRef(0);
  const raf = useRef(0);

  useEffect(() => {
    if (!target) return;
    if (reduced() || target.n === from.current) {
      from.current = target.n;
      setShown(target.n);
      return;
    }
    const start = performance.now();
    const a = from.current;
    const b = target.n;
    const dur = Math.min(900, 380 + Math.abs(b - a) ** 0.5 * 18);
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / dur);
      const v = t >= 1 ? b : Math.round(a + (b - a) * easeOut(t));
      from.current = v;
      setShown(v);
      if (t < 1) raf.current = requestAnimationFrame(step);
    };
    raf.current = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target?.n]);

  if (!target || shown === null) return <>{value}</>;
  return <span aria-label={String(value)}>{target.grouped ? shown.toLocaleString('en-US') : String(shown)}</span>;
}
