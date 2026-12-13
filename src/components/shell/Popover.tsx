import { useEffect, useRef, useState, type ReactNode } from 'react';

/** Small click-outside / Escape popover used by the top bar menus. */
export function Popover({ trigger, children, align = 'right', label, width = 'w-80' }: {
  trigger: (p: { open: boolean; toggle: () => void }) => ReactNode; children: (close: () => void) => ReactNode; align?: 'left' | 'right'; label: string; width?: string;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);
  return (
    <div className="relative" ref={ref}>
      {trigger({ open, toggle: () => setOpen((o) => !o) })}
      {open && (
        <div role="dialog" aria-label={label} className={`pop-in glass card absolute top-full z-40 mt-2 max-h-[70vh] overflow-auto ${width} max-w-[calc(100vw-1.5rem)] ${align === 'right' ? 'right-0 origin-top-right' : 'left-0 origin-top-left'}`}>
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}
