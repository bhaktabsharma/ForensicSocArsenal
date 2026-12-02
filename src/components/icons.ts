import {
  AppWindow, Archive, BookOpen, Bug, Crosshair, Fingerprint, FileText, FolderKanban, GitCommitHorizontal, HardDrive, Image, LayoutDashboard,
  Mail, MemoryStick, Network, Radar, Settings, ShieldAlert, Smartphone, Terminal, Wrench, type LucideIcon,
} from 'lucide-react';

/** Explicit map (instead of importing every icon by name) keeps the bundle small. */
export const ICONS: Record<string, LucideIcon> = {
  AppWindow, Archive, BookOpen, Bug, Crosshair, Fingerprint, FileText, FolderKanban, GitCommitHorizontal, HardDrive, Image, LayoutDashboard,
  Mail, MemoryStick, Network, Radar, Settings, ShieldAlert, Smartphone, Terminal, Wrench,
};

export function iconFor(name: string | undefined, fallback: LucideIcon = Wrench): LucideIcon {
  return (name && ICONS[name]) || fallback;
}
