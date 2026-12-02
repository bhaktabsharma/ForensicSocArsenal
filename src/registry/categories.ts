import type { CategoryDef } from './types';

export const CATEGORIES: CategoryDef[] = [
  { id: 'overview', name: 'Overview', icon: 'LayoutDashboard', blurb: 'Dashboard, help and documentation.' },
  { id: 'file-hash', name: 'File & Hash Forensics', icon: 'Fingerprint', blurb: 'Hashing, signatures, strings, entropy and file triage.' },
  { id: 'disk', name: 'Disk & File System Forensics', icon: 'HardDrive', blurb: 'Disk images, partition tables, FAT32/NTFS structures.' },
  { id: 'memory', name: 'Memory Forensics', icon: 'MemoryStick', blurb: 'Exported memory artifacts and dump inspection.' },
  { id: 'network', name: 'Network Forensics', icon: 'Network', blurb: 'PCAP/PCAPNG analysis, protocols and detections.' },
  { id: 'malware', name: 'Malware Analysis', icon: 'Bug', blurb: 'Static analysis of executables. Nothing is ever executed.' },
  { id: 'windows', name: 'Windows Forensics', icon: 'AppWindow', blurb: 'Event logs, registry, execution and user-activity artifacts.' },
  { id: 'linux', name: 'Linux Forensics', icon: 'Terminal', blurb: 'Auth logs, shell history, persistence and timelines.' },
  { id: 'email', name: 'Email & Phishing Forensics', icon: 'Mail', blurb: 'Headers, authentication records, URLs and attachments.' },
  { id: 'mobile', name: 'Mobile Forensics', icon: 'Smartphone', blurb: 'Android and iOS artifacts from exported files.' },
  { id: 'media', name: 'Image, Video & Audio Forensics', icon: 'Image', blurb: 'Metadata, hashes, comparison and error-level analysis.' },
  { id: 'soc', name: 'SOC & Incident Response', icon: 'ShieldAlert', blurb: 'Log correlation, detections, ATT&CK mapping and IR.' },
  { id: 'threat-intel', name: 'Threat Intelligence', icon: 'Radar', blurb: 'Optional lookups. Nothing is sent without your action.' },
  { id: 'workspace', name: 'Investigation Workspace', icon: 'FolderKanban', blurb: 'Cases, evidence, IOCs, timeline and investigation utilities.' },
  { id: 'reports', name: 'Reports & Evidence', icon: 'FileText', blurb: 'Evidence manifests, chain of custody and investigation reports.' },
  { id: 'settings', name: 'Settings', icon: 'Settings', blurb: 'Preferences, limits and local data.' },
];

export const CATEGORY_BY_ID = Object.fromEntries(CATEGORIES.map((c) => [c.id, c])) as Record<CategoryDef['id'], CategoryDef>;
