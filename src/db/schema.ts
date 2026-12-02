import type { HashAlgorithm } from '../engine/hashing';
import type { IocConfidence, IocType } from '../engine/ioc';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export type CaseStatus = 'open' | 'in-progress' | 'on-hold' | 'closed';
export const CASE_STATUSES: CaseStatus[] = ['open', 'in-progress', 'on-hold', 'closed'];

/**
 * What a statement in a case is based on. Reports keep these apart so a reader can
 * tell raw evidence, parser output, heuristic findings and analyst conclusions apart.
 */
export type Basis = 'parser-output' | 'heuristic' | 'analyst';

export interface Finding {
  id: string;
  kind: 'finding' | 'observation';
  basis: Basis;
  severity: Severity;
  title: string;
  detail: string;
  createdAt: string;
}

export interface CaseRecord {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: CaseStatus;
  analyst: string;
  scope: string;
  notes: string;
  conclusion: string;
  findings: Finding[];
  createdAt: string;
  updatedAt: string;
}

export type CustodyAction = 'acquired' | 'transferred' | 'analyzed' | 'verified' | 'exported' | 'note';

export interface CustodyEntry {
  id: string;
  at: string;
  actor: string;
  action: CustodyAction;
  note: string;
}

export interface Verification {
  at: string;
  ok: boolean;
  sha256: string;
}

export type EvidenceStatus = 'registered' | 'in-analysis' | 'analyzed' | 'flagged';

/**
 * Evidence metadata. File CONTENT is never stored: the registered SHA-256 is the immutable
 * reference, and analysis runs on read-only in-memory handles to the user's file.
 */
export interface EvidenceRecord {
  id: string;
  caseId: string | null;
  filename: string;
  originalFilename: string;
  mime: string;
  detectedType: string;
  size: number;
  lastModified: number | null;
  sha256: string;
  hashes: Partial<Record<HashAlgorithm, string>>;
  acquiredAt: string;
  acquisitionMethod: string;
  description: string;
  tags: string[];
  status: EvidenceStatus;
  custody: CustodyEntry[];
  verifications: Verification[];
  createdAt: string;
  updatedAt: string;
}

export type Verdict = 'unknown' | 'benign' | 'suspicious' | 'malicious';

export interface IocRecord {
  id: string;
  type: IocType;
  value: string;
  /** Normalised comparison key (lower-cased where case does not matter). */
  key: string;
  /** type|key|caseId — unique, implements de-duplication per case. */
  dedupKey: string;
  caseId: string | null;
  tags: string[];
  source: string;
  confidence: IocConfidence;
  verdict: Verdict;
  reputationNote: string;
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface TimelineEvent {
  id: string;
  caseId: string | null;
  /** Normalised UTC instant (ISO 8601). */
  timestamp: string;
  tsMs: number;
  /** The timestamp exactly as it appeared in the source. */
  originalTimestamp: string;
  /** Timezone the source timestamp was interpreted in (e.g. "UTC", "+05:30", "local"). */
  timezone: string;
  source: string;
  category: string;
  summary: string;
  details: string;
  evidenceId: string | null;
  createdAt: string;
}

export interface AuditEntry {
  id?: number;
  at: string;
  action: string;
  subjectType: string;
  subjectId: string;
  caseId: string | null;
  detail: string;
}

export interface ToolUsage {
  toolId: string;
  lastUsed: string;
  count: number;
}

export interface Favorite {
  toolId: string;
  at: string;
}

export interface Counter {
  name: string;
  value: number;
}
