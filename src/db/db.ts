import Dexie, { type Table } from 'dexie';
import type { AuditEntry, CaseRecord, Counter, EvidenceRecord, Favorite, IocRecord, TimelineEvent, ToolUsage } from './schema';

/** Bump together with a new `this.version(n)` block that migrates existing data. */
export const SCHEMA_VERSION = 1;

export class AppDB extends Dexie {
  cases!: Table<CaseRecord, string>;
  evidence!: Table<EvidenceRecord, string>;
  iocs!: Table<IocRecord, string>;
  timeline!: Table<TimelineEvent, string>;
  audit!: Table<AuditEntry, number>;
  toolUsage!: Table<ToolUsage, string>;
  favorites!: Table<Favorite, string>;
  counters!: Table<Counter, string>;

  constructor(name = 'dfir-platform') {
    super(name);
    this.version(1).stores({
      cases: 'id, status, severity, updatedAt, createdAt',
      evidence: 'id, caseId, sha256, status, createdAt',
      iocs: 'id, &dedupKey, type, caseId, verdict, createdAt',
      timeline: 'id, caseId, tsMs, source, category',
      audit: '++id, at, action, caseId',
      toolUsage: 'toolId, lastUsed',
      favorites: 'toolId',
      counters: 'name',
    });
  }
}

export const db = new AppDB();
