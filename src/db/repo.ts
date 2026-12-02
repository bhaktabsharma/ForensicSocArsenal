import { db } from './db';
import type {
  CaseRecord, CustodyAction, CustodyEntry, EvidenceRecord, Finding, IocRecord, Severity, TimelineEvent, Verdict,
} from './schema';
import type { IocConfidence, IocType } from '../engine/ioc';
import { IOC_TYPES } from '../engine/ioc';

const now = () => new Date().toISOString();
const uid = () => crypto.randomUUID();

// ---------------------------------------------------------------------------
// Audit log (append-only through this module: no function updates or deletes single entries)

export async function logAudit(
  action: string,
  subjectType: string,
  subjectId: string,
  detail = '',
  caseId: string | null = null,
): Promise<void> {
  try {
    await db.audit.add({ at: now(), action, subjectType, subjectId, caseId, detail: detail.slice(0, 500) });
  } catch {
    // Logging must never break the operation being logged.
  }
}

async function nextId(prefix: string, pad: number, withYear: boolean): Promise<string> {
  const name = withYear ? `${prefix}-${new Date().getFullYear()}` : prefix;
  const value = await db.transaction('rw', db.counters, async () => {
    const c = await db.counters.get(name);
    const v = (c?.value ?? 0) + 1;
    await db.counters.put({ name, value: v });
    return v;
  });
  const n = String(value).padStart(pad, '0');
  return withYear ? `${prefix}-${new Date().getFullYear()}-${n}` : `${prefix}-${n}`;
}

// ---------------------------------------------------------------------------
// Cases

export interface NewCase {
  title: string;
  description?: string;
  severity?: Severity;
  analyst?: string;
  scope?: string;
}

export async function createCase(input: NewCase): Promise<CaseRecord> {
  const title = input.title.trim();
  if (!title) throw new Error('A case needs a title.');
  const id = await nextId('CASE', 4, true);
  const t = now();
  const rec: CaseRecord = {
    id, title, description: input.description?.trim() ?? '', severity: input.severity ?? 'medium', status: 'open',
    analyst: input.analyst?.trim() ?? '', scope: input.scope?.trim() ?? '', notes: '', conclusion: '', findings: [],
    createdAt: t, updatedAt: t,
  };
  await db.cases.add(rec);
  await logAudit('case.create', 'case', id, title, id);
  return rec;
}

export async function updateCase(id: string, patch: Partial<Omit<CaseRecord, 'id' | 'createdAt'>>): Promise<void> {
  const changed = Object.keys(patch).filter((k) => k !== 'updatedAt').join(', ');
  const n = await db.cases.update(id, { ...patch, updatedAt: now() });
  if (!n) throw new Error(`Case ${id} not found.`);
  await logAudit('case.update', 'case', id, changed, id);
}

export async function addFinding(caseId: string, f: Omit<Finding, 'id' | 'createdAt'>): Promise<Finding> {
  const finding: Finding = { ...f, id: uid(), createdAt: now() };
  await db.transaction('rw', db.cases, async () => {
    const c = await db.cases.get(caseId);
    if (!c) throw new Error(`Case ${caseId} not found.`);
    await db.cases.update(caseId, { findings: [...c.findings, finding], updatedAt: now() });
  });
  await logAudit('finding.add', 'case', caseId, `${f.kind}: ${f.title}`, caseId);
  return finding;
}

export async function removeFinding(caseId: string, findingId: string): Promise<void> {
  await db.transaction('rw', db.cases, async () => {
    const c = await db.cases.get(caseId);
    if (!c) return;
    await db.cases.update(caseId, { findings: c.findings.filter((x) => x.id !== findingId), updatedAt: now() });
  });
  await logAudit('finding.remove', 'case', caseId, findingId, caseId);
}

/** With cascade, linked evidence records, IOCs and timeline events are deleted too; otherwise they are detached. */
export async function deleteCase(id: string, cascade: boolean): Promise<void> {
  await db.transaction('rw', [db.cases, db.evidence, db.iocs, db.timeline], async () => {
    if (cascade) {
      await db.evidence.where('caseId').equals(id).delete();
      await db.iocs.where('caseId').equals(id).delete();
      await db.timeline.where('caseId').equals(id).delete();
    } else {
      await db.evidence.where('caseId').equals(id).modify({ caseId: null });
      await db.timeline.where('caseId').equals(id).modify({ caseId: null });
      // IOC de-dup keys embed the case id, so detached IOCs are re-keyed (and merged if they already exist globally).
      const iocs = await db.iocs.where('caseId').equals(id).toArray();
      for (const i of iocs) {
        const dedupKey = `${i.type}|${i.key}|`;
        if (await db.iocs.where('dedupKey').equals(dedupKey).count()) await db.iocs.delete(i.id);
        else await db.iocs.update(i.id, { caseId: null, dedupKey });
      }
    }
    await db.cases.delete(id);
  });
  await logAudit('case.delete', 'case', id, cascade ? 'with linked records' : 'linked records detached');
}

// ---------------------------------------------------------------------------
// Evidence

export interface NewEvidence {
  caseId?: string | null;
  filename: string;
  originalFilename?: string;
  mime?: string;
  detectedType?: string;
  size: number;
  lastModified?: number | null;
  sha256: string;
  hashes?: EvidenceRecord['hashes'];
  acquisitionMethod?: string;
  acquiredAt?: string;
  description?: string;
  tags?: string[];
  actor?: string;
}

export async function addEvidence(input: NewEvidence): Promise<EvidenceRecord> {
  const sha256 = input.sha256.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new Error('Evidence requires a valid SHA-256 hash.');
  const id = await nextId('EV', 4, false);
  const t = now();
  const actor = input.actor?.trim() || 'analyst';
  const method = input.acquisitionMethod?.trim() || 'Added through the browser file picker (read-only handle)';
  const rec: EvidenceRecord = {
    id, caseId: input.caseId ?? null, filename: input.filename, originalFilename: input.originalFilename ?? input.filename,
    mime: input.mime ?? '', detectedType: input.detectedType ?? '', size: input.size, lastModified: input.lastModified ?? null,
    sha256, hashes: { ...input.hashes, sha256 }, acquiredAt: input.acquiredAt ?? t, acquisitionMethod: method,
    description: input.description?.trim() ?? '', tags: input.tags ?? [], status: 'registered',
    custody: [{ id: uid(), at: t, actor, action: 'acquired', note: `Registered. ${method}.` }],
    verifications: [], createdAt: t, updatedAt: t,
  };
  await db.evidence.add(rec);
  await logAudit('evidence.add', 'evidence', id, `${rec.filename} sha256=${sha256.slice(0, 16)}…`, rec.caseId);
  return rec;
}

export async function updateEvidence(id: string, patch: Partial<Pick<EvidenceRecord, 'caseId' | 'description' | 'tags' | 'status' | 'acquisitionMethod' | 'filename'>>): Promise<void> {
  const n = await db.evidence.update(id, { ...patch, updatedAt: now() });
  if (!n) throw new Error(`Evidence ${id} not found.`);
  const ev = await db.evidence.get(id);
  await logAudit('evidence.update', 'evidence', id, Object.keys(patch).join(', '), ev?.caseId ?? null);
}

export async function addCustodyEntry(id: string, action: CustodyAction, note: string, actor: string): Promise<void> {
  await db.transaction('rw', db.evidence, async () => {
    const ev = await db.evidence.get(id);
    if (!ev) throw new Error(`Evidence ${id} not found.`);
    const entry: CustodyEntry = { id: uid(), at: now(), actor: actor.trim() || 'analyst', action, note: note.trim() };
    await db.evidence.update(id, { custody: [...ev.custody, entry], updatedAt: now() });
  });
  await logAudit('custody.add', 'evidence', id, `${action}: ${note}`.slice(0, 200));
}

/** Compares a freshly computed SHA-256 with the registered one and records the outcome. The record itself is never altered. */
export async function recordVerification(id: string, computedSha256: string, actor: string): Promise<boolean> {
  const computed = computedSha256.toLowerCase();
  let ok = false;
  await db.transaction('rw', db.evidence, async () => {
    const ev = await db.evidence.get(id);
    if (!ev) throw new Error(`Evidence ${id} not found.`);
    ok = ev.sha256 === computed;
    const t = now();
    const entry: CustodyEntry = {
      id: uid(), at: t, actor: actor.trim() || 'analyst', action: 'verified',
      note: ok ? 'SHA-256 re-computed and matches the registered value.' : `INTEGRITY MISMATCH: re-computed ${computed}, registered ${ev.sha256}.`,
    };
    await db.evidence.update(id, {
      verifications: [...ev.verifications, { at: t, ok, sha256: computed }],
      custody: [...ev.custody, entry],
      status: ok ? ev.status : 'flagged',
      updatedAt: t,
    });
  });
  await logAudit(ok ? 'evidence.verify.ok' : 'evidence.verify.fail', 'evidence', id, computed.slice(0, 16));
  return ok;
}

export async function deleteEvidence(id: string): Promise<void> {
  const ev = await db.evidence.get(id);
  await db.evidence.delete(id);
  await logAudit('evidence.delete', 'evidence', id, ev?.filename ?? '', ev?.caseId ?? null);
}

// ---------------------------------------------------------------------------
// IOCs

export interface NewIoc {
  type: IocType;
  value: string;
  caseId?: string | null;
  tags?: string[];
  source?: string;
  confidence?: IocConfidence;
  verdict?: Verdict;
  reputationNote?: string;
  notes?: string;
}

/** Comparison key: hashes, domains, emails, paths and registry paths are case-insensitive; URLs, mutexes keep case. */
export function iocKey(type: IocType, value: string): string {
  const v = value.trim();
  switch (type) {
    case 'md5': case 'sha1': case 'sha256': case 'domain': case 'email': case 'filepath': case 'registry': case 'ipv6':
      return v.toLowerCase();
    default:
      return v;
  }
}

export interface AddIocsResult {
  added: number;
  duplicates: number;
  invalid: { value: string; reason: string }[];
}

export async function addIocs(items: NewIoc[]): Promise<AddIocsResult> {
  const result: AddIocsResult = { added: 0, duplicates: 0, invalid: [] };
  const t = now();
  await db.transaction('rw', db.iocs, async () => {
    for (const it of items) {
      const value = it.value.trim();
      if (!value) {
        result.invalid.push({ value: it.value, reason: 'empty value' });
        continue;
      }
      if (!IOC_TYPES.includes(it.type)) {
        result.invalid.push({ value, reason: `unknown type "${it.type}"` });
        continue;
      }
      const key = iocKey(it.type, value);
      const dedupKey = `${it.type}|${key}|${it.caseId ?? ''}`;
      const existing = await db.iocs.where('dedupKey').equals(dedupKey).first();
      if (existing) {
        // Merge tags instead of silently dropping new context.
        const tags = [...new Set([...existing.tags, ...(it.tags ?? [])])];
        if (tags.length !== existing.tags.length) await db.iocs.update(existing.id, { tags, updatedAt: t });
        result.duplicates++;
        continue;
      }
      await db.iocs.add({
        id: uid(), type: it.type, value, key, dedupKey, caseId: it.caseId ?? null, tags: it.tags ?? [], source: it.source ?? '',
        confidence: it.confidence ?? 'medium', verdict: it.verdict ?? 'unknown', reputationNote: it.reputationNote ?? '',
        notes: it.notes ?? '', createdAt: t, updatedAt: t,
      });
      result.added++;
    }
  });
  if (result.added) await logAudit('ioc.add', 'ioc', '-', `${result.added} added, ${result.duplicates} duplicate`, items[0]?.caseId ?? null);
  return result;
}

export async function updateIoc(id: string, patch: Partial<Pick<IocRecord, 'tags' | 'verdict' | 'reputationNote' | 'notes' | 'confidence' | 'source'>>): Promise<void> {
  await db.iocs.update(id, { ...patch, updatedAt: now() });
  await logAudit('ioc.update', 'ioc', id, Object.keys(patch).join(', '));
}

export async function deleteIocs(ids: string[]): Promise<void> {
  await db.iocs.bulkDelete(ids);
  await logAudit('ioc.delete', 'ioc', '-', `${ids.length} deleted`);
}

// ---------------------------------------------------------------------------
// Timeline

export interface NewTimelineEvent {
  caseId?: string | null;
  /** Already normalised to a UTC instant. */
  timestamp: Date | string | number;
  originalTimestamp: string;
  timezone: string;
  source: string;
  category: string;
  summary: string;
  details?: string;
  evidenceId?: string | null;
}

export async function addTimelineEvents(events: NewTimelineEvent[]): Promise<number> {
  const t = now();
  const rows: TimelineEvent[] = [];
  for (const e of events) {
    const d = new Date(e.timestamp);
    if (Number.isNaN(d.getTime())) continue;
    rows.push({
      id: uid(), caseId: e.caseId ?? null, timestamp: d.toISOString(), tsMs: d.getTime(), originalTimestamp: e.originalTimestamp,
      timezone: e.timezone, source: e.source, category: e.category, summary: e.summary, details: e.details ?? '',
      evidenceId: e.evidenceId ?? null, createdAt: t,
    });
  }
  if (rows.length) {
    await db.timeline.bulkAdd(rows);
    await logAudit('timeline.add', 'timeline', '-', `${rows.length} events`, rows[0].caseId);
  }
  return rows.length;
}

export async function deleteTimelineEvents(ids: string[]): Promise<void> {
  await db.timeline.bulkDelete(ids);
  await logAudit('timeline.delete', 'timeline', '-', `${ids.length} deleted`);
}

// ---------------------------------------------------------------------------
// Tool usage and favourites

export async function recordToolUse(toolId: string): Promise<void> {
  try {
    await db.transaction('rw', db.toolUsage, async () => {
      const u = await db.toolUsage.get(toolId);
      await db.toolUsage.put({ toolId, lastUsed: now(), count: (u?.count ?? 0) + 1 });
    });
  } catch {
    // Non-critical.
  }
}

export async function toggleFavorite(toolId: string): Promise<boolean> {
  const existing = await db.favorites.get(toolId);
  if (existing) {
    await db.favorites.delete(toolId);
    return false;
  }
  await db.favorites.put({ toolId, at: now() });
  return true;
}

// ---------------------------------------------------------------------------
// Export / reset

export const EXPORT_FORMAT = 'dfir-platform-export';

export async function exportCaseBundle(caseId: string) {
  const [c, evidence, iocs, timeline, audit] = await Promise.all([
    db.cases.get(caseId),
    db.evidence.where('caseId').equals(caseId).toArray(),
    db.iocs.where('caseId').equals(caseId).toArray(),
    db.timeline.where('caseId').equals(caseId).sortBy('tsMs'),
    db.audit.where('caseId').equals(caseId).toArray(),
  ]);
  if (!c) throw new Error(`Case ${caseId} not found.`);
  await logAudit('case.export', 'case', caseId, 'JSON bundle', caseId);
  return { format: EXPORT_FORMAT, version: 1, exportedAt: now(), case: c, evidence, iocs, timeline, activity: audit };
}

export async function exportEverything() {
  const [cases, evidence, iocs, timeline, audit] = await Promise.all([
    db.cases.toArray(), db.evidence.toArray(), db.iocs.toArray(), db.timeline.toArray(), db.audit.toArray(),
  ]);
  return { format: EXPORT_FORMAT, version: 1, exportedAt: now(), cases, evidence, iocs, timeline, audit };
}

export async function clearAllData(): Promise<void> {
  await db.transaction('rw', db.tables, async () => {
    for (const t of db.tables) await t.clear();
  });
  await logAudit('data.clear', 'app', '-', 'All local data erased by the user');
}
