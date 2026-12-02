import { describe, expect, it } from 'vitest';
import type { CaseRecord } from '../db/schema';
import { buildReportHtml, buildReportJson, SECTION_IDS, type ReportInput, type SectionId } from './buildReport';

const all = Object.fromEntries(SECTION_IDS.map((s) => [s, true])) as Record<SectionId, boolean>;
const evil = '<script>alert(1)</script>';
const base = (): ReportInput => {
  const c: CaseRecord = {
    id: 'CASE-2026-0001', title: evil, description: `d "${evil}"`, severity: 'high', status: 'open', analyst: 'chan', scope: evil, notes: '', conclusion: `Concluded ${evil}`,
    findings: [
      { id: '1', kind: 'finding', basis: 'heuristic', severity: 'high', title: evil, detail: 'entropy 7.9', createdAt: '' },
      { id: '2', kind: 'observation', basis: 'analyst', severity: 'low', title: 'Looked odd', detail: '', createdAt: '' },
    ],
    createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-02T00:00:00Z',
  };
  return {
    case: c, generatedAt: '2026-11-28T00:00:00Z', analyst: 'chan', sections: { ...all }, toolRuns: [{ toolName: evil, at: 'now', detail: evil }],
    toolLimitations: [{ toolName: 'Entropy Analyzer', limitations: ['Entropy is statistical evidence only.'] }],
    evidence: [{ id: 'EV-0001', caseId: c.id, filename: evil, originalFilename: evil, mime: '', detectedType: evil, size: 5, lastModified: null, sha256: 'a'.repeat(64), hashes: { sha256: 'a'.repeat(64) }, acquiredAt: '', acquisitionMethod: '', description: '', tags: [], status: 'registered', custody: [{ id: 'c', at: 't', actor: evil, action: 'acquired', note: evil }], verifications: [], createdAt: '', updatedAt: '' }],
    iocs: [{ id: 'i', type: 'domain', value: evil, key: evil, dedupKey: 'x', caseId: c.id, tags: [evil], source: evil, confidence: 'high', verdict: 'malicious', reputationNote: '', notes: '', createdAt: '', updatedAt: '' }],
    timeline: [{ id: 't', caseId: c.id, timestamp: '2026-01-01T00:00:00.000Z', tsMs: 0, originalTimestamp: evil, timezone: 'UTC', source: evil, category: 'x', summary: evil, details: '', evidenceId: null, createdAt: '' }],
  };
};

describe('report builder', () => {
  it('escapes every user-controlled value (no raw script tags anywhere)', () => {
    const html = buildReportHtml(base());
    expect(html).not.toContain(evil);
    expect(html).not.toMatch(/<script/i);
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  });

  it('forbids scripts and network access via its own CSP', () => {
    expect(buildReportHtml(base())).toContain("default-src 'none'");
  });

  it('keeps analyst conclusions, heuristic findings and observations in separate, labelled sections', () => {
    const html = buildReportHtml(base());
    expect(html).toContain('Analyst conclusion');
    expect(html).toContain('Heuristic finding');
    expect(html.indexOf('Detection results')).toBeLessThan(html.indexOf('Limitations'));
    expect(html).toContain('Entropy is statistical evidence only.');
  });

  it('honours section toggles', () => {
    const r = base();
    r.sections = { ...all, timeline: false, iocs: false, custody: false };
    const html = buildReportHtml(r);
    expect(html).not.toContain('<h2>Timeline</h2>');
    expect(html).not.toContain('<h2>IOC findings</h2>');
    expect(html).toContain('<h2>Evidence inventory and hashes</h2>');
  });

  it('says so when there is nothing to report instead of inventing content', () => {
    const r = base();
    r.evidence = [];
    r.iocs = [];
    r.case.findings = [];
    r.case.conclusion = '';
    const html = buildReportHtml(r);
    expect(html).toContain('No conclusion has been recorded.');
    expect(html).toContain('None recorded.');
  });

  it('JSON export labels the conclusion as analyst-authored and omits disabled sections', () => {
    const r = base();
    r.sections = { ...all, iocs: false };
    const j = buildReportJson(r);
    expect(j.case?.conclusion.basis).toBe('analyst');
    expect(j.iocs).toBeUndefined();
    expect(j.detections).toHaveLength(1);
    expect(j.observations).toHaveLength(1);
  });
});
