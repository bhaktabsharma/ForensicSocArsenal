import 'fake-indexeddb/auto';
import { beforeEach, describe, expect, it } from 'vitest';
import { db } from './db';
import {
  addCustodyEntry, addEvidence, addFinding, addIocs, addTimelineEvents, clearAllData, createCase, deleteCase, exportCaseBundle,
  iocKey, recordToolUse, recordVerification, toggleFavorite, updateCase,
} from './repo';

const SHA = 'a'.repeat(64);

beforeEach(async () => {
  await clearAllData();
  await db.audit.clear();
});

describe('cases', () => {
  it('creates sequential human-readable ids and audits the action', async () => {
    const a = await createCase({ title: 'Ransomware on FS01' });
    const b = await createCase({ title: 'Phish' });
    const year = new Date().getFullYear();
    expect(a.id).toBe(`CASE-${year}-0001`);
    expect(b.id).toBe(`CASE-${year}-0002`);
    expect((await db.audit.where('action').equals('case.create').count())).toBe(2);
  });

  it('rejects blank titles and unknown ids', async () => {
    await expect(createCase({ title: '   ' })).rejects.toThrow(/title/);
    await expect(updateCase('CASE-NOPE', { title: 'x' })).rejects.toThrow(/not found/);
  });

  it('adds findings with their evidential basis', async () => {
    const c = await createCase({ title: 'T' });
    await addFinding(c.id, { kind: 'finding', basis: 'heuristic', severity: 'high', title: 'High entropy section', detail: '.text 7.9 bits/byte' });
    const got = await db.cases.get(c.id);
    expect(got?.findings).toHaveLength(1);
    expect(got?.findings[0].basis).toBe('heuristic');
  });

  it('cascade delete removes linked records; detach keeps them unlinked', async () => {
    const c1 = await createCase({ title: 'one' });
    const c2 = await createCase({ title: 'two' });
    for (const c of [c1, c2]) {
      await addEvidence({ caseId: c.id, filename: 'a.bin', size: 1, sha256: SHA });
      await addIocs([{ type: 'domain', value: 'evil.example.com', caseId: c.id }]);
      await addTimelineEvents([{ caseId: c.id, timestamp: 0, originalTimestamp: '0', timezone: 'UTC', source: 't', category: 'x', summary: 's' }]);
    }
    await deleteCase(c1.id, true);
    expect(await db.evidence.where('caseId').equals(c1.id).count()).toBe(0);
    expect(await db.iocs.where('caseId').equals(c1.id).count()).toBe(0);
    await deleteCase(c2.id, false);
    expect(await db.cases.count()).toBe(0);
    expect(await db.evidence.count()).toBe(1);
    const ioc = await db.iocs.toArray();
    expect(ioc).toHaveLength(1);
    expect(ioc[0].caseId).toBeNull();
    expect(ioc[0].dedupKey).toBe('domain|evil.example.com|');
  });

  it('detaching merges an IOC that already exists globally instead of violating the unique key', async () => {
    const c = await createCase({ title: 'x' });
    await addIocs([{ type: 'ipv4', value: '203.0.113.5' }, { type: 'ipv4', value: '203.0.113.5', caseId: c.id }]);
    await deleteCase(c.id, false);
    expect(await db.iocs.count()).toBe(1);
  });
});

describe('evidence and chain of custody', () => {
  it('registers evidence with a first custody entry and never accepts a malformed hash', async () => {
    await expect(addEvidence({ filename: 'x', size: 1, sha256: 'zz' })).rejects.toThrow(/SHA-256/);
    const ev = await addEvidence({ filename: 'disk.E01', size: 10, sha256: SHA.toUpperCase(), actor: 'chan' });
    expect(ev.id).toBe('EV-0001');
    expect(ev.sha256).toBe(SHA);
    expect(ev.custody).toHaveLength(1);
    expect(ev.custody[0]).toMatchObject({ action: 'acquired', actor: 'chan' });
  });

  it('verification keeps the registered hash, records the result, and flags mismatches', async () => {
    const ev = await addEvidence({ filename: 'a', size: 1, sha256: SHA });
    expect(await recordVerification(ev.id, SHA, 'chan')).toBe(true);
    expect((await db.evidence.get(ev.id))?.status).toBe('registered');
    expect(await recordVerification(ev.id, 'b'.repeat(64), 'chan')).toBe(false);
    const after = await db.evidence.get(ev.id);
    expect(after?.sha256).toBe(SHA); // immutable reference untouched
    expect(after?.status).toBe('flagged');
    expect(after?.verifications.map((v) => v.ok)).toEqual([true, false]);
    expect(after?.custody.at(-1)?.note).toMatch(/MISMATCH/);
    expect(await db.audit.where('action').equals('evidence.verify.fail').count()).toBe(1);
  });

  it('appends custody entries in order', async () => {
    const ev = await addEvidence({ filename: 'a', size: 1, sha256: SHA });
    await addCustodyEntry(ev.id, 'transferred', 'To lab', 'chan');
    expect((await db.evidence.get(ev.id))?.custody.map((c) => c.action)).toEqual(['acquired', 'transferred']);
  });
});

describe('IOCs', () => {
  it('normalises keys by type', () => {
    expect(iocKey('domain', ' Evil.COM ')).toBe('evil.com');
    expect(iocKey('sha256', 'ABC')).toBe('abc');
    expect(iocKey('url', 'http://X/Y')).toBe('http://X/Y');
  });

  it('de-duplicates per case, merges tags, and reports invalid rows', async () => {
    const r1 = await addIocs([
      { type: 'domain', value: 'Evil.com', tags: ['c2'] },
      { type: 'domain', value: 'evil.com', tags: ['apt'] },
      { type: 'ipv4', value: '' },
      { type: 'nope' as never, value: 'x' },
    ]);
    expect(r1).toMatchObject({ added: 1, duplicates: 1 });
    expect(r1.invalid).toHaveLength(2);
    const all = await db.iocs.toArray();
    expect(all[0].tags.sort()).toEqual(['apt', 'c2']);
    // same value in a different case is a separate record
    const c = await createCase({ title: 'x' });
    expect((await addIocs([{ type: 'domain', value: 'evil.com', caseId: c.id }])).added).toBe(1);
  });
});

describe('timeline, favourites, usage, export', () => {
  it('keeps original timestamp and timezone and skips invalid dates', async () => {
    const n = await addTimelineEvents([
      { timestamp: '2026-01-02T03:04:05Z', originalTimestamp: '02/01/2026 08:34:05 +0530', timezone: '+05:30', source: 'evtx', category: 'logon', summary: 'a' },
      { timestamp: 'garbage', originalTimestamp: 'garbage', timezone: 'UTC', source: 'x', category: 'x', summary: 'bad' },
    ]);
    expect(n).toBe(1);
    const [e] = await db.timeline.toArray();
    expect(e.timestamp).toBe('2026-01-02T03:04:05.000Z');
    expect(e.originalTimestamp).toContain('+0530');
    expect(e.timezone).toBe('+05:30');
  });

  it('toggles favourites and counts tool use', async () => {
    expect(await toggleFavorite('md5')).toBe(true);
    expect(await toggleFavorite('md5')).toBe(false);
    await recordToolUse('md5');
    await recordToolUse('md5');
    expect((await db.toolUsage.get('md5'))?.count).toBe(2);
  });

  it('exports a self-contained case bundle', async () => {
    const c = await createCase({ title: 'bundle' });
    await addEvidence({ caseId: c.id, filename: 'a', size: 1, sha256: SHA });
    const b = await exportCaseBundle(c.id);
    expect(b.format).toBe('dfir-platform-export');
    expect(b.evidence).toHaveLength(1);
    await expect(exportCaseBundle('missing')).rejects.toThrow();
  });
});
