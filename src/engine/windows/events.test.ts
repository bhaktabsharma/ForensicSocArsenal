import { describe, expect, it } from 'vitest';
import { EventReader, parseSystemTime, readEventsFromText } from './events';

const EV = (id: number, extra = '', sys = '') =>
  `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{x}"/><EventID>${id}</EventID><Level>0</Level><TimeCreated SystemTime="2024-03-05T10:11:12.1234567Z"/><EventRecordID>77</EventRecordID><Channel>Security</Channel><Computer>WS01.corp.local</Computer>${sys}</System>${extra}</Event>`;

describe('parseSystemTime', () => {
  it('parses 7-digit fractions, no fraction and offsets', () => {
    // date -u -d '2024-03-05 10:11:12' +%s  -> 1709633472
    expect(parseSystemTime('2024-03-05T10:11:12.1234567Z')).toBe(1709633472123);
    expect(parseSystemTime('2024-03-05T10:11:12Z')).toBe(1709633472000);
    expect(parseSystemTime('2024-03-05T11:11:12+01:00')).toBe(1709633472000);
    expect(parseSystemTime('2024-03-05T10:11:12.5')).toBe(1709633472500);
  });
  it('rejects non-dates', () => {
    expect(parseSystemTime('yesterday')).toBeUndefined();
    expect(parseSystemTime('')).toBeUndefined();
    expect(parseSystemTime(undefined)).toBeUndefined();
  });
});

describe('readEventsFromText', () => {
  it('reads System fields and named EventData', () => {
    const xml = EV(4624, '<EventData><Data Name="TargetUserName">alice</Data><Data Name="LogonType">10</Data><Data Name="IpAddress">45.33.32.156</Data></EventData>', '<Security UserID="S-1-5-18"/>');
    const { events, notes } = readEventsFromText(xml);
    expect(notes).toEqual([]);
    expect(events).toHaveLength(1);
    const e = events[0];
    expect(e).toMatchObject({ eventId: 4624, provider: 'Microsoft-Windows-Security-Auditing', channel: 'Security', computer: 'WS01.corp.local', recordId: 77, level: 0, userSid: 'S-1-5-18', ms: 1709633472123 });
    expect(e.data).toEqual({ TargetUserName: 'alice', LogonType: '10', IpAddress: '45.33.32.156' });
  });

  it('keys unnamed Data items as Data1, Data2 and keeps the first of a repeated name', () => {
    const { events } = readEventsFromText(EV(4104, '<EventData><Data>one</Data><Data>two</Data><Data Name="A">x</Data><Data Name="A">y</Data></EventData>'));
    expect(events[0].data).toEqual({ Data1: 'one', Data2: 'two', A: 'x' });
  });

  it('flattens UserData leaves (TerminalServices style)', () => {
    const xml = EV(1149, '<UserData><EventXML xmlns="Event_NS"><Param1>bob</Param1><Param2>CORP</Param2><Param3>45.33.32.156</Param3></EventXML></UserData>');
    expect(readEventsFromText(xml).events[0].userData).toEqual({ Param1: 'bob', Param2: 'CORP', Param3: '45.33.32.156' });
  });

  it('reads several events on one line and across lines, and does not confuse <EventData> with <Event>', () => {
    const one = EV(1);
    const multi = one.replace('><System>', '>\n  <System>').replace('</System>', '\n  </System>');
    const r = new EventReader();
    r.push(one + one + '\n');
    for (const line of multi.split('\n')) r.push(line);
    const out = r.finish();
    expect(out.events.map((e) => e.n)).toEqual([1, 2, 3]);
    expect(out.skipped).toBe(0);
  });

  it('skips events without an EventID and reports an unfinished last event', () => {
    const { events, skipped, notes } = readEventsFromText('<Event><System><Provider Name="x"/></System></Event>' + EV(7) + '<Event><System><EventID>9</EventID>');
    expect(events.map((e) => e.eventId)).toEqual([7]);
    expect(skipped).toBe(2);
    expect(notes.join(' ')).toMatch(/ended inside an <Event>/);
  });

  it('decodes entities in data and handles a script block in CDATA', () => {
    const xml = EV(4104, '<EventData><Data Name="ScriptBlockText"><![CDATA[Write-Host "a & b" -f <x>]]></Data><Data Name="Path">C:\\a &amp; b</Data></EventData>');
    const e = readEventsFromText(xml).events[0];
    expect(e.data.ScriptBlockText).toBe('Write-Host "a & b" -f <x>');
    expect(e.data.Path).toBe('C:\\a & b');
  });

  it('says what it accepts when there are no events', () => {
    const { events, notes } = readEventsFromText('just some text\nnot xml');
    expect(events).toEqual([]);
    expect(notes.join(' ')).toMatch(/No <Event> elements/);
  });

  it('stops at the event cap and reports it', () => {
    const r = readEventsFromText(EV(1).repeat(20), 5);
    expect(r.events).toHaveLength(5);
    expect(r.stoppedAtCap).toBe(true);
    expect(r.notes.join(' ')).toMatch(/cap/);
  });

  it('is linear on hostile input', () => {
    const cases = ['<Event '.repeat(100_000), '<Event>'.repeat(100_000), '<Event></Event>'.repeat(30_000), '</Event>'.repeat(100_000), '<Event><System>' + '<a>'.repeat(60_000)];
    for (const c of cases) {
      const t = performance.now();
      readEventsFromText(c);
      expect(performance.now() - t).toBeLessThan(2000);
    }
  });
});
