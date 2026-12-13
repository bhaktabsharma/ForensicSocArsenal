import { describe, expect, it } from 'vitest';
import { analyzeTask, detectTaskFormat, diffTasks, isFlagged, parseIsoDuration, parseTaskCsv, parseTasks, parseTaskXml, privilegeOf, taskTimeMs, TASK_RULES } from './schtasks';

const NS = 'xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"';

interface Opt {
  uri?: string;
  author?: string;
  date?: string;
  user?: string;
  group?: string;
  runLevel?: string;
  hidden?: boolean;
  enabled?: boolean;
  triggers?: string;
  actions?: string;
}
const task = (o: Opt = {}) => `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" ${NS}>
  <RegistrationInfo>${o.uri ? `<URI>${o.uri}</URI>` : ''}<Author>${o.author ?? 'CORP\\admin'}</Author>${o.date ? `<Date>${o.date}</Date>` : ''}<Description>d &amp; e</Description></RegistrationInfo>
  <Triggers>${o.triggers ?? '<LogonTrigger><Enabled>true</Enabled></LogonTrigger>'}</Triggers>
  <Principals><Principal id="Author">${o.user ? `<UserId>${o.user}</UserId>` : ''}${o.group ? `<GroupId>${o.group}</GroupId>` : ''}<LogonType>InteractiveToken</LogonType>${o.runLevel ? `<RunLevel>${o.runLevel}</RunLevel>` : ''}</Principal></Principals>
  <Settings><Enabled>${o.enabled === false ? 'false' : 'true'}</Enabled><Hidden>${o.hidden ? 'true' : 'false'}</Hidden></Settings>
  <Actions Context="Author">${o.actions ?? '<Exec><Command>C:\\Program Files\\App\\a.exe</Command><Arguments>/s</Arguments></Exec>'}</Actions>
</Task>`;
const exec = (cmd: string, args = '') => `<Exec><Command>${cmd}</Command><Arguments>${args}</Arguments></Exec>`;
const analyze = (o: Opt) => analyzeTask(parseTaskXml(task(o), 'f.xml').tasks[0]);
const rules = (o: Opt) => analyze(o).findings.map((f) => f.rule);

describe('helpers', () => {
  it('parses ISO durations', () => {
    expect(parseIsoDuration('PT5M')).toBe(300);
    expect(parseIsoDuration('PT1H30M')).toBe(5400);
    expect(parseIsoDuration('P1D')).toBe(86400);
    expect(parseIsoDuration('P1DT2H')).toBe(93600);
    expect(parseIsoDuration('PT30S')).toBe(30);
    expect(parseIsoDuration('P')).toBeUndefined();
    expect(parseIsoDuration('PT')).toBeUndefined();
    expect(parseIsoDuration('5 minutes')).toBeUndefined();
    expect(parseIsoDuration(undefined)).toBeUndefined();
  });
  it('places zone-less task times only when an offset is given', () => {
    // date -u -d '2024-03-05 10:11:12' +%s -> 1709633472
    expect(taskTimeMs('2024-03-05T10:11:12', null)).toBeUndefined();
    expect(taskTimeMs('2024-03-05T10:11:12', 0)).toBe(1709633472000);
    // 10:11:12 at UTC+05:30 is 04:41:12 UTC
    expect(taskTimeMs('2024-03-05T10:11:12', 330)).toBe(1709633472000 - 330 * 60_000);
    expect(taskTimeMs('2024-03-05T10:11:12Z', null)).toBe(1709633472000);
    expect(taskTimeMs('2024-03-05T11:11:12+01:00', null)).toBe(1709633472000);
    expect(taskTimeMs('2024-03-05T10:11:12.1234567', 0)).toBe(1709633472123);
    expect(taskTimeMs('garbage', 0)).toBeUndefined();
  });
  it('classifies the principal', () => {
    expect(privilegeOf('S-1-5-18', '', '')).toBe('system');
    expect(privilegeOf('NT AUTHORITY\\SYSTEM', '', '')).toBe('system');
    expect(privilegeOf('S-1-5-19', '', '')).toBe('service');
    expect(privilegeOf('', 'S-1-5-32-544', '')).toBe('admin');
    expect(privilegeOf('CORP\\bob', '', 'HighestAvailable')).toBe('elevated');
    expect(privilegeOf('CORP\\bob', '', 'LeastPrivilege')).toBe('user');
    expect(privilegeOf('', '', '')).toBe('unknown');
  });
});

describe('parseTaskXml', () => {
  it('reads registration, principal, settings, triggers and actions', () => {
    const xml = task({
      uri: '\\Updater',
      date: '2024-03-05T10:11:12',
      user: 'S-1-5-18',
      runLevel: 'HighestAvailable',
      hidden: true,
      triggers: '<TimeTrigger><StartBoundary>2024-03-05T10:00:00</StartBoundary><Repetition><Interval>PT5M</Interval><Duration>P1D</Duration></Repetition><Enabled>true</Enabled></TimeTrigger><BootTrigger><Delay>PT30S</Delay></BootTrigger>',
      actions: exec('C:\\Windows\\System32\\cmd.exe', '/c echo a &amp; b') + '<ComHandler><ClassId>{1234}</ClassId></ComHandler>',
    });
    const r = parseTaskXml(xml, 'f.xml');
    expect(r.notes).toEqual([]);
    const t = r.tasks[0];
    expect(t).toMatchObject({ uri: '\\Updater', author: 'CORP\\admin', date: '2024-03-05T10:11:12', description: 'd & e', enabled: true, hidden: true, runAs: 'S-1-5-18', runLevel: 'HighestAvailable', privilege: 'system', origin: 'xml' });
    expect(t.triggers).toHaveLength(2);
    expect(t.triggers[0]).toMatchObject({ kind: 'One time', repeatEvery: 'PT5M', repeatEverySec: 300, start: '2024-03-05T10:00:00', enabled: true });
    expect(t.triggers[1]).toMatchObject({ kind: 'At startup', delay: 'PT30S' });
    expect(t.actions[0]).toEqual({ kind: 'Exec', command: 'C:\\Windows\\System32\\cmd.exe', args: '/c echo a & b', workingDir: '' });
    expect(t.actions[1]).toMatchObject({ kind: 'ComHandler', classId: '{1234}' });
  });

  it('names a single file after the file when it has no URI, and a multi-task export from its comments', () => {
    expect(parseTaskXml(task(), 'MyTask', 1).tasks[0].uri).toBe('MyTask');
    const inner = (u: string) => task({ author: u }).replace(/<\?xml[^>]*\?>\s*/, '');
    const bundle = `<?xml version="1.0" encoding="UTF-16"?>\n<Tasks>\n<!-- \\Folder\\One -->\n${inner('a')}\n<!-- \\Folder\\Two -->\n${inner('b')}\n${inner('c')}\n</Tasks>`;
    const r = parseTaskXml(bundle, 'export.xml');
    expect(r.tasks.map((t) => t.uri)).toEqual(['\\Folder\\One', '\\Folder\\Two', 'export.xml #3']);
    expect(r.tasks.map((t) => t.id)).toEqual([1, 2, 3]);
  });

  it('prefers the URI over a comment', () => {
    const inner = task({ uri: '\\Real' }).replace(/<\?xml[^>]*\?>\s*/, '');
    expect(parseTaskXml(`<!-- \\Comment -->${inner}`, 'f').tasks[0].uri).toBe('\\Real');
  });

  it('treats missing Enabled/Hidden as enabled and not hidden, and reads disabled triggers', () => {
    const t = parseTaskXml('<Task><Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers><Actions><Exec><Command>a.exe</Command></Exec></Actions></Task>', 'f').tasks[0];
    expect(t.enabled).toBe(true);
    expect(t.hidden).toBe(false);
    expect(t.triggers[0].enabled).toBe(false);
  });

  it('reports input with no tasks', () => {
    expect(parseTaskXml('<Event><System/></Event>', 'f').notes.join(' ')).toMatch(/No <Task> definitions/);
    expect(parseTasks('hello', 'f').notes.join(' ')).toMatch(/neither Task Scheduler XML/);
  });
});

describe('parseTaskCsv', () => {
  const H = '"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Start In","Comment","Scheduled Task State","Idle Time","Power Management","Run As User","Schedule Type","Start Time","Repeat: Every"';
  const row = (name: string, run: string, user: string, state = 'Enabled', sched = 'At logon time') => `"PC1","${name}","N/A","Ready","Interactive/Background","11/30/1999 12:00:00 AM","267011","CORP\\a","${run}","N/A","N/A","${state}","N/A","N/A","${user}","${sched}","N/A","N/A"`;
  it('reads rows, splits the command, merges repeated task rows and skips repeated headers', () => {
    const csv = [H, row('\\A', 'C:\\Program Files\\X\\x.exe /s', 'SYSTEM'), row('\\A', 'C:\\Program Files\\X\\x.exe /s', 'SYSTEM', 'Enabled', 'Daily'), H, row('\\B', 'COM handler', 'Users', 'Disabled')].join('\r\n');
    const r = parseTaskCsv(csv, 'q.csv');
    expect(r.tasks).toHaveLength(2);
    const a = r.tasks[0];
    expect(a).toMatchObject({ uri: '\\A', origin: 'csv', runAs: 'SYSTEM', privilege: 'system', enabled: true, lastResult: '267011', status: 'Ready' });
    expect(a.actions[0]).toEqual({ kind: 'Exec', command: 'C:\\Program Files\\X\\x.exe', args: '/s', workingDir: '' });
    expect(a.triggers.map((t) => t.kind)).toEqual(['At logon time', 'Daily']);
    expect(r.tasks[1]).toMatchObject({ uri: '\\B', enabled: false });
    expect(r.tasks[1].actions[0].kind).toBe('ComHandler');
    expect(r.notes.join(' ')).toMatch(/no hidden flag/);
  });
  it('explains when the header is missing', () => {
    expect(parseTaskCsv('a,b\n1,2', 'q.csv').notes.join(' ')).toMatch(/English column names/);
  });
  it('detects the format', () => {
    expect(detectTaskFormat(task())).toBe('xml');
    expect(detectTaskFormat(H)).toBe('csv');
    expect(detectTaskFormat('nothing')).toBe('unknown');
  });
});

describe('analyzeTask rules', () => {
  it('benign vendor task has no findings above info', () => {
    const a = analyze({ uri: '\\Vendor\\Update', user: 'S-1-5-18', actions: exec('C:\\Program Files\\Vendor\\u.exe', '/check') });
    expect(isFlagged(a)).toBe(false);
  });
  it('flags an elevated task whose program is user-writable, via path or arguments', () => {
    expect(rules({ user: 'S-1-5-18', actions: exec('C:\\Users\\bob\\AppData\\Roaming\\a.exe') })).toContain('st.privileged-writable');
    expect(rules({ user: 'S-1-5-18', actions: exec('powershell.exe', '-File C:\\ProgramData\\x\\a.ps1') })).toContain('st.privileged-writable');
    expect(rules({ group: 'S-1-5-32-544', actions: exec('\\\\srv\\share\\a.exe') })).toContain('st.privileged-writable');
    expect(rules({ user: 'CORP\\bob', runLevel: 'LeastPrivilege', actions: exec('C:\\Users\\bob\\AppData\\Roaming\\a.exe') })).not.toContain('st.privileged-writable');
    expect(rules({ user: 'S-1-5-18', actions: exec('C:\\Windows\\System32\\cmd.exe', '/c dir') })).not.toContain('st.privileged-writable');
    // the generic location finding is still reported for the ordinary-user case
    expect(rules({ user: 'CORP\\bob', actions: exec('C:\\Users\\bob\\AppData\\Roaming\\a.exe') })).toContain('win.exec-user-writable');
  });
  it('flags a Microsoft-folder task that runs something from outside Windows', () => {
    expect(rules({ uri: '\\Microsoft\\Windows\\Defrag\\Evil', actions: exec('C:\\Tools\\a.exe') })).toContain('st.ms-folder-foreign');
    expect(rules({ uri: '\\Microsoft\\Windows\\Defrag\\Evil', actions: exec('C:\\Users\\bob\\AppData\\a.exe') })).toContain('st.ms-folder-foreign');
    expect(rules({ uri: '\\Microsoft\\Windows\\Defrag\\ScheduledDefrag', actions: exec('%windir%\\system32\\defrag.exe', '-c -h') })).not.toContain('st.ms-folder-foreign');
    expect(rules({ uri: '\\Microsoft\\Windows\\Windows Defender\\Scan', actions: exec('C:\\Program Files\\Windows Defender\\MpCmdRun.exe', '-Scan') })).not.toContain('st.ms-folder-foreign');
    expect(rules({ uri: '\\Vendor\\Task', actions: exec('C:\\Tools\\a.exe') })).not.toContain('st.ms-folder-foreign');
    expect(rules({ uri: '\\Microsoft\\Windows\\X\\Y', actions: exec('powershell.exe', '-nop') })).not.toContain('st.ms-folder-foreign');
  });
  it('flags hidden, disabled, autostart, event triggers and fast repeats', () => {
    expect(rules({ hidden: true })).toContain('st.hidden');
    expect(rules({})).not.toContain('st.hidden');
    expect(rules({ enabled: false })).toContain('st.disabled');
    expect(rules({})).toContain('st.autostart');
    expect(rules({ triggers: '<CalendarTrigger><StartBoundary>2024-01-01T00:00:00</StartBoundary></CalendarTrigger>' })).not.toContain('st.autostart');
    expect(rules({ triggers: '<EventTrigger><Subscription>&lt;QueryList&gt;&lt;/QueryList&gt;</Subscription></EventTrigger>' })).toContain('st.event-trigger');
    const rep = (i: string) => `<TimeTrigger><Repetition><Interval>${i}</Interval></Repetition></TimeTrigger>`;
    expect(rules({ triggers: rep('PT1M') })).toContain('st.frequent-repeat');
    expect(rules({ triggers: rep('PT5M') })).toContain('st.frequent-repeat');
    expect(rules({ triggers: rep('PT6M') })).not.toContain('st.frequent-repeat');
    expect(rules({ triggers: rep('PT1H') })).not.toContain('st.frequent-repeat');
    expect(rules({ triggers: '<LogonTrigger><Enabled>false</Enabled></LogonTrigger>' })).not.toContain('st.autostart');
  });
  it('reports COM handlers, deprecated actions and missing actions', () => {
    expect(rules({ actions: '<ComHandler><ClassId>{ABC}</ClassId></ComHandler>' })).toEqual(expect.arrayContaining(['st.com-handler']));
    expect(rules({ actions: '<ComHandler><ClassId>{ABC}</ClassId></ComHandler>' })).not.toContain('st.no-action');
    expect(rules({ actions: '<ShowMessage><Title>t</Title><Body>b</Body></ShowMessage>' })).toEqual(expect.arrayContaining(['st.deprecated-action', 'st.no-action']));
    expect(rules({ actions: '' })).toContain('st.no-action');
  });
  it('runs the command rules on command plus arguments and decodes encoded commands', () => {
    // UTF-16LE base64 of: whoami /priv
    const enc = Buffer.from('whoami /priv', 'utf16le').toString('base64');
    const a = analyze({ user: 'S-1-5-18', actions: exec('powershell.exe', `-NoP -W Hidden -Enc ${enc}`) });
    const ids = a.findings.map((f) => f.rule);
    expect(ids).toEqual(expect.arrayContaining(['win.ps-encoded', 'win.ps-hidden-window', 'win.recon-command']));
    expect(a.decoded[0].text).toBe('whoami /priv');
    expect(a.severity).toBe('high');
  });
  it('flags a system-process name outside Windows', () => {
    expect(rules({ actions: exec('C:\\ProgramData\\svchost.exe') })).toEqual(expect.arrayContaining(['win.masquerade', 'win.exec-user-writable']));
  });
  it('places the registration time only with a zone or offset', () => {
    const t = parseTaskXml(task({ date: '2024-03-05T10:11:12' }), 'f').tasks[0];
    expect(analyzeTask(t).registeredMs).toBeUndefined();
    expect(analyzeTask(t, { offsetMinutes: 0 }).registeredMs).toBe(1709633472000);
  });
  it('every task rule has a why and an innocent explanation', () => {
    for (const r of TASK_RULES) {
      expect(r.why.length).toBeGreaterThan(30);
      expect(r.benign.length).toBeGreaterThan(15);
      expect(r.id).toMatch(/^st\.[a-z-]+$/);
    }
  });
});

describe('diffTasks', () => {
  const mk = (name: string, o: Opt = {}) => parseTaskXml(task({ uri: name, ...o }), 'f').tasks[0];
  it('reports added, removed and changed tasks, ignoring case in the path', () => {
    const base = [mk('\\Keep'), mk('\\Gone'), mk('\\Edit', { actions: exec('C:\\a.exe', '/x') }), mk('\\Same2', { hidden: false })];
    const cur = [mk('\\keep'), mk('\\New'), mk('\\Edit', { actions: exec('C:\\a.exe', '/y'), user: 'S-1-5-18', hidden: true }), mk('\\Same2')];
    const d = diffTasks(base, cur);
    expect(d.map((c) => `${c.kind}:${c.uri}`)).toEqual(['added:\\New', 'changed:\\Edit', 'removed:\\Gone']);
    const ch = d.find((c) => c.kind === 'changed');
    expect(ch?.changes.join(' | ')).toMatch(/Action: “c:\\a\.exe \/x” → “c:\\a\.exe \/y”/);
    expect(ch?.changes.join(' | ')).toMatch(/Hidden: false → true/);
  });
  it('is empty for identical sets', () => {
    expect(diffTasks([mk('\\A')], [mk('\\A')])).toEqual([]);
  });
});

describe('hostile input', () => {
  it('stays linear on many comment-less tasks and on repeated comment openers', () => {
    const one = '<Task><Actions><Exec><Command>a.exe</Command></Exec></Actions></Task>';
    for (const text of [one.repeat(5000), '<!--'.repeat(40_000) + one, '<Task '.repeat(30_000), `<!-- \\x -->${one}`.repeat(3000)]) {
      const t = performance.now();
      parseTaskXml(text, 'f');
      expect(performance.now() - t).toBeLessThan(2500);
    }
  });
});
