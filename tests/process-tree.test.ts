import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze, normalize } from '../lib/engine';
import { ancestors, buildTree, DOCUMENT_SIGNAL, lineageSignals, parentOf, programName, REMOTE_SIGNAL, SYSTEM_SIGNAL, TRACED_SIGNAL,
  TREE_CHILDREN, WEB_SIGNAL, type ProcessStart, type TreeNode, type TreeRow } from '../lib/process-tree';
import { GET, POST } from '../app/api/[...path]/route';
import type { ApiBody, Row } from './api-types';

const sysmon = (extra: Record<string, unknown>) => normalize({ EventID: 1, source: 'windows', Computer: 'LAB-01', ...extra });
const titles = (event: ReturnType<typeof normalize>, above: ProcessStart[] = []) => lineageSignals(event, above).map(e => e.title);

test('parent program and process identity are read from Sysmon, Windows 4688, Winlogbeat and ECS records', () => {
  const guid = '{365ABB72-DFAD-5C67-0000-0010E0811500}', parentGuid = '{365abb72-d92a-5c67-0000-0010cb580900}';
  const a = sysmon({ Image: 'C:\\Windows\\System32\\whoami.exe', ParentImage: 'C:\\Windows\\System32\\cmd.exe', ProcessGuid: guid, ParentProcessGuid: parentGuid, ProcessId: '2312', ParentProcessId: '3904' });
  assert.deepEqual([a.parent, a.process_id, a.parent_id], ['C:\\Windows\\System32\\cmd.exe', 'guid:365abb72-dfad-5c67-0000-0010e0811500', 'guid:365abb72-d92a-5c67-0000-0010cb580900']);
  // In event 4688, ProcessId is the program that started the new one.
  const b = normalize({ EventID: 4688, NewProcessId: '0x1a4', ProcessId: '0x10', NewProcessName: 'C:\\a.exe', ParentProcessName: 'C:\\b.exe' });
  assert.deepEqual([b.parent, b.process_id, b.parent_id], ['C:\\b.exe', 'pid:420', 'pid:16']);
  const c = normalize({ winlog: { event_id: 1, event_data: { Image: 'x.exe', ParentImage: 'y.exe', ProcessId: '7', ParentProcessId: '8' } } });
  assert.deepEqual([c.parent, c.process_id, c.parent_id], ['y.exe', 'pid:7', 'pid:8']);
  const d = normalize({ process: { name: 'sh', pid: 9, command_line: 'sh -c id', parent: { name: 'nginx', pid: 4 } }, event: { category: 'process_creation' }, host: { os: { type: 'linux' } } });
  assert.deepEqual([d.parent, d.process_id, d.parent_id], ['nginx', 'pid:9', 'pid:4']);
});

test('records that are not process starts carry no process identity', () => {
  // Sysmon network events and process endings reuse the same field names.
  for (const EventID of [3, 5, 4624]) {
    const e = normalize({ EventID, Image: 'C:\\a.exe', ProcessGuid: 'a'.repeat(32), ProcessId: '5', ParentImage: 'winword.exe', message: 'x' });
    assert.deepEqual([e.parent, e.process_id, e.parent_id], ['', '', ''], String(EventID));
  }
  const empty = sysmon({ Image: 'a.exe', ProcessGuid: '{00000000-0000-0000-0000-000000000000}', ProcessId: '0' });
  assert.equal(empty.process_id, '');
});

test('the same command is judged by the program that started it', () => {
  const whoami = (ParentImage: string) => analyze(sysmon({ Image: 'C:\\Windows\\System32\\whoami.exe', CommandLine: 'whoami', ParentImage }));
  const word = whoami('C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE');
  assert.equal(word.title, DOCUMENT_SIGNAL);
  assert.ok(word.risk >= 55 && word.techniques.includes('T1204.002'));
  assert.match(word.evidence[0].detail, /^winword started whoami\./);
  assert.equal(whoami('C:\\Windows\\System32\\cmd.exe').risk, 0);
  assert.equal(whoami('').risk, 0);
  assert.deepEqual(titles(sysmon({ Image: 'splwow64.exe', ParentImage: 'winword.exe' })), [], 'a printer helper is normal');
});

test('web servers, remote management and disguised system programs are recognised', () => {
  assert.deepEqual(titles(sysmon({ Image: 'cmd.exe', ParentImage: 'c:\\windows\\system32\\inetsrv\\w3wp.exe' })), [WEB_SIGNAL]);
  assert.deepEqual(titles(normalize({ source: 'linux', action: 'process', process: '/bin/sh', command: 'sh -c id', parent_process: '/usr/sbin/nginx' })), [WEB_SIGNAL]);
  const remote = analyze(sysmon({ Image: 'powershell.exe', CommandLine: 'powershell.exe Get-Service', ParentImage: 'WmiPrvSE.exe' }));
  assert.deepEqual(remote.evidence.map(e => e.title), [REMOTE_SIGNAL]);
  assert.ok(remote.risk < 55, 'management tools do this too, so it is context only');
  assert.deepEqual(titles(sysmon({ Image: 'C:\\Users\\Public\\svchost.exe', ParentImage: 'explorer.exe' })), [SYSTEM_SIGNAL]);
  assert.deepEqual(titles(sysmon({ Image: 'svchost.exe', ParentImage: 'C:\\Windows\\System32\\services.exe' })), []);
  assert.deepEqual(titles(sysmon({ Image: 'svchost.exe' })), [], 'an unknown parent is not evidence');
});

const start = (id: string, minute: number, process: string, process_id: string, parent_id = '', parent = ''): TreeRow => ({ id, process, process_id, parent_id, parent,
  timestamp: new Date(Date.UTC(2026, 4, 13, 10, minute)).toISOString(), user: 'u', command: process, risk: 0, severity: 'info', alert_id: null });

test('a chain is followed back to the document, as context below the alert threshold', () => {
  const word = start('w', 1, 'winword.exe', 'pid:10'), shell = start('c', 2, 'cmd.exe', 'pid:20', 'pid:10', 'winword.exe');
  const event = { ...sysmon({ Image: 'whoami.exe', CommandLine: 'whoami', ParentImage: 'cmd.exe', ProcessId: '30', ParentProcessId: '20', timestamp: '2026-05-13T10:03:00Z' }), id: 'x' };
  const above = ancestors(event as ProcessStart, [word, shell]);
  assert.deepEqual(above.map(a => a.id), ['c', 'w']);
  const finding = analyze(event, [], [], [], [], new Set(), undefined, above);
  assert.deepEqual(finding.evidence.map(e => e.title), [TRACED_SIGNAL]);
  assert.match(finding.evidence[0].detail, /winword → cmd → whoami/);
  assert.ok(finding.risk < 55);
  assert.equal(analyze(event, [], [], [], [], new Set(['lineage']), undefined, above).risk, 0);
});

test('a reused process number never links the wrong program', () => {
  const child = start('x', 30, 'whoami.exe', 'pid:9', 'pid:5', 'cmd.exe');
  const other = start('a', 20, 'winword.exe', 'pid:5'), right = start('b', 10, 'cmd.exe', 'pid:5'), later = start('d', 40, 'cmd.exe', 'pid:5');
  assert.equal(parentOf(child, [other, later]), null);
  assert.equal(parentOf(child, [other, right, later])?.id, 'b');
  assert.equal(parentOf({ ...child, timestamp: '2026-05-15T10:00:00.000Z' }, [right]), null, 'older than the window');
});

test('loops end, long lists are shortened and the selected program always stays visible', () => {
  const a = start('a', 1, 'a.exe', 'pid:1', 'pid:2'), b = start('b', 1, 'b.exe', 'pid:2', 'pid:1');
  assert.deepEqual(ancestors(a, [a, b]).map(r => r.id), ['b']);
  assert.ok(buildTree(a, [a, b]).root);
  const shell = start('shell', 1, 'cmd.exe', 'pid:100', 'pid:99', 'explorer.exe');
  const many = Array.from({ length: 30 }, (_, i) => start('n' + i, 2 + i, 'tool' + i + '.exe', 'pid:' + (200 + i), 'pid:100', 'cmd.exe'));
  const { root, shown } = buildTree(many[29], [shell, ...many]);
  assert.deepEqual([root.id, root.name, root.children[0].name], [null, 'explorer', 'cmd']);
  const list = root.children[0].children;
  assert.equal(list.length, TREE_CHILDREN);
  assert.equal(root.children[0].hidden, 30 - TREE_CHILDREN);
  assert.ok(list.some(n => n.current));
  assert.equal(shown, TREE_CHILDREN + 1);
});

test('names are compared without folder, quotes, case or ending', () => {
  for (const path of ['C:\\Windows\\System32\\CMD.EXE', '"C:\\Program Files\\x\\cmd.exe" /c dir', '/bin/cmd', 'cmd.exe']) assert.equal(programName(path), 'cmd');
  for (const path of ['', '-', 'Unknown']) assert.equal(programName(path), '');
});

function client(owner: string) {
  return async (path: string, data?: object) => {
    const handler = data ? POST : GET;
    const r = await handler(new Request('https://example.test/api/' + path, { method: data ? 'POST' : 'GET',
      headers: { 'oai-authenticated-user-id': owner, 'content-type': 'application/json' }, body: data ? JSON.stringify(data) : undefined }));
    return { status: r.status, body: await r.json() as ApiBody };
  };
}
const guid = (n: number) => 'lab-process-' + String(n).padStart(6, '0');
const chain = (host: string, day = 13) => [
  { process: 'winword.exe', parent: 'explorer.exe', n: 1, p: 0 }, { process: 'cmd.exe', parent: 'winword.exe', n: 2, p: 1 },
  { process: 'whoami.exe', parent: 'cmd.exe', n: 3, p: 2 }, { process: 'net.exe', parent: 'cmd.exe', n: 4, p: 2 },
].map(({ process, parent, n, p }) => ({ source: 'windows', action: 'process', host, user: 'lab', process, command: process, parent_process: parent,
  process_guid: guid(n), parent_process_guid: guid(p), timestamp: `2026-05-${day}T10:0${n}:00Z`, message: 'start ' + process }));

test('the stored tree crosses batches and stays inside one computer, scope and workspace', async () => {
  const a = client('tree-owner'), events = chain('LAB-A');
  assert.equal((await a('ingest', { events: events.slice(0, 1) })).body.alerts, 0);
  const second = (await a('ingest', { events: events.slice(1, 2) })).body;
  assert.equal(second.alerts, 1);
  await a('ingest', { events: events.slice(2) });
  // The same identities on another computer and in another workspace are different programs.
  await a('ingest', { events: chain('LAB-B') });
  await client('tree-other')('ingest', { events: chain('LAB-A') });
  const list = (await a('events?host=LAB-A')).body.events as Row[];
  const whoami = list.find(e => e.process === 'whoami.exe')!;
  assert.deepEqual(whoami.evidence.map((e: Row) => e.title), [TRACED_SIGNAL]);
  const { body } = await a('tree/' + whoami.id);
  const flat = (n: TreeNode): string[] => [n.name + (n.current ? '*' : ''), ...n.children.flatMap(flat)];
  assert.deepEqual(flat(body.root), ['explorer', 'winword', 'cmd', 'whoami*', 'net']);
  assert.ok(body.root.children[0].children[0].alert_id);
  assert.equal(body.shown, 4);
  assert.equal((await client('tree-other')('tree/' + whoami.id)).status, 404);
  assert.equal((await a('tree/missing')).status, 404);
});

test('an event without lineage or a host name returns no tree instead of a guess', async () => {
  const a = client('tree-empty');
  const { body } = await a('ingest', { events: [{ message: 'health check' }, { action: 'process', process: 'cmd.exe', command: 'cmd.exe', source: 'windows', host: 'LAB-A' },
    { ...chain('')[3] }, { ...chain('')[1] }] });
  const roots = await Promise.all(body.events.map((e: Row) => a('tree/' + e.id)));
  const by = new Map<string, Row>(await Promise.all((body.events as Row[]).map(async (e, i) => [(await a('events/' + e.id)).body.process, roots[i].body.root] as [string, Row])));
  assert.equal(by.get(''), null);
  assert.equal(by.get('cmd.exe')?.id ?? null, null);
  // The parent's name is still shown, but no stored record is linked without a computer name.
  assert.deepEqual([by.get('net.exe')!.name, by.get('net.exe')!.id], ['cmd', null]);
});
