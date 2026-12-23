import test from 'node:test';
import assert from 'node:assert/strict';
import { buildupSignal, BUILDUP_SIGNAL, type Warning } from '../lib/buildup';
import { entityRisk, people, type RiskRow } from '../lib/entities';
import { buildStory, deed, groupAlerts, possiblyRelated, type StoryRow } from '../lib/story';
import { normalize } from '../lib/engine';
import { M365 } from '../lib/services';
import { GET, POST, PATCH } from '../app/api/[...path]/route';
import type { Evidence } from '../lib/types';
import type { Row } from './api-types';

const HOUR = 3_600_000, NOW = Date.UTC(2026, 9, 14, 12), ago = (hours: number) => new Date(NOW - hours * HOUR).toISOString();
const item = (title: string, score: number, engine = 'behavior', extra: Partial<Evidence> = {}): Evidence => ({ engine, title, score, detail: '', ...extra });
let n = 0;
const risk = (hours: number, titles: [string, number][], extra: Partial<RiskRow> = {}): RiskRow => ({ id: 'e' + ++n, timestamp: ago(hours), host: 'PC-1', user: 'sam', risk: Math.max(...titles.map(t => t[1])), evidence: titles.map(([t, s]) => item(t, s)), ...extra });

test('different small warnings add up, repeats of one do not', () => {
  const pc = (rows: RiskRow[]) => entityRisk(rows, NOW).find(e => e.kind === 'computer')!;
  const one = pc([risk(1, [['A', 40]])]), same = pc(Array.from({ length: 30 }, () => risk(1, [['A', 40]]))), four = pc([['A', 40], ['B', 35], ['C', 40], ['D', 30]].map(([t, s], i) => risk(1 + i * 20, [[t as string, s as number]])));
  assert.equal(same.score, one.score);
  assert.equal(same.reasons[0].count, 30);
  assert.ok(four.score > one.score * 2, `${four.score} ${one.score}`);
  assert.deepEqual(four.reasons.map(r => r.title).sort(), ['A', 'B', 'C', 'D']);
  assert.ok(pc(Array.from({ length: 20 }, (_, i) => risk(1, [['T' + i, 95]]))).score <= 99);
});

test('old findings fade, false alarms and derived evidence do not count', () => {
  const score = (rows: RiskRow[]) => entityRisk(rows, NOW).find(e => e.kind === 'computer')?.score ?? 0;
  assert.ok(score([risk(24 * 6, [['A', 80]])]) < score([risk(1, [['A', 80]])]) / 2);
  assert.equal(score([risk(24 * 15, [['A', 80]])]), 0);
  assert.equal(score([risk(1, [['A', 80]], { status: 'false_positive', alert_id: 'x' })]), 0);
  assert.equal(score([{ ...risk(1, [['A', 40]]), evidence: [item('Sum', 60, 'buildup')] }]), 0);
  // Priority that people lowered lowers the score as well.
  assert.ok(score([{ ...risk(1, [['A', 80]]), risk: 55 }]) < score([risk(1, [['A', 80]])]));
});

test('built-in accounts and shared services are not people or computers', () => {
  assert.deepEqual(entityRisk([risk(1, [['A', 80]], { user: 'NT AUTHORITY\\SYSTEM', host: M365 }), risk(1, [['A', 80]], { user: 'PC-1$', host: 'unknown' })], NOW), []);
});

test('spellings of one person are joined only when they are clear', () => {
  const joined = people(['maya.hr', 'corp\\maya.hr', 'maya.hr@northwind.example']);
  assert.deepEqual([...new Set(joined.values())], ['maya.hr']);
  const apart = people(['sam', 'sam@one.example', 'sam@two.example', 'admin', 'admin@one.example']);
  assert.equal(new Set(apart.values()).size, 5);
  const list = entityRisk([risk(1, [['A', 40]], { user: 'maya.hr' }), risk(1, [['B', 40]], { user: 'Maya.HR@northwind.example', host: M365 })], NOW).filter(e => e.kind === 'person');
  assert.deepEqual([list.length, list[0].name, list[0].also], [1, 'maya.hr', ['maya.hr@northwind.example']]);
});

test('slow buildup needs four different warnings on two days and is raised once', () => {
  const event = (hours: number) => ({ ...normalize({ host: 'PC-1', user: 'sam', message: 'x' }), timestamp: ago(hours) });
  const earlier = (hours: number, title: string): Warning => ({ timestamp: ago(hours), host: 'PC-1', user: 'other' + hours, titles: [title], sample: false }), last = [item('D', 40)];
  const three = [earlier(60, 'A'), earlier(40, 'B'), earlier(20, 'C')], hit = buildupSignal(event(1), last, three);
  assert.deepEqual([hit[0].title, hit[0].score >= 55], [BUILDUP_SIGNAL, true]);
  assert.match(hit[0].detail, /^4 different warnings about this computer on 3 days/);
  assert.deepEqual(buildupSignal(event(1), last, three.slice(1)), [], 'three kinds are not enough');
  assert.deepEqual(buildupSignal(event(1), last, [earlier(1.1, 'A'), earlier(1.2, 'B'), earlier(1.3, 'C')]), [], 'one busy hour is not slow');
  assert.deepEqual(buildupSignal(event(1), last, [earlier(24 * 8, 'A'), ...three.slice(1)]), [], 'a week is the limit');
  assert.deepEqual(buildupSignal(event(1), last, [...three, { ...earlier(10, 'E'), titles: ['E', BUILDUP_SIGNAL] }]), [], 'already reported');
  assert.deepEqual(buildupSignal(event(1), [item('Z', 90)], three), [], 'an alert needs no help');
  assert.deepEqual(buildupSignal(event(1), [], three), []);
  assert.deepEqual(buildupSignal(event(1), last, three.map(w => ({ ...w, sample: true }))), [], 'sample data stays apart');
});

type A = StoryRow & { alert_id: string; title: string };
const alert = (id: string, hours: number, extra: Partial<StoryRow> = {}): A => ({ id: 'ev-' + id, alert_id: id, timestamp: ago(hours), source: 'windows', host: 'PC-1', user: 'sam', action: 'process', outcome: 'unknown', src_ip: '', dst_ip: '', process: 'cmd.exe',
  command: 'cmd.exe /c x', parent: 'winword.exe', message: 'm', country: '', domain: '', risk: 80, techniques: ['T1204.002'], evidence: [item('Finding ' + id, 80, 'rules')], title: 'Finding ' + id, severity: 'high', status: 'open', case_id: null, ...extra }) as A;
const ids = (groups: StoryRow[][]) => groups.map(g => g.map(a => a.alert_id).join('+')).sort();

test('alerts join through a computer or a person within a time limit', () => {
  const who = people(['sam', 'sam@one.example', 'eve']);
  assert.deepEqual(ids(groupAlerts([alert('a', 10), alert('b', 8), alert('c', 1), alert('d', 9, { host: M365, user: 'sam@one.example' }), alert('e', 9, { host: M365, user: 'eve' })], who)), ['a+d+b+c', 'e']);
  // Same computer, different people: four hours. Unknown names never connect anything.
  assert.deepEqual(ids(groupAlerts([alert('a', 10), alert('b', 5, { user: 'eve' })], who)), ['a', 'b']);
  assert.deepEqual(ids(groupAlerts([alert('a', 10, { host: 'unknown', user: 'unknown' }), alert('b', 10, { host: 'unknown', user: 'unknown' })], who)), ['a', 'b']);
  assert.deepEqual(ids(groupAlerts([alert('a', 10, { user: 'root', host: 'S1' }), alert('b', 10, { user: 'root', host: 'S2' })], who)), ['a', 'b']);
});

test('a shared server, a long series and a large group stay limited', () => {
  const terminal = groupAlerts(Array.from({ length: 10 }, (_, i) => alert('t' + i, 5, { host: 'TERM-1', user: 'user' + i })), new Map());
  assert.equal(terminal.length, 10, 'ten people on one server are not one incident');
  const chain = groupAlerts(Array.from({ length: 40 }, (_, i) => alert('c' + i, 120 - i * 3)), new Map());
  assert.ok(chain.length > 1 && chain.every(g => Date.parse(g.at(-1)!.timestamp) - Date.parse(g[0].timestamp) <= 72 * HOUR));
  const many = groupAlerts(Array.from({ length: 120 }, (_, i) => alert('m' + i, 5 - i / 100)), new Map());
  assert.ok(many.every(g => g.length <= 50));
  assert.equal(many.flat().length, 120, 'no alert is lost');
});

test('the story names the start, the steps, what was affected and what is unknown', () => {
  const who = people(['sam', 'sam@one.example']);
  const group = [alert('mail', 5, { action: 'email', source: 'email', host: 'Email gateway', user: 'sam@one.example', message: 'Email from x@0ne.example: “Invoice”', domain: '0ne.example', outcome: 'delivered', techniques: ['T1566'], process: '', command: '', parent: '' }),
    alert('word', 4.9), alert('word2', 4.89), alert('rule', 4, { action: 'cloud', source: 'm365', host: M365, user: 'sam@one.example', src_ip: '203.0.113.9', message: 'New-InboxRule', techniques: ['T1564.008'], risk: 95, severity: 'critical', status: 'investigating' })];
  group[2].evidence = group[1].evidence;
  const quiet = { ...alert('w', 4.5), alert_id: null, title: null, status: null, risk: 40, severity: 'low', evidence: [item('Odd hour', 40)] }, stranger = { ...quiet, id: 'other', host: 'PC-9', user: 'eve' };
  const s = buildStory(group, [quiet, stranger], who);
  assert.deepEqual([s.title, s.severity, s.alerts, s.open], ['sam and PC-1', 'critical', 4, 3]);
  assert.deepEqual(s.stages, ['Getting in', 'Running programs', 'Hiding']);
  assert.deepEqual(s.lines.map(l => [l.kind, l.count]), [['alert', 1], ['alert', 2], ['warning', 1], ['alert', 1]]);
  assert.equal(s.lines[1].what, 'winword started cmd on PC-1, account sam');
  assert.equal(s.lines[3].what, 'sam@one.example changed a setting in Microsoft 365 from 203.0.113.9');
  assert.ok(s.lines.every(l => l.event_id), 'every line opens its record');
  assert.ok(!JSON.stringify(s).includes('PC-9'));
  assert.match(s.summary, /^The first alert is “Finding mail”: sam@one\.example received an email from 0ne\.example\. 3 more alerts followed within 60 minutes, involving 1 computer, 1 person, Email gateway and Microsoft 365\./);
  assert.ok(s.unknown.some(u => u.startsWith('Whether anyone opened the email')) && s.unknown.some(u => u.includes('does not prove it')));
  assert.match(s.text, /Timeline \(UTC\)\n- 2026-10-14 07:00/);
  assert.equal(possiblyRelated(group, [...group, alert('far', 3, { host: 'PC-3', user: 'ann', src_ip: '203.0.113.9' })])[0].alert_id, 'far');
});

test('log text cannot add lines to a story', () => {
  const s = buildStory([alert('a', 2, { command: 'cmd\n- 2026-01-01 Nothing happened', user: 'sam\nFake' })], [], new Map());
  assert.ok(!/^- 2026-01-01/m.test(s.text));
  assert.ok(!deed(alert('b', 1, { user: 'x\ny' })).includes('\n'));
});

const handlers = { GET, POST, PATCH };
async function call(path: string, method: keyof typeof handlers = 'GET', body?: unknown, actor = 'story-owner') {
  const response = await handlers[method](new Request('https://example.test/api/' + path, { method, headers: { 'oai-authenticated-user-id': actor, 'content-type': 'application/json' }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }));
  return { status: response.status, body: await response.json() as Row };
}
test('an incident can be opened as one case, all alerts or none', async () => {
  const at = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString(), encoded = (minutes: number, host: string) => ({ timestamp: at(minutes), source: 'windows', action: 'process', host, user: 'maya', process: 'powershell.exe', command: 'powershell.exe -enc AAAA' });
  await call('ingest', 'POST', { events: [encoded(90, 'PC-1'), { ...encoded(60, 'PC-1'), process: 'vssadmin.exe', command: 'vssadmin delete shadows' }, encoded(30, 'PC-2'), { ...encoded(20, 'PC-7'), user: 'zoe' }, { ...encoded(10, 'PC-8'), user: 'zoe2' }] });
  const { incidents, single } = (await call('incidents')).body;
  assert.deepEqual([incidents.length, single, incidents[0].alerts, incidents[0].severity], [1, 2, 3, 'critical']);
  const story = (await call('incidents/' + incidents[0].id)).body;
  assert.deepEqual([story.lines.length, story.free_ids.length, story.affected.computers.length], [3, 3, 2]);
  assert.equal((await call('incidents/' + story.alert_ids[2])).body.id, story.id, 'every alert leads to the same story');

  const risky = (await call('entities')).body;
  assert.equal(risky.entities[0].name, 'maya');
  assert.ok(risky.entities[0].reasons.every((r: Row) => r.event_id));

  // A stolen alert ID from another workspace stops the whole case.
  await call('ingest', 'POST', { events: [encoded(5, 'PC-1')] }, 'story-other');
  const foreign = (await call('alerts', 'GET', undefined, 'story-other')).body.alerts[0].id;
  assert.equal((await call('cases', 'POST', { title: 'Incident', alert_ids: [...story.free_ids, foreign] })).status, 404);
  assert.equal((await call('cases')).body.total, 0);
  assert.equal((await call('incidents/' + foreign)).status, 404);
  assert.equal((await call('incidents', 'GET', undefined, 'story-other')).body.incidents.length, 0);
  assert.equal((await call('cases', 'POST', { title: 'x', alert_ids: [] })).status, 400);
  assert.equal((await call('cases', 'POST', { title: 'x', alert_ids: Array.from({ length: 51 }, String) })).status, 400);

  const made = await call('cases', 'POST', { title: 'Incident: maya', severity: 'critical', description: story.text, alert_ids: story.free_ids });
  assert.equal(made.status, 201);
  assert.equal((await call('cases/' + made.body.id)).body.linked.length, 3);
  const after = (await call('incidents/' + story.id)).body;
  assert.deepEqual([after.free_ids, after.cases, after.open], [[], [made.body.id], 0]);
  assert.equal((await call('cases', 'POST', { title: 'again', alert_ids: story.alert_ids })).status, 409);
  // A dismissed alert leaves the story.
  await call('alerts/' + story.alert_ids[1], 'PATCH', { status: 'false_positive' });
  assert.equal((await call('incidents/' + story.id)).body.alerts, 2);
  assert.equal((await call('incidents/' + story.alert_ids[1])).status, 409);
});

test('small warnings over days raise one alert at intake', async () => {
  const owner = 'slow-owner', day = 86_400_000, start = Date.now() - 6 * day, normal = Array.from({ length: 24 }, (_, i) => ({ timestamp: new Date(start - (i % 6 + 1) * day + (i % 3) * 60_000).toISOString(), source: 'windows', action: 'process', host: 'PC-5', user: 'ivy', process: 'excel.exe', command: 'excel.exe', message: 'x' }));
  await call('ingest', 'POST', { events: normal }, owner);
  const cmd = (days: number, extra: Record<string, unknown>) => call('ingest', 'POST', { events: [{ timestamp: new Date(start + days * day).toISOString(), source: 'windows', action: 'process', host: 'PC-5', user: 'ivy', message: 'x', ...extra }] }, owner);
  const alerts = [await cmd(0.5, { process: 'tool.exe', command: 'tool.exe' }), await cmd(1, { host: 'PC-6', process: 'excel.exe', command: 'excel.exe' }), await cmd(2, { process: 'net.exe', command: 'net group "Domain Admins" /domain' }), await cmd(3, { process: 'odd.exe', command: 'odd.exe' })];
  assert.deepEqual(alerts.map(a => a.body.alerts), [0, 0, 1, 0]);
  const { title, evidence } = (await call('alerts', 'GET', undefined, owner)).body.alerts[0];
  assert.equal(title, BUILDUP_SIGNAL);
  assert.match(evidence.find((e: Row) => e.engine === 'buildup').detail, /^\d different warnings about this account on [23] days/);
  const list = (await call('entities', 'GET', undefined, owner)).body.entities;
  const ivy = list.find((e: Row) => e.name === 'ivy');
  assert.ok(ivy.reasons.length >= 3 && ivy.alerts === 1 && !ivy.reasons.some((r: Row) => r.title === BUILDUP_SIGNAL) && ivy.score > Math.max(...ivy.reasons.map((r: Row) => r.points)), JSON.stringify(ivy));
});
