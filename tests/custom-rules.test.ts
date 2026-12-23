import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze, normalize } from '../lib/engine';
import { draftFrom, LEVELS, matchesCustom, parseRule, toSigma, wildcard, type Draft } from '../lib/custom-rules';
import { GET, POST, PATCH, DELETE } from '../app/api/[...path]/route';
import { env } from './worker-env';
import type { Row } from './api-types';

const base = { title: 'Remote tool in accounting', description: '', source: 'windows', action: 'process', level: 'high', technique: 'T1219', advice: 'Ask the owner',
  when: [{ field: 'process', op: 'endswith', values: ['anydesk.exe', 'teamviewer.exe'] }], except: [{ field: 'user', op: 'is', values: ['helpdesk'] }] };
const event = (extra: Record<string, unknown> = {}) => normalize({ source: 'windows', action: 'process', host: 'PC-1', user: 'sam', process: 'C:\\Tools\\AnyDesk.exe', command: 'AnyDesk.exe --service', message: 'started', ...extra });
const custom = (extra: Record<string, unknown> = {}) => ({ ...parseRule({ ...base, ...extra }), id: 'r1' });

test('a workspace rule matches all lines, any value, no exception, and ignores letter case', () => {
  const rule = custom();
  assert.ok(matchesCustom(event(), rule));
  assert.ok(!matchesCustom(event({ process: 'notepad.exe' }), rule));
  assert.ok(!matchesCustom(event({ user: 'HELPDESK' }), rule), 'the exception wins');
  assert.ok(!matchesCustom(event({ source: 'linux' }), rule));
  const both = custom({ except: [], when: [{ field: 'command', op: 'contains', values: ['--service', 'quiet'], all: true }] });
  assert.ok(!matchesCustom(event(), both));
  assert.ok(matchesCustom(event({ command: 'anydesk --SERVICE --quiet' }), both));
  // A field that the record does not have never matches, not even an exception.
  assert.ok(!matchesCustom(event(), custom({ when: [{ field: 'country', op: 'contains', values: ['*'] }, base.when[0]] })));
});

test('wildcards are read in one pass and mean the same as a full pattern', () => {
  for (const [text, pattern, want] of [['abc', 'abc', true], ['abc', 'a*c', true], ['abc', '*', true], ['ab', 'a*b*b', false], ['aXbXc', 'a*b*c', true], ['abc', 'b*', false], ['aa', 'a*a', true], ['a', 'a*a', false], ['a.c', 'a.c', true], ['abc', 'a.c', false]] as const)
    assert.equal(wildcard(text, pattern), want, text + ' ' + pattern);
  const started = performance.now();
  assert.equal(wildcard('a'.repeat(12000), '*a'.repeat(90) + '*b'), false);
  assert.ok(performance.now() - started < 200, 'a hostile pattern stays fast');
});

test('rule input is checked and every message says what to change', () => {
  const fails = (change: Record<string, unknown>, message: RegExp) => assert.throws(() => parseRule({ ...base, ...change }), message);
  fails({ title: ' ' }, /name is missing/);
  fails({ when: [] }, /at least one line under “When”/);
  fails({ when: [{ field: 'command', op: 'regex', values: ['x'] }] }, /When, line 1: choose how/);
  fails({ when: [{ field: 'command', op: 'contains', values: ['', ' '] }] }, /line 1: add at least one value/);
  fails({ when: [{ field: 'command', op: 'contains', values: ['*'] }] }, /matches everything/);
  fails({ when: [{ field: 'raw; DROP', op: 'is', values: ['x'] }] }, /field name/);
  fails({ level: 'extreme' }, /how serious/);
  fails({ level: 'toString' }, /how serious/);
  fails({ technique: 'T9' }, /not in the ATT&CK catalog/);
  fails({ except: Array.from({ length: 11 }, () => base.when[0]) }, /up to 10 lines/);
  fails({ when: Array.from({ length: 4 }, (_, i) => ({ field: 'command', op: 'contains', values: Array.from({ length: 20 }, (_, n) => `v${i}-${n}`) })) }, /up to 60 values/);
  assert.throws(() => parseRule(null), /Fill in the rule/);
});

test('a workspace rule only adds evidence and never changes the built-in checks', () => {
  const low = custom({ level: 'low', technique: '' }), plain = analyze(event()), noted = analyze(event(), [], [], [], [], undefined, undefined, [], { custom: [low] });
  assert.equal(plain.risk, 0);
  assert.equal(noted.risk, LEVELS.low);
  assert.ok(noted.risk < 55, 'a low rule never raises an alert by itself');
  assert.match(noted.evidence[0].detail, /Written in this workspace\. Matched because Program ends with “anydesk\.exe” or “teamviewer\.exe”/);
  // A copy of a built-in rule must not look like a second, independent opinion.
  const encoded = event({ process: 'powershell.exe', command: 'powershell.exe -enc AAAA' }), copy = custom({ except: [], level: 'high', when: [{ field: 'command', op: 'contains', values: ['-enc '] }] });
  const one = analyze(encoded), two = analyze(encoded, [], [], [], [], undefined, undefined, [], { custom: [copy] });
  assert.equal(two.risk, one.risk);
  assert.deepEqual(two.evidence.filter(e => !e.rule), one.evidence);
  // Matching a rule does not remove the plain sensor alert.
  const sensor = normalize({ event_type: 'alert', alert: { signature: 'Odd traffic' }, src_ip: '192.0.2.4', dest_ip: '192.0.2.5', host: 'IDS-1' });
  const note = custom({ source: '', action: 'network', except: [], level: 'low', when: [{ field: 'message', op: 'contains', values: ['odd'] }] });
  assert.ok(analyze(sensor, [], [], [], [], undefined, undefined, [], { custom: [note] }).evidence.some(e => e.engine === 'sensor'));
});

test('a rule can start from an event, and the draft matches that event', () => {
  for (const e of [event(), normalize({ message: 'Door 4 opened', source: 'custom' }), normalize({ _path: 'dns', 'id.orig_h': '192.0.2.1', query: 'files.example.net' })]) {
    const draft = draftFrom({ ...e, parent: e.parent });
    assert.throws(() => parseRule(draft), /name is missing/);
    assert.ok(matchesCustom(e, parseRule({ ...draft, title: 'x' })), e.action);
  }
});

test('a rule made from a DNS query covers the whole domain, not one random name', () => {
  const from = (domain: string) => draftFrom({ ...event(), action: 'dns', domain }).when[0].values;
  assert.deepEqual(from('403c5k3v9q2x.cdn-sync.example'), ['cdn-sync.example']);
  assert.deepEqual(from('mail.shop.co.uk'), ['shop.co.uk']);
});

test('the Sigma export quotes every value, so a rule cannot add its own lines', () => {
  const text = toSigma({ ...parseRule({ ...base, title: 'A: "b"\nlevel: low', when: [{ field: 'command', op: 'contains', values: ['a?b', "x'\\y"], all: true }] }), id: '4d6d2a3e-5c0f-4a27-9f51-6a1f1f0c8b11' } as Draft & { id: string });
  assert.match(text, /^title: "A: \\"b\\" level: low"$/m);
  assert.match(text, /CommandLine\|contains\|all:/);
  assert.match(text, /- "a\\\\\?b"/);
  assert.match(text, /condition: all of selection_\* and not 1 of filter_\*/);
  assert.equal(text.match(/^level: /gm)!.length, 1);
});

const handlers = { GET, POST, PATCH, DELETE };
async function call(path: string, method: keyof typeof handlers = 'GET', body?: unknown, actor = 'rule-owner') {
  const response = await handlers[method](new Request('https://example.test/api/' + path, { method, headers: { 'oai-authenticated-user-id': actor, 'content-type': 'application/json' }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }));
  return { status: response.status, body: await response.json() as Row };
}
const at = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
const anydesk = (minutes: number, extra: Record<string, unknown> = {}) => ({ timestamp: at(minutes), source: 'windows', action: 'process', host: 'PC-1', user: 'sam', process: 'anydesk.exe', command: 'anydesk.exe', message: 'started', ...extra });

test('a rule must be tested before it is on, and a change needs a new test', async () => {
  await call('ingest', 'POST', { events: [anydesk(50), anydesk(40, { user: 'helpdesk' }), anydesk(30, { process: 'notepad.exe', command: 'notepad.exe' })] });
  const made = await call('rules', 'POST', { rule: base });
  assert.equal(made.status, 201);
  const id = made.body.id;
  // Off at first: a matching event raises nothing.
  assert.equal((await call('ingest', 'POST', { events: [anydesk(20)] })).body.alerts, 0);
  const early = await call('rules/' + id, 'PATCH', { enabled: true });
  assert.equal(early.status, 409);
  assert.match(early.body.error, /Test this version/);

  const report = (await call('rules/test', 'POST', { id, days: 7 })).body;
  assert.deepEqual([report.scanned, report.matches, report.groups.new, report.saved, report.truncated], [4, 2, 2, true, false]);
  assert.deepEqual(report.hosts, [{ name: 'PC-1', count: 2 }]);
  assert.equal((await call('rules/' + id, 'PATCH', { enabled: true })).status, 200);
  const live = await call('ingest', 'POST', { events: [anydesk(10)] });
  assert.equal(live.body.alerts, 1);
  const alert = (await call('alerts')).body.alerts[0];
  assert.equal(alert.title, base.title);
  assert.equal(alert.evidence[0].rule, id);
  assert.deepEqual(alert.techniques, ['T1219']);
  assert.ok((await call('coverage')).body.techniques.find((t: Row) => t.id === 'T1219').rules.includes(base.title + ' (your rule)'));
  // The review names no user text, because the same summary may go to a model.
  const review = (await call('investigate', 'POST', { alert_id: alert.id })).body;
  assert.ok(review.recommendations.some((r: string) => r.includes('rule workshop')));
  assert.ok(!JSON.stringify(review.payload).includes('accounting'));

  const now = (await call('rules')).body.rules[0];
  assert.deepEqual([now.enabled, now.result.matches], [true, 2]);
  assert.equal((await call('rules/' + id, 'PATCH', { rule: { ...base, level: 'low' }, updated_at: '2020-01-01T00:00:00.000Z' })).status, 409, 'an outdated copy is refused');
  assert.equal((await call('rules/' + id, 'PATCH', { rule: { ...base, level: 'low' }, updated_at: now.updated_at })).status, 200);
  const changed = (await call('rules')).body.rules[0];
  assert.deepEqual([changed.enabled, changed.tested_at, changed.result], [false, null, null]);
  assert.equal((await call('rules/' + id, 'PATCH', { enabled: true })).status, 409);
  assert.equal((await call('rules/' + id, 'DELETE')).status, 200);
  assert.equal((await call('rules')).body.rules.length, 0);
  const actions = (await call('audit')).body.audit.map((a: Row) => a.action);
  for (const a of ['rule.created', 'rule.tested', 'rule.on', 'rule.changed', 'rule.deleted']) assert.ok(actions.includes(a), a);
});

test('the test shows earlier decisions, and a draft leaves no trace', async () => {
  const owner = 'rule-decisions', encoded = (minutes: number) => anydesk(minutes, { process: 'powershell.exe', command: 'powershell.exe -enc AAAA' });
  await call('ingest', 'POST', { events: [encoded(50), encoded(40), encoded(30), encoded(20)] }, owner);
  const alerts = (await call('alerts', 'GET', undefined, owner)).body.alerts;
  await call('alerts/' + alerts[0].id, 'PATCH', { status: 'false_positive' }, owner);
  await call('alerts/' + alerts[1].id, 'PATCH', { status: 'false_positive' }, owner);
  await call('alerts/' + alerts[2].id, 'PATCH', { status: 'resolved' }, owner);
  const before = (await call('audit', 'GET', undefined, owner)).body.audit.length;
  const report = (await call('rules/test', 'POST', { rule: { ...base, title: 'Encoded', except: [], when: [{ field: 'command', op: 'contains', values: ['-enc'] }] } }, owner)).body;
  assert.deepEqual(report.groups, { confirmed: 1, dismissed: 2, waiting: 1, new: 0 });
  assert.match(report.advice, /2 of 4 matches were already marked as false alarms/);
  assert.equal(report.saved, false);
  assert.equal((await call('audit', 'GET', undefined, owner)).body.audit.length, before);
  const none = (await call('rules/test', 'POST', { rule: { ...base, title: 'Never', when: [{ field: 'event_id', op: 'is', values: ['4242'] }] } }, owner)).body;
  assert.deepEqual([none.scanned, none.matches], [4, 0]);
});

test('rules stay inside one workspace, viewers cannot change them, and wrong input is refused', async () => {
  const made = (await call('rules', 'POST', { rule: base }, 'rule-a')).body;
  assert.equal((await call('rules', 'GET', undefined, 'rule-b')).body.rules.length, 0);
  assert.equal((await call('rules/' + made.id, 'PATCH', { enabled: false }, 'rule-b')).status, 404);
  assert.equal((await call('rules/' + made.id, 'DELETE', undefined, 'rule-b')).status, 404);
  assert.equal((await call('rules/test', 'POST', { id: made.id }, 'rule-b')).status, 404);
  assert.equal((await call('rules', 'POST', { rule: { ...base, title: 'Shadow copy deletion' } }, 'rule-a')).status, 400, 'a built-in name is taken');
  assert.equal((await call('rules', 'POST', { rule: { ...base, technique: 'T9999' } }, 'rule-a')).status, 400);
  assert.equal((await call('rules/test', 'POST', { rule: base, days: 400 }, 'rule-a')).status, 400);
  env.SOC_TEAM_JSON = JSON.stringify({ owner: 'rule-a', analysts: ['rule-analyst'], viewers: ['rule-viewer'] });
  try {
    assert.equal((await call('rules', 'GET', undefined, 'rule-viewer')).body.rules.length, 1);
    assert.equal((await call('rules', 'POST', { rule: base }, 'rule-viewer')).status, 403);
    assert.equal((await call('rules/test', 'POST', { rule: base }, 'rule-viewer')).status, 403);
    assert.equal((await call('rules', 'POST', { rule: { ...base, title: 'Second' } }, 'rule-analyst')).status, 201);
  } finally { delete env.SOC_TEAM_JSON; }
});

test('a workspace holds at most 50 rules', async () => {
  const owner = 'rule-many', made = await Promise.all(Array.from({ length: 50 }, (_, i) => call('rules', 'POST', { rule: { ...base, title: 'Rule ' + i } }, owner)));
  assert.ok(made.every(r => r.status === 201));
  const extra = await call('rules', 'POST', { rule: { ...base, title: 'One more' } }, owner);
  assert.equal(extra.status, 409);
  assert.match(extra.body.error, /can hold 50 rules/);
});
