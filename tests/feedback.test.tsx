import test from 'node:test';
import assert from 'node:assert/strict';
import { renderToStaticMarkup } from 'react-dom/server';
import { analyze, normalize } from '../lib/engine';
import { applyDecisions, FEEDBACK_SIGNAL, LEARN_MIN, LEARN_STEP, type Decision } from '../lib/feedback';
import { decisionMessage, LearnedTable } from '../app/learning';
import { DELETE, GET, PATCH, POST } from '../app/api/[...path]/route';
import type { ApiBody, Row } from './api-types';

const task = { source: 'windows', action: 'process', host: 'BUILD-01', user: 'svc-build', src_ip: '192.0.2.8', process: 'schtasks.exe',
  command: 'schtasks /create /tn Nightly /tr build.cmd /sc daily', message: 'Task created', timestamp: '2026-05-13T09:00:00.000Z' };
const event = (extra = {}) => normalize({ ...task, ...extra });
const finding = (extra = {}) => analyze(event(extra));
function decided(status: string, extra: Partial<Decision> = {}): Decision {
  const e = event(), f = finding();
  return { title: f.title, evidence: f.evidence, status, host: e.host, user: e.user, src_ip: e.src_ip, process: e.process, command: e.command, timestamp: '2026-05-10T09:00:00.000Z', ...extra };
}
const times = (n: number, extra: Partial<Decision> = {}) => Array.from({ length: n }, () => decided('false_positive', extra));

test('repeated false positives lower the priority, say why and never hide the alert', () => {
  const before = finding(), after = applyDecisions(event(), before, times(LEARN_MIN));
  assert.ok(before.risk > 55 && before.risk < 90, 'the example must be an alert that can be lowered');
  assert.equal(after.risk, Math.max(55, before.risk - LEARN_STEP));
  assert.ok(after.risk >= 55 && after.risk < before.risk);
  assert.equal(after.title, before.title);
  assert.deepEqual(after.techniques, before.techniques);
  assert.deepEqual(after.evidence.slice(0, -1), before.evidence, 'the original evidence stays');
  const reason = after.evidence.at(-1)!;
  assert.equal(reason.title, FEEDBACK_SIGNAL);
  assert.match(reason.detail, new RegExp(`^3 alerts .*lowered from ${before.risk} to ${after.risk}\\. The alert stays in the queue\\.$`));
  assert.ok(after.summary.includes(`Risk ${after.risk}/100`) && !after.summary.includes(`Risk ${before.risk}/100`));
  assert.equal(applyDecisions(event(), before, times(500)).risk, after.risk, 'more marks never lower it further');
  assert.deepEqual(applyDecisions(event(), before, times(LEARN_MIN - 1)), before);
});

test('any difference, a confirmed alert or an old decision keeps the priority', () => {
  const marks = times(LEARN_MIN), same = (extra: Record<string, string>, list = marks) => assert.equal(applyDecisions(event(extra), finding(extra), list).evidence.some(e => e.title === FEEDBACK_SIGNAL), false);
  same({ host: 'BUILD-02' });
  same({ user: 'someone' });
  same({ src_ip: '192.0.2.9' });
  same({ command: task.command.replace('build.cmd', 'other.cmd') });
  same({ command: task.command.replace('Nightly', 'nightly') });
  same({}, [...marks, decided('investigating')]);
  same({}, [...marks, decided('resolved')]);
  same({}, times(LEARN_MIN, { timestamp: '2026-01-01T00:00:00.000Z' }));
  same({}, times(LEARN_MIN, { evidence: [{ engine: 'rules', title: 'Something else', detail: '', score: 60 }] }));
  same({ host: 'unknown' }, times(LEARN_MIN, { host: 'unknown' }));
  assert.ok(applyDecisions(event({ command: '  ' + task.command.replace(' /tn', '   /tn') }), finding(), marks).risk < finding().risk, 'extra spaces are not a difference');
});

test('critical alerts, linked activity and threat indicators are never lowered', () => {
  const base = finding();
  for (const engine of ['chain', 'intelligence']) {
    const strong = { ...base, evidence: [...base.evidence, { engine, title: 'x', detail: '', score: 70 }] };
    assert.equal(applyDecisions(event(), strong, times(5, { evidence: strong.evidence })), strong);
  }
  const critical = { ...base, risk: 90 };
  assert.equal(applyDecisions(event(), critical, times(5)), critical);
});

const actor = 'learning-owner';
async function call(path: string, method = 'GET', data?: unknown, owner = actor) {
  const r = await ({ GET, POST, PATCH, DELETE } as Record<string, typeof GET>)[method](new Request('https://example.test/api/' + path, { method,
    headers: { 'oai-authenticated-user-id': owner, 'content-type': 'application/json' }, body: data === undefined ? undefined : JSON.stringify(data) }));
  assert.ok(r.status < 300, path + ' ' + r.status);
  return await r.json() as ApiBody;
}
const day = 86_400_000, start = Date.now() - 20 * day;
let n = 0;
async function raise(extra = {}, owner = actor): Promise<Row> {
  const timestamp = new Date(start + ++n * day).toISOString();
  await call('ingest', 'POST', { events: [{ ...task, ...extra, timestamp }] }, owner);
  const { alerts } = await call('alerts?limit=100', 'GET', undefined, owner);
  return (alerts as Row[]).find(a => a.event_timestamp === timestamp)!;
}
const mark = (a: Row, status: string) => call('alerts/' + a.id, 'PATCH', { status });

test('the workspace learns from stored decisions, stays isolated and forgets when a decision is undone', async () => {
  const first = [await raise(), await raise(), await raise()], usual = first[0].risk;
  assert.deepEqual(first.map(a => a.risk), [usual, usual, usual]);
  const replies = [];
  for (const a of first) replies.push((await mark(a, 'false_positive')).learning);
  assert.deepEqual(replies.map(r => [r.rejected, r.confirmed, r.eligible]), [[1, 0, true], [2, 0, true], [3, 0, true]]);
  const lowered = await raise();
  assert.equal(lowered.risk, Math.max(55, usual - LEARN_STEP));
  assert.equal(lowered.status, 'open');
  assert.ok(lowered.evidence.some((e: Row) => e.title === FEEDBACK_SIGNAL));
  // The stored event agrees with the alert, and the evidence review understands the new entry.
  assert.equal((await call('events/' + lowered.event_id)).risk, lowered.risk);
  assert.ok((await call('investigate', 'POST', { alert_id: lowered.id, mode: 'evidence' })).recommendations.some((t: string) => t.includes('dismissed before')));
  const { patterns } = await call('learning');
  assert.deepEqual([patterns.length, patterns[0].rejected, patterns[0].active], [1, 3, true]);
  // Another workspace learns nothing from this one.
  assert.equal((await raise({}, 'learning-other')).risk, usual);
  assert.equal((await call('learning', 'GET', undefined, 'learning-other')).patterns.length, 0);
  // A changed command is judged afresh, and reopening one alert restores the priority.
  assert.equal((await raise({ command: task.command + ' /ru SYSTEM' })).evidence.some((e: Row) => e.title === FEEDBACK_SIGNAL), false);
  await mark(first[0], 'open');
  assert.equal((await raise()).risk, usual);
  await mark(first[0], 'false_positive');
  assert.ok((await raise()).risk < usual);
  await mark(first[1], 'resolved');
  assert.equal((await raise()).risk, usual);
  assert.equal((await call('learning')).patterns[0].active, false);
});

test('messages tell the analyst what a decision will change', () => {
  const learning = { eligible: true, confirmed: 0, rejected: 1, needed: 3 };
  assert.match(decisionMessage('false_positive', learning), /1 of 3 before/);
  assert.match(decisionMessage('false_positive', { ...learning, rejected: 3 }), /lower priority and stay in the queue/);
  assert.match(decisionMessage('false_positive', { ...learning, rejected: 3, confirmed: 1 }), /keep their priority/);
  assert.equal(decisionMessage('false_positive', { ...learning, eligible: false }), 'Alert updated');
  assert.equal(decisionMessage('resolved', learning), 'Alert updated');
  const row = { title: 'T', host: 'H', user: 'U', command: '', rejected: 3, confirmed: 0, eligible: true, active: true, sample: false };
  const html = renderToStaticMarkup(<LearnedTable data={{ needed: 3, days: 90, patterns: [row, { ...row, active: false, confirmed: 2 }, { ...row, active: false, eligible: false }] }}/>);
  assert.match(html, /Lower priority/);
  assert.match(html, /Kept, because 2 confirmed/);
  assert.match(html, /Always keeps its priority/);
});
