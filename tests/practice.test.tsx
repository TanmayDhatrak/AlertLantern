import test from 'node:test';
import assert from 'node:assert/strict';
import { renderToStaticMarkup } from 'react-dom/server';
import { practiceCase, practiceCases, practiceRecords, scorePractice } from '../lib/practice';
import { PracticeSession } from '../app/practice';
import { GET, POST } from '../app/api/[...path]/route';
import { env } from './worker-env';
import type { ApiBody } from './api-types';

const correct = (id: string) => Object.fromEntries(practiceCases.find(c => c.id === id)!.questions.map(q => [q.id, q.answer]));
const alerts = (id: string) => practiceRecords(practiceCases.find(c => c.id === id)!).filter(r => r.risk >= 55).map(r => [r.key, r.title]);

test('every practice case is complete, and its answers refer to records and options that exist', () => {
  assert.equal(new Set(practiceCases.map(c => c.id)).size, practiceCases.length);
  assert.ok(practiceCases.some(c => c.questions[0].answer[0] === 'benign'), 'one case must be a false alarm');
  for (const c of practiceCases) {
    const keys = c.steps.map(s => s.key);
    assert.equal(new Set(keys).size, keys.length, c.id);
    assert.equal(c.questions.reduce((sum, q) => sum + q.points, 0), 100, c.id);
    for (const q of c.questions) {
      const valid = q.kind === 'records' ? keys : q.options!.map(o => o.id);
      assert.ok(q.answer.length && [...q.answer, ...q.optional ?? []].every(a => valid.includes(a)), c.id + ' ' + q.id);
      if (q.kind === 'one') assert.equal(q.answer.length, 1);
    }
    assert.ok(alerts(c.id).length, c.id + ' needs at least one alert to start from');
  }
});

test('the alerts in each case come from the real engine', () => {
  assert.deepEqual(alerts('invoice').slice(0, 1), [['c', 'Document program started a command tool']]);
  assert.deepEqual(alerts('monday'), [['f4', 'Repeated authentication failures'], ['f5', 'Repeated authentication failures'], ['g', 'Successful login after repeated failures']]);
  assert.ok(alerts('spray').some(([, title]) => title === 'Possible password spraying across accounts'));
  assert.deepEqual(alerts('upload').slice(0, 1), [['d', 'Web server started a command tool']]);
  assert.ok(['c', 'd', 'e', 'f'].every(key => alerts('maintenance').some(([k]) => k === key)));
  // The harmless look-alikes never raise one.
  assert.ok(!alerts('invoice').some(([key]) => key === 'g'));
  assert.ok(!alerts('upload').some(([key]) => key === 'h'));
});

test('only synthetic names and addresses reserved for examples appear', () => {
  const text = JSON.stringify(practiceCases);
  for (const [ip] of text.matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)) assert.match(ip, /^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
  for (const [, host] of text.matchAll(/https?:\/\/([^/"]+)/g)) assert.match(host, /\.invalid$/);
});

test('scoring gives full marks for the right answers and no reward for selecting everything', () => {
  for (const c of practiceCases) {
    assert.equal(scorePractice(c.id, correct(c.id))!.score, 100, c.id);
    assert.equal(scorePractice(c.id, {})!.score, 0, c.id);
  }
  const all = scorePractice('invoice', { records: ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'] })!.questions.find(q => q.id === 'records')!;
  assert.deepEqual([all.points, all.of, all.extra], [8, 30, ['a', 'g', 'h']], 'three wrong records cancel three right ones');
  const partial = scorePractice('invoice', { records: ['b', 'c', 'd'] })!.questions.find(q => q.id === 'records')!;
  assert.deepEqual([partial.points, partial.missed, partial.extra], [15, ['e', 'f'], []], 'opening the document counts neither way');
  // Repeated, unknown or double answers earn nothing extra.
  assert.equal(scorePractice('invoice', { verdict: ['attack', 'benign'] })!.questions[0].points, 0);
  assert.equal(scorePractice('invoice', { verdict: { $ne: 1 }, records: ['zz', 4, null, 'c', 'c'] })!.questions[2].points, 8);
});

test('a case never reveals its answers before they are checked', () => {
  const { records, questions } = practiceCase('spray')!;
  const sent = JSON.stringify({ records, questions });
  for (const field of ['"answer"', '"why"', '"note"', '"optional"', 'lesson']) assert.ok(!sent.includes(field), field);
  assert.equal(practiceCase('missing'), null);
});

async function call(path: string, actor: string, data?: unknown) {
  const r = await (data === undefined ? GET : POST)(new Request('https://example.test/api/' + path, { method: data === undefined ? 'GET' : 'POST',
    headers: { 'oai-authenticated-user-id': actor, 'content-type': 'application/json' }, body: data === undefined ? undefined : JSON.stringify(data) }));
  return { status: r.status, body: await r.json() as ApiBody };
}
test('practice works for read-only members and stores nothing', async () => {
  env.SOC_TEAM_JSON = JSON.stringify({ owner: 'practice-lead', viewers: ['practice-viewer'] });
  try {
    assert.equal((await call('practice', 'practice-viewer')).body.cases.length, practiceCases.length);
    assert.equal((await call('practice/upload', 'practice-viewer')).body.records.length, 8);
    const scored = await call('practice', 'practice-viewer', { case_id: 'upload', answers: correct('upload') });
    assert.deepEqual([scored.status, scored.body.score], [200, 100]);
    assert.equal((await call('practice/none', 'practice-viewer')).status, 404);
    assert.equal((await call('practice', 'practice-viewer', { case_id: 'none' })).status, 404);
    assert.equal((await call('practice', 'practice-viewer', { case_id: 'upload', answers: 'x' })).body.score, 0);
    assert.equal((await call('overview', 'practice-viewer')).body.totals.events, 0);
    assert.equal((await call('audit', 'practice-lead')).body.audit.length, 0);
  } finally { delete env.SOC_TEAM_JSON; }
});

test('the result explains missed records in words and marks answers without relying on colour', () => {
  const item = practiceCase('invoice')!, answers = { verdict: ['benign'], first: ['c'], records: ['c', 'g'], action: ['isolate'] };
  const show = (result: ReturnType<typeof scorePractice>) => renderToStaticMarkup(<PracticeSession item={item} answers={answers} result={result} busy={false}
    answer={() => {}} submit={() => {}} again={() => {}} back={() => {}}/>);
  const before = show(null), after = show(scorePractice('invoice', answers));
  assert.match(before, /Check my answers/);
  assert.ok(!before.includes('(correct)') && !before.includes('Better answer'));
  assert.match(after, /Your score: 40 of 100/);
  assert.match(after, /<strong>Better answer:<\/strong> Real attack/);
  assert.match(after, /<strong>You missed:<\/strong> Record 4, Record 5, Record 6/);
  assert.match(after, /<strong>Not part of it:<\/strong> Record 7/);
  assert.match(after, /Word started a command window\. This is the first record/);
});
