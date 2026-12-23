import test from 'node:test';
import assert from 'node:assert/strict';
import { conditions, describe, plan } from '../lib/ask';
import { renderToStaticMarkup } from 'react-dom/server';
import { WhatRan } from '../app/what-ran';
import { GET, POST } from '../app/api/[...path]/route';
import type { ApiBody, Row } from './api-types';

const NOW = Date.parse('2026-05-13T12:00:00.000Z');
const ask = (q: string) => plan(q, NOW);
const first = (q: string) => { const { words, ...rest } = ask(q).first; return { ...rest, ...(words.length ? { words } : {}) }; };

test('everyday questions become fixed filters', () => {
  assert.deepEqual(first('Show failed logins on WIN-HR-05'), { outcome: 'failure', action: 'authentication', host: 'win-hr-05' });
  assert.deepEqual(first('commands started by Word on computer alpha?'), { action: 'process', started_by: 'winword', host: 'alpha' });
  assert.deepEqual(first('what did user maya.hr do'), { words: ['maya.hr'] }, 'without a clear phrase a name is only searched as text');
  assert.deepEqual(first('sign-ins by maya.hr from 192.0.2.44'), { action: 'authentication', user: 'maya.hr', ip: '192.0.2.44' });
  assert.deepEqual(first('high windows events'), { severity: 'high', source: 'windows' });
  assert.deepEqual(first('failed linux logins host:alpha'), { host: 'alpha', outcome: 'failure', source: 'linux', action: 'authentication' });
  assert.deepEqual(first('suspicious programs that mention "scheduled task"'), { alerted: true, action: 'process', words: ['scheduled task'] });
  assert.equal(ask('logins in the last 2 hours').since, '2026-05-13T10:00:00.000Z');
  assert.equal(ask('logins today').since, '2026-05-13T00:00:00.000Z');
  assert.deepEqual([ask('logins yesterday').since, ask('logins yesterday').until], ['2026-05-12T00:00:00.000Z', '2026-05-13T00:00:00.000Z']);
  assert.deepEqual([ask('logins since 2026-05-01 until 2026-05-03 08:30').since, ask('logins since 2026-05-01 until 2026-05-03 08:30').until], ['2026-05-01T00:00:00.000Z', '2026-05-03T08:30:00.000Z']);
});

test('two steps, order, counts and shared details are understood', () => {
  const p = ask('show failed logins followed by a success on the same computer');
  assert.deepEqual([p.first.outcome, p.then?.outcome, p.then?.action, p.same, p.minutes, p.negated], ['failure', 'success', 'authentication', ['host'], 60, false]);
  const reversed = ask('a successful login after failed logins from the same address within 10 minutes');
  assert.deepEqual([reversed.first.outcome, reversed.then?.outcome, reversed.same, reversed.minutes], ['failure', 'success', ['src_ip'], 10]);
  assert.equal(ask('failed logins not followed by a success').negated, true);
  assert.deepEqual([ask('more than 5 failed logins by the same account').count, ask('more than 5 failed logins by the same account').same], [6, ['user']]);
  assert.equal(ask('at least three failed logins per hour').count, 3);
  assert.equal(ask('10 or more failed logins').count, 10);
  assert.equal(ask('repeated failed logins').count, 5);
  assert.equal(ask('logins over the last 5 minutes').count, 0);
  assert.equal(ask('failed logins followed by a success on WIN-01').first.host, 'win-01', 'the same computer applies to both steps');
  assert.equal(ask('then powershell').then, undefined, 'one side alone is not a sequence');
  assert.deepEqual(ask('failed logins then a success then whoami').ignored, ['then whoami']);
  assert.equal(ask('failed logins within 900 days followed by a success').minutes, 1440, 'the gap is bounded');
});

test('the explanation says exactly what will run, including what was not used', () => {
  assert.deepEqual(describe(ask('failed logins followed by a success on the same computer')),
    ['Shows failed sign-ins and the successful sign-ins that came within 1 hour afterwards on the same computer.']);
  assert.deepEqual(describe(ask('more than 5 failed logins followed by a success from the same address within 10 minutes')),
    ['Shows successful sign-ins that came within 10 minutes after at least 6 failed sign-ins with the same source address.']);
  assert.deepEqual(describe(ask('commands started by word today')),
    ['Shows programs started by a program with “winword” in its name.', 'Covers the time since 2026-05-13 00:00 UTC.']);
  assert.match(describe(ask('a1 b2 c3 d4 e5 f6 g7 h8')).at(-1)!, /^Not used: “g7” and “h8”\.$/);
});

test('a question can only fill values, never change the query', () => {
  const shape = (q: string) => conditions(ask(q)).sql;
  const hostile = [`x' OR 1=1 --`, `"; DROP TABLE events; --"`, `host:a'||(SELECT owner FROM events)||'`, 'owner:other', '%', '_', `started by "'); DELETE FROM events"`, '\u0001 9 \u0001', '\u00010'];
  for (const q of hostile) {
    const { sql, args } = conditions(ask(q));
    assert.doesNotMatch(sql, /drop|delete|1=1 --|other|\bowner FROM/i, q);
    assert.equal(sql.replaceAll("'?'", '').split('?').length - 1, args.length, q);
  }
  assert.equal(shape('alpha'), shape(`x'`));
  for (const q of ['a b c d e f g h i j followed by k l m n o p q r s t on the same computer', '9999 or more logins on host x1 by y from 192.0.2.1 followed by failed logins by z on host q2']) {
    assert.ok(conditions(ask(q)).args.length <= 60, 'stays well inside the limit of 100 values in one query');
  }
  assert.ok(plan('followed by '.repeat(25), NOW));
  assert.ok(plan('the same '.repeat(33), NOW));
});

const actor = 'ask-owner';
async function call(path: string, data?: unknown, owner = actor) {
  const r = await (data === undefined ? GET : POST)(new Request('https://example.test/api/' + path, { method: data === undefined ? 'GET' : 'POST',
    headers: { 'oai-authenticated-user-id': owner, 'content-type': 'application/json' }, body: data === undefined ? undefined : JSON.stringify(data) }));
  return { status: r.status, body: await r.json() as ApiBody };
}
const base = Date.now() - 6 * 3_600_000;
const login = (key: string, minute: number, host: string, outcome: string, user = 'ana', src_ip = '192.0.2.10') =>
  ({ idempotency_key: 'ask-' + key, timestamp: new Date(base + minute * 60_000).toISOString(), source: 'windows', action: 'authentication', host, user, src_ip, outcome, message: key });
const found = async (q: string, owner = actor, extra = '') => ((await call('events?scope=live&limit=100&q=' + encodeURIComponent(q) + extra, undefined, owner)).body.events as Row[]).map(e => e.message).sort();

test('answers match the stored events, step by step', async () => {
  const events = [
    login('a-fail', 0, 'HOST-A', 'failure'), login('a-ok', 5, 'HOST-A', 'success'),            // a pair
    login('b-ok', 0, 'HOST-B', 'success'), login('b-fail', 5, 'HOST-B', 'failure'),              // wrong order
    login('c-fail', 0, 'HOST-C', 'failure'), login('c-ok', 90, 'HOST-C', 'success', 'cy'),       // too late
    login('x-fail', 0, 'unknown', 'failure', 'cy'), login('x-ok', 5, 'unknown', 'success', 'cy'),// no computer name
    ...[0, 1, 2, 3].map(i => login('d-fail' + i, 200 + i, 'HOST-D', 'failure', 'dee' + i, '192.0.2.99')), login('d-ok', 210, 'HOST-D', 'success', 'eve', '192.0.2.99'),
    { idempotency_key: 'ask-p', timestamp: new Date(base).toISOString(), source: 'windows', action: 'process', host: 'HOST-P', user: 'pia', process: 'cmd.exe', command: 'cmd.exe /c x', parent_process: 'C:\\Office\\WINWORD.EXE', message: 'p-word' },
    { idempotency_key: 'ask-q', timestamp: new Date(base).toISOString(), source: 'windows', action: 'process', host: 'HOST-P', user: 'pia', process: 'cmd.exe', command: 'cmd.exe /c x', parent_process: 'C:\\Windows\\explorer.exe', message: 'q-explorer' },
  ];
  assert.equal((await call('ingest', { events })).status, 201);
  assert.equal((await call('ingest', { events: [login('other', 1, 'HOST-A', 'failure')] }, 'ask-other')).status, 201);
  const d = ['d-fail0', 'd-fail1', 'd-fail2', 'd-fail3'];
  assert.deepEqual(await found('failed logins followed by a success on the same computer'), ['a-fail', 'a-ok', ...d, 'd-ok'].sort());
  assert.deepEqual(await found('failed logins followed by a success on the same computer within 2 hours'), ['a-fail', 'a-ok', 'c-fail', 'c-ok', ...d, 'd-ok'].sort());
  assert.deepEqual(await found('failed logins followed by a success on the same computer by the same user'), ['a-fail', 'a-ok']);
  assert.deepEqual(await found('failed logins not followed by a success on the same computer'), ['b-fail', 'c-fail']);
  assert.deepEqual(await found('at least 3 failed logins on the same computer'), ['d-fail2', 'd-fail3']);
  assert.deepEqual(await found('more than 3 failed logins followed by a success from the same address'), ['d-ok']);
  assert.deepEqual(await found('more than 4 failed logins followed by a success from the same address'), []);
  assert.deepEqual(await found('commands started by word'), ['p-word']);
  assert.deepEqual(await found('failed logins followed by a success on the same computer', actor, '&host=host-a'), ['a-fail', 'a-ok']);
  assert.deepEqual(await found('failed logins', 'ask-other'), ['other']);
  assert.deepEqual(await found('failed logins followed by a success', 'ask-other'), [], 'another workspace never completes a pair');
});

test('questions about Microsoft 365, email and DNS use their own fields', () => {
  const step = (q: string) => { const { words, ...rest } = plan(q).first; return [rest, words]; };
  assert.deepEqual(step('failed Microsoft 365 sign-ins from 198.51.100.7'), [{ ip: '198.51.100.7', source: 'm365', action: 'authentication', outcome: 'failure' }, []]);
  assert.deepEqual(step('Entra ID logins country:NZ'), [{ country: 'nz', source: 'm365', action: 'authentication' }, []]);
  assert.deepEqual(step('blocked emails with invoice'), [{ action: 'email', outcome: 'blocked' }, ['invoice']]);
  assert.deepEqual(step('dns queries domain:cdn-sync.example'), [{ domain: 'cdn-sync.example', action: 'dns' }, []]);
  assert.deepEqual(step('blocked connections'), [{ action: 'network' }, ['blocked']], 'only an email result');
  assert.deepEqual(step('registry query'), [{}, ['registry', 'query']], 'a query is not always DNS');
  assert.match(describe(plan('blocked emails with invoice'))[0], /^Shows blocked emails that mention “invoice”/);
  assert.match(describe(plan('office 365 logins country:NZ'))[0], /^Shows Microsoft 365 sign-ins from country NZ/);
});

test('the response shows the query and values that ran, without the workspace id', async () => {
  const { body } = await call('events?scope=live&q=' + encodeURIComponent('failed logins followed by a success'));
  assert.match(body.ran.summary[0], /^Shows failed sign-ins and the successful sign-ins/);
  assert.match(body.ran.summary[1], /^Covers the last 30 days/);
  assert.match(body.ran.sql, /^SELECT e\.\* FROM events e WHERE e\.owner=\? AND e\.sample=0/);
  assert.equal(body.ran.values[0], 'this workspace');
  assert.ok(!JSON.stringify(body.ran).includes(actor));
  assert.equal(body.ran.sql.replaceAll("'?'", '').split('?').length - 1, body.ran.values.length, 'every value is listed');
  assert.equal((await call('events?scope=live')).body.ran, undefined);
  const html = renderToStaticMarkup(<WhatRan ran={{ summary: ['Shows <b>events</b>.'], sql: 'SELECT 1', values: ['<img>'] }}/>);
  assert.ok(html.includes('&lt;b&gt;') && html.includes('&lt;img&gt;') && !html.includes('<img>'), 'typed text is never treated as markup');
});
