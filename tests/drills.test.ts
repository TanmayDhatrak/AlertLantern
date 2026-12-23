import test from 'node:test';
import assert from 'node:assert/strict';
import catalog from '../data/mitre-catalog.json';
import { drills, drillStart, playDrill, REPLY_AFTER } from '../lib/drills';
import { parseRule } from '../lib/custom-rules';
import { GET, POST } from '../app/api/[...path]/route';
import type { Row } from './api-types';

const known = new Set(catalog.techniques.map(t => t.id));
const play = (id: string, actions: unknown, at: number) => playDrill(id, actions, at)!;

test('every drill is complete, made up and solvable', () => {
  for (const d of drills) {
    const targets = new Set([...d.computers.map(c => 'isolate:' + c), ...d.accounts.map(a => 'disable:' + a), ...d.addresses.map(a => 'block:' + a)]), keys = new Set(d.steps.map(s => s.key));
    assert.equal(keys.size, d.steps.length, d.id);
    for (const s of d.steps) {
      assert.ok(s.at >= 0 && s.at < d.length, d.id + ' ' + s.key);
      for (const a of s.stops ?? []) { assert.ok(targets.has(a), a); assert.ok(!Object.hasOwn(d.needless, a), 'an action cannot be useful and needless: ' + a); }
      for (const n of s.needs ?? []) assert.ok(keys.has(n), n);
      assert.equal(!!s.harm, !!s.what, s.key);
    }
    for (const a of Object.keys(d.needless)) assert.ok(targets.has(a), a);
    assert.ok(!/\b(?!(?:192\.0\.2|198\.51\.100|203\.0\.113)\.)\d{1,3}(?:\.\d{1,3}){3}\b/.test(JSON.stringify(d)), 'only documentation addresses');
    const all = play(d.id, [], d.length);
    assert.ok(all.records.some(r => r.risk >= 55), d.id + ' raises an alert');
    assert.ok(all.records.flatMap(r => r.evidence).every(e => !e.technique || known.has(e.technique)));
    const start = drillStart(d.id)!;
    assert.ok(!/needless|stops|harm|verdict|reply/.test(JSON.stringify(start)), 'the start gives nothing away');
    if (d.verdict === 'attack') assert.equal(d.steps.reduce((sum, s) => sum + (s.harm ?? 0), 0), 100, d.id);
  }
});

test('records arrive over time and nothing from the future is sent', () => {
  const early = play('locked-files', [], 100);
  assert.deepEqual(early.records.map(r => r.key), ['backup', 'erin', 'first']);
  assert.equal(early.records[2].title, 'Encoded PowerShell execution');
  assert.deepEqual([early.next, early.finished, early.result], [170, false, null]);
  assert.ok(!JSON.stringify(early).includes('FILES-9'));
});

test('a quick and careful response prevents the damage', () => {
  const good = play('locked-files', [{ do: 'isolate', on: 'PC-ACC-4', at: 150 }, { do: 'disable', on: 'svc-scan', at: 160 }, { do: 'attack', at: 200 }], 200);
  assert.equal(good.result!.score, 100);
  assert.ok(good.finished && good.result!.damage.every(d => d.prevented));
  assert.ok(!good.records.some(r => r.host === 'FILES-9'));
});

test('what helps depends on how far the attack is', () => {
  const damage = (actions: unknown) => play('locked-files', actions, 1200).result!.damage.filter(d => !d.prevented).map(d => d.at);
  // Once the program runs on the server, only the server itself can be cut off.
  assert.deepEqual(damage([{ do: 'isolate', on: 'PC-ACC-4', at: 400 }]), [360, 500, 660, 840, 1000]);
  assert.deepEqual(damage([{ do: 'disable', on: 'svc-scan', at: 400 }]), [360, 500, 660, 840]);
  assert.deepEqual(damage([{ do: 'isolate', on: 'FILES-9', at: 600 }]), [360, 500]);
  const mail = (actions: unknown) => play('lunch-prompts', actions, 1080).result!.damage.filter(d => !d.prevented).length;
  assert.equal(mail([{ do: 'block', on: '203.0.113.50', at: 400 }]), 4, 'the attacker returns from another address');
  assert.equal(mail([{ do: 'disable', on: 'hana.finance@northwind.example', at: 400 }]), 1);
});

test('cutting off the wrong people costs points, and so does the wrong verdict', () => {
  const care = (actions: unknown) => play('locked-files', actions, 1200).result!.parts.find(p => p.name === 'Care')!;
  assert.equal(care([{ do: 'disable', on: 'dana.admin', at: 200 }]).points, 5);
  const closed = play('locked-files', [{ do: 'alarm', at: 200 }], 200);
  assert.ok(closed.result!.score <= 10 && !closed.result!.right);
  assert.ok(closed.records.some(r => r.later && r.message.includes('locked')), 'the result shows what followed');
  const calm = play('new-tool', [{ do: 'ask', on: 'dana.admin', at: 110 }, { do: 'alarm', at: 200 }], 200);
  assert.equal(calm.result!.score, 100);
  assert.equal(play('new-tool', [{ do: 'isolate', on: 'PC-11', at: 110 }, { do: 'attack', at: 200 }], 200).result!.score, 15);
});

test('answers take time, and nothing counts after the verdict', () => {
  const ask = [{ do: 'ask', on: 'dana.admin', at: 100 }];
  assert.equal(play('locked-files', ask, 100 + REPLY_AFTER - 1).replies.length, 0);
  assert.equal(play('locked-files', ask, 101).next, 100 + REPLY_AFTER);
  assert.match(play('locked-files', ask, 100 + REPLY_AFTER).replies[0].text, /CHG-2091/);
  assert.equal(play('locked-files', [{ do: 'attack', at: 100 }, { do: 'isolate', on: 'FILES-9', at: 101 }], 300).actions.length, 1);
});

test('malformed or impossible actions are ignored', () => {
  const bad = [null, 'x', { do: 'delete', on: 'FILES-9', at: 1 }, { do: 'constructor', on: '', at: 1 }, { do: 'isolate', on: 'OTHER', at: 1 }, { do: 'isolate', on: 'FILES-9', at: 500 }, { do: 'isolate', on: 'FILES-9', at: -1 }, { do: 'isolate', on: 'FILES-9', at: 'now' }];
  assert.deepEqual(play('locked-files', bad, 100).actions, []);
  assert.equal(play('locked-files', 'none', NaN).now, 0);
  assert.equal(playDrill('missing', [], 1), null);
});

test('the workspace’s own rules take part in a drill, and nothing is stored', async () => {
  const rule = { ...parseRule({ title: 'Domain admin lookup', level: 'medium', source: '', action: 'process', when: [{ field: 'command', op: 'contains', values: ['domain admins'] }] }), id: 'own' };
  assert.equal(playDrill('locked-files', [], 220, [rule])!.records.at(-1)!.title, 'Domain admin lookup');
  const call = async (path: string, body?: unknown) => {
    const response = await (body ? POST : GET)(new Request('https://example.test/api/' + path, { method: body ? 'POST' : 'GET', headers: { 'oai-authenticated-user-id': 'drill-owner', 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) }));
    return { status: response.status, body: await response.json() as Row };
  };
  assert.equal((await call('practice')).body.drills.length, drills.length);
  assert.equal((await call('practice/lunch-prompts')).body.kind, 'drill');
  const played = await call('practice', { drill_id: 'lunch-prompts', actions: [], at: 310 });
  assert.equal(played.status, 200);
  assert.equal(played.body.records.at(-1).title, 'Sign-in approved after repeated prompts');
  assert.equal((await call('practice', { drill_id: 'nope', at: 1 })).status, 404);
  assert.equal((await call('events')).body.total, 0);
  assert.equal((await call('audit')).body.audit.length, 0);
});
