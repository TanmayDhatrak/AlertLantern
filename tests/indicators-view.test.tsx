import test from 'node:test';
import assert from 'node:assert/strict';
import { renderToStaticMarkup } from 'react-dom/server';
import { FeedSchedule, IndicatorWatchlist } from '../app/indicators';

const rows = [
  { id: 'i1', value: '192.0.2.60', type: 'ip', source: 'Synthetic Feed S', status: 'active', created_at: '2026-11-01T10:00:00.000Z' },
  { id: 'i2', value: 'retired.example', type: 'domain', source: 'Synthetic Feed S', status: 'retired',
    expires_at: '2026-11-02T10:00:00.000Z', updated_at: '2026-11-02T10:00:00.000Z', created_at: '2026-11-01T10:00:00.000Z' },
  { id: 'i3', value: '192.0.2.63', type: 'ip', source: 'Synthetic Feed T', status: 'expired',
    expires_at: '2026-11-02T09:00:00.000Z', created_at: '2026-11-01T09:00:00.000Z' },
  { id: 'i4', value: '192.0.2.64', type: 'ip', status: 'active', created_at: '2026-11-01T08:00:00.000Z' },
];
const render = (view: 'active' | 'inactive' | 'all', list = rows, owner = true) => renderToStaticMarkup(
  <IndicatorWatchlist indicators={list} isOwner={owner} busy={false} add={() => {}} importList={() => {}} remove={() => {}} initialView={view}/>);
const values = (html: string) => [...html.matchAll(/<td class="mono">([^<]+)<\/td>/g)].map(m => m[1]);

test('the watchlist shows active entries by default and keeps retired and expired ones in their own view', () => {
  const active = render('active');
  assert.deepEqual(values(active), ['192.0.2.60', '192.0.2.64']);
  assert.match(active, /Indicator watchlist <span class="count-tag">2<\/span>/, 'the headline count is active entries only');
  assert.match(active, /aria-pressed="true"[^>]*>Active · 2</);
  assert.match(active, />Retired or expired · 2</);
  assert.match(active, />All · 4</);
  const inactive = render('inactive');
  assert.deepEqual(values(inactive), ['retired.example', '192.0.2.63']);
  assert.match(inactive, /Missing from a Synthetic Feed S refresh/);
  assert.match(inactive, /Expired /);
  assert.match(inactive, /class="is-inactive"/);
  assert.deepEqual(values(render('all')), rows.map(r => r.value));
  assert.match(render('inactive', rows.filter(r => r.status === 'active')), /No indicator has been retired or has expired/);
  assert.match(render('active', rows.filter(r => r.status !== 'active')), /No active indicators/);
  assert.match(render('active', []), /Build your threat watchlist/);
  assert.doesNotMatch(render('active', []), /Indicator status/, 'no filter buttons without indicators');
  assert.doesNotMatch(render('all', rows, false), /Remove /, 'only owners see remove buttons');
});

test('the automatic update panel says what it does, who can change it and why a list was kept', () => {
  const off = { source: 'Synthetic Feed', enabled: false, next_at: null, succeeded_at: null, error: null };
  const show = (feed: object, owner = true) => renderToStaticMarkup(<FeedSchedule feed={{ ...off, ...feed }} isOwner={owner} busy={false} change={() => {}}/>);
  assert.match(show({}), /count-tag">Off<[^]*without a review step[^]*Turn on daily updates[^]*No workspace data is sent/);
  assert.doesNotMatch(show({}, false), /<button/, 'only owners see the switch');
  const on = { enabled: true, next_at: '2026-11-03T10:00:00.000Z', succeeded_at: '2026-11-02T10:00:00.000Z' };
  assert.match(show(on), /count-tag">On<[^]*Turn off daily updates[^]*Last updated [^]*Next update [^]*keeps the current entries/);
  assert.doesNotMatch(show(on), /did not change the list/);
  assert.match(show({ ...on, error: 'It was empty.' }), /did not change the list\. It was empty\. The previous list is still in use\./);
  assert.doesNotMatch(show({ ...on, succeeded_at: null, error: 'It was empty.' }), /previous list/, 'no claim about a list that never arrived');
  assert.doesNotMatch(show({ error: 'It was empty.' }), /It was empty/, 'an old problem is hidden once updates are off');
});
