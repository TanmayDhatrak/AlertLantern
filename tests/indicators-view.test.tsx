import test from 'node:test';
import assert from 'node:assert/strict';
import { renderToStaticMarkup } from 'react-dom/server';
import { IndicatorWatchlist } from '../app/indicators';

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
