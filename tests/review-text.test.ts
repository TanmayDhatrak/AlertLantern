import test from 'node:test';
import assert from 'node:assert/strict';
import { routeText, sourceLinks } from '../app/review-text';

test('route text explains every recorded route in plain words and ignores unknown values', () => {
  assert.equal(routeText({requested:'evidence',used:'none',reason:'evidence-requested'}),
    'You asked for the evidence summary. No model was contacted.');
  assert.equal(routeText({requested:'auto',used:'none',reason:'not-configured'}),
    'You asked for automatic mode, but no local model is configured. This is the evidence summary.');
  assert.equal(routeText({requested:'hosted',used:'none',reason:'not-configured'}),
    'You asked for the hosted model, but no hosted model is configured. This is the evidence summary.');
  assert.equal(routeText({requested:'hosted',used:'hosted',reason:'no-valid-selection'}),
    'You asked for the hosted model. The hosted model gave no valid choice, so this is the evidence summary.');
  assert.match(routeText({requested:'auto',used:'local',reason:'model-selected'}), /local model chose which listed check comes first/);
  for (const bad of [null, undefined, {}, {requested:'auto',reason:'<script>'}, {requested:'<b>',reason:'model-selected'}])
    assert.equal(routeText(bad as never), 'The route for this answer was not recorded.');
});

test('source links open only records listed by the server and present in the drawer', () => {
  const timeline = [
    {id:'ev-1',timestamp:'t1',action:'authentication',outcome:'failure'},
    {id:'ev-2',timestamp:'t2',title:'Rule title',action:'process',outcome:'unknown'},
  ];
  const related = [{id:'al-1',event_timestamp:'t3',title:'Related alert'}];
  const sources = {
    'window.failedSignIns':{kind:'event',ids:['ev-1','ev-missing','<script>']},
    'window.events':{kind:'event',ids:['ev-1','ev-2']},
    'window.relatedAlerts':{kind:'alert',ids:['al-1','ev-1']},
    'window.processes':{kind:'case',ids:['ev-2']},
  };
  const when = (v: unknown) => 'at ' + String(v);
  assert.deepEqual(sourceLinks(['window.failedSignIns'], sources, timeline, related, when),
    [{kind:'event',id:'ev-1',label:'at t1 · authentication failure'}]);
  assert.deepEqual(sourceLinks(['window.failedSignIns','window.events'], sources, timeline, related, when).map(l => l.id),
    ['ev-1','ev-2'], 'a record cited twice appears once');
  assert.deepEqual(sourceLinks(['window.relatedAlerts'], sources, timeline, related, when),
    [{kind:'alert',id:'al-1',label:'at t3 · Related alert'}], 'an event ID is not opened as an alert');
  assert.deepEqual(sourceLinks(['window.processes'], sources, timeline, related, when), [], 'unknown kinds are dropped');
  assert.deepEqual(sourceLinks(['techniques[0]'], sources, timeline, related, when), [], 'non-count citations have no records');
  assert.deepEqual(sourceLinks([], sources, timeline, related, when), []);
  assert.deepEqual(sourceLinks(['window.events'], null, timeline, related, when), []);
  assert.deepEqual(sourceLinks('window.events', sources, timeline, related, when), []);
});
