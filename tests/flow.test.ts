import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze, normalize } from '../lib/engine';
import { flowScore } from '../lib/flow-model';
import model from '../data/flow-model.json';
import report from '../data/flow-evaluation.json';

const uniform = (x: number|string) => Object.fromEntries(model.columns.map(k=>[k,x]));
test('network model only uses allowlisted measurements, never labels or IDs',()=>{
  assert.equal(model.columns.length,26);
  assert.equal(report.threshold,model.threshold);
  const row=uniform(64);
  const p=flowScore(row)!;
  assert.ok(Math.abs(p-0.9995502369608339)<1e-10);
  assert.equal(p,flowScore({...uniform('64'),label:0,attack_cat:'Normal',id:888}));
  assert.ok(flowScore(uniform(0))! < 0.01);
  for (const invalid of [null,undefined,-1,'','  ','NaN',Infinity,'0xFF',[],true]){
    assert.equal(flowScore({...row,dur:invalid}),null);
  }
});
test('flow evidence requires an explicit source and cannot create an alert on its own',()=>{
  const raw={...uniform(64),message:'Network flow'};
  const event=analyze(normalize({...raw,source:'unsw-nb15'}));
  assert.ok(event.evidence.some(e=>e.title==='Network flow needs review'));
  assert.ok(event.risk<55);
  assert.equal(analyze(normalize({...raw,source:'custom'})).risk,0);
  assert.equal(analyze(normalize({...raw,source:'unsw-nb15',spkts:''})).risk,0);
});
