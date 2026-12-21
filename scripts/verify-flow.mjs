// Exercise the actual TypeScript scorer on the entire published test partition.
import {build} from 'esbuild';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {createInterface} from 'node:readline';
import assert from 'node:assert/strict';
import report from '../data/flow-evaluation.json' with {type:'json'};
import model from '../data/flow-model.json' with {type:'json'};
const file = '.sites-runtime/benchmark/UNSW_NB15_testing-set.csv';
assert.equal(createHash('sha256').update(fs.readFileSync(file)).digest('hex'),report.splits.testing[1]);
await build({entryPoints:['lib/flow-model.ts'],outfile:'.sites-runtime/check-flow.mjs',bundle:true,format:'esm',platform:'node'});
const {flowScore} = await import('../.sites-runtime/check-flow.mjs');
const counts = {tp:0,tn:0,fp:0,fn:0};
let columns, total=0, errors=0;
for await (const line of createInterface({input:fs.createReadStream(file),crlfDelay:Infinity})) {
  // Only for these digest-checked files. The numeric columns contain no quoted delimiters.
  const values = line.split(',');
  if (!columns) { columns=values; continue; }
  assert.equal(columns.length,values.length);
  const row=Object.fromEntries(columns.map((key,i)=>[key,values[i]]));
  const p=flowScore(row);
  assert.ok(Number.isFinite(p));
  const prediction=p>=model.threshold, truth=Number(row.label);
  counts[prediction ? (truth?'tp':'fp') : (truth?'fn':'tn')]++;
  errors+=(p-truth)**2;
  total++;
}
assert.equal(total,report.test.n);
for(const [key,n] of Object.entries(counts))assert.equal(n,report.test[key]);
assert.ok(Math.abs(errors/total-report.test.brier)<1e-7);
console.log({total,...counts,brier:errors/total});
