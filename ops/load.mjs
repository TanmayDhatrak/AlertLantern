// No network. Run from the repository root. All writes go to a disposable in-memory D1 adapter.
import {build} from 'esbuild';
import {mkdirSync} from 'node:fs';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {cpus} from 'node:os';

const USERS=4, BATCHES=20, SIZE=25;
mkdirSync('.sites-runtime',{recursive:true});
await build({entryPoints:['app/api/[...path]/route.ts'],bundle:true,format:'esm',
  platform:'node',packages:'external',outfile:'.sites-runtime/load-handler.mjs',
  alias:{'cloudflare:workers':'./tests/worker-env.ts','@':'./'}});
globalThis.fetch=()=>{throw Error('External requests are disabled during load checks.')};
const {GET,POST}=await import('../.sites-runtime/load-handler.mjs');
const samples={intake:[],overview:[],queue:[],investigation:[]};
const counts={ingested:0,alerts:0,replayed:0};
const ts=Date.now()-600000;
async function call(owner,path,body,metric){
  const start=performance.now(), handler=body?POST:GET;
  const req=new Request('https://lab.invalid/api/'+path,{method:body?'POST':'GET',
    headers:{'oai-authenticated-user-id':owner,'content-type':'application/json'},
    body:body?JSON.stringify(body):undefined});
  const result=await handler(req);
  const data=await result.json();
  if(metric)samples[metric].push(performance.now()-start);
  assert.ok(result.ok,path+' failed with '+result.status);
  return data;
}
function batch(owner,b){
  return {events:Array.from({length:SIZE},(_,j)=>{
    const i=b*SIZE+j, host=owner+'-host-'+(i%8);
    const event={host,user:'user-'+i%13,idempotency_key:'synthetic-'+i,
      timestamp:new Date(ts+i*1000).toISOString(),source:'windows'};
    if(j===0)return {...event,EventID:1102,message:'The audit log was cleared'};
    if(j%4===1)return {...event,EventID:4624,IpAddress:'192.0.2.'+(i%220+1),message:'User login successful'};
    if(j%4===2)return {...event,source:'linux',message:'Scheduled backup completed successfully'};
    if(j%4===3)return {...event,source:'cloud',message:'Service health check completed'};
    return {...event,EventID:4625,message:'Failed account authentication'};
  })};
}
async function run(owner){
  for(let b=0;b<BATCHES;b++){
    const r=await call(owner,'ingest',batch(owner,b),'intake');
    assert.equal(r.ingested,SIZE);
    assert.ok(r.alerts>0);
    counts.ingested+=r.ingested; counts.alerts+=r.alerts;
    const overview=await call(owner,'overview',null,'overview');
    assert.equal(overview.totals.events,(b+1)*SIZE);
    const queue=await call(owner,'alerts?page=1&limit=10',null,'queue');
    assert.ok(queue.alerts.length>0 && queue.alerts.every(a=>a.host.startsWith(owner+'-')));
    if(b%4===0){
      const review=await call(owner,'investigate',{alert_id:queue.alerts[0].id},'investigation');
      assert.ok(review.summary);
    }
  }
  const retry=await call(owner,'ingest',batch(owner,0));
  assert.equal(retry.ingested,0);assert.equal(retry.duplicates,SIZE);counts.replayed+=retry.duplicates;
}
const started=performance.now();
await Promise.all(Array.from({length:USERS},(_,i)=>run('tenant-'+i)));
const elapsed=performance.now()-started;
function summarize(values){
  values.sort((a,b)=>a-b);
  const p=n=>+values[Math.ceil(n*values.length)-1].toFixed(2);
  return {n:values.length,p50:p(.50),p95:p(.95),p99:p(.99)};
}
console.log(JSON.stringify({mode:'in-process, single Node event loop, synchronous in-memory SQLite',
  node:process.version,logicalCPUs:cpus().length,users:USERS,batchesPerUser:BATCHES,batchSize:SIZE,
  ...counts,elapsedMs:+elapsed.toFixed(2),eventsPerSecond:+(counts.ingested*1000/elapsed).toFixed(1),
  latencyMs:Object.fromEntries(Object.entries(samples).map(([k,v])=>[k,summarize(v)]))},null,2));
