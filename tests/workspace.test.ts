import test from 'node:test';
import assert from 'node:assert/strict';
import type { ApiBody, Row } from './api-types';
import {env} from 'cloudflare:workers';
import {GET,POST,PATCH,DELETE} from '../app/api/[...path]/route';
import {parseFeed} from '../lib/server/intelligence';
import {row,rows,run,sql,write} from '../lib/server/core';
import {dailySnapshot,retentionDays} from '../lib/server/backup';

const cfg=env as unknown as Row;
function client(owner:string){
  return async (url:string,data?:object,method:'GET'|'POST'|'PATCH'|'DELETE'=data?'POST':'GET')=>{
    const r=await ({GET,POST,PATCH,DELETE})[method](new Request('https://example.test/api/'+url,{
      method,headers:{'oai-authenticated-user-id':owner,'content-type':'application/json'},
      body:data?JSON.stringify(data):undefined}));
    return {status:r.status,headers:r.headers,body:(r.headers.get('content-type')?.includes('json')?await r.json():await r.text()) as ApiBody};
  };
}
const synthetic=(host='alpha',sequence=1)=>({timestamp:'2026-10-28T01:00:0'+sequence+'.000Z',
  source:'windows',action:'process',host,user:'caseuser',process:'powershell.exe',command:'powershell.exe -enc EXAMPLE',message:'Analyst fixture '+sequence});

test('dashboard views, exact scopes and time ranges stay consistent across pages',async()=>{
  const a=client('scopes');
  assert.equal((await a('samples',{})).status,201);
  await a('ingest',{events:[synthetic(),synthetic('beta',2),{host:'alpha',user:'caseuser',EventID:4625,message:'login failure'}]});
  assert.equal((await a('overview?scope=live')).body.totals.events,3);
  assert.equal((await a('overview?scope=sample')).body.totals.events,44);
  assert.equal((await a('events?scope=live&host=alpha&user=CaseUser')).body.total,2);
  assert.equal((await a('events?scope=live&q=show+failed+windows+logins+host:alpha')).body.total,1);
  assert.equal((await a('events?scope=live&from=2026-10-28T01:00:01Z&to=2026-10-28T01:00:02Z')).body.total,1);
  assert.equal((await a('events?scope=live&q=%25')).body.total,0);
  for(const url of ['alerts?page=-1','events?from=bad','cases?limit=250','coverage?scope=bad'])assert.equal((await a(url)).status,400);
  const page=(await a('alerts?scope=live&limit=1&status=active')).body;
  assert.equal(page.total,2);
  assert.equal(page.alerts.length,1);
  assert.notEqual(page.alerts[0].id,(await a('alerts?scope=live&limit=1&page=2')).body.alerts[0].id);
  assert.equal((await a('alerts?q=beta&scope=live')).body.total,1);
  assert.equal((await a('coverage?scope=live')).body.techniques.find((t:Row)=>t.id==='T1059.001').alerts,2);
  assert.match((await a('report?scope=live')).body,/Events: 3; labeled samples: 0/);
});

test('a case supports scoped attachments, tasks, notes and consistent cleanup',async()=>{
  const a=client('case-editor');
  await a('samples',{});
  await a('ingest',{events:[synthetic(),synthetic('alpha',2)]});
  const [first,second]=(await a('alerts?scope=live')).body.alerts;
  const sample=(await a('alerts?scope=sample')).body.alerts[0];
  const result=await a('cases',{title:'Related signals',alert_id:first.id});
  assert.equal(result.status,201);
  const path='cases/'+result.body.id;
  assert.equal((await a(path,{alert_id:sample.id},'PATCH')).status,409);
  assert.equal((await a(path,{alert_id:second.id},'PATCH')).status,200);
  assert.equal((await a(path,{alert_id:second.id},'PATCH')).status,409);
  assert.equal((await a(path,{task:'Review sign-ins',note:'Keep timeline'},'PATCH')).status,200);
  const c=(await a(path)).body;
  assert.equal(c.linked.length,2);
  assert.equal(c.notes.length,1);
  assert.equal(c.tasks[0].done,false);
  assert.equal((await a(path,{task_id:c.tasks[0].id,done:true},'PATCH')).status,200);
  assert.equal((await a(path)).body.tasks[0].done,true);
  assert.equal((await a('cases?scope=live&q=signals')).body.total,1);
  assert.equal((await client('other-workspace')(path)).status,404);
  assert.equal((await client('other-workspace')('alerts/'+first.id)).status,404);
  const inv=(await a('investigate',{alert_id:first.id,question:'Explain the timeline'})).body;
  assert.equal(inv.related.length,1);
  assert.equal(inv.related[0].id,second.id);
  assert.ok(!JSON.stringify(inv.payload).includes('caseuser'));
  assert.equal((await a('investigate',{alert_id:first.id,mode:'invalid'})).status,400);
  await a('cases',{title:'sample only',alert_id:sample.id});
  await a('samples',undefined,'DELETE');
  assert.equal((await a('cases?scope=sample')).body.total,1);
  assert.equal((await a('cases?scope=live')).body.total,1);
});

test('legacy cases inherit scope from their linked alerts and retain it after cleanup',async()=>{
  const a=client('legacy');
  await a('samples',{});
  const alert=(await a('alerts')).body.alerts[0];
  const c=(await a('cases',{title:'Legacy',alert_id:alert.id})).body;
  await sql('UPDATE cases SET sample=NULL WHERE id=?',c.id).run();
  assert.equal((await a('cases?scope=live')).body.total,0);
  await a('samples',undefined,'DELETE');
  assert.equal((await a('cases/'+c.id)).body.sample,1);
});

test('membership is server-defined and read-only users cannot change data or request a model',async()=>{
  cfg.SOC_TEAM_JSON=JSON.stringify({owner:'admin',analysts:['operator'],viewers:['reader']});
  try{
    const a=client('admin'),b=client('operator'),v=client('reader');
    assert.equal((await client('unknown')('events')).status,403);
    await a('tokens',{name:'private'});
    assert.equal((await b('settings')).body.user.role,'analyst');
    assert.deepEqual((await b('settings')).body.tokens,[]);
    assert.equal((await v('settings')).body.user.role,'viewer');
    for(const p of ['samples','tokens','intelligence','intelligence/import'])assert.equal((await b(p,{})).status,403);
    assert.equal((await v('ingest',{events:[synthetic()]})).status,403);
    assert.equal((await b('ingest',{events:[synthetic()]})).status,201);
    const id=(await v('alerts')).body.alerts[0].id;
    assert.equal((await v('investigate',{alert_id:id})).status,200);
    assert.equal((await v('investigate',{alert_id:id,mode:'hosted'})).status,403);
    assert.equal((await b('cases',{alert_id:id,title:'Operator case'})).status,201);
    assert.equal((await v('cases',{})).status,403);
    assert.equal((await b('backup')).status,403);
    assert.equal((await v('backup/latest')).status,403);
    cfg.SOC_TEAM_JSON='{"owner":"admin","viewers":["admin"]}';
    assert.equal((await a('overview')).status,503);
  }finally{delete cfg.SOC_TEAM_JSON;}
});

test('bulk indicators are validated before writing and duplicates counted exactly',async()=>{
  const a=client('intel-review');
  const text='# reviewed\ntype,value\nip,192.0.2.5\nEXAMPLE.TEST.\nexample.test\n'+'a'.repeat(64);
  assert.equal((await a('intelligence/import',{text:text+'\n999.0.0.1'})).status,400);
  assert.equal((await a('intelligence')).body.indicators.length,0);
  assert.deepEqual((await a('intelligence/import',{text})).body,{ok:true,added:3,duplicates:1});
  assert.equal((await a('intelligence/import',{text})).body.duplicates,4);
  assert.throws(()=>parseFeed('192.0.2.1\n'.repeat(1001)));
  assert.equal((await a('ingest',{events:[{message:'lookup',src_ip:'192.0.2.5'}]})).body.alerts,1);
});

test('rate limiting isolates actor and class with explicit retry timing',async()=>{
  const a=client('limit-check');
  for(let i=0;i<5;i++)assert.equal((await a('backup')).status,200);
  const r=await a('backup');
  assert.equal(r.status,429);
  assert.ok(+r.headers.get('Retry-After')!>0);
  assert.equal((await a('overview')).status,200);
  assert.equal((await client('limit-sibling')('backup')).status,200);
});

test('signed audit entries detect changes, survive unsigned history and roll back with failed writes',async()=>{
  const owner='audit-integrity',a=client(owner);
  // Pre-2.2 audit records predate both the actor and signature columns.
  await sql("INSERT INTO audit (id,owner,timestamp,action,detail) VALUES(?,?,?,?,?)",
    'legacy-audit',owner,'2026-01-01T00:00:00.000Z','case.created','Historical').run();
  cfg.SOC_AUDIT_KEY='test-only-'.repeat(5);
  try{
    await a('cases',{title:'Signed'});
    const report=(await a('audit')).body;
    assert.equal(report.verified,1);
    assert.equal(report.invalid,0);
    await sql("UPDATE audit SET detail='changed' WHERE owner=? AND signature IS NOT NULL",owner).run();
    assert.equal((await a('audit')).body.invalid,1);
    await sql('UPDATE audit SET signature=NULL WHERE owner=? AND actor IS NOT NULL',owner).run();
    assert.equal((await a('audit')).body.invalid,1);
    await assert.rejects(write({owner,actor:owner,role:'owner'},'no.commit','should roll back',[
      sql('UPDATE cases SET title=? WHERE owner=?','changed',owner),sql('INSERT INTO cases(id) VALUES(NULL)')]));
    assert.equal((await row('SELECT count(*) AS n FROM audit WHERE owner=?',owner))?.n,2);
    assert.equal((await a('cases?q=changed')).body.total,0);
  }finally{delete cfg.SOC_AUDIT_KEY;}
});

test('revision stream returns scoped metadata and supports cancellation',async()=>{
  const r=await GET(new Request('https://example.test/api/stream',{headers:{'oai-authenticated-user-id':'stream-check'}}));
  assert.match(r.headers.get('Content-Type')!,/text\/event-stream/);
  const reader=r.body!.getReader();
  try{assert.match(new TextDecoder().decode((await reader.read()).value),/data: {"revision":"empty"}/);}
  finally{await reader.cancel();}
});

test('export excludes authorization data, snapshot is owner-scoped, and only verified backups allow retention',async()=>{
  const files=new Map<string,Row>();
  cfg.BUCKET={
    head:async(k:string)=>files.get(k),get:async(k:string)=>files.get(k),
    put:async(k:string,value:string,options:Row)=>{
      const file={key:k,uploaded:new Date(),customMetadata:options.customMetadata,text:async()=>value};
      files.set(k,file);return file;
    },
    list:async({prefix}:{prefix:string})=>({objects:Array.from(files.values()).filter(x=>x.key.startsWith(prefix))}),
    delete:async(keys:string[])=>keys.forEach(k=>files.delete(k))
  };
  const owner='backup-owner',a=client(owner);
  try{
    assert.equal(retentionDays(),0);
    const secret=(await a('tokens',{name:'intake secret'})).body.token;
    await a('ingest',{events:[synthetic(),{message:'plain',timestamp:'2020-01-01T00:00:00Z'}]});
    const snapshot=(await a('backup/latest')).body;
    assert.equal(snapshot.tables.events.length,2);
    assert.ok(!JSON.stringify(snapshot).includes(secret));
    assert.equal(snapshot.tables.api_tokens,undefined);
    assert.equal(snapshot.tables.events[0].owner,undefined);
    assert.equal((await client('unrelated')('backup/latest')).status,404);
    const file=Array.from(files.values())[0];
    // An upload may finish the next UTC day. The stored key still identifies its snapshot.
    file.uploaded=new Date(file.uploaded.valueOf()+86400000);
    assert.equal((await a('backup/latest')).status,200);
    file.customMetadata.sha256='broken';
    assert.equal((await a('backup/latest')).status,409);
    await sql("UPDATE events SET received_at='2020-01-01T00:00:00Z',timestamp='2020-01-01T00:00:00Z' WHERE owner=?",owner).run();
    cfg.SOC_RETENTION_DAYS='30';
    files.clear();
    // Host counts follow the same window, in this workspace and live scope only.
    const kept=new Date().toISOString().slice(0,10);
    for(const [who,sample,day] of [[owner,0,'2020-01-01'],[owner,0,kept],[owner,1,'2020-01-01'],['backup-other',0,'2020-01-01']])
      await run('INSERT INTO host_days(owner,sample,host,day,h1) VALUES(?,?,?,?,2)',who,sample,'retention-host',day);
    await dailySnapshot({owner,actor:owner,role:'owner'});
    assert.equal((await a('events')).body.total,1);
    assert.equal((await a('alerts')).body.total,1);
    assert.deepEqual((await rows("SELECT owner,sample,day FROM host_days WHERE host='retention-host' ORDER BY owner,sample")).map(r=>[r.owner,r.sample,r.day]),
      [['backup-other',0,'2020-01-01'],[owner,0,kept],[owner,1,'2020-01-01']]);
  }finally{delete cfg.BUCKET;delete cfg.SOC_RETENTION_DAYS;}
});
