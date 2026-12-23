import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {randomBytes} from 'node:crypto';
import {existsSync,mkdtempSync,readFileSync,writeFileSync,statSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname,join,resolve} from 'node:path';
import {createRuntime,gateway,snapshot,startLab,checkBackupSize} from './lab.mjs';

test('backup storage warning counts only generated snapshot files and never prunes',t=>{
  const directory=temporaryLab(t);
  const files=['lab-2026-01-01T00-00-00.000Z.json','lab-2026-01-02T00-00-00.000Z.json'];
  for(const name of files)writeFileSync(join(directory,name),'12345');
  writeFileSync(join(directory,'unrelated.json'),'ignored');
  const warnings=[];
  const warn=msg=>warnings.push(msg);
  assert.equal(checkBackupSize(directory,11,warn),10);
  assert.equal(warnings.length,0);
  assert.equal(checkBackupSize(directory,10,warn),10);
  assert.equal(warnings.length,1);
  assert.match(warnings[0],/2 snapshots/);
  assert.ok(files.every(name=>readFileSync(join(directory,name),'utf8')==='12345'));
});

function temporaryLab(t){
  const base=resolve(tmpdir());
  const root=mkdtempSync(join(base,'opensoc-lab-'));
  t.after(()=>{
    assert.equal(dirname(root),base);
    rmSync(root,{recursive:true,force:true,maxRetries:3});
  });
  return root;
}

async function start(t,dispatch){
  const password=randomBytes(32).toString('hex');
  const server=gateway({password,dispatch,port:0});
  t.after(()=>{server.closeAllConnections();server.close()});
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  const origin='http://127.0.0.1:'+server.address().port;
  const request=(url,init={})=>fetch(origin+url,{...init,redirect:'manual'});
  async function login(){
    const response=await request('/_lab/login',{method:'POST',headers:{origin},body:new URLSearchParams({password})});
    assert.equal(response.status,303);
    return response.headers.get('set-cookie').split(';')[0];
  }
  return {request,password,origin,login};
}

test('lab rejects anonymous reads and foreign origins, controls owner identity and logout',async t=>{
  let received;
  const {request,password,origin,login}=await start(t,async(url,init)=>{received=init;return Response.json({ok:true})});
  const page=await request('/');
  assert.equal(page.status,200);
  assert.match(page.headers.get('content-security-policy'),/form-action 'self'/);
  // Browsers send 'Origin: null' with a form when the policy is 'no-referrer', and the lab refuses that.
  assert.equal(page.headers.get('referrer-policy'),'same-origin');
  const hidden=await request('/_lab/login',{method:'POST',headers:{origin:'null'},body:new URLSearchParams({password})});
  assert.equal(hidden.status,403);
  const markup=await page.text();
  assert.match(markup,/AlertLantern · Local lab/);
  assert.match(markup,/\.sites-runtime\/lab-password/);
  assert.doesNotMatch(markup,/<script|https?:\/\//i);
  const forged={'oai-authenticated-user-id':'outsider','x-lab-internal':'arbitrary'};
  assert.equal((await request('/api/overview',{headers:forged})).status,401);
  const denied=await request('/_lab/login',{method:'POST',headers:{origin},body:new URLSearchParams({password:'incorrect'})});
  assert.equal(denied.status,403);
  assert.match(await denied.text(),/role="alert"/);
  const cookie=await login();
  assert.equal((await request('/api/overview',{headers:{cookie,...forged}})).status,200);
  assert.equal(received.headers['oai-authenticated-user-id'],'opensoc-lab');
  assert.equal(received.headers.cookie,undefined);
  assert.equal(received.headers['x-lab-internal'],undefined);
  assert.equal((await request('/api/samples',{method:'POST',headers:{cookie,origin:'https://other.invalid'}})).status,403);
  assert.equal((await request('/api/samples',{method:'POST',headers:{cookie}})).status,403);
  assert.equal((await request('/signout-with-chatgpt',{headers:{cookie}})).status,303);
  assert.equal((await request('/api/overview',{headers:{cookie}})).status,401);
});

test('collector forwarding requires both credentials and is restricted to ingestion',async t=>{
  let received;
  const {request,password}=await start(t,async(url,init)=>{received=init;return Response.json({ok:true})});
  const auth={authorization:'Bearer osc_synthetic'};
  const headers={...auth,'oai-sites-authorization':'Bearer '+password,'content-type':'application/json'};
  assert.equal((await request('/api/ingest',{method:'POST',headers:auth,body:'{}'})).status,403);
  assert.equal((await request('/api/tokens',{method:'POST',headers,body:'{}'})).status,403);
  assert.equal((await request('/api/ingest',{method:'POST',headers,body:'{}'})).status,200);
  assert.equal(received.headers.authorization,auth.authorization);
  assert.equal(received.headers['oai-sites-authorization'],undefined);
  assert.equal(received.headers['oai-authenticated-user-id'],undefined);
});

test('lab backup rejects non-OK and unexpected exports, writes only the expected format',async t=>{
  const directory=temporaryLab(t);
  await assert.rejects(snapshot(async()=>new Response('',{status:413}),directory));
  await assert.rejects(snapshot(async()=>Response.json({format:'opensoc-backup-v1',tables:{api_tokens:[]}}),directory));
  const exportBody={format:'opensoc-backup-v1',created_at:new Date().toISOString(),tables:{events:[],alerts:[],cases:[],audit:[],benchmarks:[],indicators:[],custom_rules:[]}};
  const name=await snapshot(async()=>Response.json(exportBody),directory);
  assert.deepEqual(JSON.parse(readFileSync(join(directory,name),'utf8')),exportBody);
});

const dist=process.env.OPENSOC_TEST_DIST||'dist';
const built={skip:!existsSync(join(dist,'server','index.js'))?'Run npm run build first':false};
test('lab backup accepts the export of the built Worker, with every table it writes',built,async t=>{
  const directory=temporaryLab(t),runtime=await createRuntime({dist});
  try{
    const name=await snapshot(runtime.dispatch,directory);
    assert.ok(Object.keys(JSON.parse(readFileSync(join(directory,name),'utf8')).tables).includes('custom_rules'));
  }finally{await runtime.close();}
});
test('launcher refuses malformed credentials without replacing them',async t=>{
  const directory=temporaryLab(t);
  const file=join(directory,'lab-password');
  writeFileSync(file,'incomplete',{mode:0o600});
  await assert.rejects(startLab({directory,port:0}),/64-character hex/);
  assert.equal(readFileSync(file,'utf8'),'incomplete');
});

test('launcher persists data and credentials on loopback but invalidates sessions on restart',built,async t=>{
  const directory=join(temporaryLab(t),'.sites-runtime');
  const file=join(directory,'lab-password');
  let previous;
  for(let run=0;run<2;run++){
    const {server,close}=await startLab({directory,dist,port:0});
    try{
      const {address,port}=server.address();
      assert.equal(address,'127.0.0.1');
      const origin='http://127.0.0.1:'+port;
      const password=readFileSync(file,'utf8');
      assert.ok(/^[a-f0-9]{64}$/.test(password));
      if(process.platform!=='win32')assert.equal(statSync(file).mode&0o077,0);
      if(previous){
        assert.ok(password===previous.password);
        const old=await fetch(origin+'/api/audit',{headers:{cookie:previous.cookie}});
        assert.equal(old.status,401);
      }
      const login=await fetch(origin+'/_lab/login',{method:'POST',headers:{origin},
        body:new URLSearchParams({password}),redirect:'manual'});
      assert.equal(login.status,303);
      const cookie=login.headers.get('set-cookie').split(';')[0];
      if(!previous){
        const inserted=await fetch(origin+'/api/cases',{method:'POST',headers:{cookie,origin,'content-type':'application/json'},
          body:JSON.stringify({title:'Synthetic local case'})});
        assert.equal(inserted.status,201);
        previous={password,cookie};
      }else{
        const audit=await fetch(origin+'/api/audit',{headers:{cookie}});
        assert.equal(audit.status,200);
        assert.equal((await audit.json()).verified,1);
      }
    }finally{await close()}
  }
});

async function lab(t){
  const runtime=await createRuntime({dist});
  t.after(runtime.close);
  const {request,origin,login}=await start(t,runtime.dispatch);
  const headers={cookie:await login(),origin,'content-type':'application/json'};
  async function api(path,method='GET',data,status=method==='POST'?201:200){
    const res=await request('/api/'+path,{headers,method,body:JSON.stringify(data)});
    const body=await res.json();
    assert.equal(res.status,status,method+' '+path+' returned '+res.status+' '+(body.error||''));
    return body;
  }
  return {api,headers,request};
}
test('real built Worker, assets, local migrations and isolated intake',
  built,async t=>{
    const {request,headers}=await lab(t);
    assert.match(await (await request('/',{headers})).text(),/Overview/);
    assert.equal((await request('/alertlantern.svg',{headers})).status,200);
    const data=await request('/api/ingest',{method:'POST',headers,body:JSON.stringify({events:[{message:'lab test',idempotency_key:'lab-demo'}]})});
    assert.equal(data.status,201);
    assert.equal((await data.json()).ingested,1);
    const overview=await request('/api/overview',{headers});
    assert.equal((await overview.json()).totals.events,1);
    const health=await (await request('/api/health',{headers})).json();
    assert.equal(health.status,'ok');
    const exported=await request('/api/backup',{headers});
    assert.equal(exported.status,200);
    const body=await exported.json();
    assert.equal(body.format,'opensoc-backup-v1');
    assert.equal(body.tables.events.length,1);
    assert.equal(body.tables.api_tokens,undefined);
  });

test('built Worker links sample evidence, edits tasks and keeps live cases separate',built,async t=>{
  const {api}=await lab(t);
  await api('samples','POST',{});
  const {alerts}=await api('alerts?scope=sample');
  const a=alerts.find(alert=>alert.host==='WIN-FIN-01');
  assert.ok(a);
  const investigation=await api('investigate','POST',{alert_id:a.id,question:'What else happened on this host?'},200);
  assert.ok(investigation.timeline.some(event=>event.id===a.event_id));
  const related=investigation.related.find(alert=>alert.id!==a.id&&alert.host===a.host);
  assert.ok(related);
  const {id}=await api('cases','POST',{title:'Synthetic finance investigation',alert_id:a.id});
  const path='cases/'+id;
  await api(path,'PATCH',{alert_id:related.id,task:'Review evidence',note:'Correlated on host'});
  const linked=await api(path);
  assert.equal(linked.sample,1);
  assert.equal(linked.alert_count,2);
  assert.deepEqual(linked.linked.map(alert=>alert.id).sort(),[a.id,related.id].sort());
  assert.ok(linked.linked.every(alert=>alert.status==='investigating'&&alert.case_id===id));
  assert.equal(linked.notes[0].text,'Correlated on host');
  assert.equal(linked.tasks[0].done,false);
  await api(path,'PATCH',{task_id:linked.tasks[0].id,done:true,status:'investigating'});
  const saved=await api(path);
  assert.equal(saved.tasks[0].done,true);
  assert.equal(saved.status,'investigating');
  await api(path,'PATCH',{alert_id:a.id,task:'Should not persist'},409);
  assert.equal((await api(path)).tasks.length,1);
  const live=await api('cases','POST',{title:'Separate live investigation'});
  const unlinked=alerts.find(alert=>![a.id,related.id].includes(alert.id));
  await api('cases/'+live.id,'PATCH',{alert_id:unlinked.id},409);
  assert.equal((await api('alerts/'+unlinked.id)).case_id,null);
  assert.deepEqual((await api('cases?scope=live')).cases.map(c=>c.id),[live.id]);
  assert.deepEqual((await api('cases?scope=sample')).cases.map(c=>c.id),[id]);
});

test('built Worker verifies the stored R2 snapshot and signed audit trail',built,async t=>{
  const {api}=await lab(t);
  await api('backup/latest','GET',undefined,404);
  await api('ingest','POST',{events:[{message:'first lab entry'}]});
  const {snapshot}=await api('settings');
  assert.equal(snapshot.enabled,true);
  assert.ok(Number.isFinite(Date.parse(snapshot.last)));
  const stored=await api('backup/latest');
  assert.equal(stored.format,'opensoc-backup-v1');
  assert.equal(stored.tables.events[0].message,'first lab entry');
  assert.equal(stored.tables.events[0].owner,undefined);
  assert.equal(stored.tables.api_tokens,undefined);
  assert.match(stored.tables.audit[0].signature,/^[a-f0-9]{64}$/);
  const {audit,verified,invalid}=await api('audit');
  assert.deepEqual(audit.map(row=>row.action),['backup.exported','events.ingested']);
  assert.equal(verified,2);
  assert.equal(invalid,0);
  assert.ok(audit.every(row=>row.check==='verified'));
});

test('built Worker streams a new revision after an audited mutation',built,async t=>{
  const {api,request,headers}=await lab(t);
  const stream=await request('/api/stream',{headers,signal:AbortSignal.timeout(14000)});
  assert.equal(stream.status,200);
  assert.match(stream.headers.get('content-type'),/^text\/event-stream/);
  const reader=stream.body.pipeThrough(new TextDecoderStream()).getReader();
  let data='';
  async function revision(){
    while(!data.includes('\n\n')){
      const {value,done}=await reader.read();
      assert.equal(done,false,'stream ended before a revision arrived');
      data+=value;
    }
    const end=data.indexOf('\n\n');
    const frame=data.slice(0,end);
    data=data.slice(end+2);
    return JSON.parse(frame.match(/^data: (.+)$/m)[1]).revision;
  }
  try{
    assert.equal(await revision(),'empty');
    await api('cases','POST',{title:'Lab revision'});
    // A slow first write can span a heartbeat. Keep waiting within the request timeout.
    let next;
    do{next=await revision();}while(next==='empty');
    assert.match(next,/^[a-f0-9-]{36}$/);
    const {tables}=await api('backup');
    assert.equal(next,tables.audit[0].id);
  }finally{await reader.cancel();}
});

test('built Worker downloads a due feed on a timer or after a change, and keeps the list when it fails',built,async t=>{
  const feed='https://feodotracker.abuse.ch/downloads/ipblocklist.txt';
  const requests=[];
  let reply=()=>new Response('# synthetic\n192.0.2.1\n192.0.2.2\n');
  const runtime=await createRuntime({outbound:request=>{requests.push(request);return reply();}});
  t.after(()=>runtime.close());
  const call=async(path,body)=>{
    const response=await runtime.dispatch('http://127.0.0.1:8789/api/'+path,{method:body?'POST':'GET',
      headers:{'oai-authenticated-user-id':'opensoc-lab','content-type':'application/json'},body:body&&JSON.stringify(body)});
    return {status:response.status,body:await response.json()};
  };
  await runtime.tick();
  assert.equal(requests.length,0,'nothing is requested while downloads are off');
  const on=await call('intelligence/schedule',{enabled:true});
  assert.deepEqual([on.status,on.body.feed.error,on.body.feed.failures],[200,null,0]);
  assert.deepEqual(requests.map(r=>[r.method,r.url,r.headers.get('cookie'),r.headers.get('authorization')]),[['GET',feed,null,null]]);
  assert.deepEqual((await call('intelligence')).body.indicators.map(i=>i.value).sort(),['192.0.2.1','192.0.2.2']);
  assert.equal((await call('intelligence/preview')).body.text,'192.0.2.1\n192.0.2.2');
  const makeDue=async()=>(await runtime.database()).prepare("UPDATE feed_schedules SET next_at='2000-01-01T00:00:00.000Z'").run();
  const active=async()=>(await call('intelligence')).body.indicators.filter(i=>i.status==='active').map(i=>i.value).sort();
  const seen=requests.length;
  await runtime.tick();
  assert.equal(requests.length,seen,'a timer does nothing before the download is due');
  await makeDue();
  reply=()=>new Response('192.0.2.2\n192.0.2.3\n');
  await runtime.tick();
  assert.deepEqual([requests.length,await active()],[seen+1,['192.0.2.2','192.0.2.3']]);
  await makeDue();
  reply=()=>new Response('192.0.2.3\n192.0.2.4\n');
  assert.equal((await call('ingest',{events:[{message:'synthetic',idempotency_key:'due'}]})).status,201);
  // The response does not wait for the download.
  for(let i=0;i<100&&!(await active()).includes('192.0.2.4');i++)await new Promise(r=>setTimeout(r,50));
  assert.deepEqual([requests.length,await active()],[seen+2,['192.0.2.3','192.0.2.4']]);
  // A redirect must not be followed to another address.
  reply=()=>new Response(null,{status:302,headers:{location:'https://redirect.invalid/list.txt'}});
  await call('intelligence/schedule',{enabled:true});
  const failed=(await call('intelligence')).body;
  assert.match(failed.feed.error,/unavailable/);
  assert.equal(failed.indicators.filter(i=>i.status==='active').length,2);
  assert.ok(requests.every(r=>r.url===feed),'only the feed address is ever requested');
});

test('built Worker can reach a configured model provider and never follows a redirect with the key',built,async t=>{
  const provider='https://provider.invalid/v1/chat/completions';
  const requests=[];
  let reply=()=>Response.json({choices:[{message:{content:'{"choice":2}'}}]});
  const runtime=await createRuntime({settings:{LLM_API_URL:provider,LLM_MODEL:'test-model',LLM_API_KEY:'test-only-provider-key'},
    outbound:request=>{requests.push(request);return reply();}});
  t.after(()=>runtime.close());
  const call=async(path,body)=>{
    const response=await runtime.dispatch('http://127.0.0.1:8789/api/'+path,{method:body?'POST':'GET',
      headers:{'oai-authenticated-user-id':'opensoc-lab','content-type':'application/json'},body:body&&JSON.stringify(body)});
    assert.ok(response.ok,path+' '+response.status);
    return response.json();
  };
  await call('samples',{});
  const alert=(await call('alerts')).alerts[0];
  assert.equal((await call('investigate',{alert_id:alert.id})).mode,'evidence-summary');
  assert.equal((await call('investigate',{alert_id:alert.id,mode:'auto'})).mode,'evidence-summary');
  assert.equal(requests.length,0,'only an explicit choice contacts the provider');
  assert.equal((await call('investigate',{alert_id:alert.id,mode:'hosted'})).mode,'hosted-ai');
  assert.deepEqual(requests.map(r=>[r.url,r.headers.get('authorization')]),[[provider,'Bearer test-only-provider-key']]);
  reply=()=>new Response(null,{status:307,headers:{location:'https://redirect.invalid/'}});
  assert.equal((await call('investigate',{alert_id:alert.id,mode:'hosted'})).mode,'evidence-summary');
  assert.deepEqual(requests.map(r=>r.url),[provider,provider]);
});
