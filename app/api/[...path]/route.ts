import { waitUntil } from 'cloudflare:workers';
import { parseCSV, redactString } from '@/lib/engine';
import { rules } from '@/lib/rules';
import { sampleEvents, smokeFixtures } from '@/lib/samples';
import { evaluate, EvaluationInputError } from '@/lib/evaluation';
import { aiStatus, investigate, InvestigationInputError } from '@/lib/investigator';
import catalog from '@/data/mitre-catalog.json';
import {
  APIError, authenticate, auditReport, body, config, decode, digest, id, json, now,
  rateLimit, requireValue, row, rows, sql, throttle, write, type Session
} from '@/lib/server/core';
import { ingest } from '@/lib/server/ingest';
import { caseDetail, createCase, updateCase } from '@/lib/server/cases';
import { list, overview, scopeFor, scopeSQL, joins, alertById, relatedEvidence, revisionStream } from '@/lib/server/queries';
import { alertGraph } from '@/lib/server/graph';
import { addIndicators } from '@/lib/server/intelligence';
import { feedPreview, feedStatus, runDueFeeds, setSchedule } from '@/lib/server/feeds';
import { withStatus } from '@/lib/indicator-status';
import { backup, dailySnapshot, retentionDays, snapshotStatus } from '@/lib/server/backup';
import { report } from '@/lib/server/report';

export const dynamic='force-dynamic';
const version='2.2.0';

async function settings(request:Request,s:Session){
  const ai=aiStatus(config);
  const owner=s.role==='owner';
  return json({
    user:{email:request.headers.get('oai-authenticated-user-email')||'',role:s.role},
    ai, retentionDays:retentionDays(),
    snapshot:owner?await snapshotStatus(s.owner):{enabled:false,last:null},
    engines:[
      {name:'Rules',status:'active',detail:rules.length+' curated rules · Sigma selection subset'},
      {name:'ML baseline',status:'baseline',detail:'Naive Bayes · 40 synthetic training sentences'},
      {name:'Network flow model',status:'advisory',detail:'UNSW-NB15 · 26 numeric fields · review only'},
      {name:'Correlation',status:'active',detail:'10-minute authentication and multi-stage sequences'},
      {name:'Threat intelligence',status:'active',detail:'Reviewed indicators and MITRE ATT&CK catalog'},
      {name:'AI investigator',status:ai.local||ai.hosted?'configured':'evidence only',
        detail:'Evidence review available · Local endpoint '+(ai.local?'configured':'off')+' · Hosted endpoint '+(ai.hosted?'configured':'off')}
    ],
    tokens:owner?await rows('SELECT id,name,created_at,last_used,revoked FROM api_tokens WHERE owner=? ORDER BY created_at DESC',s.owner):[],
    storage:'Cloudflare D1',version
  });
}

async function read(request:Request,s:Session,path:string,p:URLSearchParams){
  const {owner}=s,scope=scopeFor(p);
  if(path==='stream')return revisionStream(owner,request);
  if(path==='overview')return overview(owner,scope);
  if(path==='events'||path==='alerts'||path==='cases')return list(owner,path,p,scope);
  if(path==='settings')return settings(request,s);
  if(path==='audit')return json(await auditReport(s));
  if(path==='backup'||path==='backup/latest')return backup(s,path==='backup/latest');
  if(path==='report')return report(owner,scope);
  if(path==='intelligence/preview')return feedPreview();
  if(path==='intelligence')return json({indicators:withStatus(await rows('SELECT id,value,type,note,created_at,source,expires_at,updated_at FROM indicators WHERE owner=? ORDER BY created_at DESC,value',owner),now()),feed:await feedStatus(owner)});
  if(path==='benchmarks'){
    const history=await rows('SELECT * FROM benchmarks WHERE owner=? ORDER BY timestamp DESC LIMIT 30',owner);
    return json({benchmarks:history.map(b=>decode(b,['result']))});
  }
  if(path==='coverage'){
    const totals=await rows('SELECT j.value AS technique,count(*) AS n FROM '+joins+',json_each(a.techniques) j WHERE a.owner=?'+scopeSQL(scope)+' GROUP BY j.value',owner);
    const counts=new Map(totals.map(t=>[t.technique,t.n]));
    return json({catalog:{retrievedAt:catalog.retrievedAt,source:catalog.source,sha256:catalog.sha256,total:catalog.techniques.length},
      tactics:catalog.tactics,techniques:catalog.techniques.map(t=>({...t,rules:rules.filter(r=>r.technique===t.id).map(r=>r.title),alerts:counts.get(t.id)||0})),rules});
  }
  const [kind,key]=path.split('/');
  if(key&&kind==='graph')return json(await alertGraph(owner,key));
  if(key&&kind==='alerts')return json(await alertById(owner,key));
  if(key&&kind==='cases')return caseDetail(owner,key);
  if(key&&kind==='events'){
    const e=await row('SELECT * FROM events WHERE id=? AND owner=?',key,owner);
    if(!e)throw new APIError(404,'Event not found.');
    return json(decode(e,['raw','techniques','evidence']));
  }
  throw new APIError(404,'API endpoint not found.');
}

async function change(request:Request,s:Session,path:string){
  const {owner}=s,method=request.method;
  const [kind,key]=path.split('/');
  if(method==='DELETE'){
    if(path==='samples'){
      await write(s,'samples.deleted','Removed labeled sample events and their alerts.',[
        sql('UPDATE cases SET sample=1 WHERE owner=? AND sample IS NULL AND id IN (SELECT a.case_id FROM '+joins+' WHERE a.owner=? AND e.sample=1)',owner,owner),
        sql('DELETE FROM alerts WHERE owner=? AND event_id IN (SELECT id FROM events WHERE owner=? AND sample=1)',owner,owner),
        sql('DELETE FROM events WHERE owner=? AND sample=1',owner),
        sql('DELETE FROM host_days WHERE owner=? AND sample=1',owner)
      ]);
    }else if(kind==='tokens'&&key){
      await write(s,'token.revoked',key,[sql('UPDATE api_tokens SET revoked=1 WHERE id=? AND owner=?',key,owner)]);
    }else if(kind==='intelligence'&&key){
      await write(s,'indicator.deleted',key,[sql('DELETE FROM indicators WHERE id=? AND owner=?',key,owner)]);
    }else throw new APIError(404,'API endpoint not found.');
    return json({ok:true});
  }
  const b=await body(request);
  if(method==='PATCH'){
    if(key&&kind==='cases')return updateCase(s,key,b);
    if(key&&kind==='alerts'){
      if(!['open','investigating','resolved','false_positive'].includes(b.status))throw new APIError(400,'Invalid alert status.');
      await alertById(owner,key);
      await write(s,'alert.status',key+' '+b.status,[sql('UPDATE alerts SET status=? WHERE id=? AND owner=?',b.status,key,owner)]);
      return json({ok:true});
    }
    throw new APIError(404,'API endpoint not found.');
  }
  if(method!=='POST')throw new APIError(405,'Method not allowed.');
  if(path==='cases')return createCase(s,b);
  if(path==='ingest'){
    let input=b.events;
    if(b.csv!==undefined){
      if(typeof b.csv!=='string')throw new APIError(400,'CSV must be text.');
      try{input=parseCSV(b.csv);}catch(e){throw new APIError(400,(e as Error).message);}
    }
    if(!Array.isArray(input))throw new APIError(400,'Provide an events array or csv string.');
    return json(await ingest(s,input),201);
  }
  if(path==='samples')return json(await ingest(s,sampleEvents(),true),201);
  if(path==='intelligence/schedule')return setSchedule(s,b);
  if(path==='intelligence'||path==='intelligence/import')return addIndicators(s,b,path==='intelligence/import');
  if(path==='tokens'){
    const token='osc_'+id().replace(/-/g,'')+id().replace(/-/g,'');
    const name=redactString(requireValue(b.name,80));
    await write(s,'token.created','Issued ingestion-only token',[
      sql('INSERT INTO api_tokens (id,owner,name,hash,created_at,revoked) VALUES (?,?,?,?,?,0)',id(),owner,name,await digest(token),now())
    ]);
    return json({token,warning:'Copy now. This token is shown only once and can only ingest events.'},201);
  }
  if(path==='benchmarks'){
    const result=evaluate(b.fixtures===undefined?smokeFixtures:b.fixtures,{pipeline:b.pipeline,disable:b.disable});
    const dataset=b.fixtures===undefined?'Authored functional smoke suite':redactString(requireValue(b.dataset||'User-supplied evaluation dataset'));
    await write(s,'benchmark.completed',result.total+' cases evaluated',[
      sql('INSERT INTO benchmarks (id,owner,timestamp,dataset,result) VALUES (?,?,?,?,?)',id(),owner,now(),dataset,JSON.stringify(result))
    ]);
    return json(result);
  }
  if(path==='investigate'){
    const alert=await alertById(owner,requireValue(b.alert_id));
    const mode=b.mode===undefined?(b.use_llm===true?'hosted':'evidence'):b.mode;
    if(s.role==='viewer'&&mode!=='evidence')throw new APIError(403,'Viewer accounts can use the evidence summary only.');
    if(b.use_llm===true&&!aiStatus(config).hosted)throw new APIError(409,'Hosted AI is not configured. Use the evidence summary.');
    if(mode!=='evidence')await rateLimit(s,'model',10);
    const {timeline,related}=await relatedEvidence(owner,alert);
    const result=await investigate({alert,timeline,related,question:b.question,mode},config);
    if(mode!=='evidence')await write(s,'ai.investigation',alert.id+' · '+result.mode,[]);
    return json({...result,timeline,related,techniques:alert.techniques});
  }
  throw new APIError(404,'API endpoint not found.');
}

async function handle(request:Request){
  try{
    const url=new URL(request.url);
    const path=url.pathname.replace(/^\/api\//,'').replace(/\/$/,'');
    if(!/^[a-z]+(?:\/[a-zA-Z0-9_-]{1,100})?$/.test(path))throw new APIError(404,'API endpoint not found.');
    if(path==='health'&&request.method==='GET')return json({service:'alertlantern',version,status:'ok',timestamp:now()});
    if(request.method!=='GET'){
      const origin=request.headers.get('origin');
      if((origin&&origin!==url.origin)||request.headers.get('sec-fetch-site')==='cross-site')
        throw new APIError(403,'Cross-origin writes are not allowed.');
    }
    const s=await authenticate(request,path);
    await throttle(s,path,request.method);
    if(request.method==='GET')return await read(request,s,path,url.searchParams);
    const response=await change(request,s,path);
    if(response.ok&&path!=='investigate'&&path!=='tokens'){
      try{await dailySnapshot(s);}catch{console.warn('AlertLantern snapshot was not completed. Review backup limits and storage.');}
      // Hosts without a timer still update: the first change after a download is due starts it in the background.
      waitUntil(runDueFeeds(s.owner).catch(()=>console.warn('AlertLantern feed check was not completed.')));
    }
    return response;
  }catch(e){
    if(e instanceof InvestigationInputError||e instanceof EvaluationInputError)return json({error:e.message},400);
    if(e instanceof APIError)return json({error:e.message},e.status,e.status===429?{'Retry-After':String(60-new Date().getUTCSeconds())}:{});
    console.error('AlertLantern API request failed',e instanceof Error?e.name:'unknown');
    return json({error:'The request could not be completed. Check service health and try again.'},500);
  }
}
export const GET=handle;
export const POST=handle;
export const PATCH=handle;
export const DELETE=handle;
