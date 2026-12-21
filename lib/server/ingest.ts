import {normalize,analyze} from '../engine';
import {WINDOW_MS,identity} from '../context-signals';
import {BASELINE_DAYS,type BaselineHistory} from '../behavior';
import {CHAIN_HOURS,type PriorAlert} from '../chains';
import type {SecurityEvent, Indicator} from '../types';
import {APIError,db,id,now,rows,sql,write,type Session} from './core';
// Per-account and per-host history for behaviour baselines. Bounded per query; a truncated history
// only delays a baseline (it must still reach the minimum count and days) and never widens scope.
const BASELINE_ROWS=1000;
async function baselineHistory(owner:string,sample:boolean,events:SecurityEvent[]):Promise<BaselineHistory[]>{
 const from=new Date(Date.parse(events[0].timestamp)-BASELINE_DAYS*86_400_000).toISOString(),to=events[events.length-1].timestamp;
 const out:BaselineHistory[]=[],seen=new Set<string>();
 const pick=(field:'user'|'host')=>[...new Set(events.map(e=>identity(e[field]).toLowerCase()).filter(Boolean))];
 for(const [field,values,extra] of [['user',pick('user'),''],['host',pick('host')," AND action='process'"]] as const){
  for(let start=0;start<values.length;start+=40){
   const chunk=values.slice(start,start+40);
   const found=await rows(`SELECT id,timestamp,host,user,action,process,sample FROM events WHERE owner=? AND sample=? AND timestamp>=? AND timestamp<?${extra} AND lower(${field}) IN (${chunk.map(()=>'?').join(',')}) ORDER BY timestamp DESC LIMIT ${BASELINE_ROWS}`,owner,sample?1:0,from,to,...chunk);
   for(const r of found)if(!seen.has(r.id)){seen.add(r.id);out.push({...r,sample:!!r.sample} as BaselineHistory);}
  }
 }
 return out;
}
// Earlier alerts on the batch's hosts or accounts for multi-stage chains, same owner and scope.
async function priorAlerts(owner:string,sample:boolean,events:SecurityEvent[]):Promise<PriorAlert[]>{
 const from=new Date(Date.parse(events[0].timestamp)-CHAIN_HOURS*3_600_000).toISOString(),to=events[events.length-1].timestamp;
 const out:PriorAlert[]=[],seen=new Set<string>();
 for(const field of ['host','user'] as const){
  const values=[...new Set(events.map(e=>identity(e[field]).toLowerCase()).filter(Boolean))];
  for(let start=0;start<values.length;start+=40){
   const chunk=values.slice(start,start+40);
   const found=await rows(`SELECT a.id,a.title,a.techniques,e.timestamp,e.host,e.user,e.sample FROM alerts a JOIN events e ON e.owner=a.owner AND e.id=a.event_id WHERE a.owner=? AND e.sample=? AND e.timestamp>=? AND e.timestamp<? AND lower(e.${field}) IN (${chunk.map(()=>'?').join(',')}) ORDER BY e.timestamp DESC LIMIT 500`,owner,sample?1:0,from,to,...chunk);
   for(const r of found)if(!seen.has(r.id)){seen.add(r.id);let techniques:string[]=[];try{techniques=JSON.parse(r.techniques)}catch{}out.push({id:r.id,title:r.title,timestamp:r.timestamp,host:r.host,user:r.user,techniques:Array.isArray(techniques)?techniques:[],sample:!!r.sample});}
  }
 }
 return out;
}
export async function ingest(session:Session,input:Record<string,unknown>[],sample=false){
 const {owner}=session;
 if(!input.length||input.length>100)throw new APIError(400,'Submit between 1 and 100 events per request.');
 let events:SecurityEvent[];try{events=input.map(e=>{if(!e||typeof e!=='object'||Array.isArray(e))throw new Error('Events must be JSON objects.');return normalize(e,sample);});}catch(e){throw new APIError(400,(e as Error).message);}
 if(!sample && events.some(e=>e.idempotency?.startsWith('sample-v1-')))throw new APIError(400,'The sample-v1- key prefix is reserved for sample data.');
 events.sort((a,b)=>a.timestamp.localeCompare(b.timestamp));
 const first=Date.parse(events[0].timestamp)-WINDOW_MS,last=events[events.length-1].timestamp;
 const stored=await rows("SELECT id,timestamp,host,user,action,outcome,src_ip,sample FROM events WHERE owner=? AND action='authentication' AND sample=? AND timestamp>=? AND timestamp<=? ORDER BY timestamp DESC LIMIT 2500",owner,sample?1:0,new Date(first).toISOString(),last);
 const recent:SecurityEvent[]=stored.map(r=>({...r,raw:{},sample:!!r.sample} as SecurityEvent));
 // Expired or retired indicators stop matching new intake. They stay stored for audit and backups.
 const intel=sample?[]:await rows('SELECT value,type,note,source FROM indicators WHERE owner=? AND (expires_at IS NULL OR expires_at>?)',owner,now()) as Indicator[];
 const baseline=await baselineHistory(owner,sample,events),chain=await priorAlerts(owner,sample,events);
 const keys=events.flatMap(e=>e.idempotency?[e.idempotency]:[]);const seen=new Set<string>();
 for(let start=0;start<keys.length;start+=90){const chunk=keys.slice(start,start+90);const old=await rows(`SELECT idempotency FROM events WHERE owner=? AND idempotency IN (${chunk.map(()=>'?').join(',')})`,owner,...chunk);old.forEach(e=>seen.add(e.idempotency));}
 const statements:D1PreparedStatement[]=[];const results:unknown[]=[];let alertCount=0,duplicates=0;
 for(const event of events){if(event.idempotency&&seen.has(event.idempotency)){duplicates++;continue;}if(event.idempotency)seen.add(event.idempotency);
  event.id=id();const finding=analyze(event,recent,intel,baseline,chain);recent.push(event);baseline.push(event);
  statements.push(db().prepare('INSERT INTO events (id,owner,received_at,timestamp,source,host,user,action,outcome,src_ip,dst_ip,process,command,message,raw,sample,risk,severity,techniques,evidence,idempotency) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(event.id,owner,now(),event.timestamp,event.source,event.host,event.user,event.action,event.outcome,event.src_ip,event.dst_ip,event.process,event.command,event.message,JSON.stringify(event.raw),event.sample?1:0,finding.risk,finding.severity,JSON.stringify(finding.techniques),JSON.stringify(finding.evidence),event.idempotency||null));
  if(finding.risk>=55){alertCount++;const alertId=id();chain.push({id:alertId,title:finding.title,timestamp:event.timestamp,host:event.host,user:event.user,techniques:finding.techniques,sample:event.sample});statements.push(db().prepare('INSERT INTO alerts (id,owner,event_id,created_at,title,severity,risk,status,evidence,techniques,summary) VALUES (?,?,?,?,?,?,?,?,?,?,?)').bind(alertId,owner,event.id,now(),finding.title,finding.severity,finding.risk,'open',JSON.stringify(finding.evidence),JSON.stringify(finding.techniques),finding.summary));}
  results.push({id:event.id,risk:finding.risk,severity:finding.severity});
 }
 if(session.role==='collector')statements.push(sql('UPDATE api_tokens SET last_used=? WHERE owner=? AND id=? AND revoked=0',now(),owner,session.actor.slice(6)));
 if(statements.length){
   try{await write(session,sample?'samples.imported':'events.ingested',results.length+' events, '+alertCount+' alerts, '+duplicates+' duplicates.',statements);}
   catch(e){
     if(String(e).includes('UNIQUE constraint failed: events.owner, events.idempotency'))throw new APIError(409,'Another batch already wrote one of these event keys. Retry with the same keys.');
     throw e;
   }
 }
 return {ingested:results.length,alerts:alertCount,duplicates,events:results};
}
