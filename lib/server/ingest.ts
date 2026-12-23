import {normalize,analyze} from '../engine';
import {WINDOW_MS,identity} from '../context-signals';
import {BASELINE_DAYS,type BaselineHistory} from '../behavior';
import {BaselineIndex} from './baseline-index';
import {CHAIN_HOURS,type PriorAlert} from '../chains';
import {ancestors,LINEAGE_HOURS,LINEAGE_STEPS,type ProcessStart} from '../process-tree';
import {applyDecisions} from '../feedback';
import {decisionsFor} from './learning';
import {intakeContext} from './context';
import {remember} from '../history';
import {computer} from '../services';
import {HostVolume,dayOf,hostKey,type HostDay} from '../host-volume';
import type {SecurityEvent, Indicator} from '../types';
import {APIError,db,id,now,rows,sql,write,type Session} from './core';
// Sampling the latest rows can miss earlier activity. Keep the scope and row limits explicit.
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
// Hourly host counts from 30 days before the batch up to its last day: at most one row per host and day.
const HOURS=Array.from({length:24},(_,h)=>'h'+h);
async function hostVolume(owner:string,sample:boolean,events:SecurityEvent[]):Promise<HostVolume>{
 const hosts=[...new Set(events.map(e=>hostKey(e.host)).filter(Boolean))],stored:HostDay[]=[];
 const from=dayOf(events[0].timestamp,BASELINE_DAYS),to=dayOf(events[events.length-1].timestamp);
 for(let start=0;start<hosts.length;start+=40){
  const chunk=hosts.slice(start,start+40);
  const found=await rows(`SELECT host,day,${HOURS.join(',')} FROM host_days WHERE owner=? AND sample=? AND host IN (${chunk.map(()=>'?').join(',')}) AND day>=? AND day<=?`,owner,sample?1:0,...chunk,from,to);
  stored.push(...found.map(r=>({host:r.host,day:r.day,hours:HOURS.map(h=>Number(r[h]))})));
 }
 return new HostVolume(stored);
}
// Stored with the events in one batch, so a rejected or repeated batch never changes the counts.
function hostCountStatements(owner:string,sample:boolean,volume:HostVolume,first:string){
 const added=volume.additions();
 if(!added.length)return [];
 const scope=sample?1:0,hosts=[...new Set(added.map(a=>a.host))];
 // Drop days past the baseline period. A future-dated event must not clear current history.
 const cutoff=dayOf(first<now()?first:now(),BASELINE_DAYS);
 return [sql(`INSERT INTO host_days(owner,sample,host,day,${HOURS.join(',')}) SELECT ?,?,json_extract(value,'$.host'),json_extract(value,'$.day'),${HOURS.map((_,h)=>`json_extract(value,'$.hours[${h}]')`).join(',')} FROM json_each(?) WHERE true ON CONFLICT(owner,sample,host,day) DO UPDATE SET ${HOURS.map(h=>`${h}=host_days.${h}+excluded.${h}`).join(',')}`,owner,scope,JSON.stringify(added)),
  sql('DELETE FROM host_days WHERE owner=? AND sample=? AND host IN (SELECT value FROM json_each(?)) AND day<?',owner,scope,JSON.stringify(hosts),cutoff)];
}
// Earlier alerts on the batch's hosts or accounts for multi-stage chains, same owner and scope.
async function priorAlerts(owner:string,sample:boolean,events:SecurityEvent[]):Promise<PriorAlert[]>{
 const from=new Date(Date.parse(events[0].timestamp)-CHAIN_HOURS*3_600_000).toISOString(),to=events[events.length-1].timestamp;
 const out:PriorAlert[]=[],seen=new Set<string>();
 for(const field of ['host','user'] as const){
  const values=[...new Set(events.map(e=>(field==='host'?computer(e.host):identity(e.user)).toLowerCase()).filter(Boolean))];
  for(let start=0;start<values.length;start+=40){
   const chunk=values.slice(start,start+40);
   const found=await rows(`SELECT a.id,a.title,a.techniques,e.timestamp,e.host,e.user,e.sample FROM alerts a JOIN events e ON e.owner=a.owner AND e.id=a.event_id WHERE a.owner=? AND e.sample=? AND e.timestamp>=? AND e.timestamp<? AND lower(e.${field}) IN (${chunk.map(()=>'?').join(',')}) ORDER BY e.timestamp DESC LIMIT 500`,owner,sample?1:0,from,to,...chunk);
   for(const r of found)if(!seen.has(r.id)){seen.add(r.id);let techniques:string[]=[];try{techniques=JSON.parse(r.techniques)}catch{}out.push({id:r.id,title:r.title,timestamp:r.timestamp,host:r.host,user:r.user,techniques:Array.isArray(techniques)?techniques:[],sample:!!r.sample});}
  }
 }
 return out;
}
// Recorded programs above the batch's process starts, one level per round, same owner and scope.
const LINEAGE_ROWS=500;
async function processStarts(owner:string,sample:boolean,events:SecurityEvent[]):Promise<Map<string,ProcessStart[]>>{
 const byHost=new Map<string,ProcessStart[]>(),asked=new Set<string>();
 const from=new Date(Date.parse(events[0].timestamp)-LINEAGE_STEPS*LINEAGE_HOURS*3_600_000).toISOString(),to=events[events.length-1].timestamp;
 const hosts=[...new Set(events.filter(e=>e.parent_id).map(e=>identity(e.host)).filter(Boolean))].slice(0,40);
 if(!hosts.length)return byHost;
 let wanted=events.map(e=>e.parent_id||'');
 for(let step=0;step<LINEAGE_STEPS;step++){
  const keys=[...new Set(wanted)].filter(k=>k&&!asked.has(k));
  if(!keys.length)break;
  wanted=[];
  for(let start=0;start<keys.length;start+=40){
   const chunk=keys.slice(start,start+40);chunk.forEach(k=>asked.add(k));
   const found=await rows(`SELECT id,timestamp,host,process,parent,process_id,parent_id FROM events WHERE owner=? AND sample=? AND process_id IN (${chunk.map(()=>'?').join(',')}) AND host IN (${hosts.map(()=>'?').join(',')}) AND timestamp>=? AND timestamp<=? ORDER BY timestamp DESC LIMIT ${LINEAGE_ROWS}`,owner,sample?1:0,...chunk,...hosts,from,to);
   for(const {host,...r} of found){byHost.set(host,[...(byHost.get(host)??[]),r as ProcessStart]);wanted.push(r.parent_id);}
  }
 }
 return byHost;
}
export async function ingest(session:Session,input:Record<string,unknown>[],sample=false){
 const {owner}=session;
 if(!input.length||input.length>100)throw new APIError(400,'Submit between 1 and 100 events per request.');
 let events:SecurityEvent[];try{events=input.map(e=>{if(!e||typeof e!=='object'||Array.isArray(e))throw new Error('Events must be JSON objects.');return normalize(e,sample);});}catch(e){throw new APIError(400,(e as Error).message);}
 if(!sample && events.some(e=>e.idempotency?.startsWith('sample-v1-')))throw new APIError(400,'The sample-v1- key prefix is reserved for sample data.');
 events.sort((a,b)=>a.timestamp.localeCompare(b.timestamp));
 const first=Date.parse(events[0].timestamp)-WINDOW_MS,last=events[events.length-1].timestamp;
 const stored=await rows("SELECT id,timestamp,host,user,action,outcome,src_ip,sample,substr(message,1,80) AS message FROM events WHERE owner=? AND action='authentication' AND sample=? AND timestamp>=? AND timestamp<=? ORDER BY timestamp DESC LIMIT 2500",owner,sample?1:0,new Date(first).toISOString(),last);
 const recent:SecurityEvent[]=stored.map(r=>({...r,raw:{},sample:!!r.sample} as SecurityEvent));
 // Expired or retired indicators stop matching new intake. They stay stored for audit and backups.
 const intel=sample?[]:await rows('SELECT value,type,note,source FROM indicators WHERE owner=? AND (expires_at IS NULL OR expires_at>?)',owner,now()) as Indicator[];
 const baseline=new BaselineIndex(await baselineHistory(owner,sample,events)),chain=await priorAlerts(owner,sample,events),volume=await hostVolume(owner,sample,events),starts=await processStarts(owner,sample,events),decisions=await decisionsFor(owner,sample,events),context=await intakeContext(owner,sample,events);
 const keys=events.flatMap(e=>e.idempotency?[e.idempotency]:[]);const seen=new Set<string>();
 for(let start=0;start<keys.length;start+=90){const chunk=keys.slice(start,start+90);const old=await rows(`SELECT idempotency FROM events WHERE owner=? AND idempotency IN (${chunk.map(()=>'?').join(',')})`,owner,...chunk);old.forEach(e=>seen.add(e.idempotency));}
 const statements:D1PreparedStatement[]=[];const results:unknown[]=[];let alertCount=0,duplicates=0;
 for(const event of events){if(event.idempotency&&seen.has(event.idempotency)){duplicates++;continue;}if(event.idempotency)seen.add(event.idempotency);
  event.id=id();const own=event as ProcessStart,onHost=identity(event.host)?starts.get(event.host)??[]:[];
  const finding=applyDecisions(event,analyze(event,recent,intel,baseline.forEvent(event),chain,undefined,volume,event.parent_id?ancestors(own,onHost):[],context),decisions);remember(context,event,finding);if(event.process_id)starts.set(event.host,[...onHost,own]);recent.push(event);baseline.add(event);volume.add(event);
  statements.push(db().prepare('INSERT INTO events (id,owner,received_at,timestamp,source,host,user,action,outcome,src_ip,dst_ip,process,command,parent,process_id,parent_id,country,domain,message,raw,sample,risk,severity,techniques,evidence,idempotency) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(event.id,owner,now(),event.timestamp,event.source,event.host,event.user,event.action,event.outcome,event.src_ip,event.dst_ip,event.process,event.command,event.parent||'',event.process_id||'',event.parent_id||'',event.country||'',event.domain||'',event.message,JSON.stringify(event.raw),event.sample?1:0,finding.risk,finding.severity,JSON.stringify(finding.techniques),JSON.stringify(finding.evidence),event.idempotency||null));
  if(finding.risk>=55){alertCount++;const alertId=id();chain.push({id:alertId,title:finding.title,timestamp:event.timestamp,host:event.host,user:event.user,techniques:finding.techniques,sample:event.sample});statements.push(db().prepare('INSERT INTO alerts (id,owner,event_id,created_at,title,severity,risk,status,evidence,techniques,summary) VALUES (?,?,?,?,?,?,?,?,?,?,?)').bind(alertId,owner,event.id,now(),finding.title,finding.severity,finding.risk,'open',JSON.stringify(finding.evidence),JSON.stringify(finding.techniques),finding.summary));}
  results.push({id:event.id,risk:finding.risk,severity:finding.severity});
 }
 if(statements.length)statements.push(...hostCountStatements(owner,sample,volume,events[0].timestamp));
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
