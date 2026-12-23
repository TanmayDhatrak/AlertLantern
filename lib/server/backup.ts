import {env} from 'cloudflare:workers';
import {dayOf} from '../host-volume';
import {APIError,config,db,decode,digest,now,sql,write,type Row,type Session} from './core';

const tables=['events','alerts','cases','indicators','benchmarks','audit','custom_rules'] as const;
// Bound the export before reading large fields into Worker memory.
const wideColumns={
  events:['raw','message','process','command','parent','process_id','parent_id','country','domain','evidence','techniques','user','host','src_ip','dst_ip'],
  alerts:['evidence','summary','techniques','title'], cases:['notes','tasks','title','description'],
  indicators:['value','note','source'],benchmarks:['dataset','result'],audit:['detail','actor','action'],custom_rules:['title','definition','result']
};
const MAX=12*1024*1024;
const limit=5000;
export function retentionDays(){
  const n=Number(config.SOC_RETENTION_DAYS);
  return Number.isInteger(n)&&n>=7&&n<=3650?n:0;
}
const tooLarge=()=>new APIError(413,'Snapshot exceeds the 5,000-row per table or 12 MiB export limit. No partial backup was saved.');
async function serialize(owner:string){
  const totals=await db().batch<Row>(tables.map(t=>{
    const bytes=wideColumns[t].map(f=>'coalesce(length(cast('+f+' AS blob)),0)').join('+');
    return sql('SELECT count(*) AS n,sum('+bytes+') AS bytes FROM '+t+' WHERE owner=?',owner);
  }));
  const sizes=totals.map(t=>t.results[0]);
  if(sizes.some(r=>r.n>limit)||sizes.reduce((sum,r)=>sum+(r.bytes||0),0)>MAX)throw tooLarge();
  const grouped=await db().batch<Row>(tables.map(t=>sql('SELECT * FROM '+t+' WHERE owner=? ORDER BY rowid LIMIT ?',owner,limit+1)));
  const data:Record<string,Row[]>={};
  for(const [i,result] of grouped.entries()){
    if(result.results.length>limit)throw tooLarge();
    data[tables[i]]=result.results.map(r=>decode(r,[]));
  }
  const text=JSON.stringify({format:'opensoc-backup-v1',created_at:now(),tables:data});
  if(new TextEncoder().encode(text).byteLength>MAX)throw tooLarge();
  return text;
}
const prefix=async(owner:string)=>'snapshots/'+await digest(owner)+'/';
const dateKey=(time:string)=>time.slice(0,10)+'.json';
async function latestObject(bucket:NonNullable<typeof env.BUCKET>,owner:string){
  const result=await bucket.list({prefix:await prefix(owner),limit:100});
  return result.objects.at(-1);
}
export async function snapshotStatus(owner:string){
  const bucket=env.BUCKET;
  if(!bucket)return {enabled:false,last:null};
  try{
    const last=await latestObject(bucket,owner);

    return {enabled:true,last:last?.uploaded.toISOString()||null};
  }catch{return {enabled:true,last:null,error:'Could not read backup status.'};}
}
export async function backup(s:Session,latest:boolean){
  let data:string;
  if(latest){
    const bucket=env.BUCKET;
    if(!bucket)throw new APIError(503,'Snapshot storage is unavailable.');
    const current=await latestObject(bucket,s.owner);
    if(!current)throw new APIError(404,'No stored snapshot is available.');
    const item=await bucket.get(current.key);
    if(!item)throw new APIError(404,'Snapshot unavailable.');
    data=await item.text();
    if(await digest(data)!==item.customMetadata?.sha256)throw new APIError(409,'Snapshot checksum mismatch.');
  }else data=await serialize(s.owner);
  await write(s,'backup.exported',latest?'Stored snapshot downloaded':'Current workspace downloaded',[]);
  return new Response(data,{headers:{'Content-Disposition':'attachment; filename="alertlantern-backup.json"',
    'Cache-Control':'no-store','Content-Type':'application/json','X-Content-Type-Options':'nosniff'}});
}

// One snapshot on the first successful write of a UTC day. Access is through the owner API only.
// A failed snapshot must never turn a committed write into a retried client operation.
export async function dailySnapshot(s:Session){
  const bucket=env.BUCKET;
  if(!bucket)return;
  const root=await prefix(s.owner),key=root+dateKey(now());
  if(await bucket.head(key))return;
  const payload=await serialize(s.owner),sha256=await digest(payload);
  const created=await bucket.put(key,payload,{onlyIf:{etagDoesNotMatch:'*'},customMetadata:{sha256},
    httpMetadata:{contentType:'application/json'}});
  if(!created)return;
  const copy=await bucket.get(key);
  if(!copy||await digest(await copy.text())!==sha256)throw new Error('Snapshot validation failed');
  const previous=(await bucket.list({prefix:root,limit:100})).objects;
  const old=previous.slice(0,-7).map(i=>i.key);
  if(old.length)await bucket.delete(old);
  const days=retentionDays();
  if(days){
    const cutoff=new Date(Date.now()-days*86400000).toISOString();
    // Never remove samples, alert evidence or case records. Both clocks must be older than policy.
    await write(s,'retention.sweep','Protected snapshot verified. Retention window '+days+' days.',[
      sql('DELETE FROM events WHERE owner=? AND id IN (SELECT e.id FROM events e WHERE e.owner=? AND e.sample=0 '+
      'AND e.timestamp<? AND e.received_at<? AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.event_id=e.id AND a.owner=e.owner) '+
      'ORDER BY e.received_at LIMIT 500)',s.owner,s.owner,cutoff,cutoff),
      // Host counts are derived from events, so they follow the same window.
      sql('DELETE FROM host_days WHERE owner=? AND sample=0 AND day<?',s.owner,dayOf(cutoff))
    ]);
  }
}
