import {z} from 'zod';
import {redactString} from '../engine';
import {APIError,id,json,now,readText,requireValue,rows,sql,write,type Row,type Session} from './core';

function indicator(input:unknown,kind?:string){
  const value=requireValue(input,253).toLowerCase().replace(/\.$/,'');
  const ip=z.string().ip().safeParse(value).success;
  const hash=[32,40,64,128].includes(value.length)&&/^[a-f0-9]+$/.test(value);
  const domain=value.includes('.')&&!/^[\d.]+$/.test(value)&&value.split('.').every(v=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(v));
  const type=kind|| (ip?'ip':hash?'hash':'domain');
  if(!((type==='ip'&&ip)||(type==='hash'&&hash)||(type==='domain'&&domain)))throw new APIError(400,'Invalid indicator. Use an IP address, domain, or supported hexadecimal hash.');
  return {type,value};
}
export function parseFeed(text:string){
  const lines=text.replace(/^\uFEFF/,'').split(/\r?\n/);
  const parsed=[];
  for(const [i,input] of lines.entries()){
    const line=input.trim();
    if(!line||line.startsWith('#')||/^type,\s*value$/i.test(line))continue;
    const parts=line.split(',').map(t=>t.trim());
    if(parsed.length>=1000)throw new APIError(400,'Import up to 1,000 indicators at a time.');
    try{
      if(parts.length>2||parts.length===2&&!parts[0])throw new Error();
      parsed.push(parts.length===1?indicator(parts[0]):indicator(parts[1],parts[0].toLowerCase()));
    }catch{throw new APIError(400,'Invalid indicator on line '+(i+1)+'. Nothing was imported.');}
  }
  if(!parsed.length)throw new APIError(400,'No indicators were provided.');
  return parsed;
}

const DAY_MS=86_400_000;
// Optional lifetime in whole days. Absent means the indicator never expires.
function expiry(input:unknown,from:string){
  if(input===undefined||input===null||input==='')return null;
  const days=Number(input);
  if(!Number.isInteger(days)||days<1||days>365)throw new APIError(400,'Expiry must be a whole number of days from 1 to 365.');
  return new Date(Date.parse(from)+days*DAY_MS).toISOString();
}
function sourceName(input:unknown){
  if(input===undefined||input===null||input==='')return null;
  const name=requireValue(input,120);
  if(/[\u0000-\u001f]/.test(name))throw new APIError(400,'Source names cannot contain control characters.');
  return redactString(name);
}

export async function addIndicators(s:Session,b:Row,bulk:boolean){
  if(!bulk&&!['domain','hash','ip'].includes(b.type))throw new APIError(400,'Choose ip, domain or hash.');
  // Validate the whole list before any write. A malformed list changes nothing.
  const parsed=bulk?parseFeed(requireValue(b.text,500000)):[indicator(b.value,b.type)];
  const note=b.note?redactString(requireValue(b.note,1000)):'';
  const at=now(),source=sourceName(b.source),expires=expiry(b.expires_days,at);
  const refresh=bulk&&b.refresh===true;
  if(refresh)return refreshSource(s,parsed,{source,note,expires,at,allowShrink:b.allow_shrink===true});
  const records=parsed.map(item=>({...item,id:id()}));
  const result=await write(s,bulk?'indicator.imported':'indicator.added',
    (bulk?parsed.length+' reviewed entries submitted':parsed[0].type+' indicator')+(source?' from '+source:''),[
    sql("INSERT OR IGNORE INTO indicators(id,owner,value,type,note,created_at,source,expires_at,updated_at) SELECT json_extract(value,'$.id'),?,json_extract(value,'$.value'),json_extract(value,'$.type'),?,?,?,?,? FROM json_each(?)",
      s.owner,note,at,source,expires,at,JSON.stringify(records))
  ]);
  const added=result[0].meta.changes;
  if(!bulk&&!added)throw new APIError(409,'Indicator already exists.');
  return json({ok:true,added,duplicates:parsed.length-added},201);
}

// Refresh replaces one source's list. Values from other sources or manual entries are never changed.
// Entries missing from the new list are retired by expiry, not deleted, so they remain in backups and audit.
// A list that would retire more than half of the source's active entries is refused unless confirmed,
// so a truncated or partial feed cannot silently replace good data.
async function refreshSource(s:Session,parsed:{type:string;value:string}[],o:{source:string|null;note:string;expires:string|null;at:string;allowShrink:boolean}){
  if(!o.source)throw new APIError(400,'A refresh needs the source name used for the previous import.');
  const active=await rows('SELECT value FROM indicators WHERE owner=? AND source=? AND (expires_at IS NULL OR expires_at>?)',s.owner,o.source,o.at);
  const incoming=new Set(parsed.map(p=>p.value));
  const retiring=active.filter(r=>!incoming.has(r.value)).length;
  if(!o.allowShrink&&active.length&&retiring*2>active.length)
    throw new APIError(409,'This list would retire '+retiring+' of '+active.length+' active entries from '+o.source+'. Nothing was changed. Confirm the shorter list to continue.');
  const records=parsed.map(item=>({...item,id:id()}));
  const result=await write(s,'indicator.refreshed',parsed.length+' reviewed entries from '+o.source+', '+retiring+' retired',[
    sql(`INSERT INTO indicators(id,owner,value,type,note,created_at,source,expires_at,updated_at)
      SELECT json_extract(value,'$.id'),?,json_extract(value,'$.value'),json_extract(value,'$.type'),?,?,?,?,? FROM json_each(?) WHERE true
      ON CONFLICT(owner,value) DO UPDATE SET type=excluded.type,note=excluded.note,expires_at=excluded.expires_at,updated_at=excluded.updated_at
      WHERE indicators.source=excluded.source`,
      s.owner,o.note,o.at,o.source,o.expires,o.at,JSON.stringify(records)),
    sql(`UPDATE indicators SET expires_at=?,updated_at=? WHERE owner=? AND source=? AND (expires_at IS NULL OR expires_at>?)
      AND value NOT IN (SELECT value FROM json_each(?))`,o.at,o.at,s.owner,o.source,o.at,JSON.stringify([...incoming])),
  ]);
  const written=result[0].meta.changes;
  const owned=await rows(`SELECT count(*) AS n FROM indicators WHERE owner=? AND source=? AND value IN (SELECT value FROM json_each(?))`,s.owner,o.source,JSON.stringify([...incoming]));
  return json({ok:true,refreshed:written,retired:result[1].meta.changes,
    other_source:parsed.length-Number(owned[0]?.n||0)},201);
}

// Only the public feed URL is requested. No workspace data, user input or credentials leave the Worker.
export async function feedPreview(){
  try{
    const r=await fetch('https://feodotracker.abuse.ch/downloads/ipblocklist.txt',{redirect:'error',signal:AbortSignal.timeout(6000)});
    if(!r.ok)throw new Error();
    const items=parseFeed(await readText(r,500000));
    if(items.some(i=>i.type!=='ip'))throw new Error();
    return json({text:items.map(i=>i.value).join('\n'),note:'Feodo Tracker IP list · reviewed '+now().slice(0,10),source:'Feodo Tracker'});
  }catch{throw new APIError(502,'The feed is empty or unavailable. Nothing was imported. You can paste a reviewed list.');}
}
