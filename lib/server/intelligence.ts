import {z} from 'zod';
import {redactString} from '../engine';
import {APIError,id,json,now,readText,requireValue,sql,write,type Row,type Session} from './core';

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

export async function addIndicators(s:Session,b:Row,bulk:boolean){
  if(!bulk&&!['domain','hash','ip'].includes(b.type))throw new APIError(400,'Choose ip, domain or hash.');
  const parsed=bulk?parseFeed(requireValue(b.text,500000)):[indicator(b.value,b.type)];
  const note=b.note?redactString(requireValue(b.note,1000)):'';
  const records=parsed.map(item=>({...item,id:id()}));
  const result=await write(s,bulk?'indicator.imported':'indicator.added',bulk?parsed.length+' reviewed entries submitted':parsed[0].type+' indicator',[
    sql("INSERT OR IGNORE INTO indicators(id,owner,value,type,note,created_at) SELECT json_extract(value,'$.id'),?,json_extract(value,'$.value'),json_extract(value,'$.type'),?,? FROM json_each(?)",
      s.owner,note,now(),JSON.stringify(records))
  ]);
  const added=result[0].meta.changes;
  if(!bulk&&!added)throw new APIError(409,'Indicator already exists.');
  return json({ok:true,added,duplicates:parsed.length-added},201);
}

// Only the public feed URL is requested. No workspace data, user input or credentials leave the Worker.
export async function feedPreview(){
  try{
    const r=await fetch('https://feodotracker.abuse.ch/downloads/ipblocklist.txt',{redirect:'error',signal:AbortSignal.timeout(6000)});
    if(!r.ok)throw new Error();
    const items=parseFeed(await readText(r,500000));
    if(items.some(i=>i.type!=='ip'))throw new Error();
    return json({text:items.map(i=>i.value).join('\n'),note:'Feodo Tracker IP list · reviewed '+now().slice(0,10)});
  }catch{throw new APIError(502,'The feed is empty or unavailable. Nothing was imported. You can paste a reviewed list.');}
}
