import { env } from 'cloudflare:workers';
import { z } from 'zod';
import { redactString } from '../engine';

export const config = env as unknown as Record<string,string|undefined>;
// Database rows and parsed JSON. Fields vary by query.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Row = Record<string, any>;
export type Session = {owner:string; role:'owner'|'analyst'|'viewer'|'collector'|'schedule'; actor:string};
export class APIError extends Error {
  constructor(public status:number,message:string){ super(message); }
}
export function db(){
  if(!env.DB) throw new APIError(503,'Database binding unavailable.');
  return env.DB;
}
export const now = () => new Date().toISOString();
export const id = () => crypto.randomUUID();
export const sql = (query:string,...args:unknown[]) => db().prepare(query).bind(...args);
export const row = (query:string,...args:unknown[]) => sql(query,...args).first<Row>();
export const rows = async(query:string,...args:unknown[]) => (await sql(query,...args).all<Row>()).results;
export const run = (query:string,...args:unknown[]) => sql(query,...args).run();
export const json = (data:unknown,status=200,headers:Record<string,string>={}) =>
  Response.json(data,{status,headers:{'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff',...headers}});
export function decode(r:Row,fields:string[]){
  const out={...r};
  for(const f of fields) if(typeof out[f]==='string') out[f]=JSON.parse(out[f]);
  delete out.owner;
  return out;
}
export function requireValue(s:unknown,max=200){
  if(typeof s!=='string'||!s.trim()||s.length>max) throw new APIError(400,'A non-empty value of at most '+max+' characters is required.');
  return s.trim();
}
const encode = new TextEncoder();
const hex=(bytes:ArrayBuffer)=>Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
export const digest=async(s:string)=>hex(await crypto.subtle.digest('SHA-256',encode.encode(s)));

export async function readText(input:Request|Response,max=1048576){
  if(Number(input.headers.get('content-length')||0)>max)throw new APIError(413,'Input exceeds the allowed size.');
  const reader=input.body?.getReader();
  let text='',size=0;
  const decoder=new TextDecoder();
  if(reader)for(;;){
    const {value,done}=await reader.read();
    if(done)break;
    size+=value.byteLength;
    if(size>max){await reader.cancel();throw new APIError(413,'Input exceeds the allowed size.');}
    text+=decoder.decode(value,{stream:true});
  }
  return text+decoder.decode();
}
export async function body(request:Request):Promise<Row>{
  if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')
    throw new APIError(415,'Use application/json.');
  const text=await readText(request);
  try{
    const parsed=JSON.parse(text);
    if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))throw new Error();
    return parsed;
  }catch{throw new APIError(400,'Provide a JSON object as the request body.');}
}

const team=z.object({owner:z.string().trim().min(1).max(250),analysts:z.array(z.string().min(1)).max(200).default([]),viewers:z.array(z.string().min(1)).max(200).default([])}).strict();
function roleFor(actor:string):Pick<Session,'owner'|'role'>{
  if(config.SOC_TEAM_JSON===undefined)return {owner:actor,role:'owner'};
  let access:z.infer<typeof team>;
  try{
    access=team.parse(JSON.parse(config.SOC_TEAM_JSON));
    const members=[access.owner,...access.analysts,...access.viewers];
    if(new Set(members).size!==members.length)throw new Error();
  }catch{throw new APIError(503,'Workspace membership settings require owner review.');}
  const {owner}=access;
  if(actor===owner)return {owner,role:'owner'};
  if(access.analysts.includes(actor))return {owner,role:'analyst'};
  if(access.viewers.includes(actor))return {owner,role:'viewer'};
  throw new APIError(403,'This account is not assigned to the workspace.');
}

export async function authenticate(request:Request,path:string):Promise<Session>{
  const header=request.headers.get('authorization');
  if(header){
    const token=header.match(/^Bearer (osc_[A-Za-z0-9_-]{1,150})$/)?.[1];
    if(!token)throw new APIError(401,'Invalid authorization.');
    if(path!=='ingest'||request.method!=='POST')throw new APIError(403,'Collector tokens can only ingest events.');
    const t=await row('SELECT id,owner FROM api_tokens WHERE hash=? AND revoked=0',await digest(token));
    if(!t||roleFor(t.owner).role!=='owner')throw new APIError(401,'Invalid or revoked collector token.');
    return {owner:t.owner,actor:'token:'+t.id,role:'collector'};
  }
  const actor=request.headers.get('oai-authenticated-user-id')?.trim();
  if(!actor)throw new APIError(401,'Sign in to use your SOC workspace.');
  const session={...roleFor(actor),actor};
  const ownerOnly=/^(samples|tokens|backup|retention)(\/|$)/.test(path) || (path.startsWith('intelligence')&&
    (request.method!=='GET'||path!=='intelligence'));
  if(ownerOnly&&session.role!=='owner')throw new APIError(403,'This action is reserved for the workspace owner.');
  if(request.method!=='GET'&&session.role==='viewer'&&path!=='investigate'&&path!=='practice')
    throw new APIError(403,'This account has read-only access.');
  return session;
}

// Atomic across Worker instances. One fixed-window counter per account and operation class.
export async function rateLimit(s:Session,group:string,limit:number){
  const minute=Math.floor(Date.now()/60000);
  const bucket=await digest(JSON.stringify([s.owner,s.actor,group]));
  const result=await row('INSERT INTO request_windows(bucket,minute,hits) VALUES(?,?,1) '+
    'ON CONFLICT(bucket) DO UPDATE SET minute=excluded.minute,hits=CASE WHEN minute=excluded.minute THEN hits+1 ELSE 1 END RETURNING hits',bucket,minute);
  if(!result||result.hits>limit)throw new APIError(429,'Rate limit reached. Retry next minute.');
}
export async function throttle(s:Session,path:string,method:string){
  if(path==='ingest')await rateLimit(s,'ingest',180);
  else if(path.startsWith('backup'))await rateLimit(s,'backup',5);
  else if(path==='intelligence/preview'||path==='intelligence/schedule')await rateLimit(s,'feed',5);
  else if(path==='benchmarks'&&method==='POST')await rateLimit(s,'evaluate',10);
  else if(method!=='GET')await rateLimit(s,'write',120);
  else await rateLimit(s,'read',360);
}

async function auditKey(){
  const secret=config.SOC_AUDIT_KEY;
  if(!secret)return null;
  if(secret.length<32)throw new APIError(503,'Audit signing is misconfigured.');
  return crypto.subtle.importKey('raw',encode.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
}
const auditBytes=(r:Row)=>encode.encode(JSON.stringify([r.id,r.owner,r.timestamp,r.actor,r.action,r.detail]));

export async function auditStatement(s:Session,action:string,detail:string){
  const actor=s.role+'-'+(await digest(JSON.stringify([s.owner,s.actor]))).slice(0,16);
  const r={id:id(),owner:s.owner,timestamp:now(),actor,action,detail:redactString(detail).slice(0,800)};
  const key=await auditKey();
  const signature=key?hex(await crypto.subtle.sign('HMAC',key,auditBytes(r))):null;
  return sql('INSERT INTO audit (id,owner,timestamp,actor,action,detail,signature) VALUES(?,?,?,?,?,?,?)',
    r.id,r.owner,r.timestamp,r.actor,r.action,r.detail,signature);
}
export async function write(s:Session,action:string,detail:string,statements:D1PreparedStatement[]){
  return db().batch([...statements,await auditStatement(s,action,detail)]);
}
export async function auditReport(s:Session){
  const entries=await rows('SELECT * FROM audit WHERE owner=? ORDER BY timestamp DESC,rowid DESC LIMIT 200',s.owner);
  const key=await auditKey();
  let verified=0,invalid=0;
  const audit=await Promise.all(entries.map(async r=>{
    let check='unsigned';
    if(r.signature&&key){
      const good=/^[a-f0-9]{64}$/.test(r.signature) && await crypto.subtle.verify('HMAC',key,
        Uint8Array.from(r.signature.match(/../g) as string[],v=>parseInt(v,16)),auditBytes(r));
      check=good?'verified':'invalid';
      if(good)verified++;else invalid++;
    }else if(r.signature)check='unverified';
    else if(key&&r.actor){invalid++;check='invalid';}
    return {timestamp:r.timestamp,actor:r.actor,action:r.action,detail:r.detail,check};
  }));
  const integrity=!key?'Signing disabled':invalid?'Integrity warning: '+invalid+' invalid entries':
    verified+' verified · '+(audit.length-verified)+' historical unsigned';
  return {audit,integrity,verified,invalid};
}
