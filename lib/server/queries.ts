import {APIError, db, decode, json, row, rows, sql, type Row} from './core';
import {identity,WINDOW_MS} from '../context-signals';

export function scopeFor(p:URLSearchParams){
  const scope=p.get('scope')||'all';
  if(!['live','sample','all'].includes(scope))throw new APIError(400,'Choose all, live or sample data.');
  return scope==='all'?null:Number(scope==='sample');
}
// Derive the scope for cases created before 2.2 from linked alerts, within the same workspace.
export const caseSample='COALESCE(c.sample,(SELECT max(ev.sample) FROM alerts ca JOIN events ev ON ca.owner=ev.owner AND ca.event_id=ev.id WHERE ca.owner=c.owner AND ca.case_id=c.id),0)';
export const joins='alerts a JOIN events e ON a.owner=e.owner AND a.event_id=e.id';
const alertCols='a.*,e.host,e.source,e.sample,e.user,e.src_ip,e.dst_ip,e.timestamp AS event_timestamp';
const asAlert=(a:Row)=>decode(a,['techniques','evidence']);
export function scopeSQL(sample:number|null,column='e.sample'){
  return sample===null?'':' AND '+column+'='+Number(sample);
}
export const asCase=(c:Row)=>decode(c,['tasks','notes']);
export const caseCols='c.id,c.title,c.severity,c.status,c.description,c.notes,c.tasks,c.created_at,c.updated_at,'+
  caseSample+' AS sample,(SELECT count(*) FROM alerts a WHERE a.owner=c.owner AND a.case_id=c.id) AS alert_count';

export async function overview(owner:string,sample:number|null){
  const scope=scopeSQL(sample), events=' FROM events e WHERE e.owner=?'+scope;
  const alerts=' FROM '+joins+' WHERE a.owner=?'+scope;
  const hourStart=new Date(Math.floor(Date.now()/3600000)*3600000-23*3600000).toISOString();
  const result=await db().batch<Row>([
    sql("SELECT count(*) AS events,count(DISTINCT NULLIF(host,'unknown')) AS hosts,COALESCE(sum(sample),0) AS samples"+events,owner),
    sql("SELECT count(*) AS total,count(CASE WHEN a.severity='critical' THEN 1 END) AS critical"+alerts+" AND a.status IN ('open','investigating')",owner),
    sql('SELECT a.severity,count(*) AS count'+alerts+' GROUP BY a.severity',owner),
    sql("SELECT strftime('%Y-%m-%dT%H:00:00Z',timestamp) AS hour,count(*) AS count,sum(CASE WHEN risk>=55 THEN 1 ELSE 0 END) AS threats"+events+' AND timestamp>=? GROUP BY hour ORDER BY hour',owner,hourStart),
    sql('SELECT source,count(*) AS count'+events+' GROUP BY source ORDER BY count DESC',owner),
    sql('SELECT '+alertCols+alerts+' ORDER BY a.created_at DESC,a.id DESC LIMIT 8',owner),
  ]);
  const [totals,open,severity,timeline,sources,latest]=result.map(x=>x.results);
  return json({totals:totals[0],open:open[0],severity,timeline,sources,latest:latest.map(asAlert)});
}

function range(p:URLSearchParams,name:string){
  const value=p.get(name);
  if(!value)return null;
  const ms=Date.parse(value);
  if(!Number.isFinite(ms))throw new APIError(400,'Invalid '+name+' timestamp.');
  return new Date(ms).toISOString();
}
export function interpret(q:string){
  let since:string|null=null;
  const fields:Record<string,string>={};
  const search=q.toLowerCase()
    .replace(/\b(?:last|past)\s+(?:(\d+)\s*)?(minutes?|hours?|days?)\b/g,(_,n,unit)=>{
      const scale=unit.startsWith('day')?86400000:unit.startsWith('hour')?3600000:60000;
      since=new Date(Date.now()-Math.min(365*86400000,Number(n||1)*scale)).toISOString();return ' ';
    })
    .replace(/\btoday\b/g,()=>{since=new Date(new Date().setUTCHours(0,0,0,0)).toISOString();return ' ';})
    .replace(/(?:^|\s)(host|user|ip|source|severity|action|outcome):([^\s]+)/g,(_,field,v)=>{fields[field]=v;return ' ';})
    .split(/\s+/).filter(term=>{
      if(['critical','high','medium','low','info'].includes(term)){fields.severity=term;return false;}
      if(['windows','linux','cloud','suricata','zeek','unsw-nb15'].includes(term)){fields.source=term;return false;}
      if(['sign-ins','sign-in','logins','login','authentication'].includes(term)){fields.action='authentication';return false;}
      if(['failed','failures','failure','successful','success'].includes(term)){fields.outcome=term.startsWith('s')?'success':'failure';return false;}
      return term&&!['show','me','find','all','events','logs','from','on','the','in','for','alerts','with','during'].includes(term);
    }).join(' ');
  return {...fields,search,since} as Record<string,string|null>;
}
function integer(value:string|null,fallback:number,max:number){
  if(!value)return fallback;
  if(!/^\d+$/.test(value)||+value<1||+value>max)throw new APIError(400,'Invalid page or page size.');
  return +value;
}
export async function list(owner:string,kind:'events'|'cases'|'alerts',p:URLSearchParams,sample:number|null){
  const cases=kind==='cases',events=kind==='events',alias=cases?'c':events?'e':'a';
  const base=cases?'cases c':events?'events e':joins;
  const cols=cases?caseCols:events?'e.*':alertCols;
  const order=cases?'c.updated_at':events?'e.timestamp':'a.created_at';
  const page=integer(p.get('page'),1,100000),limit=integer(p.get('limit'),50,100);
  const raw=(p.get('q')||'').slice(0,300).trim();
  const q=events?interpret(raw):{search:raw} as Record<string,string|null>;
  let where=' FROM '+base+' WHERE '+alias+'.owner=?'+scopeSQL(sample,cases?caseSample:'e.sample');
  const args:unknown[]=[owner];
  function add(condition:string,...values:unknown[]){where+=' AND '+condition;args.push(...values);}
  const sev=p.get('severity')||q.severity;
  if(sev&&sev!=='all')add(alias+'.severity=?',sev);
  const status=p.get('status');
  if(!events&&status&&status!=='all'){
    if(status==='active')add(alias+".status IN ('open','investigating')");
    else add(alias+'.status=?',status);
  }
  if(events){
    for(const field of ['source','host','user','action','outcome']){
      const value=p.get(field)||q[field];
      if(value)add('e.'+field+'=? COLLATE NOCASE',value);
    }
    const ip=p.get('ip')||q.ip;
    if(ip)add('(e.src_ip=? OR e.dst_ip=?)',ip,ip);
    const from=range(p,'from')||q.since,to=range(p,'to');
    if(from&&to&&from>=to)throw new APIError(400,'Start must be before end.');
    if(from)add('e.timestamp>=?',from);
    if(to)add('e.timestamp<?',to);
  }
  const fields=cases?['c.title','c.description','c.notes','c.tasks']:events?
    ['e.message','e.host','e.user','e.process','e.command','e.src_ip','e.dst_ip','e.techniques']:
    ['a.title','a.techniques','e.source','e.host','e.user','e.src_ip','e.dst_ip'];
  if(q.search)add('('+fields.map(f=>'instr(lower('+f+'), lower(?))>0').join(' OR ')+')',...fields.map(()=>q.search));
  const [count,data]=await db().batch<Row>([
    sql('SELECT count(*) AS total'+where,...args),
    sql('SELECT '+cols+where+' ORDER BY '+order+' DESC,'+alias+'.id DESC LIMIT ? OFFSET ?',...args,limit,(page-1)*limit),
  ]);
  return json({[kind]:data.results.map(r=>events?decode(r,['raw','techniques','evidence']):cases?asCase(r):asAlert(r)),
    total:count.results[0].total,page,limit,interpreted:q});
}

export async function alertById(owner:string,alertId:string){
  const result=await row('SELECT '+alertCols+' FROM '+joins+' WHERE a.owner=? AND a.id=?',owner,alertId);
  if(!result)throw new APIError(404,'Alert not found.');
  return asAlert(result);
}
export async function relatedEvidence(owner:string,a:Row){
  const at=Date.parse(a.event_timestamp);
  const from=new Date(at-WINDOW_MS).toISOString(),to=new Date(at+WINDOW_MS).toISOString();
  const sameHost=identity(a.host);
  // An incomplete identity cannot connect two separate records. Sample and live stay isolated.
  const timeline=await rows(
    'SELECT e.id,e.timestamp,e.host,e.user,e.src_ip,e.dst_ip,e.action,e.outcome,substr(e.message,1,1200) message,e.risk,e.source,e.techniques,e.severity,a.id AS alert_id,a.title '+
    'FROM events e LEFT JOIN alerts a ON a.event_id=e.id AND a.owner=e.owner '+
    'WHERE e.owner=? AND e.sample=? AND e.timestamp BETWEEN ? AND ? AND (e.id=? OR (?=1 AND e.host=?)) '+
    'ORDER BY (e.id=?) DESC,abs(julianday(e.timestamp)-julianday(?)),e.id LIMIT 50',
    owner,a.sample,from,to,a.event_id,sameHost?1:0,a.host,a.event_id,a.event_timestamp);
  const keys=timeline.filter(t=>t.alert_id&&t.alert_id!==a.id).map(t=>t.alert_id);
  const related=keys.length?await rows('SELECT '+alertCols+' FROM '+joins+' WHERE a.owner=? AND e.sample=? AND a.id IN ('+
    keys.map(()=>'?').join(',')+') ORDER BY e.timestamp,a.id',owner,a.sample,...keys):[];
  return {timeline:timeline.sort((x,y)=>x.timestamp.localeCompare(y.timestamp)).map(t=>decode(t,['techniques'])),related:related.map(asAlert)};
}

export function revisionStream(owner:string,request:Request){
  let closed=false,timer:ReturnType<typeof setTimeout>|undefined;
  function stop(){closed=true;clearTimeout(timer);request.signal.removeEventListener('abort',stop);}
  const stream=new ReadableStream<Uint8Array>({
    start(controller){
      const enc=new TextEncoder();
      request.signal.addEventListener('abort',stop,{once:true});
      let count=0;
      const poll=async()=>{
        if(closed)return;
        try{
          const r=await row('SELECT id FROM audit WHERE owner=? ORDER BY rowid DESC LIMIT 1',owner);
          if(closed)return;
          controller.enqueue(enc.encode('retry: 1500\ndata: '+JSON.stringify({revision:r?.id||'empty'})+'\n\n'));
          if(++count>=11){stop();controller.close();}
          else timer=setTimeout(poll,4000);
        }catch{if(!closed){stop();controller.close();}}
      };
      void poll();
    },cancel:stop
  });
  return new Response(stream,{headers:{'Content-Type':'text/event-stream; charset=utf-8','Cache-Control':'private, no-store, no-transform','X-Accel-Buffering':'no'}});
}
