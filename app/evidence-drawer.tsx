'use client';
import {useEffect,useRef,useState} from 'react';
import {ArrowLeft,ArrowUpRight,ChevronRight,Download,Eye,FolderOpen,Globe,Link2,ListFilter,Plus,Search,Send,Server,Shield,UserRound,Waypoints,X} from 'lucide-react';
import {Badge,download,date,type Row} from './widgets';
import {Pagination} from './analytics';
import {ProcessTree} from './process-tree';
import {decisionMessage} from './learning';
import {api,parameters,type Detail,type Filters,type PanelActions,type Scope} from './workspace';
import {entryLabel} from './drawer-history';
import {edgePath} from './graph-path';
import {routeText,sourceLinks} from './review-text';

type Actions=PanelActions & {
 detail:Detail; settings:Row|null; modalOpen:boolean;
 close:()=>void; back?:()=>void; update:(data:Row)=>void; show:(next:Detail)=>void;
 trail?:Detail[]; jump?:(index:number)=>void;
 explore:(filters:Filters,scope?:Scope)=>void; createCase:()=>void;
 makeRule?:(event:Row)=>void; openStory:(alert:Row)=>void;
};
export function EvidenceDrawer(props:Actions){
 const {detail:{kind,data:selected},close,back,modalOpen,trail=[],jump}=props;
 const panel=useRef<HTMLElement>(null);
 const closeRef=useRef(close);
 useEffect(()=>{closeRef.current=close;},[close]);
 useEffect(()=>{
  const previous=document.activeElement as HTMLElement;
  panel.current?.focus();
  return ()=>{previous?.focus({preventScroll:true});};
 },[]);
 useEffect(()=>{
  if(modalOpen)return;
  function onKey(e:KeyboardEvent){
   if(e.key==='Escape'){closeRef.current();return;}
   if(e.key!=='Tab')return;
   const focusable=panel.current?.querySelectorAll<HTMLElement>('button:enabled,input:enabled,textarea:enabled,select:enabled,a[href],summary');
   if(!focusable?.length)return;
   const start=focusable[0],end=focusable[focusable.length-1];
   if(e.shiftKey&&(document.activeElement===start||document.activeElement===panel.current)){e.preventDefault();end.focus();}
   else if(!e.shiftKey&&document.activeElement===end){e.preventDefault();start.focus();}
  }
  document.addEventListener('keydown',onKey);
  return()=>document.removeEventListener('keydown',onKey);
 },[modalOpen]);
 return <div className="drawer-backdrop" onClick={close}>
 <aside ref={panel} tabIndex={-1} className="drawer" aria-label={kind+' details'} role="dialog" aria-modal="true" onClick={e=>e.stopPropagation()}>
   <div className="drawer-top">
    {back?<button className="text-button" onClick={back}><ArrowLeft size={15}/>Back</button>:null}
    <span className="eyebrow">{kind.toUpperCase()} / EVIDENCE WORKSPACE</span>
    <button className="icon-button" aria-label="Close details" onClick={close}><X size={20}/></button>
   </div>
   {trail.length>1&&jump&&<nav className="drawer-trail" aria-label="Drawer history">
    <ol>{trail.map((entry,i)=><li key={entry.kind+entry.data.id}>
     {i<trail.length-1?<button className="text-button" onClick={()=>jump(i)}>{entryLabel(entry)}</button>
      :<span aria-current="page">{entryLabel(entry)}</span>}
    </li>)}</ol>
   </nav>}
   <div className="drawer-content"><div className="detail-badges"><Badge value={selected.severity}/>{selected.status&&<Badge value={selected.status}/>} {!!selected.sample&&<span className="label">SAMPLE</span>}</div><h2>{selected.title||selected.message}</h2><div className="mono muted detail-id">{selected.id}</div>{kind!=='case'&&<><div className="detail-facts">{[['Host',selected.host],['Account',selected.user||'unknown'],['Source IP',selected.src_ip||'unknown'],['Source',selected.source],['Risk score',`${selected.risk}/100`],['Time',date(selected.event_timestamp||selected.timestamp||selected.created_at)]].map(([k,v])=><div key={k}><span>{k}</span><strong>{v}</strong></div>)}</div><div className="technique-tags">{selected.techniques?.map((t:string)=><a key={t} target="_blank" rel="noreferrer" href={`https://attack.mitre.org/techniques/${t.replace('.','/')}/`}>{t}<ArrowUpRight size={12}/></a>)}</div><h3>Detection evidence</h3><div className="evidence-list">{selected.evidence?.length?selected.evidence.map((e:Row,i:number)=><div className="evidence-item" key={i}><Shield size={18}/><div><small>{e.engine.toUpperCase()}</small><strong>{e.title}</strong><p>{e.detail}</p></div></div>):<p className="padded muted">No configured detection matched. This does not establish safety.</p>}</div></>}
    {kind==='event'&&<><h3>Normalized log</h3><pre className="code-block">{JSON.stringify(selected.raw,null,2)}</pre>{selected.command&&<><h3>Command evidence</h3><pre className="code-block">{selected.command}</pre></>}</>}
   {kind==='event'&&props.makeRule&&<div className="drawer-actions"><button className="button subtle" disabled={props.busy} onClick={()=>props.makeRule!(selected)}><ListFilter size={15}/>Make a rule from this event</button></div>}
   {kind==='event'&&selected.action==='process'&&<ProcessTree key={selected.id} eventId={selected.id} {...props}/>}
   {kind==='alert'&&<AlertReview {...props}/>}
   {kind==='case'&&<CaseActions {...props}/>}
  </div>
 </aside>
 </div>;
}

function known(value:unknown){
 return typeof value==='string'&&!['','-','unknown','null','none','?','n/a','undefined','0.0.0.0','::'].includes(value.trim().toLowerCase());
}
function Relationships({detail:{data},explore,review,open,busy}:Pick<Actions,'detail'|'explore'|'busy'>&{review:Row;open:(kind:'event'|'alert',id:string)=>void}){
 const nodes=[
   {name:'Host',key:'host',value:data.host,icon:Server},
   {name:'Account',key:'user',value:data.user,icon:UserRound},
   {name:'Source IP',key:'ip',value:data.src_ip,icon:Globe},
 ].filter(node=>known(node.value));
 const timeline:Row[]=review.timeline||[];
 const related:Row[]=(review.related||[]).filter((item:Row)=>item.id!==data.id);
 return <>
  {!!nodes.length&&<>
   <h3>Evidence relationships</h3>
   <div className="signal-map">
    <div className="signal-root"><Shield size={19}/><strong>Alert</strong><span>{data.id.slice(0,8)}</span></div>
    <svg viewBox="0 0 68 100" preserveAspectRatio="none" aria-hidden="true">
     {nodes.map((n,i)=><path key={n.key} d={'M0 50 C35 50,33 '+(i+.5)*100/nodes.length+',68 '+(i+.5)*100/nodes.length}
        fill="none" stroke="#478b8c" strokeWidth="1.5" vectorEffect="non-scaling-stroke"/>)}
    </svg>
    <div className="signal-branches">{nodes.map(({name,key,value,icon:Icon})=>
     <button key={key} onClick={()=>explore({[key]:value},data.sample?'sample':'live')} title={'Open events for '+value}>
      <Icon size={15}/><span><small>{name}</small><strong>{value}</strong></span><ChevronRight size={13}/>
     </button>)}</div>
   </div>
   <p className="panel-note">Select a node to find matching events. A shared identity alone does not prove a connection.</p>
  </>}
  {!!related.length&&<>
   <h3>Related alerts · {related.length}</h3>
   <div className="linked-alerts">{related.map(item=>
     <button className="linked-item" key={item.id} disabled={busy} onClick={()=>open('alert',item.id)}>
      <Badge value={item.severity}/><span>{item.title}<small>{item.host} · {date(item.event_timestamp||item.created_at)}</small></span>
      <ChevronRight size={15}/>
     </button>)}</div>
  </>}
  <h3>Evidence timeline · {timeline.length}</h3>
  <ol className="event-timeline">{timeline.map((item,i)=>
   <li key={item.id||i} className={item.id===data.event_id?'is-origin':''}>
    <button disabled={busy||!item.id} onClick={()=>open('event',item.id)}>
     <span><time>{date(item.timestamp)}</time> · {item.source} {item.id===data.event_id?' · Selected event':''}</span>
     <strong>{item.title||item.action} {item.outcome&&item.outcome!=='unknown'?' · '+item.outcome:''}</strong>
     <small>{item.message}</small>
     {item.techniques?.length>0&&<small className="accent">{item.techniques.join(' · ')}</small>}
    </button>
    {item.alert_id&&item.alert_id!==data.id&&<button className="text-button" disabled={busy} onClick={()=>open('alert',item.alert_id)}>View alert <ChevronRight size={13}/></button>}
   </li>)}</ol>
 </>;
}

// Shows which recorded evidence each suggested step rests on, using application-built labels only.
function basisText(review:Row,i:number){
 const refs:unknown=review.basis?.[i];
 const labels=new Map<string,string>((Array.isArray(review.citations)?review.citations:[]).map((c:Row)=>[String(c.ref),String(c.label)]));
 const shown=Array.isArray(refs)?refs.map(r=>labels.get(String(r))).filter(Boolean):[];
 return shown.length?' Based on: '+shown.join('; ')+'.':' Standard review step.';
}
const modes:Record<string,string>={'evidence-summary':'Evidence summary','hosted-ai':'Hosted AI','local-ai':'Local AI'};
function Analyst({review,settings,role,busy,run,open}:{review:Row;settings:Row|null;role:string;busy:boolean;run:(mode:string,question:string)=>Promise<boolean>;
 open:(kind:'event'|'alert',id:string)=>void}){
 const records=(i:number)=>sourceLinks(review.basis?.[i],review.sources,Array.isArray(review.timeline)?review.timeline:[],
  Array.isArray(review.related)?review.related:[],v=>date(String(v??"")));
 const [mode,setMode]=useState('evidence'),[question,setQuestion]=useState(''),[consent,setConsent]=useState(false);
 const allow=role!=='viewer', external=mode==='hosted';
 async function submit(){
   const message=question.trim();
   setConsent(false);
   if(external)setMode('evidence');
   if(await run(mode,message))setQuestion('');
 }
 return <div className="investigation-summary">
  <span className="section-kicker"><span className="status-dot"/>{(modes[review.mode]||'Analysis').toUpperCase()}</span>
  {!!review.asked&&<p className="asked"><strong>{review.asked}</strong></p>}
  <p className="route-note" role="note"><strong>How this answer was produced:</strong> {routeText(review.route)}</p>
  <p className="preserve-lines" aria-live="polite">{review.summary}</p>
  {!!review.recommendations?.length&&<><h3>Suggested next steps</h3><ul>{review.recommendations.map((r:string,i:number)=>{const links=records(i);return <li key={i}>{r}
   {Array.isArray(review.basis)&&<small className="basis">{basisText(review,i)}</small>}
   {links.length>0&&<ul className="source-links" aria-label={'Records behind step '+(i+1)}>{links.map(l=><li key={l.kind+l.id}>
    <button type="button" className="text-button" disabled={busy} onClick={()=>open(l.kind,l.id)}>
     <span className="visually-hidden">Open {l.kind} </span>{l.label}<ChevronRight size={12} aria-hidden="true"/></button></li>)}</ul>}
  </li>;})}</ul></>}
  <small>{review.notice}</small>
  <form className="analyst-form" onSubmit={e=>{e.preventDefault();void submit();}}>
   <label>Ask about this alert
    <textarea value={question} maxLength={500} disabled={busy} onChange={e=>{setQuestion(e.target.value);setConsent(false);}} rows={2}
      placeholder="Which evidence should I verify first?"/>
   </label>
   <div className="button-line">
    <select value={mode} aria-label="Analysis mode" disabled={busy} onChange={e=>{setMode(e.target.value);setConsent(false);}}>
     <option value="evidence">Evidence only</option>
     {allow&&<><option value="auto">Auto · offline first</option>
       <option value="local" disabled={!settings?.ai?.local}>Local AI{settings?.ai?.local?'':' · unavailable'}</option>
       <option value="hosted" disabled={!settings?.ai?.hosted}>Hosted AI{settings?.ai?.hosted?'':' · unavailable'}</option></>}
    </select>
    <button type="submit" className="button primary" disabled={busy||!question.trim()||(external&&!consent)}><Send size={14}/>Ask</button>
   </div>
   {external?<label className="check-line"><input type="checkbox" checked={consent} onChange={e=>setConsent(e.target.checked)} required/>
    Send a predefined question topic and limited detection details to the configured hosted model for this analysis. Log text and question text stay out of the provider request.</label>:
    <small>Answers use this alert. Automatic mode never sends evidence to the hosted provider.</small>}
  </form>
  {review.payload&&<details className="local-review">
    <summary>Analyze on this computer</summary>
    <p>Place the evidence file in the project directory. Run the offline analyzer, or use Ollama with an installed model.</p>
    <pre className="code-block">node scripts/investigate-local.mjs evidence.json --offline</pre>
    <pre className="code-block">node scripts/investigate-local.mjs evidence.json --model &lt;model&gt;</pre>
    <button className="button subtle" onClick={()=>download('evidence.json',JSON.stringify(review.payload,null,2))}><Download size={14}/>Download evidence</button>
  </details>}
 </div>;
}

const shared:Record<string,string>={host:'shared host ',account:'shared account ',source_ip:'shared source IP ',file_hash:'shared file hash '};
const relation=(edge:Row)=>(edge.reasons as Row[]).map(r=>(shared[r.type]||'shared value ')+(r.type==='file_hash'?r.value.slice(0,12)+'…':r.value)).join(' and ');
const weak=(edge:Row)=>!(edge.reasons as Row[]).some(r=>r.type==='host'||r.type==='account');
function gap(minutes:number){
 if(minutes<60)return minutes+' min';
 const h=Math.floor(minutes/60),m=minutes%60;
 return h<48?h+' h'+(m?' '+m+' min':''):Math.round(h/24)+' days';
}
// Related alerts within the workspace and scope. Each related alert appears twice: as a numbered button
// in the drawing and as the matching numbered list item. Hovering or focusing either highlights both.
function AlertGraph({graph,current,open,busy}:{graph:Row;current:string;open:(kind:'alert',id:string)=>void;busy:boolean}){
 const [active,setActive]=useState<string|null>(null);
 const nodes:Row[]=graph.nodes||[],edges:Row[]=graph.edges||[];
 const byId=new Map(nodes.map(n=>[n.id,n]));
 const others=nodes.filter(n=>n.id!==current)
  .sort((a,b)=>a.depth-b.depth||String(a.event_timestamp).localeCompare(String(b.event_timestamp)));
 const number=new Map(others.map((n,i)=>[n.id,i+1]));
 // The edge that reached each alert: from an alert one step closer to the current one.
 const link=(id:string)=>edges.find(e=>(e.from===id||e.to===id)&&(byId.get(e.from===id?e.to:e.from)?.depth??9)<(byId.get(id)?.depth??0));
 const placed=new Map<string,{x:number;y:number}>([[current,{x:50,y:50}]]);
 for(const depth of [1,2]){
  const ring=others.filter(n=>n.depth===depth);
  ring.forEach((n,i)=>{const angle=-Math.PI/2+(i+(depth-1)*.5)/Math.max(1,ring.length)*Math.PI*2,r=depth===1?26:42;
   placed.set(n.id,{x:50+r*Math.cos(angle),y:50+r*Math.sin(angle)});});
 }
 const describe=(n:Row)=>{
  const edge=link(n.id),via=edge&&(edge.from===n.id?edge.to:edge.from),parent=via&&via!==current?byId.get(via):null;
  return [date(n.event_timestamp),edge?relation(edge)+', '+gap(edge.gap_minutes)+' apart':'',parent?'via '+parent.title:''].filter(Boolean).join(' · ');
 };
 const hover=(id:string|null)=>({onMouseEnter:()=>setActive(id),onMouseLeave:()=>setActive(null),onFocus:()=>setActive(id),onBlur:()=>setActive(null)});
 return <section className="alert-graph" aria-labelledby="alert-graph-title">
  <h3 id="alert-graph-title">Related alert graph · {others.length}</h3>
  {others.length?<>
   <div className="alert-graph-map" role="group" aria-label="Related alert map. Each numbered button opens that alert.">
    <svg viewBox="0 0 100 100" aria-hidden="true" focusable="false">
     {edges.map(e=>{const a=placed.get(e.from),b=placed.get(e.to);if(!a||!b)return null;
      const lit=active===e.from||active===e.to;
      const others=[...placed].filter(([id])=>id!==e.from&&id!==e.to).map(([,p])=>p);
      return <path key={e.from+e.to} d={edgePath(a,b,others)} className={(lit?'is-active':'')+(weak(e)?' is-weak':'')}/>;})}
    </svg>
    <span className="graph-node is-current" style={{left:'50%',top:'50%'}} aria-hidden="true" title="Current alert"/>
    {others.map(n=>{const p=placed.get(n.id)!;return <button key={n.id} type="button" disabled={busy}
      className={'graph-node '+String(n.severity||'')+(active===n.id?' is-active':'')} style={{left:p.x+'%',top:p.y+'%'}}
      aria-label={'Alert '+number.get(n.id)+': '+n.title+', '+(n.severity||'unknown')+' severity, '+describe(n)}
      title={n.title} {...hover(n.id)} onClick={()=>open('alert',n.id)}>{number.get(n.id)}</button>;})}
   </div>
   <ol className="linked-alerts" aria-label="Related alerts and what they share">
    {others.map(n=><li key={n.id}><button className={'linked-item'+(active===n.id?' is-active':'')} disabled={busy}
      {...hover(n.id)} onClick={()=>open('alert',n.id)}>
      <span className="graph-number" aria-hidden="true">{number.get(n.id)}</span>
      <Badge value={n.severity}/>
      <span>{n.title}<small>{describe(n)}</small></span>
      <ChevronRight size={15}/>
     </button></li>)}
   </ol>
  </>:<p className="panel-note">No other alert in this scope shares this host, account, source IP or file hash within {graph.limits?.hours} hours.</p>}
  <p className="panel-note">Links use a shared host, account, source IP or file hash within {graph.limits?.hours} hours, up to {graph.limits?.depth} steps and {graph.limits?.max_nodes} alerts, in this {nodes[0]?.sample?'sample':'live'} scope only.
   {graph.truncated?' More alerts matched than are shown.':''}{graph.unexpanded?.length?' Some alerts at the edge were not expanded further.':''} Dashed lines share only an address or file, which a gateway or common program can explain. A shared value alone does not prove one incident.</p>
 </section>;
}

function AlertReview(props:Actions){
 const {detail:{data},act,busy,show,role,createCase,update,settings,notify}=props;
 const [review,setReview]=useState<Row|null>(null),[graph,setGraph]=useState<Row|null>(null);
 const writable=role!=='viewer';
 function open(kind:'event'|'alert'|'case',id:string){
   void act(async()=>show({kind,data:await api(kind+'s/'+id)}));
 }
 async function run(mode='evidence',question=''){
   let ok=false;
   await act(async()=>{
     const result=await api('investigate','POST',{alert_id:data.id,mode,question:question||undefined});
     setReview({...result,asked:question});
     ok=true;
   });
   return ok;
 }
 return <>
  <div className="drawer-actions">
    <button className="button primary" disabled={busy} onClick={()=>void run()}><Eye size={15}/>{review?'Refresh evidence':'Review evidence'}</button>
    <button className="button subtle" disabled={busy} onClick={()=>open('event',data.event_id)}><Search size={15}/>Inspect source event</button>
    <button className="button subtle" disabled={busy} aria-expanded={!!graph} onClick={()=>void act(async()=>setGraph(await api('graph/'+data.id)))}>
     <Link2 size={15}/>{graph?'Refresh related alerts':'Map related alerts'}</button>
    <button className="button subtle" disabled={busy} onClick={()=>props.openStory(data)}><Waypoints size={15}/>Read the incident story</button>
  </div>
  {data.action==='process'&&<ProcessTree key={data.event_id} eventId={data.event_id} {...props}/>}
  {graph&&<AlertGraph graph={graph} current={data.id} open={open} busy={busy}/>}
  {review&&<>
    <Analyst run={run} settings={settings} role={role} busy={busy} review={review} open={open}/>
    <Relationships detail={props.detail} explore={props.explore} review={review} open={open} busy={busy}/>
  </>}
  {writable&&<>
   <h3>Alert disposition</h3>
   <select aria-label="Alert status" value={data.status} disabled={busy} onChange={e=>{
    const status=e.target.value;
    void act(async()=>{const r=await api('alerts/'+data.id,'PATCH',{status});update({...data,status});notify(decisionMessage(status,r.learning));});
   }}>{['open','investigating','resolved','false_positive'].map(s=><option key={s} value={s}>{s.replace('_',' ')}</option>)}</select>
  </>}
  {data.case_id?<button className="button subtle full-width" disabled={busy} onClick={()=>open('case',data.case_id)}>
   <FolderOpen size={15}/>Open linked investigation</button>:
   writable&&<button className="button subtle full-width" disabled={busy} onClick={createCase}><FolderOpen size={15}/>Create investigation from alert</button>}
 </>;
}

function LinkAlert({busy,act,detail:{data},update,show}:Actions){
 const [query,setQuery]=useState(''),[page,setPage]=useState(1),[filter,setFilter]=useState('');
 // Each answer is stored with the request it belongs to, so an older list never shows for a newer search.
 const request=JSON.stringify([filter,page,data.id,data.sample,data.updated_at]);
 const [loaded,setLoaded]=useState<{request:string;result:Row|null;error:string}|null>(null);
 const {result,error}=loaded?.request===request?loaded:{result:null,error:''};
 useEffect(()=>{
   const controller=new AbortController();
   void api('alerts?'+parameters({scope:data.sample?'sample':'live',page,limit:8,q:filter}),'GET',undefined,controller.signal)
    .then(rows=>{if(!controller.signal.aborted)setLoaded({request,result:rows,error:''});})
    .catch(e=>{if(!controller.signal.aborted)setLoaded({request,result:null,error:e.message});});
   return()=>controller.abort();
 },[request,filter,page,data.sample]);
 return <div className="link-alert">
   <form className="button-line" onSubmit={e=>{e.preventDefault();setFilter(query.trim());setPage(1);}}>
    <input aria-label="Find an alert to link" value={query} onChange={e=>setQuery(e.target.value)} maxLength={200} placeholder="Find an alert to link"/>
    <button className="button subtle"><Search size={13}/>Search</button>
   </form>
   {error&&<p role="alert" className="danger-text">{error}</p>}
   {result&&<>
    {!result.alerts.length&&<p className="panel-note">No matching alerts in this scope.</p>}
    {result.alerts.map((alert:Row)=>
     <div key={alert.id} className="link-choice">
       <button disabled={busy} onClick={()=>show({kind:'alert',data:alert})}>
        <strong>{alert.title}</strong>
        <small>{alert.host} · {date(alert.event_timestamp||alert.created_at)}</small>
       </button>
       <button className="button subtle" disabled={busy||!!alert.case_id} onClick={()=>void act(async()=>{
         await api('cases/'+data.id,'PATCH',{alert_id:alert.id});update(await api('cases/'+data.id));
       },'Alert linked')}>{alert.case_id?(alert.case_id===data.id?'Linked':'In another case'):'Link'}</button>
     </div>)}
    {result.total>result.limit&&<Pagination page={page} limit={result.limit} total={result.total} change={setPage}/>}
   </>}
 </div>;
}

function CaseActions(props:Actions){
 const {detail:{data},busy,act,role,show,update}=props;
 const [linking,setLinking]=useState(false);
 const writable=role!=='viewer', tasks:Row[]=data.tasks||[];
 function save(change:Row,message:string,form?:HTMLFormElement){
  void act(async()=>{
   await api('cases/'+data.id,'PATCH',change);
   update(await api('cases/'+data.id));
   form?.reset();
  },message);
 }
 return <>
  <p className="case-text">{data.description||'No description added.'}</p>
  <h3>Linked evidence · {data.linked?.length||0}</h3>
  <div className="linked-alerts">{data.linked?.map((item:Row)=>
    <button className="linked-item" key={item.id} disabled={busy} onClick={()=>void act(async()=>show({kind:'alert',data:await api('alerts/'+item.id)}))}>
      <Badge value={item.severity}/><span>{item.title}<small>{item.host} · {date(item.event_timestamp||item.created_at)}</small></span><ChevronRight size={14}/>
    </button>)}</div>
  {writable&&<>
   <button className="button subtle full-width" aria-expanded={linking} onClick={()=>setLinking(!linking)}><Link2 size={14}/>{linking?'Close alert search':'Link existing alert'}</button>
   {linking&&<LinkAlert {...props}/>}
   <h3>Investigation status</h3>
   <select aria-label="Investigation status" disabled={busy} value={data.status} onChange={e=>save({status:e.target.value},'Investigation updated')}>
    {['open','investigating','contained','closed'].map(s=><option key={s}>{s}</option>)}
   </select>
   <div className="panel-note">“Contained” records your decision. No system action is executed.</div>
  </>}
  <h3>Investigation tasks · {tasks.filter(task=>task.done).length}/{tasks.length}</h3>
  {!!tasks.length&&<div className="task-list">{tasks.map(task=>
   <label key={task.id} className="check-line">
    <input type="checkbox" checked={!!task.done} disabled={!writable||busy}
       onChange={e=>save({task_id:task.id,done:e.target.checked},'Task updated')}/>
    <span>{task.title}</span>
   </label>)}</div>}
  {writable&&<form className="button-line" onSubmit={e=>{
    e.preventDefault();
    const form=e.currentTarget,task=String(new FormData(form).get('task')).trim();
    if(task)save({task},'Task added',form);
   }}>
    <input name="task" aria-label="New task" maxLength={200} required placeholder="Add a follow-up task"/>
    <button className="button subtle" disabled={busy}><Plus size={14}/>Add task</button>
   </form>}
  <h3>Analyst notebook</h3>
  <div className="case-notes">{data.notes?.map((n:Row)=><div key={n.id}><time>{date(n.timestamp)}</time><p>{n.text}</p></div>)}</div>
  {writable&&<form onSubmit={e=>{
   e.preventDefault();const form=e.currentTarget;
   const note=String(new FormData(form).get('note')).trim();
   if(note)save({note},'Note saved',form);
  }}><textarea rows={4} name="note" aria-label="Analyst note" required maxLength={8000} placeholder="Add observations and response decisions…"/>
   <button className="button primary full-width" disabled={busy}><Plus size={15}/>Add note</button></form>}
 </>;
}
