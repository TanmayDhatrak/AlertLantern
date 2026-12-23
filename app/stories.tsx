'use client';
import {useEffect,useRef,useState} from 'react';
import {ArrowLeft,ChevronRight,Download,FolderOpen,HelpCircle,ListChecks,Server,Waypoints} from 'lucide-react';
import {Badge,Empty,date,download,type Row} from './widgets';
import {api,type PanelActions} from './workspace';

type Open=(kind:'event'|'alert'|'case',id:string)=>void;
const kinds:Record<string,string>={alert:'Alert',warning:'Small warning, no alert','sign-in':'Sign-in before the first alert'};

export function Story({story,busy,canEdit,open,createCase,back,openStory}:{story:Row;busy:boolean;canEdit:boolean;open:Open;createCase:()=>void;back:()=>void;openStory:(id:string)=>void}){
 const heading=useRef<HTMLHeadingElement>(null);
 useEffect(()=>{heading.current?.focus();},[story.id]);
 const first=story.lines.findIndex((l:Row)=>l.kind!=='sign-in');
 const groups:[string,Row[]][]=[['People',story.affected.people],['Computers',story.affected.computers],['Services',story.affected.services],['Outside addresses',story.affected.addresses],['Domains',story.affected.domains]];
 return <>
  <div className="section-toolbar"><button type="button" className="text-button" onClick={back}><ArrowLeft size={15}/>All incidents</button><span>{date(story.started)} to {date(story.ended)}{story.sample?' · SAMPLE':''}</span></div>
  <section className="panel story-head">
   <div className="case-top"><span className="mono muted">{story.alerts} {story.alerts===1?'ALERT':'ALERTS'} IN {story.span.toUpperCase()}</span><Badge value={story.severity}/></div>
   <h2 ref={heading} tabIndex={-1}>{story.title}</h2><p>{story.summary}</p>
   {story.stages.length>0&&<ol className="story-stages" aria-label="Steps seen, in order">{story.stages.map((s:string)=><li key={s}>{s}</li>)}</ol>}
   <div className="rule-buttons">
    {canEdit&&story.free_ids.length>0&&<button type="button" className="button primary" disabled={busy} onClick={createCase}><FolderOpen size={15}/>Open a case with {story.free_ids.length===1?'this alert':story.free_ids.length+' alerts'}</button>}
    {story.cases.map((id:string)=><button type="button" className="button subtle" key={id} disabled={busy} onClick={()=>open('case',id)}><FolderOpen size={15}/>Open case {id.slice(0,8).toUpperCase()}</button>)}
    <button type="button" className="button subtle" onClick={()=>download('incident-'+story.id.slice(0,8)+'.md','# '+story.title+'\n\n'+story.text+'\n','text/markdown')}><Download size={14}/>Download story</button>
   </div>
  </section>
  <div className="story-layout">
   <section className="panel"><div className="panel-header"><div><h2>What happened</h2><p>Every line opens the record it comes from.</p></div></div>
    <ol className="story-lines">{story.lines.map((l:Row,i:number)=><li key={l.event_id} className={'is-'+l.kind}>
     <button type="button" disabled={busy} onClick={()=>open(l.alert_id?'alert':'event',l.alert_id||l.event_id)}>
      <span className="story-time"><time dateTime={l.time}>{date(l.time)}</time>{l.until?' to '+date(l.until):''}{l.stage?' · '+l.stage:''}</span>
      <strong>{i===first?'First sign of trouble: ':''}{l.what}{l.count>1?', '+l.count+' times':''}</strong>
      {l.detail&&<code>{l.detail}</code>}
      {l.findings.length>0&&<span className="story-findings">{l.kind==='alert'&&<Badge value={l.severity}/>}{l.findings.join(' · ')}</span>}
      <small>{kinds[l.kind]}{l.because?' · '+l.because:''}</small>
     </button></li>)}</ol>
   </section>
   <div className="story-side">
    <section className="panel"><div className="panel-header"><h2><Server size={16}/>What was affected</h2></div>
     {groups.filter(([,items])=>items.length).map(([name,items])=><div className="story-affected" key={name}><h3>{name}</h3><ul>{items.map(x=><li key={x.name}><span>{x.name}</span><small>{x.alerts} {x.alerts===1?'alert':'alerts'}</small></li>)}</ul></div>)}
    </section>
    <section className="panel"><div className="panel-header"><h2><HelpCircle size={16}/>What is not known</h2></div><ul className="story-points">{story.unknown.map((u:string)=><li key={u}>{u}</li>)}</ul></section>
    {story.checks.length>0&&<section className="panel"><div className="panel-header"><h2><ListChecks size={16}/>Check next</h2></div><ul className="story-points">{story.checks.map((c:string)=><li key={c}>{c}</li>)}</ul></section>}
    {story.maybe.length>0&&<section className="panel"><div className="panel-header"><div><h2>Possibly related</h2><p>These share only an address. Many people can use one address.</p></div></div>
     <div className="linked-alerts story-maybe">{story.maybe.map((m:Row)=><button type="button" className="linked-item" key={m.alert_id} disabled={busy} onClick={()=>openStory(m.alert_id)}><Badge value={m.severity}/><span>{m.title}<small>{m.host} · {m.address} · {date(m.timestamp)}</small></span><ChevronRight size={15}/></button>)}</div></section>}
   </div>
  </div>
 </>;
}

export function Stories({data,open,role,busy,act,start,clear}:PanelActions&{data:Row;open:Open;start:Row|null;clear:()=>void}){
 const [story,setStory]=useState<Row|null>(start);
 const load=(id:string)=>void act(async()=>setStory(await api('incidents/'+id)));
 const createCase=()=>void act(async()=>{
  const made=await api('cases','POST',{title:('Incident: '+story!.title).slice(0,200),severity:story!.severity,description:story!.text,alert_ids:story!.free_ids});
  setStory(await api('incidents/'+story!.id));open('case',made.id);
 },'Case opened with all linked alerts');
 if(story)return <Story story={story} busy={busy} canEdit={role!=='viewer'} open={open} createCase={createCase} openStory={load} back={()=>{setStory(null);clear();}}/>;
 const list:Row[]=data.incidents;
 return <>
  <div className="info-banner"><Waypoints size={22}/><div><strong>Alerts that belong together, told as one story</strong><p>Alerts of the last {data.days} days join when they share a person or computer and happen close together. Every sentence is built from recorded facts, without a language model.</p></div></div>
  <div className="section-toolbar"><span>{data.total} {data.total===1?'incident':'incidents'} with linked alerts</span><span>{data.single} {data.single===1?'alert stands':'alerts stand'} alone</span></div>
  {data.truncated&&<p className="panel-note">Only the newest alerts were used. Mark false alarms to see further back.</p>}
  {list.length?<div className="case-grid">{list.map(s=><button type="button" className="panel case-card" key={s.id} disabled={busy} onClick={()=>load(s.id)}>
   <div className="case-top"><span className="mono muted">{s.alerts} ALERTS IN {s.span.toUpperCase()}{s.sample?' · SAMPLE':''}</span><Badge value={s.severity}/></div>
   <h2>{s.title}</h2><p>{s.top}</p>{s.stages.length>0&&<p className="story-path">{s.stages.join(' → ')}</p>}
   <div className="case-bottom"><span>{s.in_case?s.in_case+' in a case':s.open+' not decided'}</span><span>{date(s.ended)}</span><span>Read <ChevronRight size={13}/></span></div>
  </button>)}</div>:<section className="panel"><Empty icon={Waypoints} title="No linked alerts" description="A story appears when at least two alerts share a person or computer."/></section>}
 </>;
}
