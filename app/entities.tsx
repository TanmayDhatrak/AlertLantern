'use client';
import {useState} from 'react';
import {ChevronRight,Gauge,Monitor,UserRound} from 'lucide-react';
import {Badge,Empty,date,type Row} from './widgets';
import type {Filters} from './workspace';

type View='all'|'person'|'computer';
const views:Record<View,string>={all:'All',person:'People',computer:'Computers'};

export function Entities({data,busy,open,explore}:{data:Row;busy:boolean;open:(kind:'event'|'alert',id:string)=>void;explore:(filters:Filters)=>void}){
 const [view,setView]=useState<View>('all');
 const all:Row[]=data.entities,shown=view==='all'?all:all.filter(e=>e.kind===view);
 return <>
  <div className="info-banner"><Gauge size={22}/><div><strong>Small warnings add up</strong><p>Each different finding of the last {data.days} days counts once. A finding loses half its weight every {data.half_life} days, and false alarms do not count. The score says where to look first. It is not proof.</p></div></div>
  <div className="scope-tabs indicator-views" role="group" aria-label="Show">{(Object.keys(views) as View[]).map(v=><button type="button" key={v} aria-pressed={view===v} onClick={()=>setView(v)}>{views[v]} · {v==='all'?all.length:all.filter(e=>e.kind===v).length}</button>)}</div>
  {data.truncated&&<p className="panel-note">Only the newest findings were used, because there are more than one page can weigh.</p>}
  {shown.length?<ol className="risk-list">{shown.map(e=>{const Icon=e.kind==='person'?UserRound:Monitor;return <li className="panel" key={e.kind+e.name}>
   <details><summary>
    <span className={'risk-score '+e.level}><b>{e.score}</b><small>of 100</small></span>
    <span className="risk-name"><strong><Icon size={15} aria-hidden="true"/>{e.name}</strong><small>{e.kind==='person'?'Person':'Computer'} · {e.reasons.length} different {e.reasons.length===1?'finding':'findings'} on {e.days} {e.days===1?'day':'days'} · {e.alerts} {e.alerts===1?'alert':'alerts'}, {e.warnings} small {e.warnings===1?'warning':'warnings'}</small>
     <span className="risk-bar" aria-hidden="true"><i className={e.level} style={{width:e.score+'%'}}/></span></span>
    <Badge value={e.level}/><ChevronRight size={16} className="risk-arrow" aria-hidden="true"/></summary>
    <div className="risk-detail"><h3>Why this score</h3>
     <ul>{e.reasons.map((r:Row)=><li key={r.title}><button type="button" disabled={busy} onClick={()=>open(r.alert_id?'alert':'event',r.alert_id||r.event_id)}>
      <span><strong>{r.title}</strong><small>{r.count===1?'Once':r.count+' times'} · latest {date(r.latest)}{r.alert_id?'':' · no alert'}</small></span><b>+{r.points}</b><ChevronRight size={14}/></button></li>)}</ul>
     {e.also.length>0&&<p className="panel-note">Also seen as {e.also.join(', ')}. Check that this is the same person.</p>}
     <div className="rule-buttons">{(e.kind==='person'?[...new Set<string>([e.name,...e.also])]:[e.name]).map(name=><button type="button" className="button subtle" key={name} onClick={()=>explore(e.kind==='person'?{user:name}:{host:name})}>Events of {name}</button>)}</div>
    </div></details></li>;})}</ol>
  :<section className="panel"><Empty icon={Gauge} title="Nothing to rank yet" description="People and computers appear here once a finding mentions them."/></section>}
  {data.total>all.length&&<p className="panel-note">Showing the first {all.length} of {data.total}.</p>}
 </>;
}
