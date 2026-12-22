'use client';
import {useEffect,useState} from 'react';
import {ArrowUpRight, ChevronLeft, ChevronRight, Search, X, Radio, RefreshCw} from 'lucide-react';
import {date, type Row} from './widgets';
import {emptyQueue, type QueueState, type Scope, type Filters} from './workspace';

const severityColors:Record<string,string>={
  critical:'#f36e7d',high:'#f4a263',medium:'#e2c474',low:'#69a9f7',info:'#8295ad'
};

export function ScopeBar({scope,onChange,connected}:{scope:Scope;onChange:(scope:Scope)=>void;connected:boolean}){
  return <div className="scope-bar">
    <div role="group" aria-label="Telemetry scope" className="scope-tabs">
      {(['all','live','sample'] as const).map(value=>
        <button key={value} aria-pressed={value===scope} onClick={()=>onChange(value)}>
          {{all:'All data',live:'Live only',sample:'Samples'}[value]}
        </button>)}
    </div>
    <span className={'stream-status '+(connected?'streaming':'')}>
      {connected?<Radio size={14}/>:<RefreshCw size={13}/>}
      {connected?'Live updates':'30s refresh'}
    </span>
  </div>;
}

const hour=3600000;
const currentHour=()=>Math.floor(Date.now()/hour)*hour;
export function ActivityChart({timeline,explore}:{timeline:Row[];explore:(filters:Filters)=>void}){
  const [range,setRange]=useState(24);
  const [selected,setSelected]=useState<number|null>(null);
  const [now,setNow]=useState(currentHour);
  // Move to the next hour while the page stays open, without reading the clock during render.
  useEffect(()=>{const timer=setInterval(()=>setNow(currentHour()),30_000);return()=>clearInterval(timer);},[]);
  const totals=new Map(timeline.map(item=>[Date.parse(item.hour),item]));
  const buckets=Array.from({length:range},(_,i)=>{
    const stamp=now-(range-1-i)*hour;
    const match=totals.get(stamp);
    return {stamp,count:Number(match?.count||0),threats:Number(match?.threats||0)};
  });
  const max=Math.max(4,Math.ceil(Math.max(...buckets.map(t=>t.count))/4)*4);
  const w=720,h=180;
  function points(field:'count'|'threats'){
    return buckets.map((t,i)=>((i+.5)/range*w)+','+(h-t[field]/max*h)).join(' ');
  }
  const active=selected===null?null:buckets[selected];
  return <>
    <div className="panel-header activity-heading">
      <div><h2>Event activity</h2><p>Open an hour to inspect its events</p></div>
      <div role="group" aria-label="Activity window" className="scope-tabs compact">
        {[6,12,24].map(n=><button key={n} aria-pressed={range===n} onClick={()=>{setRange(n);setSelected(null);}}>{n}h</button>)}
      </div>
    </div>
    <div className="chart-readout">
      <span>{active?date(new Date(active.stamp).toISOString()):'Last '+range+' hours'}</span>
      {(['count','threats'] as const).map(field=>
        <span key={field}><i className={field==='count'?'cyan-bg':'orange-bg'}/>
          <b>{active?active[field]:buckets.reduce((n,b)=>n+b[field],0)}</b>
          {field==='count'?'events':'alerts'}</span>)}
    </div>
    <div className="activity-chart drilldown-chart">
      <div className="y-axis">{[4,3,2,1,0].map(n=><span key={n}>{max*n/4}</span>)}</div>
      <div className="chart-plot">
        <div className="chart-data">
          <svg viewBox={'0 0 '+w+' '+h} preserveAspectRatio="none" aria-hidden="true">
            <defs><linearGradient id="activity-fill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#26d6c3" stopOpacity=".26"/><stop offset="100%" stopColor="#26d6c3" stopOpacity=".015"/>
            </linearGradient></defs>
            {[0,.25,.5,.75,1].map(v=><line key={v} x1="0" x2={w} y1={v*h} y2={v*h} stroke="#2f4053" strokeDasharray="4 5"/>)}
            <polygon points={w/range/2+','+h+' '+points('count')+' '+(w-w/range/2)+','+h} fill="url(#activity-fill)"/>
            <polyline points={points('count')} stroke="#41d9c4" strokeWidth="2.25" fill="none" vectorEffect="non-scaling-stroke"/>
            <polyline points={points('threats')} stroke="#f3a56d" strokeWidth="2" fill="none" vectorEffect="non-scaling-stroke"/>
          </svg>
          <div className="hour-hitbox" onMouseLeave={()=>setSelected(null)}>
            {buckets.map(({stamp,count,threats},i)=>
              <button key={stamp} aria-label={date(new Date(stamp).toISOString())+' · '+count+' events, '+threats+' alerts. Open events.'}
                className={i===selected?'inspecting':''} onMouseEnter={()=>setSelected(i)} onFocus={()=>setSelected(i)}
                onBlur={()=>setSelected(null)}
                onClick={()=>explore({from:new Date(stamp).toISOString(),to:new Date(stamp+hour).toISOString()})}>
                <i style={{bottom:(count/max*100)+'%'}}/>
                <i style={{bottom:(threats/max*100)+'%'}}/>
              </button>)}
          </div>
        </div>
        <div className="hour-labels">{buckets.map((bucket,i)=>
          <span key={bucket.stamp}>{i%(range/6)===0?new Date(bucket.stamp).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',hourCycle:'h23'}):''}</span>)}</div>
      </div>
    </div>
  </>;
}

export function SeverityChart({severity,open}:{severity:Row[];open:(severity:string)=>void}){
  const [hover,setHover]=useState('');
  const counts:Record<string,number>=Object.fromEntries(severity.map(s=>[s.severity,Number(s.count)]));
  const total=Object.values(counts).reduce((n,v)=>n+v,0);
  const circumference=2*Math.PI*63;
  let offset=0;
  const items=Object.keys(severityColors).filter(key=>key!=='info'||counts.info);
  return <div className="severity-body">
    <div className="donut drilldown-donut" onMouseLeave={()=>setHover('')}>
      <svg viewBox="0 0 160 160" aria-hidden="true">
        <circle cx="80" cy="80" r="63" fill="none" stroke="#22303e" strokeWidth="12"/>
        {items.map(key=>{
          const size=total?(counts[key]||0)/total*circumference:0,start=offset;
          offset+=size;
          if (!size)return null;
          const length=size===circumference?size:size-Math.min(3,size*.25);
          return <circle key={key} cx="80" cy="80" r="63" fill="none" stroke={severityColors[key]}
            opacity={hover && hover!==key ? 0.42 : 1} strokeWidth={hover===key?17:12}
            strokeDasharray={length+' '+(circumference-length)} strokeDashoffset={-start} transform="rotate(-90 80 80)"
            onMouseEnter={()=>setHover(key)} onClick={()=>open(key)}/>;
        })}
      </svg>
      <button onClick={()=>open('')} aria-label="Open all alerts" onMouseEnter={()=>setHover('')}>
        <strong>{hover?counts[hover]:total}</strong><span>{hover||'Total alerts'}</span>
      </button>
    </div>
    <div className="severity-legend">{items.map(key=>
      <button key={key} onClick={()=>open(key)} onMouseEnter={()=>setHover(key)} onMouseLeave={()=>setHover('')}
        onFocus={()=>setHover(key)} onBlur={()=>setHover('')} disabled={!counts[key]}>
        <i style={{background:severityColors[key]}}/><span>{key}</span><strong>{counts[key]||0}</strong><ArrowUpRight size={11}/>
      </button>)}</div>
  </div>;
}

export function Pagination({page,limit,total,change}:{page:number;limit:number;total:number;change:(p:number)=>void}){
  const pages=Math.max(1,Math.ceil(total/limit));
  return <div className="pagination">
    <span>Page {page} of {pages} · {total.toLocaleString()} results</span>
    <div>
      <button className="button subtle" disabled={page<=1} onClick={()=>change(page-1)}><ChevronLeft size={14}/>Previous</button>
      <button className="button subtle" disabled={page>=pages} onClick={()=>change(page+1)}>Next<ChevronRight size={14}/></button>
    </div>
  </div>;
}

export function QueueFilters({cases=false,filters,change}:{cases?:boolean;filters:QueueState;change:(next:QueueState)=>void}){
  const [query,setQuery]=useState(filters.q);
  const statuses=cases?['','open','investigating','contained','closed']:['','active','open','investigating','resolved','false_positive'];
  return <div className="filter-panel">
    <form className="queue-search" onSubmit={e=>{e.preventDefault();change({...filters,q:query.trim(),page:1});}}>
      <label><Search size={16}/><input placeholder={cases?'Find an investigation':'Search alerts'} aria-label={cases?'Search investigations':'Search alerts'} maxLength={200} value={query} onChange={e=>setQuery(e.target.value)}/></label>
      <select aria-label="Filter severity" value={filters.severity} onChange={e=>change({...filters,severity:e.target.value,page:1})}>
        <option value="">All severities</option>
        {['critical','high','medium','low'].map(v=><option key={v} value={v}>{v[0].toUpperCase()+v.slice(1)}</option>)}
      </select>
      <button className="button primary">Search</button>
      {!!(filters.q||filters.severity||filters.status||query)&&<button type="button" className="button subtle" onClick={()=>{setQuery('');change(emptyQueue);}}><X size={14}/>Clear</button>}
    </form>
    <div className="tab-row">{statuses.map(s=><button key={s} className={filters.status===s?'active':''}
      aria-pressed={filters.status===s} onClick={()=>change({...filters,status:s,page:1})}>{s.replace('_',' ')||'All'}</button>)}</div>
  </div>;
}
