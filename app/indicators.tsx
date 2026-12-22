'use client';
import {useState} from 'react';
import {Globe,Plus,RefreshCw,Trash2,Upload} from 'lucide-react';
import {Empty,date,type Row} from './widgets';

type View='active'|'inactive'|'all';
const labels:Record<View,string>={active:'Active',inactive:'Retired or expired',all:'All'};

// One switch for the built-in public feed. It says what turning it on does, and after a failure why the list did not change.
export function FeedSchedule({feed,isOwner,busy,change}:{feed:Row;isOwner:boolean;busy:boolean;change:(enabled:boolean)=>void}){
 return <section className="panel feed-schedule" aria-labelledby="feed-schedule-title">
  <div className="panel-header"><div><h2 id="feed-schedule-title">Automatic updates <span className="count-tag">{feed.enabled?'On':'Off'}</span></h2>
   <p>{feed.enabled?`The ${feed.source} IP list is downloaded once a day and used without a review step.`
    :`Download the public ${feed.source} IP list once a day. New entries are used without a review step.`}</p></div>
   {isOwner&&<div className="button-line"><button type="button" className={'button '+(feed.enabled?'subtle':'primary')} disabled={busy}
    onClick={()=>change(!feed.enabled)}><RefreshCw size={15}/>{feed.enabled?'Turn off daily updates':'Turn on daily updates'}</button></div>}</div>
  {feed.enabled&&feed.error&&<p role="status" className="panel-note danger-text">Last update did not change the list. {feed.error} {feed.succeeded_at?'The previous list is still in use.':''}</p>}
  <p className="panel-note">{feed.succeeded_at?'Last updated '+date(feed.succeeded_at)+'. ':''}
   {feed.enabled&&feed.next_at?'Next update '+date(feed.next_at)+', or at the first activity after that. ':''}
   {feed.enabled?'Turning this off keeps the current entries.':'Only the public list address is contacted. No workspace data is sent.'}</p>
 </section>;
}

// Inactive entries stay stored for audit and backups and never match new events. This view lets an
// analyst see what stopped matching, when and why, without mixing them into the active watchlist.
export function IndicatorWatchlist({indicators,isOwner,busy,add,importList,remove,initialView='active'}:{indicators:Row[];isOwner:boolean;busy:boolean;
 add:()=>void;importList:()=>void;remove:(row:Row)=>void;initialView?:View}){
 const [view,setView]=useState<View>(initialView);
 const active=indicators.filter(i=>i.status==='active'||!i.status);
 const inactive=indicators.filter(i=>i.status==='retired'||i.status==='expired');
 const count:Record<View,number>={active:active.length,inactive:inactive.length,all:indicators.length};
 const shown=view==='active'?active:view==='inactive'?inactive:indicators;
 const state=(i:Row)=>i.status==='retired'?<span className="danger-text">Retired {date(i.expires_at)}<small className="subtext">Missing from a {i.source||'source'} refresh</small></span>
  :i.status==='expired'?<span className="danger-text">Expired {date(i.expires_at)}</span>
  :i.expires_at?'Until '+date(i.expires_at):'No expiry';
 return <section className="panel">
  <div className="panel-header"><div><h2>Indicator watchlist <span className="count-tag">{active.length}</span></h2>
   <p>IPs, domains and file hashes that you imported or an automatic update added. Only active entries match new live events.</p></div>
   {isOwner&&<div className="button-line"><button className="button subtle" onClick={importList}><Upload size={15}/>Import list</button>
    <button className="button primary" onClick={add}><Plus size={15}/>Add indicator</button></div>}</div>
  {indicators.length>0&&<div className="scope-tabs indicator-views" role="group" aria-label="Indicator status">
   {(Object.keys(labels) as View[]).map(v=><button key={v} type="button" aria-pressed={view===v}
    onClick={()=>setView(v)}>{labels[v]} · {count[v]}</button>)}</div>}
  {shown.length?<div className="table-wrap"><table><caption className="visually-hidden">{labels[view]} indicators</caption>
   <thead><tr><th>INDICATOR</th><th>TYPE</th><th>SOURCE</th><th>CONTEXT</th><th>STATUS</th><th>ADDED</th><th/></tr></thead>
   <tbody>{shown.map(i=><tr key={i.id} className={i.status==='active'||!i.status?'':'is-inactive'}>
    <td className="mono">{i.value}</td><td><span className="source-pill">{i.type}</span></td>
    <td>{i.source||'Manual'}</td><td>{i.note||'—'}</td><td>{state(i)}</td><td>{date(i.created_at)}</td>
    <td>{isOwner&&<button className="icon-button danger-text" aria-label={`Remove ${i.value}`} disabled={busy} onClick={()=>remove(i)}><Trash2 size={15}/></button>}</td>
   </tr>)}</tbody></table></div>
  :indicators.length?<p className="panel-note">{view==='inactive'?'No indicator has been retired or has expired.':'No active indicators. Retired and expired entries are kept under Retired or expired.'}</p>
  :<Empty icon={Globe} title="Build your threat watchlist" description="Add IPs, domains, or hashes from sources you trust."/>}
 </section>;
}
