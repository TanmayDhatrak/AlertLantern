'use client';
import {useEffect,useState} from 'react';
import {Badge,type Row} from './widgets';
import {api} from './workspace';

/** What to tell the analyst after a disposition change. */
export function decisionMessage(status:string,learning?:Row|null){
 if(status!=='false_positive'||!learning?.eligible)return 'Alert updated';
 if(learning.confirmed)return 'Marked as a false positive. Similar alerts keep their priority, because at least one was confirmed.';
 if(learning.rejected<learning.needed)return 'Marked as a false positive: '+learning.rejected+' of '+learning.needed+' before similar alerts get a lower priority.';
 return 'Marked as a false positive. New alerts like this one get a lower priority and stay in the queue.';
}
export function LearnedTable({data}:{data:Row}){
 const effect=(p:Row)=>!p.eligible?'Always keeps its priority':p.confirmed?'Kept, because '+p.confirmed+' confirmed':p.active?'Lower priority':p.rejected+' of '+data.needed+' marks';
 return data.patterns.length?<div className="table-wrap"><table><thead><tr><th>FINDING</th><th>COMPUTER</th><th>ACCOUNT</th><th>MARKED FALSE</th><th>EFFECT</th></tr></thead><tbody>
  {data.patterns.map((p:Row,i:number)=><tr key={i}><td><strong>{p.title}</strong>{p.command&&<small className="subtext mono">{p.command}</small>}{p.sample&&<small className="subtext">SAMPLE</small>}</td>
   <td className="mono">{p.host}</td><td>{p.user}</td><td>{p.rejected}</td><td>{p.active?<Badge value="active"/>:null} {effect(p)}</td></tr>)}
 </tbody></table></div>:<p className="padded muted">No alert has been marked as a false positive in the last {data.days} days.</p>;
}
export function LearnedPatterns(){
 const [data,setData]=useState<Row|null>(null),[error,setError]=useState('');
 useEffect(()=>{
  const controller=new AbortController();
  api('learning','GET',undefined,controller.signal).then(setData).catch(e=>{if(!controller.signal.aborted)setError(e.message);});
  return()=>controller.abort();
 },[]);
 return <section className="panel"><div className="panel-header"><div><h2>Learned from your decisions</h2>
  <p>After {data?.needed??3} matching false positives, new alerts like them lose up to {data?.step??15} risk points. They are never hidden. To undo it, reopen or confirm one of the earlier alerts.</p></div></div>
  {error?<p role="alert" className="padded danger-text">{error}</p>:data?<LearnedTable data={data}/>:<p className="padded muted" role="status">Loading…</p>}
 </section>;
}
