'use client';
import {useCallback,useEffect,useRef,useState} from 'react';
import {ArrowLeft,CheckCircle2,CircleAlert,GraduationCap,MessageCircle,Pause,Play,RefreshCw,Shield,Siren} from 'lucide-react';
import {Badge,type Row} from './widgets';
import {api} from './workspace';

type Did={do:string;on:string;at:number};
const speeds:[string,number][]=[['Slow',2.5],['Normal',5],['Fast',15]];
const groups:[string,string,string,string][]=[['isolate','Take off the network','Offline','Computers'],['disable','Disable','Disabled','Accounts'],['block','Block','Blocked','Addresses'],['ask','Ask','Asked','Ask someone']];
const DONE:Record<string,string>={isolate:'You took {} off the network',disable:'You disabled {}',block:'You blocked {}',ask:'You asked {}',attack:'You declared an incident',alarm:'You closed it as a false alarm'};

export function DrillResult({result,again}:{result:Row;again:()=>void}){
 const heading=useRef<HTMLHeadingElement>(null);
 useEffect(()=>{heading.current?.focus();},[]);
 return <section className="panel practice-result drill-result">
  <h2 ref={heading} tabIndex={-1}>Your score: {result.score} of 100</h2>
  <ul className="drill-parts">{result.parts.map((p:Row)=><li key={p.name}><strong>{p.name}<span className={'practice-points'+(p.points===p.of?' is-full':'')}>{p.points} of {p.of}</span></strong><p>{p.why}</p></li>)}</ul>
  {result.damage.length>0&&<><h3>What the attacker tried</h3><ul className="drill-damage">{result.damage.map((d:Row)=><li key={d.what} className={d.prevented?'is-prevented':''}>{d.prevented?<CheckCircle2 size={16}/>:<CircleAlert size={16}/>}
   <div><strong>{d.what}: {d.prevented?'prevented':'happened'}</strong><p>{d.prevented?d.by:d.tip}</p></div></li>)}</ul></>}
  <p className="practice-lesson"><GraduationCap size={17}/><span><strong>Remember:</strong> {result.lesson}</span></p>
  <button type="button" className="button subtle" onClick={again}><RefreshCw size={14}/>Try again</button>
 </section>;
}

export function Drill({drill,back,scored}:{drill:Row;back:()=>void;scored:(score:number)=>void}){
 const [time,setTime]=useState(0),[running,setRunning]=useState(false),[speed,setSpeed]=useState(5);
 const [state,setState]=useState<Row|null>(null),[did,setDid]=useState<Did[]>([]),[error,setError]=useState(''),[round,setRound]=useState(0);
 const latest=useRef(0),asked=useRef(-1);
 const finished=!!state?.finished,records:Row[]=state?.records??[],flagged=records.filter(r=>r.risk>=55&&!r.later);
 const load=useCallback(async(at:number,actions:Did[])=>{
  const turn=++latest.current;
  try{
   const next=await api('practice','POST',{drill_id:drill.id,at,actions});
   // A slower, older answer must not replace a newer one.
   if(turn!==latest.current)return;
   setState(next);setError('');
   if(next.finished){setRunning(false);scored(next.result.score);}
  }catch(e){if(turn===latest.current){asked.current=-1;setRunning(false);setError((e as Error).message);}}
 },[drill.id,scored]);
 useEffect(()=>{
  if(!running)return;
  let last=performance.now();
  const timer=setInterval(()=>{const now=performance.now(),passed=(now-last)/1000;last=now;
   // The clock stands still while the page is in the background.
   if(!document.hidden)setTime(t=>Math.min(drill.length,t+Math.min(passed,1)*speed));},200);
  return()=>clearInterval(timer);
 },[running,speed,drill.length]);
 useEffect(()=>{
  const due=state?.next;
  if(!running||finished||due===undefined||due===null||time<due||asked.current===due)return;
  asked.current=due;void load(time,did);
 },[time,state,running,finished,did,load]);
 function begin(){setRunning(true);if(!state)void load(0,[]);else if(error)void load(time,did);}
 function perform(action:string,on=''){const next=[...did,{do:action,on,at:time}];setDid(next);asked.current=-1;void load(time,next);}
 function again(){latest.current++;asked.current=-1;setTime(0);setDid([]);setState(null);setError('');setRunning(false);setRound(r=>r+1);}
 const clock=(seconds:number)=>new Date(Date.parse(drill.start)+seconds*1000).toISOString().slice(11,19);
 const has=(action:string,on:string)=>did.some(d=>d.do===action&&d.on===on);
 const name=(d:Did)=>d.do==='ask'?drill.choices.ask.find((p:Row)=>p.id===d.on)?.name:d.on;
 const feed=[...records.map(r=>({type:'record',at:r.at,row:r})),...did.map(d=>({type:'did',at:d.at,row:d as Row})),...(state?.replies??[]).map((r:Row)=>({type:'reply',at:r.at,row:r}))].sort((a,b)=>b.at-a.at||(a.type==='record'?1:-1));
 return <>
  <div className="section-toolbar"><button type="button" className="text-button" onClick={back}><ArrowLeft size={15}/>All practice</button><span>{drill.level} · about {Math.round(drill.length/300)} minutes</span></div>
  {state?.result&&<DrillResult key={round} result={state.result} again={again}/>}
  <section className="panel drill-clock">
   <div><h2>{drill.title}</h2><p>{drill.brief}</p></div>
   <div className="drill-controls">
    <strong className="mono" aria-label={'Time in the drill '+clock(time).slice(0,5)}>{clock(finished?state!.now:time)}</strong>
    {!finished&&<button type="button" className="button primary" onClick={()=>running?setRunning(false):begin()}>{running?<><Pause size={15}/>Pause</>:<><Play size={15}/>{state?'Continue':'Start'}</>}</button>}
    <div className="scope-tabs" role="group" aria-label="Speed">{speeds.map(([label,value])=><button type="button" key={label} aria-pressed={speed===value} disabled={finished} onClick={()=>setSpeed(value)}>{label}</button>)}</div>
   </div>
   <progress max={drill.length} value={finished?state!.now:time} aria-label="Time used"/>
   {error&&<p role="alert" className="danger-text">{error} Press Continue to try again.</p>}
  </section>
  <div className="drill-layout">
   <section className="panel"><div className="panel-header"><div><h2>Incoming records</h2><p>Newest first. Alerts come from the same engine as the workspace, including your own rules.</p></div></div>
    <p className="visually-hidden" role="status">{flagged.length?'Alert '+flagged.length+': '+flagged.at(-1)!.title+' on '+flagged.at(-1)!.host:''}</p>
    {feed.length?<ol className="practice-records drill-feed">{feed.map(({type,at,row},i)=>type==='record'?<li key={'r'+row.key} className={'practice-record'+(row.risk>=55?' is-flagged':'')+(row.later?' is-later':'')}><div>
      <small>{clock(at)} · {row.host==='unknown'?'':row.host}{row.user?' · '+row.user:''}{row.src_ip?' · from '+row.src_ip:''}{row.later?' · after your decision':''}</small>
      <strong>{row.message}</strong>{row.command&&<code>{row.command}</code>}{row.started_by&&<small>Started by <b>{row.started_by}</b></small>}
      {row.risk>=55&&<span className="practice-alert"><Shield size={13}/>Alert: {row.title} <Badge value={row.severity}/></span>}</div></li>
     :type==='reply'?<li key={'a'+i} className="practice-record drill-reply"><MessageCircle size={16}/><div><small>{clock(at)} · {row.name}</small><strong>{row.text}</strong></div></li>
     :<li key={'d'+row.do+row.on} className="drill-did"><small>{clock(at)}</small> {DONE[row.do].replace('{}',name(row as Did)??'')}</li>)}</ol>
    :<p className="padded muted">Press Start. Records appear as time passes.</p>}
   </section>
   <section className="panel drill-actions" aria-label="What you can do"><div className="panel-header"><div><h2>What you can do</h2><p>Each choice counts from this moment. Cutting off the wrong one costs points.</p></div></div>
    {groups.map(([action,verb,done,title])=>{const items:Row[]=drill.choices[action].map((c:string|Row)=>typeof c==='string'?{id:c,name:c}:c);
     return items.length?<fieldset key={action} disabled={!state||finished||!running}><legend>{title}</legend>{items.map(c=><button type="button" className="button subtle" key={c.id} disabled={has(action,c.id)} onClick={()=>perform(action,c.id)}>{has(action,c.id)?done+': ':verb+' '}{c.name}</button>)}</fieldset>:null;})}
    <fieldset disabled={!state||finished||!running}><legend>Your verdict ends the drill</legend>
     <button type="button" className="button primary" onClick={()=>perform('attack')}><Siren size={15}/>Declare an incident</button>
     <button type="button" className="button subtle" onClick={()=>perform('alarm')}>Close as false alarm</button></fieldset>
    {!running&&!finished&&<p className="panel-note">{state?'Paused. Continue to act.':'The clock starts when you press Start.'}</p>}
   </section>
  </div>
 </>;
}
