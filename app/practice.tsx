'use client';
import {useCallback,useEffect,useRef,useState} from 'react';
import {ArrowLeft,CheckCircle2,ChevronRight,CircleAlert,GraduationCap,Timer,RefreshCw,Shield} from 'lucide-react';
import {Badge,type Row} from './widgets';
import {api,type PanelActions} from './workspace';
import {Drill} from './drill';

type Answers=Record<string,string[]>;
const clock=(value:string)=>value.slice(5,10)+' '+value.slice(11,19);
const letter=(records:Row[],key:string)=>String(records.findIndex(r=>r.key===key)+1);

function Record({record,number,note}:{record:Row;number:number;note?:string}){
 return <li className={'practice-record'+(record.risk>=55?' is-flagged':'')}>
  <span className="graph-number" aria-hidden="true">{number}</span>
  <div><small>{clock(record.timestamp)} UTC · {record.host}{record.user?' · '+record.user:''}{record.src_ip?' · from '+record.src_ip:''}</small>
   <strong>{record.message}</strong>
   {record.command&&<code>{record.command}</code>}
   {record.started_by&&<small>Started by <b>{record.started_by}</b></small>}
   {record.risk>=55&&<span className="practice-alert"><Shield size={13}/>Alert: {record.title} <Badge value={record.severity}/></span>}
   {note&&<p className="practice-note">{note}</p>}
  </div>
 </li>;
}

export function PracticeSession({item,result,answers,busy,answer,submit,again,back}:{item:Row;result:Row|null;answers:Answers;busy:boolean;
 answer:(id:string,values:string[])=>void;submit:()=>void;again:()=>void;back:()=>void}){
 const heading=useRef<HTMLHeadingElement>(null);
 useEffect(()=>{if(result)heading.current?.focus();},[result]);
 const records:Row[]=item.records, ready=item.questions.every((q:Row)=>answers[q.id]?.length);
 const outcome=new Map<string,Row>((result?.questions??[]).map((q:Row)=>[q.id,q]));
 const text=(q:Row,id:string)=>q.kind==='records'?'Record '+letter(records,id):q.options.find((o:Row)=>o.id===id)?.text;
 return <>
  <div className="section-toolbar"><button type="button" className="text-button" onClick={back}><ArrowLeft size={15}/>All practice cases</button><span>{item.level} · about {item.minutes} minutes</span></div>
  {result&&<section className="panel practice-result" aria-live="polite">
   <h2 ref={heading} tabIndex={-1}>Your score: {result.score} of 100</h2>
   <p>{result.score>=85?'You read this case well.':result.score>=55?'You found the main point. See what you missed below.':'Read the notes beside each record, then try again.'}</p>
   <p className="practice-lesson"><GraduationCap size={17}/><span><strong>Remember:</strong> {result.lesson}</span></p>
   <button type="button" className="button subtle" onClick={again}><RefreshCw size={14}/>Try again</button>
  </section>}
  <div className="practice-layout">
   <section className="panel"><div className="panel-header"><div><h2>{item.title}</h2><p>{item.brief}</p></div></div>
    <ol className="practice-records">{records.map((r,i)=><Record key={r.key} record={r} number={i+1} note={result?.notes[r.key]}/>)}</ol>
   </section>
   <form className="panel practice-questions" onSubmit={e=>{e.preventDefault();submit();}}>
    <div className="panel-header"><div><h2>Your decision</h2><p>All records are made up. Alerts come from the same engine as the workspace.</p></div></div>
    {item.questions.map((q:Row,n:number)=>{
     const done=outcome.get(q.id),picked=answers[q.id]??[],many=q.kind==='records';
     const choices:Row[]=many?records.map((r,i)=>({id:r.key,text:(i+1)+'. '+(r.command||r.message)+' · '+r.host+(r.user?' · '+r.user:'')})):q.options;
     return <fieldset key={q.id} disabled={busy||!!result}>
      <legend>{n+1}. {q.text}{done&&<span className={'practice-points'+(done.points===done.of?' is-full':'')}>{done.points} of {done.of}</span>}</legend>
      {choices.map(o=>{const right=!!done?.answer.includes(o.id),chosen=picked.includes(o.id);
       return <label key={o.id} className={'check-line'+(done&&right?' is-right':'')+(done&&chosen&&!right?' is-wrong':'')}>
        <input type={many?'checkbox':'radio'} name={item.id+'-'+q.id} checked={chosen}
         onChange={e=>answer(q.id,many?e.target.checked?[...picked,o.id]:picked.filter(v=>v!==o.id):[o.id])}/>
        <span>{o.text}{done&&right&&<b className="visually-hidden"> (correct)</b>}</span></label>;})}
      {done&&<div className="practice-why">{done.points===done.of?<CheckCircle2 size={16}/>:<CircleAlert size={16}/>}<div>
       {done.points<done.of&&!many&&<p><strong>Better answer:</strong> {done.answer.map((id:string)=>text(q,id)).join(', ')}</p>}
       {done.missed.length>0&&<p><strong>You missed:</strong> {done.missed.map((id:string)=>text(q,id)).join(', ')}</p>}
       {done.extra.length>0&&<p><strong>Not part of it:</strong> {done.extra.map((id:string)=>text(q,id)).join(', ')}</p>}
       <p>{done.why}</p></div></div>}
     </fieldset>;})}
    {!result&&<div className="practice-submit"><button className="button primary" disabled={busy||!ready}>Check my answers</button>{!ready&&<small>Answer every question first.</small>}</div>}
   </form>
  </div>
 </>;
}

export function Practice({act,busy}:PanelActions){
 const [cases,setCases]=useState<Row[]|null>(null),[drills,setDrills]=useState<Row[]>([]),[error,setError]=useState('');
 const [item,setItem]=useState<Row|null>(null),[answers,setAnswers]=useState<Answers>({}),[result,setResult]=useState<Row|null>(null);
 const [best,setBest]=useState<{[id:string]:number}>({});
 useEffect(()=>{
  const controller=new AbortController();
  api('practice','GET',undefined,controller.signal).then(r=>{setCases(r.cases);setDrills(r.drills??[]);}).catch(e=>{if(!controller.signal.aborted)setError(e.message);});
  return()=>controller.abort();
 },[]);
 function reset(){setAnswers({});setResult(null);}
 const id=item?.id;
 const scored=useCallback((score:number)=>{if(id)setBest(b=>({...b,[id]:Math.max(b[id]??0,score)}));},[id]);
 const begin=(c:Row)=>void act(async()=>{const next=await api('practice/'+c.id);reset();setItem(next);});
 if(item?.kind==='drill')return <Drill drill={item} back={()=>setItem(null)} scored={scored}/>;
 if(item)return <PracticeSession item={item} answers={answers} result={result} busy={busy} again={reset} back={()=>{setItem(null);reset();}}
  answer={(id,values)=>setAnswers(current=>({...current,[id]:values}))}
  submit={()=>void act(async()=>{const r=await api('practice','POST',{case_id:item.id,answers});setResult(r);setBest(b=>({...b,[item.id]:Math.max(b[item.id]??0,r.score)}));})}/>;
 return <>
  <div className="info-banner"><GraduationCap size={22}/><div><strong>Investigate, decide, then see what you missed</strong><p>Every incident here is made up. Not every alert is an attack. You are scored on the spot and nothing is saved.</p></div></div>
  {error&&<p role="alert" className="danger-text">{error}</p>}
  {!cases&&!error&&<p className="padded muted" role="status">Loading practice cases…</p>}
  {drills.length>0&&<section className="practice-group" aria-labelledby="live-title"><h2 id="live-title"><Timer size={17}/>Live attacks</h2><p>Records arrive while a clock runs. Cut off the right computer, account or address before the damage is done.</p>
   <div className="case-grid">{drills.map(d=><button className="panel case-card" key={d.id} disabled={busy} onClick={()=>begin(d)}>
    <div className="case-top"><span className="mono muted">{d.level.toUpperCase()}</span>{best[d.id]!==undefined&&<span className="label">BEST {best[d.id]}</span>}</div>
    <h2>{d.title}</h2><p>{d.brief}</p>
    <div className="case-bottom"><span>About {Math.round(d.length/300)} minutes at normal speed</span><span>Start <ChevronRight size={13}/></span></div></button>)}</div></section>}
  {cases&&<section className="practice-group" aria-labelledby="calm-title"><h2 id="calm-title"><GraduationCap size={17}/>Cases without a clock</h2><p>All records are there from the start. Read them and answer the questions.</p><div className="case-grid">{cases.map(c=><button className="panel case-card" key={c.id} disabled={busy} onClick={()=>begin(c)}>
   <div className="case-top"><span className="mono muted">{c.level.toUpperCase()}</span>{best[c.id]!==undefined&&<span className="label">BEST {best[c.id]}</span>}</div>
   <h2>{c.title}</h2><p>{c.brief}</p>
   <div className="case-bottom"><span>{c.records} records</span><span>About {c.minutes} minutes</span><span>Start <ChevronRight size={13}/></span></div>
  </button>)}</div></section>}
 </>;
}
