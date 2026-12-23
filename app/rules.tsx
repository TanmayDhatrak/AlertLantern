'use client';
import {useEffect,useRef,useState} from 'react';
import {ArrowLeft,ChevronRight,Copy,FlaskConical,Pencil,Plus,Power,Trash2,X} from 'lucide-react';
import {Badge,Empty,date,type Row} from './widgets';
import {api,type PanelActions,type Scope} from './workspace';
import {describeCondition,LEVELS,OPERATORS,RULE_ACTIONS,RULE_FIELDS,RULE_SOURCES,toSigma,type Condition,type Draft,type Level,type Operator} from '../lib/custom-rules';

type Open=(kind:'event'|'alert',id:string)=>void;
// The form keeps raw text, so typing an empty line or a trailing space never jumps.
type Line={field:string;op:Operator;text:string;all:boolean};
type Form=Omit<Draft,'when'|'except'>&{when:Line[];except:Line[]};
export type Editing={id:string|null;updated_at?:string;form:Form};
const line=(field='command'):Line=>({field,op:'contains',text:'',all:false});
const toLine=(c:Condition):Line=>({field:c.field,op:c.op,text:c.values.join('\n'),all:c.all});
export const toForm=(d:Draft):Form=>({...d,when:d.when.map(toLine),except:d.except.map(toLine)});
const toDraft=(f:Form)=>{const list=(lines:Line[])=>lines.map(({field,op,text,all})=>({field,op,all,values:text.split('\n').filter(v=>v.trim())}));
 // An exception that nobody filled in is not a mistake.
 return {...f,when:list(f.when),except:list(f.except.filter(l=>l.text.trim()))};};
const empty:Draft={title:'',description:'',source:'',action:'process',when:[{field:'command',op:'contains',values:[],all:false}],except:[],level:'medium',technique:'',advice:''};

const templates:[string,Draft][]=[
 ['Remote control tool',{...empty,title:'Remote control tool started',description:'Remote control tools are normal for support staff and useful for attackers.',source:'windows',technique:'T1219',advice:'Ask the person at the computer who is connected.',
  when:[{field:'process',op:'endswith',values:['anydesk.exe','teamviewer.exe','rustdesk.exe','screenconnect.clientservice.exe'],all:false}]}],
 ['Program from Downloads',{...empty,title:'Program started from the Downloads folder',description:'Installed programs do not run from this folder.',source:'windows',level:'low',
  when:[{field:'process',op:'contains',values:['\\Downloads\\'],all:false}]}],
 ['Admin account used',{...empty,title:'Emergency administrator account used',description:'This account should only be used when nothing else works.',action:'authentication',level:'high',advice:'Call the administrators.',
  when:[{field:'user',op:'is',values:['breakglass'],all:false},{field:'outcome',op:'is',values:['success'],all:false}]}],
 ['Email from a domain',{...empty,title:'Email from a domain that we stopped working with',action:'email',source:'email',level:'low',when:[{field:'domain',op:'is',values:['old-supplier.example'],all:false}]}],
];
const levelText:Record<Level,string>={low:'Low: adds a note, no alert',medium:'Medium: raises an alert',high:'High: raises an alert',critical:'Critical: raises an alert, look now'};
const groupText:Record<string,[string,string]>={new:['No alert so far','new'],waiting:['Alert, not decided','waiting'],confirmed:['Taken seriously','confirmed'],dismissed:['Marked as false alarm','dismissed']};

export function RuleReport({report,open,busy}:{report:Row;open:Open;busy:boolean}){
 const most=Math.max(1,...report.per_day.map((d:Row)=>d.count));
 return <section className="panel rule-report" aria-labelledby="rule-report-title">
  <div className="panel-header"><div><h2 id="rule-report-title" tabIndex={-1}>{report.matches} of {report.scanned} past events match</h2>
   <p>Last {report.days} days{report.truncated?', only the newest '+report.scanned+' events since '+date(report.oldest):''}. The test changes nothing.</p></div></div>
  <p className="rule-advice" role="status">{report.advice}</p>
  <dl className="rule-numbers">{Object.entries(groupText).map(([key,[label]])=><div key={key}><dt>{label}</dt><dd>{report.groups[key]}</dd></div>)}</dl>
  {report.per_day.length>0&&<><h3>Matches per day (UTC)</h3>
   <ol className="day-bars">{report.per_day.slice(-14).map((d:Row)=><li key={d.name}><span>{d.name.slice(5)}</span><i style={{width:Math.max(3,d.count/most*100)+'%'}} aria-hidden="true"/><b>{d.count}</b></li>)}</ol></>}
  {report.hosts.length>0&&<p className="panel-note">Most often on {report.hosts.map((h:Row)=>h.name+' ('+h.count+')').join(', ')}. Accounts: {report.users.map((u:Row)=>u.name+' ('+u.count+')').join(', ')}.</p>}
  {report.examples.length>0&&<><h3>Examples</h3>
   <div className="linked-alerts rule-examples">{report.examples.map((e:Row)=><button type="button" className="linked-item" key={e.id} disabled={busy} onClick={()=>open(e.alert_id?'alert':'event',e.alert_id||e.id)}>
    <span className={'group-tag '+groupText[e.group][1]}>{groupText[e.group][0]}</span><span>{e.text}<small>{date(e.timestamp)} · {e.host} · {e.user}{e.alert?' · '+e.alert:''}</small></span><ChevronRight size={15}/></button>)}</div></>}
 </section>;
}

function Conditions({name,help,lines,change,add}:{name:string;help:string;lines:Line[];change:(lines:Line[])=>void;add:string}){
 const set=(i:number,next:Partial<Line>)=>change(lines.map((l,n)=>n===i?{...l,...next}:l));
 return <fieldset className="rule-lines"><legend>{name}</legend><p>{help}</p>
  {lines.map((l,i)=>{const label=name+', line '+(i+1),many=l.text.split('\n').filter(v=>v.trim()).length>1,other=!RULE_FIELDS.some(([key])=>key===l.field);
   return <div className="rule-line" key={i}>
    <select aria-label={label+': field'} value={other?'other':l.field} onChange={e=>set(i,{field:e.target.value==='other'?'':e.target.value})}>
     {RULE_FIELDS.map(([key,text])=><option key={key} value={key}>{text}</option>)}<option value="other">Another field…</option></select>
    {other&&<input aria-label={label+': name of the other field'} placeholder="Name in the original record" maxLength={80} value={l.field} onChange={e=>set(i,{field:e.target.value.trim()})}/>}
    <select aria-label={label+': comparison'} value={l.op} onChange={e=>set(i,{op:e.target.value as Operator})}>{Object.entries(OPERATORS).map(([key,text])=><option key={key} value={key}>{text}</option>)}</select>
    <textarea aria-label={label+': values, one per line'} rows={Math.min(6,Math.max(1,l.text.split('\n').length))} wrap="off" value={l.text} spellCheck={false} placeholder="One value per line" onChange={e=>set(i,{text:e.target.value})}/>
    <button type="button" className="icon-button" aria-label={'Remove '+label} onClick={()=>change(lines.filter((_,n)=>n!==i))}><X size={16}/></button>
    {many&&<label className="check-line"><input type="checkbox" checked={l.all} onChange={e=>set(i,{all:e.target.checked})}/><span>All of these values must be there. Otherwise one is enough.</span></label>}
   </div>;})}
  <button type="button" className="text-button" disabled={lines.length>=10} onClick={()=>change([...lines,line()])}><Plus size={14}/>{add}</button>
 </fieldset>;
}

function Editor({start,busy,act,scope,open,done,notify}:PanelActions&{start:Editing;scope:Scope;open:Open;done:()=>void}){
 const [form,setForm]=useState(start.form),[saved,setSaved]=useState<{id:string;updated_at:string}|null>(start.id?{id:start.id,updated_at:start.updated_at!}:null);
 const [report,setReport]=useState<Row|null>(null),[on,setOn]=useState(false),[touched,setTouched]=useState(!start.id);
 const title=useRef<HTMLInputElement>(null);
 useEffect(()=>{title.current?.focus();},[]);
 const set=(next:Partial<Form>)=>{setForm(f=>({...f,...next}));setTouched(true);setReport(null);setOn(false);};
 const show=()=>requestAnimationFrame(()=>document.getElementById('rule-report-title')?.focus());
 const tryOut=()=>void act(async()=>{setReport(await api('rules/test','POST',{rule:{...toDraft(form),title:form.title.trim()||'Untitled draft'},scope}));show();});
 const save=()=>void act(async()=>{
  let at=saved;
  if(touched){
   const r=at?await api('rules/'+at.id,'PATCH',{rule:toDraft(form),updated_at:at.updated_at}):await api('rules','POST',{rule:toDraft(form)});
   at={id:at?.id??r.id,updated_at:r.updated_at};setSaved(at);setTouched(false);
  }
  setReport(await api('rules/test','POST',{id:at!.id,scope}));show();
 });
 const turnOn=()=>void act(async()=>{const r=await api('rules/'+saved!.id,'PATCH',{enabled:true});setSaved({id:saved!.id,updated_at:r.updated_at});setOn(true);notify('The rule is on. It checks every new live event.');});
 return <>
  <div className="section-toolbar"><button type="button" className="text-button" onClick={done}><ArrowLeft size={15}/>All rules</button><span>{saved?touched?'Changes not saved':on?'On':'Saved, off':'Not saved'}</span></div>
  <div className="rule-layout">
   <form className="panel rule-form" onSubmit={e=>{e.preventDefault();save();}}>
    <label>Name<input ref={title} required maxLength={120} value={form.title} onChange={e=>set({title:e.target.value})} placeholder="What does the rule find?"/></label>
    <div className="two-fields">
     <label>Log source<select value={form.source} onChange={e=>set({source:e.target.value})}><option value="">Any</option>{[...new Set([...RULE_SOURCES,...(form.source?[form.source]:[])])].map(s=><option key={s}>{s}</option>)}</select></label>
     <label>Kind of record<select value={form.action} onChange={e=>set({action:e.target.value})}><option value="">Any</option>{RULE_ACTIONS.map(([key,text])=><option key={key} value={key}>{text}</option>)}{form.action&&!RULE_ACTIONS.some(([key])=>key===form.action)&&<option>{form.action}</option>}</select></label>
    </div>
    <Conditions name="When" help="Every line must fit. Upper and lower case do not matter, and * stands for any text." lines={form.when} change={when=>set({when})} add="Add a line"/>
    <Conditions name="Except" help="Normal cases that the rule should ignore. One fitting line is enough." lines={form.except} change={except=>set({except})} add="Add an exception"/>
    <label>How serious is a match?<select value={form.level} onChange={e=>set({level:e.target.value as Level})}>{(Object.keys(LEVELS) as Level[]).map(l=><option key={l} value={l}>{levelText[l]}</option>)}</select></label>
    <label>Why it matters (optional)<textarea rows={2} maxLength={500} value={form.description} onChange={e=>set({description:e.target.value})}/></label>
    <div className="two-fields">
     <label>First thing to check (optional)<input maxLength={300} value={form.advice} onChange={e=>set({advice:e.target.value})}/></label>
     <label>ATT&CK technique (optional)<input maxLength={12} value={form.technique} placeholder="T1219" onChange={e=>set({technique:e.target.value})}/></label>
    </div>
    <div className="rule-buttons">
     <button className="button primary" disabled={busy}><FlaskConical size={15}/>{touched?'Save and test':'Test again'}</button>
     {touched&&<button type="button" className="button subtle" disabled={busy} onClick={tryOut}>Try without saving</button>}
     {saved&&!touched&&report?.saved&&!on&&<button type="button" className="button primary" disabled={busy} onClick={turnOn}><Power size={15}/>Turn on</button>}
    </div>
    <p className="panel-note">A rule starts off. You can turn it on after its test. It only adds warnings and never hides one.</p>
   </form>
   {report?<RuleReport report={report} open={open} busy={busy}/>:<section className="panel rule-waiting"><Empty icon={FlaskConical} title="Test before you trust it" description="The test runs the rule over past events. You see what it would have caught, and how many of those people already called false alarms."/></section>}
  </div>
 </>;
}

export function RuleWorkshop({data,scope,open,start,clear,...actions}:PanelActions&{data:Row;scope:Scope;open:Open;start:Draft|null;clear:()=>void}){
 const {role,busy,act,notify}=actions,canEdit=role!=='viewer';
 const [editing,setEditing]=useState<Editing|null>(start&&canEdit?{id:null,form:toForm(start)}:null),[removing,setRemoving]=useState('');
 const rules:Row[]=data.rules;
 const begin=(d:Draft)=>setEditing({id:null,form:toForm(d)});
 if(editing)return <Editor {...actions} key={editing.id??'new'} start={editing} scope={scope} open={open} done={()=>{setEditing(null);clear();}}/>;
 return <>
  <div className="info-banner"><FlaskConical size={22}/><div><strong>Write a rule, test it on the past, then turn it on</strong><p>The test shows what a rule would have caught and how many of those were false alarms. Rules check new live events, next to the {data.built_in} built-in ones.</p></div></div>
  {canEdit&&<div className="filter-chips"><button type="button" className="button primary" disabled={busy||rules.length>=data.limit} onClick={()=>begin(empty)}><Plus size={14}/>New rule</button><span>Or start from</span>
   {templates.map(([name,d])=><button type="button" key={name} disabled={busy||rules.length>=data.limit} onClick={()=>begin(d)}>{name}</button>)}</div>}
  <section className="panel"><div className="panel-header"><div><h2>Your rules <span className="count-tag">{rules.length}</span></h2><p>Up to {data.limit} rules in this workspace.</p></div></div>
   {rules.length?<ul className="rule-list">{rules.map(r=>{const rule:Draft|null=r.rule;return <li key={r.id}>
    <div className="rule-text"><div className="rule-title"><strong>{r.title}</strong>{rule&&<Badge value={rule.level}/>}<span className={'rule-state'+(r.enabled?' is-on':'')}>{r.enabled?'On':r.tested_at?'Off':'Not tested'}</span></div>
     {rule?<p>{rule.when.map(describeCondition).join(', and ')}{rule.except.length?'. Except '+rule.except.map(describeCondition).join(', or '):''}</p>:<p className="danger-text">This version cannot read the rule.</p>}
     <small>{r.result?'Last test '+date(r.tested_at)+': '+r.result.matches+' of '+r.result.scanned+' events matched':'Test this version before you turn it on.'}</small></div>
    <div className="button-line">
     {canEdit&&rule&&(r.enabled||r.tested_at)&&<button type="button" className={'button '+(r.enabled?'subtle':'primary')} disabled={busy} onClick={()=>void act(()=>api('rules/'+r.id,'PATCH',{enabled:!r.enabled,updated_at:r.updated_at}),r.enabled?'Rule turned off':'Rule turned on')}><Power size={14}/>{r.enabled?'Turn off':'Turn on'}</button>}
     {canEdit&&rule&&<button type="button" className="button subtle" disabled={busy} onClick={()=>setEditing({id:r.id,updated_at:r.updated_at,form:toForm(rule)})}><Pencil size={14}/>{r.tested_at?'Edit':'Edit and test'}</button>}
     {rule&&<button type="button" className="icon-button" aria-label={'Copy '+r.title+' as Sigma'} title="Copy as Sigma, a common format for sharing rules" onClick={()=>{navigator.clipboard.writeText(toSigma({...rule,id:r.id})).then(()=>notify('Copied as Sigma'),()=>notify('Copying was blocked by the browser'));}}><Copy size={15}/></button>}
     {canEdit&&(removing===r.id?<><button type="button" className="button subtle danger-text" disabled={busy} onClick={()=>void act(async()=>{await api('rules/'+r.id,'DELETE');setRemoving('');},'Rule deleted')}>Delete for good</button><button type="button" className="button subtle" onClick={()=>setRemoving('')}>Keep</button></>
      :<button type="button" className="icon-button danger-text" aria-label={'Delete '+r.title} disabled={busy} onClick={()=>setRemoving(r.id)}><Trash2 size={15}/></button>)}
    </div></li>;})}</ul>
   :<Empty icon={FlaskConical} title="No rules yet" description={canEdit?'Start with a template, or open an event and choose “Make a rule from this event”.':'An analyst or the owner can write rules here.'}/>}
  </section>
 </>;
}
