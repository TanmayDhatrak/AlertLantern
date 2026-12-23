'use client';
import {useState} from 'react';
import {Database,Download,Globe,Info,KeyRound,ShieldCheck,Upload} from 'lucide-react';
import {Badge,Modal,date,download,type Row} from './widgets';
import {api, request, type PanelActions} from './workspace';
import {LearnedPatterns} from './learning';

async function exportBackup(latest:boolean) {
 const response=await request(latest?'backup/latest':'backup');
 if(!response.ok)throw new Error('Backup unavailable. Please refresh and try again.');
 const body=await response.json();
 download('alertlantern-'+(latest?'snapshot':'backup')+'-'+new Date().toISOString().slice(0,10)+'.json',JSON.stringify(body,null,2));
}
export function Operations({settings,log,createToken,busy,act,role}:PanelActions&{settings:Row;log:Row;createToken:()=>void}){
 const [revoke,setRevoke]=useState<Row|null>(null);
 const audit:Row[]=log.audit||[], snap=settings.snapshot;
 const owner=role==='owner';
 return <>
  <div className="info-banner"><ShieldCheck size={24}/><div>
   <strong>Workspace access · {role}</strong>
   <p>{owner?'Manage access tokens, indicators, exports and investigations.':role==='analyst'?'Review evidence, ingest events, and update alerts and investigations.':'Read-only access to evidence and investigations.'}</p>
  </div></div>
  <section className="panel"><div className="panel-header"><div><h2>Detection engine status</h2><p>Capabilities available in this deployment</p></div><span className="label">v{settings.version}</span></div><div className="engine-status-list">{settings.engines.map((e:Row,i:number)=><div key={e.name}><span className="engine-number">{String(i+1).padStart(2,'0')}</span><div><strong>{e.name}</strong><small className="subtext">{e.detail}</small></div><Badge value={e.status}/></div>)}</div></section>
  <LearnedPatterns/>
  {owner&&<>
   <section className="panel">
    <div className="panel-header">
     <div><h2>Backups and retention</h2><p>Keep downloaded workspace data in a protected location.</p></div>
     <div className="button-line">
      {snap?.last&&<button className="button subtle" disabled={busy} onClick={()=>void act(()=>exportBackup(true))}><Download size={14}/>Last snapshot</button>}
      <button className="button subtle" disabled={busy} onClick={()=>void act(()=>exportBackup(false))}><Download size={14}/>Download backup</button>
     </div>
    </div>
    <div className="backup-summary">
     <div><span>Retention policy</span><strong>{settings.retentionDays?settings.retentionDays+' days':'Automatic expiry off'}</strong></div>
     <div><span>Automatic snapshots</span><strong>{snap?.enabled?'Enabled':'Off'}</strong></div>
     <div><span>Last snapshot</span><strong>{snap?.last?date(snap.last):'None recorded'}</strong></div>
    </div>
    {snap?.error&&<p className="padded danger-text" role="alert">{snap.error}</p>}
   </section>
   <section className="panel"><div className="panel-header"><div><h2>Collector access tokens</h2><p>Ingestion-only tokens. Values are shown once and stored as hashes.</p></div><button className="button subtle" onClick={createToken}><KeyRound size={15}/>Create token</button></div>{settings.tokens?.length?<div className="table-wrap"><table><thead><tr><th>NAME</th><th>CREATED</th><th>LAST USED</th><th>STATUS</th><th/></tr></thead><tbody>{settings.tokens.map((t:Row)=><tr key={t.id}><td>{t.name}</td><td>{date(t.created_at)}</td><td>{t.last_used?date(t.last_used):'Never'}</td><td><Badge value={t.revoked?'revoked':'active'}/></td><td>{!t.revoked&&<button className="text-button danger-text" disabled={busy} onClick={()=>setRevoke(t)}>Revoke</button>}</td></tr>)}</tbody></table></div>:<p className="padded muted">No collector tokens created.</p>}<div className="panel-note"><Info size={14}/>Private hosted access also requires the platform service-access credential.</div></section>
  </>}
  <section className="panel"><div className="panel-header">
   <div><h2>Audit trail</h2><p>Recent workspace changes and analyst activity</p></div>
   <ShieldCheck size={18}/>
  </div>
  {log.integrity&&<div className="panel-note"><Info size={14}/>Integrity check · {log.integrity}</div>}
  <div className="audit-list">{audit.length?audit.map((a,i)=><div key={i}><span className="mono muted">{date(a.timestamp)}</span><span className="audit-action">{a.action}</span><p>{a.detail}</p></div>):<p className="padded muted">Workspace activity will appear here.</p>}</div></section>
  <div className="panel-note"><Database size={14}/>{settings.storage} · Workspace isolation · Private authentication</div>
  {revoke&&owner&&<Modal title="Revoke collector token?" onClose={()=>setRevoke(null)}>
    <p>Collectors using <strong>{revoke.name}</strong> will stop sending events with this token. Revocation is permanent.</p>
    <button className="button subtle full-width danger-text" disabled={busy} onClick={()=>void act(async()=>{
      await api('tokens/'+revoke.id,'DELETE');setRevoke(null);
    },'Token revoked')}>Revoke token</button>
  </Modal>}
 </>;
}

export function IntelligenceImport({close,busy,act,notify}:PanelActions&{close:()=>void}){
 const [text,setText]=useState(''),[note,setNote]=useState(''),[reviewed,setReviewed]=useState(false);
 const [reading,setReading]=useState(false),[error,setError]=useState('');
 const [source,setSource]=useState(''),[days,setDays]=useState(''),[refresh,setRefresh]=useState(false),[shrink,setShrink]=useState(false);
 const entries=text.split(/\r?\n/).filter(line=>line.trim()&&!line.trim().startsWith('#'));
 function change(next:string){setText(next);setError('');setReviewed(false);}
 async function load(input:()=>Promise<{text:string;note:string;source?:string}>){
  setReading(true);setError('');setReviewed(false);
  try{
   const data=await input();change(data.text);setNote(data.note);setSource(data.source||'');
  }catch(e){setError((e as Error).message);}
  finally{setReading(false);}
 }
 return <Modal title="Review and import indicators" onClose={close}>
  <form onSubmit={e=>{
   e.preventDefault();
   if(!reviewed||!entries.length||entries.length>1000||reading)return;
   void act(async()=>{
    const result=await api('intelligence/import','POST',{text,note:note.trim(),source:source.trim()||undefined,
     expires_days:days?Number(days):undefined,refresh,allow_shrink:refresh&&shrink});
    notify(refresh?result.refreshed+' refreshed · '+result.retired+' retired · '+result.other_source+' kept from other sources'
     :result.added+' added · '+result.duplicates+' duplicates skipped');close();
   });
  }}>
   <p className="import-help">Paste up to 1,000 indicators, one per line, or use CSV with type and value. Review each source before applying it to future live events.</p>
   <div className="feed-actions">
    <button type="button" className="button subtle" disabled={busy||reading||!!text.trim()} onClick={()=>void load(async()=>{
     const data=await api('intelligence/preview');return {text:data.text,note:data.note||'Feodo Tracker',source:data.source||'Feodo Tracker'};
    })}><Globe size={15}/>Preview Feodo Tracker</button>
    <label className="file-input"><Upload size={15}/>Choose file
     <input type="file" accept=".txt,.csv" disabled={busy||reading||!!text.trim()} onChange={e=>{
      const file=e.target.files?.[0];if(!file)return;
      e.target.value='';
      void load(async()=>{if(file.size>600000)throw new Error('Use a text file smaller than 600 KB.');
       return {text:await file.text(),note:file.name.slice(0,160)};
      });
     }}/>
    </label>
    {!!text&&<button type="button" className="text-button" onClick={()=>{change('');setNote('');}}>Clear</button>}
   </div>
   {reading&&<p role="status">Reading indicators…</p>}
   <label>Indicators · {entries.length.toLocaleString()} lines
    <textarea className="mono" rows={7} maxLength={600000} required disabled={reading||busy} placeholder="192.0.2.44" value={text} onChange={e=>change(e.target.value)}/>
   </label>
   <label>Source and context<input maxLength={200} value={note} onChange={e=>{setNote(e.target.value);setReviewed(false);}} disabled={reading||busy} placeholder="Reviewed team feed"/></label>
   <div className="two-fields">
    <label>Source name<input maxLength={120} value={source} onChange={e=>{setSource(e.target.value);setReviewed(false);}} disabled={reading||busy} placeholder="Team blocklist"/></label>
    <label>Expire after (days)<input type="number" min={1} max={365} step={1} value={days} onChange={e=>{setDays(e.target.value);setReviewed(false);}} disabled={reading||busy} placeholder="Never"/></label>
   </div>
   <label className="check-line"><input type="checkbox" checked={refresh} disabled={reading||busy||!source.trim()} onChange={e=>{setRefresh(e.target.checked);setShrink(false);setReviewed(false);}}/>Replace this source&apos;s previous list. Missing entries expire now. Other sources stay unchanged.</label>
   {refresh&&<label className="check-line"><input type="checkbox" checked={shrink} onChange={e=>{setShrink(e.target.checked);setReviewed(false);}}/>Allow a list that retires more than half of this source&apos;s active entries.</label>}
   {(error||entries.length>1000)&&<p role="alert" className="danger-text">{error||'Reduce the list to 1,000 entries.'}</p>}
   <label className="check-line"><input type="checkbox" required checked={reviewed} disabled={reading||!entries.length} onChange={e=>setReviewed(e.target.checked)}/>I reviewed this list and want to import it.</label>
   <button className="button primary full-width" disabled={busy||!entries.length||entries.length>1000||!reviewed||reading}>Import indicators</button>
  </form>
 </Modal>;
}
