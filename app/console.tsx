'use client';
import {useState,useEffect,useCallback,useRef} from 'react';
import {FeedSchedule, IndicatorWatchlist} from './indicators';
import {jumpTo,pushEntry} from './drawer-history';
import {ShieldCheck,LayoutDashboard,Activity,TriangleAlert,FolderOpen,Network,Globe,FileText,Settings,ChevronRight,Plus,ArrowUpRight,Download,X,RefreshCw,Search,Server,Copy,KeyRound,BookOpen,LogOut,Menu,Database,Shield,FlaskConical,Info,Link2,GraduationCap,Waypoints,Gauge,ListFilter} from 'lucide-react';
import {Badge,Empty,AlertTable,MiniSpark,Modal,ImportForm,Coverage,Documentation,download,date,type Row} from './widgets';
import {FlowReport} from './flow-report';
import {ActivityChart,SeverityChart,ScopeBar,QueueFilters,Pagination} from './analytics';
import {api,request,parameters,emptyQueue,useLiveUpdates,type Scope,type QueueState,type Detail,type Kind,type Filters,type Role} from './workspace';
import {EvidenceDrawer} from './evidence-drawer';
import {Practice} from './practice';
import {WhatRan} from './what-ran';
import {RuleWorkshop} from './rules';
import {Stories} from './stories';
import {Entities} from './entities';
import {draftFrom,type Draft} from '../lib/custom-rules';
import {IntelligenceImport, Operations} from './operations';
import './dashboard.css';

type Page='Overview'|'Event explorer'|'Alert queue'|'Incident stories'|'Investigations'|'People & computers'|'Rule workshop'|'ATT&CK coverage'|'Threat intelligence'|'Reports & evaluation'|'Practice cases'|'Settings'|'Documentation';
const navigation=[{title:'WORKSPACE',items:[{name:'Overview',icon:LayoutDashboard},{name:'Event explorer',icon:Activity},{name:'Alert queue',icon:TriangleAlert},{name:'Incident stories',icon:Waypoints},{name:'Investigations',icon:FolderOpen},{name:'People & computers',icon:Gauge}]},{title:'INTELLIGENCE',items:[{name:'Rule workshop',icon:ListFilter},{name:'ATT&CK coverage',icon:Network},{name:'Threat intelligence',icon:Globe},{name:'Reports & evaluation',icon:FileText}]},{title:'LEARN',items:[{name:'Practice cases',icon:GraduationCap}]}];
 const descriptions:Record<Page,string>={'Overview':'Your security posture, in focus.','Event explorer':'Ask a question in plain words and see exactly what ran.','Alert queue':'Prioritize the signals that need your attention.','Investigations':'Turn evidence into a clear course of action.','Incident stories':'Read how an incident began, what followed and what it touched.','People & computers':'See who and what collects the most warnings.','Rule workshop':'Write a rule, test it on past events, then turn it on.','ATT&CK coverage':'Know what you can see. Find what you cannot.','Threat intelligence':'Bring trusted context to your detections.','Reports & evaluation':'Measure what works. Document what matters.','Practice cases':'Respond to a live attack, or investigate a made-up incident at your own pace.','Settings':'Manage your workspace and data connections.','Documentation':'A practical guide to your security workspace.'};

export default function Console({user}:{user:{name:string;email:string}}){
 const [page,setPage]=useState<Page>('Overview'),[scope,setScope]=useState<Scope>('all');
 const [eventPage,setEventPage]=useState(1),[search,setSearch]=useState(''),[query,setQuery]=useState('');
 const [filters,setFilters]=useState<Filters>({}),[queue,setQueue]=useState<QueueState>(emptyQueue);
 const [overviewData,setOverview]=useState<Row|null>(null),[settings,setSettings]=useState<Row|null>(null);
 const [result,setResult]=useState<{path:string;data:Row}|null>(null);
 const [loading,setLoading]=useState(true),[busy,setBusy]=useState(false);
 const [error,setError]=useState(''),[toast,setToast]=useState(''),[newToken,setNewToken]=useState('');
 const [drawer,setDrawer]=useState<Detail[]>([]),[modal,setModal]=useState<string|null>(null),[sidebar,setSidebar]=useState(false);
 // Opening a page again starts it fresh, optionally with a prepared rule or story.
 const [visit,setVisit]=useState(0),[draft,setDraft]=useState<Draft|null>(null),[story,setStory]=useState<Row|null>(null);
 const contentRef=useRef<HTMLElement>(null), pending=useRef<AbortController|null>(null);
 const scoped=['Overview','Alert queue','Incident stories','Investigations','People & computers','Rule workshop','Event explorer','ATT&CK coverage','Reports & evaluation'].includes(page);
 const role:Role=settings?.user?.role??'viewer', isOwner=role==='owner', canEdit=role==='analyst'||isOwner;
 const overview=overviewData?.scope===scope?overviewData.data:null;
 const scopeQuery=parameters({scope});
 const path=page==='Event explorer'?'events?'+parameters({...filters,scope,q:query,page:eventPage})
   :page==='Alert queue'?'alerts?'+parameters({...queue,scope,limit:25})
   :page==='Investigations'?'cases?'+parameters({...queue,scope,limit:12})
   :page==='ATT&CK coverage'?'coverage?'+scopeQuery
   :page==='Incident stories'?'incidents?'+scopeQuery
   :page==='People & computers'?'entities?'+scopeQuery
   :page==='Rule workshop'?'rules'
   :page==='Settings'?'audit':page==='Reports & evaluation'?'benchmarks':page==='Threat intelligence'?'intelligence':'';
 const data=result?.path===path?result.data:null;
 const total=Number(data?.total??0), events:Row[]=data?.events??[], alerts:Row[]=data?.alerts??[], cases:Row[]=data?.cases??[];
 const indicators:Row[]=data?.indicators??[], benchmarks:Row[]=data?.benchmarks??[];
 const selected=drawer.at(-1)?.data, kind=drawer.at(-1)?.kind;
 const notify=(message:string)=>setToast(message);
  useEffect(()=>{if(toast){const timer=setTimeout(()=>setToast(''),7000);return()=>clearTimeout(timer);}},[toast]);
 const refresh=useCallback(async()=>{
   pending.current?.abort();
   const controller=new AbortController();
   pending.current=controller;
   const get=(route:string)=>api(route,'GET',undefined,controller.signal);
   setLoading(true);
   try{
     const [stats,config,list]=await Promise.all([get('overview?'+scopeQuery),get('settings'),path?get(path):null]);
     if(controller.signal.aborted)return;
     setError('');setOverview({scope,data:stats});setSettings(config);
     if(list) {
       setResult({path,data:list});
       const pages=Math.max(1,Math.ceil(list.total/(list.limit||50)));
       if(list.page>pages){
         if(path.startsWith('events?'))setEventPage(pages);
         else if(path.startsWith('alerts?')||path.startsWith('cases?'))setQueue(current=>({...current,page:pages}));
       }
     }
   }catch(e){if(!controller.signal.aborted)setError((e as Error).message);}
   finally{if(!controller.signal.aborted)setLoading(false);}
 },[scope,scopeQuery,path]);
 useEffect(()=>()=>pending.current?.abort(),[]);
 const connected=useLiveUpdates(refresh);
 const latestRefresh=useRef(refresh);
 useEffect(()=>{latestRefresh.current=refresh;},[refresh]);
 useEffect(()=>{
   if(!sidebar)return;
   function close(e:KeyboardEvent){if(e.key==='Escape')setSidebar(false);}
   document.addEventListener('keydown',close);
   return()=>document.removeEventListener('keydown',close);
 },[sidebar]);
 function go(name:string){
   setPage(name as Page);setDrawer([]);setSidebar(false);setError('');
   setVisit(n=>n+1);setDraft(null);setStory(null);
   setQueue(emptyQueue);setEventPage(1);setFilters({});setQuery('');setSearch('');
   contentRef.current?.scrollTo(0,0);
 }
 function select(kind:Kind,data:Row){setDrawer([{kind,data}]);}
 const open=(kind:Kind,id:string)=>void act(async()=>select(kind,await api(kind+'s/'+id)));
 function explore(next:Filters,target?:Scope){go('Event explorer');setFilters(next);if(target)setScope(target);}
 function openAlerts(next:Partial<QueueState>){go('Alert queue');setQueue({...emptyQueue,...next});}
 function switchScope(next:Scope){setScope(next);setEventPage(1);setQueue(current=>({...current,page:1}));}
 async function act(fn:()=>Promise<unknown>,message?:string){
   if (busy)return;
   setBusy(true);
   try{await fn();if(message)notify(message);await latestRefresh.current();}
   catch(e){notify((e as Error).message);}
   finally{setBusy(false);}
 }
 async function loadSamples(){
   const r=await api('samples','POST',{});
   switchScope('sample');go('Overview');
   notify(r.ingested+' sample events stored · '+r.alerts+' alerts · '+r.duplicates+' duplicates skipped');
 }
 async function report(){
   const r=await request('report?'+scopeQuery);
   if(!r.ok||!r.headers.get('content-type')?.includes('text/markdown'))throw new Error('Report download failed.');
   download('alertlantern-'+scope+'-report.md',await r.text(),'text/markdown');
 }
 const panelActions={role,busy,act,notify};
 const scopeLabel=scope==='all'?'all data':scope==='live'?'live events':'sample events';
  return <div className="app-shell">{sidebar&&<button className="side-mask" aria-label="Close navigation" onClick={()=>setSidebar(false)}/>}<aside className={`sidebar ${sidebar?'mobile-open':''}`}><button className="brand" onClick={()=>go('Overview')}><ShieldCheck size={30}/><div>Alert<span>Lantern</span><small>SECURITY OPERATIONS</small></div><b>2.2</b></button><div className="workspace-switch"><div className="workspace-avatar">S</div><div><strong>Security workspace</strong><small>Private environment</small></div><ShieldCheck size={15}/></div><nav>{navigation.map(group=><div className="nav-group" key={group.title}><div className="nav-label">{group.title}</div>{group.items.map(({name,icon:Icon})=><button className={`nav-item ${page===name?'active':''}`} key={name} aria-current={page===name?'page':undefined} onClick={()=>go(name)}><Icon size={18}/><span>{name}</span>{name==='Alert queue'&&Number(overview?.open.total)>0?<b className="nav-count">{overview?.open.total}</b>:null}</button>)}</div>)}</nav><div className="sidebar-bottom"><div className="engine-card"><div><span className="status-dot"/> DETECTION PIPELINE</div><strong>Evidence comes first.</strong><p>{settings?.engines?.filter((e:Row)=>e.status==='active').length??'–'} active engines<br/>{settings?.ai?.local?'Local model configured':settings?.ai?.hosted?'Hosted model configured':'Evidence review available'}</p><button onClick={()=>go('Settings')}>View engine status <ArrowUpRight size={14}/></button></div><button className={`nav-item ${page==='Documentation'?'active':''}`} onClick={()=>go('Documentation')}><BookOpen size={18}/>Documentation<ArrowUpRight size={14}/></button><button className={`nav-item ${page==='Settings'?'active':''}`} onClick={()=>go('Settings')}><Settings size={18}/>Settings</button><div className="user-profile"><div className="avatar">{user.name.charAt(0).toUpperCase()}</div><div><strong>{user.name.split('@')[0]}</strong><small>Workspace {role}</small></div><a href="/signout-with-chatgpt?return_to=%2F" target="_top" aria-label="Sign out"><LogOut size={16}/></a></div></div></aside><div className="app-body"><header className="topbar"><div className="breadcrumb"><button className="icon-button mobile-menu" aria-label="Toggle navigation" aria-expanded={sidebar} onClick={()=>setSidebar(!sidebar)}><Menu size={20}/></button><span>Workspace</span><ChevronRight size={13}/><strong>{page}</strong></div><div className="topbar-right"><span className="private-label"><ShieldCheck size={13}/> Private workspace</span><span className="avatar small">{user.name.charAt(0).toUpperCase()}</span></div></header><main ref={contentRef} className="main-content" aria-busy={loading}><div className="page-heading"><div><div className="eyebrow">ALERTLANTERN / COMMAND CENTER</div><h1>{page==='Overview'?'Security overview':page}</h1><p>{descriptions[page]}</p></div><div className="heading-actions"><button className="button subtle" aria-label="Refresh workspace" disabled={loading} onClick={()=>void refresh()}><RefreshCw size={15}/><span>Refresh</span></button>{canEdit&&<button className="button primary" onClick={()=>setModal('import')}><Plus size={16}/>Ingest events</button>}</div></div>{error&&<div className="notice error" role="alert"><TriangleAlert size={18}/><span>{error}</span><button onClick={()=>void refresh()}>Retry</button></div>}
 {scoped&&<ScopeBar scope={scope} connected={connected} onChange={switchScope}/>}
 {scoped&&Number(overview?.totals.samples)>0&&scope!=='live'&&
  <div className="sample-banner"><FlaskConical size={15}/>
    <span>{scope==='sample'?'Showing only labeled sample data.':'Sample data is included in this view.'}</span>
    {isOwner&&<button disabled={busy} onClick={()=>setModal('samples')}>Remove samples <X size={13}/></button>}
  </div>}
 {(loading&&!data&&path||loading&&!overview)&&<p className="padded muted" role="status">Loading workspace…</p>}
  {page==='Overview'&&overview&&<><div className="metrics-grid">{[{title:'Total events',value:overview.totals.events,icon:Activity,foot:'Inspect stored events',color:'cyan'},{title:'Active alerts',value:overview.open.total,icon:TriangleAlert,foot:'Open and investigating',color:'orange'},{title:'Critical alerts',value:overview.open.critical,icon:Shield,foot:'Unresolved critical findings',color:'red'},{title:'Observed hosts',value:overview.totals.hosts,icon:Server,foot:'Hosts in stored events',color:'purple'}].map(({title,value,icon:Icon,foot,color})=><button className="metric-card" key={title} onClick={()=>title.includes('alerts')?openAlerts({status:'active',severity:color==='red'?'critical':''}):explore({})}><div className="metric-top"><span>{title}</span><div className={`metric-icon ${color}`}><Icon size={17}/></div></div><div className="metric-value">{Number(value||0).toLocaleString()}</div><div className="metric-foot"><i className={`mini-dot ${color}`}/>{foot}</div>{color==='cyan'&&<MiniSpark color={color} data={overview.timeline.map((t:Row)=>t.count)}/>}</button>)}</div><div className="dashboard-middle"><section className="panel"><ActivityChart timeline={overview.timeline} explore={explore}/></section><section className="panel posture-panel"><div className="panel-header"><div><h2>Alert distribution</h2><p>All stored alert severities</p></div><ShieldCheck size={17} className="muted"/></div><SeverityChart severity={overview.severity} open={severity=>openAlerts({severity})}/></section></div><div className="dashboard-bottom"><section className="panel"><div className="panel-header"><div><h2>Recent alerts </h2><p>Investigate the latest detection signals</p></div><button className="text-button" onClick={()=>go('Alert queue')}>View all alerts <ArrowUpRight size={14}/></button></div>{overview.latest.length?<AlertTable alerts={overview.latest} onSelect={a=>select('alert',a)}/>:<Empty icon={ShieldCheck} title="Your alert queue is clear" description={scope==='live'?'No live alerts in this view.': 'Alerts appear when events meet a detection threshold.'} action={isOwner&&scope!=='live'&&<button className="button subtle" disabled={busy} onClick={()=>void act(loadSamples)}><FlaskConical size={15}/>Load sample dataset</button>}/>}</section><section className="panel sources-panel"><div className="panel-header"><div><h2>Data sources</h2><p>Where your telemetry comes from</p></div><Database size={17} className="muted"/></div>{overview.sources.length?<div className="source-list">{overview.sources.map((s:Row,i:number)=><button className="source-row" key={s.source} onClick={()=>explore({source:s.source})}><div className={`source-icon source-${i%4}`}><Server size={17}/></div><div className="source-info"><strong>{s.source}</strong><div className="progress-track"><i style={{width:`${s.count/overview.totals.events*100}%`}}/></div></div><span>{s.count}</span><ChevronRight size={13}/></button>)}</div>:<div className="sources-empty"><Database size={30}/><p>No sources connected</p>{canEdit&&scope!=='sample'&&<button className="text-button" onClick={()=>setModal('import')}>Connect your first source <ArrowUpRight size={14}/></button>}</div>}<div className="source-footer"><span className="status-dot"/>JSON · CSV · Collector API</div></section></div><div className="workspace-footer"><span><ShieldCheck size={13}/>Evidence-led detection. Human-reviewed response.</span><span>AlertLantern 2.2 / Private workspace</span></div></>}

{page==='Event explorer'&&<>
 <form className="search-bar" onSubmit={e=>{e.preventDefault();setQuery(search.trim());setEventPage(1);}}>
   <Search size={18}/><input aria-label="Search events" placeholder="Ask in plain words, such as: failed logins on WIN-HR-05 in the last 2 days" maxLength={300} value={search} onChange={e=>setSearch(e.target.value)}/>
   <button className="button primary">Search events</button>
 </form>
 <div className="filter-chips"><span>Quick filters</span>
   {['high windows events','linux','authentication','last hour'].map(q=><button key={q} aria-pressed={query===q} onClick={()=>{setSearch(q);setQuery(q);setEventPage(1);}}>{q}</button>)}
   {(search||query||Object.keys(filters).length>0)&&<button onClick={()=>explore({})}>Reset <X size={12}/></button>}
 </div>
 <div className="filter-chips"><span>Questions</span>
   {['failed logins followed by a success on the same computer','at least 3 failed logins from the same address','commands started by Word','failed Microsoft 365 sign-ins'].map(q=><button key={q} aria-pressed={query===q} onClick={()=>{setSearch(q);setQuery(q);setEventPage(1);}}>{q}</button>)}
 </div>
 <div className="event-filters">
  <label>Source<select value={filters.source||''} onChange={e=>{setFilters({...filters,source:e.target.value});setEventPage(1);}}>
   <option value="">All sources</option>
   {Array.from(new Set<string>([...(filters.source?[filters.source]:[]),...(overview?.sources||[]).map((item:Row)=>item.source)])).map(source=><option key={source}>{source}</option>)}
  </select></label>
  <label>Severity<select value={filters.severity||''} onChange={e=>{setFilters({...filters,severity:e.target.value});setEventPage(1);}}>
    <option value="">All severities</option>
    {['critical','high','medium','low','info'].map(severity=><option key={severity} value={severity}>{severity[0].toUpperCase()+severity.slice(1)}</option>)}
  </select></label>
  <div className="filter-chips">
   {Object.entries(filters).map(([key,value])=>['source','severity','to'].includes(key)?null:
     <button key={key} onClick={()=>{const remaining={...filters};delete remaining[key];if(key==='from')delete remaining.to;setFilters(remaining);setEventPage(1);}}>
      {key==='from'?date(value)+' – '+date(filters.to):key+' · '+value}<X size={12}/></button>)}
  </div>
 </div>
 {data?.ran&&<WhatRan ran={data.ran}/>}
 {data&&<section className="panel"><div className="panel-header"><div>
   <h2>Security events <span className="count-tag">{total}</span></h2>
   <p>Normalized and redacted · {scopeLabel}</p></div>
   <button className="button subtle" disabled={!events.length} onClick={()=>download('alertlantern-events.json',JSON.stringify(events,null,2))}><Download size={14}/>Export page</button></div>
   {events.length?<div className="table-wrap"><table><thead><tr><th>TIME</th><th>EVENT</th><th>HOST / USER</th><th>SOURCE</th><th>RISK</th></tr></thead><tbody>{events.map(e=><tr key={e.id} tabIndex={0} onClick={()=>{select('event',e);}} onKeyDown={k=>{if(k.key==='Enter'){select('event',e);}}}><td className="mono nowrap">{date(e.timestamp)}</td><td><strong className="event-message">{e.message}</strong><small className="subtext">{e.action} · {e.outcome}{e.sample?' · SAMPLE':''}</small></td><td><span className="mono">{e.host}</span><small className="subtext">{e.user}</small></td><td><span className="source-pill">{e.source}</span></td><td><Badge value={e.severity}/></td></tr>)}</tbody></table></div>:<Empty icon={Search} title={query?'No matching events':'No security events yet'} description="Import telemetry or adjust your search filters."/>}
   <Pagination page={eventPage} limit={data.limit||50} total={total} change={setEventPage}/>
 </section>}
</>}

{page==='Alert queue'&&<>
 <QueueFilters filters={queue} change={setQueue} key={queue.q}/>
 {data&&<section className="panel"><div className="panel-header"><div><h2>Detection queue <span className="count-tag">{total}</span></h2>
  <p>Risk scores rank evidence by priority.</p></div></div>
  {alerts.length?<AlertTable alerts={alerts} onSelect={a=>select('alert',a)}/>:<Empty icon={ShieldCheck} title="No alerts in this view" description="Try another filter or select a different data source."/>}
  <Pagination page={queue.page} limit={data.limit} total={total} change={page=>setQueue({...queue,page})}/>
 </section>}
</>}

{page==='Investigations'&&<>
 <QueueFilters cases filters={queue} change={setQueue} key={queue.q}/>
 <div className="section-toolbar"><span>{total} investigations</span>
   {canEdit&&<button className="button subtle" onClick={()=>setModal('case')}><Plus size={15}/>New investigation</button>}
 </div>
 {data&&(cases.length?<div className="case-grid">{cases.map(c=>{
   const tasks:Row[]=c.tasks||[];
   return <button className="panel case-card" key={c.id} onClick={()=>void act(async()=>select('case',await api('cases/'+c.id)))}>
    <div className="case-top"><span className="mono muted">CASE-{c.id.slice(0,8).toUpperCase()}{c.sample?' · SAMPLE':''}</span><Badge value={c.severity}/></div>
    <h2>{c.title}</h2><p>{c.description||'No description added.'}</p>
    <div className="case-bottom"><Badge value={c.status}/><span><Link2 size={13}/>{c.alert_count} alerts</span>
     {!!tasks.length&&<span>{tasks.filter(t=>t.done).length}/{tasks.length} tasks</span>}
     <span>{date(c.updated_at)}</span></div></button>;
 })}</div>:<section className="panel"><Empty icon={FolderOpen} title="No investigations in this view" description="Check your filters or open a case from an alert."/></section>)}
 {data&&<Pagination page={queue.page} limit={data.limit} total={total} change={page=>setQueue({...queue,page})}/>}
</>}

{page==='Incident stories'&&data&&<Stories key={visit} {...panelActions} data={data} open={open} start={story} clear={()=>setStory(null)}/>}
{page==='People & computers'&&data&&<Entities data={data} busy={busy} open={open} explore={explore}/>}
{page==='Rule workshop'&&data&&settings&&<RuleWorkshop key={visit} {...panelActions} data={data} scope={scope} open={open} start={draft} clear={()=>setDraft(null)}/>}

{page==='ATT&CK coverage'&&data&&<Coverage data={data}/>}

 {page==='Threat intelligence'&&data&&<><div className="info-banner"><Globe size={22}/><div><strong>Indicator matching</strong><p>Active indicators apply to new live events. Existing events and samples stay unchanged.</p></div></div>{data.feed&&<FeedSchedule feed={data.feed} isOwner={isOwner} busy={busy} change={enabled=>void act(()=>api('intelligence/schedule','POST',{enabled}),enabled?'Daily updates turned on':'Daily updates turned off')}/>}<IndicatorWatchlist indicators={indicators} isOwner={isOwner} busy={busy} add={()=>setModal('indicator')} importList={()=>setModal('feed')} remove={i=>void act(()=>api(`intelligence/${i.id}`,'DELETE'),'Indicator removed')}/></>}
 {page==='Reports & evaluation'&&data&&<><div className="two-columns"><section className="panel report-card"><div className="report-icon"><FileText size={28}/></div><h2>Security operations report</h2><p>Export {scope==='sample'?'sample':scope==='live'?'live':'workspace'} alerts and case summaries as Markdown.</p><button className="button primary" onClick={()=>void act(report)}><Download size={16}/>Download report</button></section><section className="panel report-card"><div className="report-icon orange"><FlaskConical size={28}/></div><h2>Functional detection check</h2><p>{canEdit?'Run 12 labeled examples to test known detection behavior.':'An analyst can run the functional test. Saved results are shown below.'}</p><button className="button subtle" disabled={busy||!canEdit} onClick={()=>void act(()=>api('benchmarks','POST',{}),'Functional check saved')}><FlaskConical size={16}/>Run functional check</button></section></div><div className="notice"><Info size={18}/><span><strong>Targets are not results.</strong> The 95% precision and recall goals require independent, representative testing.</span></div><section className="panel"><div className="panel-header"><div><h2>Evaluation history</h2><p>Saved engine checks with transparent dataset labels</p></div></div>{benchmarks.length?benchmarks.map(b=><div className="benchmark-row" key={b.id}><div><strong>{b.dataset}</strong><small className="subtext">{date(b.timestamp)} · {b.result.total} cases · {b.result.mitre?.annotated?'MITRE F1 '+(b.result.mitre.f1?.toFixed(3)??'—'):'Functional check'}</small></div><div className="benchmark-metrics">{['tp','fp','fn','f1'].map(k=><span key={k}>{k.toUpperCase()}<b>{k==='f1'?(b.result.f1Defined===false?'—':b.result[k].toFixed(3)):b.result[k]}</b></span>)}<button className="icon-button" aria-label="Download evaluation" onClick={()=>download('alertlantern-evaluation.json',JSON.stringify(b.result,null,2))}><Download size={16}/></button></div></div>):<Empty icon={FlaskConical} title="No evaluation runs yet" description="Run the functional check or evaluate a labeled dataset through the API."/>}</section><FlowReport/><section className="panel target-panel"><h2>Independent benchmark acceptance targets</h2><div className="target-grid">{[['Precision','≥95%'],['Recall','≥95%'],['MITRE F1','≥0.90'],['False positives','≤5 / 10k benign'],['Routine p95','<2 seconds'],['Complex AI p95','<15 seconds']].map(([k,v])=><div key={k}><span>{k}</span><strong>{v}</strong><small>Target · not verified</small></div>)}</div></section></>}
 {page==='Settings'&&settings&&data&&<Operations {...panelActions} settings={settings} log={data} createToken={()=>{setNewToken('');setModal('token');}}/>}
  {page==='Practice cases'&&<Practice {...panelActions}/>}
  {page==='Documentation'&&<Documentation/>}
  </main></div>{toast&&<div className="toast" role="status"><Info size={18}/><span>{toast}</span><button className="icon-button" aria-label="Dismiss notification" onClick={()=>setToast('')}><X size={15}/></button></div>}
 {selected&&kind&&<EvidenceDrawer key={selected.id} {...panelActions} detail={{kind,data:selected}} modalOpen={!!modal}
  settings={settings} explore={explore} close={()=>setDrawer([])}
  back={drawer.length>1?()=>setDrawer(s=>s.slice(0,-1)):undefined}
  trail={drawer} jump={i=>setDrawer(s=>jumpTo(s,i))}
  createCase={()=>setModal('case')}
  makeRule={canEdit?event=>{go('Rule workshop');setDraft(draftFrom(event as Parameters<typeof draftFrom>[0]));}:undefined}
  openStory={alert=>void act(async()=>{const found=await api('incidents/'+alert.id);go('Incident stories');setStory(found);})}
  show={next=>setDrawer(s=>pushEntry(s,next))}
  update={data=>setDrawer(items=>items.map(item=>item.data.id===data.id?{...item,data}:item))}/>}
 {modal==='feed'&&isOwner&&<IntelligenceImport {...panelActions} close={()=>setModal(null)}/>}
 {modal==='samples'&&isOwner&&<Modal title="Remove sample data?" onClose={()=>setModal(null)}>
   <p>Remove labeled sample events and their alerts from this workspace. Investigation notes and live events will remain.</p>
   <button className="button subtle full-width danger-text" disabled={busy} onClick={()=>void act(async()=>{await api('samples','DELETE');setModal(null);switchScope('live');},'Samples removed')}>Remove sample events and alerts</button>
 </Modal>}
  {modal&&modal!=='feed'&&modal!=='samples'&&<Modal title={modal==='import'?'Bring your telemetry in':modal==='case'?'Create an investigation':modal==='indicator'?'Add threat indicator':'Create collector token'} onClose={()=>{setNewToken('');setModal(null);}}>{modal==='import'?<ImportForm busy={busy} onSubmit={input=>void act(async()=>{const r=await api('ingest','POST',input);notify(`${r.ingested} events stored · ${r.alerts} alerts generated`);setModal(null);switchScope('live');go('Event explorer');})} onSample={isOwner?()=>void act(async()=>{await loadSamples();setModal(null);}):undefined}/>:modal==='case'?<form onSubmit={e=>{e.preventDefault();const f=new FormData(e.currentTarget);void act(async()=>{const sample=kind==='alert'?!!selected?.sample:f.get('sample')==='yes';const created=await api('cases','POST',{title:f.get('title'),description:f.get('description'),severity:f.get('severity'),sample,alert_id:kind==='alert'?selected?.id:undefined});setModal(null);if(scope!=='all')switchScope(sample?'sample':'live');go('Investigations');select('case',await api('cases/'+created.id));},'Investigation created');}}><label>Investigation title<input name="title" required maxLength={200} defaultValue={kind==='alert'?selected?.title:''}/></label><label>Severity<select name="severity" defaultValue={selected?.severity||'medium'}>{['critical','high','medium','low'].map(s=><option key={s}>{s}</option>)}</select></label>{kind!=='alert'&&<label>Evidence scope<select name="sample" defaultValue={scope==='sample'?'yes':'no'}><option value="no">Live data</option><option value="yes">Sample data</option></select></label>}<label>Context<textarea name="description" rows={4} maxLength={8000}/></label><button className="button primary full-width" disabled={busy}>Create investigation</button></form>:modal==='indicator'?<form onSubmit={e=>{e.preventDefault();const data=Object.fromEntries(new FormData(e.currentTarget));void act(async()=>{await api('intelligence','POST',data);setModal(null);},'Indicator added');}}><label>Type<select name="type"><option value="ip">IP address</option><option value="domain">Domain</option><option value="hash">File hash</option></select></label><label>Value<input name="value" required maxLength={253} placeholder="e.g. 192.0.2.44"/></label><label>Source and context<textarea name="note" rows={3} maxLength={1000}/></label><button className="button primary full-width" disabled={busy}>Add indicator</button></form>:newToken?<div><div className="notice"><KeyRound size={18}/><span>Copy now. This token will not be shown again.</span></div><pre className="code-block token-value">{newToken}</pre><button className="button primary full-width" onClick={()=>void navigator.clipboard.writeText(newToken).then(()=>notify('Token copied')).catch(()=>notify('Select and copy the displayed token.'))}><Copy size={15}/>Copy token</button><p className="muted small-text">Store securely in your collector environment. Private hosted access also needs the platform service-access credential.</p></div>:<form onSubmit={e=>{e.preventDefault();const name=new FormData(e.currentTarget).get('name');void act(async()=>setNewToken((await api('tokens','POST',{name})).token));}}><label>Collector name<input name="name" required maxLength={80} placeholder="e.g. Windows workstation"/></label><button className="button primary full-width" disabled={busy}>Generate token</button></form>}</Modal>}
 </div>;
}
