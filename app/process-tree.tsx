'use client';
import {useState} from 'react';
import {GitBranch} from 'lucide-react';
import {date,type Row} from './widgets';
import {api,type Detail,type PanelActions} from './workspace';

type Props=PanelActions&{eventId:string;show:(next:Detail)=>void};

function Branch({node,open,busy}:{node:Row;open:(id:string)=>void;busy:boolean}){
 const flagged=Number(node.risk)>=55;
 const text=<>
  <strong>{node.name}</strong>
  {node.current&&<span className="label">THIS EVENT</span>}
  {flagged&&<span className="label tree-alert">RISK {node.risk}</span>}
  <small>{node.id?[date(node.timestamp),node.user].filter(Boolean).join(' · '):'Named as the parent. Its own start is not stored.'}</small>
  {node.command&&<code>{node.command}</code>}
 </>;
 return <li className={(node.current?'is-current':'')+(flagged?' is-flagged':'')}>
  {node.id&&!node.current?<button type="button" disabled={busy} onClick={()=>open(node.id)}>{text}</button>:<div aria-current={node.current?'true':undefined}>{text}</div>}
  {(node.children.length>0||node.hidden>0)&&<ul>
   {node.children.map((child:Row)=><Branch key={child.id} node={child} open={open} busy={busy}/>)}
   {node.hidden>0&&<li className="tree-more">{node.hidden} more started by {node.name}</li>}
  </ul>}
 </li>;
}

/** Which program started this one, and what it started. Loaded on request. */
export function ProcessTree({eventId,act,busy,show}:Props){
 const [tree,setTree]=useState<Row|null>(null);
 function open(id:string){void act(async()=>show({kind:'event',data:await api('events/'+id)}));}
 return <section className="process-tree" aria-labelledby="process-tree-title">
  <div className="button-line"><h3 id="process-tree-title">Process tree</h3>
   <button type="button" className="button subtle" disabled={busy} aria-expanded={!!tree}
    onClick={()=>void act(async()=>setTree(await api('tree/'+eventId)))}><GitBranch size={15}/>{tree?'Refresh tree':'Show process tree'}</button></div>
  {tree&&(tree.root?<>
    <ul className="tree-list"><Branch node={tree.root} open={open} busy={busy}/></ul>
    <p className="panel-note">Read from top to bottom: each program was started by the one above it. Built from recorded starts on {tree.host} within {tree.limits.hours} hours, in this {tree.sample?'sample':'live'} scope only.
     {tree.truncated?' This computer started more programs than were searched, so some may be missing.':''} Programs that were not logged cannot appear.</p>
   </>:<p className="panel-note">This record does not name the program that started the command. Windows event 4688, Sysmon event 1 and ECS process events include it.</p>)}
 </section>;
}
