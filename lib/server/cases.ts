import { redactString } from '../engine';
import { MAX_ALERTS } from '../story';
import { APIError, id, json, now, requireValue, row, rows, sql, write, decode, type Session, type Row } from './core';
import { alertById, asCase, caseCols, joins } from './queries';

async function getCase(owner:string,caseId:string){
  const c=await row('SELECT '+caseCols+' FROM cases c WHERE c.id=? AND c.owner=?',caseId,owner);
  if(!c)throw new APIError(404,'Case not found.');
  return asCase(c);
}
export async function caseDetail(owner:string,caseId:string){
  const c=await getCase(owner,caseId);
  const linked=await rows('SELECT a.*,e.host,e.user,e.src_ip,e.dst_ip,e.source,e.sample,e.timestamp AS event_timestamp FROM '+joins+' WHERE a.case_id=? AND a.owner=? ORDER BY e.timestamp,a.id',caseId,owner);
  return json({...c,linked:linked.map(r=>decode(r,['techniques','evidence']))});
}
function link(owner:string,caseId:string,alertId:string){
  return sql("UPDATE alerts SET case_id=?,status='investigating' WHERE id=? AND owner=? AND case_id IS NULL",caseId,alertId,owner);
}
// In a D1 batch, changes() observes the immediately preceding statement.
// A competing write must roll back the whole operation, including the audit record.
export const assertChanged=()=>sql("SELECT CASE WHEN changes()=1 THEN 1 ELSE json('concurrent change') END AS updated");
export async function atomic(s:Session,action:string,detail:string,statements:D1PreparedStatement[],conflict='Record changed while saving. Refresh and retry.'){
  try{await write(s,action,detail,statements);}
  catch(e){
    if(String(e).includes('malformed JSON'))throw new APIError(409,conflict);
    throw e;
  }
}
export async function createCase(s:Session,b:Row){
  const title=redactString(requireValue(b.title)),caseId=id(),stamp=now();
  const severity=['critical','high','medium','low'].includes(b.severity)?b.severity:'medium';
  // An incident story links several alerts at once, all or none.
  const wanted=b.alert_ids===undefined?(b.alert_id?[b.alert_id]:[]):b.alert_ids;
  if(!Array.isArray(wanted)||wanted.length>MAX_ALERTS||(b.alert_ids!==undefined&&!wanted.length))throw new APIError(400,'Link between 1 and '+MAX_ALERTS+' alerts.');
  const linked:Row[]=[];
  for(const key of new Set(wanted.map(k=>requireValue(k))))linked.push(await alertById(s.owner,key));
  if(linked.some(a=>a.case_id))throw new APIError(409,linked.length>1?'One of these alerts already belongs to a case. Refresh and retry.':'This alert already belongs to a case.');
  if(new Set(linked.map(a=>a.sample)).size>1)throw new APIError(409,'Keep sample and live investigations separate.');
  const sample=linked.length?Number(linked[0].sample):Number(b.sample===true||b.sample===1);
  const insert=sql('INSERT INTO cases (id,owner,title,status,severity,description,notes,created_at,updated_at,sample) VALUES (?,?,?,?,?,?,?,?,?,?)',
    caseId,s.owner,title,'open',severity,redactString(String(b.description||'').slice(0,8000)),'[]',stamp,stamp,sample);
  await atomic(s,'case.created',caseId,[insert,...linked.flatMap(a=>[link(s.owner,caseId,a.id),assertChanged()])]);
  return json({id:caseId},201);
}

export async function updateCase(s:Session,caseId:string,b:Row){
  const c=await getCase(s.owner,caseId);
  const statements:D1PreparedStatement[]=[];
  const edits:string[]=[];
  if(b.alert_id!==undefined){
    const a=await alertById(s.owner,requireValue(b.alert_id));
    if(a.case_id)throw new APIError(409,'This alert already belongs to a case.');
    if(a.sample!==c.sample)throw new APIError(409,'Keep sample and live investigations separate.');
    statements.push(link(s.owner,caseId,a.id),assertChanged());
    edits.push('alert linked '+a.id);
  }
  if(b.note!==undefined){
    if(c.notes.length>=100||JSON.stringify(c.notes).length>250000)throw new APIError(409,'Export this investigation and start a follow-up for additional notes.');
    c.notes.push({id:id(),timestamp:now(),text:redactString(requireValue(b.note,8000))});
    edits.push('note added');
  }
  if(b.task!==undefined){
    if(c.tasks.length>=100)throw new APIError(400,'A case holds up to 100 tasks.');
    c.tasks.push({id:id(),title:redactString(requireValue(b.task)),done:false});
    edits.push('task added');
  }
  if(b.task_id!==undefined){
    const task=c.tasks.find((t:Row)=>t.id===b.task_id);
    if(!task)throw new APIError(404,'Task not found.');
    if(typeof b.done!=='boolean')throw new APIError(400,'Choose true or false for done.');
    task.done=b.done;
    edits.push(b.done?'task complete':'task reopened');
  }
  if(b.status!==undefined){
    if(!['open','investigating','contained','closed'].includes(b.status))throw new APIError(400,'Invalid case status.');
    c.status=b.status;
    edits.push(b.status);
  }
  if(!edits.length)throw new APIError(400,'Select a change to save.');
  const stamp=new Date(Math.max(Date.now(),Date.parse(c.updated_at)+1)).toISOString();
  statements.push(sql('UPDATE cases SET status=?,notes=?,tasks=?,updated_at=?,sample=? WHERE id=? AND owner=? AND updated_at=?',
    c.status,JSON.stringify(c.notes),JSON.stringify(c.tasks),stamp,c.sample,caseId,s.owner,c.updated_at),assertChanged());
  await atomic(s,'case.updated',caseId+' '+edits.join(', '),statements);
  return json({ok:true});
}
