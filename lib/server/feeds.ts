import {APIError,json,now,readText,row,rows,sql,write,type Row,type Session} from './core';
import {applyRefresh,parseFeed} from './intelligence';

// One fixed public list. The address is never taken from a request, so a schedule cannot be pointed elsewhere.
export const FEED={source:'Feodo Tracker',url:'https://feodotracker.abuse.ch/downloads/ipblocklist.txt'};
const HOUR=3_600_000,DAY=24*HOUR;
// A claimed download that never reports back, such as a stopped Worker, can run again after this time.
const LEASE=10*60_000;
// Backups stop at 5,000 rows per table and retired entries are kept, so stop well before that.
const MAX_STORED=4500;
const after=(at:string,ms:number)=>new Date(Date.parse(at)+ms).toISOString();

// Only the public feed URL is requested. No workspace data, user input or credentials leave the Worker.
async function download(){
  // Workers reject redirect:'error'. With 'manual' a redirect is not followed and fails the status check.
  const r=await fetch(FEED.url,{redirect:'manual',signal:AbortSignal.timeout(6000)});
  if(!r.ok)throw new Error();
  const items=parseFeed(await readText(r,500000));
  if(items.some(i=>i.type!=='ip'))throw new Error();
  return items;
}

export async function feedPreview(){
  try{
    const items=await download();
    return json({text:items.map(i=>i.value).join('\n'),note:'Feodo Tracker IP list · reviewed '+now().slice(0,10),source:FEED.source});
  }catch{throw new APIError(502,'The feed is empty or unavailable. Nothing was imported. You can paste a reviewed list.');}
}

export async function feedStatus(owner:string){
  const r=await row('SELECT enabled,next_at,attempted_at,succeeded_at,failures,error FROM feed_schedules WHERE owner=? AND source=?',owner,FEED.source);
  return {source:FEED.source,url:FEED.url,enabled:r?.enabled===1,next_at:r?.enabled===1?r.next_at:null,
    attempted_at:r?.attempted_at||null,succeeded_at:r?.succeeded_at||null,failures:r?.failures||0,error:r?.error||null};
}

export async function setSchedule(s:Session,b:Row){
  if(typeof b.enabled!=='boolean')throw new APIError(400,'Set enabled to true or false.');
  const at=now();
  await write(s,'feed.schedule','Daily downloads turned '+(b.enabled?'on':'off')+' for '+FEED.source,[
    sql(`INSERT INTO feed_schedules(owner,source,enabled,next_at,failures) VALUES(?,?,?,?,0)
      ON CONFLICT(owner,source) DO UPDATE SET enabled=excluded.enabled,next_at=excluded.next_at,failures=0,error=NULL`,
      s.owner,FEED.source,b.enabled?1:0,at)
  ]);
  if(b.enabled)await runDueFeeds(s.owner);
  return json({feed:await feedStatus(s.owner)});
}

/**
 * Runs downloads that are due, for one workspace or for all of them. Each workspace is claimed first, so
 * overlapping calls download once. The list goes through the same checks as a manual refresh. A failed,
 * empty or suddenly shorter list changes no indicator. It records the reason and tries again later.
 */
export async function runDueFeeds(owner?:string){
  const due=await rows('SELECT owner FROM feed_schedules WHERE source=? AND enabled=1 AND next_at<=?'+(owner===undefined?'':' AND owner=?')+
    ' ORDER BY next_at LIMIT 50',FEED.source,now(),...(owner===undefined?[]:[owner]));
  let list:ReturnType<typeof download>|undefined;
  for(const {owner:workspace} of due){
    const at=now(),lease=after(at,LEASE);
    const claim=await row('UPDATE feed_schedules SET next_at=?,attempted_at=? WHERE owner=? AND source=? AND enabled=1 AND next_at<=? RETURNING failures',
      lease,at,workspace,FEED.source,at);
    if(!claim)continue;
    let error='The download was empty, invalid or unavailable.',wait=Math.min(DAY,HOUR*2**Math.min(claim.failures,5));
    try{
      const items=await (list??=download());
      const [state,stored]=await Promise.all([
        row('SELECT enabled FROM feed_schedules WHERE owner=? AND source=?',workspace,FEED.source),
        row('SELECT count(*) AS n FROM indicators WHERE owner=?',workspace)]);
      // Turned off while the download was running.
      if(state?.enabled!==1)continue;
      error='The update could not be saved.';
      if((stored?.n||0)+items.length>MAX_STORED)
        throw new APIError(409,'The watchlist is close to its storage limit. Remove retired entries first.');
      const session:Session={owner:workspace,actor:'schedule:'+FEED.source,role:'schedule'};
      const saved=now();
      await applyRefresh(session,items,{source:FEED.source,note:'Feodo Tracker IP list · downloaded '+saved.slice(0,10),
        expires:null,at:saved,allowShrink:false,origin:'downloaded'});
      await sql('UPDATE feed_schedules SET next_at=?,succeeded_at=?,failures=0,error=NULL WHERE owner=? AND source=? AND next_at=?',
        after(at,DAY),saved,workspace,FEED.source,lease).run();
    }catch(e){
      // Provider text and internal errors are never stored. Refused lists need a person, so wait a full day.
      if(e instanceof APIError&&e.status===409){error=e.message;wait=DAY;}
      await sql('UPDATE feed_schedules SET next_at=?,failures=failures+1,error=? WHERE owner=? AND source=? AND next_at=?',
        after(at,wait),error,workspace,FEED.source,lease).run();
    }
  }
}
