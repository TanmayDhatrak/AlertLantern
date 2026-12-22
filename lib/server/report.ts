import { now, rows, row } from './core';
import { joins, caseSample, scopeSQL } from './queries';
export async function report(owner:string,sample:number|null){
  const scope=scopeSQL(sample);
  const eventCount=await row('SELECT count(*) AS total,sum(sample) AS samples FROM events e WHERE e.owner=?'+scope,owner);
  const allAlerts=await rows('SELECT a.title,a.severity,a.status,a.risk,a.created_at,a.techniques FROM '+joins+' WHERE a.owner=?'+scope+' ORDER BY a.created_at DESC LIMIT 1000',owner);
  const allCases=await rows('SELECT c.title,c.status,c.severity,c.description,c.notes,c.tasks FROM cases c WHERE c.owner=?'+scopeSQL(sample,caseSample)+' ORDER BY c.updated_at DESC LIMIT 300',owner);
  const safe=(v:string)=>String(v).replace(/[\r\n]/g,' ').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/[\\*_`\[\]()#!|]/g,'\\$&');
  const content=['# AlertLantern Security Operations Report','Scope: '+(sample===null?'All records':sample?'Sample':'Live'),`Generated: ${now()}`,'',`Events: ${eventCount?.total||0}; labeled samples: ${eventCount?.samples||0}.`,`Alerts: ${allAlerts.length} (up to 1,000 most recent); cases: ${allCases.length} (up to 300).`,'','## Alerts',...allAlerts.map(a=>`- [${a.severity.toUpperCase()}] ${safe(a.title)} | ${a.status} | risk ${a.risk}/100 | ${JSON.parse(a.techniques).join(', ')||'unmapped'}`),'','## Cases',...allCases.map(c=>`- ${safe(c.title)} | ${c.severity} | ${c.status}\n  ${safe(c.description)}\n  Notes: ${JSON.parse(c.notes).length} · Tasks completed: ${JSON.parse(c.tasks).filter((t:{done:boolean})=>t.done).length}/${JSON.parse(c.tasks).length}`),'','## Interpretation','Risk scores are heuristic estimates for triage. Sample data and synthetic tests do not establish real-world detection accuracy. AI output and response recommendations require human review.'].join('\n');
  return new Response(content,{headers:{'Content-Type':'text/markdown; charset=utf-8','Content-Disposition':'attachment; filename="alertlantern-report.md"','Cache-Control':'no-store'}});
}
