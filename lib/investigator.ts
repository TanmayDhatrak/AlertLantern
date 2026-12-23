import { z } from 'zod';
import catalog from '../data/mitre-catalog.json';
import { rules } from './rules';
import { LINEAGE_SIGNALS } from './process-tree';
import { FEEDBACK_SIGNAL } from './feedback';
import { BUILDUP_SIGNAL } from './buildup';
import * as online from './online-signals';

type Config = Record<string, string | undefined>;
type Row = Record<string, unknown>;
type RequestMode = 'evidence' | 'auto' | 'local' | 'hosted';
type Input = {alert:Row; timeline:Row[]; related:Row[]; question?:string; mode?:RequestMode};
type Endpoint = { url:string; model:string; ollama:boolean; key?:string };
// Why the answer came from where it did. Reason codes are fixed; provider text never appears here.
type Route = {
  requested:RequestMode;
  used:'none'|'local'|'hosted';
  reason:'evidence-requested'|'not-configured'|'no-valid-selection'|'model-selected';
};
// A citation names a field of the evidence packet and its value as shown to the analyst.
type Citation = {ref:string; label:string};
// The stored records behind a count citation, by ID only. Built after the packet, so no model sees them.
type Sources = Record<string,{kind:'event'|'alert'; ids:string[]}>;
type Result = {
  mode:'evidence-summary'|'local-ai'|'hosted-ai';
  summary:string;
  recommendations:string[];
  // basis[i] lists the citation refs behind recommendations[i]. Empty means a standard review step.
  basis:string[][];
  citations:Citation[];
  route:Route;
  sources:Sources;
  notice:string;
  payload:Packet;
};

export class InvestigationInputError extends Error {}

const techniques = new Map(catalog.techniques.map(t => [t.id, t.name]));
const additionalSignals = [
  'Successful login after repeated failures', 'Repeated authentication failures',
  'Elevated authentication failure count', 'Possible password spraying across accounts',
  'New sign-in origin after a stable recent pattern',
  'Failed sign-ins, successful access and suspicious process',
  'Network sensor alert', 'Command resembles known attack commands', 'Network flow needs review',
  'Suspicious language baseline', // recorded by releases before the command model
  'Threat indicator match',
  'Activity outside this account\'s usual hours', 'Account active on an unfamiliar host',
  'First-seen process on this host', 'Unusual event volume for this account', 'Unusual event volume on this host',
  'Multi-stage activity across related alerts',
  ...LINEAGE_SIGNALS, ...online.ONLINE_SIGNALS, BUILDUP_SIGNAL, FEEDBACK_SIGNAL
];
/** Stands for any rule that people wrote. Its real name never leaves the workspace. */
const USER_RULE = 'Rule written in this workspace';
/** Every title that a built-in check can give. */
export const signalTitles = [...rules.map(r => r.title), ...additionalSignals, USER_RULE];
const titles = new Set(signalTitles);
const count = z.number().int().min(0).max(10000);
const packetSchema = z.object({
  version: z.literal(1),
  focus: z.enum(['summary','evidence','timeline','risk','techniques','next','false-positive','scope','limits']),
  risk: z.number().int().min(0).max(100),
  sample: z.boolean(),
  signals: z.array(z.string().refine(value => titles.has(value))).max(12),
  techniques: z.array(z.string().refine(id => techniques.has(id))).max(12),
  window: z.object({
    events: count, failedSignIns: count, successfulSignIns: count, processes: count, relatedAlerts: count
  }).strict(),
}).strict();
type Packet = z.infer<typeof packetSchema>;

// A typed question selects the focus locally. Its text never enters a model request.
function focus(question:string): Packet['focus'] {
  const q = question.toLowerCase();
  if (/\b(false positive|benign|legitimate|harmless|safe|normal|authorized|approved)\b/.test(q)) return 'false-positive';
  if (/\b(unknown|uncertain|missing|limits?|gaps?|confidence|prove|proof|assumptions?)\b/.test(q)) return 'limits';
  if (/\b(mitre|att&?ck|tactics?|techniques?|mapping|t\d{4})\b/.test(q)) return 'techniques';
  if (/\b(when|timeline|sequence|before|after|preceded|chronology|first happened|sign.ins?|logins?)\b/.test(q)) return 'timeline';
  if (/\b(next|check|steps?|recommend|recommendations?|response|remediate|remediation|respond|action|should|triage|do now)\b/.test(q)) return 'next';
  if (/\b(scope|related|who|where|affected|users?|accounts?|devices?|hosts?|impact|others?)\b/.test(q)) return 'scope';
  if (/\b(risk|dangerous|urgent|priority|score|severity|critical|high|medium|low)\b/.test(q)) return 'risk';
  if (/\b(why|evidence|trigger\w*|signals?|reason|cause|flagged|fired)\b/.test(q)) return 'evidence';
  return 'summary';
}

function packet(input:Input): Packet {
  const {alert,timeline,related,question=''}=input;
  if (typeof question!=='string' || question.length>500)
    throw new InvestigationInputError('Question must be text up to 500 characters.');
  const signals = new Set<string>();
  if (Array.isArray(alert.evidence)) {
    for (const e of alert.evidence) if (e?.rule) signals.add(USER_RULE); else if (titles.has(e?.title)) signals.add(e.title);
  }
  const ids:string[] = Array.isArray(alert.techniques) ? alert.techniques.filter(id=>techniques.has(id)) : [];
  const auth = timeline.filter(e=>e.action==='authentication');
  return packetSchema.parse({
    version:1, focus:focus(question), risk:alert.risk, sample:alert.sample===1 || alert.sample===true,
    signals:[...signals].slice(0,12), techniques:[...new Set(ids)].slice(0,12),
    window:{
      events:timeline.length, failedSignIns:auth.filter(e=>e.outcome==='failure').length,
      successfulSignIns:auth.filter(e=>e.outcome==='success').length,
      processes:timeline.filter(e=>e.action==='process').length, relatedAlerts:related.length
    }
  });
}

export function citations(p:Packet):Citation[] {
  const out:Citation[] = [{ref:'risk',label:'Risk '+p.risk+'/100'}];
  p.signals.forEach((title,i)=>out.push({ref:'signals['+i+']',label:title}));
  p.techniques.forEach((id,i)=>out.push({ref:'techniques['+i+']',label:id+' ('+techniques.get(id)+')'}));
  // Singular and plural forms, so a count of one reads "1 failed sign-in".
  const names:Record<keyof Packet['window'],[string,string]> = {events:['event in window','events in window'],
    failedSignIns:['failed sign-in','failed sign-ins'], successfulSignIns:['successful sign-in','successful sign-ins'],
    processes:['process event','process events'], relatedAlerts:['related alert','related alerts']};
  for (const [key,[one,many]] of Object.entries(names) as [keyof Packet['window'],[string,string]][])
    if (p.window[key]) out.push({ref:'window.'+key,label:p.window[key]+' '+(p.window[key]===1?one:many)});
  return out;
}

type Check = {text:string; basis:string[]};
function checkList(p:Packet):Check[] {
  const items = new Map<string,string[]>();
  const add = (text:string, basis:string[]) => { if (!items.has(text)) items.set(text,basis); };
  const signal = (title:string) => p.signals.indexOf(title);
  const cite = (...titles:string[]) => titles.map(signal).filter(i=>i>=0).map(i=>'signals['+i+']');
  for (const rule of rules) if (signal(rule.title)>=0) add(rule.remediation, cite(rule.title));
  if (signal('Threat indicator match')>=0)
    add('Check the indicator source, recency and ownership against the original connection or file.', cite('Threat indicator match'));
  if (signal('Network sensor alert')>=0)
    add('Compare the signature with the application logs and confirm whether the request succeeded.', cite('Network sensor alert'));
  const identityTechniques = p.techniques.flatMap((t,i)=>t.startsWith('T1110')||t==='T1078'?['techniques['+i+']']:[]);
  if (identityTechniques.length || p.window.failedSignIns)
    add('Compare sign-in times and session identifiers with the identity provider. Check MFA outcomes and shared VPN addresses.',
      [...identityTechniques, ...(p.window.failedSignIns?['window.failedSignIns']:[])]);
  const behaviour = cite('Activity outside this account\'s usual hours','Account active on an unfamiliar host','First-seen process on this host');
  if (behaviour.length)
    add('Confirm the account holder\'s schedule, host assignment and recent software changes before treating the deviation as hostile.', behaviour);
  const volume = cite('Unusual event volume for this account','Unusual event volume on this host');
  if (volume.length)
    add('Check scheduled jobs, log replays and collector backlogs for this account or host before treating the volume as hostile.', volume);
  const lineage = cite(...LINEAGE_SIGNALS);
  if (lineage.length) add('Open the process tree. Check what the parent program opened just before this and what the command started afterwards.', lineage);
  if (p.window.processes) add('Verify the parent process, software publisher and initiating session in endpoint records.', ['window.processes']);
  const model = cite('Command resembles known attack commands','Suspicious language baseline','Network flow needs review');
  if (model.length) add('Verify the model signal independently using endpoint or network telemetry before changing severity.', model);
  const signIn = cite(online.MFA_SIGNAL, online.TRAVEL_SIGNAL, online.COUNTRY_SIGNAL);
  if (signIn.length) add('Ask the account holder about this sign-in by phone. If they did not approve it, disable the account and end its sessions before changing the password.', signIn);
  const mail = cite(online.PROGRAM_SIGNAL, online.MACRO_SIGNAL, online.LOOKALIKE_SIGNAL, online.SPOOF_SIGNAL, online.REPLY_SIGNAL);
  if (mail.length) add('Find out who else received this email and whether anyone opened the attachment, answered or paid. Remove it from the other mailboxes.', mail);
  const names = cite(online.TUNNEL_SIGNAL, online.GENERATED_SIGNAL, online.LONG_NAME_SIGNAL);
  if (names.length) add('Find the program on the computer that asked for these names, and check who owns the domain and since when.', names);
  const slow = cite(BUILDUP_SIGNAL);
  if (slow.length) add('Read the earlier warnings about this computer or account in order. Look for one explanation that covers all of them.', slow);
  const own = cite(USER_RULE);
  if (own.length) add('A rule written in this workspace matched. Open it in the rule workshop to see who it was meant for and what it should catch.', own);
  const learned = cite(FEEDBACK_SIGNAL);
  if (learned.length) add('Similar alerts were dismissed before. Check that the same explanation still applies today before dismissing this one.', learned);
  const chain = cite('Multi-stage activity across related alerts');
  if (chain.length) add('Review the linked alerts in order and confirm one session or actor connects them before merging them into a case.', chain);
  if (p.window.relatedAlerts) add('Compare related alerts by timing and identity before linking them to the same incident.', ['window.relatedAlerts']);
  add('Check the activity with the system owner and compare it with approved changes.', []);
  add('Preserve the original event and record supporting and conflicting evidence in the case.', []);
  return [...items].slice(0,5).map(([text,basis])=>({text,basis}));
}
function checks(p:Packet) { return checkList(p).map(c=>c.text); }

function answer(p:Packet, recommendations:string[]) {
  const w = p.window;
  const amount = (n:number, label:string) => n+' '+label+(n===1?'':'s');
  const evidence = p.signals.length ? 'Recorded signals include ' + p.signals.join(', ') + '.' :
    'No recognized detection label is available. Inspect the original alert evidence.';
  const first = rules.find(rule=>p.signals.includes(rule.title));
  const time = 'The displayed window contains ' + amount(w.events,'event') + ', including ' +
    amount(w.failedSignIns,'failed sign-in') + ', ' + amount(w.successfulSignIns,'successful sign-in') +
    ' and ' + amount(w.processes,'process event') + '.';
  const risk = 'Risk is ' + p.risk + '/100. The alert threshold is 55. The strongest signal sets the base score, and agreement across engine families adds three points up to 99. This score is a ranking, not a probability.';
  const scope = 'The investigation returned ' + amount(w.relatedAlerts,'related alert') +
    '. Compare the identifiers and timing in the timeline. A shared host or account alone cannot establish a common incident.';
  const responses = {
    evidence: evidence + ' ' + (first?.description ?? time),
    timeline: time + ' Review the ordered timeline for session continuity and any gaps in coverage.',
    risk: risk + ' ' + evidence,
    techniques: p.techniques.length ? 'Candidate ATT&CK mappings include ' +
      p.techniques.map(id=>id+' ('+techniques.get(id)+')').join(', ')+'. Confirm each mapping against the original event.' :
      'No ATT&CK technique was assigned. Check the underlying event before adding a mapping.',
    next: 'Start with the first review step below. ' + evidence,
    'false-positive': 'This could be legitimate. ' + recommendations[0] + ' Document the approval, expected timing and any conflicting activity before dismissing the alert.',
    scope,
    limits: 'The evidence does not establish authorization, intent or impact. The timeline is bounded and may omit earlier activity. Confirm identity and session continuity with independent sources.',
    summary: evidence + ' ' + time + ' The alert alone does not establish compromise.'
  };
  return (p.sample ? 'Sample activity. ' : '') + responses[p.focus];
}

function endpoint(config:Config, local:boolean):Endpoint|null {
  const raw = local ? config.LOCAL_LLM_API_URL : config.LLM_API_URL;
  const model = local ? config.LOCAL_LLM_MODEL : config.LLM_MODEL;
  if (!raw || !model || !/^[a-zA-Z0-9._:/-]{1,160}$/.test(model)) return null;
  try {
    const url = new URL(raw);
    if (url.username || url.password || url.search || url.hash) return null;
    const loopback = ['localhost','127.0.0.1','[::1]'].includes(url.hostname);
    if (local) {
      if (!loopback || !['http:','https:'].includes(url.protocol) || !url.port ||
          !['/api/chat','/v1/chat/completions'].includes(url.pathname) || /cloud/i.test(model)) return null;
      return {url:url.href, model, ollama:url.pathname==='/api/chat'};
    }
    if (url.protocol!=='https:' || loopback || !config.LLM_API_KEY?.trim()) return null;
    return {url:url.href, model, ollama:false, key:config.LLM_API_KEY};
  } catch {
    return null;
  }
}

export function aiStatus(config:Config) {
  return {local:!!endpoint(config,true), hosted:!!endpoint(config,false)};
}

// Limit both the response stream and elapsed time. Never echo provider error bodies.
async function readResponse(response:Response) {
  if (!response.ok || response.redirected || !response.body) throw new Error('Invalid model response');
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = '', bytes = 0;
  for (;;) {
    const {done,value} = await reader.read();
    if (done) return JSON.parse(text+decoder.decode());
    bytes += value.byteLength;
    if (bytes > 32768) {
      void reader.cancel().catch(()=>{});
      throw new Error('Oversize model response');
    }
    text += decoder.decode(value,{stream:true});
  }
}

// Model output is a one-based index only. Only application-owned text reaches the analyst.
async function rank(target:Endpoint, data:Packet, items:string[], transport:typeof fetch) {
  const messages = [
    {role:'system',content:'Prioritize one defensive investigation check from the list for human review. Reply only with JSON {"choice":N} where N is the one-based check number. No actions are authorized.'},
    {role:'user',content:JSON.stringify({evidence:data,checks:items.map((text,i)=>({number:i+1,text}))})}
  ];
  const body = target.ollama ? {model:target.model, messages, stream:false, format:'json', options:{temperature:0,num_predict:48}} :
    {model:target.model, messages, stream:false, temperature:0,max_tokens:48};
  const headers:Record<string,string>={'Content-Type':'application/json'};
  if (target.key) headers.Authorization='Bearer '+target.key;
  // Workers reject redirect:'error'. With 'manual' a redirect is not followed, so the key and evidence go to this
  // address only, and readResponse refuses the redirect status.
  const response=await transport(target.url,{method:'POST',headers,body:JSON.stringify(body),
    signal:AbortSignal.timeout(12000),redirect:'manual',credentials:'omit'});
  const json=await readResponse(response);
  const content=target.ollama ? json?.message?.content : json?.choices?.[0]?.message?.content;
  if (typeof content!=='string' || content.length>100) throw new Error('Invalid selection');
  return z.object({choice:z.number().int().min(1).max(items.length)}).strict().parse(JSON.parse(content)).choice;
}

export function prepareReview(payload:unknown) {
  const result=packetSchema.safeParse(payload);
  if (!result.success) throw new InvestigationInputError('Invalid evidence packet.');
  return {packet:result.data, options:checks(result.data)};
}

const defaultRoute:Route = {requested:'evidence',used:'none',reason:'evidence-requested'};
export function renderReview(payload:unknown, mode:Result['mode'], choice:number, notice:string, route:Route=defaultRoute):Result {
  const {packet:p}=prepareReview(payload);
  const list=checkList(p);
  if (!Number.isInteger(choice)||choice<1||choice>list.length) throw new InvestigationInputError('Invalid check selection.');
  const [selected]=list.splice(choice-1,1);
  const ordered=[selected,...list];
  const recommendations=ordered.map(c=>c.text);
  return {mode, summary:answer(p,recommendations), recommendations, basis:ordered.map(c=>c.basis),
    citations:citations(p), route, sources:{}, payload:p,
    notice:notice+' A person must review the evidence. No action was taken.'};
}

export async function reviewPacket(payload:unknown, mode:RequestMode, config:Config, transport=fetch):Promise<Result> {
  if (!['evidence','auto','local','hosted'].includes(mode)) throw new InvestigationInputError('Invalid investigation mode.');
  const {packet:p,options}=prepareReview(payload);
  const local=mode!=='hosted';
  const used=mode==='evidence'?'none':local?'local':'hosted';
  const fallback=(why:string,reason:Route['reason'])=>renderReview(p,'evidence-summary',1,why,{requested:mode,used:reason==='evidence-requested'?'none':used,reason});
  if (mode==='evidence') return fallback('Evidence summary. No model was contacted.','evidence-requested');
  const name=local?'Local':'Hosted';
  const provider=endpoint(config,local);
  if (!provider) return renderReview(p,'evidence-summary',1,name+' model unavailable. Using the evidence summary.',
    {requested:mode,used:'none',reason:'not-configured'});
  try {
    const choice=await rank(provider,p,options,transport);
    return renderReview(p,local?'local-ai':'hosted-ai',choice,name+' model prioritized one of the listed checks.',
      {requested:mode,used,reason:'model-selected'});
  } catch {
    return fallback(name+' model returned no valid selection. Using the evidence summary.','no-valid-selection');
  }
}

export const SOURCE_LIMIT=10;
const recordId=(row:Row)=>typeof row.id==='string'&&/^[A-Za-z0-9_-]{1,100}$/.test(row.id)?row.id:null;
// Uses the same filters as packet(), so each list matches the count it explains. Lists are capped.
export function sources(input:Input, p:Packet):Sources {
  const ids=(list:Row[])=>list.map(recordId).filter((v):v is string=>!!v).slice(0,SOURCE_LIMIT);
  const auth=input.timeline.filter(e=>e.action==='authentication');
  const out:Sources={};
  const add=(ref:keyof Packet['window'],kind:'event'|'alert',list:Row[])=>{
    if(p.window[ref])out['window.'+ref]={kind,ids:ids(list)};
  };
  add('events','event',input.timeline);
  add('failedSignIns','event',auth.filter(e=>e.outcome==='failure'));
  add('successfulSignIns','event',auth.filter(e=>e.outcome==='success'));
  add('processes','event',input.timeline.filter(e=>e.action==='process'));
  add('relatedAlerts','alert',input.related);
  return out;
}

export async function investigate(input:Input, config:Config, transport=fetch):Promise<Result> {
  const p=packet(input);
  const result=await reviewPacket(p,input.mode===undefined?'evidence':input.mode,config,transport);
  return {...result,sources:sources(input,p)};
}
