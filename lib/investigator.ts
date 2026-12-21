import { z } from 'zod';
import catalog from '../data/mitre-catalog.json';
import { rules } from './rules';

type Config = Record<string, string | undefined>;
type Row = Record<string, unknown>;
type RequestMode = 'evidence' | 'auto' | 'local' | 'hosted';
type Input = {alert:Row; timeline:Row[]; related:Row[]; question?:string; mode?:RequestMode};
type Endpoint = { url:string; model:string; ollama:boolean; key?:string };
type Result = {
  mode:'evidence-summary'|'local-ai'|'hosted-ai';
  summary:string;
  recommendations:string[];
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
  'Network sensor alert', 'Suspicious language baseline', 'Network flow needs review',
  'Threat indicator match'
];
const titles = new Set([...rules.map(r => r.title), ...additionalSignals]);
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
    for (const e of alert.evidence) if (titles.has(e?.title)) signals.add(e.title);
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

function checks(p:Packet) {
  const items = new Set<string>();
  const has = (s:string) => p.signals.includes(s);
  for (const rule of rules) if (has(rule.title)) items.add(rule.remediation);
  if (has('Threat indicator match'))
    items.add('Check the indicator source, recency and ownership against the original connection or file.');
  if (has('Network sensor alert'))
    items.add('Compare the signature with the application logs and confirm whether the request succeeded.');
  if (p.techniques.some(t=>t.startsWith('T1110')||t==='T1078') || p.window.failedSignIns)
    items.add('Compare sign-in times and session identifiers with the identity provider. Check MFA outcomes and shared VPN addresses.');
  if (p.window.processes) items.add('Verify the parent process, software publisher and initiating session in endpoint records.');
  if (has('Suspicious language baseline') || has('Network flow needs review'))
    items.add('Verify the model signal independently using endpoint or network telemetry before changing severity.');
  if (p.window.relatedAlerts) items.add('Compare related alerts by timing and identity before linking them to the same incident.');
  items.add('Check the activity with the system owner and compare it with approved changes.');
  items.add('Preserve the original event and record supporting and conflicting evidence in the case.');
  return [...items].slice(0,5);
}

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
  const response=await transport(target.url,{method:'POST',headers,body:JSON.stringify(body),
    signal:AbortSignal.timeout(12000),redirect:'error',credentials:'omit'});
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

export function renderReview(payload:unknown, mode:Result['mode'], choice:number, notice:string):Result {
  const {packet:p,options}=prepareReview(payload);
  if (!Number.isInteger(choice)||choice<1||choice>options.length) throw new InvestigationInputError('Invalid check selection.');
  const [selected]=options.splice(choice-1,1);
  const recommendations=[selected,...options];
  return {mode, summary:answer(p,recommendations), recommendations, payload:p,
    notice:notice+' A person must review the evidence. No action was taken.'};
}

export async function reviewPacket(payload:unknown, mode:RequestMode, config:Config, transport=fetch):Promise<Result> {
  if (!['evidence','auto','local','hosted'].includes(mode)) throw new InvestigationInputError('Invalid investigation mode.');
  const {packet:p,options}=prepareReview(payload);
  const fallback=(why:string)=>renderReview(p,'evidence-summary',1,why);
  if (mode==='evidence') return fallback('Evidence summary. No model was contacted.');
  const local=mode!=='hosted';
  const name=local?'Local':'Hosted';
  const provider=endpoint(config,local);
  if (!provider) return fallback(name+' model unavailable. Using the evidence summary.');
  try {
    const choice=await rank(provider,p,options,transport);
    return renderReview(p,local?'local-ai':'hosted-ai',choice,name+' model prioritized one of the listed checks.');
  } catch {
    return fallback(name+' model returned no valid selection. Using the evidence summary.');
  }
}

export async function investigate(input:Input, config:Config, transport=fetch):Promise<Result> {
  return reviewPacket(packet(input),input.mode===undefined?'evidence':input.mode,config,transport);
}
