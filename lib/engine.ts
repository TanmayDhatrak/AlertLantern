import type { SecurityEvent, Evidence, Finding, Indicator, Rule, Selection } from "./types";
import { rules } from "./rules";
import { eventFields, ruleField } from "./event-fields";
import { contextSignals, indicatorSignals } from "./context-signals";
import { flowSignal } from "./flow-model";
import { behaviorSignals, type BaselineHistory } from "./behavior";
import { chainSignal, type PriorAlert } from "./chains";
import type { HostVolume } from "./host-volume";
import model from "../data/baseline-model.json" with { type: "json" };
const secretKey = /password|passwd|secret|authorization|api[_-]?key|access[_-]?token|cookie|private[_-]?key/i;
export function redactString(s: string): string {
  return s.replace(/\b(Bearer\s+)[A-Za-z0-9._~+\/-]+/gi,"$1[REDACTED]")
    .replace(/((?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[=:]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi,"$1[REDACTED]");
}
export function redact(value: unknown, depth=0): unknown {
  if(depth>8)return "[DEPTH LIMIT]";
  if(typeof value==='string')return redactString(value.slice(0,16000));
  if(Array.isArray(value))return value.slice(0,100).map(v=>redact(v,depth+1));
  if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).slice(0,100).map(([k,v])=>[k,secretKey.test(k)?"[REDACTED]":redact(v,depth+1)]));
  return value;
}
export function normalize(raw: Record<string, unknown>, sample = false): SecurityEvent {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("An event must be an object.");
  return eventFields(redact(raw) as Record<string, unknown>, sample);
}

// The rule catalog is application-owned. No event value is interpreted as rule syntax.
function matchValue(actual: string, expected: string | number, mode: string) {
  const needle = String(expected).toLowerCase();
  if (mode === "contains") return actual.includes(needle);
  if (mode === "startswith") return actual.startsWith(needle);
  if (mode === "endswith") return actual.endsWith(needle);
  if (!needle.includes("*")) return actual === needle;
  const escaped = needle.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*+/g, ".*");
  return new RegExp("^" + escaped + "$", "s").test(actual);
}

function selectionMatches(event: SecurityEvent, selection: Selection) {
  const fields = Object.entries(selection);
  if (!fields.length) throw new Error("A detection selection needs at least one field.");
  return fields.every(([key, expected]) => {
    const [name, ...modifiers] = key.split("|");
    const modes = modifiers.filter(m => m !== "all");
    if (!name || modes.length > 1 || (modes.length && !["contains", "startswith", "endswith"].includes(modes[0]))) {
      throw new Error("Unsupported Sigma modifier.");
    }
    const actual = ruleField(event, name).toLowerCase();
    if (!actual) return false;
    const values = Array.isArray(expected) ? expected : [expected];
    const matches = (item: string | number) => matchValue(actual, item, modes[0]);
    return values.length > 0 && (modifiers.includes("all") ? values.every(matches) : values.some(matches));
  });
}

export function matchesRule(event: SecurityEvent, rule: Rule): boolean {
  const { condition, selection, selection_alt, filter } = rule.detection;
  if (condition !== "selection" &&
      !(condition === "selection or selection_alt" && selection_alt) &&
      !(condition === "selection and not filter" && filter)) {
    throw new Error("Unsupported Sigma condition or missing selection.");
  }
  if (rule.logsource.category && event.action !== rule.logsource.category) return false;
  if (rule.logsource.product && event.source !== rule.logsource.product) return false;
  const primary = selectionMatches(event, selection);
  if (condition === "selection or selection_alt") return primary || selectionMatches(event, selection_alt!);
  if (condition === "selection and not filter") return primary && !selectionMatches(event, filter!);
  return primary;
}
export function baselineScore(event:SecurityEvent){
  const tokens=`${event.message} ${event.command} ${event.process} ${event.action} ${event.outcome}`.toLowerCase().match(/[a-z][a-z0-9_]{2,}/g)||[];
  const known=tokens.filter(t=>model.vocabulary.includes(t)).slice(0,200);
  let benign=0,malicious=0;
  const bc=model.counts.benign as Record<string,number>,mc=model.counts.malicious as Record<string,number>;
  for(const t of known){benign+=Math.log(((bc[t]||0)+1)/(model.totals.benign+model.vocabulary.length));malicious+=Math.log(((mc[t]||0)+1)/(model.totals.malicious+model.vocabulary.length));}
  return {score:known.length?1/(1+Math.exp(Math.max(-30,Math.min(30,benign-malicious)))):.5,known:known.length};
}
export function severityFor(risk:number){return risk>=90?'critical':risk>=75?'high':risk>=55?'medium':risk>=30?'low':'info';}
// Ablation components. The flow classifier and text baseline share the "ml" evidence label but are separate components.
export const COMPONENTS=['rules','sensor','ml','flow','correlation','anomaly','intelligence','behavior','chain'] as const;
export const component=(e:Evidence)=>e.title==='Network flow needs review'?'flow':e.engine;
// `disabled` exists for evaluation ablation only. Intake never passes it.
export function analyze(event:SecurityEvent, recent:SecurityEvent[]=[], indicators:Indicator[]=[], baseline:BaselineHistory[]=[], priorAlerts:PriorAlert[]=[], disabled:ReadonlySet<string>=new Set(), hostVolume?:HostVolume):Finding {
  const found:Evidence[]=[];
  // Drop disabled engines as evidence is produced, so dependent engines see the reduced evidence.
  const evidence={push:(...items:Evidence[])=>found.push(...items.filter(e=>!disabled.has(component(e)))),
    get length(){return found.length}, flatMap:<T,>(f:(e:Evidence)=>T[])=>found.flatMap(f)};
  for(const rule of rules)if(matchesRule(event,rule))evidence.push({engine:'rules',title:rule.title,detail:rule.description,score:rule.score,technique:rule.technique});
  const flaggedProcess = event.action === "process" && evidence.length > 0;
  // A generic sensor alert remains actionable without guessing an ATT&CK technique.
  if (event.action === "network" && event.outcome === "alert" && !evidence.length) {
    evidence.push({engine:"sensor", title:"Network sensor alert", score:75,
      detail:"Review the source signature and affected service. No specific technique was inferred."});
  }
  const ml=baselineScore(event);
  if(ml.score>=.97&&ml.known>=3)evidence.push({engine:'ml',title:'Suspicious language baseline',detail:'Synthetic-trained text model score '+ml.score.toFixed(3)+'. Uncalibrated and not independently validated.',score:60});
  const flow = flowSignal(event);
  if (flow) evidence.push(flow);
  evidence.push(...contextSignals(event, recent, flaggedProcess), ...indicatorSignals(event, indicators),
    ...behaviorSignals(event, baseline), ...(hostVolume?.signal(event) ?? []));
  // Only technique-bearing findings join a multi-stage chain; behaviour context alone never does.
  evidence.push(...chainSignal(event, [...new Set(evidence.flatMap(e=>e.technique?[e.technique]:[]))], priorAlerts));
  const engines=new Set(found.map(e=>e.engine));
  const risk=found.length?Math.min(99,Math.max(...found.map(e=>e.score))+(engines.size>1?3:0)):0;
  const techniques=[...new Set(found.flatMap(e=>e.technique?[e.technique]:[]))];
  const title=[...found].sort((a,b)=>b.score-a.score)[0]?.title||'No detection matched';
  const summary=found.length?`${title} on ${event.host}, account ${event.user}. ${found.length} evidence item(s) from ${[...engines].join(', ')}. Risk ${risk}/100 is a heuristic score, not a calibrated probability. Validate the source telemetry and business context before response.`:'No configured rule, correlation, indicator, or baseline threshold matched this event. This does not establish that the event is safe.';
  return {risk,severity:severityFor(risk),title,techniques,evidence:found,summary};
}

export function parseCSV(input:string):Record<string,string>[] {
 const rows:string[][]=[];let row:string[]=[],cell='',quoted=false;
 for(let i=0;i<input.length;i++){const c=input[i];if(c==='"'){if(quoted&&input[i+1]==='"'){cell+='"';i++;}else quoted=!quoted;}else if(c===','&&!quoted){row.push(cell);cell='';}else if((c==='\n'||c==='\r')&&!quoted){if(c==='\r'&&input[i+1]==='\n')i++;row.push(cell);if(row.some(Boolean))rows.push(row);row=[];cell='';}else cell+=c;}
 if(quoted)throw new Error('CSV has an unterminated quoted field.');
 row.push(cell);if(row.some(Boolean))rows.push(row);
 const headers=(rows.shift()||[]).map(h=>h.replace(/^\uFEFF/,'').trim());
 if(!headers.length||new Set(headers).size!==headers.length||headers.some(h=>!h))throw new Error('CSV needs unique, non-empty column names.');
 return rows.map(r=>{if(r.length!==headers.length)throw new Error('CSV row does not match header column count.');return Object.fromEntries(headers.map((h,i)=>[h,r[i]]));});
}
