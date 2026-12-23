import type { Evidence, SecurityEvent } from './types';
import { ruleField } from './event-fields';
import { parentDomain } from './online-logs';

// Rules that people write in the workspace. A rule can only add evidence. It cannot remove evidence, hide an alert or
// run code: it compares the text of named fields, nothing else.
export class RuleInputError extends Error {}
export const OPERATORS = { contains: 'contains', is: 'is exactly', startswith: 'starts with', endswith: 'ends with' } as const;
export type Operator = keyof typeof OPERATORS;
export type Condition = { field: string; op: Operator; values: string[]; all: boolean };
export type Draft = { title: string; description: string; source: string; action: string; when: Condition[]; except: Condition[]; level: Level; technique: string; advice: string };
export type SavedRule = Draft & { id: string };
/** A low rule only adds context, because its score is below the alert threshold of 55. */
export const LEVELS = { low: 40, medium: 65, high: 80, critical: 92 } as const;
export type Level = keyof typeof LEVELS;
export const MAX_RULES = 50;
// Together these keep the work per event small, however many rules a workspace has.
const MAX_CONDITIONS = 10, MAX_VALUES = 20, MAX_LENGTH = 200, MAX_TOTAL = 60;

export const RULE_FIELDS: [string, string][] = [['command', 'Command'], ['process', 'Program'], ['parent', 'Started by'], ['message', 'Message'], ['host', 'Computer'], ['user', 'Account'],
  ['src_ip', 'Source address'], ['dst_ip', 'Destination address'], ['outcome', 'Result'], ['event_id', 'Windows event number'], ['provider', 'Windows log provider'], ['domain', 'Domain name'], ['country', 'Country code']];
export const RULE_SOURCES = ['windows', 'linux', 'cloud', 'm365', 'email', 'dns', 'zeek', 'suricata', 'custom'];
export const RULE_ACTIONS: [string, string][] = [['process', 'Program start'], ['authentication', 'Sign-in'], ['network', 'Network'], ['cloud', 'Cloud change'], ['email', 'Email'], ['dns', 'DNS query'], ['log', 'Other record']];
export const fieldLabel = (field: string) => RULE_FIELDS.find(([key]) => key === field)?.[1] ?? field;

const text = (value: unknown, name: string, max: number, required = false): string => {
  const raw = value === undefined || value === null ? '' : value;
  if (typeof raw !== 'string') throw new RuleInputError(`${name} must be text.`);
  const clean = raw.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
  if (required && !clean) throw new RuleInputError(`${name} is missing.`);
  if (clean.length > max) throw new RuleInputError(`${name} can have up to ${max} characters.`);
  return clean;
};
function condition(input: unknown, name: string): Condition {
  const { field, op, values, all } = (input && typeof input === 'object' ? input : {}) as Record<string, unknown>;
  const key = text(field, name + ' field', 80, true);
  if (!/^[A-Za-z][\w.]*$/.test(key)) throw new RuleInputError(`${name}: use a field name made of letters, digits, dots and underscores.`);
  if (typeof op !== 'string' || !Object.hasOwn(OPERATORS, op)) throw new RuleInputError(`${name}: choose how to compare.`);
  if (!Array.isArray(values)) throw new RuleInputError(`${name}: add at least one value.`);
  // Spaces at the ends can matter, as in " -enc ", so only fully empty values are dropped.
  const list = [...new Set(values.map(v => typeof v === 'number' ? String(v) : v))].filter(v => typeof v !== 'string' || v.trim());
  if (!list.length) throw new RuleInputError(`${name}: add at least one value.`);
  if (list.length > MAX_VALUES) throw new RuleInputError(`${name}: use up to ${MAX_VALUES} values.`);
  for (const v of list) if (typeof v !== 'string' || v.length > MAX_LENGTH || /[\u0000-\u001f\u007f]/.test(v)) throw new RuleInputError(`${name}: each value is one line of up to ${MAX_LENGTH} characters.`);
  return { field: key, op: op as Operator, values: list as string[], all: all === true && list.length > 1 };
}
/** Checks a rule that a person typed or an older version stored. Every message says what to change. */
export function parseRule(input: unknown, known = (technique: string) => /^T\d{4}(?:\.\d{3})?$/.test(technique)): Draft {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new RuleInputError('Fill in the rule first.');
  const r = input as Record<string, unknown>;
  const list = (value: unknown, name: string) => {
    const items = value === undefined ? [] : value;
    if (!Array.isArray(items) || items.length > MAX_CONDITIONS) throw new RuleInputError(`Use up to ${MAX_CONDITIONS} lines under “${name}”.`);
    return items.map((item, i) => condition(item, `${name}, line ${i + 1}`));
  };
  const title = text(r.title, 'The rule name', 120, true), when = list(r.when, 'When'), except = list(r.except, 'Except');
  if (!when.length) throw new RuleInputError('Add at least one line under “When”.');
  if ([...when, ...except].reduce((sum, c) => sum + c.values.length, 0) > MAX_TOTAL) throw new RuleInputError(`A rule can compare up to ${MAX_TOTAL} values in total. Split it into two rules.`);
  // Matching on every event of a kind is a filter, not a rule.
  if (when.every(c => c.values.some(v => /^\**$/.test(v.trim())))) throw new RuleInputError('A value made only of * matches everything. Use real text.');
  const source = text(r.source, 'The log source', 40).toLowerCase(), action = text(r.action, 'The kind of record', 40).toLowerCase();
  const technique = text(r.technique, 'The ATT&CK technique', 12).toUpperCase();
  if (technique && !known(technique)) throw new RuleInputError(`${technique} is not in the ATT&CK catalog. Leave it empty if you are not sure.`);
  if (typeof r.level !== 'string' || !Object.hasOwn(LEVELS, r.level)) throw new RuleInputError('Choose how serious a match is.');
  return { title, description: text(r.description, 'The explanation', 500), source, action, when, except, level: r.level as Level, technique, advice: text(r.advice, 'The first check', 300) };
}

/** `*` stands for any text. Runs in one pass, so no pattern can make it slow. */
export function wildcard(text: string, pattern: string): boolean {
  const parts = pattern.split('*');
  if (parts.length === 1) return text === pattern;
  const start = parts.shift()!, end = parts.pop()!;
  if (text.length < start.length + end.length || !text.startsWith(start) || !text.endsWith(end)) return false;
  let at = start.length;
  const stop = text.length - end.length;
  for (const part of parts) {
    const found = text.indexOf(part, at);
    if (found < 0 || found + part.length > stop) return false;
    at = found + part.length;
  }
  return true;
}
function holds(event: SecurityEvent, c: Condition): boolean {
  const actual = ruleField(event, c.field).toLowerCase();
  if (!actual) return false;
  const matches = (value: string) => {
    const wanted = value.toLowerCase();
    if (c.op === 'contains') return wanted.includes('*') ? wildcard(actual, '*' + wanted + '*') : actual.includes(wanted);
    return wildcard(actual, (c.op === 'endswith' ? '*' : '') + wanted + (c.op === 'startswith' ? '*' : ''));
  };
  return c.all ? c.values.every(matches) : c.values.some(matches);
}
/** All lines under "When" must hold, and none under "Except". */
export const matchesCustom = (event: SecurityEvent, rule: Draft) => (!rule.source || event.source === rule.source) && (!rule.action || event.action === rule.action) &&
  rule.when.every(c => holds(event, c)) && !rule.except.some(c => holds(event, c));
/** Whether the rule reads a field that only the original record has. */
export const readsOriginal = (rule: Draft) => [...rule.when, ...rule.except].some(c => ['event_id', 'provider'].includes(c.field) || !RULE_FIELDS.some(([key]) => key === c.field));

const quoted = (values: string[]) => values.map(v => `“${v}”`);
export function describeCondition(c: Condition): string {
  const values = quoted(c.values), last = values.pop()!;
  return `${fieldLabel(c.field)} ${OPERATORS[c.op]} ${values.length ? values.join(', ') + (c.all ? ' and ' : ' or ') + last : last}`;
}
// The same engine label as the built-in rules: a copy of a built-in rule must not look like a second opinion.
export const customSignals = (event: SecurityEvent, rules: SavedRule[]): Evidence[] => rules.filter(r => matchesCustom(event, r)).map(r => ({
  engine: 'rules', title: r.title, score: LEVELS[r.level], rule: r.id, ...(r.technique ? { technique: r.technique } : {}),
  detail: `${r.description ? r.description.replace(/([^.!?])$/, '$1.') + ' ' : ''}Written in this workspace. Matched because ${r.when.map(describeCondition).join(', and ')}.${r.advice ? ' First check: ' + r.advice.replace(/([^.!?])$/, '$1.') : ''}` }));

/** Starts a rule from one stored event: narrow enough to test, easy to widen. */
export function draftFrom(e: Pick<SecurityEvent, 'source' | 'action' | 'process' | 'command' | 'parent' | 'message' | 'outcome' | 'domain'>): Draft {
  const program = (path: string) => path.split(/[\\/]/).pop()!.slice(0, MAX_LENGTH), when: Condition[] = [];
  const add = (field: string, op: Operator, value?: string) => { if (value?.trim()) when.push({ field, op, values: [value.replace(/[\u0000-\u001f\u007f]+/g, ' ').slice(0, MAX_LENGTH)], all: false }); };
  if (e.action === 'process') { add('process', 'endswith', program(e.process)); add('command', 'contains', e.command); add('parent', 'endswith', program(e.parent ?? '')); }
  else if (e.action === 'dns') add('domain', 'endswith', parentDomain(e.domain ?? ''));
  else { if (e.outcome !== 'unknown') add('outcome', 'is', e.outcome); add('message', 'contains', e.message); }
  if (!when.length) add('message', 'contains', e.message);
  return { title: '', description: '', source: e.source, action: e.action, when, except: [], level: 'medium', technique: '', advice: '' };
}

const SIGMA: Record<string, string> = { command: 'CommandLine', process: 'Image', parent: 'ParentImage', user: 'User', host: 'Computer', src_ip: 'SourceIp', dst_ip: 'DestinationIp', event_id: 'EventID', provider: 'Provider_Name', domain: 'QueryName' };
/** The rule as Sigma, the common format for sharing rules. JSON text is valid in YAML, so no value can break out. */
export function toSigma(rule: Draft & { id?: string }): string {
  const text = JSON.stringify, out = [`title: ${text(rule.title)}`];
  if (rule.id) out.push('id: ' + rule.id);
  out.push('status: experimental');
  if (rule.description) out.push('description: ' + text(rule.description));
  if (rule.technique) out.push('tags:', '    - attack.' + rule.technique.toLowerCase());
  out.push('logsource:');
  if (rule.source) out.push('    product: ' + text(rule.source));
  if (rule.action || !rule.source) out.push('    category: ' + text(rule.action === 'process' ? 'process_creation' : rule.action === 'dns' ? 'dns_query' : rule.action || 'any'));
  out.push('detection:');
  const block = (name: string, c: Condition) => {
    out.push(`    ${name}:`, `        ${[SIGMA[c.field] ?? c.field, ...(c.op === 'is' ? [] : [c.op]), ...(c.all ? ['all'] : [])].join('|')}:`);
    // A question mark is a wildcard in Sigma and plain text here.
    for (const v of c.values) out.push('            - ' + text(v.replace(/\?/g, '\\?')));
  };
  rule.when.forEach((c, i) => block('selection_' + (i + 1), c));
  rule.except.forEach((c, i) => block('filter_' + (i + 1), c));
  out.push('    condition: all of selection_*' + (rule.except.length ? ' and not 1 of filter_*' : ''), 'level: ' + rule.level);
  return out.join('\n') + '\n';
}
