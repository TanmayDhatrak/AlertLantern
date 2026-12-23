import { ABSENT } from './context-signals';

// Search in plain language. A question becomes one fixed plan: what to look for, an optional second step, a count and
// a period. The plan can only fill the templates below, and every value from the question is a bound parameter, so no
// wording can change the search itself. No language model is involved. The screen shows the plan and the query it ran.
export type Same = 'host' | 'user' | 'src_ip';
const FIELDS = ['severity', 'source', 'host', 'user', 'action', 'outcome', 'domain', 'country'] as const;
type Field = (typeof FIELDS)[number];
export type Step = Partial<Record<Field | 'ip' | 'started_by', string>> & { alerted?: boolean; words: string[] };
export type Plan = { first: Step; then?: Step; negated: boolean; same: Same[]; minutes: number; count: number;
  since: string | null; until: string | null; limited: boolean; ignored: string[] };

export const DEFAULT_MINUTES = 60;
const MAX_MINUTES = 24 * 60;
/** Comparing events with each other needs a period. This one applies when the question names none. */
export const COMPARE_DAYS = 30;
const MANY = 5;
const MAX_WORDS = 6;
const DAY = 86_400_000;

const lookup = <T extends string>(groups: Record<T, string>) =>
  new Map(Object.entries<string>(groups).flatMap(([value, words]) => words.split(' ').map(w => [w, value as T] as const)));
const SEVERITY = lookup({ critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'info' });
const SOURCE = lookup({ windows: 'windows', linux: 'linux', cloud: 'cloud', suricata: 'suricata', zeek: 'zeek', m365: 'm365 o365 entra', 'unsw-nb15': 'unsw-nb15' });
const ACTION = lookup({ authentication: 'sign-ins sign-in signins signin logins login log-ins log-in logons logon authentication authentications',
  process: 'process processes program programs command commands', network: 'network connection connections traffic', email: 'email emails mail mails', dns: 'dns' });
/** Only an email can be delivered, so these words choose a result only next to "email". */
const MAIL_RESULT = new Set(['delivered', 'blocked']);
const OUTCOME = lookup({ failure: 'failed failing failure failures unsuccessful denied rejected', success: 'successful success successes succeeded succeeding accepted' });
const ALERTED = new Set('alert alerts alerted alerting flagged suspicious'.split(' '));
const STOP = new Set(('a an and any are as at by did do does each event events every find for from get give had has have in is it its just list log logs me ' +
  'of on or please search severity show showing that the their them then there these they this those time times to user users using was were what when where which who with ' +
  'computer computers host hosts machine machines server servers account accounts person people address addresses ip during after before all happened i want see look mention mentions mentioning contain contains containing').split(' '));
const NUMBERS = new Map('zero one two three four five six seven eight nine ten eleven twelve'.split(' ').map((w, i) => [w, i]));
const PROGRAMS = new Map(Object.entries({ word: 'winword', powerpoint: 'powerpnt', edge: 'msedge', acrobat: 'acrord32', terminal: 'windowsterminal' }));
const SAME: Record<string, Same> = { computer: 'host', host: 'host', machine: 'host', server: 'host', device: 'host', laptop: 'host',
  account: 'user', user: 'user', username: 'user', person: 'user', address: 'src_ip', ip: 'src_ip', 'ip address': 'src_ip', source: 'src_ip' };

const NUM = `(\\d{1,5}|${[...NUMBERS.keys()].join('|')})`;
const UNIT = '(minutes?|mins?|hours?|days?|weeks?)';
const MACHINE = '(?:computer|host|machine|server|laptop|device)';
const IP = '\\d{1,3}(?:\\.\\d{1,3}){3}';
const number = (text: string) => NUMBERS.get(text) ?? Number(text);
const minutesIn = (unit: string) => unit.startsWith('w') ? 7 * 1440 : unit.startsWith('d') ? 1440 : unit.startsWith('h') ? 60 : 1;
const known = (word: string) => STOP.has(word) || SEVERITY.has(word) || SOURCE.has(word) || ACTION.has(word) || OUTCOME.has(word) || ALERTED.has(word);
/** WIN-HR-05 and web01 look like computer names. Dates do not. */
const looksLikeHost = (word: string) => /[a-z]/.test(word) && /[\d-]/.test(word) && !known(word);

export function plan(question: string, now = Date.now()): Plan {
  const quoted: string[] = [], ignored: string[] = [], same: Same[] = [];
  let since: string | null = null, until: string | null = null, minutes = 0, count = 0;
  const iso = (ms: number) => new Date(ms).toISOString();
  let text = ' ' + question.toLowerCase().replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/["“”]([^"“”]+)["“”]/g, (_, words: string) => ` \u0001${quoted.push(words.trim()) - 1} `)
    .replace(/[?!.,;]+(?=\s|$)/g, ' ') + ' ';
  const take = (pattern: string, use: (...groups: string[]) => void | false) => {
    text = text.replace(new RegExp(pattern, 'g'), (whole, ...groups: string[]) => use(...groups) === false ? whole : ' ');
  };

  // Period
  take(`\\b(?:(?:within|in|over|during|from|for)\\s+)?(?:the\\s+)?(?:last|past)\\s+(?:${NUM}\\s*)?${UNIT}\\b`, (n, unit) => {
    since = iso(now - Math.min(365 * DAY, (n ? number(n) : 1) * minutesIn(unit) * 60_000));
  });
  const midnight = new Date(now).setUTCHours(0, 0, 0, 0);
  take('\\btoday\\b', () => { since = iso(midnight); });
  take('\\byesterday\\b', () => { since = iso(midnight - DAY); until = iso(midnight); });
  take('\\b(since|after|from|until|before)\\s+(\\d{4}-\\d\\d-\\d\\d)(?:[t ](\\d\\d:\\d\\d))?z?(?=\\s)', (word, day, clock) => {
    const at = Date.parse(day + 'T' + (clock ?? '00:00') + ':00Z');
    if (!Number.isFinite(at)) return false;
    if (word === 'until' || word === 'before') until = iso(at); else since = iso(at);
  });

  // How events belong together
  take('\\b(?:(?:on|by|for|from|with|at|using|against|and)\\s+)*(?:the\\s+)?same\\s+(ip address|computer|host|machine|server|device|laptop|account|username|user|person|address|ip|source)\\b', name => {
    if (!same.includes(SAME[name])) same.push(SAME[name]);
  });
  take(`\\b(?:within|in|per|every)\\s+(?:${NUM}|an?)?\\s*${UNIT}\\b`, (n, unit) => { minutes = Math.min(MAX_MINUTES, Math.max(1, (n ? number(n) : 1) * minutesIn(unit))); });
  const notUnit = `(?!\\s*${UNIT})`;
  take(`\\b(?:more than|over|above)\\s+${NUM}\\b${notUnit}`, n => { count = number(n) + 1; });
  take(`\\b(?:at least|minimum(?: of)?)\\s+${NUM}\\b${notUnit}`, n => { count = number(n); });
  take(`\\b${NUM}\\s*(?:or more|\\+)(?=\\s)${notUnit}`, n => { count = number(n); });
  take('\\b(?:repeated|repeatedly|many|multiple|several)\\b', () => { count ||= MANY; });
  count = count < 2 ? 0 : Math.min(1000, count);

  // Two steps. "B after A" means A came first.
  let sides = [text], negated = false;
  const link = /\s(?:(?:that|which)\s+)?(?:(?:was|were|is|are)\s+)?(?:(?:immediately|shortly|soon|later)\s+)?(never followed by|not followed by|followed by|and then|then|after|before)\s/;
  const found = link.exec(text);
  if (found) {
    const rest = text.slice(found.index + found[0].length), next = link.exec(' ' + rest);
    const second = next ? (' ' + rest).slice(0, next.index) : rest;
    const one = read(text.slice(0, found.index), quoted, []), two = read(second, quoted, []);
    if (!empty(one) && !empty(two)) {
      sides = found[1] === 'after' ? [second, text.slice(0, found.index)] : [text.slice(0, found.index), second];
      negated = found[1].startsWith('n');
      if (next) ignored.push((' ' + rest).slice(next.index).trim());
    }
  }
  const [first, then] = sides.map(side => read(side, quoted, ignored));
  if (then) {
    // "failed logins followed by a success": the success is a login too.
    if (!then.action && then.outcome && !then.words.length && first.action) then.action = first.action;
    if (!first.action && first.outcome && !first.words.length && then.action) first.action = then.action;
  }
  const compares = !!then || !!count;
  if (compares && !same.length) same.push('host');
  if (then) for (const [key, field] of [['host', 'host'], ['user', 'user'], ['src_ip', 'ip']] as const) {
    if (!same.includes(key)) continue;
    if (first[field] && !then[field]) then[field] = first[field];
    else if (then[field] && !first[field]) first[field] = then[field];
  }
  return { first, ...(then ? { then } : {}), negated, same: compares ? same : [], minutes: minutes || DEFAULT_MINUTES, count, since, until, limited: false, ignored };
}

const empty = (s: Step) => !s.words.length && !s.alerted && !s.ip && !s.started_by && !FIELDS.some(f => s[f]);

/** Reads the conditions for one step. Anything that is not recognised becomes a text search, never a guess. */
function read(input: string, quoted: string[], ignored: string[]): Step {
  const step: Step = { words: [] };
  const resolve = (word: string) => word.startsWith('\u0001') ? quoted[Number(word.slice(1))] ?? '' : word;
  // Names and phrases of two words, reduced to the one word that the lists know.
  let text = (' ' + input + ' ').replace(/\s(?:microsoft|office|ms)[ -]?365(?=\s)/g, ' m365').replace(/\sentra id(?=\s)/g, ' entra')
    .replace(/\sdns (?:quer(?:y|ies)|lookups?|requests?)(?=\s)/g, ' dns');
  const take = (pattern: string, use: (value: string) => boolean) => {
    text = text.replace(new RegExp(pattern, 'g'), (whole, value: string) => use(resolve(value)) ? ' ' : whole);
  };
  const set = (field: Field | 'ip' | 'started_by', allowed: (v: string) => boolean = v => !known(v)) => (value: string) => {
    if (!value || !allowed(value)) return false;
    step[field] = value; return true;
  };
  text = text.replace(/(\s)(host|user|ip|source|severity|action|outcome|domain|country):(\S+)/g, (_, space, field: Field | 'ip', value: string) => { step[field] = resolve(value); return space; });
  take('\\b(?:started|launched|spawned|opened)\\s+(?:by|from)\\s+(?:(?:the|a|an|microsoft|ms)\\s+)*(\\S+)', value => {
    const name = value.replace(/\.exe$/, '');
    if (!name || known(name)) return false;
    step.started_by = PROGRAMS.get(name) ?? name; return true;
  });
  take(`\\b(?:(?:from|to|with|by|for|on)\\s+)?(?:the\\s+)?(?:(?:ip|address|ip address)\\s+)?(${IP})(?=\\s)`, set('ip'));
  take(`\\b(?:on|from|at|for|to)\\s+(?:the\\s+)?${MACHINE}\\s+(?:named\\s+|called\\s+)?(\\S+)`, set('host'));
  take('\\b(?:on|from|at)\\s+(?:the\\s+)?(\\S+)', set('host', looksLikeHost));
  take('\\b(?:by|for|from|as|of)\\s+(?:the\\s+)?(?:user|account|person)\\s+(?:named\\s+|called\\s+)?(\\S+)', set('user'));
  take('\\bby\\s+(\\S+)', set('user'));
  for (const token of text.split(/\s+/).filter(Boolean)) {
    const word = resolve(token);
    if (token !== word) { if (word) step.words.push(word); continue; }
    if (SEVERITY.has(word)) step.severity ??= word;
    else if (SOURCE.has(word)) step.source ??= SOURCE.get(word);
    else if (ACTION.has(word)) step.action ??= ACTION.get(word);
    else if (OUTCOME.has(word)) step.outcome ??= OUTCOME.get(word);
    else if (ALERTED.has(word)) step.alerted = true;
    else if (!STOP.has(word)) step.words.push(word);
  }
  if (step.action === 'email') { const at = step.words.findIndex(w => MAIL_RESULT.has(w)); if (at >= 0) step.outcome ??= step.words.splice(at, 1)[0]; }
  ignored.push(...step.words.splice(MAX_WORDS));
  return step;
}

type SQL = { sql: string; args: (string | number)[] };
const TEXT = ['message', 'host', 'user', 'process', 'command', 'src_ip', 'dst_ip', 'techniques'];
function stepSQL(step: Step, t: 'e' | 'n'): SQL {
  const parts: string[] = [], args: SQL['args'] = [];
  const add = (sql: string, ...values: SQL['args']) => { parts.push(sql); args.push(...values); };
  for (const field of FIELDS) if (step[field]) add(`${t}.${field}=? COLLATE NOCASE`, step[field]!);
  if (step.ip) add(`? IN (${t}.src_ip,${t}.dst_ip)`, step.ip);
  if (step.started_by) add(`instr(lower(${t}.parent),?)>0`, step.started_by);
  if (step.alerted) add(`${t}.risk>=55`);
  // One parameter for each word. The line break keeps a phrase from running across two fields.
  for (const word of step.words) add(`instr(lower(${TEXT.map(f => t + '.' + f).join("||char(10)||")}),?)>0`, word);
  return { sql: parts.join(' AND ') || '1=1', args };
}

/** The conditions for one plan, for the table alias e. Owner, scope and period are added by the caller. */
export function conditions(p: Plan): SQL {
  const own = stepSQL(p.first, 'e');
  if (!p.then && !p.count) return own;
  const absent = ABSENT.map(v => `'${v}'`).join(',');
  const linked = 'n.owner=e.owner AND n.sample=e.sample AND ' + p.same.map(f => `n.${f}=e.${f} COLLATE NOCASE`).join(' AND ');
  const usable = p.same.map(f => `lower(e.${f}) NOT IN (${absent})`).join(' AND ');
  const limit = (sign: '+' | '-') => `strftime('%Y-%m-%dT%H:%M:%fZ',e.timestamp,'${sign}${p.minutes} minutes')`;
  const earlier = `n.timestamp<e.timestamp AND n.timestamp>=${limit('-')}`, later = `n.timestamp>e.timestamp AND n.timestamp<=${limit('+')}`;
  const near = (what: string, when: string, step: SQL) => `(SELECT ${what} FROM events n WHERE ${linked} AND ${when} AND ${step.sql})`;
  const first = stepSQL(p.first, 'n');
  const all = (...list: SQL[]): SQL => ({ sql: '(' + [usable, ...list.map(s => s.sql)].join(' AND ') + ')', args: list.flatMap(s => s.args) });
  // The run counts the event itself, so N events reach the limit at the Nth.
  const run: SQL = { sql: near('count(*)', earlier, first) + '>=' + (p.count - 1), args: first.args };
  if (!p.then) return all(own, run);
  const then = stepSQL(p.then, 'n'), ownThen = stepSQL(p.then, 'e');
  const follows: SQL = { sql: (p.negated ? 'NOT ' : '') + 'EXISTS ' + near('1', later, then), args: then.args };
  if (p.negated) return p.count ? all(own, run, follows) : all(own, follows);
  if (p.count) return all(ownThen, { sql: near('count(*)', earlier, first) + '>=' + p.count, args: first.args });
  const a = all(own, follows), b = all(ownThen, { sql: 'EXISTS ' + near('1', earlier, first), args: first.args });
  return { sql: `(${a.sql} OR ${b.sql})`, args: [...a.args, ...b.args] };
}

const and = (items: string[]) => items.length > 1 ? items.slice(0, -1).join(', ') + ' and ' + items.at(-1) : items[0] ?? '';
const quote = (words: string[]) => and(words.map(w => `“${w}”`));
const duration = (minutes: number) => minutes % 1440 === 0 ? minutes / 1440 + (minutes === 1440 ? ' day' : ' days') :
  minutes % 60 === 0 ? minutes / 60 + (minutes === 60 ? ' hour' : ' hours') : minutes + (minutes === 1 ? ' minute' : ' minutes');
const stamp = (iso: string) => iso.slice(0, 16).replace('T', ' ') + ' UTC';

export function describeStep(s: Step): string {
  const noun = s.action === 'authentication' ? 'sign-ins' : s.action === 'process' ? s.started_by ? 'programs' : 'program starts' : s.action === 'network' ? 'network events' : s.action === 'email' ? 'emails' : s.action === 'dns' ? 'DNS queries' : s.action ? `“${s.action}” events` : 'events';
  const outcome = s.outcome === 'failure' ? 'failed' : s.outcome === 'success' ? 'successful' : MAIL_RESULT.has(s.outcome!) && s.action === 'email' ? s.outcome : s.outcome ? `“${s.outcome}”` : '';
  return [s.severity && s.severity + '-severity', outcome, s.source && (s.source === 'm365' ? 'Microsoft 365' : s.source[0].toUpperCase() + s.source.slice(1)), noun,
    s.alerted && 'that raised an alert', s.started_by && `started by a program with “${s.started_by}” in its name`, s.host && 'on computer ' + s.host,
    s.user && 'by account ' + s.user, s.ip && 'from or to address ' + s.ip, s.domain && 'about the domain ' + s.domain, s.country && 'from country ' + s.country.toUpperCase(), s.words.length && 'that mention ' + quote(s.words)].filter(Boolean).join(' ');
}

/** Says in plain words what the plan looks for. */
export function describe(p: Plan): string[] {
  const names = { host: 'computer', user: 'account', src_ip: 'source address' };
  const a = describeStep(p.first), b = p.then && describeStep(p.then), out: string[] = [];
  const within = 'within ' + duration(p.minutes), same = 'on the same ' + and(p.same.map(s => names[s])), run = `at least ${p.count} ${a}`;
  const tie = p.same.includes('host') ? same : same.replace('on the', 'with the');
  if (!b) out.push(p.count ? `Shows each event that completes a run of ${run} ${within} ${tie}.` : `Shows ${a}.`);
  else if (p.negated) out.push(`Shows ${p.count ? 'the end of a run of ' + run : a} with no ${b} ${within} afterwards ${tie}.`);
  else if (p.count) out.push(`Shows ${b} that came ${within} after ${run} ${tie}.`);
  else out.push(`Shows ${a} and the ${b} that came ${within} afterwards ${tie}.`);
  if (p.limited) out.push(`Covers the last ${COMPARE_DAYS} days, because comparing events needs a period. Name one to change it.`);
  else if (p.since && p.until) out.push(`Covers ${stamp(p.since)} to ${stamp(p.until)}.`);
  else if (p.since) out.push(`Covers the time since ${stamp(p.since)}.`);
  else if (p.until) out.push(`Covers the time before ${stamp(p.until)}.`);
  if (p.ignored.length) out.push(`Not used: ${quote(p.ignored)}.`);
  return out;
}
