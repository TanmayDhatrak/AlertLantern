import { replay, note, signIn, started } from './practice';
import type { SavedRule } from './custom-rules';

// Live practice. Records arrive while a clock runs, and what the person does decides which later steps still happen.
// Nothing is stored: each request sends the actions so far, and the whole drill is replayed from the start. All
// people, computers and addresses are made up, and no action here reaches a real system.
export const DO = { isolate: 'Take off the network', disable: 'Disable account', block: 'Block address', ask: 'Ask', attack: 'Declare an incident', alarm: 'Close as false alarm' } as const;
type Do = keyof typeof DO;
export type DrillAction = { do: Do; on: string; at: number };
type Step = { key: string; at: number; event: Record<string, unknown>;
  /** What this step costs if it happens, in points of damage. */
  harm?: number; what?: string;
  /** Actions that prevent this step when they come first, and earlier steps it depends on. */
  stops?: string[]; needs?: string[]; tip?: string };
type Drill = { id: string; title: string; level: 'Starter' | 'Intermediate' | 'Advanced'; brief: string; lesson: string; length: number; verdict: 'attack' | 'alarm';
  computers: string[]; accounts: string[]; addresses: string[]; people: { id: string; name: string; reply: string }[];
  steps: Step[]; needless: Record<string, string> };

export const REPLY_AFTER = 45;
const DAY = Date.UTC(2026, 9, 6, 9);
const cloud = (UserId: string, Operation: string, ClientIP: string, Parameters: Record<string, string> = {}) =>
  ({ source: 'm365', Workload: 'Exchange', Operation, UserId, ClientIP, ResultStatus: 'Succeeded', Parameters: Object.entries(Parameters).map(([Name, Value]) => ({ Name, Value })) });
const entra = (userPrincipalName: string, ipAddress: string, countryOrRegion: string, errorCode = 0) =>
  ({ userPrincipalName, ipAddress, appDisplayName: 'Outlook on the web', status: { errorCode }, location: { countryOrRegion } });

export const drills: Drill[] = [
  {
    id: 'locked-files', title: 'Files are being locked', level: 'Starter', length: 1200, verdict: 'attack',
    brief: 'You are alone on the morning shift when an alert arrives from a computer in accounting. Find out what is going on and stop it before the shared files are lost.',
    lesson: 'Cut off the computer where the damage happens. Disabling an account stops new sign-ins, but programs that already run keep running.',
    computers: ['PC-ACC-4', 'FILES-9', 'FILES-10', 'APP-2', 'BACKUP-1'], accounts: ['svc-scan', 'dana.admin', 'erin.ops'], addresses: ['198.51.100.63', '198.51.100.8'],
    people: [{ id: 'dana.admin', name: 'Dana, administrator', reply: 'The task on APP-2 is mine. Approved change CHG-2091, installing updates tonight. I have not touched anything in accounting.' },
      { id: 'print-team', name: 'The print team, who own svc-scan', reply: 'svc-scan only puts scans into folders. It should never run programs or use other servers.' }],
    needless: { 'isolate:APP-2': 'APP-2 only had an approved maintenance task. Taking it offline stopped the business for nothing.', 'isolate:BACKUP-1': 'BACKUP-1 was healthy. Cutting it off also cut off the backups you need now.',
      'disable:dana.admin': 'Dana’s work was approved. The account is needed to restore the files.', 'disable:erin.ops': 'Erin only signed in as usual.', 'block:198.51.100.8': 'This is Dana’s normal address.' },
    steps: [
      { key: 'backup', at: 0, event: note('BACKUP-1', 'Nightly backup finished', { user: 'svc-backup' }) },
      { key: 'erin', at: 60, event: signIn('PC-OPS-3', 'erin.ops', '198.51.100.31', 'success') },
      { key: 'first', at: 90, event: started('PC-ACC-4', 'svc-scan', 'enc', ['sh', 'cmd.exe'], 'powershell.exe', 'powershell.exe -NoProfile -EncodedCommand AAAA') },
      { key: 'dana', at: 170, event: started('APP-2', 'dana.admin', 'patch', ['adm', 'cmd.exe'], 'schtasks.exe', 'schtasks /create /tn Updates /tr update.cmd /sc once /st 22:00') },
      { key: 'who', at: 210, event: started('PC-ACC-4', 'svc-scan', 'grp', ['enc', 'powershell.exe'], 'net.exe', 'net group "Domain Admins" /domain') },
      { key: 'move', at: 360, harm: 10, what: 'The attacker reached the file server FILES-9', stops: ['isolate:PC-ACC-4', 'disable:svc-scan', 'isolate:FILES-9'], tip: 'Taking PC-ACC-4 off the network or disabling svc-scan in the first minutes would have ended the attack here.',
        event: { ...started('FILES-9', 'svc-scan', 'remote', ['svc', 'services.exe'], 'psexesvc.exe', 'psexec.exe -s cmd'), src_ip: '198.51.100.63' } },
      { key: 'av', at: 500, harm: 10, what: 'Virus protection on FILES-9 was turned off', needs: ['move'], stops: ['isolate:FILES-9'], tip: 'Only taking FILES-9 off the network helps from here on. The program already runs there.',
        event: { host: 'FILES-9', source: 'windows', event_id: 5001, provider: 'Microsoft-Windows-Windows Defender', user: 'svc-scan', message: 'Real-time protection was disabled' } },
      { key: 'copies', at: 660, harm: 20, what: 'The saved copies on FILES-9 were deleted', needs: ['move'], stops: ['isolate:FILES-9'], tip: 'Without these copies, the files can only come back from BACKUP-1.',
        event: started('FILES-9', 'svc-scan', 'vss', ['remote', 'cmd.exe'], 'vssadmin.exe', 'vssadmin delete shadows /all /quiet') },
      { key: 'lock', at: 840, harm: 30, what: 'Files on FILES-9 were locked', needs: ['move'], stops: ['isolate:FILES-9'], tip: 'Fourteen minutes passed between the first alert and the first locked file. This is a typical order of steps.',
        event: note('FILES-9', '1240 files renamed to *.locked within one minute', { user: 'svc-scan' }) },
      { key: 'spread', at: 1000, harm: 30, what: 'The attack spread to FILES-10', needs: ['move'], stops: ['isolate:FILES-9', 'disable:svc-scan', 'isolate:FILES-10'], tip: 'Disabling svc-scan would have stopped this step, because it needed a new sign-in.',
        event: { ...started('FILES-10', 'svc-scan', 'remote2', ['svc2', 'services.exe'], 'psexesvc.exe', 'psexec.exe -s cmd'), src_ip: '198.51.100.90' } },
      { key: 'done', at: 1150, event: note('APP-2', 'Maintenance window confirmed for tonight. Approved change CHG-2091', { user: 'dana.admin' }) },
    ],
  },
  {
    id: 'lunch-prompts', title: 'Prompts at lunch', level: 'Intermediate', length: 1080, verdict: 'attack',
    brief: 'It is lunchtime. Sign-in and mail records from Microsoft 365 are coming in. One of the accounts may be in the wrong hands. Decide which one, and act before it is used against customers.',
    lesson: 'Blocking an address only delays an attacker, who can come back from another one. Disabling the account ends the access.',
    computers: [], accounts: ['hana.finance@northwind.example', 'leo.sales@northwind.example'], addresses: ['203.0.113.50', '203.0.113.77', '198.51.100.20', '198.51.100.71'],
    people: [{ id: 'hana.finance@northwind.example', name: 'Hana, finance', reply: 'My phone kept asking me to approve a sign-in during lunch. I refused a few times and then approved it so that it would stop. I am in the office, not abroad.' },
      { id: 'leo.sales@northwind.example', name: 'Leo, sales', reply: 'Yes, that is me. I am visiting a customer in France today and my phone switched networks.' }],
    needless: { 'disable:leo.sales@northwind.example': 'Leo was travelling and signed in normally. The account was locked during a customer visit.', 'block:198.51.100.20': 'This is the office address. Blocking it kept everyone in the office out.', 'block:198.51.100.71': 'This is the address Leo used at the customer.' },
    steps: [
      { key: 'hana', at: 0, event: entra('hana.finance@northwind.example', '198.51.100.20', 'DE') },
      { key: 'leo', at: 30, event: entra('leo.sales@northwind.example', '198.51.100.20', 'DE') },
      { key: 'mail', at: 80, event: { source: 'email', sender: 'billing@northwlnd.example', recipient: 'hana.finance@northwind.example', subject: 'Please confirm your sign-in', action: 'delivered' } },
      ...[190, 215, 245].map((at, i): Step => ({ key: 'mfa' + i, at, event: entra('hana.finance@northwind.example', '203.0.113.50', 'NZ', 500121) })),
      { key: 'leo2', at: 270, event: entra('leo.sales@northwind.example', '198.51.100.71', 'FR') },
      { key: 'in', at: 300, harm: 10, what: 'The attacker signed in as Hana', stops: ['disable:hana.finance@northwind.example', 'block:203.0.113.50'], tip: 'Three refused prompts in a row are a warning in themselves. The password is already known to someone.',
        event: entra('hana.finance@northwind.example', '203.0.113.50', 'NZ') },
      { key: 'rule', at: 430, harm: 20, what: 'A hidden mailbox rule was created', needs: ['in'], stops: ['disable:hana.finance@northwind.example', 'block:203.0.113.50'], tip: 'The rule hides answers from customers, so Hana would not notice what is sent in her name.',
        event: cloud('hana.finance@northwind.example', 'New-InboxRule', '203.0.113.50', { Name: '..', SubjectContainsWords: 'invoice;payment', MoveToFolder: 'RSS Feeds', MarkAsRead: 'True' }) },
      { key: 'send', at: 600, harm: 35, what: 'Customers received false bank details', needs: ['in'], stops: ['disable:hana.finance@northwind.example'], tip: 'The attacker had a new address by now. Only disabling the account stops this step.',
        event: { ...cloud('hana.finance@northwind.example', 'Send', '203.0.113.77'), message: 'Send: 38 customers received “Our new bank details”' } },
      { key: 'app', at: 760, harm: 15, what: 'An app received lasting access to the mailbox', needs: ['in'], stops: ['disable:hana.finance@northwind.example'], tip: 'Such an app keeps its access even after a new password. Check approved apps after every stolen account.',
        event: { source: 'm365', Workload: 'AzureActiveDirectory', Operation: 'Consent to application.', UserId: 'hana.finance@northwind.example', ClientIP: '203.0.113.77', ResultStatus: 'Success', ObjectId: 'Mail Backup Helper' } },
      { key: 'copy', at: 920, harm: 20, what: 'The mailbox was copied', needs: ['in'], stops: ['disable:hana.finance@northwind.example'], tip: 'Everything in the mailbox now counts as known to the attacker.',
        event: { ...cloud('hana.finance@northwind.example', 'MailItemsAccessed', '203.0.113.77'), message: 'MailItemsAccessed: 5120 messages downloaded' } },
    ],
  },
  {
    id: 'new-tool', title: 'Alerts from every desk', level: 'Advanced', length: 900, verdict: 'alarm',
    brief: 'High alerts arrive from one office computer after another, always with the same account. It looks like an attack that spreads. Check the facts before you cut anyone off.',
    lesson: 'The same strong alert on many computers can be an attack or a rollout. An approved change that names the account, the source and the time settles it. Asking takes a minute.',
    computers: ['PC-11', 'PC-12', 'PC-13', 'DEPLOY-1'], accounts: ['svc-deploy', 'dana.admin'], addresses: ['198.51.100.44'],
    people: [{ id: 'dana.admin', name: 'Dana, administrator', reply: 'That is our inventory rollout. Approved change CHG-2104, account svc-deploy, from DEPLOY-1, all office computers, starting at nine. The tool sends its commands encoded.' },
      { id: 'mia.office', name: 'Mia, who works on PC-12', reply: 'I am just writing a letter. I have not noticed anything.' }],
    needless: Object.fromEntries([...['PC-11', 'PC-12', 'PC-13', 'DEPLOY-1'].map(c => ['isolate:' + c, `${c} was doing approved work. Someone could not use it for nothing.`]),
      ['disable:svc-deploy', 'The approved rollout stopped halfway.'], ['disable:dana.admin', 'Dana was doing approved work.'], ['block:198.51.100.44', 'This is the address of DEPLOY-1. The approved rollout stopped halfway.']]),
    steps: [
      { key: 'change', at: 0, event: note('DEPLOY-1', 'Approved change CHG-2104 started: inventory tool for all office computers, account svc-deploy', { user: 'dana.admin' }) },
      ...['PC-11', 'PC-12', 'PC-13'].flatMap((host, i): Step[] => [
        { key: 'in' + i, at: 80 + i * 180, event: signIn(host, 'svc-deploy', '198.51.100.44', 'success') },
        { key: 'run' + i, at: 100 + i * 180, event: started(host, 'svc-deploy', 'inv' + i, ['agent' + i, 'deployagent.exe'], 'powershell.exe', 'powershell.exe -NonInteractive -EncodedCommand BBBB') },
        { key: 'ok' + i, at: 130 + i * 180, event: note(host, 'Inventory tool installed. Approved change CHG-2104', { user: 'svc-deploy' }) }]),
      { key: 'end', at: 780, event: note('DEPLOY-1', 'Rollout finished on 3 of 3 computers. Approved change CHG-2104 closed', { user: 'dana.admin' }) },
    ],
  },
];

const find = (id: string) => drills.find(d => d.id === id) ?? null;
export const drillList = () => drills.map(({ id, title, level, brief, length }) => ({ id, title, level, brief, length }));
/** What the person may do. The list never says which choice is right. */
export function drillStart(id: string) {
  const d = find(id);
  return d && { id, kind: 'drill', title: d.title, level: d.level, brief: d.brief, length: d.length, start: new Date(DAY).toISOString(),
    choices: { isolate: d.computers, disable: d.accounts, block: d.addresses, ask: d.people.map(({ id, name }) => ({ id, name })) } };
}

function readActions(d: Drill, input: unknown, now: number): DrillAction[] {
  const allowed: Record<Do, string[]> = { isolate: d.computers, disable: d.accounts, block: d.addresses, ask: d.people.map(p => p.id), attack: [''], alarm: [''] };
  const out: DrillAction[] = [];
  for (const item of Array.isArray(input) ? input.slice(0, 60) : []) {
    const { do: act, on = '', at } = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    if (typeof act !== 'string' || !Object.hasOwn(DO, act) || typeof on !== 'string' || !allowed[act as Do].includes(on)) continue;
    if (typeof at !== 'number' || !Number.isFinite(at) || at < 0 || at > now) continue;
    if (!out.some(a => a.do === act && a.on === on)) out.push({ do: act as Do, on, at });
  }
  out.sort((a, b) => a.at - b.at);
  // The verdict ends the shift. Nothing can be done after it.
  const verdict = out.findIndex(a => a.do === 'attack' || a.do === 'alarm');
  return verdict < 0 ? out : out.slice(0, verdict + 1);
}

/** Replays a drill up to `at` seconds with the actions so far. The verdict or the end of the time brings the result. */
export function playDrill(id: string, input: unknown, at: unknown, custom: SavedRule[] = []) {
  const d = find(id);
  if (!d) return null;
  const now = Math.min(d.length, Math.max(0, typeof at === 'number' && Number.isFinite(at) ? at : 0)), actions = readActions(d, input, now);
  const verdict = actions.find(a => a.do === 'attack' || a.do === 'alarm'), finished = !!verdict || now >= d.length;
  const steps = [...d.steps].sort((a, b) => a.at - b.at), stoppedBy = new Map<string, DrillAction>();
  for (const s of steps) {
    const cause = actions.find(a => a.at <= s.at && s.stops?.includes(a.do + ':' + a.on)) ?? s.needs?.map(n => stoppedBy.get(n)).find(Boolean);
    if (cause) stoppedBy.set(s.key, cause);
  }
  // After the verdict the rest plays out, so the result shows what was still going on.
  const until = finished ? d.length : now, happened = steps.filter(s => !stoppedBy.has(s.key) && s.at <= until);
  const records = replay(happened.map(s => ({ key: s.key, time: DAY + s.at * 1000, event: s.event })), custom).map((r, i) => ({ ...r, at: happened[i].at, later: happened[i].at > now }));
  const replies = actions.filter(a => a.do === 'ask' && a.at + REPLY_AFTER <= until).map(a => ({ at: a.at + REPLY_AFTER, name: d.people.find(p => p.id === a.on)!.name, text: d.people.find(p => p.id === a.on)!.reply }));
  // The next moment at which anything can change, so the page asks only when there is something to show.
  const coming = [...steps.filter(s => !stoppedBy.has(s.key)).map(s => s.at), ...actions.filter(a => a.do === 'ask').map(a => a.at + REPLY_AFTER), d.length].filter(t => t > now);
  return { id, now, length: d.length, finished, records, replies, actions, next: finished ? null : Math.min(...coming), result: finished ? score(d, actions, stoppedBy, records) : null };
}

type Part = { name: string; points: number; of: number; why: string };
function score(d: Drill, actions: DrillAction[], stoppedBy: Map<string, DrillAction>, records: { at: number; risk: number; key: string }[]) {
  const contain = actions.filter(a => ['isolate', 'disable', 'block'].includes(a.do)), needless = contain.filter(a => Object.hasOwn(d.needless, a.do + ':' + a.on));
  const verdict = actions.find(a => a.do === 'attack' || a.do === 'alarm')?.do, right = verdict === d.verdict, asked = actions.filter(a => a.do === 'ask'), parts: Part[] = [];
  const damage = d.steps.filter(s => s.harm).map(s => ({ what: s.what!, harm: s.harm!, prevented: stoppedBy.has(s.key), at: s.at, by: stoppedBy.has(s.key) ? `${DO[stoppedBy.get(s.key)!.do]}: ${stoppedBy.get(s.key)!.on}` : null, tip: s.tip ?? '' }));
  if (d.verdict === 'attack') {
    const total = damage.reduce((sum, s) => sum + s.harm, 0), saved = damage.filter(s => s.prevented).reduce((sum, s) => sum + s.harm, 0);
    parts.push({ name: 'Damage prevented', points: Math.round(60 * saved / total), of: 60, why: `${damage.filter(s => s.prevented).length} of ${damage.length} harmful steps did not happen.` });
    const first = records.find(r => r.risk >= 55)?.at ?? 0, useful = [...new Set(stoppedBy.values())].map(a => a.at).sort((a, b) => a - b)[0];
    const wait = useful === undefined ? null : Math.max(0, useful - first);
    // Full points within two minutes, none after ten.
    parts.push({ name: 'Speed', points: wait === null ? 0 : Math.round(20 * Math.min(1, Math.max(0, (600 - wait) / 480))), of: 20, why: wait === null ? 'No action stopped a step of the attack.' : `Your first useful action came ${wait < 60 ? Math.round(wait) + ' seconds' : Math.round(wait / 60) + ' minutes'} after the first alert.` });
    parts.push({ name: 'Verdict', points: right ? 10 : 0, of: 10, why: right ? 'You called it an attack.' : verdict ? 'It was a real attack, not a false alarm.' : 'You gave no verdict. Others need to know that this is an attack.' });
    parts.push({ name: 'Care', points: Math.max(0, 10 - 5 * needless.length), of: 10, why: needless.length ? needless.map(a => d.needless[a.do + ':' + a.on]).join(' ') : 'You did not cut off anyone who had nothing to do with it.' });
  } else {
    const before = asked.length > 0;
    parts.push({ name: 'Verdict', points: right ? 50 : 0, of: 50, why: right ? 'You recognized approved work.' : verdict ? 'It was approved work, not an attack.' : 'You gave no verdict, so the alerts stay open for the next shift.' });
    parts.push({ name: 'Checked first', points: before ? 20 : 0, of: 20, why: before ? 'You asked before you decided.' : 'You asked nobody. A minute of asking protects you from closing a real attack.' });
    parts.push({ name: 'Care', points: Math.max(0, 30 - 15 * needless.length), of: 30, why: needless.length ? needless.map(a => d.needless[a.do + ':' + a.on]).join(' ') : 'You did not interrupt anyone’s work.' });
  }
  return { score: parts.reduce((sum, p) => sum + p.points, 0), verdict: verdict ?? null, right, parts, damage, lesson: d.lesson };
}
