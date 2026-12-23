import type { Evidence, SecurityEvent } from './types';
import { WINDOW_MS } from './context-signals';
import { identity, origin } from './identity';
import { computer } from './services';
import { domainName, mailDomain, mailFields, MFA_DENIED, parentDomain } from './online-logs';

// Checks for cloud sign-ins, email and DNS. All of them are fixed rules written by hand and explained in the evidence.
// A single odd fact stays below the alert threshold of 55. Limits are starting points and have not been tuned on real logs.
const MINUTE = 60_000;
export type SignIn = { timestamp: string; user: string; country: string; src_ip: string; sample: boolean };
export type Lookup = { timestamp: string; host: string; src_ip: string; domain: string; outcome: string; sample: boolean };

export const TRAVEL_HOURS = 3;
export const SIGNIN_DAYS = 30;
const KNOWN_SIGNINS = 10;
const MFA_PROMPTS = 3;
export const MFA_SIGNAL = 'Sign-in approved after repeated prompts';
export const TRAVEL_SIGNAL = 'Sign-ins from two countries close together';
export const COUNTRY_SIGNAL = 'First sign-in from this country';
export const TUNNEL_SIGNAL = 'Possible data transfer hidden in DNS queries';
export const GENERATED_SIGNAL = 'Many DNS queries for names that do not exist';
export const LONG_NAME_SIGNAL = 'Unusually long DNS name';
export const PROGRAM_SIGNAL = 'Email attachment that can run a program';
export const MACRO_SIGNAL = 'Email attachment that can hold macros';
export const LOOKALIKE_SIGNAL = 'Sender domain imitates your own';
export const SPOOF_SIGNAL = 'Email pretends to come from your own domain';
export const REPLY_SIGNAL = 'Replies go to a different private mailbox';
export const ONLINE_SIGNALS = [MFA_SIGNAL, TRAVEL_SIGNAL, COUNTRY_SIGNAL, TUNNEL_SIGNAL, GENERATED_SIGNAL, LONG_NAME_SIGNAL,
  PROGRAM_SIGNAL, MACRO_SIGNAL, LOOKALIKE_SIGNAL, SPOOF_SIGNAL, REPLY_SIGNAL];

const account = (value: string) => identity(value).toLowerCase();

/** `recent` holds the last ten minutes of sign-ins, `earlier` the successful ones with a known country in the last 30 days. */
export function signInSignals(event: SecurityEvent, recent: SecurityEvent[], earlier: SignIn[]): Evidence[] {
  const user = account(event.user), out: Evidence[] = [];
  if (event.action !== 'authentication' || event.outcome !== 'success' || !user) return out;
  const at = Date.parse(event.timestamp);
  const own = recent.filter(e => e !== event && e.sample === event.sample && account(e.user) === user && e.timestamp <= event.timestamp && Date.parse(e.timestamp) >= at - WINDOW_MS);
  const prompts = own.filter(e => e.outcome === 'failure' && e.message?.startsWith(MFA_DENIED)).map(e => e.timestamp);
  // The first sign-in after the prompts is reported. Later ones need new prompts.
  const reported = own.filter(e => e.outcome === 'success' && prompts.filter(t => t <= e.timestamp).length >= MFA_PROMPTS).reduce((last, e) => e.timestamp > last ? e.timestamp : last, '');
  const denied = prompts.filter(t => t > reported).length;
  if (denied >= MFA_PROMPTS) out.push({ engine: 'identity', title: MFA_SIGNAL, score: 88, technique: 'T1621',
    detail: `${denied} approval prompts were not accepted in the 10 minutes before this sign-in succeeded. Ask the person whether they approved it. Attackers who know the password send prompts until someone taps yes.` });
  if (!event.country) return out;
  const mine = earlier.filter(s => s.sample === event.sample && account(s.user) === user && s.country && s.timestamp < event.timestamp && Date.parse(s.timestamp) >= at - SIGNIN_DAYS * 86_400_000);
  // Someone who often switches between two countries, for example through a VPN, is known in both.
  if (!mine.length || mine.some(s => s.country === event.country)) return out;
  const last = mine.reduce((a, b) => b.timestamp > a.timestamp ? b : a), minutes = Math.round((at - Date.parse(last.timestamp)) / MINUTE);
  if (minutes <= TRAVEL_HOURS * 60) out.push({ engine: 'identity', title: TRAVEL_SIGNAL, score: 72, technique: 'T1078.004',
    detail: `This account signed in from ${last.country} and ${minutes} minutes later from ${event.country}, where it has not been seen in ${SIGNIN_DAYS} days. A VPN or mobile network can also cause this.` });
  else if (mine.length >= KNOWN_SIGNINS) out.push({ engine: 'identity', title: COUNTRY_SIGNAL, score: 45,
    detail: `${mine.length} earlier sign-ins in ${SIGNIN_DAYS} days came from ${[...new Set(mine.map(s => s.country))].sort().join(', ')}, none from ${event.country}. Check travel plans.` });
  return out;
}

const TUNNEL_NAMES = 20;
const TUNNEL_LENGTH = 24;
const MISSING_NAMES = 25;
const LONG_LABELS = 70;
const client = (e: { host: string; src_ip: string }) => computer(e.host).toLowerCase() || origin(e.src_ip);

/** `lookups` holds earlier DNS queries. Each burst is reported once, by the query that reaches the limit. */
export function dnsSignals(event: SecurityEvent, lookups: Lookup[]): Evidence[] {
  const name = event.action === 'dns' ? domainName(event.domain ?? '') : '';
  if (!name || name.endsWith('.arpa')) return [];
  const out: Evidence[] = [], who = client(event), at = Date.parse(event.timestamp), parent = parentDomain(name);
  const hidden = name.length - parent.length - 1;
  const near = who ? lookups.filter(l => l.sample === event.sample && client(l) === who && l.timestamp <= event.timestamp && Date.parse(l.timestamp) >= at - WINDOW_MS) : [];
  if (hidden >= TUNNEL_LENGTH) {
    const seen = new Set(near.filter(l => l.domain.length - parent.length - 1 >= TUNNEL_LENGTH && parentDomain(l.domain) === parent).map(l => l.domain));
    if (!seen.has(name) && seen.size === TUNNEL_NAMES - 1) out.push({ engine: 'dns', title: TUNNEL_SIGNAL, score: 78, technique: 'T1071.004',
      detail: `${TUNNEL_NAMES} different long names under ${parent} from one computer within 10 minutes. Data can be carried out inside such names. Some antivirus and content services also use long names, so check who owns the domain.` });
  }
  if (event.outcome === 'nxdomain') {
    const missing = new Set(near.filter(l => l.outcome === 'nxdomain' && !l.domain.endsWith('.arpa')).map(l => parentDomain(l.domain)));
    if (!missing.has(parent) && missing.size === MISSING_NAMES - 1) out.push({ engine: 'dns', title: GENERATED_SIGNAL, score: 66, technique: 'T1568.002',
      detail: `${MISSING_NAMES} different domains that do not exist, asked for by one computer within 10 minutes. Some malware tries many invented names to find its owner. A wrong DNS setting can look the same.` });
  }
  if (hidden >= LONG_LABELS && !out.length) out.push({ engine: 'dns', title: LONG_NAME_SIGNAL, score: 35, detail: `The part before ${parent} is ${hidden} characters long. One long name is common for content services. Look for many of them.` });
  return out;
}

const PROGRAMS = /\.(?:exe|scr|js|jse|vbs|vbe|wsf|wsh|hta|lnk|bat|cmd|ps1|iso|img|vhdx?|msi|msix|jar|com|pif|cpl|xll|one|chm)$/i;
const MACROS = /\.(?:docm|dotm|xlsm|xlam|xltm|pptm|ppam)$/i;
const PRIVATE_MAIL = new Set(['gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'yahoo.com', 'icloud.com', 'aol.com', 'proton.me', 'protonmail.com', 'gmx.com', 'gmx.net', 'mail.com', 'yandex.com']);
/** Characters that look alike on screen become the same letter. */
const shape = (value: string) => value.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/[1i]/g, 'l').replace(/5/g, 's').replace(/-/g, '');
/** Whether one added, missing, changed or swapped character separates two names. */
function oneEdit(a: string, b: string): boolean {
  if (Math.abs(a.length - b.length) > 1) return false;
  let start = 0, enda = a.length, endb = b.length;
  while (start < Math.min(enda, endb) && a[start] === b[start]) start++;
  while (enda > start && endb > start && a[enda - 1] === b[endb - 1]) { enda--; endb--; }
  const x = a.slice(start, enda), y = b.slice(start, endb);
  return x.length <= 1 && y.length <= 1 || x.length === 2 && y.length === 2 && x[0] === y[1] && x[1] === y[0];
}
export function imitates(sender: string, own: string): boolean {
  if (!sender || !own || sender === own || sender.endsWith('.' + own) || own.endsWith('.' + sender)) return false;
  const a = parentDomain(sender), b = parentDomain(own), x = a.split('.')[0], y = b.split('.')[0];
  if (a === b || PRIVATE_MAIL.has(b) || y.length < 5) return false;
  return x === y ? false : shape(x) === shape(y) || oneEdit(x, y);
}

export function mailSignals(event: SecurityEvent): Evidence[] {
  const mail = event.action === 'email' ? mailFields(event.raw) : null;
  if (!mail) return [];
  const out: Evidence[] = [], from = mailDomain(mail.from), own = mailDomain(mail.to), reply = mailDomain(mail.replyTo);
  // The gateway already stopped it, so nobody can open it. Keep it as context.
  const add = (title: string, score: number, detail: string, technique?: string) =>
    out.push({ engine: 'email', title, score: mail.stopped ? Math.min(35, score) : score, detail: detail + (mail.stopped ? ' The mail gateway stopped this email.' : ''), ...(technique ? { technique } : {}) });
  const program = mail.attachments.find(a => PROGRAMS.test(a)), macro = mail.attachments.find(a => MACROS.test(a));
  if (program) add(PROGRAM_SIGNAL, 72, `The attachment ${program} starts a program or script when it is opened. Ask whether the recipient opened it.`, 'T1566.001');
  else if (macro) add(MACRO_SIGNAL, 45, `The attachment ${macro} can run small programs inside a document. Check whether the recipient expected it.`, 'T1566.001');
  if (from && from === own && mail.dmarc === 'fail') add(SPOOF_SIGNAL, 74, `The sender claims to be from ${own}, but the domain check (DMARC) failed. A forgotten mailing service can also cause this.`, 'T1566');
  else if (imitates(from, own)) add(LOOKALIKE_SIGNAL, 78, `${from} looks almost like ${own} but is a different domain. Confirm the sender by phone before anyone replies or pays.`, 'T1566');
  if (reply && reply !== from && PRIVATE_MAIL.has(reply) && !PRIVATE_MAIL.has(from)) add(REPLY_SIGNAL, 40, `The email comes from ${from}, but answers go to an address at ${reply}.`);
  return out;
}
