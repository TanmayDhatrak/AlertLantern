import { MAIL, M365 } from './services';

// Reads three kinds of records that have no common layout: Microsoft 365 sign-ins and audit records, email gateway
// records, and DNS queries. Each becomes the same plain fields as every other log. Nothing is looked up online.
type Fields = Record<string, unknown>;
export type Known = { source: string; action: string; outcome: string; host: string; user: string; src: string; message: string;
  /** Two-letter country code, only when the log itself names one. */
  country: string;
  /** The name a DNS query asked for, or the domain an email came from. */
  domain: string };

const text = (value: unknown): string => typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? String(value).trim() : '';
const object = (value: unknown): Fields => value && typeof value === 'object' && !Array.isArray(value) ? value as Fields : {};
/** Reads "a.b" as a dotted name or as nested objects. */
export function pick(row: Fields, ...paths: string[]): unknown {
  for (const path of paths) {
    let value: unknown = row;
    for (const part of Object.hasOwn(row, path) ? [path] : path.split('.')) value = value && typeof value === 'object' && Object.hasOwn(value, part) ? (value as Fields)[part] : undefined;
    if (value !== undefined && value !== null && value !== '') return value;
  }
  return undefined;
}
const first = (row: Fields, ...paths: string[]) => { const v = pick(row, ...paths); return text(Array.isArray(v) ? v[0] : v); };

/** An address without its port: "198.51.100.4:50123" and "[2001:db8::1]:443". */
const address = (value: string) => value.replace(/^\[([\da-f:.]+)\](?::\d+)?$/i, '$1').replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1');
const country = (value: string) => /^[a-z]{2}$/i.test(value) ? value.toUpperCase() : '';
export const domainName = (value: string) => {
  const name = value.trim().toLowerCase().replace(/\.$/, '');
  return name.length <= 253 && /^[a-z0-9_*-]+(?:\.[a-z0-9_-]+)*$/.test(name) ? name : '';
};
// Registries that hand out names one level lower. Without them, all of example.co.uk would look like one owner.
const SECOND_LEVEL = new Set('co com org net gov ac edu gob nom or ne go'.split(' '));
/** The registered part of a name, such as example.com. An approximation without the public suffix list. */
export function parentDomain(name: string): string {
  const parts = name.split('.');
  const keep = parts.length > 2 && parts.at(-1)!.length === 2 && SECOND_LEVEL.has(parts.at(-2)!) ? 3 : 2;
  return parts.slice(-keep).join('.');
}
/** "Billing <billing@example.com>" and "billing@example.com" both give the address. */
export const mailbox = (value: string) => (/<([^<>\s]+@[^<>\s]+)>/.exec(value)?.[1] ?? value).trim().toLowerCase();
export const mailDomain = (value: string) => domainName(mailbox(value).split('@')[1] ?? '');

export const MFA_DENIED = 'Extra sign-in approval was not given';
// The user was asked for another step. This is not a wrong password and must not count as a failed sign-in.
const INTERRUPTED = new Set(['50055', '50072', '50074', '50076', '50079', '50097', '50125', '50129', '50140', '50144', '50203', '65001']);
const FAILURES: Record<string, string> = { '50126': 'Wrong password', '50053': 'Account locked', '50057': 'Account disabled',
  '500121': MFA_DENIED, '53003': 'Blocked by an access policy', '50034': 'Account does not exist' };

/** Audit records keep their details in lists of name and value. */
function details(row: Fields): string {
  const out: string[] = [];
  for (const key of ['Parameters', 'ModifiedProperties', 'ExtendedProperties']) {
    const list = row[key];
    if (!Array.isArray(list)) continue;
    for (const item of list.slice(0, 20)) {
      const { Name, Value, NewValue } = object(item), name = text(Name), value = text(Value) || text(NewValue);
      if (name && value) out.push(name.slice(0, 80) + '=' + value.slice(0, 300));
    }
  }
  return out.join('; ').slice(0, 4000);
}

function microsoft365(row: Fields): Known | null {
  const named = ['m365', 'office365', 'o365', 'microsoft365', 'microsoft 365', 'entra', 'azuread'].includes(first(row, 'source', 'product').toLowerCase());
  const inner = object(row.properties), signin = first(inner, 'userPrincipalName') ? inner : row;
  const status = object(signin.status), operation = first(row, 'Operation');
  if (first(signin, 'userPrincipalName') && (status.errorCode !== undefined || first(signin, 'appDisplayName', 'clientAppUsed'))) {
    const code = text(status.errorCode) || '0', where = country(first(signin, 'location.countryOrRegion', 'location')), app = first(signin, 'appDisplayName');
    const outcome = code === '0' ? 'success' : INTERRUPTED.has(code) ? 'interrupted' : 'failure';
    const said = code === '0' ? 'Sign-in accepted' : outcome === 'interrupted' ? 'Sign-in needs another step' : FAILURES[code] ?? 'Sign-in rejected, code ' + code.slice(0, 12);
    return { source: 'm365', action: 'authentication', outcome, host: M365, user: first(signin, 'userPrincipalName').toLowerCase(),
      src: address(first(signin, 'ipAddress', 'callerIpAddress')), country: where, domain: '',
      message: [said, app && 'app ' + app, where && 'country ' + where].filter(Boolean).join(' · ') };
  }
  const audit = operation && (first(row, 'Workload', 'RecordType', 'CreationTime') || named);
  if (audit) {
    const login = operation === 'UserLoggedIn' || operation === 'UserLoginFailed', result = first(row, 'ResultStatus').toLowerCase(), more = details(row);
    const outcome = operation === 'UserLoginFailed' ? 'failure' : operation === 'UserLoggedIn' || /^(?:succe|true|partially)/.test(result) ? 'success' : /^(?:fail|false)/.test(result) ? 'failure' : '';
    return { source: 'm365', action: login ? 'authentication' : 'cloud', outcome, host: M365, user: first(row, 'UserId').toLowerCase(),
      src: address(first(row, 'ClientIP', 'ClientIPAddress', 'ActorIpAddress')), country: '', domain: '',
      message: operation.replace(/\.$/, '') + (more ? ': ' + more : '') + (first(row, 'ObjectId') && !more ? ': ' + first(row, 'ObjectId').slice(0, 300) : '') };
  }
  return named ? { source: 'm365', action: '', outcome: '', host: M365, user: '', src: '', country: country(first(row, 'country')), domain: '', message: '' } : null;
}

export type Mail = { from: string; to: string; replyTo: string; subject: string; attachments: string[]; dmarc: string; stopped: boolean };
/** The parts of an email record that the checks use, or null for any other record. */
export function mailFields(row: Fields): Mail | null {
  const from = first(row, 'sender', 'email.from.address', 'SenderFromAddress', 'mail_from'), to = first(row, 'recipient', 'email.to.address', 'RecipientEmailAddress', 'rcpt_to');
  if (!from.includes('@') || !to.includes('@')) return null;
  const listed = pick(row, 'attachments', 'email.attachments', 'AttachmentNames');
  const attachments = (Array.isArray(listed) ? listed : text(listed).split(/[;,]/)).slice(0, 50)
    .map(a => typeof a === 'string' ? a : first(object(a), 'name', 'filename', 'file.name', 'FileName')).map(a => a.trim().slice(0, 200)).filter(Boolean);
  // Some gateways store the checks as one line of text, others as separate fields.
  let checks = pick(row, 'authentication', 'AuthenticationDetails', 'authentication_results');
  if (checks && typeof checks === 'object') checks = JSON.stringify(checks);
  const dmarc = first(row, 'dmarc', 'email.dmarc') || (/dmarc["']?\s*[=:]\s*["']?([a-z]+)/i.exec(text(checks))?.[1] ?? '');
  const result = first(row, 'DeliveryAction', 'delivery', 'verdict', 'outcome', 'event.outcome', 'action').toLowerCase();
  return { from: mailbox(from), to: mailbox(to), replyTo: mailbox(first(row, 'reply_to', 'email.reply_to.address')), subject: first(row, 'subject', 'email.subject', 'Subject').slice(0, 300),
    attachments, dmarc: dmarc.toLowerCase(), stopped: /^(?:block|quarantin|reject|drop|junk|replace|denied)/.test(result) };
}
function email(row: Fields): Known | null {
  const mail = mailFields(row);
  if (!mail) return null;
  return { source: 'email', action: 'email', outcome: mail.stopped ? 'blocked' : 'delivered', host: MAIL, user: mail.to, country: '', domain: mailDomain(mail.from),
    src: address(first(row, 'sender_ip', 'SenderIPv4', 'source.ip', 'src_ip')),
    message: `Email from ${mail.from}: “${mail.subject || 'no subject'}”` + (mail.attachments.length ? ' · attached ' + mail.attachments.slice(0, 5).join(', ') : '') };
}

function dns(row: Fields): Known | null {
  const code = first(row, 'event_id', 'EventID', 'EventId', 'winlog.event_id', 'event.code', 'Event.System.EventID'), kind = first(row, 'source', 'product').toLowerCase();
  const provider = first(row, 'provider', 'winlog.provider_name', 'Event.System.Provider.Name', 'winlog.channel', 'source').toLowerCase();
  const sysmon = code === '22' && (provider.includes('sysmon') || !!first(row, 'QueryName', 'winlog.event_data.QueryName', 'Event.EventData.QueryName'));
  const other = first(row, '_path') === 'dns' || first(row, 'event_type') === 'dns' || kind === 'dns' || !!first(row, 'dns.question.name');
  if (!sysmon && !other) return null;
  const name = domainName(first(row, 'QueryName', 'winlog.event_data.QueryName', 'Event.EventData.QueryName', 'query', 'dns.question.name', 'dns.rrname', 'query_name'));
  if (!name) return null;
  const type = first(row, 'qtype_name', 'dns.question.type', 'dns.rrtype', 'query_type').toUpperCase().slice(0, 10);
  // Sysmon reports Windows error numbers. 9003 means that the name does not exist.
  const said = first(row, 'rcode_name', 'dns.response_code', 'dns.rcode', 'rcode', 'QueryStatus', 'winlog.event_data.QueryStatus', 'Event.EventData.QueryStatus').toUpperCase();
  const outcome = said === 'NXDOMAIN' || said === '9003' || (said === '3' && !sysmon) ? 'nxdomain' : said === 'NOERROR' || said === '0' ? 'success' : '';
  return { source: '', action: 'dns', outcome, host: '', user: '', country: '', domain: name, src: address(first(row, 'client_ip')),
    message: 'DNS query for ' + name + (type ? ' (' + type + ')' : '') + (outcome === 'nxdomain' ? ' · name does not exist' : '') };
}

export const onlineRecord = (row: Fields): Known | null => microsoft365(row) ?? email(row) ?? dns(row);
