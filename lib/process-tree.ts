import type { Evidence, SecurityEvent } from './types';
import { fieldValue } from './event-fields';

// Which program started which. The same command means different things depending on its parent: an administrator
// often runs whoami, a Word document has no reason to. The relationships below are fixed and written by hand.
export const LINEAGE_HOURS = 24;
export const LINEAGE_STEPS = 4;
const HOUR_MS = 3_600_000;

/** A recorded process start, as stored with its event. */
export type ProcessStart = { id: string; timestamp: string; process: string; parent: string; process_id: string; parent_id: string };

const names = (list: string) => new Set(list.split(' '));
const DOCUMENTS = names('winword excel powerpnt outlook onenote onenotem msaccess mspub visio wordpad eqnedt32 acrord32 acrobat foxitreader foxitpdfreader hh');
const WEB = names('w3wp httpd nginx apache2 php-cgi php-fpm tomcat7 tomcat8 tomcat9 tomcat10 umworkerprocess');
const SHELLS = names('cmd powershell pwsh wscript cscript mshta bash sh dash zsh wsl');
const TOOLS = names('rundll32 regsvr32 certutil bitsadmin msbuild installutil regasm regsvcs wmic schtasks forfiles curl wget nc python perl');
const DISCOVERY = names('whoami ipconfig systeminfo net net1 nltest tasklist quser qwinsta hostname nslookup arp route netstat id uname');
const commandTool = (name: string) => SHELLS.has(name) || TOOLS.has(name) || DISCOVERY.has(name);
// Windows starts each of these from one known place. A different parent suggests a program hiding behind the name.
const SYSTEM_PARENTS: Record<string, Set<string>> = {
  lsass: names('wininit winlogon'), services: names('wininit winlogon'),
  svchost: names('services msmpeng mrt ngen tiworker rpcnet svchost'),
};

/** The program name without its folder, quotes, letter case or .exe ending. */
export function programName(path: string): string {
  const name = path.trim().replace(/^"([^"]*)".*$/, '$1').split(/[\\/]/).pop()!.trim().toLowerCase().replace(/\.exe$/, '');
  return ['', '-', 'unknown', 'null', 'none'].includes(name) ? '' : name.slice(0, 100);
}

function identifier(guid: string, pid: string): string {
  const unique = guid.replace(/[{}]/g, '').trim().toLowerCase();
  // A GUID or an ECS entity ID stays unique after Windows reuses the number, so it wins.
  if (/^[\w+/=.-]{16,120}$/.test(unique) && /[1-9a-f]/.test(unique.replace(/-/g, ''))) return 'guid:' + unique;
  const number = /^0x[\da-f]{1,8}$/i.test(pid) ? parseInt(pid, 16) : /^\d{1,10}$/.test(pid) ? Number(pid) : 0;
  return number > 0 ? 'pid:' + number : '';
}

/** Parent program and process identities. Only a process start has them: other records reuse the same field names. */
export function lineageFields(row: Record<string, unknown>, action: string, code: string) {
  if (action !== 'process' || !['', '1', '4688'].includes(code)) return { parent: '', process_id: '', parent_id: '' };
  const get = (...keys: string[]) => fieldValue(row, ...keys);
  const data = (name: string) => get('winlog.event_data.' + name, 'Event.EventData.' + name, name);
  // Security event 4688 calls the new process NewProcessId and the program that started it ProcessId.
  const audit = code === '4688';
  return {
    parent: (get('parent', 'parent_process', 'process.parent.executable', 'process.parent.name') || data('ParentImage') || data('ParentProcessName')).slice(0, 2000),
    process_id: identifier(get('process_guid', 'process.entity_id') || data('ProcessGuid'),
      get('process_id', 'pid', 'process.pid') || data(audit ? 'NewProcessId' : 'ProcessId')),
    parent_id: identifier(get('parent_process_guid', 'process.parent.entity_id') || data('ParentProcessGuid'),
      get('parent_process_id', 'ppid', 'process.parent.pid') || data(audit ? 'ProcessId' : 'ParentProcessId')),
  };
}

/**
 * The start record of the program that started `child`, or null. Windows reuses process numbers, so a number must
 * also agree with the recorded parent name, and the latest start before the child wins.
 */
export function parentOf<T extends ProcessStart>(child: ProcessStart, starts: T[]): T | null {
  if (!child.parent_id || child.parent_id === child.process_id) return null;
  const at = Date.parse(child.timestamp), expected = programName(child.parent);
  let best: T | null = null;
  for (const s of starts) {
    if (s.id === child.id || s.process_id !== child.parent_id) continue;
    const time = Date.parse(s.timestamp);
    if (!(time <= at) || time < at - LINEAGE_HOURS * HOUR_MS) continue;
    if (child.parent_id.startsWith('pid:') && expected && programName(s.process) !== expected) continue;
    if (!best || s.timestamp > best.timestamp) best = s;
  }
  return best;
}

/** Recorded programs above an event, nearest first. */
export function ancestors<T extends ProcessStart>(event: ProcessStart, starts: T[], steps = LINEAGE_STEPS): T[] {
  const out: T[] = [], seen = new Set([event.id]);
  for (let current: ProcessStart = event; out.length < steps;) {
    const parent = parentOf(current, starts);
    if (!parent || seen.has(parent.id)) break;
    seen.add(parent.id);
    out.push(parent);
    current = parent;
  }
  return out;
}

/** The program an event started, from its process field or else the first part of its command. */
export const startedProgram = (e: { process: string; command: string }) =>
  programName(e.process || (e.command.startsWith('"') ? e.command : e.command.split(/\s/)[0]) || '');

export const DOCUMENT_SIGNAL = 'Document program started a command tool';
export const WEB_SIGNAL = 'Web server started a command tool';
export const MSHTA_SIGNAL = 'HTML application started a command tool';
export const SYSTEM_SIGNAL = 'Windows system program has an unexpected parent';
export const REMOTE_SIGNAL = 'Command shell started through WMI';
export const SCRIPT_SIGNAL = 'Script host started a command shell';
export const TRACED_SIGNAL = 'Command traced back to a document or web server';
export const LINEAGE_SIGNALS = [DOCUMENT_SIGNAL, WEB_SIGNAL, MSHTA_SIGNAL, SYSTEM_SIGNAL, REMOTE_SIGNAL, SCRIPT_SIGNAL, TRACED_SIGNAL];

/** Judges the direct parent first, then the chain above it. `above` holds recorded programs, nearest first. */
export function lineageSignals(event: SecurityEvent, above: ProcessStart[] = []): Evidence[] {
  if (event.action !== 'process') return [];
  const child = startedProgram(event), parent = programName(event.parent || above[0]?.process || '');
  if (!child || !parent) return [];
  const found = (title: string, score: number, technique: string, detail: string): Evidence[] =>
    [{ engine: 'lineage', title, score, technique, detail: `${parent} started ${child}. ${detail}` }];
  if (event.source === 'windows' && Object.hasOwn(SYSTEM_PARENTS, child) && !SYSTEM_PARENTS[child].has(parent))
    return found(SYSTEM_SIGNAL, 80, 'T1036', `Windows normally starts ${child} from ${[...SYSTEM_PARENTS[child]][0]}. Check the file's folder and publisher.`);
  if (commandTool(child)) {
    if (DOCUMENTS.has(parent)) return found(DOCUMENT_SIGNAL, 82, 'T1204.002', 'Opening a document rarely needs a command tool. Check the document, its sender and any approved macro.');
    if (WEB.has(parent)) return found(WEB_SIGNAL, 82, 'T1505.003', 'A web server rarely needs a command tool. Check for an uploaded script and compare the time with the web request log.');
    if (parent === 'mshta') return found(MSHTA_SIGNAL, 76, 'T1218.005', 'HTML applications are uncommon outside older internal tools. Check where the file came from.');
  }
  // Context only: management tools and login scripts do both of these every day.
  if (SHELLS.has(child)) {
    if (parent === 'wmiprvse') return found(REMOTE_SIGNAL, 45, 'T1047', 'Management tools also do this. Check which computer sent the request.');
    if (parent === 'wscript' || parent === 'cscript') return found(SCRIPT_SIGNAL, 45, 'T1059.005', 'Login and installation scripts also do this. Check the script file.');
  }
  if (commandTool(child)) {
    const origin = above.slice(1).findIndex(a => DOCUMENTS.has(programName(a.process)) || WEB.has(programName(a.process)));
    if (origin >= 0) {
      const chain = [...above.slice(0, origin + 2)].reverse().map(a => programName(a.process));
      return [{ engine: 'lineage', title: TRACED_SIGNAL, score: 45,
        detail: `Recorded chain: ${[...chain, child].join(' → ')}. Read this command together with the earlier programs in the chain.` }];
    }
  }
  return [];
}

export type TreeRow = ProcessStart & { user: string; command: string; risk: number; severity: string; alert_id: string | null };
export type TreeNode = { id: string | null; name: string; process: string; command: string; user: string; timestamp: string | null;
  risk: number; severity: string; alert_id: string | null; current: boolean; hidden: number; children: TreeNode[] };
export const TREE_CHILDREN = 12;
export const TREE_DEPTH = 5;
export const TREE_NODES = 60;

/**
 * The programs above one event and everything below its parent. A busy program such as explorer can start hundreds
 * of others, so programs higher up show only the branch that leads here.
 */
export function buildTree(target: TreeRow, rows: TreeRow[]): { root: TreeNode; shown: number; recorded: boolean } {
  const all = [target, ...rows.filter(r => r.id !== target.id)];
  const above = ancestors(target, all, 8);
  const children = new Map<string, TreeRow[]>();
  const byProcess = new Map<string, TreeRow[]>();
  for (const r of all) if (r.process_id) byProcess.set(r.process_id, [...(byProcess.get(r.process_id) ?? []), r]);
  for (const r of all) {
    const parent = r.parent_id ? parentOf(r, byProcess.get(r.parent_id) ?? []) : null;
    if (parent) children.set(parent.id, [...(children.get(parent.id) ?? []), r]);
  }
  const path = [target, ...above].map(r => r.id);
  let shown = 0;
  const node = (r: TreeRow): TreeNode => {
    shown++;
    return { id: r.id, name: startedProgram(r) || 'unknown', process: r.process, command: r.command, user: r.user,
      timestamp: r.timestamp, risk: r.risk, severity: r.severity, alert_id: r.alert_id, current: r.id === target.id, hidden: 0, children: [] };
  };
  const seen = new Set<string>();
  const expand = (r: TreeRow, depth: number): TreeNode => {
    seen.add(r.id);
    const out = node(r), up = path.indexOf(r.id);
    const list = (children.get(r.id) ?? []).filter(c => !seen.has(c.id)).sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.id.localeCompare(b.id));
    // Above the direct parent, follow only the branch that leads to the selected program.
    const wanted = up > 1 ? list.filter(c => c.id === path[up - 1]) : list;
    const branch = wanted.filter(c => path.includes(c.id)), rest = wanted.filter(c => !path.includes(c.id));
    const room = new Set([...branch, ...rest.slice(0, Math.max(0, TREE_CHILDREN - branch.length))].map(c => c.id));
    for (const c of wanted) {
      const needed = path.includes(c.id);
      if (!needed && (!room.has(c.id) || shown >= TREE_NODES || depth >= TREE_DEPTH + above.length)) { out.hidden++; continue; }
      out.children.push(expand(c, depth + 1));
    }
    if (up > 1) out.hidden = list.length - wanted.length;
    return out;
  };
  const top = above.at(-1) ?? target;
  let root = expand(top, 0);
  const name = programName(top.parent);
  // The log names the program above the first recorded one, but its own start was not stored.
  if (name) root = { id: null, name, process: top.parent, command: '', user: '', timestamp: null, risk: 0, severity: '', alert_id: null,
    current: false, hidden: 0, children: [root] };
  return { root, shown, recorded: !!target.process_id || !!name };
}
