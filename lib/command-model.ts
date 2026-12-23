import type { Evidence, SecurityEvent } from './types';
import model from '../data/command-model.json' with { type: 'json' };

const weights = new Map<string, number>(Object.entries(model.weights));
const letters = new Map<string, number>(Object.entries(model.letters));
const MAX_INPUT = 8000;
// Readable names for the values that cleaning masks.
const MASKS: Record<string, string> = { ipaddr: '(IP address)', guid: '(GUID)', longtext: '(long encoded text)', '#': '(number)', url: '(URL)' };

// Mirrors the cleaning used in training, so names, long numbers and addresses never influence the score.
export function cleanCommand(raw: string): string {
  const lines: string[] = [];
  for (const row of raw.slice(0, MAX_INPUT).replaceAll('\r', '\n').split('\n')) {
    const line = row.replace(/^\s*(PS(\s[A-Z]:[^>\s]*|\s\w+:\\?)?>\s*|>>\s+|[A-Z]:\\[^>\s"]*>(?=\w))/, '').trim();
    if (line && !/^(#|::|rem\s|<#|#>)/i.test(line)) lines.push(line.replace(/\s#\s.*$/, ''));
  }
  return lines.join(' ; ').toLowerCase()
    .replace(/\{\{|\}\}/g, '')
    .replace(/https?:\/\/[^\s'"<>)|;]+?(\.[a-z0-9]{2,4})?(?=[\s'"<>)|;,]|$)/g, (_, end) => 'url' + (end ?? ''))
    .replace(/\b(write-(?:host|output|verbose|warning))\s+("[^"]*"|'[^']*')/g, '$1 text')
    .replace(/\b(server|computer|pc|srv)-?\d+\b/g, '$1')
    .replace(/\bpath\\to\\/g, 'c:\\users\\user\\')
    .replace(/(\\users\\)[^\\\s"';]+/g, '$1user')
    .replace(/"?(c:\\windows|%systemroot%|%windir%)\\(system32|syswow64|sysnative)\\(?:[\w.-]+\\)*([\w-]+\.exe)"?/g, '$3')
    .replace(/^"([^"]+)"/, (_, path: string) => path.split('\\').at(-1)!)
    .replace(/\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?/g, 'guid')
    .replace(/\b\d{1,3}(\.\d{1,3}){3}\b/g, 'ipaddr')
    .replace(/[a-z0-9+/]{60,}={0,2}/g, 'longtext')
    .replace(/\b(0x)?(?=[0-9a-f]*\d)[0-9a-f]{8,}\b|\d{3,}/g, '#')
    .replace(/\s+/g, ' ').trim().slice(0, 1200);
}

export function commandScore(raw: string): { score: number; reasons: string[] } {
  const words = cleanCommand(raw).match(/[a-z0-9_#]+/g) ?? [];
  if (!words.length) return { score: 0, reasons: [] };
  const known = add(new Set([...words, ...words.slice(1).map((word, i) => words[i] + ' ' + word)]), weights);
  const parts = add(letterGroups(words), letters);
  const margin = model.intercept + known.sum + parts.sum;
  // Letter groups are hard to read, so they are shown only when no known word explains the score.
  const reasons = topReasons(known.raised);
  if (!reasons.length) reasons.push(...topReasons(parts.raised.map(([part, weight]) => [part.trim(), weight])).map(part => part + ' (part of a word)'));
  return { score: 1 / (1 + Math.exp(-Math.max(-30, Math.min(30, margin)))), reasons };
}

function add(found: Set<string>, list: Map<string, number>) {
  let sum = 0;
  const raised: [string, number][] = [];
  for (const item of found) {
    const weight = list.get(item);
    if (weight === undefined) continue;
    sum += weight;
    if (weight > 0) raised.push([item, weight]);
  }
  return { sum: sum / Math.sqrt(Math.max(1, found.size)), raised };
}

/** Three and four neighbouring letters of each word. A space marks where a word begins or ends. */
function letterGroups(words: string[]): Set<string> {
  const out = new Set<string>();
  for (const word of new Set(words)) {
    const text = ' ' + word + ' ';
    for (const n of [3, 4]) for (let i = 0; i + n <= text.length; i++) out.add(text.slice(i, i + n));
  }
  return out;
}

// Reasons come from the model's fixed word list, never from free text. "add" and "reg add" count as one reason.
function topReasons(raised: [string, number][]): string[] {
  const reasons: string[] = [];
  const within = (a: string, b: string) => ` ${b} `.includes(` ${a} `);
  for (const [gram] of raised.filter(([gram]) => gram.length > 1 || gram === '#').sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))) {
    const same = reasons.findIndex(r => within(r, gram) || within(gram, r));
    if (same >= 0) { if (gram.length > reasons[same].length) reasons[same] = gram; }
    else if (reasons.length < 3) reasons.push(gram);
  }
  return [...new Set(reasons)].map(r => r.split(' ').map(word => MASKS[word] ?? word).join(' '));
}

export const COMMAND_SIGNAL = 'Command resembles known attack commands';

export function commandSignal(event: SecurityEvent): Evidence | null {
  if (event.source !== 'windows' || event.action !== 'process' || !event.command) return null;
  const { score, reasons } = commandScore(event.command);
  if (score < model.threshold || !reasons.length) return null;
  // Remain below the alert threshold of 55, including the three-point fusion bonus.
  return { engine: 'ml', score: 45, title: COMMAND_SIGNAL,
    detail: `Command model score ${score.toFixed(3)}. Wording that raised it most: ${reasons.map(r => `"${r}"`).join(', ')}. Advisory only. Verify against independent evidence.` };
}
