import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze, normalize } from '../lib/engine';
import { COMMAND_SIGNAL, cleanCommand, commandScore } from '../lib/command-model';
import model from '../data/command-model.json';

const attack = 'reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v Sample /t REG_DWORD /d 1 /f';
const windows = { source: 'windows', action: 'process', host: 'lab-host-01', user: 'analyst', process: 'reg.exe' };
const signals = (event: Record<string, unknown>) => analyze(normalize(event)).evidence.filter(e => e.title === COMMAND_SIGNAL);

test('command model evidence is advisory, explained and limited to Windows process commands', () => {
  const finding = analyze(normalize({ ...windows, command: attack }));
  const [evidence] = finding.evidence.filter(e => e.title === COMMAND_SIGNAL);
  assert.equal(evidence.engine, 'ml');
  assert.equal(evidence.technique, undefined);
  assert.match(evidence.detail, /"control lsa"/);
  assert.ok(evidence.score + 3 < 55);
  assert.equal(signals({ ...windows, source: 'linux', command: attack }).length, 0);
  assert.equal(signals({ ...windows, action: 'log', command: attack }).length, 0);
  assert.equal(signals({ ...windows, message: attack }).length, 0);
});

test('command model alone never opens an alert', () => {
  const finding = analyze(normalize({ ...windows, process: 'findstr.exe', command: 'findstr /si password *.xml *.ini *.txt' }));
  assert.deepEqual(finding.evidence.map(e => e.title), [COMMAND_SIGNAL]);
  assert.equal(finding.risk, 45);
  assert.deepEqual(finding.techniques, []);
});

test('everyday commands stay below the command model threshold', () => {
  for (const command of ['git status', 'Get-ChildItem -Path C:\\Users\\analyst\\Documents', 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p',
    'ipconfig /all', 'powershell.exe Get-Service', '', '   ', '# only a comment']) {
    assert.ok(commandScore(command).score < model.threshold, command);
  }
});

test('names, addresses and long numbers do not change the command score', () => {
  const one = commandScore('copy C:\\Users\\alice\\a.txt \\\\192.0.2.10\\share 123456');
  assert.deepEqual(one, commandScore('copy C:\\Users\\bob\\a.txt \\\\198.51.100.7\\share 987654321'));
  assert.equal(cleanCommand('PS C:\\> "C:\\Windows\\System32\\reg.exe" query {8B6011A9-F329-616E-043B-01000000F101} # note'), 'reg.exe query guid');
  assert.equal(cleanCommand('curl https://example.test/a/b.ps1 -o c:\\Users\\bob\\b.ps1'), 'curl url.ps1 -o c:\\users\\user\\b.ps1');
});

test('command model reasons use the fixed word list and never repeat free text', () => {
  const { reasons } = commandScore('wmic /node:192.0.2.9 /user:zz-private-name process call create cmd.exe /c zz-private-value');
  assert.ok(reasons.length > 0 && reasons.length <= 3);
  assert.ok(!reasons.join(' ').includes('private'));
  assert.ok(reasons.some(r => r.includes('(IP address)')), reasons.join(', '));
});

test('oversized and repetitive commands return a finite score', () => {
  for (const part of ['a', '"', '{{', ' # ', '0x', '1.', 'http://', 'c:\\windows\\system32\\', 'write-host "']) {
    const { score } = commandScore(part.repeat(20000));
    assert.ok(score >= 0 && score <= 1, part);
  }
});

test('published command model results cover every held-out row', () => {
  const result = model.evaluation['command model'];
  assert.equal(result['attack tests flagged'].of, model.dataset.rows.test.attack);
  assert.equal(Object.values(result['normal commands flagged']).reduce((n, r) => n + r.of, 0), model.dataset.rows.test.normal);
});
