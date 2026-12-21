import fs from 'node:fs';
import path from 'node:path';
const groups = {
 benign: [
  'user login successful normal authentication session established', 'scheduled backup completed successfully',
  'system service started normally', 'windows update installed successfully approved maintenance',
  'web request GET index status 200', 'dns query corporate intranet resolved',
  'ssh public key authentication accepted', 'file read completed by backup service',
  'powershell Get-Service list services administrator approved', 'normal outbound https connection corporate proxy',
  'database query completed within normal duration', 'user logout session ended',
  'firewall allow outbound connection trusted host', 'health check successful server available',
  'password changed by authorized user', 'single failed login incorrect password',
  'administrator installed signed software', 'task scheduler daily backup job completed',
  'cloud DescribeInstances read only query', 'linux cron log rotation finished',
 ],
 malicious: [
  'suspicious powershell encodedcommand bypass hidden execution', 'mimikatz sekurlsa logonpasswords credential dumping',
  'ransomware encrypted files delete backup shadows', 'reverse shell payload command execution',
  'credential theft lsass memory dump unauthorized', 'brute force repeated failed password attempts',
  'malicious executable beacon command control connection', 'privilege escalation unauthorized admin account',
  'data exfiltration unusual outbound upload stolen archive', 'persistence backdoor scheduled task hidden payload',
  'security audit log cleared attacker evasion', 'exploit detected injection remote code execution',
  'unauthorized lateral movement remote service execution', 'malware trojan malicious signature detected',
  'defender tampering disable protection suspicious command', 'unauthorized ssh key persistence backdoor',
  'cloud audit stoplogging defense evasion', 'download payload pipe bash remote shell',
  'suspicious process injection memory credential access', 'unusual admin privilege token impersonation exploit',
 ]
};
const tokenize=s=>s.toLowerCase().match(/[a-z][a-z0-9_]{2,}/g)||[];
const vocabulary=new Set(); const counts={benign:{},malicious:{}}; const totals={benign:0,malicious:0};
for(const [label,rows] of Object.entries(groups)) for(const row of rows) for(const token of tokenize(row)){vocabulary.add(token);counts[label][token]=(counts[label][token]||0)+1;totals[label]++;}
const model={version:'baseline-nb-1',trainedAt:new Date().toISOString(),method:'multinomial-naive-bayes',dataset:'40 authored synthetic sentences; development baseline only',documents:{benign:20,malicious:20},vocabulary:[...vocabulary].sort(),counts,totals,warning:'Uncalibrated score; not validated on real-world data. Do not interpret as threat probability.'};
fs.mkdirSync('data',{recursive:true});fs.writeFileSync(path.join('data','baseline-model.json'),JSON.stringify(model,null,2)+'\n');
console.log(`Wrote baseline model: ${vocabulary.size} tokens; 40 synthetic training sentences.`);
