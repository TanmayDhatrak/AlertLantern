import fs from 'node:fs';
import {createHash} from 'node:crypto';
const url='https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json';
const response=await fetch(url);if(!response.ok)throw new Error(`MITRE download: ${response.status}`);
const text=await response.text(); const bundle=JSON.parse(text);
const techniques=bundle.objects.filter(o=>o.type==='attack-pattern'&&!o.revoked&&!o.x_mitre_deprecated).map(o=>{
 const ref=o.external_references?.find(r=>r.source_name==='mitre-attack');
 return {id:ref?.external_id,name:o.name,url:ref?.url,tactics:(o.kill_chain_phases||[]).filter(p=>p.kill_chain_name==='mitre-attack').map(p=>p.phase_name),modified:o.modified};
}).filter(o=>o.id).sort((a,b)=>a.id.localeCompare(b.id));
const tactics=bundle.objects.filter(o=>o.type==='x-mitre-tactic').map(o=>({name:o.name,slug:o.x_mitre_shortname,id:o.external_references?.find(r=>r.source_name==='mitre-attack')?.external_id}));
fs.mkdirSync('data',{recursive:true});fs.writeFileSync('data/mitre-catalog.json',JSON.stringify({source:url,retrievedAt:new Date().toISOString(),sha256:createHash('sha256').update(text).digest('hex'),techniques,tactics},null,2)+'\n');
console.log(`Synced ${techniques.length} MITRE techniques, ${tactics.length} tactics; source digest recorded.`);
