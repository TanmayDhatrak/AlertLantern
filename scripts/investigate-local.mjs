import { build } from 'esbuild';
import { spawnSync } from 'node:child_process';
import { lstat, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const source = fileURLToPath(new URL('../lib/investigator.ts',import.meta.url));
const runner = fileURLToPath(new URL('./local-ranker.py',import.meta.url));
const usage = 'node scripts/investigate-local.mjs evidence.json [--offline | --model <ollama-model>]';

async function main() {
  const {positionals, values} = parseArgs({
    allowPositionals:true,
    options:{offline:{type:'boolean'},model:{type:'string'},help:{type:'boolean'}}
  });
  if(values.help) { console.log(usage); return; }
  if(positionals.length!==1 || (values.model!==undefined && (!values.model || values.offline)))
    throw new Error('Invalid arguments');
  const stat=await lstat(positionals[0]);
  if(!stat.isFile() || stat.size>16384) throw new Error('Review requires a small regular JSON file');
  const data=JSON.parse(await readFile(positionals[0],'utf8'));
  const {outputFiles}=await build({entryPoints:[source],platform:'node',format:'esm',bundle:true,write:false});
  // The bundle contains only repository code, the ATT&CK catalog and installed dependencies.
  const {prepareReview,renderReview,reviewPacket}=await import('data:text/javascript;base64,'+Buffer.from(outputFiles[0].contents).toString('base64'));
  const review=prepareReview(data);
  let result;
  if(values.offline) {
    const execution=spawnSync('python',['-B',runner],{
      input:JSON.stringify(review),encoding:'utf8',windowsHide:true,timeout:30000,maxBuffer:16384
    });
    result=execution.status===0 && /^[1-5]$/.test(execution.stdout.trim())
      ? renderReview(review.packet,'local-ai',Number(execution.stdout.trim()),'Offline SmolLM2 prioritized one listed check.',
        {requested:'local',used:'local',reason:'model-selected'})
      : renderReview(review.packet,'evidence-summary',1,'Offline model unavailable. Verify the local installation and file digests.',
        {requested:'local',used:'local',reason:'no-valid-selection'});
  } else {
    result=await reviewPacket(review.packet,values.model?'local':'evidence',{
      LOCAL_LLM_MODEL:values.model,LOCAL_LLM_API_URL:'http://127.0.0.1:11434/api/chat'
    });
  }
  console.log(JSON.stringify(result,null,2));
  if((values.model || values.offline) && result.mode!=='local-ai') process.exitCode=2;
}

main().catch(()=>{
  console.error('Unable to read a valid AlertLantern evidence packet. '+usage);
  process.exitCode=1;
});
