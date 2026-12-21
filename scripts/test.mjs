import {build} from 'esbuild';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
fs.mkdirSync('.sites-runtime',{recursive:true});
await build({entryPoints:['tests/platform.test.ts'],outfile:'.sites-runtime/platform.test.mjs',bundle:true,platform:'node',format:'esm',packages:'external',alias:{'cloudflare:workers':'./tests/worker-env.ts','@':'./'}});
const result=spawnSync(process.execPath,['--test','.sites-runtime/platform.test.mjs'],{stdio:'inherit'});process.exit(result.status??1);
