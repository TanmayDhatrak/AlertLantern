// Single-owner lab. The gateway and the Worker have separate credentials.
import {createServer} from 'node:http';
import {once} from 'node:events';
import {randomBytes,timingSafeEqual} from 'node:crypto';
import {readFileSync,readdirSync,writeFileSync,mkdirSync,lstatSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {Readable} from 'node:stream';
import {pipeline} from 'node:stream/promises';
import {Miniflare} from 'miniflare';

const random=()=>randomBytes(32).toString('hex');
const equal=(a,b)=>Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const labOwner={'oai-authenticated-user-id':'opensoc-lab','oai-authenticated-user-email':'analyst@lab.invalid'};
function loginPage(invalid){
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AlertLantern · Local lab</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:24px 16px;
  color:#e9eef5;background:radial-gradient(ellipse at 70% 25%,#143335,transparent 55%),#0b111b;
  font:15px/1.55 system-ui,sans-serif;color-scheme:dark}
main{width:min(100%,430px);min-width:0;border:1px solid #283a48;border-radius:16px;
  background:#111c29;box-shadow:0 32px 90px #03091066;padding:clamp(22px,6vw,38px)}
header{display:flex;align-items:center;gap:10px;font-size:22px;font-weight:700;letter-spacing:-.8px}
svg,span{color:#42d7c1}
small{display:flex;align-items:center;gap:7px;margin-left:auto;color:#91cbc5;
  font:600 10px/1.5 system-ui;letter-spacing:1.4px;text-transform:uppercase}
small:before{content:"";width:6px;height:6px;border-radius:50%;background:#42d7c1}
h1{font-size:clamp(23px,5vw,28px);line-height:1.2;letter-spacing:-.9px;margin:36px 0 12px}
p{color:#a3b6cb;margin:0 0 24px;font-size:14px}
code{color:#c5dbe8;overflow-wrap:anywhere}
label,button{font-size:14px;font-weight:600}
input,button{width:100%;border-radius:7px;padding:12px 14px}
input{display:block;font-size:16px;background:#0b1420;border:1px solid #3b5065;margin-top:8px}
button{cursor:pointer;margin-top:20px;background:#42d7c1;color:#082b2a;border:0}
button:hover{background:#6be4d3}
:focus-visible{outline:2px solid #42d7c1;outline-offset:3px}
[role=alert]{color:#ffabb0;margin:12px 0 0}
footer{margin-top:23px;text-align:center;color:#93a8be;font-size:12px}
</style></head><body><main>
<header><svg width="32" height="36" aria-hidden="true" viewBox="10 6 44 54" fill="none"
  stroke="currentColor" stroke-width="4" stroke-linecap="round" stroke-linejoin="round">
  <path d="M32 10 50 17v15c0 12-9 19-18 23-9-4-18-11-18-23V17Z M23 31l6 6 12-13"/></svg>
  <div>Alert<span>Lantern</span></div><small>Local lab</small></header>
<h1>Sign in to your workspace</h1>
<p id="hint">Use the password saved in <code>.sites-runtime/lab-password</code> in your project folder.</p>
<form action="/_lab/login" method="post">
  <label for="password">Lab password</label>
  <input id="password" type="password" required name="password" autocomplete="current-password"
    aria-describedby="hint${invalid?' error':''}" ${invalid?'aria-invalid="true"':''}>
  ${invalid?'<p id="error" role="alert">Incorrect lab password. Check the file and try again.</p>':''}
  <button type="submit">Sign in</button>
</form><footer>Single-user lab · Session lasts 8 hours</footer>
</main></body></html>`;
}

async function read(req,max){
  let size=0;const chunks=[];
  for await(const chunk of req){
    size+=chunk.length;
    if(size>max)throw new RangeError();
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export function gateway({password,dispatch,port=8789}){
  if(!/^[a-f0-9]{64}$/.test(password))throw Error('Generate a new 64-character hex lab secret.');
  const sessions=new Map();
  return createServer(async(req,res)=>{
    const end=(status,body='')=>{res.statusCode=status;res.end(body)};
    const signIn=(invalid=false)=>{
      res.setHeader('content-type','text/html; charset=utf-8');
      res.setHeader('content-security-policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
      end(invalid?403:200,loginPage(invalid));
    };
    res.setHeader('cache-control','no-store');
    res.setHeader('x-content-type-options','nosniff');
    res.setHeader('x-frame-options','DENY');
    // 'no-referrer' makes browsers send 'Origin: null' with the sign-in form, which the check below refuses.
    res.setHeader('referrer-policy','same-origin');
    try{
      const {headers,method,url}=req;
      if(!['GET','HEAD','POST','PATCH','DELETE'].includes(method))return end(405);
      const localPort=port||req.socket.localPort;
      if(!['127.0.0.1:'+localPort,'localhost:'+localPort].includes(headers.host))return end(403);
      if(!url.startsWith('/')||url.startsWith('//')||url.includes('\\'))return end(400);
      const origin='http://'+headers.host;
      const parsed=new URL(url,origin);
      const write=method!=='GET'&&method!=='HEAD';
      if(parsed.origin!==origin||headers.origin&&headers.origin!==origin)return end(403);
      if(headers['sec-fetch-site']==='cross-site')return end(403);
      const auth=headers.authorization||'';
      const collector=url==='/api/ingest'&&method==='POST'&&/^Bearer osc_[a-zA-Z0-9_-]+$/.test(auth)
        &&equal(headers['oai-sites-authorization']||'','Bearer '+password);
      if(write&&!collector&&headers.origin!==origin)return end(403);
      const sid=(headers.cookie||'').match(/(?:^|;\s*)soc_lab=([a-f0-9]{64})(?:;|$)/)?.[1];
      const redirect=()=>{res.setHeader('location','/');end(303)};
      if(parsed.pathname==='/_lab/login'&&method==='POST'){
        if(headers['content-type']?.split(';')[0]!=='application/x-www-form-urlencoded')return end(415);
        const body=new URLSearchParams((await read(req,1024)).toString());
        if(!equal(body.get('password')||'',password))return signIn(true);
        const token=random();
        if(sessions.size>=32)sessions.delete(sessions.keys().next().value);
        sessions.set(token,Date.now()+8*3600000);
        res.setHeader('set-cookie','soc_lab='+token+'; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800');
        return redirect();
      }
      if(parsed.pathname==='/signout-with-chatgpt'){
        if(sid)sessions.delete(sid);
        res.setHeader('set-cookie','soc_lab=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
        return redirect();
      }
      if(!collector&&!(sessions.get(sid)>Date.now())){
        if(url!=='/'||write)return end(401);
        return signIn();
      }
      const forwarded=collector?{authorization:auth}:{...labOwner};
      // Do not forward cookies, arbitrary identity headers, or the gateway password.
      for(const key of ['accept','content-type','origin','last-event-id']){
        if(headers[key])forwarded[key]=headers[key];
      }
      const body=write?await read(req,1048576):undefined;
      const rsp=await dispatch(parsed.href,{headers:forwarded,method,body,redirect:'manual'});
      res.statusCode=rsp.status;
      for(const key of ['content-type','content-disposition','retry-after','vary']){
        const value=rsp.headers.get(key);
        if(value)res.setHeader(key,value);
      }
      if(rsp.body&&method!=='HEAD')await pipeline(Readable.fromWeb(rsp.body),res);
      else res.end();
    }catch(error){
      if(!res.headersSent)end(error instanceof RangeError?413:502,'Lab request failed');
      else res.destroy();
    }
  });
}

async function migrate(db){
  await db.prepare('CREATE TABLE IF NOT EXISTS lab_migrations (name TEXT PRIMARY KEY)').run();
  for(const file of readdirSync('drizzle').filter(f=>/^\d+_.*\.sql$/.test(f)).sort()){
    if(await db.prepare('SELECT name FROM lab_migrations WHERE name=?').bind(file).first())continue;
    const parts=readFileSync(join('drizzle',file),'utf8').split('--> statement-breakpoint').map(s=>s.trim()).filter(Boolean);
    await db.batch([...parts.map(s=>db.prepare(s)),db.prepare('INSERT INTO lab_migrations(name) VALUES (?)').bind(file)]);
  }
}

// Never replace an existing password or audit key on restart.
function localSecret(directory,name){
  mkdirSync(directory,{recursive:true,mode:0o700});
  if(!lstatSync(directory).isDirectory())throw Error('Expected a local lab directory.');
  const file=join(directory,name);
  try{writeFileSync(file,random(),{flag:'wx',mode:0o600})}
  catch(error){if(error.code!=='EEXIST')throw error}
  const info=lstatSync(file);
  if(!info.isFile()||info.size>128)throw Error('Invalid lab secret file: '+file);
  const stored=readFileSync(file,'utf8').trim();
  if(!/^[0-9a-f]{64}$/.test(stored))throw Error('Expected a 64-character hex value in '+file);
  return stored;
}

// The lab blocks every outbound request. Only tests pass a stand-in or extra settings.
const blocked=()=>new Response('External calls disabled in lab',{status:403});
export async function createRuntime({dist='dist',state=false,outbound=blocked,settings={}}={}){
  const root=resolve(dist,'server');
  const config=JSON.parse(readFileSync(join(root,'wrangler.json'),'utf8'));
  const files=readdirSync(root,{recursive:true}).filter(p=>p.endsWith('.js'));
  const key=random();
  const entry="import worker from './index.js'; export default {fetch(r,e,c){"+
    "if(r.headers.get('x-lab-internal')!=="+JSON.stringify(key)+")return new Response(null,{status:403});"+
    "const safe=new Request(r);safe.headers.delete('x-lab-internal');return worker.fetch(safe,e,c);},scheduled(s,e,c){return worker.scheduled(s,e,c);}}";
  // This local lab key is independent of any production key. Keep it with the volume.
  const auditKey=state?localSecret(state,'audit-key'):random();
  const mf=new Miniflare({name:'opensoc',host:'127.0.0.1',port:0,cf:false,
    bindings:{...settings,SOC_AUDIT_KEY:auditKey},r2Buckets:['BUCKET'],r2Persist:state?join(state,'snapshots'):false,
    compatibilityDate:config.compatibility_date,compatibilityFlags:config.compatibility_flags,
    modulesRoot:root,modules:[{type:'ESModule',path:join(root,'lab-entry.js'),contents:entry},
      ...files.map(p=>({type:'ESModule',path:join(root,p)}))],
    d1Databases:['DB'],d1Persist:state,assets:{directory:resolve(dist,'client'),workerName:'opensoc',routerConfig:{has_user_worker:true}},
    outboundService:outbound});
  try{
    await migrate(await mf.getD1Database('DB'));
    return {
      dispatch:(url,init)=>mf.dispatchFetch(url,{...init,headers:{...init.headers,'x-lab-internal':key}}),
      database:()=>mf.getD1Database('DB'),
      tick:async()=>(await mf.getWorker()).scheduled({cron:'* * * * *'}),
      close:()=>mf.dispose()
    };
  }catch(error){await mf.dispose();throw error}
}

export function checkBackupSize(directory,threshold=512*1024*1024,warn=console.warn){
  let bytes=0,count=0;
  for(const name of readdirSync(directory)){
    if(!/^lab-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d\.\d{3}Z\.json$/.test(name))continue;
    const info=lstatSync(join(directory,name));
    if(!info.isFile())continue;
    bytes+=info.size;
    count++;
  }
  if(bytes>=threshold)warn('Lab backup storage warning. '+count+' snapshots use '+Math.ceil(bytes/1048576)+
    ' MiB. Check disk space and verify your external copies. No files were removed.');
  return bytes;
}

export async function snapshot(dispatch,directory){
  const response=await dispatch('http://127.0.0.1:8789/api/backup',{headers:labOwner});
  if(!response.ok)throw Error('Backup HTTP '+response.status);
  const b=await response.json();
  const tables=['alerts','audit','benchmarks','cases','custom_rules','events','indicators'];
  if(b.format!=='opensoc-backup-v1'||!b.tables||b.truncated||Object.keys(b.tables).length!==tables.length||
     !tables.every(k=>Array.isArray(b.tables[k])&&b.tables[k].length<=5000))throw Error('Unexpected backup export');
  mkdirSync(directory,{recursive:true,mode:0o700});
  const filename='lab-'+new Date().toISOString().replaceAll(':','-')+'.json';
  writeFileSync(join(directory,filename),JSON.stringify(b),{flag:'wx',mode:0o600});
  try{checkBackupSize(directory)}
  catch{console.warn('Snapshot saved. Backup directory size could not be checked.')}
  return filename;
}

export async function startLab({container=false,directory='.sites-runtime',dist='dist',port=8789,hours=0}={}){
  if(!Number.isInteger(hours)||hours<0||hours>596)throw Error('Use LAB_BACKUP_HOURS between 0 and 596.');
  const password=container?readFileSync('/run/secrets/lab_password','utf8').trim():localSecret(directory,'lab-password');
  const state=container?'/var/lib/opensoc/db':join(directory,'lab-state');
  const backups=container?'/var/lib/opensoc/backups':join(directory,'lab-backups');
  const runtime=await createRuntime({dist,state});
  let server,timer;
  const close=async()=>{
    clearInterval(timer);
    if(server?.listening){server.close();server.closeAllConnections()}
    await runtime.close();
  };
  try{
    server=gateway({password,dispatch:runtime.dispatch,port});
    // Compose maps this container port onto host loopback only.
    server.listen(port,container?'0.0.0.0':'127.0.0.1');
    await once(server,'listening');
    if(hours>0){
      const backup=async()=>{
        try{console.log('Saved',await snapshot(runtime.dispatch,backups))}
        catch{console.error('Lab snapshot failed. Check export limits and available disk space.')}
      };
      await backup();
      timer=setInterval(backup,hours*3600000).unref();
    }
    return {server,close};
  }catch(error){
    await close();
    throw error;
  }
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  const container=process.argv[2]==='--container';
  if(process.argv.length>(container?3:2))throw Error('Usage: node ops/lab.mjs [--container]');
  const {close}=await startLab({container,hours:Number(process.env.LAB_BACKUP_HOURS||0)});
  console.log('Local dashboard ready at http://127.0.0.1:8789/');
  if(!container)console.log('Open .sites-runtime/lab-password locally to sign in. Keep this file private.');
  for(const signal of ['SIGTERM','SIGINT'])process.once(signal,close);
}
