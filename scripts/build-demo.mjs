import {build} from 'esbuild';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync,copyFileSync,readdirSync} from 'node:fs';
import {resolve} from 'node:path';

const out='dist/demo';
mkdirSync(out,{recursive:true});
const rewrite=(src,from,to)=>{
  if(!src.includes(from))throw Error('Dashboard changed. Review the demo adjustment for '+from);
  return src.replaceAll(from,to);
};
await build({entryPoints:['demo/client.jsx'],outfile:out+'/demo.js',bundle:true,minify:true,jsx:'automatic',
  alias:{'cloudflare:workers':resolve('demo/store.js'),'@':resolve('.')},
  external:['fs','path','crypto'],loader:{'.sql':'text','.css':'empty'},
  define:{'process.env.NODE_ENV':'"production"'},
  plugins:[{name:'demo-only',setup(b){
    b.onLoad({filter:/app[\\/]workspace\.ts$/},({path})=>{
      let src=readFileSync(path,'utf8');
      src=rewrite(src,'await fetch(', 'await demoRequest(');
      src=rewrite(src,"if(typeof EventSource==='undefined') return;","return;");
      return {contents:"import {demoRequest} from '../demo/client.jsx';\n"+src,loader:'ts'};
    });
    b.onLoad({filter:/app[\\/]console\.tsx$/},({path})=>{
      let src=readFileSync(path,'utf8');
      for(const [from,to] of [
        ['Private environment','Synthetic data only'],['Private workspace','Interactive demo'],
        ['Your security posture, in focus.','78 synthetic events. Explore an alert or create a case. Reload to reset.'],
        ['href="/signout-with-chatgpt?return_to=%2F"','href="./"'],['aria-label="Sign out"','aria-label="Reset demo" title="Reset demo"'],
        ['<LogOut size={16}/>','<RefreshCw size={16}/>'],
        [`{canEdit&&<button className="button primary" onClick={()=>setModal('import')}><Plus size={16}/>Ingest events</button>}`,
        '<a className="button primary" href="https://github.com/TanmayDhatrak/opensoc-ai-community" target="_blank" rel="noopener noreferrer">GitHub <ArrowUpRight size={16}/></a>'],
        ["canEdit&&scope!=='sample'","false"],
        ["useState<Scope>('all')","useState<Scope>('sample')"]
      ])src=rewrite(src,from,to);
      return {contents:src,loader:'tsx'};
    });
  }}]});
const cssRoot='dist/client/_next/static/css';
const styles=readdirSync(cssRoot).filter(n=>n.endsWith('.css')).sort().reverse();
if(!styles.length)throw Error('Run npm run build first');
writeFileSync(out+'/demo.css',styles.map(n=>readFileSync(cssRoot+'/'+n,'utf8')).join('\n'));
for(const [from,to] of [['demo/index.html','index.html'],['public/alertlantern.svg','alertlantern.svg'],['node_modules/sql.js/dist/sql-wasm.wasm','sql-wasm.wasm'],['node_modules/sql.js/LICENSE','sql-js-LICENSE.txt'],['data/mitre-catalog.LICENSE.txt','mitre-LICENSE.txt'],['LICENSE','LICENSE.txt'],['NOTICE','NOTICE.txt']])copyFileSync(from,out+'/'+to);
const notices=['react','react-dom','lucide-react','scheduler','zod'].map(pkg=>pkg+'\n'+readFileSync('node_modules/'+pkg+'/LICENSE','utf8'));
writeFileSync(out+'/third-party.txt',notices.join('\n\n'));
// GitHub Pages can cache the previous script and stylesheet across a release.
// Keep the portfolio URL stable and change only the references whose bytes changed.
let html=readFileSync(out+'/index.html','utf8');
for(const file of ['demo.js','demo.css']){
  const version=createHash('sha256').update(readFileSync(out+'/'+file)).digest('hex').slice(0,16);
  html=rewrite(html,'"./'+file+'"','"./'+file+'?v='+version+'"');
}
writeFileSync(out+'/index.html',html);
console.log('Built interactive demo in '+out);
