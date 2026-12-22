import React from 'react';
import {createRoot} from 'react-dom/client';
import Console from '../app/console';
import {POST} from '../app/api/[...path]/route';
import {ingest} from '../lib/server/ingest';
import {demoEvents} from './events';
import {openDB} from './store';

async function call(path,options={},actor='guest'){
  const headers=new Headers(options.headers);
  headers.set('oai-authenticated-user-id',actor);
  const req=new Request(new URL(path,location.origin),{...options,headers});
  const route=new URL(req.url).pathname;
  if(!route.startsWith('/api/')||/^\/api\/(ingest|tokens|backup|intelligence\/preview)/.test(route))
    return Response.json({error:'Use the local lab for your own data.'},{status:403});
  return POST(req);
}
export function demoRequest(path,options){return call(path,options);}
const root=document.querySelector('#root');
async function main(){
  await openDB();
  // Older demo-only events first, so the shared samples stay at the top of the newest alerts.
  await ingest({owner:'sample',actor:'sample',role:'owner'},demoEvents(),true);
  const seeded=await call('/api/samples',{method:'POST',headers:{'content-type':'application/json'},body:'{}'},'sample');
  if(!seeded.ok)throw Error('Sample setup failed');
  createRoot(root).render(<Console user={{name:'Guest analyst',email:'guest@example.invalid'}}/>);
}
main().catch(error=>{console.error(error);root.textContent='The demo could not load. Refresh this page or try the local lab from GitHub.';});
