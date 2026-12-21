import {useEffect, useRef, useState} from 'react';
import type {Row} from './widgets';

export type Scope = 'all' | 'live' | 'sample';
export type Kind = 'event' | 'alert' | 'case';
export type Detail = { kind: Kind; data: Row };
export type Filters = Record<string,string>;
export type QueueState = {q: string; status: string; severity: string; page: number};
export const emptyQueue: QueueState = {q:'', status:'', severity:'', page:1};
export type Role = 'viewer'|'analyst'|'owner';
export type PanelActions = {busy:boolean;act:Action;role:Role;notify:(message:string)=>void};
export type Action = (fn:()=>Promise<unknown>, message?:string)=>Promise<void>;

export async function request(path:string, method='GET', data?:unknown, signal?:AbortSignal) {
  const response=await fetch('/api/'+path,{
    method, signal, cache:'no-store',
    headers:data===undefined?undefined:{'Content-Type':'application/json'},
    body:data===undefined?undefined:JSON.stringify(data)
  });
  if (response.redirected || response.status===401) throw new Error('Session expired. Sign in again to continue.');
  return response;
}

export async function api(path:string, method='GET', data?:unknown, signal?:AbortSignal): Promise<Row> {
  const response=await request(path,method,data,signal);
  let result: Row;
  try { result=await response.json() as Row; }
  catch { throw new Error('Unexpected server response. Check the connection and try again.'); }
  if(!response.ok) throw new Error(result.error || 'Request failed. Try again.');
  return result;
}

export function parameters(values:Record<string, string|number>) {
  const params=new URLSearchParams();
  for(const [key,value] of Object.entries(values)) if(value!=='') params.set(key,String(value));
  return params.toString();
}

// One connection per visible dashboard, independent of scope, pagination and search.
export function useLiveUpdates(refresh:()=>Promise<void>){
  const [connected,setConnected]=useState(false);
  const refreshRef=useRef(refresh);
  useEffect(()=>{ refreshRef.current=refresh; void refresh(); },[refresh]);
  useEffect(()=>{
    let stream:EventSource|undefined, poll:number|undefined, retry:number|undefined;
    let revision:string|undefined, lastMessage=0;
    function close(){
      stream?.close();
      setConnected(false);
      stream=undefined;
      window.clearInterval(poll);
      window.clearTimeout(retry);
      poll=undefined;
    }
    function fallback(){
      setConnected(false);
      if (poll===undefined) poll=window.setInterval(()=>{
        if(!lastMessage||Date.now()-lastMessage>60000) {setConnected(false);void refreshRef.current();}
      },30000);
    }
    function connect(){
      if (document.hidden) return;
      lastMessage=0;
      fallback();
      if(typeof EventSource==='undefined') return;
      const source=new EventSource('/api/stream');
      stream=source;
      source.onmessage=message=>{
        if (stream!==source) return;
        let update;
        try { update=JSON.parse(message.data); } catch {return;}
        if(typeof update?.revision!=='string') return;
        lastMessage=Date.now();
        setConnected(true);
        if(revision!==update.revision) void refreshRef.current();
        revision=update.revision;
      };
      source.onerror=()=>{
        if(stream!==source)return;
        // A bounded stream reconnects automatically. Poll until another snapshot arrives.
        lastMessage=0;
        fallback();
        if(source.readyState===EventSource.CLOSED){
          source.close();
          stream=undefined;
          retry=window.setTimeout(connect,30000);
        }
      };
    }
    function visibility(){
      close();
      if (!document.hidden){void refreshRef.current();connect();}
    }
    connect();
    document.addEventListener('visibilitychange',visibility);
    return ()=>{close();document.removeEventListener('visibilitychange',visibility);};
  },[]);
  return connected;
}
