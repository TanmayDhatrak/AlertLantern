import {Info} from 'lucide-react';
import type {Row} from './widgets';

/** Shows how a question was understood, and on request the exact query. */
export function WhatRan({ran}:{ran:Row}){
 return <section className="what-ran" aria-label="What this search ran"><Info size={16}/><div>
  <p><strong>What ran:</strong> {ran.summary.join(' ')}</p>
  <details><summary>Show the exact query</summary>
   <pre className="code-block">{ran.sql}</pre>
   <p>Each question mark takes one value, in this order: {ran.values.map((v:unknown,i:number)=><span key={i}>{i?', ':''}<code>{String(v)}</code></span>)}. Fixed marks in quotes are not values.</p>
  </details></div></section>;
}
