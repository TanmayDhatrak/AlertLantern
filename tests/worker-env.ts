import {DatabaseSync,type SQLInputValue} from 'node:sqlite';
import fs from 'node:fs';
const sql=new DatabaseSync(':memory:');
for(const file of fs.readdirSync('drizzle').filter(f=>f.endsWith('.sql')).sort())sql.exec(fs.readFileSync(`drizzle/${file}`,'utf8'));
class Statement {
 values:SQLInputValue[]=[];
 constructor(public query:string){}
 bind(...values:SQLInputValue[]){if(values.length>100)throw new Error('D1 bound parameter limit exceeded');this.values=values;return this;}
 async all(){return {results:sql.prepare(this.query).all(...this.values),success:true};}
 async first(){return sql.prepare(this.query).get(...this.values)||null;}
 execute(){
   const stmt=sql.prepare(this.query);
   if(/^\s*SELECT\b|\bRETURNING\b/i.test(this.query)) return {success:true,results:stmt.all(...this.values),meta:{}};
   return {success:true,results:[],meta:stmt.run(...this.values)};
 }
 async run(){return this.execute();}
}
// Background work started by a request. Tests await it with settled().
const background:Promise<unknown>[]=[];
export const waitUntil=(work:Promise<unknown>)=>{background.push(work);};
export const settled=async()=>{while(background.length)await Promise.all(background.splice(0));};
export const env:Record<string,unknown>={DB:{prepare:(q:string)=>new Statement(q),batch:async(statements:Statement[])=>{
 sql.exec('BEGIN');
 try{const results=statements.map(s=>s.execute());sql.exec('COMMIT');return results;}
 catch(e){sql.exec('ROLLBACK');throw e;}
}}};
