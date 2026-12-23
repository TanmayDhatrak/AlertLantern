// Per-tab SQLite. Every reload creates a new database from the public schema.
import init from 'sql.js';
import base from '../drizzle/0000_youthful_thunderball.sql';
import upgrade from '../drizzle/0001_known_scarlet_witch.sql';
import lifecycle from '../drizzle/0002_indicator_lifecycle.sql';
import hostDays from '../drizzle/0003_host_days.sql';
import feeds from '../drizzle/0004_feed_schedules.sql';
import lineage from '../drizzle/0005_process_lineage.sql';
import rules from '../drizzle/0006_online_logs_and_rules.sql';
let db;
class Statement {
  constructor(query){this.query=query;this.values=[];}
  bind(...args){this.values=args;return this;}
  execute(){
    const stmt=db.prepare(this.query);
    try{
      stmt.bind(this.values);
      const results=[];
      while(stmt.step()) results.push(stmt.getAsObject());
      return {results,success:true,meta:{changes:db.getRowsModified()}};
    }finally{stmt.free();}
  }
  async all(){return this.execute();}
  async first(){return this.execute().results[0]??null;}
  async run(){return this.execute();}
}
export const waitUntil=work=>{void work;};
export const env={SOC_TEAM_JSON:JSON.stringify({owner:'sample',analysts:['guest']}),DB:{
  prepare:query=>new Statement(query),
  batch:async statements=>{
    db.run('BEGIN');
    try{const out=statements.map(s=>s.execute());db.run('COMMIT');return out;}
    catch(e){db.run('ROLLBACK');throw e;}
  }
}};
export async function openDB(){
  const SQL=await init({locateFile:()=>new URL('./sql-wasm.wasm',location.href).href});
  db=new SQL.Database();
  db.run(base);db.run(upgrade);db.run(lifecycle);db.run(hostDays);db.run(feeds);db.run(lineage);db.run(rules);
}
