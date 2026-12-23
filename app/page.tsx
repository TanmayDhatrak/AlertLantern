import {getChatGPTUser} from './chatgpt-auth';
import Console from './console';
import {ShieldCheck,ArrowUpRight,Fingerprint,Layers3,Radar} from 'lucide-react';
export const dynamic='force-dynamic';
export default async function Page(){
 const user=await getChatGPTUser();
 if(!user)return <main className="login-page"><div className="login-grid"/><div className="login-brand"><ShieldCheck size={32}/><span>Alert<span className="accent">Lantern</span></span><small>SECURITY OPERATIONS</small></div><section className="login-content"><div className="eyebrow"><span className="status-dot"/> ALERTLANTERN · VERSION 2.2</div><h1>See the signal.<br/><span>Understand the threat.</span></h1><p>Your command center for evidence-led security operations. Bring your logs, connect the dots, and investigate with clarity.</p><a className="button primary login-button" href="/signin-with-chatgpt?return_to=%2F" target="_top">Sign in to AlertLantern <ArrowUpRight size={19}/></a><div className="login-note"><Fingerprint size={16}/> Private workspace · Your data stays in your account</div><div className="login-features"><div><Radar/><strong>Detect</strong><span>Rules, advisory models, and correlation</span></div><div><Layers3/><strong>Investigate</strong><span>Every finding backed by evidence</span></div></div></section><div className="login-orbit"><div/><div/><div/><ShieldCheck size={92}/><span>OBSERVE · CORRELATE · RESPOND</span></div><footer className="login-footer">AlertLantern 2.2 <span>Built for analysts. Grounded in evidence.</span></footer></main>;
 return <Console user={{name:user.displayName,email:user.email}}/>;
}
