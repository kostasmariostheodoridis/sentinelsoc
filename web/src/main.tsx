import { lazy, Suspense, useEffect, useState, type FormEvent } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Activity, BellRing, ChevronLeft, ChevronRight, CircleHelp, ClipboardList, Database,
  FileBarChart, Fingerprint, LayoutDashboard, LogOut, Menu, Search, Settings, Shield,
  ShieldAlert, Sparkles, Upload, X,
} from 'lucide-react';
import { api, setCsrf, Badge, display, Load, Panel, Table, useLoad, type Page, type Row } from './shared';
import './style.css';

type User = {id:number; username:string; role:'admin'|'analyst'; csrf:string};
type Primitive = string | number | boolean | null;
type ConversationMessage = ModelOutput & {id:number;focus:string;created:string};
type ModelOutput = {label:string;confirmed:string[];hypotheses:string[];defensive_steps:string[];missing_evidence:string[]};
const nav = [
  ['Overview','overview',LayoutDashboard],['Security Events','events',Activity],
  ['Alerts','alerts',BellRing],['Incidents','incidents',ShieldAlert],
  ['Detection Rules','rules',Fingerprint],['Log Sources','sources',Database],
  ['AI Security Assistant','assistant',Sparkles],['Reports','reports',FileBarChart],
  ['Audit Log','audit',ClipboardList],['Settings','settings',Settings],
] as const;
type Screen = typeof nav[number][1];
const levels = ['Informational','Low','Medium','High','Critical'];
const adminScreens = new Set<Screen>(['rules','audit','settings']);
const statuses = {
  alerts:['New','Acknowledged','Investigating','Resolved','False Positive'],
  incidents:['Open','Triage','Investigating','Containment Planning','Remediation Planning','Resolved','Closed'],
};
function pager(page:number,hasNext:boolean,change:(p:number)=>void){
  return <div className="pagination"><button aria-label="Previous page" disabled={page===1} onClick={()=>change(page-1)}><ChevronLeft size={16}/></button><span>Page {page}</span><button aria-label="Next page" disabled={!hasNext} onClick={()=>change(page+1)}><ChevronRight size={16}/></button></div>;
}
const OverviewPage = lazy(()=>import('./overview'));
const IncidentReport = lazy(()=>import('./incident-report'));
type Action = (fn:()=>Promise<unknown>,message:string)=>Promise<boolean>;
function RecordDetail({kind,id,act}:{kind:'alerts'|'incidents';id:number;act:Action}){
  const state=useLoad<Row>(kind+'/'+id);
  const people=useLoad<User[]>('users');
  const [report,setReport]=useState(false);
  return <Load state={state}>{row=>report?<Suspense fallback={<p role="status">Loading report…</p>}>
    <IncidentReport row={row} close={()=>setReport(false)}/>
  </Suspense>:<>
    {kind==='incidents'&&<div className="toolbar"><button onClick={()=>setReport(true)}>View incident report</button></div>}
    <Panel title={display(row.title)}><div className="body"><Badge value={row.severity}/> <Badge value={row.status}/><p>{display(row.description)}</p>
      {kind==='incidents'&&<p>Linked alerts: {display((row.alert_ids as number[]).join(', '))}</p>}
      <form className="form-grid" key={JSON.stringify([row.status,row.assigned_to,row.defensive_actions,row.resolution,row.hypotheses])} onSubmit={async e=>{
        e.preventDefault();const f=new FormData(e.currentTarget);
        const payload:Record<string,Primitive>={assigned_to:f.get('owner')?Number(f.get('owner')):null,note:String(f.get('note'))};
        if(f.get('status'))payload.status=String(f.get('status'));
        if(kind==='incidents'){payload.defensive_actions=String(f.get('actions'));payload.resolution=String(f.get('resolution'));payload.hypotheses=String(f.get('hypotheses'));}
        if(payload.status&&!window.confirm('Apply this status transition?'))return;
        if(await act(()=>api(kind+'/'+id,'PATCH',payload),'Investigation saved'))state.reload();
      }}>
        <label>Next status<select name="status"><option value="">Keep {display(row.status)}</option>{(row.transitions as string[]).map(s=><option key={s}>{s}</option>)}</select></label>
        <label>Assigned analyst<select name="owner" defaultValue={String(row.assigned_to??'')}><option value="">Unassigned</option>{people.data?.map(p=><option value={p.id} key={p.id}>{p.username}</option>)}</select></label>
        <label className="wide">Investigation note<textarea name="note" maxLength={1500}/></label>
        {kind==='incidents'&&<><label className="wide">Hypotheses<textarea name="hypotheses" defaultValue={String(row.hypotheses??'')} maxLength={3000}/></label><label className="wide">Defensive actions<textarea name="actions" defaultValue={String(row.defensive_actions??'')} maxLength={3000}/></label><label className="wide">Resolution summary<textarea name="resolution" defaultValue={String(row.resolution??'')} maxLength={3000}/></label></>}
        <button className="primary" type="submit">Save investigation</button>
      </form>
    </div></Panel>
    {kind==='incidents'&&<Panel title="Related alerts"><Table rows={row.alerts as Row[]} cols={['id','title','severity','status']}/></Panel>}
    <Panel title="Evidence"><Table rows={row.events as Row[]} cols={['id','timestamp','kind','ip','username']}/></Panel>
    <Panel title="Investigation timeline"><Table rows={row.history as Row[]} cols={['created','status','user_id','note']}/></Panel>
  </>}</Load>;
}
function Records({kind,open,act}:{kind:'events'|'alerts'|'incidents'|'audit';open:(kind:'alerts'|'incidents',id:number)=>void;act:Action}){
  const [page,setPage]=useState(1),[query,setQuery]=useState(''),[severity,setSeverity]=useState('');
  const [filter,setFilter]=useState(''),[order,setOrder]=useState('newest'),[creating,setCreating]=useState(false);
  const params=new URLSearchParams({page:String(page)});
  if(query)params.set('q',query);if(severity)params.set('severity',severity);
  if(filter)params.set(kind==='events'?'category':'status',filter);
  if(kind==='alerts'||kind==='incidents')params.set('order',order);
  const state=useLoad<Page>(kind+'?'+params);
  const cols=kind==='events'?['timestamp','severity','category','message','ip','username','hostname']:
    kind==='audit'?['created','action','user_id','target']:['id','title','severity','status','assigned_to','created'];
  const options=kind==='events'?['authentication','authorization','application','web']:kind==='audit'?[]:statuses[kind];
  return <>{kind==='incidents'&&<button className="primary standalone" onClick={()=>setCreating(!creating)}>{creating?'Cancel':'Create incident'}</button>}
    {creating&&<Panel title="New incident"><form className="form-grid body" onSubmit={async e=>{
      e.preventDefault();const form=new FormData(e.currentTarget);
      const ids=String(form.get('alerts')||'').trim();
      if(await act(()=>api(kind,'POST',{title:form.get('title'),description:form.get('description'),severity:form.get('severity'),alert_ids:ids?ids.split(',').map(Number):[]}), 'Incident created')){
        setCreating(false);state.reload();
      }
    }}><label>Title<input name="title" required maxLength={100}/></label><label>Severity<select name="severity">{levels.map(s=><option key={s}>{s}</option>)}</select></label><label className="wide">Description<textarea name="description" required maxLength={3000}/></label><label>Alert IDs, comma-separated<input name="alerts" pattern="[0-9 ,]*"/></label><button className="primary" type="submit">Save incident</button></form></Panel>}
    <section className="panel">{kind!=='audit'&&<div className="filters">
      <label className="search"><Search size={16}/><input aria-label="Search records" placeholder="Search records…" maxLength={100} value={query} onChange={e=>{setQuery(e.target.value);setPage(1)}}/></label>
      <select aria-label="Severity" value={severity} onChange={e=>{setSeverity(e.target.value);setPage(1)}}><option value="">All severities</option>{levels.map(s=><option key={s}>{s}</option>)}</select>
      <select aria-label={kind==='events'?'Category':'Status'} value={filter} onChange={e=>{setFilter(e.target.value);setPage(1)}}><option value="">{kind==='events'?'All categories':'All statuses'}</option>{options.map(s=><option key={s}>{s}</option>)}</select>
      {kind!=='events'&&<select aria-label="Sort order" value={order} onChange={e=>{setOrder(e.target.value);setPage(1)}}><option value="newest">Newest first</option><option value="oldest">Oldest first</option></select>}
    </div>}
    <Load state={state}>{data=><><Table rows={data.items} cols={cols} open={kind==='alerts'||kind==='incidents'?r=>open(kind,r.id):undefined}/>{pager(page,data.has_next,setPage)}</>}</Load>
    </section>
  </>;
}
function Sources({admin,act}:{admin:boolean;act:Action}){
  const sources=useLoad<Row[]>('sources');
  const imports=useLoad<Row[]>('imports');
  const [summary,setSummary]=useState('');
  return <>
    {admin&&<div className="charts"><Panel title="Import security logs"><form className="form-grid body" onSubmit={async e=>{
      e.preventDefault();const f=new FormData(e.currentTarget);const file=f.get('file');
      if(file instanceof File&&file.size&&window.confirm('Import this local file?')){
        await act(async()=>{const r=await api<{inserted:number;duplicates:number;malformed:number}>('import?source='+f.get('source')+'&format='+f.get('format'),'POST',file);setSummary(`Inserted ${r.inserted} · Duplicates ${r.duplicates} · Malformed ${r.malformed}`);imports.reload()},'Import complete');
      }
    }}><label>Log source<select required name="source"><option value="">Choose a source</option>{sources.data?.map(s=><option key={s.id} value={s.id}>{display(s.name)}</option>)}</select></label><label>Format<select name="format"><option value="jsonl">JSON Lines</option><option value="csv">CSV</option><option value="auth">Linux / SSH authentication</option><option value="access">Web access</option></select></label><label className="wide">Local file<input type="file" name="file" required/></label><button className="primary" type="submit"><Upload size={16}/> Import</button>{summary&&<output className="wide">{summary}</output>}</form></Panel>
    <Panel title="Register a log source"><form className="body form-grid" onSubmit={async e=>{e.preventDefault();const form=e.currentTarget;const f=new FormData(form);if(await act(()=>api('sources','POST',{name:f.get('name')}),'Source created')){form.reset();sources.reload()}}}><label className="wide">Source name<input name="name" required maxLength={100}/></label><button className="primary">Add source</button></form></Panel></div>}
    <Panel title="Registered sources"><Load state={sources}>{rows=><Table rows={rows} cols={['id','name']}/>}</Load></Panel>
    <Panel title="Import history"><Load state={imports}>{rows=><Table rows={rows.map(r=>({...r,...r.summary as Record<string,number>}))} cols={['id','source_id','created','inserted','duplicates','malformed']}/>}</Load></Panel>
  </>;
}
function Rules({act}:{act:Action}){
  const rules=useLoad<Row[]>('rules');
  const executions=useLoad<Row[]>('executions');
  const [editing,setEditing]=useState<Row|null>(null);
  const c=editing?.conditions as Record<string,Primitive>|undefined;
  return <>
    <div className="toolbar"><button className="primary" onClick={()=>setEditing({id:0})}>Create rule</button><button onClick={async()=>{if(window.confirm('Run enabled rules on stored security events?')&&await act(()=>api('rules/run','POST'),'Detection run complete')){rules.reload();executions.reload()}}}>Run detection</button></div>
    {editing&&<Panel title={editing.id?'Edit detection rule':'New detection rule'}><form className="form-grid body" key={editing.id} onSubmit={async e=>{
      e.preventDefault();const f=new FormData(e.currentTarget);
      const payload={name:f.get('name'),description:f.get('description'),severity:f.get('severity'),enabled:f.has('enabled'),conditions:{mode:f.get('mode'),kind:f.get('kind'),group_by:f.get('group'),threshold:Number(f.get('threshold')),window_minutes:Number(f.get('window')),allowed_start:Number(f.get('start')),allowed_end:Number(f.get('end'))}};
      if(await act(()=>api(editing.id?'rules/'+editing.id:'rules',editing.id?'PUT':'POST',payload),'Rule saved')){setEditing(null);rules.reload()}
    }}>
    <label>Name<input name="name" required maxLength={100} defaultValue={String(editing.name??'')}/></label>
    <label>Severity<select name="severity" defaultValue={String(editing.severity??'Medium')}>{levels.map(s=><option key={s}>{s}</option>)}</select></label>
    <label className="wide">Description<textarea name="description" required maxLength={500} defaultValue={String(editing.description??'')}/></label>
    <label>Mode<select name="mode" defaultValue={String(c?.mode??'count')}>{['count','failure_then_success','off_hours','distinct_accounts','frequency'].map(s=><option key={s}>{s}</option>)}</select></label>
    <label>Event type<select name="kind" defaultValue={String(c?.kind??'auth_failure')}>{['auth_failure','auth_success','privilege','access_denied','app_error','http_error','http_ok','activity'].map(s=><option key={s}>{s}</option>)}</select></label>
    <label>Group by<select name="group" defaultValue={String(c?.group_by??'source')}>{['source','ip','username'].map(s=><option key={s}>{s}</option>)}</select></label>
    <label>Threshold<input type="number" name="threshold" required min={1} max={50} defaultValue={Number(c?.threshold??5)}/></label>
    <label>Window in minutes<input type="number" name="window" required min={1} max={1440} defaultValue={Number(c?.window_minutes??15)}/></label>
    <label>Allowed start hour (UTC)<input type="number" name="start" required min={0} max={23} defaultValue={Number(c?.allowed_start??8)}/></label>
    <label>Allowed end hour (UTC)<input type="number" name="end" required min={1} max={24} defaultValue={Number(c?.allowed_end??18)}/></label>
    <label className="check"><input type="checkbox" name="enabled" defaultChecked={editing.enabled!==false}/> Enabled</label>
    <button className="primary">Save rule</button><button type="button" onClick={()=>setEditing(null)}>Cancel</button>
    </form></Panel>}
    <Panel title="Detection rules"><Load state={rules}>{rows=><Table rows={rows} cols={['name','severity','enabled','detection_count','last_execution']} open={setEditing}/>}</Load></Panel>
    <Panel title="Execution history"><Load state={executions}>{rows=><Table rows={rows} cols={['created','rule_id','scanned','created_alerts']}/>}</Load></Panel>
  </>;
}
function AnalysisCard({output}:{output:ModelOutput}){
  return <Panel title={output.label}><div className="body output">{([['Confirmed evidence',output.confirmed],['Hypotheses',output.hypotheses],['Defensive steps',output.defensive_steps],['Missing evidence',output.missing_evidence]] as const).map(([label,items])=><section key={label}><h3>{label}</h3><ul>{items.map((s,i)=><li key={i}>{s}</li>)}</ul></section>)}</div></Panel>;
}
function Conversation({id}:{id:number}){
  const state=useLoad<{messages:ConversationMessage[]}>('incidents/'+id+'/conversation');
  const focusLabels:Record<string,string>={summary:'Summarize incident',evidence:'Review evidence',next_steps:'Suggest defensive next steps'};
  return <Panel title={'Your conversation for incident #'+id}>
    <Load state={state}>{data=>data.messages.length?<div className="body">{data.messages.map(message=><section key={message.id}>
      <p className="conversation-turn">{focusLabels[message.focus]} · {display(message.created)}</p>
      <AnalysisCard output={message}/>
    </section>)}</div>:<p className="empty">No saved analyses for this incident.</p>}</Load>
  </Panel>;
}
function Assistant({act}:{act:Action}){
  const [output,setOutput]=useState<ModelOutput>();
  const [busy,setBusy]=useState(false);
  const [conversation,setConversation]=useState<{id:number;revision:number}>();
  const [target,setTarget]=useState('incident');
  const [record,setRecord]=useState('');
  return <><Panel title="Analyze recorded evidence"><form className="form-grid body" onSubmit={async e=>{
    e.preventDefault();const f=new FormData(e.currentTarget);setOutput(undefined);setBusy(true);
    await act(async()=>{
      const answer=await api<ModelOutput>('assistant','POST',{target,id:Number(record),focus:f.get('focus')});
      if(target==='incident'){
        setConversation(previous=>({id:Number(record),revision:(previous?.revision??0)+1}));
      }else{
        setConversation(undefined);
        setOutput(answer);
      }
    },'Analysis complete');setBusy(false);
  }}><label>Record type<select name="target" value={target} onChange={e=>{setTarget(e.target.value);setConversation(undefined);setOutput(undefined)}}><option value="incident">Incident</option><option value="alert">Alert</option><option value="event">Security event</option></select></label>
  <label>Record ID<input name="id" type="number" min={1} required value={record} onChange={e=>{setRecord(e.target.value);setConversation(undefined);setOutput(undefined)}}/></label>
  <label>Analysis focus<select name="focus"><option value="summary">Summarize record</option><option value="evidence">Review evidence</option><option value="next_steps">Suggest defensive next steps</option></select></label>
  <div className="toolbar"><button disabled={busy} className="primary"><Sparkles size={16}/>{busy?'Analyzing…':'Analyze'}</button>
  {target==='incident'&&<button type="button" disabled={!Number.isInteger(Number(record))||Number(record)<1||busy} onClick={()=>setConversation({id:Number(record),revision:0})}>Load conversation</button>}</div>
  </form></Panel>
  {output&&<AnalysisCard output={output}/>}
  {conversation&&<Conversation key={conversation.id+':'+conversation.revision} id={conversation.id}/>}</>;
}
function Reports({act}:{act:Action}){
  const [result,setResult]=useState<{path:string;kind:string;start:string;end:string;items:Row[]}>();
  const date=(offset:number)=>new Date(Date.now()+offset*86400000).toISOString().slice(0,10);
  return <><Panel title="Generate a report"><form className="form-grid body" onSubmit={async e=>{
    e.preventDefault();const p=new URLSearchParams();const form=new FormData(e.currentTarget);
    for(const k of ['kind','start','end'])p.set(k,String(form.get(k)));
    const path='reports?'+p;
    await act(async()=>{const {items}=await api<{items:{group:string;count:number}[]}>(path);setResult({path,kind:p.get('kind')!,start:p.get('start')!,end:p.get('end')!,items:items.map((r,id)=>({...r,id}))})},'Report generated');
  }}><label>Report type<select name="kind"><option value="overview">Security Overview Report</option><option value="incidents">Incident Status Report</option><option value="authentication">Authentication Activity Report</option><option value="detection">Detection Rule Summary</option><option value="severity">Alert Severity Report</option></select></label><label>Start date (UTC)<input type="date" name="start" required defaultValue={date(-7)}/></label><label>End date (UTC)<input type="date" name="end" required defaultValue={date(0)}/></label><button className="primary">Generate report</button></form></Panel>
  {result&&<div className="printable"><Panel title={result.kind+' report · '+result.start+' to '+result.end}><Table rows={result.items} cols={['group','count']}/><div className="toolbar body"><a className="button" href={'/api/'+result.path+'&csv_export=true'}>Download CSV</a><button onClick={()=>window.print()}>Print report</button></div></Panel></div>}</>;
}
function SettingsPage({act}:{act:Action}){
  const users=useLoad<Row[]>('users');
  return <><Panel title="Create user"><form className="form-grid body" onSubmit={async e=>{
    e.preventDefault();const form=e.currentTarget;const data=Object.fromEntries(new FormData(form));
    if(await act(()=>api('users','POST',data),'User created')){form.reset();users.reload()}
  }}><label>Username<input name="username" required pattern="[a-zA-Z0-9._\-]{1,64}"/></label><label>Temporary password<input name="password" type="password" minLength={14} maxLength={128} autoComplete="new-password" required/></label><label>Role<select name="role"><option value="analyst">Security Analyst</option><option value="admin">Administrator</option></select></label><button className="primary">Create user</button></form></Panel>
  <Panel title="User sessions"><Load state={users}>{rows=><div className="body users">{rows.map(r=><div key={r.id}><span>{display(r.username)} <Badge value={r.role}/></span><button onClick={()=>{if(window.confirm('Revoke all sessions for '+r.username+'?'))void act(()=>api('users/'+r.id+'/sessions','DELETE'),'Sessions revoked')}}>Revoke sessions</button></div>)}</div>}</Load></Panel></>;
}
const subtitles:Record<Screen,string>={
  overview:'Monitor security activity across your environment.',events:'Search and filter normalized log records.',
  alerts:'Review detection alerts and correlated evidence.',incidents:'Track investigations from triage through resolution.',
  rules:'Configure and run deterministic detections.',sources:'Manage registered sources and local log imports.',
  assistant:'Review findings and human-led investigation steps.',reports:'Summarize activity within a UTC date range.',
  audit:'Review administrative and investigation activity.',settings:'Manage local accounts and sessions.',
};
function Login({done}:{done:(u:User)=>void}){
  const [error,setError]=useState(''),[busy,setBusy]=useState(false);
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault();setError('');setBusy(true);
    try{done(await api<User>('login','POST',Object.fromEntries(new FormData(e.currentTarget))))}
    catch(err){setError((err as Error).message)}finally{setBusy(false)}
  }
  return <main className="login"><div className="login-card"><div className="brand"><div className="logo"><Shield size={22}/></div>SentinelSOC</div><h1>Sign in</h1><p>Security Operations Workspace</p><form onSubmit={submit}><label>Username<input autoComplete="username" name="username" required maxLength={64}/></label><label>Password<input autoComplete="current-password" name="password" type="password" required maxLength={128}/></label>{error&&<p role="alert">{error}</p>}<button disabled={busy} className="primary">{busy?'Signing in…':'Sign in'}</button></form></div></main>;
}
function App(){
  const [user,setUser]=useState<User|null>(),[screen,setScreen]=useState<Screen>('overview');
  const [detail,setDetail]=useState<{kind:'alerts'|'incidents';id:number}>();
  const [drawer,setDrawer]=useState(false),[toast,setToast]=useState<{text:string;error:boolean}>();
  const [light,setLight]=useState(()=>localStorage.getItem('soc-theme')==='light');
  function session(u:User|null){setCsrf(u?.csrf??'');setUser(u)}
  useEffect(()=>{
    let live=true;api<User>('session').then(u=>{if(live)session(u)},()=>{if(live)session(null)});
    const expire=()=>session(null);window.addEventListener('session-expired',expire);
    return ()=>{live=false;window.removeEventListener('session-expired',expire)};
  },[]);
  useEffect(()=>{document.documentElement.dataset.theme=light?'light':'dark';localStorage.setItem('soc-theme',light?'light':'dark')},[light]);
  useEffect(()=>{if(!toast)return;const t=setTimeout(()=>setToast(undefined),5400);return()=>clearTimeout(t)},[toast]);
  const act:Action=async(fn,message)=>{try{await fn();setToast({text:message,error:false});return true}catch(e){setToast({text:(e as Error).message,error:true});return false}};
  function go(id:Screen){setScreen(id);setDetail(undefined);setDrawer(false)}
  function open(kind:'alerts'|'incidents',id:number){go(kind);setDetail({kind,id})}
  if(user===undefined)return <main className="login">Loading SentinelSOC…</main>;
  if(!user)return <Login done={u=>{session(u);go('overview')}}/>;
  const admin=user.role==='admin';
  return <div className="shell">
    {drawer&&<button aria-label="Close navigation" className="scrim" onClick={()=>setDrawer(false)}/>}
    <aside className={drawer?'sidebar visible':'sidebar'}><div className="brand"><div className="logo"><Shield size={22}/></div><div>SentinelSOC<small>Security operations</small></div></div>
    <nav aria-label="Workspace">{nav.filter(([,id])=>admin||!adminScreens.has(id)).map(([label,id,Icon])=><button key={id} onClick={()=>go(id)} aria-current={screen===id?'page':undefined}><Icon size={17}/>{label}</button>)}</nav>
    <div className="sidebar-bottom"><button className="quiet" onClick={()=>setLight(!light)}><CircleHelp size={17}/>{light?'Dark appearance':'Light appearance'}</button><div className="account"><div className="avatar">{user.username.slice(0,2).toUpperCase()}</div><div><b>{user.username}</b><small>{admin?'Administrator':'Security Analyst'}</small></div><button className="quiet" aria-label="Sign out" onClick={()=>void act(async()=>{await api('logout','POST');session(null)},'Signed out')}><LogOut size={17}/></button></div></div>
    </aside>
    <div className="workspace"><header className="top"><button className="menu quiet" aria-label="Open navigation" onClick={()=>setDrawer(true)}><Menu size={21}/></button><span>Workspace <ChevronRight size={14}/> {nav.find(([,id])=>id===screen)?.[0]}</span></header>
      <main className="content"><div className="page-title"><div><h1>{nav.find(([,id])=>id===screen)?.[0]}{detail?' #'+detail.id:''}</h1><p>{subtitles[screen]}</p></div>{detail&&<button onClick={()=>setDetail(undefined)}><ChevronLeft size={16}/> Back to list</button>}</div>
      {detail?<RecordDetail key={detail.kind+detail.id} {...detail} act={act}/>:screen==='overview'?<Suspense fallback={<p role="status">Loading overview…</p>}><OverviewPage open={open}/></Suspense>:screen==='events'||screen==='alerts'||screen==='incidents'||screen==='audit'?<Records key={screen} kind={screen} open={open} act={act}/>:screen==='sources'?<Sources admin={admin} act={act}/>:screen==='rules'?<Rules act={act}/>:screen==='assistant'?<Assistant act={act}/>:screen==='reports'?<Reports act={act}/>:<SettingsPage act={act}/>}
      </main>
    </div>
    {toast&&<div className={'toast '+(toast.error?'error':'')} role={toast.error?'alert':'status'}>{toast.text}<button className="quiet" aria-label="Dismiss notification" onClick={()=>setToast(undefined)}><X size={15}/></button></div>}
  </div>;
}
createRoot(document.getElementById('root')!).render(<App/>);
