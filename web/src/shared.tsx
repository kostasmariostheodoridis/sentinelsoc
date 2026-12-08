import { useEffect, useState, type ReactNode } from 'react';
import { ChevronRight } from 'lucide-react';
export type Row = {id:number; [key:string]:unknown};
export type Page = {items:Row[]; has_next:boolean};
export type Overview = {
  metrics: Record<string,number|null>;
  charts: Record<string,{name:string;value:number}[]>;
  alerts:Row[]; incidents:Row[]; activity:Row[];
};
let csrf = '';
export function setCsrf(value:string){csrf=value}

export async function api<T>(path:string, method='GET', body?:unknown):Promise<T> {
  const headers:Record<string,string> = {};
  if(method!=='GET') headers['X-CSRF-Token']=csrf;
  if(body!==undefined) headers['Content-Type']=body instanceof File?'application/octet-stream':'application/json';
  const res=await fetch('/api/'+path,{method,headers,body:body instanceof File?body:body===undefined?undefined:JSON.stringify(body)});
  if(!res.ok){
    if(res.status===401 && path!=='login' && path!=='session') window.dispatchEvent(new Event('session-expired'));
    const error: {detail?:unknown}=await res.json().catch(()=>({}));
    throw new Error(typeof error.detail==='string'?error.detail:'Request failed ('+res.status+')');
  }
  return res.json() as Promise<T>;
}
export function useLoad<T>(path:string){
  const [state,set]=useState<{path:string;data?:T;error?:string}>({path});
  const [rev,refresh]=useState(0);
  useEffect(()=>{
    let live=true;
    api<T>(path).then(data=>{if(live)set({path,data})},error=>{if(live)set({path,error:String(error.message)})});
    return ()=>{live=false};
  },[path,rev]);
  return {...(state.path===path?state:{}),reload:()=>refresh(n=>n+1)};
}
export function display(value:unknown){
  if(value===null || value===undefined || value==='') return '—';
  if(typeof value==='string' && /^\d{4}-\d{2}-\d{2}T/.test(value)) return new Date(value).toLocaleString();
  return String(value);
}
export function Badge({value}:{value:unknown}){
  return <span className={'badge '+String(value).toLowerCase().replaceAll(' ','-')}>{display(value)}</span>;
}
export function Table({rows,cols,open}:{rows:Row[];cols:string[];open?:(row:Row)=>void}){
  if(!rows.length)return <p className="empty">No records match this view.</p>;
  return <div className="table-scroll"><table><thead><tr>{cols.map(c=><th key={c} scope="col">{c.replaceAll('_',' ')}</th>)}{open&&<th scope="col">Details</th>}</tr></thead>
  <tbody>{rows.map(row=><tr key={row.id}>{cols.map(col=><td key={col}>{col==='severity'||col==='status'?<Badge value={row[col]}/>:display(row[col])}</td>)}{open&&<td><button className="quiet" onClick={()=>open(row)} aria-label={'Open record '+row.id}>Open <ChevronRight size={14}/></button></td>}</tr>)}</tbody></table></div>;
}
export function Load<T>({state,children}:{state:{data?:T;error?:string;reload?:()=>void};children:(data:T)=>ReactNode}){
  if(state.error)return <div role="alert" className="empty">{state.error} {state.reload&&<button onClick={state.reload}>Retry</button>}</div>;
  if(!state.data)return <p className="empty" role="status">Loading…</p>;
  return children(state.data);
}
export function Panel({title,children}:{title:string;children:ReactNode}){
  return <section className="panel"><div className="panel-head"><h2>{title}</h2></div>{children}</section>;
}
