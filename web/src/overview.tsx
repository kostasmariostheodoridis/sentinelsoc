import { Activity, BellRing, ClipboardList, Database, Fingerprint, Shield, ShieldAlert, Terminal } from 'lucide-react';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Load, Panel, Table, useLoad, type Overview } from './shared';

export default function OverviewPage({open}:{open:(type:'alerts'|'incidents',id:number)=>void}){
  const state=useLoad<Overview>('overview');
  return <Load state={state}>{data=><>
    <div className="metrics">{Object.entries(data.metrics).map(([label,value],i)=>{
      const Icon=[Activity,Terminal,BellRing,ShieldAlert,Shield,ClipboardList,Fingerprint,Database,Activity,Activity][i];
      return <article className="metric" key={label}><div><span>{label}</span><Icon size={16}/></div><strong>{value===null?'—':Number(value).toLocaleString(undefined,{maximumFractionDigits:1})}</strong></article>;
    })}</div>
    <div className="charts">{Object.entries(data.charts).map(([title,points],i)=><Panel title={title} key={title}>
      {points.length?<div className="chart" role="img" aria-label={title}><ResponsiveContainer width="100%" height="100%">
        {i===0?<AreaChart data={points.map(p=>({...p,name:String(p.name).slice(5,10)}))}>
          <defs><linearGradient id="area" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#52d4ae" stopOpacity=".43"/><stop offset="100%" stopColor="#52d4ae" stopOpacity="0"/></linearGradient></defs>
          <CartesianGrid stroke="#26303c" vertical={false}/><XAxis dataKey="name" stroke="#92a2b3" fontSize={11}/><YAxis stroke="#92a2b3" fontSize={11}/><Tooltip/><Area isAnimationActive={false} type="monotone" dataKey="value" stroke="#52d4ae" fill="url(#area)" strokeWidth={2}/>
        </AreaChart>:<BarChart data={points} layout="vertical" margin={{right:14}}>
          <CartesianGrid stroke="#26303c" horizontal={false}/><XAxis type="number" stroke="#92a2b3" fontSize={10}/><YAxis width={110} type="category" dataKey="name" stroke="#92a2b3" fontSize={10} tickFormatter={v=>String(v).replaceAll('_',' ').slice(0,20)}/><Tooltip/><Bar isAnimationActive={false} dataKey="value" fill={i===1?'#e7a671':'#62a7d6'} radius={[0,4,4,0]}/>
        </BarChart>}
      </ResponsiveContainer></div>:<p className="empty">No activity yet.</p>}
    </Panel>)}</div>
    <div className="charts"><Panel title="Recent alerts"><Table rows={data.alerts} cols={['title','severity','status']} open={r=>open('alerts',r.id)}/></Panel><Panel title="Active incidents"><Table rows={data.incidents} cols={['title','severity','status']} open={r=>open('incidents',r.id)}/></Panel></div>
    <Panel title="Investigation activity"><Table rows={data.activity} cols={['created','status']}/></Panel>
  </>}</Load>;
}
