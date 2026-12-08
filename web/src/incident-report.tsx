import { Badge, display, Panel, Table, type Row } from './shared';

export default function IncidentReport({row,close}:{row:Row;close:()=>void}){
  const history=row.history as Row[];
  const notes=history.filter(entry=>Boolean(entry.note));
  const events=row.events as Row[];
  const alerts=row.alerts as Row[];
  return <div className="printable incident-report">
    <div className="toolbar"><button onClick={close}>Back to investigation</button><button className="primary" onClick={()=>window.print()}>Print incident report</button></div>
    <Panel title={'Incident report #'+row.id+' · '+display(row.title)}>
      <div className="body report-summary"><Badge value={row.severity}/> <Badge value={row.status}/>
        <p>Created {display(row.created)} · Resolved {display(row.resolved)}</p>
        <h3>Executive summary</h3><p>{display(row.description)}</p>
        <h3>Confirmed record evidence</h3><p>{alerts.length} linked alerts and {events.length} displayed normalized events. These counts describe the attached records.</p>
        <h3>Hypotheses</h3><p>{row.hypotheses?display(row.hypotheses):'No hypotheses recorded.'}</p>
        <h3>Defensive recommendations</h3><p>{display(row.defensive_actions)}</p>
        <h3>Resolution summary</h3><p>{display(row.resolution)}</p>
      </div>
    </Panel>
    <Panel title="Related alerts"><Table rows={alerts} cols={['id','title','severity','status','created']}/></Panel>
    <Panel title="Related security events and evidence"><Table rows={events} cols={['id','timestamp','kind','severity','source_id','ip','username']}/></Panel>
    <Panel title="Investigation timeline"><Table rows={history} cols={['created','status','user_id']}/></Panel>
    <Panel title="Analyst notes"><Table rows={notes} cols={['created','user_id','note']}/></Panel>
  </div>;
}
