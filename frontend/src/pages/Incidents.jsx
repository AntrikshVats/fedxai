import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { CLASSES, api, fmt, useAction, useApi } from '../api'
import { Async, Banner, Card, ClassBadge, Empty, Icon, PageHeader, SeverityBadge, SimBadge, StatusBadge, Tabs } from '../components/ui'
import { RiskFormula } from '../components/domain'

function useActor() {
  const [actor, setActor] = useState(() => localStorage.getItem('fedxai.actor') || 'analyst')
  useEffect(() => { localStorage.setItem('fedxai.actor', actor || 'analyst') }, [actor])
  return [actor || 'analyst', setActor]
}

export default function Incidents() {
  const [params, setParams] = useSearchParams()
  const [tab, setTab] = useState(params.get('incident') ? 'incidents' : 'alerts')
  const [actor, setActor] = useActor()
  return (
    <>
      <PageHeader eyebrow="Response" title="Incident Management"
        subtitle="Triage alerts, group them into incidents, record investigation notes and decide on recommended responses. The platform never executes response actions itself."
        actions={<div className="field" style={{ width: 200 }}><label className="label" htmlFor="actor">Acting analyst</label>
          <input id="actor" className="input" value={actor} onChange={(e) => setActor(e.target.value)} /></div>} />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'alerts', label: 'Alert queue' }, { id: 'incidents', label: 'Incidents' }]} />
      {tab === 'alerts'
        ? <AlertQueue actor={actor} focus={params.get('alert')} onIncident={(id) => { setParams({ incident: id }); setTab('incidents') }} />
        : <IncidentList actor={actor} focus={params.get('incident')} />}
    </>
  )
}

/* ============================================================ alerts */
function AlertQueue({ actor, focus, onIncident }) {
  const [f, setF] = useState({ status: '', severity: '', predicted_class: '', simulated: '' })
  const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v !== '')).toString()
  const list = useApi(`/api/alerts?limit=200&${qs}`, { interval: 8000 })
  const [sel, setSel] = useState(focus ? Number(focus) : null)
  const [checked, setChecked] = useState([])
  const [title, setTitle] = useState('')
  const create = useAction(() => api.post('/api/incidents', { title, alert_ids: checked, actor }))
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value })

  return (
    <div className="grid g-main-side">
      <Card title="Alerts" subtitle={list.data ? `${list.data.total} matching` : ''}
        actions={<button className="btn btn-sm" onClick={() => list.reload()}><Icon name="refresh" size={14} />Refresh</button>}>
        <div className="grid g-4" style={{ marginBottom: 12 }}>
          <select className="select" value={f.status} onChange={set('status')} aria-label="Status"><option value="">All statuses</option>{['new', 'acknowledged', 'escalated', 'dismissed'].map(s => <option key={s}>{s}</option>)}</select>
          <select className="select" value={f.severity} onChange={set('severity')} aria-label="Severity"><option value="">All severities</option>{['critical', 'high', 'medium', 'low'].map(s => <option key={s}>{s}</option>)}</select>
          <select className="select" value={f.predicted_class} onChange={set('predicted_class')} aria-label="Class"><option value="">All classes</option>{CLASSES.filter(c => c !== 'Normal Traffic').map(s => <option key={s}>{s}</option>)}</select>
          <select className="select" value={f.simulated} onChange={set('simulated')} aria-label="Input type"><option value="">Genuine + simulated</option><option value="false">Genuine inputs only</option><option value="true">Simulated only</option></select>
        </div>
        {checked.length > 0 && (
          <div className="banner banner-info" style={{ marginBottom: 12, alignItems: 'center' }}>
            <span className="small">{checked.length} selected</span>
            <input className="input" style={{ flex: 1 }} placeholder="Incident title" value={title} onChange={(e) => setTitle(e.target.value)} />
            <button className="btn btn-primary btn-sm" disabled={title.trim().length < 3 || create.pending}
              onClick={async () => { const inc = await create.run(); if (inc) { setChecked([]); setTitle(''); onIncident(inc.id) } }}>Create incident</button>
          </div>
        )}
        {create.error && <Banner kind="error">{create.error.message}</Banner>}
        <Async state={list}>
          {(d) => d.items.length === 0 ? <Empty title="No alerts match">Alerts are created by Threat Detection, Live Monitoring events, replays and CSV analysis.</Empty> : (
            <div className="table-wrap scroll-y" style={{ maxHeight: 620 }}>
              <table className="tbl">
                <thead><tr><th></th><th>ID</th><th>Class</th><th>Severity</th><th className="num">Risk</th><th>Source</th><th>Status</th><th>Created</th></tr></thead>
                <tbody>{d.items.map(a => (
                  <tr key={a.id} className={`clickable ${sel === a.id ? 'selected' : ''}`} onClick={() => setSel(a.id)}>
                    <td onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" aria-label={`Select alert ${a.id}`} disabled={a.incident_id != null} checked={checked.includes(a.id)}
                        onChange={(e) => setChecked(e.target.checked ? [...checked, a.id] : checked.filter(x => x !== a.id))} />
                    </td>
                    <td className="num">#{a.id}</td>
                    <td><ClassBadge cls={a.predicted_class} /></td>
                    <td><SeverityBadge severity={a.severity} />{a.needs_review && <span className="badge badge-medium" style={{ marginLeft: 4 }} title={a.risk?.review_reasons?.join(', ')}>review</span>}</td>
                    <td className="num">{a.risk_score}</td>
                    <td className="nowrap"><span className="row" style={{ gap: 6, flexWrap: 'nowrap' }}><span className="small">{a.source}</span>{a.simulated && <SimBadge simulated label="SIM" />}</span></td>
                    <td><StatusBadge status={a.status} /></td>
                    <td className="small muted nowrap">{fmt.time(a.created_at)}</td>
                  </tr>))}</tbody>
              </table>
            </div>
          )}
        </Async>
      </Card>
      {sel ? <AlertDetail id={sel} actor={actor} onChange={() => list.reload()} onIncident={onIncident} /> : <Card><Empty title="Select an alert" icon="alert" /></Card>}
    </div>
  )
}

function AlertDetail({ id, actor, onChange, onIncident }) {
  const st = useApi(`/api/alerts/${id}`, { deps: [id] })
  const [reason, setReason] = useState('')
  const explain = useAction(() => api.post(`/api/alerts/${id}/explain`, { actor }))
  const act = useAction(async (kind) => {
    const body = { actor, reason: reason || undefined }
    const r = await api.post(`/api/alerts/${id}/${kind}`, body)
    st.setData(r); onChange(); setReason('')
    return r
  })
  return (
    <Async state={st}>
      {(a) => (
        <div className="stack">
          <Card title={`Alert #${a.id}`} subtitle={fmt.time(a.created_at)} actions={<StatusBadge status={a.status} />}>
            {a.simulated && <Banner kind="sim" title="Simulated input.">Source “{a.source}”: the flow features were not measured from live traffic.</Banner>}
            <div className="row mt-8"><ClassBadge cls={a.predicted_class} /><SeverityBadge severity={a.severity} /><span className="num small">risk {a.risk_score}</span></div>
            <dl className="kv mt-12 small">
              <dt>Confidence</dt><dd className="num">{fmt.pct(a.confidence, 2)}</dd>
              <dt>Client agreement</dt><dd className="num">{fmt.pct(a.client_agreement, 0)}{a.aggregation?.dissenting_clients?.length ? ` (dissent: ${a.aggregation.dissenting_clients.join(', ')})` : ''}</dd>
              <dt>Risk components</dt><dd><RiskFormula risk={a.risk} /></dd>
              {a.needs_review && <><dt>Review flag</dt><dd style={{ color: 'var(--amber)' }}>{a.risk.review_reasons.join('; ')}</dd></>}
              <dt>Flow</dt><dd className="mono">{a.flow_info || '—'}</dd>
              {a.session_id && <><dt>Session</dt><dd className="mono">{a.session_id}</dd></>}
              {a.acknowledged_by && <><dt>Acknowledged</dt><dd>{a.acknowledged_by} · {fmt.time(a.acknowledged_at)}</dd></>}
              {a.incident_id && <><dt>Incident</dt><dd><button className="btn btn-sm" onClick={() => onIncident(a.incident_id)}>Open incident #{a.incident_id}</button></dd></>}
            </dl>
            {a.status !== 'escalated' && (
              <>
                <div className="divider" />
                <input className="input" placeholder="Reason / comment (required to dismiss)" value={reason} onChange={(e) => setReason(e.target.value)} />
                <div className="row mt-8">
                  {a.status === 'new' && <button className="btn btn-sm btn-success" disabled={act.pending} onClick={() => act.run('acknowledge')}><Icon name="check" size={13} />Acknowledge</button>}
                  {a.status !== 'dismissed' && <button className="btn btn-sm btn-danger" disabled={act.pending || !reason.trim()} onClick={() => act.run('dismiss')}>Dismiss</button>}
                  {a.status === 'dismissed' && <button className="btn btn-sm" disabled={act.pending} onClick={() => act.run('reopen')}>Re-open</button>}
                </div>
                {act.error && <div className="mt-8"><Banner kind="error">{act.error.message}</Banner></div>}
              </>
            )}
          </Card>
          {a.mitre?.length > 0 && (
            <Card title="MITRE ATT&CK (class-level mapping)">
              {a.mitre.map(m => (
                <div key={m.technique_id} className="small">
                  <div className="row"><span className="badge badge-info">{m.tactic_id} {m.tactic}</span>
                    <a href={m.url} target="_blank" rel="noreferrer" className="badge">{m.sub_technique_id || m.technique_id} {m.sub_technique || m.technique}</a></div>
                  <div className="muted mt-8">{m.rationale}</div>
                  <div className="tiny faint mt-8">Supporting features among this alert's top explanation features: {m.observed_evidence?.length ? m.observed_evidence.join(', ') : 'none of the listed evidence features'}</div>
                </div>
              ))}
            </Card>
          )}
          {!a.explanation && (
            <Card title="Why it was flagged" subtitle="Explanation not computed at ingest (on-demand mode)">
              <button className="btn btn-sm btn-primary" disabled={explain.pending} onClick={async () => { const r = await explain.run(); if (r) { st.setData(r); onChange() } }}>
                {explain.pending ? 'Computing…' : 'Compute ensemble explanation'}</button>
              {explain.error && <div className="mt-8"><Banner kind="error">{explain.error.message}</Banner></div>}
            </Card>
          )}
          {a.explanation && (
            <Card title="Why it was flagged" subtitle="Top ensemble SHAP contributions" actions={<Link className="btn btn-sm" to={`/hunt?alert=${a.id}`}>Full investigation</Link>}>
              <table className="tbl"><tbody>{a.explanation.contributions.slice(0, 6).map(c => (
                <tr key={c.feature}><td className="mono small">{c.feature}</td><td className="num small">{fmt.sig(c.value)}</td>
                  <td className="num small" style={{ color: c.shap_value > 0 ? '#eb6263' : '#338ced' }}>{c.shap_value > 0 ? '+' : ''}{(c.shap_value * 100).toFixed(1)} pp</td></tr>))}</tbody></table>
            </Card>
          )}
        </div>
      )}
    </Async>
  )
}

/* ============================================================ incidents */
function IncidentList({ actor, focus }) {
  const list = useApi('/api/incidents', { interval: 10000 })
  const [sel, setSel] = useState(focus ? Number(focus) : null)
  useEffect(() => { if (!sel && list.data?.items?.length) setSel(list.data.items[0].id) }, [list.data]) // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <div className="grid g-side-main">
      <Card title="Incidents">
        <Async state={list}>
          {(d) => d.items.length === 0 ? <Empty title="No incidents">Select alerts in the queue and create an incident.</Empty> : (
            <table className="tbl"><tbody>{d.items.map(i => (
              <tr key={i.id} className={`clickable ${sel === i.id ? 'selected' : ''}`} onClick={() => setSel(i.id)}>
                <td><div><b>#{i.id}</b> {i.title}</div><div className="tiny faint">{i.alert_count} alerts · {i.assignee || 'unassigned'} · {fmt.time(i.created_at)}</div></td>
                <td><SeverityBadge severity={i.severity} /></td><td><StatusBadge status={i.status} /></td>
              </tr>))}</tbody></table>
          )}
        </Async>
      </Card>
      {sel ? <IncidentDetail id={sel} actor={actor} onChange={() => list.reload()} /> : <Card><Empty title="Select an incident" /></Card>}
    </div>
  )
}

function IncidentDetail({ id, actor, onChange }) {
  const st = useApi(`/api/incidents/${id}`, { deps: [id] })
  const policy = useApi('/api/soc/policy')
  const [note, setNote] = useState('')
  const [resolution, setResolution] = useState('')
  const [assignee, setAssignee] = useState('')
  const act = useAction(async (fn) => { const r = await fn(); st.setData(r); onChange(); return r })
  useEffect(() => { if (st.data) { setResolution(st.data.resolution || ''); setAssignee(st.data.assignee || '') } }, [st.data?.id]) // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <Async state={st}>
      {(inc) => {
        const next = policy.data?.incident_transitions?.[inc.status] || []
        return (
          <div className="stack">
            <Card title={`#${inc.id} · ${inc.title}`} subtitle={`Created ${fmt.time(inc.created_at)} by ${inc.created_by} · updated ${fmt.time(inc.updated_at)}`}
              actions={<><SeverityBadge severity={inc.severity} /><StatusBadge status={inc.status} /></>}>
              <div className="grid g-3">
                <div className="field"><label className="label" htmlFor="asg">Assignee</label>
                  <div className="row" style={{ flexWrap: 'nowrap' }}><input id="asg" className="input" value={assignee} onChange={(e) => setAssignee(e.target.value)} />
                    <button className="btn btn-sm" disabled={act.pending || assignee === (inc.assignee || '')} onClick={() => act.run(() => api.patch(`/api/incidents/${id}`, { actor, assignee }))}>Save</button></div></div>
                <div className="field"><label className="label" htmlFor="sev">Severity</label>
                  <select id="sev" className="select" value={inc.severity} onChange={(e) => act.run(() => api.patch(`/api/incidents/${id}`, { actor, severity: e.target.value }))}>
                    {['low', 'medium', 'high', 'critical'].map(s => <option key={s}>{s}</option>)}</select></div>
                <div className="field"><label className="label">Move to</label>
                  <div className="row">{next.map(s => (
                    <button key={s} className="btn btn-sm" disabled={act.pending || ((s === 'resolved' || s === 'closed') && !resolution.trim())}
                      onClick={() => act.run(() => api.patch(`/api/incidents/${id}`, { actor, status: s, resolution: resolution || undefined }))}>{s}</button>))}</div></div>
              </div>
              <div className="field mt-12"><label className="label" htmlFor="res">Resolution summary (required to resolve or close)</label>
                <textarea id="res" className="textarea" rows={2} style={{ fontFamily: 'var(--font)' }} value={resolution} onChange={(e) => setResolution(e.target.value)} /></div>
              {act.error && <div className="mt-8"><Banner kind="error">{act.error.message}</Banner></div>}
            </Card>

            <Card title="Recommended response actions" subtitle={inc.automation_policy}>
              {inc.actions.length === 0 ? <div className="small muted">No playbook actions for these alert classes.</div> : (
                <table className="tbl"><tbody>{inc.actions.map(a => (
                  <tr key={a.id}>
                    <td className="small">{a.title}{a.decided_by && <div className="tiny faint">{a.status} by {a.decided_by} · {fmt.time(a.decided_at)}</div>}</td>
                    <td><StatusBadge status={a.status} /></td>
                    <td className="right nowrap">
                      {(a.status === 'proposed' || a.status === 'rejected') && <button className="btn btn-sm btn-success" onClick={() => act.run(() => api.post(`/api/incidents/${id}/actions/${a.id}`, { decision: 'approve', actor }))}>Approve</button>}
                      {(a.status === 'proposed' || a.status === 'approved') && <button className="btn btn-sm btn-ghost" onClick={() => act.run(() => api.post(`/api/incidents/${id}/actions/${a.id}`, { decision: 'reject', actor }))}>Reject</button>}
                      {a.status === 'approved' && <button className="btn btn-sm" onClick={() => act.run(() => api.post(`/api/incidents/${id}/actions/${a.id}`, { decision: 'complete', actor }))}>Mark done</button>}
                    </td>
                  </tr>))}</tbody></table>
              )}
            </Card>

            <div className="grid g-2">
              <Card title={`Linked alerts (${inc.alerts.length})`}>
                <table className="tbl"><tbody>{inc.alerts.map(a => (
                  <tr key={a.id}><td className="num">#{a.id}</td><td><ClassBadge cls={a.predicted_class} /></td><td className="num">{a.risk_score}</td><td>{a.simulated && <SimBadge simulated label="SIM" />}</td></tr>))}</tbody></table>
                {inc.mitre.length > 0 && <div className="row mt-12">{inc.mitre.map(m => <a key={m.technique_id} className="badge badge-info" href={m.url} target="_blank" rel="noreferrer">{m.sub_technique_id || m.technique_id} · {m.sub_technique || m.technique}</a>)}</div>}
              </Card>
              <Card title="Investigation notes">
                {inc.notes.length === 0 && <div className="small muted">No notes yet.</div>}
                <div className="stack" style={{ gap: 10 }}>{inc.notes.map(n => (
                  <div key={n.id} className="card inset" style={{ padding: 10 }}><div className="tiny faint">{n.author} · {fmt.time(n.created_at)}</div><div className="small mt-8" style={{ whiteSpace: 'pre-wrap' }}>{n.body}</div></div>))}</div>
                <textarea className="textarea mt-12" rows={3} style={{ fontFamily: 'var(--font)' }} placeholder="Add a note…" value={note} onChange={(e) => setNote(e.target.value)} aria-label="New note" />
                <button className="btn btn-sm mt-8" disabled={!note.trim() || act.pending} onClick={async () => { if (await act.run(() => api.post(`/api/incidents/${id}/notes`, { author: actor, body: note }))) setNote('') }}>Add note</button>
              </Card>
            </div>

            <Card title="Audit trail" subtitle="Append-only record of every state change">
              <ul className="timeline">{[...inc.audit].reverse().map(x => (
                <li key={x.id}><span className="mono small">{x.action}</span> <span className="muted small">· {x.entity_type} #{x.entity_id} · {x.actor} · {fmt.time(x.created_at)}</span>
                  {x.detail && Object.keys(x.detail).length > 0 && <div className="tiny faint mono">{JSON.stringify(x.detail)}</div>}</li>))}</ul>
            </Card>
          </div>
        )
      }}
    </Async>
  )
}
