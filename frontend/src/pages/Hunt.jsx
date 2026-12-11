import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { CLASSES, FEATURES, api, fmt, useAction, useApi } from '../api'
import { Waterfall } from '../components/charts'
import { Async, Banner, Card, ClassBadge, DownloadLink, Empty, Icon, PageHeader, ProbBars, SeverityBadge, SimBadge, StatusBadge } from '../components/ui'
import { RiskFormula } from '../components/domain'

const RANGES = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, all: null }

export default function Hunt() {
  const [params, setParams] = useSearchParams()
  const [f, setF] = useState({ q: '', predicted_class: '', severity: '', min_confidence: 0, range: 'all', simulated: '', has_incident: '' })
  const [applied, setApplied] = useState(f)
  const sel = params.get('alert') ? Number(params.get('alert')) : null
  const qs = (() => {
    const p = new URLSearchParams()
    const a = applied
    if (a.q) p.set('q', a.q)
    if (a.predicted_class) p.set('predicted_class', a.predicted_class)
    if (a.severity) p.set('severity', a.severity)
    if (a.min_confidence > 0) p.set('min_confidence', a.min_confidence)
    if (RANGES[a.range]) p.set('since', new Date(Date.now() - RANGES[a.range]).toISOString())
    if (a.simulated) p.set('simulated', a.simulated)
    if (a.has_incident) p.set('has_incident', a.has_incident)
    return p.toString()
  })()
  const list = useApi(`/api/alerts?limit=300&${qs}`)
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value })

  return (
    <>
      <PageHeader eyebrow="Operations" title="Threat Hunting & Forensics"
        subtitle="Search stored alerts, open a full investigation (features, probabilities, consensus, explanation, ATT&CK evidence, notes, audit) and export it. Everything shown is read from the SOC database." />
      <Card title="Hunt query">
        <form className="grid g-4" onSubmit={(e) => { e.preventDefault(); setApplied(f) }}>
          <div className="field span-2"><label className="label" htmlFor="hq">Search (alert #, flow info, session, flow key)</label>
            <input id="hq" className="input" value={f.q} onChange={set('q')} placeholder="e.g. 42, replay, 198.18., scenario:" /></div>
          <div className="field"><label className="label" htmlFor="hc">Attack class</label>
            <select id="hc" className="select" value={f.predicted_class} onChange={set('predicted_class')}><option value="">Any</option>{CLASSES.filter(c => c !== 'Normal Traffic').map(c => <option key={c}>{c}</option>)}</select></div>
          <div className="field"><label className="label" htmlFor="hs">Severity</label>
            <select id="hs" className="select" value={f.severity} onChange={set('severity')}><option value="">Any</option>{['critical', 'high', 'medium', 'low'].map(c => <option key={c}>{c}</option>)}</select></div>
          <div className="field"><label className="label" htmlFor="hconf">Min confidence: {fmt.pct(Number(f.min_confidence), 0)}</label>
            <input id="hconf" type="range" min={0} max={0.99} step={0.01} value={f.min_confidence} onChange={set('min_confidence')} /></div>
          <div className="field"><label className="label" htmlFor="hr">Time range</label>
            <select id="hr" className="select" value={f.range} onChange={set('range')}><option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="all">All time</option></select></div>
          <div className="field"><label className="label" htmlFor="hsim">Input type</label>
            <select id="hsim" className="select" value={f.simulated} onChange={set('simulated')}><option value="">Genuine + simulated</option><option value="false">Genuine only</option><option value="true">Simulated only</option></select></div>
          <div className="field"><label className="label" htmlFor="hinc">Incident</label>
            <select id="hinc" className="select" value={f.has_incident} onChange={set('has_incident')}><option value="">Any</option><option value="true">Linked to incident</option><option value="false">Not in an incident</option></select></div>
          <div className="row span-2" style={{ alignItems: 'flex-end' }}>
            <button className="btn btn-primary" type="submit"><Icon name="target" size={14} />Run hunt</button>
            <a className="btn" href={`/api/hunt/export?${qs}`} download><Icon name="download" size={14} />Export results (CSV)</a>
          </div>
        </form>
      </Card>
      <div className="grid g-side-main mt-16">
        <Card title="Matches" subtitle={list.data ? `${list.data.total} alert(s)${list.data.total > 300 ? ', first 300 shown' : ''}` : ''}>
          <Async state={list}>
            {(d) => d.items.length === 0 ? <Empty title="No alerts match this hunt">Widen the time range or clear filters.</Empty> : (
              <div className="table-wrap scroll-y" style={{ maxHeight: 760 }}>
                <table className="tbl"><tbody>{d.items.map(a => (
                  <tr key={a.id} className={`clickable ${sel === a.id ? 'selected' : ''}`} onClick={() => setParams({ alert: a.id })}>
                    <td className="num">#{a.id}</td>
                    <td><ClassBadge cls={a.predicted_class} /><div className="tiny faint mt-8">{fmt.time(a.created_at)}</div></td>
                    <td><SeverityBadge severity={a.severity} /><div className="tiny faint mt-8 num">conf {fmt.pct(a.confidence, 1)}</div></td>
                    <td>{a.simulated ? <SimBadge simulated label="SIM" /> : <span className="badge badge-good">real</span>}</td>
                  </tr>))}</tbody></table>
              </div>
            )}
          </Async>
        </Card>
        {sel ? <Investigation id={sel} /> : <Card><Empty title="Select an alert to investigate" icon="target" /></Card>}
      </div>
    </>
  )
}

function Investigation({ id }) {
  const inv = useApi(`/api/hunt/investigation/${id}`, { deps: [id] })
  const actor = localStorage.getItem('fedxai.actor') || 'analyst'
  const explain = useAction(() => api.post(`/api/alerts/${id}/explain`, { actor }))
  const rescore = useAction((values) => api.post('/api/trust/consensus', { values, explain: false }))
  const [live, setLive] = useState(null)
  const [note, setNote] = useState('')
  const addNote = useAction((incId) => api.post(`/api/incidents/${incId}/notes`, { author: actor, body: note }))
  useEffect(() => setLive(null), [id])

  return (
    <Async state={inv}>
      {(d) => {
        const a = d.alert
        const e = a.explanation
        const values = FEATURES.map(f => a.features[f])
        return (
          <div className="stack">
            <Card title={`Investigation · alert #${a.id}`} subtitle={`${fmt.time(a.created_at)} · source ${a.source}${a.session_id ? ` · session ${a.session_id}` : ''}`}
              actions={<><DownloadLink href={`/api/hunt/report/${a.id}?format=json`}>JSON</DownloadLink><DownloadLink href={`/api/hunt/report/${a.id}?format=csv`}>CSV</DownloadLink></>}>
              {a.simulated && <Banner kind="sim" title="Simulated input.">This alert came from {a.source === 'scenario_lab' ? 'the Attack Scenario Lab' : a.source === 'replay' ? 'a dataset replay' : 'scripted demo templates'}; its features were not measured from traffic.</Banner>}
              <div className="row mt-8"><ClassBadge cls={a.predicted_class} /><SeverityBadge severity={a.severity} /><span className="num small">risk {a.risk_score}</span><StatusBadge status={a.status} />
                {a.incident_id && <Link className="badge badge-info" to={`/incidents?incident=${a.incident_id}`}>incident #{a.incident_id}</Link>}</div>
              <div className="small mono muted mt-8">{a.flow_info}</div>
            </Card>
            <div className="grid g-2">
              <Card title="Prediction probabilities (as recorded)"><ProbBars probs={a.probabilities} order={CLASSES} highlight={a.predicted_class} />
                <dl className="kv small mt-12">
                  <dt>Aggregation</dt><dd>{a.aggregation?.strategy} over clients {a.aggregation?.active_clients?.join(', ')}</dd>
                  <dt>Client agreement</dt><dd className="num">{fmt.pct(a.client_agreement, 0)}</dd>
                  <dt>Dissenting clients</dt><dd>{a.aggregation?.dissenting_clients?.length ? a.aggregation.dissenting_clients.join(', ') : 'none'}</dd>
                  <dt>Risk components</dt><dd><RiskFormula risk={a.risk} /></dd>
                  {a.timing && <><dt>Latency</dt><dd className="num">prediction {a.timing.prediction?.toFixed?.(2)} ms{a.timing.explanation_ms ? ` · explanation ${a.timing.explanation_ms.toFixed(0)} ms` : a.timing.explanation ? ` · explanation ${a.timing.explanation.toFixed(0)} ms` : ''}</dd></>}
                </dl>
              </Card>
              <Card title="Client consensus" subtitle="Stored votes summary; re-scoring uses the current models"
                actions={<button className="btn btn-sm" disabled={rescore.pending} onClick={async () => { const r = await rescore.run(values); if (r) setLive(r) }}>Re-score now</button>}>
                {!live ? <div className="small muted">Recorded agreement {fmt.pct(a.client_agreement, 0)}. Select “Re-score now” to see each client's vote for these exact features under the current weights.</div> : (
                  <>
                    <div className="small muted">Re-scored: {live.predicted_class} {fmt.pct(live.confidence, 2)}{live.predicted_class !== a.predicted_class && <span style={{ color: 'var(--amber)' }}> (differs from the recorded decision)</span>}</div>
                    <table className="tbl mt-8"><tbody>{live.client_predictions.map(c => (
                      <tr key={c.client_id}><td>Client {c.client_id}</td><td><ClassBadge cls={c.predicted_class} /></td><td className="num">{fmt.pct(c.confidence, 2)}</td></tr>))}</tbody></table>
                  </>
                )}
                {rescore.error && <Banner kind="error">{rescore.error.message}</Banner>}
              </Card>
            </div>
            <Card title="Explanation" subtitle={e ? e.method : 'Not computed at ingest (on-demand mode)'}>
              {e ? <Waterfall base={e.base_value} output={e.model_output} contributions={e.contributions} maxRows={10} /> : (
                <Empty title="No stored explanation" icon="brain">
                  This event was scored without an explanation to keep throughput high. Compute it now from the stored features, strategy and clients; it will be stored and audited.
                  <div><button className="btn btn-primary btn-sm mt-8" disabled={explain.pending} onClick={async () => { if (await explain.run()) inv.reload() }}>{explain.pending ? 'Computing…' : 'Compute explanation'}</button></div>
                  {explain.error && <div className="mt-8"><Banner kind="error">{explain.error.message}</Banner></div>}
                </Empty>
              )}
            </Card>
            <div className="grid g-2">
              <Card title="Original feature values">
                <table className="tbl"><tbody>{FEATURES.map(f => (
                  <tr key={f}><td className="mono small">{f}</td><td className="num small">{fmt.sig(a.features[f])}</td></tr>))}</tbody></table>
              </Card>
              <div className="stack">
                <Card title="MITRE ATT&CK mapping">
                  {(a.mitre || []).map(m => (
                    <div key={m.technique_id} className="small">
                      <div className="row"><span className="badge badge-info">{m.tactic_id} {m.tactic}</span><a className="badge" href={m.url} target="_blank" rel="noreferrer">{m.sub_technique_id || m.technique_id} {m.sub_technique || m.technique}</a></div>
                      <div className="muted mt-8">{m.rationale}</div>
                      <div className="tiny mt-8">Evidence features: {m.evidence_features.map(x => <span key={x} className="badge mono" style={{ margin: 2, color: m.observed_evidence?.includes(x) ? 'var(--cyan)' : undefined }}>{x}</span>)}</div>
                      <div className="tiny faint mt-8">{m.observed_evidence ? `Highlighted features appear among this alert's top-5 SHAP contributors (${m.observed_evidence.length}).` : 'Compute the explanation to check which evidence features were influential.'}</div>
                    </div>))}
                </Card>
                <Card title="Investigation notes" subtitle={a.incident_id ? `Incident #${a.incident_id}` : 'Notes belong to incidents'}>
                  {!d.incident ? <div className="small muted">This alert is not part of an incident. Create one in <Link to={`/incidents?alert=${a.id}`}>Incident Management</Link> to record notes.</div> : (
                    <>
                      {d.incident.notes.length === 0 && <div className="small muted">No notes yet.</div>}
                      {d.incident.notes.map(n => <div key={n.id} className="card inset" style={{ padding: 10, marginBottom: 8 }}><div className="tiny faint">{n.author} · {fmt.time(n.created_at)}</div><div className="small mt-8">{n.body}</div></div>)}
                      <textarea className="textarea" rows={2} style={{ fontFamily: 'var(--font)' }} value={note} onChange={(ev) => setNote(ev.target.value)} placeholder="Add a forensic note…" aria-label="Forensic note" />
                      <button className="btn btn-sm mt-8" disabled={!note.trim() || addNote.pending} onClick={async () => { if (await addNote.run(d.incident.id)) { setNote(''); inv.reload() } }}>Add note</button>
                    </>
                  )}
                </Card>
              </div>
            </div>
            <Card title="Audit history" subtitle="Alert events and, if linked, the incident's events">
              <ul className="timeline">{[...d.alert_audit, ...(d.incident ? d.incident.audit.filter(x => !(x.entity_type === 'alert' && x.entity_id === a.id)) : [])]
                .sort((x, y) => x.id - y.id).map(x => (
                  <li key={x.id}><span className="mono small">{x.action}</span> <span className="muted small">· {x.entity_type} #{x.entity_id} · {x.actor} · {fmt.time(x.created_at)}</span></li>))}</ul>
            </Card>
            {d.related_alerts.length > 0 && (
              <Card title="Related alerts (same session)">
                <div className="row">{d.related_alerts.map(r => <Link key={r.id} to={`/hunt?alert=${r.id}`} className="badge">#{r.id} {r.predicted_class} · {r.risk_score}</Link>)}</div>
              </Card>
            )}
          </div>
        )
      }}
    </Async>
  )
}
