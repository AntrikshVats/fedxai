import { Link } from 'react-router-dom'
import { CLASSES, CLASS_COLOR, fmt, useApi } from '../api'
import { BarChart, ColumnChart, TipBody } from '../components/charts'
import { Async, Banner, Card, ClassBadge, Empty, PageHeader, SeverityBadge, SimBadge, Stat, StatusBadge } from '../components/ui'

const SEV_ORDER = ['critical', 'high', 'medium', 'low']

const TOUR = [
  { to: '/lab', title: 'Attack Scenario Lab', text: 'Run a synthetic multi-stage scenario; watch predictions, client votes and risk event by event.' },
  { to: '/trust', title: 'Trust Center', text: 'Client consensus, explanation agreement, aggregation playground and what-if analysis.' },
  { to: '/hunt', title: 'Threat Hunting & Forensics', text: 'Search the alerts you just created, open an investigation and export a report.' },
  { to: '/incidents', title: 'Incident Management', text: 'Group alerts into an incident, add notes, approve recommended actions, resolve it.' },
  { to: '/health', title: 'Model Health & Drift', text: 'Compare scored inputs with the reference distribution, client availability and latency.' },
]

function GuidedTour({ empty }) {
  return (
    <Card title={empty ? 'Welcome to TrustMesh: the database has no scored events yet' : 'Demonstration workflow'}
      subtitle={empty ? 'Everything on this page is computed from real application data, so it fills in as you use the platform. Start with step 1.' : 'Recommended order for a walkthrough'}>
      <div className="grid g-5">
        {TOUR.map((t, i) => (
          <Link key={t.to} to={t.to} className="client-card" style={{ textDecoration: 'none', color: 'inherit', borderColor: empty && i === 0 ? 'var(--cyan)' : undefined }}>
            <div className="row" style={{ gap: 8 }}><span className="badge badge-info">{i + 1}</span><b>{t.title}</b></div>
            <div className="tiny muted mt-8">{t.text}</div>
          </Link>
        ))}
      </div>
    </Card>
  )
}
const SEV_COLOR = { critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--amber)', low: 'var(--text-3)' }

export default function Overview() {
  const ov = useApi('/api/soc/overview', { interval: 5000 })
  const health = useApi('/api/models/validation')
  const mon = useApi('/api/monitoring/status', { interval: 5000 })

  return (
    <>
      <PageHeader eyebrow="TrustMesh · Security Operations" title="Security Overview"
        subtitle={<>
          <b style={{ color: 'var(--text)' }}>TrustMesh</b> — a federated, explainable AI-powered cybersecurity and threat intelligence platform.{' '}
          <span style={{ color: 'var(--cyan)' }}>Collaborative Intelligence. Explainable Security. Trusted Decisions.</span>
          <br />Live state of the platform: alerts and incidents from the SOC store, model integrity and monitoring sessions. All figures come from the backend.
        </>} />
      <Async state={ov}>
        {(d) => {
          const open = (d.alerts_by_status.new || 0) + (d.alerts_by_status.acknowledged || 0)
          const openInc = (d.incidents_by_status.open || 0) + (d.incidents_by_status.investigating || 0) + (d.incidents_by_status.contained || 0)
          const sessions = mon.data?.sessions || []
          const active = sessions.filter(s => s.is_active)
          const ev = d.events || { total: 0, simulated: 0, genuine: 0 }
          return (
            <div className="stack">
              <GuidedTour empty={ev.total === 0} />
              {ev.total > 0 && (
                <div className="small muted">
                  {ev.total} flows scored so far: {ev.genuine} from genuine inputs (analyst submissions, live agent, CSV) and {ev.simulated} from simulated inputs (replay, Scenario Lab, scripted demo).
                </div>
              )}
              {d.alerts_simulated > 0 && (
                <Banner kind="sim" title="Simulated data present.">
                  {d.alerts_simulated} of {d.alerts_total} alerts came from simulated inputs (dataset replay or scripted demo templates). Filter by source in Incident Management.
                </Banner>
              )}
              <div className="grid g-5">
                <Stat label="Open alerts" value={open} meta={`${d.alerts_total} total recorded`} tone={open ? 'warn' : undefined} />
                <Stat label="Critical alerts" value={d.alerts_by_severity.critical || 0} meta="risk score ≥ 80 (needs corroboration)" tone={(d.alerts_by_severity.critical || 0) ? 'bad' : undefined} />
                <Stat label="Active incidents" value={openInc} meta={`${(d.incidents_by_status.resolved || 0) + (d.incidents_by_status.closed || 0)} resolved/closed`} />
                <Stat label="Mean time to acknowledge" value={d.mean_time_to_acknowledge_s == null ? '—' : fmt.dur(d.mean_time_to_acknowledge_s)} meta="measured from alert timestamps" />
                <Stat label="Model integrity" value={health.data ? (health.data.valid ? 'Verified' : 'Failed') : '…'}
                  meta={health.data ? `${health.data.checks.filter(c => c.passed).length}/${health.data.checks.length} checks passed` : ''}
                  tone={health.data ? (health.data.valid ? 'good' : 'bad') : undefined} />
              </div>

              <div className="grid g-main-side">
                <Card title="Alert activity" subtitle="Alerts per minute, last 24 hours (UTC)">
                  {d.timeline_per_minute.length === 0
                    ? <Empty title="No alerts in the last 24 hours">Run a detection, start a replay in Live Monitoring, or connect the network agent.</Empty>
                    : <ColumnChart data={d.timeline_per_minute.map(t => ({ label: t.bucket.slice(11, 16), value: t.count, max: t.max_risk }))}
                        tooltip={(t) => <TipBody title={`${t.label} UTC`} rows={[['Alerts', t.value], ['Max risk', t.max]]} />} />}
                </Card>
                <Card title="Alerts by severity" subtitle="Rule-based risk policy (see System Information)">
                  {d.alerts_total === 0 ? <Empty title="No alerts yet" /> :
                    <BarChart labelWidth={80} data={SEV_ORDER.map(s => ({ label: s, value: d.alerts_by_severity[s] || 0, color: SEV_COLOR[s] }))} />}
                </Card>
              </div>

              <div className="grid g-main-side">
                <Card title="Highest-risk open alerts" actions={<Link className="btn btn-sm" to="/incidents">Open queue</Link>}>
                  {d.top_open_alerts.length === 0 ? <Empty title="No open alerts" icon="check" /> : (
                    <div className="table-wrap">
                      <table className="tbl">
                        <thead><tr><th>ID</th><th>Class</th><th>Severity</th><th className="num">Risk</th><th>Source</th><th>Status</th><th>Created</th></tr></thead>
                        <tbody>
                          {d.top_open_alerts.map(a => (
                            <tr key={a.id}>
                              <td className="num"><Link to={`/incidents?alert=${a.id}`}>#{a.id}</Link></td>
                              <td><ClassBadge cls={a.predicted_class} /></td>
                              <td><SeverityBadge severity={a.severity} /></td>
                              <td className="num">{a.risk_score}</td>
                              <td><span className="row" style={{ gap: 6 }}>{a.source}<SimBadge simulated={a.simulated} label={a.simulated ? 'SIM' : 'real'} /></span></td>
                              <td><StatusBadge status={a.status} /></td>
                              <td className="small muted nowrap">{fmt.time(a.created_at)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </Card>
                <div className="stack">
                  <Card title="Alerts by detected class">
                    {d.alerts_total === 0 ? <Empty title="No alerts yet" /> :
                      <BarChart labelWidth={110} data={CLASSES.filter(c => c !== 'Normal Traffic').map(c => ({ label: c, value: d.alerts_by_class[c] || 0, color: CLASS_COLOR[c] }))} />}
                  </Card>
                  <Card title="Monitoring sessions" actions={<Link className="btn btn-sm" to="/monitoring">Manage</Link>}>
                    {active.length === 0 ? <div className="small muted">No active session. {sessions.length} session(s) recorded since API start.</div> : (
                      <div className="stack" style={{ gap: 8 }}>
                        {active.map(s => (
                          <div key={s.session_id} className="row-between small">
                            <span className="row" style={{ gap: 6 }}><SimBadge simulated={s.simulated} label={s.mode} /><span className="mono ellipsis" style={{ maxWidth: 160 }}>{s.interface}</span></span>
                            <span className="num">{s.event_count} events · {s.threat_count} threats</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </Card>
                </div>
              </div>
            </div>
          )
        }}
      </Async>
    </>
  )
}
