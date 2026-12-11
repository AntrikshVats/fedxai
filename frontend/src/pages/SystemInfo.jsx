import { Fragment } from 'react'
import { useApi } from '../api'
import { Async, Banner, Card, PageHeader } from '../components/ui'

const KV = ({ obj }) => (
  <dl className="kv small">{Object.entries(obj).map(([k, v]) => (
    <Fragment key={k}><dt>{k}</dt><dd className={typeof v === 'string' && v.length < 40 ? 'mono' : ''}>{Array.isArray(v) ? v.join(', ') : typeof v === 'boolean' ? (v ? 'yes' : 'no') : String(v ?? '—')}</dd></Fragment>))}</dl>
)

export default function SystemInfo() {
  const info = useApi('/api/system/info')
  const policy = useApi('/api/soc/policy')
  const mitre = useApi('/api/mitre/mappings')
  return (
    <>
      <PageHeader eyebrow="System" title="System Information" subtitle="Runtime, model provenance, policies and stated limitations." />
      <Async state={info}>
        {(d) => (
          <div className="stack">
            <div className="grid g-3">
              <Card title="Runtime"><KV obj={{ ...d.app, ...d.runtime }} /></Card>
              <Card title="Libraries"><KV obj={d.libraries} /></Card>
              <Card title="Storage"><KV obj={{ ...d.storage, experiment_results: d.experiments.results_available }} /></Card>
            </div>
            <div className="grid g-2">
              <Card title="Models">
                <KV obj={{ loaded: d.models.loaded, clients: d.models.n_clients, classes: d.models.classes, weights_source: d.models.weights_source, validation_passed: d.models.validation_passed }} />
                <div className="mt-12"><Banner kind="warn">{d.models.provenance}</Banner></div>
                <div className="mt-8"><Banner kind="info">{d.models.serialization_warning}</Banner></div>
              </Card>
              <Card title="Methods & stated limitations">
                <KV obj={{ aggregation: d.aggregation.note, strategies: d.aggregation.strategies, explanations: d.explainability.method, background: d.explainability.background, privacy: d.privacy }} />
              </Card>
            </div>
            <Async state={policy}>
              {(p) => (
                <Card title="Risk scoring policy" subtitle={p.automation_policy}>
                  <pre className="mono small" style={{ whiteSpace: 'pre-wrap', color: 'var(--text-2)' }}>{p.risk.description.trim()}</pre>
                  <div className="hr-label mt-12">Incident status transitions</div>
                  <KV obj={p.incident_transitions} />
                </Card>
              )}
            </Async>
            <Async state={mitre}>
              {(m) => (
                <Card title="MITRE ATT&CK mappings" subtitle={m.note}>
                  <table className="tbl">
                    <thead><tr><th>Class</th><th>Tactic</th><th>Technique</th><th>Rationale</th></tr></thead>
                    <tbody>{Object.entries(m.mappings).flatMap(([cls, list]) => list.map(x => (
                      <tr key={cls + x.technique_id}><td>{cls}</td><td className="small">{x.tactic_id} {x.tactic}</td>
                        <td className="small"><a href={x.url} target="_blank" rel="noreferrer">{x.sub_technique_id || x.technique_id} {x.sub_technique || x.technique}</a></td>
                        <td className="small muted">{x.rationale}</td></tr>)))}</tbody>
                  </table>
                </Card>
              )}
            </Async>
            <Card title="Features used by the models (in order)">
              <div className="row">{d.models.features.map((f, i) => <span key={f} className="badge mono">{i + 1}. {f}</span>)}</div>
            </Card>
          </div>
        )}
      </Async>
    </>
  )
}
