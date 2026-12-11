import { CLASS_COLOR } from '../api'

/* ------------------------------------------------------------ icons (stroke, 16px) */
const P = {
  shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z',
  radar: 'M12 12m-9 0a9 9 0 1 0 18 0a9 9 0 1 0-18 0M12 12m-5 0a5 5 0 1 0 10 0a5 5 0 1 0-10 0M12 12L19 5',
  target: 'M12 12m-9 0a9 9 0 1 0 18 0a9 9 0 1 0-18 0M12 12m-4 0a4 4 0 1 0 8 0a4 4 0 1 0-8 0M12 12h.01',
  brain: 'M9 4a3 3 0 0 0-3 3v1a3 3 0 0 0-2 5 3 3 0 0 0 3 5h2V4zM15 4a3 3 0 0 1 3 3v1a3 3 0 0 1 2 5 3 3 0 0 1-3 5h-2V4z',
  network: 'M12 5m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0M5 19m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0M19 19m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0M12 7v5M12 12l-6 5M12 12l6 5',
  trust: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3zM9 12l2 2 4-4',
  alert: 'M12 9v4M12 17h.01M10.3 3.9L2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z',
  flask: 'M9 3h6M10 3v6L4.5 18.5A2 2 0 0 0 6.2 21h11.6a2 2 0 0 0 1.7-2.5L14 9V3M7 15h10',
  cube: 'M12 2l9 5v10l-9 5-9-5V7l9-5zM12 22V12M21 7l-9 5-9-5',
  activity: 'M22 12h-4l-3 9L9 3l-3 9H2',
  info: 'M12 12m-9 0a9 9 0 1 0 18 0a9 9 0 1 0-18 0M12 16v-4M12 8h.01',
  refresh: 'M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5',
  download: 'M12 3v12M7 10l5 5 5-5M5 21h14',
  play: 'M7 4l13 8-13 8V4z',
  stop: 'M6 6h12v12H6z',
  check: 'M5 12l5 5L20 7',
  x: 'M6 6l12 12M18 6L6 18',
  beaker: 'M9 3h6M10 3v6L4.5 18.5A2 2 0 0 0 6.2 21h11.6a2 2 0 0 0 1.7-2.5L14 9V3',
  upload: 'M12 21V9M7 14l5-5 5 5M5 3h14',
  flag: 'M4 21V4h13l-2 4 2 4H4',
}
export function Icon({ name, size = 16, color = 'currentColor', strokeWidth = 1.8 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={strokeWidth}
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={P[name] || P.info} /></svg>
  )
}

/* ------------------------------------------------------------ layout primitives */
export function PageHeader({ eyebrow, title, subtitle, actions }) {
  return (
    <div className="page-head">
      <div>
        {eyebrow && <div className="eyebrow">{eyebrow}</div>}
        <h1>{title}</h1>
        {subtitle && <p>{subtitle}</p>}
      </div>
      {actions && <div className="row">{actions}</div>}
    </div>
  )
}

export function Card({ title, subtitle, actions, children, footer, className = '', bodyClass = '' }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <div className="card-head">
          <div>
            {title && <div className="card-title">{title}</div>}
            {subtitle && <div className="card-sub">{subtitle}</div>}
          </div>
          {actions && <div className="row">{actions}</div>}
        </div>
      )}
      <div className={`card-body ${bodyClass}`}>{children}</div>
      {footer && <div className="card-foot">{footer}</div>}
    </section>
  )
}

export function Stat({ label, value, meta, tone }) {
  const color = tone === 'bad' ? 'var(--red)' : tone === 'warn' ? 'var(--amber)' : tone === 'good' ? 'var(--emerald)' : undefined
  return (
    <div className="card stat">
      <div className="stat-label">{label}</div>
      <div className="stat-value" style={{ color }}>{value}</div>
      {meta && <div className="stat-meta">{meta}</div>}
    </div>
  )
}

export function Tabs({ tabs, value, onChange }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map(t => (
        <button key={t.id} role="tab" aria-selected={value === t.id} className={`tab ${value === t.id ? 'on' : ''}`}
          onClick={() => onChange(t.id)}>{t.label}</button>
      ))}
    </div>
  )
}

export function Segmented({ options, value, onChange }) {
  return (
    <div className="segmented">
      {options.map(o => (
        <button key={o.value} className={value === o.value ? 'on' : ''} onClick={() => onChange(o.value)}>{o.label}</button>
      ))}
    </div>
  )
}

/* ------------------------------------------------------------ badges */
const SEV_ICON = { critical: 'alert', high: 'alert', medium: 'flag', low: 'info', none: 'check' }
export function SeverityBadge({ severity }) {
  if (!severity) return null
  return <span className={`badge badge-${severity === 'none' ? 'good' : severity}`}><Icon name={SEV_ICON[severity] || 'info'} size={12} />{severity}</span>
}
export function ClassBadge({ cls }) {
  if (!cls) return null
  return <span className="badge"><span className="dot" style={{ background: CLASS_COLOR[cls] || 'var(--text-3)' }} />{cls}</span>
}
export function StatusBadge({ status }) {
  const tone = { new: 'info', acknowledged: 'medium', escalated: 'high', dismissed: 'low', open: 'info',
    investigating: 'medium', contained: 'high', resolved: 'good', closed: 'low', proposed: 'info',
    approved: 'medium', rejected: 'low', completed: 'good', nominal: 'good', attention: 'medium' }[status] || 'low'
  return <span className={`badge badge-${tone}`}>{status}</span>
}
export function SimBadge({ simulated, label }) {
  return simulated
    ? <span className="badge badge-sim" title="Input was not measured network traffic">{label || 'SIMULATED'}</span>
    : <span className="badge badge-good">{label || 'genuine'}</span>
}

/* ------------------------------------------------------------ banners & states */
export function Banner({ kind = 'info', title, children }) {
  const icon = { warn: 'alert', sim: 'beaker', error: 'alert', info: 'info' }[kind]
  const color = { warn: 'var(--amber)', sim: 'var(--amber)', error: 'var(--red)', info: 'var(--cyan)' }[kind]
  return (
    <div className={`banner banner-${kind}`} role={kind === 'error' ? 'alert' : undefined}>
      <Icon name={icon} color={color} />
      <div>{title && <strong>{title} </strong>}{children}</div>
    </div>
  )
}

export function Loading({ label = 'Loading…' }) {
  return <div className="state"><div className="spinner" /><div className="small">{label}</div></div>
}

export function ErrorState({ error, onRetry }) {
  return (
    <div className="state">
      <Icon name="alert" size={22} color="var(--red)" />
      <h4>Could not load data</h4>
      <div className="small">{error?.message || String(error)}</div>
      {onRetry && <button className="btn btn-sm mt-8" onClick={() => onRetry()}><Icon name="refresh" size={14} />Retry</button>}
    </div>
  )
}

export function Empty({ title, children, icon = 'info' }) {
  return (
    <div className="state">
      <Icon name={icon} size={22} color="var(--text-3)" />
      <h4>{title}</h4>
      {children && <div className="small" style={{ maxWidth: 460 }}>{children}</div>}
    </div>
  )
}

/** Render children only when data is ready; otherwise loading/error state. */
export function Async({ state, children, label }) {
  if (state.error && !state.data) return <ErrorState error={state.error} onRetry={state.reload} />
  if (!state.data) return <Loading label={label} />
  return children(state.data)
}

export function ProbBars({ probs, order, highlight }) {
  const keys = order || Object.keys(probs)
  return (
    <div>
      {keys.map(k => (
        <div className="pbar" key={k}>
          <span className="row" style={{ gap: 6 }}>
            <span style={{ width: 8, height: 8, borderRadius: 2, background: CLASS_COLOR[k] || 'var(--cyan)' }} />
            <span style={{ fontWeight: k === highlight ? 600 : 400 }}>{k}</span>
          </span>
          <div className="pbar-track"><div className="pbar-fill" style={{ width: `${Math.max(0, Math.min(1, probs[k])) * 100}%`, background: CLASS_COLOR[k] || 'var(--cyan)' }} /></div>
          <span className="num right">{(probs[k] * 100).toFixed(2)}%</span>
        </div>
      ))}
    </div>
  )
}

export function DownloadLink({ href, children }) {
  return <a className="btn btn-sm" href={href} download><Icon name="download" size={14} />{children}</a>
}
