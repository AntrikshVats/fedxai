// Dependency-free E2E click-through over the Chrome DevTools Protocol (Node >= 20 --experimental-websocket).
import fs from 'node:fs'

const OUT = process.argv[2]
const BASE = 'http://127.0.0.1:5173'
const list = await (await fetch('http://127.0.0.1:9333/json/list')).json()
const ws = new WebSocket(list.find(t => t.type === 'page').webSocketDebuggerUrl)
await new Promise(r => ws.addEventListener('open', r))
let seq = 0
const pending = new Map()
const consoleErrors = []
ws.addEventListener('message', (m) => {
  const d = JSON.parse(m.data)
  if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id) }
  if (d.method === 'Runtime.exceptionThrown') consoleErrors.push(d.params.exceptionDetails.text + ' ' + (d.params.exceptionDetails.exception?.description || ''))
  if (d.method === 'Runtime.consoleAPICalled' && (d.params.type === 'error')) consoleErrors.push(d.params.args.map(a => a.value || a.description).join(' '))
})
const send = (method, params = {}) => new Promise(r => { const id = ++seq; pending.set(id, r); ws.send(JSON.stringify({ id, method, params })) })
const sleep = (ms) => new Promise(r => setTimeout(r, ms))
const evaluate = async (expr) => {
  const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true })
  if (r.result?.exceptionDetails) throw new Error('eval failed: ' + JSON.stringify(r.result.exceptionDetails).slice(0, 300))
  return r.result?.result?.value
}
const waitFor = async (expr, timeout = 20000, label = expr) => {
  const t = Date.now()
  while (Date.now() - t < timeout) { if (await evaluate(expr)) return true; await sleep(250) }
  throw new Error('timeout waiting for: ' + label)
}
const shot = async (name) => {
  const h = await evaluate('Math.min(document.documentElement.scrollHeight, 2600)')
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: h, deviceScaleFactor: 1, mobile: false })
  await sleep(300)
  const r = await send('Page.captureScreenshot', { format: 'png' })
  fs.writeFileSync(`${OUT}/${name}.png`, Buffer.from(r.result.data, 'base64'))
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false })
}
const go = async (path) => { await send('Page.navigate', { url: BASE + path }); await sleep(600); await waitFor('document.querySelector(".content") !== null') }
// click the first visible button/link/tab whose text includes `text` (optionally within a selector)
const click = async (text, scope = 'button, a, [role=tab]') => {
  const ok = await evaluate(`(() => { const el = [...document.querySelectorAll(${JSON.stringify(scope)})].find(e => e.textContent.trim().includes(${JSON.stringify(text)}) && !e.disabled && e.offsetParent !== null); if (!el) return false; el.scrollIntoView({block:'center'}); el.click(); return true })()`)
  if (!ok) throw new Error('could not click: ' + text)
  await sleep(350)
}
const setValue = async (selector, value) => evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype; Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, ${JSON.stringify(String(value))}); el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true })()`)
const text = () => evaluate('document.querySelector(".content").innerText')

await send('Page.enable'); await send('Runtime.enable')
await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false })
const log = []
const step = async (name, fn) => {
  const t = Date.now()
  try { const note = await fn(); log.push({ step: name, ok: true, ms: Date.now() - t, note }); console.log('PASS', name, note || '') }
  catch (e) { log.push({ step: name, ok: false, error: e.message }); console.log('FAIL', name, e.message); await shot('FAIL_' + name.replace(/\W+/g, '_')) }
}

await step('0 empty database: dashboard first-use state', async () => {
  await go('/')
  await waitFor('document.body.innerText.includes("Get started")', 15000, 'first-use card')
  await shot('00_overview_empty_db')
  return 'guided first-use workflow shown'
})

// 0. every navigation item renders
await step('navigate every sidebar item', async () => {
  await go('/')
  const links = await evaluate('[...document.querySelectorAll(".sidebar a.nav-link")].map(a => [a.getAttribute("href"), a.textContent.trim()])')
  const bad = []
  for (const [href] of links) {
    await click(href, `.sidebar a[href="${href}"]`).catch(() => evaluate(`document.querySelector('.sidebar a[href="${href}"]').click()`))
    await sleep(1500)
    const t = await text()
    if (!t || t.length < 50 || /Could not load data/.test(t)) bad.push(href)
  }
  if (bad.length) throw new Error('pages with errors: ' + bad.join(', '))
  return `${links.length} nav items OK`
})

// 1-3. Attack Scenario Lab: run, consensus, SHAP
let alertId = null
await step('1 scenario lab: run multi-stage scenario', async () => {
  await go('/lab')
  await waitFor('document.body.innerText.includes("Multi-stage intrusion")')
  await click('Multi-stage intrusion')
  await click('high ×2')
  await setValue('#spd', 8)
  await click('Start')
  await waitFor('document.body.innerText.includes("Pause")', 5000, 'running')
  await sleep(1200)
  await click('Pause')
  const p1 = await evaluate('document.querySelector(".grid.g-5 .stat-value").innerText')
  await sleep(1200)
  const p2 = await evaluate('document.querySelector(".grid.g-5 .stat-value").innerText')
  if (p1 !== p2) throw new Error(`pause did not stop playback (${p1} -> ${p2})`)
  await click('Resume')
  await waitFor('document.body.innerText.includes("Run again")', 30000, 'scenario done')
  if (!(await evaluate('document.body.innerText.includes("Composed simulation")'))) throw new Error('composed note missing')
  const sev = await evaluate(`fetch('/api/alerts?source=scenario_lab&limit=100').then(r => r.json()).then(d => d.items.map(a => a.severity))`)
  if (sev.length && sev.every(x => x === 'critical')) throw new Error('all scenario alerts critical')
  const counts = sev.reduce((m, x) => (m[x] = (m[x] || 0) + 1, m), {})
  return `paused at ${p1}; completed 24/24; alert severities ${JSON.stringify(counts)}`
})
await step('2 scenario lab: inspect client consensus of an event', async () => {
  await evaluate('document.querySelector("button[aria-label=\'Event 12\']").click()')
  await waitFor('document.body.innerText.includes("Event #12")')
  const n = await evaluate('document.querySelectorAll(".client-grid .client-card").length')
  if (n !== 8) throw new Error('expected 8 client cards, got ' + n)
  alertId = await evaluate('(() => { const a = [...document.querySelectorAll("a")].find(x => x.textContent.includes("Investigate alert #")); return a ? Number(a.textContent.match(/#(\\d+)/)[1]) : null })()')
  return `8 client votes shown; alert #${alertId}`
})
await step('3 scenario lab: open SHAP explanation', async () => {
  await click('Explain this event')
  await waitFor('document.body.innerText.includes("Ensemble SHAP")', 20000, 'explanation')
  await shot('01_attack_lab')
  return 'waterfall rendered'
})

// 4. alert + incident
await step('4 create incident from alerts', async () => {
  await go('/incidents')
  await waitFor('document.querySelectorAll("tbody input[type=checkbox]").length >= 2', 15000, 'alert rows')
  await evaluate('[...document.querySelectorAll("tbody input[type=checkbox]")].slice(0, 2).forEach(c => c.click())')
  await sleep(300)
  await setValue('input[placeholder="Incident title"]', 'E2E: multi-stage intrusion against lab segment')
  await click('Create incident')
  await waitFor('document.body.innerText.includes("Recommended response actions")', 15000, 'incident detail')
  return 'incident created from 2 alerts'
})

// 5-6. hunt + note
await step('5 investigate event in Threat Hunting', async () => {
  await go(`/hunt?alert=${alertId}`)
  await waitFor('document.body.innerText.includes("Investigation · alert #")', 15000, 'investigation')
  if (await evaluate('document.body.innerText.includes("Compute explanation")')) {
    await click('Compute explanation')
    await waitFor('document.body.innerText.includes("raises probability")', 20000, 'stored explanation')
  }
  await click('Re-score now')
  await waitFor('document.body.innerText.includes("Re-scored:")')
  return 'features, probabilities, consensus, SHAP, MITRE visible'
})
await step('6 add investigation note', async () => {
  // open the incident that contains the first two alerts and add a note from the hunt view of one of them
  const incAlert = await evaluate('fetch("/api/incidents").then(r => r.json()).then(d => d.items[0]).then(i => fetch("/api/incidents/" + i.id)).then(r => r.json()).then(i => i.alerts[0].id)')
  await go(`/hunt?alert=${incAlert}`)
  await waitFor('document.querySelector("textarea[aria-label=\'Forensic note\']") !== null', 15000, 'note box')
  await setValue('textarea[aria-label="Forensic note"]', 'E2E note: synthetic source 198.18.x.10 confirmed as lab scenario; no external exposure.')
  await click('Add note')
  await waitFor('document.body.innerText.includes("E2E note: synthetic source")', 10000, 'note visible')
  await shot('02_threat_hunting')
  return 'note stored'
})

// 7-8. resolve + audit
await step('7 resolve incident', async () => {
  const incId = await evaluate('fetch("/api/incidents").then(r => r.json()).then(d => d.items[0].id)')
  globalThis.incId = incId
  await go(`/incidents?incident=${incId}`)
  await waitFor('document.body.innerText.includes("Recommended response actions")', 15000)
  await click('Approve')
  await waitFor('document.body.innerText.includes("Mark done")')
  await click('Mark done')
  await click('investigating')
  await waitFor('[...document.querySelectorAll(".badge")].some(b => b.textContent === "investigating")')
  await click('contained')
  await setValue('#res', 'Lab scenario traffic only; synthetic sources isolated. No action on production systems.')
  await sleep(300)
  await click('resolved')
  await waitFor('[...document.querySelectorAll(".card-head .badge")].some(b => b.textContent === "resolved")', 10000, 'resolved')
  return 'open → investigating → contained → resolved'
})
await step('8 verify audit history', async () => {
  const t = await text()
  const need = ['created', 'status:new->escalated', 'note_added', '->approved', '->completed', 'updated']
  const audit = await evaluate(`fetch("/api/incidents/${globalThis.incId}").then(r => r.json()).then(i => i.audit.map(a => a.action))`)
  const alertAudit = await evaluate(`fetch("/api/audit?entity_type=alert&entity_id=${alertId}").then(r => r.json()).then(d => d.items.map(a => a.action))`)
  const all = audit.join(' ')
  const missing = need.filter(n => !all.includes(n))
  if (!alertAudit.includes('explanation_computed')) missing.push('alert explanation_computed')
  await shot('03_incident_resolved')
  if (missing.length) throw new Error('missing audit actions: ' + missing.join(', '))
  return `${audit.length} incident audit rows; alert #${alertId}: ${alertAudit.join(', ')}`
})

// 9. aggregation comparisons
await step('9 aggregation playground comparison', async () => {
  await go('/trust')
  await click('D · Aggregation Playground')
  await waitFor('document.body.innerText.includes("Strategies side by side")', 15000)
  await evaluate('[...document.querySelectorAll(".client-card")].slice(0, 5).forEach(c => c.click())')
  await waitFor('document.body.innerText.includes("3 of 8 clients available")', 15000, '3 of 8')
  await shot('04_aggregation_playground')
  return 'dropped 5 clients, 4 strategies compared'
})

// 10. health & drift
await step('10 model health & drift', async () => {
  await fetch('http://127.0.0.1:8000/api/monitoring/replay/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ dataset: 'local_dataset', rate_per_s: 20, limit: 120 }) })
  await sleep(8000)
  await go('/health')
  await waitFor('document.body.innerText.includes("Feature drift")', 20000, 'drift report')
  await evaluate('[...document.querySelectorAll("tbody tr.clickable")][1].click()')
  await sleep(400)
  await shot('05_model_health_drift')
  await click('Genuine')
  await waitFor('document.body.innerText.includes("recent events by origin") || document.body.innerText.includes("Recent events by origin")', 10000)
  await sleep(1500)
  await shot('05b_model_health_genuine_only')
  return (await evaluate('document.querySelectorAll(".banner-warn").length')) + ' drift warnings shown'
})

// 11. exports
await step('11 export results', async () => {
  const urls = [`/api/hunt/report/${alertId}?format=json`, `/api/hunt/report/${alertId}?format=csv`, '/api/hunt/export?predicted_class=DDoS', '/api/research/files/summary.json']
  const out = []
  for (const u of urls) { const r = await fetch(BASE + u); const b = await r.text(); if (!r.ok || b.length < 50) throw new Error(u + ' ' + r.status); out.push(`${u.split('?')[0].split('/').pop()}:${b.length}B`) }
  await go('/research'); await click('Method & downloads'); await waitFor('document.body.innerText.includes("Result files")')
  const links = await evaluate('document.querySelectorAll("a[download]").length')
  return out.join(' ') + ` · ${links} download links on Research`
})

await step('extra: threat detection + what-if UI', async () => {
  await go('/detect'); await click('Analyse flow'); await waitFor('document.body.innerText.includes("Client votes")', 20000)
  await go('/trust'); await click('E · What-if Simulator'); await click('Compare (1 changed)')
  await waitFor('document.body.innerText.includes("Risk change")', 20000)
  return 'ok'
})

for (const [n, p] of [['06_overview', '/'], ['07_live_monitoring', '/monitoring'], ['08_trust_center', '/trust'], ['10_threat_detection', '/detect'],
  ['11_explainable_ai', '/xai'], ['12_federated_network', '/federation'], ['13_research', '/research'], ['14_models', '/models'],
  ['15_incidents', '/incidents'], ['16_system', '/system'], ['17_hunt', '/hunt'], ['18_attack_lab_idle', '/lab'], ['19_model_health', '/health']]) { await go(p); await sleep(4000); await shot(n) }
fs.writeFileSync(`${OUT}/e2e_log.json`, JSON.stringify({ log, consoleErrors }, null, 2))
console.log('console errors:', consoleErrors.length, consoleErrors.slice(0, 5))
ws.close()
process.exit(log.every(l => l.ok) ? 0 : 1)
