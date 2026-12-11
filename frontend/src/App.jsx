import { useEffect, useMemo, useRef, useState } from 'react'
import { Background, MarkerType, ReactFlow } from '@xyflow/react'

const API = import.meta.env.DEV ? '/api' : ''
const POLL_MS = 1000
const FEED_KINDS = new Set(['execute', 'verify', 'review', 'revoke'])
const TIMELINE_MINUTES = 15

// Decisions are status data: reserved status tones, always shown with a distinct glyph + a text label.
const DECISIONS = {
  ALLOW: { tone: 'good', glyph: 'check', label: 'Allowed' },
  CHALLENGE: { tone: 'warning', glyph: 'alert', label: 'Challenged' },
  REVOKE: { tone: 'serious', glyph: 'minus', label: 'Revoked' },
  BLOCK: { tone: 'critical', glyph: 'x', label: 'Blocked' },
}
const DECISION_ORDER = ['ALLOW', 'CHALLENGE', 'BLOCK', 'REVOKE'] // fixed order; validated so warning never touches serious (ΔE 12 < 15)
const CHECK_STATUS = {
  PASS: { tone: 'good', glyph: 'check', label: 'Pass' },
  FAIL: { tone: 'critical', glyph: 'x', label: 'Fail' },
  ELEVATED: { tone: 'warning', glyph: 'alert', label: 'Elevated' },
  NOT_RUN: { tone: 'neutral', glyph: 'dash', label: 'Not run' },
  NOT_REQUIRED: { tone: 'neutral', glyph: 'dash', label: 'Not needed' },
  DISABLED: { tone: 'neutral', glyph: 'dash', label: 'Disabled' },
  SETTLED: { tone: 'good', glyph: 'check', label: 'Settled' },
  PENDING_REVIEW: { tone: 'warning', glyph: 'alert', label: 'Awaiting review' },
  REJECTED: { tone: 'critical', glyph: 'x', label: 'Rejected' },
  NOT_EXECUTED: { tone: 'neutral', glyph: 'dash', label: 'Not executed' },
}
const TONE_HEX = { good: '#0aac23', warning: '#fbb315', serious: '#f18a59', critical: '#dc3c3d', neutral: '#474747' }

async function api(path, opts = {}) {
  const r = await fetch(API + path, { headers: { 'Content-Type': 'application/json' }, ...opts })
  const body = await r.json().catch(() => ({}))
  if (!r.ok) throw Object.assign(new Error(body.error || (typeof body.detail === 'string' ? body.detail : r.statusText)), { code: body.error })
  return body
}

const inr = (paise) =>
  paise == null ? '—' : (paise / 100).toLocaleString('en-IN', { style: 'currency', currency: 'INR', maximumFractionDigits: 0 })
const shortId = (id) => id?.split('.')[0] ?? '—'
// World ids carry their driver: "payments-agent.cli-3f9a" came from the terminal simulator.
const source = (id) => ({ cli: 'Terminal', ui: 'Dashboard' })[id?.split('.')[1]?.split('-')[0]] ?? 'API'
const localTime = (iso) => new Date(iso.endsWith('Z') ? iso : iso + 'Z').toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })

// ---------------------------------------------------------------- primitives
const GLYPHS = {
  check: 'M4.6 8.3l2.2 2.2 4.7-4.9',
  x: 'M5.6 5.6l4.8 4.8M10.4 5.6l-4.8 4.8',
  alert: 'M8 4.6v4.3M8 11.2v.3',
  minus: 'M4.8 8h6.4',
  dash: 'M5.5 8h5',
}

function StatusIcon({ tone, glyph, size = 16, title }) {
  return (
    <svg className={`si ${tone}`} width={size} height={size} viewBox="0 0 16 16" role={title ? 'img' : undefined}
      aria-label={title} aria-hidden={title ? undefined : true}>
      <circle cx="8" cy="8" r="7.5" />
      <path d={GLYPHS[glyph]} />
    </svg>
  )
}

function Status({ value, map = DECISIONS, size }) {
  const s = map[value] ?? { tone: 'neutral', glyph: 'dash', label: value ?? '—' }
  return <span className={`status ${size ?? ''}`}><StatusIcon {...s} size={size === 'lg' ? 26 : 16} />{s.label}</span>
}

function CopyButton({ text }) {
  const [done, setDone] = useState(false)
  return (
    <button className="copy" aria-label={`Copy: ${text}`} onClick={async () => {
      await navigator.clipboard?.writeText(text)
      setDone(true)
      setTimeout(() => setDone(false), 1200)
    }}>{done ? 'Copied' : 'Copy'}</button>
  )
}

// ---------------------------------------------------------------- app
export default function App() {
  const [health, setHealth] = useState(null)
  const [scenarios, setScenarios] = useState([])
  const [activity, setActivity] = useState(null)
  const [live, setLive] = useState(null)
  const [follow, setFollow] = useState(true)
  const [pinned, setPinned] = useState(null)
  const [filter, setFilter] = useState('ALL')
  const [busy, setBusy] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    Promise.all([api('/health'), api('/demo/scenarios')]).then(([h, s]) => { setHealth(h); setScenarios(s) }).catch(() => {})
  }, [])

  // Live poll: {changed:false} is cheap; any client (dashboard, terminal, curl) appends to the audit trail.
  useEffect(() => {
    let since = 0, stopped = false, timer
    async function tick() {
      try {
        const a = await api(`/activity?since=${since}`)
        setLive({ ok: true, at: new Date() })
        if (a.changed) { since = a.seq; setActivity(a) }
      } catch {
        setLive({ ok: false, at: new Date() })
      }
      if (!stopped) timer = setTimeout(tick, POLL_MS)
    }
    tick()
    return () => { stopped = true; clearTimeout(timer) }
  }, [])

  const feed = useMemo(() => (activity?.events ?? []).filter((e) => FEED_KINDS.has(e.kind)), [activity])
  const shown = filter === 'ALL' ? feed : feed.filter((e) => e.body.decision === filter)
  const selected = follow ? shown[0] : pinned

  async function runScenario(name) {
    setBusy(name)
    setError(null)
    setFollow(true)
    setFilter('ALL')
    try { await api(`/demo/scenarios/${name}`, { method: 'POST' }) } catch (e) { setError(e.message) } finally { setBusy(null) }
  }

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2l8 3.5v6c0 5-3.4 8.9-8 10.5-4.6-1.6-8-5.5-8-10.5v-6z" fill="none" stroke="currentColor" strokeWidth="1.6" /><path d="M8.5 12l2.4 2.4 4.6-4.8" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" /></svg>
          <div>
            <h1>MANTIS</h1>
            <p>Quantum-resistant delegated financial authority</p>
          </div>
        </div>
        <div className="topbar-right">
          <LiveIndicator live={live} />
          {health && (health.crypto.real_pqc
            ? <span className="chip" title={health.crypto.backend}><StatusIcon tone="good" glyph="check" size={14} />Real PQC · {health.crypto.signature_algorithm} · {health.crypto.kem_algorithm}</span>
            : <span className="chip alert" role="alert"><StatusIcon tone="critical" glyph="x" size={14} />Mock crypto: not post-quantum</span>)}
          {activity?.chain && (activity.chain.valid
            ? <span className="chip"><StatusIcon tone="good" glyph="check" size={14} />Audit chain intact</span>
            : <span className="chip alert" role="alert"><StatusIcon tone="critical" glyph="x" size={14} />Audit chain broken at #{activity.chain.broken_at}</span>)}
        </div>
      </header>

      {error && <div className="banner" role="alert"><StatusIcon tone="critical" glyph="x" />{error}</div>}

      <Overview stats={activity?.stats} chain={activity?.chain} />

      <main className="workspace">
        <section className="card feed" aria-label="Live activity">
          <div className="card-head">
            <h2>Live activity</h2>
            <button className={`follow ${follow ? 'on' : ''}`} onClick={() => setFollow(true)} aria-pressed={follow}>
              <span className="pulse" aria-hidden="true" />{follow ? 'Following' : 'Follow live'}
            </button>
          </div>
          <div className="segmented" role="radiogroup" aria-label="Filter by decision">
            {['ALL', ...DECISION_ORDER].map((d) => (
              <button key={d} role="radio" aria-checked={filter === d} className={filter === d ? 'on' : ''} onClick={() => setFilter(d)}>
                {d === 'ALL' ? 'All' : DECISIONS[d].label}
              </button>
            ))}
          </div>
          <Feed items={shown} selected={selected} onSelect={(e) => { setPinned(e); setFollow(false) }} />
        </section>

        <section className="card detail" aria-live="polite">
          <Detail event={selected} seq={activity?.seq} />
        </section>

        <aside className="card sim" aria-label="Simulate">
          <Simulator scenarios={scenarios} busy={busy} onRun={runScenario} />
        </aside>
      </main>

      <section className="card audit">
        <div className="card-head">
          <h2>Audit trail</h2>
          <span className="muted">SHA3-256 hash-linked · newest first · {activity?.chain?.count ?? 0} events</span>
        </div>
        <AuditTable events={activity?.events ?? []} />
      </section>
    </div>
  )
}

function LiveIndicator({ live }) {
  if (!live) return <span className="live">Connecting…</span>
  return live.ok
    ? <span className="live on" title={`Last update ${live.at.toLocaleTimeString()}`}><span className="pulse" aria-hidden="true" />Live</span>
    : <span className="live off" role="alert"><StatusIcon tone="critical" glyph="x" size={14} />Gateway offline</span>
}

// ---------------------------------------------------------------- overview
function Overview({ stats, chain }) {
  const d = stats?.decisions ?? {}
  const total = DECISION_ORDER.reduce((a, k) => a + (d[k] ?? 0), 0)
  const stopped = (d.BLOCK ?? 0) + (d.REVOKE ?? 0)
  return (
    <section className="overview">
      <div className="card hero">
        <span className="label">Requests executed</span>
        <span className="hero-value">{total.toLocaleString('en-IN')}</span>
        <DecisionMix counts={d} total={total} />
      </div>
      <div className="card timeline-card">
        <Timeline timeline={stats?.timeline ?? []} />
      </div>
      <div className="tiles">
        <Tile label="Settled (simulated)" value={inr(stats?.settled_amount ?? 0)} note={`${stats?.settlements ?? 0} payments`} />
        <Tile label="Attacks stopped" value={stopped} note="blocked or revoked" />
        <Tile label="Awaiting review" value={stats?.pending_review ?? 0}
          note={stats?.pending_review ? <Status value="PENDING_REVIEW" map={CHECK_STATUS} /> : 'nothing pending'} />
        <Tile label="Audit events" value={chain?.count ?? 0}
          note={chain ? <Status value={chain.valid ? 'PASS' : 'FAIL'} map={{ PASS: { tone: 'good', glyph: 'check', label: 'Chain verified' }, FAIL: { tone: 'critical', glyph: 'x', label: 'Chain broken' } }} /> : '—'} />
      </div>
    </section>
  )
}

function Tile({ label, value, note }) {
  return (
    <div className="card tile">
      <span className="label">{label}</span>
      <span className="tile-value">{value}</span>
      <span className="tile-note">{note}</span>
    </div>
  )
}

function DecisionMix({ counts, total }) {
  if (!total) return <p className="muted small">No executed requests yet.</p>
  const parts = DECISION_ORDER.map((k) => ({ k, n: counts[k] ?? 0 })).filter((p) => p.n > 0)
  return (
    <>
      <div className="segbar" role="img" aria-label={parts.map((p) => `${DECISIONS[p.k].label} ${p.n}`).join(', ')}>
        {parts.map((p) => {
          const share = p.n / total
          return (
            <div key={p.k} className={`seg ${DECISIONS[p.k].tone}`} style={{ flexGrow: p.n }} title={`${DECISIONS[p.k].label}: ${p.n} (${Math.round(share * 100)}%)`}>
              {share >= 0.12 && <span>{Math.round(share * 100)}%</span>}
            </div>
          )
        })}
      </div>
      <ul className="legend">
        {DECISION_ORDER.map((k) => <li key={k}><Status value={k} /><b>{counts[k] ?? 0}</b></li>)}
      </ul>
    </>
  )
}

function Timeline({ timeline }) {
  const [hover, setHover] = useState(null)
  const [asTable, setAsTable] = useState(false)
  const slots = useMemo(() => {
    const now = Date.now()
    return Array.from({ length: TIMELINE_MINUTES }, (_, i) => {
      const key = new Date(now - (TIMELINE_MINUTES - 1 - i) * 60000).toISOString().slice(0, 16)
      const counts = Object.fromEntries(timeline.filter((t) => t.minute === key).map((t) => [t.decision, t.count]))
      return { key, counts, total: Object.values(counts).reduce((a, b) => a + b, 0) }
    })
  }, [timeline])
  const max = Math.max(1, ...slots.map((s) => s.total))
  const label = (key) => new Date(key + ':00Z').toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  return (
    <div className="timeline">
      <div className="card-head">
        <h2>Decisions per minute</h2>
        <button className="link" onClick={() => setAsTable((v) => !v)} aria-pressed={asTable}>{asTable ? 'Show chart' : 'View as table'}</button>
      </div>
      {asTable ? (
        <div className="table-wrap short">
          <table>
            <thead><tr><th>Minute</th>{DECISION_ORDER.map((k) => <th key={k} className="num">{DECISIONS[k].label}</th>)}</tr></thead>
            <tbody>{slots.filter((s) => s.total).map((s) => (
              <tr key={s.key}><td>{label(s.key)}</td>{DECISION_ORDER.map((k) => <td key={k} className="num">{s.counts[k] ?? 0}</td>)}</tr>
            ))}</tbody>
          </table>
        </div>
      ) : (
        <div className="plot" onMouseLeave={() => setHover(null)}>
          <span className="ymax">{max}</span>
          <div className="bars">
            {slots.map((s, i) => (
              <div key={s.key} className="col" onMouseEnter={() => setHover(i)} onFocus={() => setHover(i)} tabIndex={s.total ? 0 : -1}
                aria-label={`${label(s.key)}: ${DECISION_ORDER.map((k) => `${DECISIONS[k].label} ${s.counts[k] ?? 0}`).join(', ')}`}>
                <div className="stack" style={{ height: `${(s.total / max) * 100}%` }}>
                  {DECISION_ORDER.filter((k) => s.counts[k]).map((k) => (
                    <div key={k} className={`part ${DECISIONS[k].tone}`} style={{ flexGrow: s.counts[k] }} />
                  ))}
                </div>
              </div>
            ))}
          </div>
          <div className="xaxis"><span>{label(slots[0].key)}</span><span>now</span></div>
          {hover != null && slots[hover].total > 0 && (
            <div className="tooltip" style={{ left: `${((hover + 0.5) / TIMELINE_MINUTES) * 100}%` }}>
              <b>{label(slots[hover].key)}</b>
              {DECISION_ORDER.filter((k) => slots[hover].counts[k]).map((k) => (
                <span key={k}><StatusIcon {...DECISIONS[k]} size={12} />{DECISIONS[k].label}<b>{slots[hover].counts[k]}</b></span>
              ))}
            </div>
          )}
          {slots.every((s) => !s.total) && <p className="empty muted small">No executed requests in the last {TIMELINE_MINUTES} minutes.</p>}
        </div>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- feed
function Feed({ items, selected, onSelect }) {
  if (!items.length) return <p className="muted empty-feed">Waiting for activity. Run a scenario, or use the terminal simulator.</p>
  return (
    <ol className="feed-list">
      {items.map((e) => {
        const b = e.body
        let title, sub
        if (e.kind === 'revoke') {
          title = <>Revoked <b>{shortId(b.agent_id)}</b></>
          sub = `${b.contained_delegations.length} delegation(s) contained`
        } else if (e.kind === 'review') {
          title = <>Human review: <b>{b.approved ? 'approved' : 'rejected'}</b></>
          sub = inr(b.amount)
        } else {
          title = <><b>{shortId(b.agent_id)}</b> → {b.beneficiary}</>
          sub = <>{inr(b.amount)}{e.kind === 'verify' && ' · dry run'}{b.reason_codes?.[0] && <> · <code>{b.reason_codes[0]}</code>{b.reason_codes.length > 1 && ` +${b.reason_codes.length - 1}`}</>}</>
        }
        const dec = DECISIONS[b.decision]
        return (
          <li key={e.seq}>
            <button className={`feed-item ${selected?.seq === e.seq ? 'selected' : ''}`} onClick={() => onSelect(e)} aria-current={selected?.seq === e.seq}>
              {dec ? <StatusIcon {...dec} size={20} title={dec.label} /> : <StatusIcon tone="neutral" glyph="dash" size={20} />}
              <span className="feed-main">
                <span className="feed-title">{title}</span>
                <span className="feed-sub">{dec?.label}{dec && ' · '}{sub}</span>
              </span>
              <span className="feed-meta">
                <time>{localTime(e.at)}</time>
                <span className={`src ${source(b.agent_id).toLowerCase()}`}>{source(b.agent_id)}</span>
              </span>
            </button>
          </li>
        )
      })}
    </ol>
  )
}

// ---------------------------------------------------------------- detail
const STAGES = [
  ['identity', 'Identity', 'registry'], ['mandate_signature', 'Mandate', 'ML-DSA-65'], ['delegation_chain', 'Delegation chain', 'ML-DSA-65'],
  ['intent_signature', 'Intent', 'ML-DSA-65'], ['policy', 'Policy', 'deterministic'], ['ai_risk', 'AI risk', 'advisory'],
]

function Detail({ event, seq }) {
  const [tx, setTx] = useState(null)
  const [view, setView] = useState(null)
  const [reviewMsg, setReviewMsg] = useState(null)
  const tid = event?.transaction_id
  const mandateId = event?.body.mandate_id ?? event?.body.mandate_ids?.[0]

  useEffect(() => {
    let cancelled = false
    setReviewMsg(null)
    if (!tid) { setTx(null); return }
    api(`/transactions/${tid}`).then((t) => {
      if (cancelled) return
      setTx(t.attempts.find((a) => a.attempt_id === event.body.attempt_id) ?? t.attempts.filter((a) => a.mode === 'execute').at(-1) ?? t.attempts.at(-1))
    }).catch(() => !cancelled && setTx(null))
    return () => { cancelled = true }
  }, [event?.seq, tid, seq]) // seq: a later review can settle this transaction

  useEffect(() => {
    let cancelled = false
    if (!mandateId) { setView(null); return }
    api(`/mandates/${mandateId}/view?agents=${encodeURIComponent(event?.body.agent_id ?? '')}`)
      .then((v) => !cancelled && setView(v)).catch(() => !cancelled && setView(null))
    return () => { cancelled = true }
  }, [mandateId, seq, event?.body.agent_id])

  async function review(approve) {
    try {
      const r = await api(`/demo/review/${tid}`, { method: 'POST', body: JSON.stringify({ approve }) })
      setReviewMsg({ ok: true, text: `${r.review === 'APPROVED' ? 'Approved' : 'Rejected'}: settlement ${r.settlement.status.toLowerCase().replace('_', ' ')}` })
    } catch (e) {
      setReviewMsg(e.code === 'OWNER_KEY_NOT_HELD_BY_DASHBOARD'
        ? { ok: false, text: 'This request came from the terminal simulator, which holds the human\'s key. Approve it there:', cmd: `review ${tid} --${approve ? 'approve' : 'reject'}` }
        : { ok: false, text: e.message })
    }
  }

  if (!event) return <div className="empty-detail"><h2>Decision</h2><p className="muted">Select an event, or wait for live activity.</p></div>
  const r = tx?.result
  const it = r?.intent
  const state = tx?.state

  return (
    <>
      {r ? (
        <>
          <div className="verdict">
            <Status value={r.decision} size="lg" />
            <div className="verdict-text">
              <p className="verdict-line"><span className="nw"><b>{shortId(it.agent_id)}</b> → <b>{it.beneficiary}</b></span> · <span className="nw">{inr(it.amount)} · {it.action}</span></p>
              <p className="muted">“{it.purpose}”</p>
            </div>
            <div className="verdict-meta">
              <span className="mono">{it.transaction_id}</span>
              <span>{source(it.agent_id)} · {r.mode === 'verify' ? 'dry run' : 'execute'}</span>
              {r.channel ? <span className="chip small"><StatusIcon tone="good" glyph="check" size={12} />Sealed · {r.channel.kem} + {r.channel.aead}</span>
                : <span className="chip small">Direct HTTPS</span>}
            </div>
          </div>

          <ol className="pipeline" aria-label="Verification pipeline">
            {STAGES.map(([k, label, sub]) => (
              <li key={k} className={CHECK_STATUS[r.checks[k]]?.tone}>
                <StatusIcon {...CHECK_STATUS[r.checks[k]]} size={20} />
                <span className="step-name">{label}</span>
                <span className="step-sub">{sub}</span>
                <span className="step-state">{CHECK_STATUS[r.checks[k]]?.label}</span>
              </li>
            ))}
            <li className={DECISIONS[r.decision].tone}>
              <StatusIcon {...DECISIONS[r.decision]} size={20} />
              <span className="step-name">Decision</span><span className="step-sub">&nbsp;</span>
              <span className="step-state">{DECISIONS[r.decision].label}</span>
            </li>
            <li className={CHECK_STATUS[state]?.tone}>
              <StatusIcon {...(CHECK_STATUS[state] ?? CHECK_STATUS.NOT_EXECUTED)} size={20} />
              <span className="step-name">Settlement</span><span className="step-sub">simulated</span>
              <span className="step-state">{CHECK_STATUS[state]?.label}</span>
            </li>
          </ol>

          {r.reason_codes.length > 0 && (
            <div className="reasons" aria-label="Reason codes">
              {r.reason_codes.map((c) => <code key={c}>{c}</code>)}
            </div>
          )}

          {state === 'PENDING_REVIEW' && (
            <div className="callout warning">
              <StatusIcon tone="warning" glyph="alert" size={20} />
              <p>Hard checks passed but the AI risk is elevated. The mandate owner must approve with an ML-DSA-65 signature before anything settles.</p>
              <div className="actions">
                <button className="primary" onClick={() => review(true)}>Approve</button>
                <button onClick={() => review(false)}>Reject</button>
              </div>
            </div>
          )}
          {reviewMsg && (
            <div className={`callout ${reviewMsg.ok ? 'good' : 'neutral'}`}>
              <p>{reviewMsg.text}</p>
              {reviewMsg.cmd && <span className="cmd"><code>mantis&gt; {reviewMsg.cmd}</code><CopyButton text={reviewMsg.cmd} /></span>}
            </div>
          )}

          <div className="detail-grid">
            <div>
              <h3>Signed intent</h3>
              <dl className="kv">
                <dt>Agent</dt><dd>{it.agent_id}</dd>
                <dt>Chain</dt><dd className="mono">{it.delegation_chain.join(' → ') || 'mandate grantee (no hops)'}</dd>
                <dt>Nonce</dt><dd className="mono">{it.nonce}</dd>
                <dt>Expires</dt><dd>{it.expires_at}</dd>
                <dt>Signature</dt><dd className="mono">{it.signature.slice(0, 24)}… <span className="muted">({it.signature.length} base64 chars)</span></dd>
              </dl>
              {r.risk?.score != null && (
                <div className="risk">
                  <h3>AI risk</h3>
                  <div className="risk-row">
                    <div className="meter" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={r.risk.score} aria-label="AI risk score">
                      <div className={`meter-fill ${r.risk.score >= r.risk.threshold ? 'warning' : 'good'}`} style={{ width: `${r.risk.score}%` }} />
                      <div className="meter-threshold" style={{ left: `${r.risk.threshold}%` }} title={`Review threshold ${r.risk.threshold}`} />
                    </div>
                    <b>{r.risk.score}</b><span className="muted">/ 100</span>
                  </div>
                  <p className="muted small">Purpose similarity {r.risk.signals.purpose_similarity_pct}% · budget share {r.risk.signals.budget_share_pct}% · {r.risk.signals.recent_transactions} recent · review at ≥ {r.risk.threshold}</p>
                </div>
              )}
            </div>
            <div>
              <h3>Policy checks</h3>
              {r.policy_checks.length ? (
                <ul className="checks">
                  {r.policy_checks.map((c) => (
                    <li key={c.check}><StatusIcon {...CHECK_STATUS[c.status]} size={14} title={CHECK_STATUS[c.status].label} />
                      <span>{c.check.replaceAll('_', ' ')}</span>{c.reason && <code>{c.reason}</code>}</li>
                  ))}
                </ul>
              ) : <p className="muted small">Not run: an earlier cryptographic check failed, so the pipeline stopped (fail closed).</p>}
            </div>
          </div>
        </>
      ) : event.kind === 'revoke' ? (
        <div className="verdict">
          <Status value="REVOKE" size="lg" />
          <div className="verdict-text">
            <p className="verdict-line"><b>{event.body.agent_id}</b> revoked</p>
            <p className="muted">Contained delegations: {event.body.contained_delegations.join(', ') || 'none'}</p>
          </div>
        </div>
      ) : <p className="muted">Loading…</p>}

      <div className="graph-head">
        <h3>Authority graph</h3>
        {view && <span className="muted small">Mandate {view.mandate.mandate_id} · {inr(view.mandate.max_budget)} · {view.mandate.allowed_beneficiaries.join(', ')} · {view.mandate.allowed_actions.join(', ')}</span>}
      </div>
      <AgentGraph view={view} requester={event.body.agent_id} chain={tx?.delegation_chain ?? []} decision={r?.decision ?? event.body.decision} />
    </>
  )
}

function AgentGraph({ view, requester, chain, decision }) {
  const { nodes, edges } = useMemo(() => {
    if (!view) return { nodes: [], edges: [] }
    const m = view.mandate
    const depth = { [m.owner_id]: 0, [m.grantee_agent_id]: 1 }
    for (let pass = 0; pass < 8; pass++)
      for (const d of view.delegations) if (depth[d.parent_agent_id] != null && depth[d.child_agent_id] == null) depth[d.child_agent_id] = depth[d.parent_agent_id] + 1
    const byLevel = {}
    view.principals.forEach((p) => (byLevel[depth[p.id] ?? 3] ??= []).push(p))
    const ring = TONE_HEX[DECISIONS[decision]?.tone]
    const nodes = Object.entries(byLevel).flatMap(([lv, ps]) => ps.map((p, i) => ({
      id: p.id,
      position: { x: (i - (ps.length - 1) / 2) * 250, y: Number(lv) * 100 },
      data: { label: <div><b>{shortId(p.id)}</b><small>{p.kind}{p.status !== 'active' ? ' · revoked' : ''}{p.id === requester ? ' · requester' : ''}</small></div> },
      className: `node ${p.kind} ${p.status}`,
      style: p.id === requester && ring ? { boxShadow: `0 0 0 2px ${ring}` } : undefined,
    })))
    const arrow = { type: MarkerType.ArrowClosed, width: 14, height: 14 }
    const used = new Set(chain)
    const edges = [{ id: 'mandate', source: m.owner_id, target: m.grantee_agent_id, markerEnd: { ...arrow, color: '#338ced' },
      label: `mandate · ${inr(m.max_budget)}`, style: { stroke: '#338ced', strokeWidth: 2 } }]
    for (const d of view.delegations) {
      const hot = used.has(d.delegation_id)
      const stroke = d.revoked ? TONE_HEX.critical : hot ? '#338ced' : '#5c5c5c'
      edges.push({ id: d.delegation_id, source: d.parent_agent_id, target: d.child_agent_id, markerEnd: { ...arrow, color: stroke },
        label: `${d.allowed_actions.join(' + ')} · ${inr(d.max_budget)}${d.revoked ? ' · revoked' : ''}`,
        style: { stroke, strokeWidth: hot ? 2.5 : 1.5, strokeDasharray: d.revoked ? '5 4' : undefined } })
    }
    return { nodes, edges }
  }, [view, requester, chain, decision])
  if (!view) return <p className="muted small">No mandate for this event.</p>
  return (
    <div className="flow">
      <ReactFlow key={view.mandate.mandate_id} nodes={nodes} edges={edges} fitView fitViewOptions={{ padding: 0.25 }} colorMode="dark"
        nodesConnectable={false} deleteKeyCode={null} edgesFocusable={false} nodesFocusable={false} elementsSelectable={false} nodesDraggable={false}
        zoomOnScroll={false} preventScrolling={false}>
        <Background gap={20} size={1} color="#262626" />
      </ReactFlow>
    </div>
  )
}

// ---------------------------------------------------------------- simulator panel
const TERMINAL_STEPS = [
  ['Start everything (terminal 1)', '.\\mantis start'],
  ['Open the simulator (terminal 2)', '.\\mantis sim'],
]
const PROMPT_COMMANDS = [
  ['Create your agents', 'setup'],
  ['Valid payment', 'pay 25000'],
  ['Tamper after signing', 'pay 5000 --tamper-to Vendor-B'],
  ['Replay attack', 'replay'],
  ['Intent drift', 'pay 9000 --purpose "gift cards"'],
  ['Revoke an agent', 'revoke procurement'],
  ['Every attack', 'run all --delay 2'],
]

function Simulator({ scenarios, busy, onRun }) {
  const [tab, setTab] = useState('terminal')
  return (
    <>
      <div className="card-head"><h2>Simulate</h2></div>
      <div className="segmented" role="tablist">
        <button role="tab" aria-selected={tab === 'terminal'} className={tab === 'terminal' ? 'on' : ''} onClick={() => setTab('terminal')}>From a terminal</button>
        <button role="tab" aria-selected={tab === 'here'} className={tab === 'here' ? 'on' : ''} onClick={() => setTab('here')}>From here</button>
      </div>
      {tab === 'terminal' ? (
        <div className="term">
          {TERMINAL_STEPS.map(([label, cmd]) => (
            <div key={cmd} className="term-step"><span className="muted small">{label}</span>
              <span className="cmd"><code>{cmd}</code><CopyButton text={cmd} /></span></div>
          ))}
          <p className="muted small">Then type at the <code>mantis&gt;</code> prompt. Results stream in here.</p>
          <ul className="prompt-list">
            {PROMPT_COMMANDS.map(([label, cmd]) => (
              <li key={cmd}><span className="muted small">{label}</span><span className="cmd"><code>{cmd}</code><CopyButton text={cmd} /></span></li>
            ))}
          </ul>
        </div>
      ) : (
        <ul className="scenario-list">
          {scenarios.map((s) => (
            <li key={s.name}>
              <button onClick={() => onRun(s.name)} disabled={busy !== null} aria-busy={busy === s.name}>
                <span>{s.title}</span>
                {busy === s.name ? <span className="spinner" aria-label="Running" /> : <StatusIcon {...DECISIONS[s.expected]} size={16} title={`Expected: ${DECISIONS[s.expected].label}`} />}
              </button>
            </li>
          ))}
        </ul>
      )}
    </>
  )
}

// ---------------------------------------------------------------- audit
function AuditTable({ events }) {
  const prev = useRef(new Set())
  const fresh = new Set(events.filter((e) => prev.current.size && !prev.current.has(e.seq)).map((e) => e.seq))
  useEffect(() => { prev.current = new Set(events.map((e) => e.seq)) }, [events])
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th className="num">#</th><th>Time</th><th>Kind</th><th>Subject</th><th>Decision</th><th>Hash</th><th>Previous hash</th></tr></thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.seq} className={fresh.has(e.seq) ? 'fresh' : ''}>
              <td className="num">{e.seq}</td><td className="tnum">{localTime(e.at)}</td><td>{e.kind}</td>
              <td className="mono">{e.transaction_id ?? shortId(e.body.agent_id ?? e.body.principal_id ?? e.body.delegation_id ?? e.body.mandate_id)}</td>
              <td>{e.body.decision ? <Status value={e.body.decision} /> : <span className="muted">—</span>}</td>
              <td className="mono">{e.hash.slice(0, 16)}</td><td className="mono muted">{e.prev_hash.slice(0, 16)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
