import { useEffect, useMemo, useState } from 'react'
import { Background, MarkerType, ReactFlow } from '@xyflow/react'

const API = import.meta.env.DEV ? '/api' : ''
const POLL_MS = 1000
const FEED_KINDS = new Set(['execute', 'verify', 'review', 'revoke'])
const DECISION_COLOR = { ALLOW: '#4ade80', BLOCK: '#f87171', CHALLENGE: '#fbbf24', REVOKE: '#c084fc' }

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
const source = (id) => ({ cli: 'terminal', ui: 'dashboard' })[id?.split('.')[1]?.split('-')[0]] ?? 'api'

export default function App() {
  const [health, setHealth] = useState(null)
  const [scenarios, setScenarios] = useState([])
  const [activity, setActivity] = useState(null)
  const [live, setLive] = useState(null)
  const [follow, setFollow] = useState(true)
  const [pinned, setPinned] = useState(null)
  const [busy, setBusy] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    Promise.all([api('/health'), api('/demo/scenarios')])
      .then(([h, s]) => { setHealth(h); setScenarios(s) })
      .catch(() => {})
  }, [])

  // Live poll: the gateway answers {changed:false} cheaply until any client (dashboard, terminal, curl) acts.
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
  const selected = follow ? feed[0] : pinned

  async function runScenario(name) {
    setBusy(name)
    setError(null)
    setFollow(true)
    try { await api(`/demo/scenarios/${name}`, { method: 'POST' }) } catch (e) { setError(e.message) } finally { setBusy(null) }
  }

  return (
    <div className="app">
      <header>
        <div className="brand">
          <strong>MANTIS</strong>
          <span>Quantum-Resistant Delegated Financial Authority · live security console</span>
        </div>
        <LiveDot live={live} />
        {health && (health.crypto.real_pqc
          ? <div className="badge ok" title={health.crypto.backend}>Real PQC · {health.crypto.signature_algorithm} · {health.crypto.kem_algorithm} · SHA3-256 · AES-256-GCM</div>
          : <div className="badge bad" role="alert">MOCK CRYPTO: NOT POST-QUANTUM ({health.crypto.backend})</div>)}
        {activity?.chain && (
          <div className={`badge ${activity.chain.valid ? 'ok' : 'bad'}`}>
            Audit chain {activity.chain.valid ? 'intact' : `BROKEN at #${activity.chain.broken_at}`} · {activity.chain.count}
          </div>
        )}
      </header>
      {error && <div className="error" role="alert">{error}</div>}
      <Stats stats={activity?.stats} />
      <main className="grid">
        <aside className="panel sim">
          <h2>Simulate</h2>
          <TerminalHelp />
          <h3>Or run from here</h3>
          {scenarios.map((s) => (
            <button key={s.name} className="scenario" onClick={() => runScenario(s.name)} disabled={busy !== null}>
              <span>{s.title}</span>
              <span className={`tag ${s.expected}`}>{busy === s.name ? '…' : s.expected}</span>
            </button>
          ))}
        </aside>
        <section className="panel feed">
          <div className="panel-head">
            <h2>Live activity</h2>
            <button className={`follow ${follow ? 'on' : ''}`} onClick={() => setFollow(true)} aria-pressed={follow}>
              {follow ? '● Following live' : 'Follow live'}
            </button>
          </div>
          <Feed feed={feed} selected={selected} onSelect={(e) => { setPinned(e); setFollow(false) }} />
        </section>
        <section className="panel detail" aria-live="polite">
          <Detail event={selected} seq={activity?.seq} />
        </section>
        <section className="panel audit">
          <h2>SHA3-256 hash-linked audit trail <span className="hint">(newest first)</span></h2>
          <AuditTable events={activity?.events ?? []} />
        </section>
      </main>
    </div>
  )
}

function LiveDot({ live }) {
  if (!live) return <div className="live">connecting…</div>
  return (
    <div className={`live ${live.ok ? 'on' : 'off'}`} title={`last poll ${live.at.toLocaleTimeString()}`}>
      <span className="dot" /> {live.ok ? 'LIVE' : 'GATEWAY OFFLINE'}
    </div>
  )
}

function Stats({ stats }) {
  const d = stats?.decisions ?? {}
  const total = Object.values(d).reduce((a, b) => a + b, 0)
  const tiles = [
    ['Executed', total, ''], ['Allowed', d.ALLOW ?? 0, 'ALLOW'], ['Challenged', d.CHALLENGE ?? 0, 'CHALLENGE'],
    ['Blocked', d.BLOCK ?? 0, 'BLOCK'], ['Revoked', d.REVOKE ?? 0, 'REVOKE'],
    ['Settled (simulated)', `${inr(stats?.settled_amount ?? 0)} · ${stats?.settlements ?? 0}`, ''],
  ]
  return (
    <div className="stats">
      {tiles.map(([label, value, cls]) => (
        <div key={label} className={`stat ${cls}`}><span>{label}</span><b>{value}</b></div>
      ))}
    </div>
  )
}

function TerminalHelp() {
  return (
    <div className="terminal">
      <p className="hint">Open a second terminal. Everything it does appears here within a second.</p>
      <pre>{`cd backend
..\\.venv\\Scripts\\python -m mantis.client
mantis> setup
mantis> pay 25000
mantis> pay 25000 --tamper-to Vendor-B
mantis> replay
mantis> pay 9000 --purpose "gift cards"
mantis> review <tx> --approve
mantis> revoke procurement
mantis> run all`}</pre>
    </div>
  )
}

function Feed({ feed, selected, onSelect }) {
  if (!feed.length) return <p className="hint">Waiting for activity… run a scenario or use the terminal simulator.</p>
  return (
    <ol className="feed-list">
      {feed.map((e) => {
        const b = e.body
        const decision = b.decision
        const agent = b.agent_id
        let what
        if (e.kind === 'revoke') what = <>revoked <b>{shortId(agent)}</b> · {b.contained_delegations.length} delegation(s) contained</>
        else if (e.kind === 'review') what = <>human review <b>{b.approved ? 'APPROVED' : 'REJECTED'}</b> · {inr(b.amount)}</>
        else what = <><b>{shortId(agent)}</b> → {b.beneficiary} · {inr(b.amount)}{e.kind === 'verify' && <em> (verify)</em>}</>
        return (
          <li key={e.seq}>
            <button className={`feed-item ${selected?.seq === e.seq ? 'selected' : ''}`} onClick={() => onSelect(e)}
              style={{ borderLeftColor: DECISION_COLOR[decision] ?? '#475569' }}>
              <span className="feed-top">
                <span className={`tag ${decision}`}>{decision ?? e.kind}</span>
                <span className={`src ${source(agent)}`}>{source(agent)}</span>
                <time>{e.at.slice(11, 19)}</time>
              </span>
              <span className="feed-what">{what}</span>
              {b.reason_codes?.length > 0 && <code className="feed-reason">{b.reason_codes[0]}{b.reason_codes.length > 1 ? ` +${b.reason_codes.length - 1}` : ''}</code>}
            </button>
          </li>
        )
      })}
    </ol>
  )
}

const STAGES = [
  ['identity', 'Identity'], ['mandate_signature', 'Mandate sig', 'ML-DSA-65'], ['delegation_chain', 'Delegation chain', 'ML-DSA-65'],
  ['intent_signature', 'Intent sig', 'ML-DSA-65'], ['policy', 'Policy'], ['ai_risk', 'AI risk', 'advisory'],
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
      const attempt = t.attempts.find((a) => a.attempt_id === event.body.attempt_id)
        ?? t.attempts.filter((a) => a.mode === 'execute').at(-1) ?? t.attempts.at(-1)
      setTx(attempt)
    }).catch(() => !cancelled && setTx(null))
    return () => { cancelled = true }
  }, [event?.seq, tid, seq]) // seq: refetch when anything changes (a review settles a pending tx)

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
      setReviewMsg(`${r.review} → settlement ${r.settlement.status}`)
    } catch (e) {
      setReviewMsg(e.code === 'OWNER_KEY_NOT_HELD_BY_DASHBOARD'
        ? `This world belongs to the terminal simulator, so only its wallet holds the human's key. In the terminal run: review ${tid} --${approve ? 'approve' : 'reject'}`
        : e.message)
    }
  }

  if (!event) return <><h2>Decision</h2><p className="hint">Nothing selected yet.</p></>
  const r = tx?.result
  const it = r?.intent
  const state = tx?.state
  return (
    <>
      <div className="panel-head">
        <h2>Decision detail <span className="hint">#{event.seq} · {event.kind} · from {source(event.body.agent_id)}</span></h2>
      </div>
      {r ? (
        <>
          <div className="verdict">
            <span className={`decision big ${r.decision}`}>{r.decision}</span>
            <div>
              <div className="verdict-line"><b>{shortId(it.agent_id)}</b> → <b>{it.beneficiary}</b> · {inr(it.amount)} · {it.action}</div>
              <div className="hint">{it.purpose}</div>
            </div>
          </div>
          <ol className="pipeline">
            {STAGES.map(([k, label, sub]) => (
              <li key={k} className={r.checks[k]}><span>{label}</span><small>{sub ?? ' '}</small><b>{r.checks[k]}</b></li>
            ))}
            <li className={r.decision}><span>Decision</span><small>&nbsp;</small><b>{r.decision}</b></li>
            <li className={state === 'SETTLED' ? 'PASS' : state === 'PENDING_REVIEW' ? 'ELEVATED' : 'NOT_RUN'}>
              <span>Settlement</span><small>simulated</small><b>{state}</b>
            </li>
          </ol>
          {r.reason_codes.length > 0 && <div className="reasons">{r.reason_codes.map((c) => <code key={c}>{c}</code>)}</div>}
          {state === 'PENDING_REVIEW' && (
            <div className="review">
              <span>Waiting for the human. The approval is ML-DSA-65 signed by the mandate owner.</span>
              <button onClick={() => review(true)}>Approve</button>
              <button onClick={() => review(false)}>Reject</button>
            </div>
          )}
          {reviewMsg && <div className="review-msg">{reviewMsg}</div>}
          <div className="detail-cols">
            <dl className="kv">
              <dt>Transaction</dt><dd className="mono">{it.transaction_id}</dd>
              <dt>Mode</dt><dd>{r.mode}{r.channel ? ` · sealed via ${r.channel.kem} + ${r.channel.aead}` : ' · direct'}</dd>
              <dt>Chain</dt><dd className="mono">{it.delegation_chain.join(' → ') || '(mandate grantee)'}</dd>
              <dt>Nonce</dt><dd className="mono">{it.nonce}</dd>
              <dt>Expires</dt><dd>{it.expires_at}</dd>
              <dt>Signature</dt><dd className="mono">{it.signature.slice(0, 28)}… ({it.signature.length} b64, ML-DSA-65)</dd>
              {r.risk?.score != null && (<>
                <dt>AI risk</dt>
                <dd><meter min="0" max="100" value={r.risk.score} high={r.risk.threshold} optimum={0} /> {r.risk.score}/100 (review ≥ {r.risk.threshold})
                  <div className="hint">purpose similarity {r.risk.signals.purpose_similarity_pct}% · budget share {r.risk.signals.budget_share_pct}% · recent tx {r.risk.signals.recent_transactions}</div></dd>
              </>)}
            </dl>
            {r.policy_checks.length > 0 && (
              <ul className="policy">
                {r.policy_checks.map((c) => (
                  <li key={c.check}><span>{c.check.replaceAll('_', ' ')}</span><span className={`chip ${c.status}`}>{c.status}</span></li>
                ))}
              </ul>
            )}
          </div>
        </>
      ) : event.kind === 'revoke' ? (
        <div className="verdict">
          <span className="decision big REVOKE">REVOKE</span>
          <div>
            <div className="verdict-line"><b>{event.body.agent_id}</b> revoked</div>
            <div className="hint">Contained delegations: {event.body.contained_delegations.join(', ') || 'none'}</div>
          </div>
        </div>
      ) : <p className="hint">Loading…</p>}
      <h3>Authority graph {view && <span className="hint">mandate {view.mandate.mandate_id} · {inr(view.mandate.max_budget)} · {view.mandate.allowed_beneficiaries.join(', ')} · expires {view.mandate.expires_at}</span>}</h3>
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
    const color = DECISION_COLOR[decision]
    const nodes = Object.entries(byLevel).flatMap(([lv, ps]) => ps.map((p, i) => ({
      id: p.id,
      position: { x: (i - (ps.length - 1) / 2) * 260, y: Number(lv) * 105 },
      data: { label: <div><b>{shortId(p.id)}</b><small>{p.kind}{p.status !== 'active' ? ' · REVOKED' : ''}{p.id === requester ? ' · requester' : ''}</small></div> },
      className: `node ${p.kind} ${p.status}`,
      style: p.id === requester && color ? { borderColor: color, boxShadow: `0 0 0 2px ${color}55` } : undefined,
    })))
    const arrow = { type: MarkerType.ArrowClosed }
    const used = new Set(chain)
    const edges = [{ id: 'mandate', source: m.owner_id, target: m.grantee_agent_id, markerEnd: arrow,
      label: `mandate · ${inr(m.max_budget)}`, style: { stroke: '#7dd3fc', strokeWidth: 1.5 } }]
    for (const d of view.delegations) {
      const hot = used.has(d.delegation_id)
      edges.push({ id: d.delegation_id, source: d.parent_agent_id, target: d.child_agent_id, markerEnd: arrow, animated: hot && !d.revoked,
        label: `${d.allowed_actions.join('+')} · ${inr(d.max_budget)}${d.revoked ? ' · REVOKED' : ''}`,
        style: d.revoked ? { stroke: '#f87171', strokeDasharray: '6 4' } : { stroke: hot ? color ?? '#a3e635' : '#475569', strokeWidth: hot ? 3 : 1.5 } })
    }
    return { nodes, edges }
  }, [view, requester, chain, decision])
  if (!view) return <p className="hint">No mandate for this event.</p>
  return (
    <div className="flow">
      <ReactFlow key={view.mandate.mandate_id} nodes={nodes} edges={edges} fitView colorMode="dark" nodesConnectable={false}
        deleteKeyCode={null} edgesFocusable={false} nodesFocusable={false} elementsSelectable={false} nodesDraggable={false}>
        <Background gap={24} color="#1e293b" />
      </ReactFlow>
    </div>
  )
}

function AuditTable({ events }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>#</th><th>Time (UTC)</th><th>Kind</th><th>Subject</th><th>Decision</th><th>Hash</th><th>Prev hash</th></tr></thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.seq}>
              <td>{e.seq}</td><td>{e.at.slice(11, 19)}</td><td>{e.kind}</td>
              <td className="mono">{e.transaction_id ?? shortId(e.body.agent_id ?? e.body.principal_id ?? e.body.delegation_id ?? e.body.mandate_id)}</td>
              <td>{e.body.decision ? <span className={`tag ${e.body.decision}`}>{e.body.decision}</span> : '—'}</td>
              <td className="mono">{e.hash.slice(0, 12)}…</td><td className="mono">{e.prev_hash.slice(0, 12)}…</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
