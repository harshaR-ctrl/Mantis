import { useCallback, useEffect, useMemo, useState } from 'react'
import { Background, MarkerType, ReactFlow } from '@xyflow/react'

const API = import.meta.env.DEV ? '/api' : ''

async function api(path, opts = {}) {
  const r = await fetch(API + path, { headers: { 'Content-Type': 'application/json' }, ...opts })
  const body = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(body.error || (typeof body.detail === 'string' ? body.detail : r.statusText))
  return body
}

const inr = (paise) =>
  paise == null ? '—' : (paise / 100).toLocaleString('en-IN', { style: 'currency', currency: 'INR', maximumFractionDigits: 0 })

const STAGES = [
  ['identity', 'Agent identity'],
  ['mandate_signature', 'Mandate signature · ML-DSA-65'],
  ['delegation_chain', 'Delegation chain · ML-DSA-65'],
  ['intent_signature', 'Intent signature · ML-DSA-65'],
  ['policy', 'Deterministic policy'],
  ['ai_risk', 'AI risk (advisory)'],
]

export default function App() {
  const [health, setHealth] = useState(null)
  const [scenarios, setScenarios] = useState([])
  const [state, setState] = useState(null)
  const [audit, setAudit] = useState(null)
  const [run, setRun] = useState(null)
  const [busy, setBusy] = useState(null)
  const [error, setError] = useState(null)

  const refresh = useCallback(async () => {
    const [s, a] = await Promise.all([api('/demo/state'), api('/audit')])
    setState(s)
    setAudit(a)
  }, [])

  useEffect(() => {
    Promise.all([api('/health'), api('/demo/scenarios')])
      .then(([h, sc]) => { setHealth(h); setScenarios(sc) })
      .then(refresh)
      .catch((e) => setError(`Gateway unreachable: ${e.message}`))
  }, [refresh])

  async function act(key, fn) {
    setBusy(key)
    setError(null)
    try { await fn(); await refresh() } catch (e) { setError(e.message) } finally { setBusy(null) }
  }

  const runScenario = (name) => act(name, async () => setRun(await api(`/demo/scenarios/${name}`, { method: 'POST' })))
  const review = (tid, approve) => act('review', async () => {
    const r = await api(`/demo/review/${tid}`, { method: 'POST', body: JSON.stringify({ approve }) })
    setRun((prev) => ({ ...prev, review: r }))
  })

  const mandate = state?.mandates.at(-1)
  return (
    <div className="app">
      <header>
        <div className="brand">
          <strong>MANTIS</strong>
          <span>Quantum-Resistant Delegated Financial Authority</span>
        </div>
        <CryptoBadge crypto={health?.crypto} />
        <ChainBadge chain={audit?.chain} />
      </header>
      {error && <div className="error" role="alert">{error}</div>}
      <main className="grid">
        <aside className="panel scenarios">
          <h2>Scenarios</h2>
          <p className="hint">Each run re-seeds the simulated agents. The audit trail persists.</p>
          {scenarios.map((s) => (
            <button key={s.name} onClick={() => runScenario(s.name)} disabled={busy !== null}
              className={run?.scenario === s.name ? 'active' : ''}>
              <span>{s.title}</span>
              <span className={`tag ${s.expected}`}>{busy === s.name ? '…' : s.expected}</span>
            </button>
          ))}
        </aside>
        <section className="panel graph">
          <h2>Authority graph</h2>
          <AgentGraph state={state} mandate={mandate} />
        </section>
        <section className="panel mandate">
          <h2>Human mandate</h2>
          <MandateCard m={mandate} sigAlg={health?.crypto.signature_algorithm} />
        </section>
        <section className="panel result" aria-live="polite">
          <h2>Decision</h2>
          {run ? <RunView run={run} onReview={review} busy={busy} /> : <p className="hint">Run a scenario to see the full verification pipeline.</p>}
        </section>
        <section className="panel audit">
          <h2>SHA3-256 hash-linked audit trail</h2>
          <AuditTable events={audit?.events ?? []} />
        </section>
      </main>
    </div>
  )
}

function CryptoBadge({ crypto }) {
  if (!crypto) return null
  return crypto.real_pqc ? (
    <div className="badge ok" title={crypto.backend}>
      Real PQC · {crypto.signature_algorithm} · {crypto.kem_algorithm} · {crypto.hash} · {crypto.aead}
    </div>
  ) : (
    <div className="badge bad" role="alert">MOCK CRYPTO: NOT POST-QUANTUM, NOT SECURE ({crypto.backend})</div>
  )
}

function ChainBadge({ chain }) {
  if (!chain) return null
  return (
    <div className={`badge ${chain.valid ? 'ok' : 'bad'}`}>
      Audit chain {chain.valid ? 'intact' : `BROKEN at #${chain.broken_at}`} · {chain.count} events
    </div>
  )
}

function AgentGraph({ state, mandate }) {
  const { nodes, edges } = useMemo(() => {
    if (!state) return { nodes: [], edges: [] }
    const human = state.principals.find((p) => p.kind === 'human')
    const dels = state.delegations.filter((d) => d.mandate_id === mandate?.mandate_id)
    const depth = {}
    if (human) depth[human.id] = 0
    if (mandate) depth[mandate.grantee_agent_id] = 1
    for (let pass = 0; pass < 8; pass++)
      for (const d of dels) if (depth[d.parent_agent_id] != null && depth[d.child_agent_id] == null) depth[d.child_agent_id] = depth[d.parent_agent_id] + 1
    const byLevel = {}
    state.principals.forEach((p) => (byLevel[depth[p.id] ?? 3] ??= []).push(p))
    const nodes = Object.entries(byLevel).flatMap(([lv, ps]) =>
      ps.map((p, i) => ({
        id: p.id,
        position: { x: (i - (ps.length - 1) / 2) * 300, y: Number(lv) * 115 },
        data: { label: <div><b>{p.id}</b><small>{p.kind}{p.status !== 'active' ? ' · REVOKED' : ''}</small></div> },
        className: `node ${p.kind} ${p.status}`,
        draggable: false,
      })))
    const arrow = { type: MarkerType.ArrowClosed }
    const edges = []
    if (human && mandate)
      edges.push({ id: 'mandate', source: human.id, target: mandate.grantee_agent_id, label: `mandate · ${inr(mandate.max_budget)}`,
        markerEnd: arrow, style: { stroke: '#7dd3fc' } })
    for (const d of dels)
      edges.push({ id: d.delegation_id, source: d.parent_agent_id, target: d.child_agent_id, markerEnd: arrow, animated: !d.revoked,
        label: `${d.allowed_actions.join('+')} · ${inr(d.max_budget)}${d.revoked ? ' · REVOKED' : ''}`,
        style: d.revoked ? { stroke: '#f87171', strokeDasharray: '6 4' } : { stroke: '#a3e635' } })
    return { nodes, edges }
  }, [state, mandate])
  return (
    <div className="flow">
      <ReactFlow key={mandate?.mandate_id} nodes={nodes} edges={edges} fitView colorMode="dark" nodesConnectable={false} deleteKeyCode={null} edgesFocusable={false} nodesFocusable={false} elementsSelectable={false}>
        <Background gap={24} color="#1e293b" />
      </ReactFlow>
    </div>
  )
}

function MandateCard({ m, sigAlg }) {
  if (!m) return <p className="hint">No mandate.</p>
  const expired = new Date(m.expires_at) < new Date()
  return (
    <dl className="kv">
      <dt>ID</dt><dd>{m.mandate_id}</dd>
      <dt>Owner → grantee</dt><dd>{m.owner_id} → {m.grantee_agent_id}</dd>
      <dt>Purpose</dt><dd>{m.purpose}</dd>
      <dt>Budget</dt><dd>{inr(m.max_budget)}</dd>
      <dt>Beneficiaries</dt><dd>{m.allowed_beneficiaries.join(', ')}</dd>
      <dt>Actions</dt><dd>{m.allowed_actions.join(', ')}</dd>
      <dt>Expires</dt><dd className={expired ? 'fail' : ''}>{m.expires_at}{expired ? ' (EXPIRED)' : ''}</dd>
      <dt>Signature</dt><dd>{sigAlg} · {m.signature.length} b64 chars</dd>
    </dl>
  )
}

function RunView({ run, onReview, busy }) {
  return (
    <div>
      <p className="run-title">{run.title} <span className="hint">expected {run.expected}</span></p>
      {run.steps.map((s, i) => <Step key={i} step={s} onReview={onReview} busy={busy} reviewed={run.review} />)}
    </div>
  )
}

function Step({ step, onReview, busy, reviewed }) {
  const r = step.result
  const it = step.intent
  const pending = r.settlement?.status === 'PENDING_REVIEW' && !reviewed
  return (
    <article className="step">
      <div className="step-head">
        <span className={`decision ${r.decision}`}>{r.decision}</span>
        <span>{step.label}</span>
      </div>
      {step.attack && <div className="attack">Attack: {step.attack}</div>}
      {it && (
        <dl className="kv intent">
          <dt>Agent</dt><dd>{it.agent_id}</dd>
          <dt>Amount</dt><dd>{inr(it.amount)}</dd>
          <dt>Beneficiary</dt><dd>{it.beneficiary}</dd>
          <dt>Purpose</dt><dd>{it.purpose}</dd>
          <dt>Chain</dt><dd>{it.delegation_chain.join(' → ') || '(direct mandate grantee)'}</dd>
          <dt>Nonce</dt><dd className="mono">{it.nonce}</dd>
          <dt>Signature</dt><dd className="mono">{it.signature}</dd>
        </dl>
      )}
      {r.checks && (
        <ul className="checks">
          {STAGES.map(([k, label]) => (
            <li key={k}><span>{label}</span><span className={`chip ${r.checks[k]}`}>{r.checks[k]}</span></li>
          ))}
        </ul>
      )}
      {r.reason_codes?.length > 0 && (
        <div className="reasons">{r.reason_codes.map((c) => <code key={c}>{c}</code>)}</div>
      )}
      {r.risk?.score != null && (
        <div className="risk">
          <span>AI risk {r.risk.score}/100 (review at ≥ {r.risk.threshold})</span>
          <meter min="0" max="100" value={r.risk.score} high={r.risk.threshold} optimum={0} />
          <small>purpose similarity {r.risk.signals.purpose_similarity_pct}% · budget share {r.risk.signals.budget_share_pct}% · recent tx {r.risk.signals.recent_transactions}</small>
        </div>
      )}
      {r.revocation && (
        <div className="attack">Revoked {r.revocation.revoked_agent}. Contained delegations: {r.revocation.contained_delegations.join(', ')}</div>
      )}
      <div className="settle">
        Settlement: <b className={r.settlement?.status === 'SETTLED' ? 'pass' : 'fail'}>{r.settlement?.status}</b>
        {r.settlement?.settlement_id && <span className="mono"> {r.settlement.settlement_id} (simulated)</span>}
        {r.channel && <span className="hint"> · sealed over {r.channel.kem} + {r.channel.aead}</span>}
      </div>
      {pending && (
        <div className="review">
          <span>Human review required. Decision is signed by human-001 with ML-DSA-65.</span>
          <button onClick={() => onReview(r.transaction_id, true)} disabled={busy !== null}>Approve</button>
          <button onClick={() => onReview(r.transaction_id, false)} disabled={busy !== null}>Reject</button>
        </div>
      )}
      {reviewed && r.settlement?.status === 'PENDING_REVIEW' && (
        <div className="settle">Review: <b>{reviewed.review}</b> → settlement <b>{reviewed.settlement.status}</b></div>
      )}
    </article>
  )
}

function AuditTable({ events }) {
  const rows = events.slice(-40).reverse()
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>#</th><th>Time (UTC)</th><th>Kind</th><th>Transaction</th><th>Decision</th><th>Hash</th><th>Prev hash</th></tr></thead>
        <tbody>
          {rows.map((e) => {
            const body = JSON.parse(e.body)
            return (
              <tr key={e.seq}>
                <td>{e.seq}</td><td>{e.at.slice(11, 19)}</td><td>{e.kind}</td><td className="mono">{e.transaction_id ?? '—'}</td>
                <td>{body.decision ? <span className={`tag ${body.decision}`}>{body.decision}</span> : '—'}</td>
                <td className="mono">{e.hash.slice(0, 12)}…</td><td className="mono">{e.prev_hash.slice(0, 12)}…</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
