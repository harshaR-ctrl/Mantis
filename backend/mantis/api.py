"""FastAPI gateway. Routes stay thin: every decision is made by gateway.Gateway."""
import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

import threading
import time

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from typing import Annotated, Literal

from pydantic import BaseModel, Field, StrictBool

from . import agent, ap2, bench, crypto, demo, sim
from .gateway import Gateway, GatewayError
from .models import (AgentRegistration, AuthorizationRequest, Delegation, Id, Mandate, Review, Revocation, SealedMessage,
                     SessionOpen, Text)

FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
MAX_BODY_BYTES = 512 * 1024  # the largest legitimate body is a sealed request (~200 KB of base64)
# "testclient" is the address the in-process test client reports; it can never arrive over a real socket.
LOCAL_CLIENTS = {"127.0.0.1", "::1", "localhost", "testclient"}
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
}


class RateLimiter:
    """Token bucket per client address: `rate` requests per second, bursts up to the same number."""

    def __init__(self, rate):
        self.rate, self.buckets, self.lock = rate, {}, threading.Lock()

    def allow(self, key):
        now = time.monotonic()
        with self.lock:
            tokens, last = self.buckets.get(key, (self.rate, now))
            tokens = min(self.rate, tokens + (now - last) * self.rate)
            self.buckets[key] = (tokens - 1, now) if tokens >= 1 else (tokens, now)
            return tokens >= 1


class DemoReview(BaseModel):
    approve: StrictBool


class DemoPay(BaseModel):
    agent: Literal["payments", "procurement", "research"]
    amount: Annotated[int, Field(gt=0, le=10_000_000)]  # rupees
    beneficiary: Id
    purpose: Text
    tamper: Literal["none", "payee", "amount"] = "none"  # change a signed field after signing
    mode: Literal["execute", "verify"] = "execute"


class DemoAgent(BaseModel):
    invoice: Annotated[str, Field(max_length=64)]
    provider: Literal["scripted", "ollama", "anthropic"] = "scripted"


class DemoRevoke(BaseModel):
    target: Literal["procurement", "payments", "research"]


class Playground(BaseModel):
    message: Annotated[str, Field(min_length=1, max_length=1000)]


def new_playground_world(app):
    world = sim.World.create(app.state.gw, "ui")
    app.state.world = world
    app.state.humans[world.human.id] = world.human
    app.state.last_request = None
    return world


def create_app(db_path=None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        gw = Gateway(db_path or os.environ.get("MANTIS_DB_PATH", "mantis.db"),
                     risk_threshold=int(os.environ.get("MANTIS_RISK_THRESHOLD", "60")),
                     ai_enabled=os.environ.get("MANTIS_AI_ENABLED", "1") == "1",
                     key_dir=os.environ.get("MANTIS_KEY_DIR"))
        print(f"MANTIS gateway identity (SHA3-256 of its ML-DSA-65 key): {gw.identity_sha3}", flush=True)
        app.state.gw = gw
        app.state.humans = {}  # human ids whose (simulated) secret keys this server holds: dashboard-run worlds only
        new_playground_world(app)
        yield
        gw.db.close()

    app = FastAPI(title="MANTIS — Quantum-Resistant Delegated Financial Authority", lifespan=lifespan)

    demo_enabled = os.environ.get("MANTIS_DEMO", "1") != "0"
    limiter = RateLimiter(float(os.environ.get("MANTIS_RATE_LIMIT", "300")))

    @app.middleware("http")
    async def guard(request: Request, call_next):
        size = request.headers.get("content-length")
        if size and size.isdigit() and int(size) > MAX_BODY_BYTES:
            response = JSONResponse(status_code=413, content={"error": "REQUEST_TOO_LARGE"})
        elif not limiter.allow(request.client.host if request.client else "?"):
            response = JSONResponse(status_code=429, content={"error": "RATE_LIMITED"}, headers={"Retry-After": "1"})
        else:
            response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    def demo_only(request: Request):
        """The demo endpoints sign with keys this server holds: never let anyone else drive them."""
        if not demo_enabled:
            raise GatewayError("DEMO_DISABLED", 403)
        if not request.client or request.client.host not in LOCAL_CLIENTS:
            raise GatewayError("DEMO_LOCAL_ONLY", 403)

    @app.exception_handler(GatewayError)
    async def gateway_error(_: Request, e: GatewayError):
        return JSONResponse(status_code=e.status, content={"error": e.code})

    def gw(request: Request) -> Gateway:
        return request.app.state.gw

    @app.get("/health")
    def health(request: Request):
        return {"status": "ok", "crypto": gw(request).crypto_info()}

    @app.post("/agents/register", status_code=201)
    def register(body: AgentRegistration, request: Request):
        return gw(request).register_principal(body)

    @app.post("/mandates", status_code=201)
    def mandates(body: Mandate, request: Request):
        return gw(request).create_mandate(body)

    @app.post("/delegations", status_code=201)
    def delegations(body: Delegation, request: Request):
        return gw(request).create_delegation(body)

    @app.post("/verify")
    def verify(body: AuthorizationRequest, request: Request):
        return gw(request).authorize(body, "verify")

    @app.post("/execute")
    def execute(body: AuthorizationRequest, request: Request):
        return gw(request).authorize(body, "execute")

    @app.post("/revocations")
    def revoke(body: Revocation, request: Request):
        return gw(request).revoke(body)

    @app.post("/transactions/{transaction_id}/review")
    def review(transaction_id: str, body: Review, request: Request):
        if body.transaction_id != transaction_id:
            raise HTTPException(400, "transaction_id mismatch")
        return gw(request).review(body)

    @app.get("/audit")
    def audit_log(request: Request, limit: int = 500):
        return {"chain": gw(request).verify_audit(), "events": gw(request).audit_events(limit)}

    @app.get("/transactions/{transaction_id}")
    def transaction(transaction_id: str, request: Request):
        attempts = gw(request).transactions(transaction_id)
        if not attempts:
            raise HTTPException(404, "transaction not found")
        return {"transaction_id": transaction_id, "attempts": attempts}

    @app.get("/crypto/info")
    def crypto_info():
        return crypto.describe()

    @app.get("/crypto/benchmark")
    def crypto_benchmark(request: Request):
        if not getattr(request.app.state, "benchmark", None):  # measured once per process, then cached
            request.app.state.benchmark = crypto.benchmark()
        return request.app.state.benchmark

    @app.get("/risk/model")
    def risk_model(request: Request):
        info = gw(request).risk.model_info
        keep = ("source", "signature_verified", "algorithm", "features", "examples", "metrics", "threshold", "sha3_256", "note", "real_data", "importance", "explained",
                "data", "split", "generated")
        return {k: info[k] for k in keep if k in info}

    @app.post("/crypto/playground")
    def crypto_playground(body: Playground):
        return crypto.playground(body.message)

    @app.get("/activity")
    def activity(request: Request, since: int = 0):
        """Polled by the dashboard (~1 s). Anything any client does appends an audit event, so it shows up here."""
        return gw(request).activity(since)

    @app.get("/budget/{mandate_id}")
    def budget(mandate_id: str, request: Request, delegation: str | None = None):
        return gw(request).budget(mandate_id, delegation)

    @app.get("/ap2/export/{transaction_id}")
    def ap2_export(transaction_id: str, request: Request):
        """The payment as AP2-shaped Intent / Cart / Payment mandates, with MANTIS's signatures attached."""
        return ap2.export(gw(request), transaction_id)

    @app.get("/bench/results")
    def bench_results():
        """What quantum safety costs on this machine, from the last `mantis bench` run."""
        if not bench.RESULTS_PATH.exists():
            raise GatewayError("NO_BENCH_RESULTS", 404)
        return json.loads(bench.RESULTS_PATH.read_text(encoding="utf-8"))

    @app.get("/log/tree-head")
    def log_tree_head(request: Request):
        """A freshly signed Merkle tree head over every audit record. Save it; prove the log against it later."""
        return gw(request).tree_head()

    @app.get("/log/inclusion/{seq}")
    def log_inclusion(seq: int, request: Request, tree_size: int | None = None):
        return gw(request).inclusion(seq, tree_size)

    @app.get("/log/consistency")
    def log_consistency(request: Request, first: int = Query(alias="from"), second: int = Query(alias="to")):
        return gw(request).consistency(first, second)

    @app.get("/events")
    async def events(request: Request, since: int = 0, max_events: int = 0):
        """Server-sent events: the dashboard gets each new audit record within ~0.15 s instead of polling."""
        g = gw(request)

        async def stream():
            last, sent, quiet = since, 0, 0.0
            while not await request.is_disconnected():
                a = await asyncio.to_thread(g.activity, last)
                if a["changed"]:
                    last, sent, quiet = a["seq"], sent + 1, 0.0
                    yield f"data: {json.dumps(a)}\n\n"
                    if max_events and sent >= max_events:
                        return
                elif quiet >= 5:  # heartbeat, so the dashboard knows the gateway is alive
                    quiet = 0.0
                    yield f"data: {json.dumps({'seq': last, 'changed': False})}\n\n"
                await asyncio.sleep(0.15)
                quiet += 0.15

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/mandates/{mandate_id}/view")
    def mandate_view(mandate_id: str, request: Request, agents: str = ""):
        return gw(request).mandate_view(mandate_id, [a for a in agents.split(",") if a])

    @app.get("/sessions/kem-public-key")
    def kem_key(request: Request):
        """The ML-KEM-768 key, signed by the gateway's identity key. Clients verify it against their pinned fingerprint."""
        return gw(request).kem_bundle()

    @app.post("/sessions", status_code=201)
    def open_session(body: SessionOpen, request: Request):
        return gw(request).open_session(body)

    @app.post("/sessions/{session_id}/{mode}")
    def sealed(session_id: str, mode: str, body: SealedMessage, request: Request):
        return gw(request).sealed_call(session_id, mode, body)

    # ---- demo controls (drive the simulated human/agents held server-side for the dashboard) ----
    @app.get("/demo/scenarios", dependencies=[Depends(demo_only)])
    def scenarios():
        return [{"name": k, "title": v["title"], "expected": v["expected"]} for k, v in demo.SCENARIOS.items()]

    @app.post("/demo/scenarios/{name}", dependencies=[Depends(demo_only)])
    def run_scenario(name: str, request: Request):
        if name not in demo.SCENARIOS:
            raise HTTPException(404, "unknown scenario")
        world, out = demo.run(gw(request), name, tag="ui")
        request.app.state.humans[world.human.id] = world.human
        return out

    # ---- dashboard Playground: a persistent simulated world whose keys this server holds ----
    def world_summary(w):
        return {"agents": {r: getattr(w, r).id for r in ("procurement", "payments", "research")}, "human": w.human.id,
                "mandate_id": w.mandate.mandate_id, "mandate_budget": w.mandate.max_budget, "payments_budget": w.d_pay.max_budget,
                "allowed_beneficiaries": w.mandate.allowed_beneficiaries}

    @app.get("/demo/world", dependencies=[Depends(demo_only)])
    def get_world(request: Request):
        return world_summary(request.app.state.world)

    @app.post("/demo/world", dependencies=[Depends(demo_only)])
    def reset_world(request: Request):
        return world_summary(new_playground_world(request.app))

    @app.post("/demo/pay", dependencies=[Depends(demo_only)])
    def demo_pay(body: DemoPay, request: Request):
        w = request.app.state.world
        agent = getattr(w, body.agent)
        chain = {"payments": [w.d_pay], "research": [w.d_research], "procurement": []}[body.agent]
        req = w.request(agent, body.amount * sim.INR, chain=chain, beneficiary=body.beneficiary, purpose=body.purpose)
        if body.tamper == "payee":
            req = w.tamper(req, beneficiary="Vendor-B" if body.beneficiary != "Vendor-B" else "Vendor-C")
        elif body.tamper == "amount":
            req = w.tamper(req, amount=req.intent.amount * 5)
        request.app.state.last_request = req
        try:
            return w.open_session(agent).call(body.mode, req)  # sealed over ML-KEM-768 like a real client
        except GatewayError:  # e.g. a revoked agent cannot open a session; still show the gateway's verdict
            return gw(request).authorize(req, body.mode)

    @app.post("/demo/replay", dependencies=[Depends(demo_only)])
    def demo_replay(request: Request):
        req = getattr(request.app.state, "last_request", None)
        if req is None:
            raise GatewayError("NOTHING_TO_REPLAY", 400)
        return gw(request).authorize(req, "execute")

    @app.get("/demo/invoices", dependencies=[Depends(demo_only)])
    def demo_invoices():
        return [{"name": n, "text": (t := agent.load_invoice(n)), "injected_lines": agent.injected_lines(t)} for n in agent.list_invoices()]

    @app.post("/demo/agent", dependencies=[Depends(demo_only)])
    def demo_agent(body: DemoAgent, request: Request):
        """Fresh world each run, so the verdict never depends on earlier clicks."""
        world = sim.World.create(gw(request), "ui")
        request.app.state.humans[world.human.id] = world.human
        return agent.run_invoice(world, agent.load_invoice(body.invoice), body.provider)

    @app.post("/demo/revoke", dependencies=[Depends(demo_only)])
    def demo_revoke(body: DemoRevoke, request: Request):
        w = request.app.state.world  # the dashboard holds this world's owner key, so it can sign the revocation
        return gw(request).revoke(w.revocation(target_agent=getattr(w, body.target)))

    @app.post("/demo/review/{transaction_id}", dependencies=[Depends(demo_only)])
    def demo_review(transaction_id: str, body: DemoReview, request: Request):
        attempts = gw(request).transactions(transaction_id)
        if not attempts:
            raise HTTPException(404, "transaction not found")
        human = request.app.state.humans.get(attempts[-1]["owner_id"])
        if not human:  # e.g. a world created from the terminal: only its wallet can sign the review
            raise GatewayError("OWNER_KEY_NOT_HELD_BY_DASHBOARD", 409)
        return gw(request).review(sim.sign_review(human, transaction_id, body.approve))

    if FRONTEND_DIST.is_dir():
        app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
    return app
