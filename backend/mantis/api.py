"""FastAPI gateway. Routes stay thin: every decision is made by gateway.Gateway."""
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from typing import Annotated

from pydantic import BaseModel, Field, StrictBool

from . import crypto, demo, sim
from .gateway import Gateway, GatewayError
from .models import AgentRegistration, AuthorizationRequest, Delegation, Mandate, Review, SealedMessage, SessionOpen

FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"


class DemoReview(BaseModel):
    approve: StrictBool


class Playground(BaseModel):
    message: Annotated[str, Field(min_length=1, max_length=1000)]


def create_app(db_path=None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        gw = Gateway(db_path or os.environ.get("MANTIS_DB_PATH", "mantis.db"),
                     risk_threshold=int(os.environ.get("MANTIS_RISK_THRESHOLD", "60")),
                     ai_enabled=os.environ.get("MANTIS_AI_ENABLED", "1") == "1")
        app.state.gw = gw
        app.state.humans = {}  # human ids whose (simulated) secret keys this server holds: dashboard-run worlds only
        world = sim.World.create(gw, "ui")
        app.state.humans[world.human.id] = world.human
        yield
        gw.db.close()

    app = FastAPI(title="MANTIS — Quantum-Resistant Delegated Financial Authority", lifespan=lifespan)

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

    @app.post("/agents/{agent_id}/revoke")
    def revoke(agent_id: str, request: Request):
        return gw(request).revoke_agent(agent_id)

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

    @app.post("/crypto/playground")
    def crypto_playground(body: Playground):
        return crypto.playground(body.message)

    @app.get("/activity")
    def activity(request: Request, since: int = 0):
        """Polled by the dashboard (~1 s). Anything any client does appends an audit event, so it shows up here."""
        return gw(request).activity(since)

    @app.get("/mandates/{mandate_id}/view")
    def mandate_view(mandate_id: str, request: Request, agents: str = ""):
        return gw(request).mandate_view(mandate_id, [a for a in agents.split(",") if a])

    @app.get("/sessions/kem-public-key")
    def kem_key(request: Request):
        g = gw(request)
        return {"algorithm": g.crypto.kem_alg, "public_key": crypto.b64e(g.kem_public_key), "key_id": g.kem_key_id}

    @app.post("/sessions", status_code=201)
    def open_session(body: SessionOpen, request: Request):
        return gw(request).open_session(body)

    @app.post("/sessions/{session_id}/{mode}")
    def sealed(session_id: str, mode: str, body: SealedMessage, request: Request):
        return gw(request).sealed_call(session_id, mode, body)

    # ---- demo controls (drive the simulated human/agents held server-side for the dashboard) ----
    @app.get("/demo/scenarios")
    def scenarios():
        return [{"name": k, "title": v["title"], "expected": v["expected"]} for k, v in demo.SCENARIOS.items()]

    @app.post("/demo/scenarios/{name}")
    def run_scenario(name: str, request: Request):
        if name not in demo.SCENARIOS:
            raise HTTPException(404, "unknown scenario")
        world, out = demo.run(gw(request), name, tag="ui")
        request.app.state.humans[world.human.id] = world.human
        return out

    @app.post("/demo/review/{transaction_id}")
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
