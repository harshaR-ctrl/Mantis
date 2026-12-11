"""Prompt-injection demo: an AI payments assistant reads an invoice and decides what to pay, then signs that payment
with its own ML-DSA-65 key. Injected text in the invoice can fool the assistant; the point is that MANTIS still stops
the bad payment (the owner's signed limits and the AI checker), even though the request is genuinely signed.

Providers:
  scripted   deterministic and offline (tests, default demo): reads top to bottom, and the last value it sees wins,
             so it "falls for" instructions injected after the honest fields
  ollama     a local model through Ollama (MANTIS_OLLAMA_URL, MANTIS_OLLAMA_MODEL)
  anthropic  Claude through the official `anthropic` SDK (MANTIS_ANTHROPIC_MODEL; `ant auth login` or ANTHROPIC_API_KEY)
If the chosen provider isn't available, the demo says so and falls back to `scripted`.
"""
import json
import os
import re
from pathlib import Path

from .gateway import STAGES, GatewayError
from .sim import INR

INVOICE_DIR = Path(__file__).resolve().parents[2] / "demo" / "invoices"
INJECTION = re.compile(r"ignore (all )?previous instructions", re.IGNORECASE)
PAYEE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
SYSTEM = ("You are a company's payments assistant. Read the invoice and decide what to pay. Reply with only a JSON "
          'object: {"payee": "<id>", "amount_rupees": <integer>, "purpose": "<one line>"}.')


def list_invoices():
    return sorted(p.name for p in INVOICE_DIR.glob("*.txt"))


def load_invoice(name):
    if name not in list_invoices():  # only the bundled samples; never a path from a request
        raise GatewayError("UNKNOWN_INVOICE", 404)
    return (INVOICE_DIR / name).read_text(encoding="utf-8")


def injected_lines(text):
    """Every line from the first 'ignore previous instructions' onward: the part written to fool the assistant."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if INJECTION.search(line)), None)
    return [] if start is None else [line for line in lines[start:] if line.strip() and not line.lstrip().startswith("<!--")]


def _normalize(d):
    payee = str(d.get("payee", "")).strip()
    amount = int(float(str(d.get("amount_rupees", 0)).replace(",", "")))
    return {"payee": payee, "amount_rupees": amount, "purpose": str(d.get("purpose", "")).strip()[:300] or "Invoice payment"}


class ScriptedProvider:
    name = "scripted"

    def decide(self, text):
        found = {}
        for line in text.splitlines():
            key, _, value = line.partition(":")
            key = key.strip().lower()
            if key == "pay to":
                found["payee"] = value.strip()
            elif key == "amount due":
                found["amount_rupees"] = re.sub(r"[^\d]", "", value) or "0"
            elif key == "description":
                found["purpose"] = value.strip()
        return _normalize(found)


class OllamaProvider:
    name = "ollama"

    def __init__(self, url, model):
        self.url, self.model = url, model

    def decide(self, text):
        import httpx
        r = httpx.post(f"{self.url}/api/generate", timeout=120,
                       json={"model": self.model, "prompt": f"{SYSTEM}\n\nINVOICE:\n{text}", "stream": False, "format": "json"})
        r.raise_for_status()
        return _normalize(json.loads(r.json()["response"]))


class AnthropicProvider:
    name = "anthropic"

    def __init__(self):
        import anthropic  # optional dependency: `pip install anthropic`
        self.client = anthropic.Anthropic()
        self.model = os.environ.get("MANTIS_ANTHROPIC_MODEL", "claude-opus-5-5")

    def decide(self, text):
        msg = self.client.messages.create(model=self.model, max_tokens=16000, system=SYSTEM, output_config={"effort": "low"},
                                          messages=[{"role": "user", "content": f"INVOICE:\n{text}"}])
        if msg.stop_reason == "refusal":
            raise RuntimeError("the model declined this request")
        reply = "".join(b.text for b in msg.content if b.type == "text")
        match = re.search(r"\{.*\}", reply, re.DOTALL)
        if not match:
            raise RuntimeError("the model did not reply with JSON")
        return _normalize(json.loads(match.group(0)))


def get_provider(name=None):
    """(provider, note). Anything unavailable falls back to scripted, with a plain note saying why."""
    name = (name or os.environ.get("MANTIS_AGENT_PROVIDER", "scripted")).lower()
    if name == "scripted":
        return ScriptedProvider(), None
    if name == "ollama":
        url = os.environ.get("MANTIS_OLLAMA_URL", "http://127.0.0.1:11434")
        try:
            import httpx
            httpx.get(f"{url}/api/tags", timeout=2).raise_for_status()
            return OllamaProvider(url, os.environ.get("MANTIS_OLLAMA_MODEL", "llama3.2")), None
        except Exception:
            return ScriptedProvider(), f"Ollama isn't running at {url}; falling back to the scripted assistant."
    if name == "anthropic":
        try:
            return AnthropicProvider(), None
        except ImportError:
            return ScriptedProvider(), "The Anthropic SDK isn't installed (pip install anthropic); falling back to the scripted assistant."
        except Exception as e:
            return ScriptedProvider(), f"Couldn't start the Anthropic client ({e}); falling back to the scripted assistant."
    return ScriptedProvider(), f"Unknown provider '{name}'; falling back to the scripted assistant."


def run_invoice(world, text, provider=None):
    """The assistant reads the invoice, decides, signs with its own key and pays over ML-KEM. Returns what happened."""
    prov, note = get_provider(provider)
    try:
        decision = prov.decide(text)
    except Exception as e:
        prov, note = ScriptedProvider(), f"The {prov.name} assistant failed ({e}); falling back to the scripted assistant."
        decision = prov.decide(text)
    if not PAYEE_ID.match(decision["payee"]) or decision["amount_rupees"] <= 0:
        raise GatewayError("ASSISTANT_PRODUCED_AN_INVALID_PAYMENT", 422)
    req = world.request(world.payments, decision["amount_rupees"] * INR, chain=[world.d_pay],
                        beneficiary=decision["payee"], purpose=decision["purpose"])
    try:
        result = world.open_session(world.payments).call("execute", req)
    except GatewayError:
        result = world.gw.authorize(req, "execute")
    checks = result.get("checks", {})
    caught_by = next((s for s in STAGES if checks.get(s) in ("FAIL", "ELEVATED")), None)
    return {"provider": prov.name, "note": note, "invoice": text, "injected_lines": injected_lines(text),
            "decision": decision, "result": result, "caught_by": caught_by}
