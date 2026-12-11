"""Long-lived ML-DSA-65 keys kept on disk: the gateway's identity key and the model-signing key.

shortcut: secret keys are stored unencrypted in a JSON file, like the simulator's demo wallet; move them to an
OS key store or HSM before anything beyond a local demo.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

from . import crypto


def load_or_create(path):
    """Return (public_key, secret_key), creating and saving a new ML-DSA keypair on first use."""
    path = Path(path)
    backend = crypto.get_backend()
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("algorithm") != backend.sig_alg:
            raise ValueError(f"{path} holds a {data.get('algorithm')} key but the crypto backend is {backend.sig_alg}")
        return crypto.b64d(data["public_key"]), crypto.b64d(data["secret_key"])
    pk, sk = backend.sig_keygen()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"algorithm": backend.sig_alg, "public_key": crypto.b64e(pk), "secret_key": crypto.b64e(sk),
                                "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}, indent=1),
                    encoding="utf-8")
    return pk, sk
