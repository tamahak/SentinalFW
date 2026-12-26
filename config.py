"""Configuration loading with sane defaults.

v0.2: configs can be stored encrypted at rest. Preferred backend is
`cryptography` (Fernet, AES-128-CBC + HMAC); if unavailable we fall back to
an XOR obfuscation layer. NOTE: the fallback protects against casual
inspection, not a determined attacker — the compiled black box (layer 6)
is what actually guards the core logic.
"""

import base64
import copy
import json
import os
from pathlib import Path

try:
    from cryptography.fernet import Fernet  # type: ignore
    _HAVE_FERNET = True
except ImportError:
    _HAVE_FERNET = False

# Default key material. In production this is derived per-installation
# (e.g. from the Windows DPAPI) — see README "Hardening notes".
_DEFAULT_KEY = b"sentinel-default-key-change-me-00"


def _derive_key(secret: bytes = _DEFAULT_KEY) -> bytes:
    import hashlib
    return hashlib.sha256(secret).digest()


def _xor(data: bytes, key: bytes) -> bytes:
    k = _derive_key(key)
    return bytes(b ^ k[i % len(k)] for i, b in enumerate(data))


def encrypt_config(cfg: dict, path: str | Path, key: bytes = _DEFAULT_KEY) -> None:
    """Write config to `path` encrypted (Fernet if available, else XOR)."""
    raw = json.dumps(cfg).encode()
    path = Path(path)
    if _HAVE_FERNET:
        token = Fernet(base64.urlsafe_b64encode(_derive_key(key))).encrypt(raw)
        path.write_bytes(b"FERNET:" + token)
    else:
        path.write_bytes(b"XOR:" + base64.b64encode(_xor(raw, key)))


def decrypt_config(path: str | Path, key: bytes = _DEFAULT_KEY) -> dict:
    blob = Path(path).read_bytes()
    if blob.startswith(b"FERNET:"):
        if not _HAVE_FERNET:
            raise RuntimeError("config encrypted with Fernet but 'cryptography' "
                               "is not installed")
        raw = Fernet(base64.urlsafe_b64encode(_derive_key(key))).decrypt(blob[7:])
    elif blob.startswith(b"XOR:"):
        raw = _xor(base64.b64decode(blob[4:]), key)
    else:
        raw = blob  # plaintext — allow migration
    return json.loads(raw)

DEFAULTS = {
    "mode": "mock",
    "interval_seconds": 60,
    "history_file": "sentinel_history.json",
    "integrity_manifest": "sentinel_manifest.json",
    "report_file": "sentinel_last_report.json",
    "push_cooldown_seconds": 3600,
    "rust_helper": "",
    "layers": {k: True for k in
               ("perimeter", "threat_intel", "behavioral",
                "network_anomaly", "integrity", "blackbox", "adaptive")},
    "intel_feeds": [],
    "integrations": {
        v: {"enabled": False, "mock": True, "host": "", "api_key": ""}
        for v in ("palo_alto", "checkpoint", "zscaler", "fortinet")
    },
}


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str | Path = "config/sentinel.json") -> dict:
    path = Path(path)
    if not path.exists():
        return _merge(DEFAULTS, {})
    head = path.read_bytes()[:8]
    if head.startswith((b"FERNET:", b"XOR:")):
        user = decrypt_config(path)
    else:
        user = json.loads(path.read_text())
    return _merge(DEFAULTS, user)


def save_config(cfg: dict, path: str | Path = "config/sentinel.json") -> None:
    Path(path).write_text(json.dumps(cfg, indent=2))
