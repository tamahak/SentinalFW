# Sentinel Agent

Self-defending security agent combining Red Team tradecraft (used defensively)
with Blue Team detection, in a 7-layer defense architecture. Target: Windows 11.

Core: Python + Cython-compiled "black box" decision engine.
Integrity helper: Rust. Packaging: PyInstaller (single .exe).
Vendor response integrations: Palo Alto, Check Point, Zscaler, Fortinet — all
run in **mock/test mode by default**; live mode requires your API credentials.

## The 7 Layers

| # | Layer | Module | What it does |
|---|-------|--------|--------------|
| 1 | Perimeter filtering | `layers/layer1_perimeter.py` | Host firewall state, open listeners, port blocking |
| 2 | Threat intelligence | `layers/layer2_threatintel.py` | Bad IP/domain/hash feeds (abuse.ch etc.) |
| 3 | Behavioral analysis | `layers/layer3_behavioral.py` | Red-team tactic detection (credential dumping, C2 tooling, privilege escalation) |
| 4 | Network anomaly detection | `layers/layer4_network.py` | C2 beaconing, DNS tunneling, unusual flows |
| 5 | Integrity protection | `layers/layer5_integrity.py` | Self-monitoring, file-hash manifest, tamper detection (Rust helper) |
| 6 | Core black box | `core/blackbox.pyx` | Compiled/obfuscated decision engine that scores alerts and decides actions |
| 7 | Adaptive response | `layers/layer7_adaptive.py` | Learns from history, auto-updates intel, pushes responses to vendor firewalls |

## Quick start (mock mode, no credentials needed)

```bat
pip install -r requirements.txt
set PYTHONPATH=src
python -m sentinel --once --mock
```

## Build the black box (Windows)

```bat
pip install cython pyinstaller
python build.py            # cythonizes core/blackbox.pyx + bundles with PyInstaller
```

## Build the Rust integrity helper (optional)

```bat
cd rust\sentinel-integrity
cargo build --release
```

The agent uses the Rust binary if present and falls back to pure-Python hashing otherwise.

## v0.2 additions

- **Alert deduplication** — repeated (layer, category, IOC) alerts collapse into
  one decision per cycle with an `(observed xN)` annotation; highest severity wins.
- **Adaptive escalation in action** — repeat-offender IOCs accumulate in
  `sentinel_history.json`, raising the black-box score across cycles (observed:
  beacon score 0.80 → 0.89 → BLOCK_IP on second cycle).
- **Vendor push cooldown** — an IOC already pushed to firewalls is not re-pushed
  within `push_cooldown_seconds` (default 3600); state persists in history.
- **IOC validation** — only routable IPs are pushed to vendor APIs; endpoint-only
  alerts (no network IOC) are logged for local containment instead.
- **Encrypted config at rest** — `sentinel.config.encrypt_config()` writes
  Fernet-encrypted config (XOR obfuscation fallback if `cryptography` absent);
  `load_config()` handles plaintext and encrypted transparently.
- **Cycle report** — every cycle writes `sentinel_last_report.json`
  (machine-readable alerts + decisions + engine mode).
- **Windows startup** — `python -m sentinel.service install-task` registers a
  boot-time Scheduled Task running as SYSTEM; `install-nssm <nssm.exe>` for a
  real Windows service with auto-restart.

## Status: v0.2 (mock-verified)

- All vendor integrations ship with working **mock transports** and real API
  request builders (endpoints documented inline). Live mode needs API keys.
- Hardening notes: replace the default config key with per-installation key
  material (e.g. Windows DPAPI) before production; run `build.py` on a machine
  with VS Build Tools so the black box ships as a compiled `.pyd`.
- Windows-specific checks are guarded; on non-Windows hosts the agent runs in
  observation/mock-observation mode so the pipeline is fully testable anywhere.

**Disclaimer:** defensive security tooling. Do not point it at networks you don't own.
