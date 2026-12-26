# Contributing to Sentinel Agent 🛡️

Thanks for helping make Sentinel better! This guide gets you from clone to
running tests in under 10 minutes.

## Ground rules

- **Defensive use only.** This project detects and blocks attacks; it must never
  be extended into offensive tooling. PRs that add attack capabilities will be closed.
- Test everything you change. The mock mode exists so *every* contribution is
  testable without credentials, real malware, or a lab.
- One concern per PR. Small, focused PRs get reviewed fastest.

## Setup (Windows 11 recommended, any OS works for mock mode)

```bat
git clone <your-fork-url>
cd sentinel-agent
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt pytest
```

### Optional toolchains

| Tool | Needed for | Install |
|------|-----------|---------|
| Cython + VS Build Tools ("Desktop development with C++") | compiling the black-box `.pyd` | https://visualstudio.microsoft.com/visual-cpp-build-tools/ |
| Rust (rustup) | the layer-5 integrity helper | https://rustup.rs |
| PyInstaller | frozen `.exe` builds | `pip install pyinstaller` |

Everything below works **without** these — the agent falls back to the
Python engine and pure-Python hashing automatically.

## Verify your environment

```bat
set PYTHONPATH=src
python -m pytest tests -q          :: expect: 15 passed
python -m sentinel --selftest --mock :: expect: SELFTEST OK, engine line shown
```

The selftest runs a full simulated attack chain (C2 beacon, DNS tunneling,
mimikatz, blacklisted IP) and pushes mock blocks to all four vendor APIs.
If that output looks green, your environment is good.

## Project map — where to contribute

```
src/sentinel/
├── agent.py                  orchestrator: sensor → detect → dedupe → decide → respond
├── core/blackbox.pyx         ★ black-box decision engine (Cython; scoring weights)
├── core/engine_fallback.py   dev mirror of the engine (excluded from prod builds)
├── layers/                   the 7 defense layers (one file each)
├── intel/feeds.py            threat feeds: mock data + abuse.ch live fetching
├── integrations/             palo_alto.py, checkpoint.py, zscaler.py, fortinet.py
└── service.py                Windows boot-time startup wrapper
rust/sentinel-integrity/      tamper-check binary (SHA-256 manifest verification)
config/sentinel.json          all knobs: layers, feeds, vendors, cooldowns
tests/test_pipeline.py        the test suite — extend it with every PR
```

## Good first issues 🐣

1. **Expand behavioral signatures** (`layers/layer3_behavioral.py`) — add
   LOLBins / MITRE ATT&CK technique IDs to `SUSPICIOUS_PATTERNS`, map each
   pattern to its ATT&CK ID in the alert detail, add a test.
2. **More mock scenarios** (`tests/test_pipeline.py`) — simulate ransomware
   file-encryption behavior or an exfiltration burst and assert the pipeline
   catches them.
3. **Feed parsers** (`intel/feeds.py`) — add support for another public feed
   format (e.g. domain blocklists); keep mock-mode behavior unchanged.
4. **Vendor endpoint validation** (`integrations/*.py`) — if you have lab access,
   verify the live request builders against current firmware and fix payloads.
5. **Docs** — architecture diagram, deployment guide for "normal people".

## Harder tasks 💪

- DPAPI-based config key derivation (`config.py` — replace the default key)
- Tamper-*evidence* for the integrity helper (chained/hashed manifest, not just snapshot)
- Local containment actions: quarantine process trees, kill suspicious PIDs
- ISOLATE_HOST response path (endpoint-only alerts currently log only)
- GitHub Actions CI: run tests on Windows + compile the `.pyd` per commit

## Workflow

1. Fork → branch (`git checkout -b feat/my-thing`)
2. Make your change; **add or update a test** — new detection categories must
   have a mock scenario that fires them
3. `python -m pytest tests -q` must pass; `--selftest --mock` must stay green
4. If you touched `core/blackbox.pyx`, verify BOTH engines agree:
   temporarily delete/rename the compiled `.pyd` to test the fallback, and
   rebuild to test the compiled path — scores must match
5. Open a PR describing *what* you changed and *how you verified it*

## Style

- Python: standard library where possible; new deps need justification in the PR
- Keep layer `evaluate()` functions pure where you can (no I/O in detection logic)
- Never log secrets (API keys, tokens) — integrations receive them via config only
- Comments explain *why*, code explains *what*

## Reporting bugs

Open an issue with: OS + Python version, the command you ran, and the
`sentinel_last_report.json` from the failing cycle (redact anything sensitive).

---

Questions? Start a GitHub Discussion. Every skill level is welcome — the
mock architecture means you can contribute detections, integrations, or docs
without owning enterprise firewalls or a security lab.
