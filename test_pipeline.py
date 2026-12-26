"""End-to-end mock cycle + layer/integration unit tests."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from sentinel.agent import SentinelAgent          # noqa: E402
from sentinel.core import ENGINE_MODE, get_engine  # noqa: E402
from sentinel.integrations import REGISTRY         # noqa: E402
from sentinel.types import Action, Alert, Context, Decision, Severity  # noqa: E402


def _agent(tmp_path):
    return SentinelAgent(config_path=str(tmp_path / "missing.json"))


def test_blackbox_scores_and_decides():
    engine = get_engine()
    a = Alert("L4-network", "c2_beacon", Severity.HIGH, "beacon", ioc="198.51.100.77")
    d = engine.decide(a, {})
    assert d.score > 0.6 and d.action in (Action.BLOCK_IP, Action.ALERT)


def test_critical_always_blocks():
    engine = get_engine()
    a = Alert("L5-integrity", "integrity_tamper", Severity.CRITICAL, "tampered")
    assert engine.decide(a, {}).action == Action.BLOCK_IP


def test_mock_pipeline_produces_alerts_and_blocks(tmp_path):
    agent = _agent(tmp_path)
    decisions = agent.run_cycle()
    # mock data simulates: bad IP + beacon + DNS tunnel + mimikatz process
    assert decisions, "mock cycle should produce decisions"
    actions = {d.action for d in decisions}
    assert Action.BLOCK_IP in actions or Action.ALERT in actions


def test_mock_transports_record_calls(tmp_path):
    integ = REGISTRY["palo_alto"]({}, mock=True)
    assert integ.block_ip("198.51.100.77", note="test")
    assert len(integ.transport.calls) == 1
    method, url, kw = integ.transport.calls[0]
    assert method == "GET" and "xmlapi" in url


def test_all_vendors_block_in_mock(tmp_path):
    for name, cls in REGISTRY.items():
        integ = cls({}, mock=True)
        assert integ.block_ip("203.0.113.66", note="unit-test"), name
        assert integ.health()["mock"] is True


def test_history_grows(tmp_path):
    agent = _agent(tmp_path)
    agent.cfg["history_file"] = str(tmp_path / "hist.json")
    agent.cfg["integrity_manifest"] = str(tmp_path / "man.json")
    agent.run_cycle()
    agent.run_cycle()
    import json
    hist = json.loads((tmp_path / "hist.json").read_text())
    assert hist["cycles"] == 2


def test_integrity_baseline_created(tmp_path):
    agent = _agent(tmp_path)
    agent.cfg["integrity_manifest"] = str(tmp_path / "man.json")
    agent.run_cycle()
    assert (tmp_path / "man.json").exists()


def test_engine_mode_reported():
    assert ENGINE_MODE in ("compiled-blackbox", "python-fallback")


# ---- v0.2 ---------------------------------------------------------------

from sentinel.agent import dedupe_alerts                    # noqa: E402
from sentinel.config import encrypt_config, load_config     # noqa: E402
from sentinel.layers.layer7_adaptive import AdaptiveLayer, _is_ip  # noqa: E402


def test_dedupe_collapses_repeated_alerts():
    a1 = Alert("L2-intel", "known_bad_ip", Severity.HIGH, "first", ioc="198.51.100.77")
    a2 = Alert("L2-intel", "known_bad_ip", Severity.HIGH, "dup", ioc="198.51.100.77")
    a3 = Alert("L2-intel", "known_bad_ip", Severity.HIGH, "dup", ioc="203.0.113.66")
    out = dedupe_alerts([a1, a2, a3])
    assert len(out) == 2
    assert "x2" in out[0].detail


def test_dedupe_keeps_highest_severity():
    a1 = Alert("L3", "lateral_movement", Severity.MEDIUM, "low", ioc="x")
    a2 = Alert("L3", "lateral_movement", Severity.CRITICAL, "high", ioc="x")
    out = dedupe_alerts([a1, a2])
    assert len(out) == 1 and out[0].severity == Severity.CRITICAL


def test_push_cooldown_blocks_duplicate_pushes(tmp_path):
    class FakeInteg:
        def __init__(self):
            self.count = 0
        def block_ip(self, ip, note=""):
            self.count += 1
            return True

    integ = FakeInteg()
    adaptive = AdaptiveLayer()
    adaptive.integrations = {"palo_alto": integ}
    d = Decision(alert_id="t", action=Action.BLOCK_IP, score=0.9, rationale="r")
    a = Alert("L2", "known_bad_ip", Severity.HIGH, "x", ioc="198.51.100.77")
    history = {"push_cooldown": 3600}
    assert adaptive.push(d, a, history) == ["palo_alto"]
    assert adaptive.push(d, a, history) == []          # within cooldown
    assert integ.count == 1
    history["pushed"]["198.51.100.77"] -= 7200         # expire cooldown
    assert adaptive.push(d, a, history) == ["palo_alto"]
    assert integ.count == 2


def test_push_skips_non_ip_ioc():
    adaptive = AdaptiveLayer()
    adaptive.integrations = {}
    d = Decision(alert_id="t", action=Action.BLOCK_IP, score=0.9, rationale="r")
    a = Alert("L3", "credential_dumping", Severity.CRITICAL, "x")  # no IOC
    assert adaptive.push(d, a, {}) == []
    b = Alert("L3", "x", Severity.HIGH, "x", ioc="evil-domain.com")
    assert adaptive.push(d, b, {}) == []


def test_is_ip():
    assert _is_ip("198.51.100.77") and _is_ip("203.0.113.66")
    assert not _is_ip("evil-domain.com") and not _is_ip("")


def test_encrypted_config_roundtrip(tmp_path):
    cfg = {"mode": "mock", "integrations": {"palo_alto": {"api_key": "secret123"}}}
    enc_path = tmp_path / "sentinel.enc"
    encrypt_config(cfg, enc_path)
    blob = enc_path.read_bytes()
    assert blob.startswith((b"FERNET:", b"XOR:"))
    assert b"secret123" not in blob           # key material not in the clear
    loaded = load_config(enc_path)
    assert loaded["mode"] == "mock"
    assert loaded["integrations"]["palo_alto"]["api_key"] == "secret123"
    assert loaded["push_cooldown_seconds"] == 3600   # defaults merged


def test_report_written(tmp_path):
    agent = _agent(tmp_path)
    agent.cfg["report_file"] = str(tmp_path / "report.json")
    agent.run_cycle()
    import json
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["alerts"] and report["decisions"]
    assert report["engine"] in ("compiled-blackbox", "python-fallback")
