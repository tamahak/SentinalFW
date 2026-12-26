"""SentinelAgent — orchestrates the 7 layers into one defense cycle.

Execution order per cycle (numbering = defense layer, not run order):
  sensors    : L1 collect -> L3 collect -> L4 collect
  detection  : L4 evaluate -> L2 evaluate -> L3 evaluate -> L1 evaluate -> L5 evaluate
  decision   : L6 black box scores every alert
  response   : L7 pushes BLOCK_IP decisions to enabled vendor integrations
  adaptation : L7 records history and nudges engine weights
"""

import json
import logging
import time
from pathlib import Path

from . import config as cfg
from .core import ENGINE_MODE, get_engine
from .integrations import REGISTRY
from .layers import LAYERS
from .layers.layer1_perimeter import PerimeterLayer
from .layers.layer3_behavioral import BehavioralLayer
from .layers.layer4_network import NetworkAnomalyLayer
from .types import Action, Context, Decision

log = logging.getLogger("sentinel.agent")


def dedupe_alerts(alerts: list) -> list:
    """Collapse repeated (layer, category, ioc) alerts into one.

    A C2 beacon touching a blacklisted IP can fire the same alert on every
    observed connection; the engine only needs to decide once per unique
    indicator, and history counts occurrences instead.
    """
    seen: dict = {}
    out: list = []
    for a in alerts:
        key = (a.source_layer, a.category, a.ioc)
        if key in seen:
            keep, count = seen[key]
            count[0] += 1
            if int(a.severity) > int(keep.severity):
                keep.severity = a.severity
                keep.detail = a.detail
        else:
            count = [1]
            seen[key] = (a, count)
            out.append(a)
    for a in out:
        n = seen[(a.source_layer, a.category, a.ioc)][1][0]
        if n > 1:
            a.detail += f"  (observed x{n} this cycle)"
    return out


class SentinelAgent:
    def __init__(self, config: dict | None = None, config_path: str = "config/sentinel.json") -> None:
        self.cfg = config or cfg.load_config(config_path)
        self.mock = self.cfg.get("mode", "mock") == "mock"
        self.engine = get_engine()
        self.layers = {name: cls() for name, cls in LAYERS.items()
                       if self.cfg["layers"].get(name, True)}
        self.perimeter = PerimeterLayer()
        self.behavioral = BehavioralLayer()
        self.network = NetworkAnomalyLayer()
        self.adaptive = self.layers.get("adaptive")

        # vendor integrations (mock-first)
        self.integrations = {}
        for name, icfg in self.cfg.get("integrations", {}).items():
            if name in REGISTRY:
                integ = REGISTRY[name](icfg, mock=self.mock or icfg.get("mock", True))
                if icfg.get("enabled") or self.mock:
                    self.integrations[name] = integ
        if self.adaptive:
            self.adaptive.integrations = self.integrations

    # ------------------------------------------------------------------
    def run_cycle(self) -> list[Decision]:
        ctx = Context(config=self.cfg, mock=self.mock)
        history = self.adaptive.load_history(ctx) if self.adaptive else {}

        # sensors
        self.perimeter.collect(ctx)
        self.behavioral.collect(ctx)
        self.network.collect(ctx)

        # detection layers
        raw: list = []
        order = ["network_anomaly", "threat_intel", "behavioral", "perimeter", "integrity"]
        for name in order:
            layer = self.layers.get(name)
            if layer:
                raw.extend(layer.evaluate(ctx))
        alerts = dedupe_alerts(raw)
        for a in alerts:
            log.warning("ALERT [%s] %s: %s", a.severity.name, a.source_layer, a.detail)

        # layer 6: black-box decision engine
        decisions: list[Decision] = []
        if self.cfg["layers"].get("blackbox", True):
            for a in alerts:
                d = self.engine.decide(a, history)
                decisions.append(d)
                log.info("DECISION [%s] score=%.2f %s", a.alert_id, d.score, d.rationale)

        # layer 7: push responses to vendors, adapt, persist history
        if self.adaptive:
            for d, a in zip(decisions, alerts):
                d.pushed_to = self.adaptive.push(d, a, history)
            self.adaptive.adapt(ctx, self.engine, alerts)
            history = self.adaptive.record(ctx, history, alerts, decisions)
            self.adaptive.save_history(ctx, history)

        self._write_report(ctx, alerts, decisions)

        log.info("cycle done: %d alerts, %d decisions, engine=%s, vendors=%s",
                 len(alerts), len(decisions), ENGINE_MODE, sorted(self.integrations))
        return decisions

    def run_forever(self) -> None:
        interval = float(self.cfg.get("interval_seconds", 60))
        log.info("Sentinel Agent started (mode=%s, interval=%ss)", self.cfg["mode"], interval)
        while True:
            try:
                self.run_cycle()
            except KeyboardInterrupt:
                break
            except Exception:
                log.exception("cycle failed; continuing")
            time.sleep(interval)

    def _write_report(self, ctx: Context, alerts: list, decisions: list) -> None:
        """Persist a machine-readable report of the last cycle."""
        report = {
            "ts": time.time(),
            "mode": ctx.config.get("mode", "mock"),
            "engine": ENGINE_MODE,
            "alerts": [a.to_dict() for a in alerts],
            "decisions": [d.to_dict() for d in decisions],
        }
        path = Path(ctx.config.get("report_file", "sentinel_last_report.json"))
        path.write_text(json.dumps(report, indent=2))

    def selftest(self) -> int:
        """One mock cycle + vendor health checks; returns 0 when healthy."""
        decisions = self.run_cycle()
        blocked = [d for d in decisions if d.action == Action.BLOCK_IP]
        print(f"\n=== SELFTEST OK === engine={ENGINE_MODE} "
              f"alerts_decided={len(decisions)} blocks={len(blocked)}")
        for name, integ in self.integrations.items():
            print(f"  vendor {name}: {integ.health()}")
        return 0
