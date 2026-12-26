"""Shared data types flowing between the 7 layers."""

from dataclasses import dataclass, field
from enum import Enum, IntEnum
import time
import uuid


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Action(str, Enum):
    MONITOR = "monitor"        # keep watching, no response
    ALERT = "alert"            # notify / log loudly
    BLOCK_IP = "block_ip"      # push block to vendor firewalls (layer 7)
    ISOLATE_HOST = "isolate_host"  # quarantine the endpoint at the network edge
    QUARANTINE = "quarantine"  # local containment step


@dataclass
class Alert:
    source_layer: str          # e.g. "L3-behavioral"
    category: str              # e.g. "credential_dumping", "c2_beacon"
    severity: Severity
    detail: str
    ioc: str | None = None     # IP / domain / hash involved, if any
    timestamp: float = field(default_factory=time.time)
    alert_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id, "layer": self.source_layer,
            "category": self.category, "severity": int(self.severity),
            "detail": self.detail, "ioc": self.ioc, "ts": self.timestamp,
        }


@dataclass
class Decision:
    alert_id: str
    action: Action
    score: float               # black-box risk score 0..1
    rationale: str             # produced by the (compiled) decision engine
    pushed_to: list[str] = field(default_factory=list)  # vendors that received the response

    def to_dict(self) -> dict:
        return {"alert_id": self.alert_id, "action": str(self.action),
                "score": round(self.score, 3), "rationale": self.rationale,
                "pushed_to": self.pushed_to}


# Observations collected by the sensor layers (L1/L3/L4) and consumed by
# the intelligence + black-box layers.
@dataclass
class Context:
    config: dict
    mock: bool = True
    observations: dict = field(default_factory=dict)
    # observations keys: "connections" [{laddr,raddr,proto}], "processes"
    # [{pid,name,cmdline}], "listeners" [{laddr,port}], "firewall_state" str
    history: dict = field(default_factory=dict)

    def add(self, key: str, value) -> None:
        self.observations[key] = value
