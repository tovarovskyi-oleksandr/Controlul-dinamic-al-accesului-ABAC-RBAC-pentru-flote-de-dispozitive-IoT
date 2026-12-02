"""Reference fleet used by the simulation, the benchmark and the tests."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .anomaly import AnomalyDetector
from .attributes import AttributeStore, TrustModel
from .engine import PolicyEngine
from .pep import AuditLog, MqttPep
from .policy import PolicySet

POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "fleet_policy.json"

_SITE_A = {"site": "site-a", "allowed_cidr": "10.20.0.0/16"}

FLEET: dict[str, dict[str, Any]] = {
    "therm-01": {"type": "device", "roles": ["sensor"], "firmware_version": "2.4.1", "firmware_signed": True, **_SITE_A},
    "therm-02": {"type": "device", "roles": ["sensor"], "firmware_version": "2.1.0", "firmware_signed": True, **_SITE_A},
    "therm-03": {"type": "device", "roles": ["sensor"], "firmware_version": "2.4.1", "firmware_signed": False, **_SITE_A},
    "valve-07": {"type": "device", "roles": ["actuator"], "firmware_version": "2.5.0", "firmware_signed": True, **_SITE_A},
    "gw-a":     {"type": "device", "roles": ["gateway"], "firmware_version": "3.0.0", "firmware_signed": True, **_SITE_A},
    "alice":    {"type": "user", "roles": ["operator"], "site": "site-a"},
    "bob":      {"type": "user", "roles": ["fleet_admin"], "site": "hq"},
}


class Clock:
    """Settable clock so time-window policies are deterministic in tests and demos."""

    def __init__(self, t: datetime | None = None) -> None:
        self.t = t

    def __call__(self) -> datetime:
        return self.t or datetime.now(UTC)


@dataclass(slots=True)
class World:
    attributes: AttributeStore
    engine: PolicyEngine
    pep: MqttPep
    audit: AuditLog
    detector: AnomalyDetector
    clock: Clock


def build_world(clock: Clock | None = None, *, policy: PolicySet | None = None,
                detector_clock: Callable[[], float] | None = None) -> World:
    clock = clock or Clock()
    attributes = AttributeStore(TrustModel(min_firmware="2.4.0"))
    for sid, attrs in FLEET.items():
        attributes.register(sid, **attrs)
    engine = PolicyEngine(policy or PolicySet.load(POLICY_PATH), attributes)
    audit = AuditLog()
    pep = MqttPep(engine, attributes, audit, clock=clock)
    detector = AnomalyDetector(attributes, **({"clock": detector_clock} if detector_clock else {}))
    pep.add_publish_hook(detector.observe)
    return World(attributes, engine, pep, audit, detector, clock)
