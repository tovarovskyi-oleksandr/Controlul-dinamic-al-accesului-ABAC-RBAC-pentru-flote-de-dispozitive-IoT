"""Policy Information Point: subject attributes, trust scoring and change notification.

This in-memory store has the same interface a Redis-backed PIP would have (one hash per subject,
plus a pub/sub channel for changes). Listeners are how the PEP learns it must re-check live
sessions: MQTT authorizes a subscription once, so without this push a quarantined device would
keep receiving commands on an already-granted subscription.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .policy import parse_version

ChangeListener = Callable[[str, Mapping[str, Any]], None]


@dataclass(frozen=True, slots=True)
class TrustModel:
    """Explainable additive trust score in [0, 1]. Weights are heuristics to be tuned and justified
    experimentally (see the evaluation chapter: FP/FN rates versus thresholds)."""
    min_firmware: str = "2.4.0"
    quarantine_below: float = 0.4
    unsigned_firmware_penalty: float = 0.5
    outdated_firmware_penalty: float = 0.25
    anomaly_weight: float = 0.4
    auth_failure_penalty: float = 0.05
    auth_failure_cap: float = 0.4

    def score(self, s: Mapping[str, Any]) -> float:
        t = 1.0
        if not s.get("firmware_signed", False):
            t -= self.unsigned_firmware_penalty
        fw = s.get("firmware_version")
        if fw is None or parse_version(fw) < parse_version(self.min_firmware):
            t -= self.outdated_firmware_penalty
        t -= self.anomaly_weight * float(s.get("anomaly_score", 0.0))
        t -= min(self.auth_failure_penalty * int(s.get("failed_auth", 0)), self.auth_failure_cap)
        return round(max(0.0, min(1.0, t)), 3)


class AttributeStore:
    def __init__(self, trust: TrustModel | None = None) -> None:
        self.trust = trust or TrustModel()
        self._subjects: dict[str, dict[str, Any]] = {}
        self._listeners: list[ChangeListener] = []

    def register(self, subject_id: str, **attrs: Any) -> None:
        self._subjects[subject_id] = {"id": subject_id, "status": "active", **attrs}
        self._recompute(subject_id, notify=False)

    def subject(self, subject_id: str) -> dict[str, Any] | None:
        s = self._subjects.get(subject_id)
        return dict(s) if s is not None else None  # snapshot: a decision sees one consistent view

    def update(self, subject_id: str, **changes: Any) -> None:
        self._subjects[subject_id].update(changes)
        self._recompute(subject_id)

    def record_auth_failure(self, subject_id: str) -> None:
        if (s := self._subjects.get(subject_id)) is not None:
            self.update(subject_id, failed_auth=s.get("failed_auth", 0) + 1)

    def on_change(self, listener: ChangeListener) -> None:
        self._listeners.append(listener)

    def _recompute(self, subject_id: str, *, notify: bool = True) -> None:
        s = self._subjects[subject_id]
        if s.get("type") == "device":
            s["trust_score"] = self.trust.score(s)
            # Automatic quarantine is sticky: only an administrator sets status back to 'active'.
            if s["trust_score"] < self.trust.quarantine_below and s["status"] == "active":
                s["status"] = "quarantined"
                s["quarantine_reason"] = f"trust {s['trust_score']} < {self.trust.quarantine_below}"
        if notify:
            snapshot = dict(s)
            for listener in list(self._listeners):
                listener(subject_id, snapshot)
