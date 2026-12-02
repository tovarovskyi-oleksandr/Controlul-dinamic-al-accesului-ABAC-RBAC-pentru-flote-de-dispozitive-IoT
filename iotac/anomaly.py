"""Toy telemetry anomaly detector that feeds the PIP (message rate + value range).

Deliberately simple: the thesis point is the feedback loop telemetry -> attribute -> decision,
not the detector. Replace with an EWMA / isolation-forest model in future work.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from collections.abc import Callable, Mapping
from typing import Any

from .attributes import AttributeStore


class AnomalyDetector:
    def __init__(self, attributes: AttributeStore, *, max_rate_hz: float = 50.0, window_s: float = 1.0,
                 valid_range: tuple[float, float] = (-40.0, 125.0),
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._attrs = attributes
        self._max_msgs = max_rate_hz * window_s
        self._window = window_s
        self._range = valid_range
        self._clock = clock
        self._seen: dict[str, deque[float]] = defaultdict(deque)

    def observe(self, subject_id: str, topic: str, payload: Mapping[str, Any]) -> None:
        now = self._clock()
        q = self._seen[subject_id]
        q.append(now)
        while q and now - q[0] > self._window:
            q.popleft()

        penalty = 0.0
        if len(q) > self._max_msgs:
            penalty += 0.3  # flooding
        value = payload.get("value")
        if isinstance(value, (int, float)) and not self._range[0] <= value <= self._range[1]:
            penalty += 0.2  # physically implausible reading (spoofed / faulty sensor)
        if penalty:
            current = (self._attrs.subject(subject_id) or {}).get("anomaly_score", 0.0)
            if current < 1.0:
                self._attrs.update(subject_id, anomaly_score=round(min(1.0, current + penalty), 3))
