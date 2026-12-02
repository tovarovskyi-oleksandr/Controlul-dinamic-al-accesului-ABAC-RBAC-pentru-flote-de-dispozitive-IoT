"""Policy Enforcement Point embedded in a simulated MQTT broker, plus a tamper-evident audit log.

In the real deployment this logic sits in the broker's authorization hook (Mosquitto plugin /
EMQX HTTP authz) or in an MQTT proxy. Authentication (mTLS client certificate CN or JWT 'sub')
is assumed to have established ``client_id`` before ``connect`` is called.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import topics
from .attributes import AttributeStore
from .engine import AccessRequest, Decision, PolicyEngine

MessageHandler = Callable[[str, Mapping[str, Any]], None]
PublishHook = Callable[[str, str, Mapping[str, Any]], None]


class AuditLog:
    """Append-only, SHA-256 hash-chained log: editing or deleting any entry breaks ``verify``."""
    GENESIS = "0" * 64

    def __init__(self, path: Path | None = None) -> None:
        self._entries: list[tuple[str, str]] = []  # (canonical json body, chained hash)
        self._head = self.GENESIS
        self._fh = path.open("a", encoding="utf-8") if path else None

    def append(self, record: Mapping[str, Any]) -> None:
        body = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
        self._head = hashlib.sha256((self._head + body).encode()).hexdigest()
        self._entries.append((body, self._head))
        if self._fh:
            self._fh.write(json.dumps({"hash": self._head, "record": body}) + "\n")

    def verify(self) -> int | None:
        """Index of the first corrupted entry, or None if the chain is intact."""
        head = self.GENESIS
        for i, (body, h) in enumerate(self._entries):
            head = hashlib.sha256((head + body).encode()).hexdigest()
            if head != h:
                return i
        return None

    def records(self) -> Iterator[dict[str, Any]]:
        return (json.loads(body) for body, _ in self._entries)

    def __len__(self) -> int:
        return len(self._entries)


@dataclass(slots=True)
class Session:
    client_id: str
    source_ip: str
    mfa: bool = False
    on_message: MessageHandler | None = None
    subscriptions: set[str] = field(default_factory=set)


class MqttPep:
    def __init__(self, engine: PolicyEngine, attributes: AttributeStore, audit: AuditLog, *,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._engine = engine
        self._attrs = attributes
        self._audit = audit
        self._clock = clock
        self._sessions: dict[str, Session] = {}
        self._publish_hooks: list[PublishHook] = []
        self.alerts: list[str] = []
        self.revocations: list[tuple[str, str]] = []
        attributes.on_change(self._reevaluate)

    def add_publish_hook(self, hook: PublishHook) -> None:
        self._publish_hooks.append(hook)

    def connect(self, client_id: str, source_ip: str, *, mfa: bool = False,
                on_message: MessageHandler | None = None) -> Session:
        session = Session(client_id, source_ip, mfa, on_message)
        self._sessions[client_id] = session
        return session

    def subscribe(self, session: Session, topic_filter: str) -> Decision:
        d = self._authorize(session, "subscribe", topic_filter)
        if d.allowed:
            session.subscriptions.add(topic_filter)
        return d

    def publish(self, session: Session, topic: str, payload: Mapping[str, Any]) -> Decision:
        d = self._authorize(session, "publish", topic)
        if d.allowed:
            for hook in self._publish_hooks:
                hook(session.client_id, topic, payload)
            for other in list(self._sessions.values()):
                if other.on_message and any(topics.covers(f, topic) for f in other.subscriptions):
                    other.on_message(topic, payload)
        return d

    # ------------------------------------------------------------------ internals

    def _authorize(self, session: Session, action: str, topic: str, *, revalidation: bool = False) -> Decision:
        env = {"source_ip": session.source_ip, "mfa": session.mfa, "time": self._clock()}
        d = self._engine.decide(AccessRequest(session.client_id, action, topic, env))
        self._audit.append({
            "ts": env["time"], "subject": session.client_id, "action": action, "topic": topic,
            "effect": d.effect, "reasons": d.reasons, "policy": d.policy_version, "revalidation": revalidation,
        })
        if not d.allowed:
            for obligation in d.obligations:
                self.alerts.append(f"{obligation}: {session.client_id} {action} {topic} -> {d.reasons[0]}")
            # Only structural violations (spoofing, lateral movement) count as suspicious; ABAC
            # denials such as outdated firmware must not spiral the trust score downwards.
            if not revalidation and d.reasons[0].startswith(("rbac:", "request:")):
                self._attrs.record_auth_failure(session.client_id)
        return d

    def _reevaluate(self, subject_id: str, _attrs: Mapping[str, Any]) -> None:
        """Push-based revocation: re-authorize live subscriptions when a subject's attributes change."""
        session = self._sessions.get(subject_id)
        if session is None:
            return
        for topic_filter in sorted(session.subscriptions):
            d = self._authorize(session, "subscribe", topic_filter, revalidation=True)
            if not d.allowed:
                session.subscriptions.discard(topic_filter)
                self.revocations.append((subject_id, topic_filter))
                self._audit.append({"ts": self._clock(), "event": "subscription_revoked",
                                    "subject": subject_id, "topic": topic_filter, "reasons": d.reasons})
