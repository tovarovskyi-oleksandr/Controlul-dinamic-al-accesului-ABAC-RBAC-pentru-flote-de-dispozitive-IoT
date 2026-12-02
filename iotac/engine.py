"""Policy Decision Point: RBAC grant check, then ABAC constraint evaluation (deny-overrides).

Decision algorithm for request (subject, action, topic, env):
  1. Validate the request (known action, well-formed topic; no wildcards on publish).
  2. Fetch a fresh attribute snapshot of the subject from the PIP (unknown subject -> DENY).
  3. RBAC: expand roles through the hierarchy, bind {subject.*} placeholders, and require that
     some permission *covers* the requested topic. No grant -> DENY.
  4. ABAC: every constraint whose target *overlaps* the request must hold. All constraints are
     evaluated (not short-circuited) so the audit record lists every violated rule.
  5. Any violation -> DENY plus the obligations of the violated rules; else PERMIT.

ABAC results are never cached, so an attribute change (trust drop, quarantine) takes effect on
the very next request.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from time import perf_counter_ns
from typing import Any, Protocol

from . import topics
from .policy import ACTIONS, PolicySet


class Effect(StrEnum):
    PERMIT = "permit"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class AccessRequest:
    subject_id: str
    action: str
    topic: str
    env: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Decision:
    effect: Effect
    reasons: tuple[str, ...]
    policy_version: str
    grant: str | None = None
    obligations: tuple[str, ...] = ()
    eval_us: float = 0.0

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.PERMIT


class AttributeProvider(Protocol):
    def subject(self, subject_id: str) -> Mapping[str, Any] | None: ...


class PolicyEngine:
    def __init__(self, policy: PolicySet, pip: AttributeProvider) -> None:
        self._policy = policy
        self._pip = pip

    @property
    def policy(self) -> PolicySet:
        return self._policy

    def load(self, policy: PolicySet) -> None:
        """Hot reload: a single reference swap; in-flight decisions finish on their snapshot."""
        self._policy = policy

    def decide(self, req: AccessRequest) -> Decision:
        t0 = perf_counter_ns()
        policy = self._policy

        def result(effect: Effect, reasons: list[str], grant: str | None = None,
                   obligations: list[str] | tuple[()] = ()) -> Decision:
            return Decision(effect, tuple(reasons), policy.version, grant,
                            tuple(dict.fromkeys(obligations)), (perf_counter_ns() - t0) / 1000)

        if req.action not in ACTIONS:
            return result(Effect.DENY, [f"request: unknown action {req.action!r}"])
        try:
            topics.validate(req.topic, allow_wildcards=req.action == "subscribe")
        except topics.TopicError as exc:
            return result(Effect.DENY, [f"request: {exc}"])

        subject = self._pip.subject(req.subject_id)
        if subject is None:
            return result(Effect.DENY, [f"pip: unknown subject {req.subject_id!r}"])

        roles = policy.effective_roles(subject.get("roles", ()))
        grant = self._rbac_grant(policy, roles, subject, req)
        if grant is None:
            return result(Effect.DENY, [f"rbac: roles {sorted(roles)} grant no {req.action} on {req.topic!r}"])

        ctx = {"subject": subject, "env": req.env, "action": req.action, "resource": {"topic": req.topic}}
        reasons: list[str] = []
        obligations: list[str] = []
        subject_type = subject.get("type")
        for c in policy.constraints:
            if c.target.applies(subject_type, roles, req.action, req.topic) and (msg := c.violation(ctx)):
                reasons.append(f"abac:{c.id}: {msg}")
                obligations.extend(c.on_violation)

        if reasons:
            return result(Effect.DENY, reasons, grant, obligations)
        return result(Effect.PERMIT, [f"rbac: {grant}"], grant)

    @staticmethod
    def _rbac_grant(policy: PolicySet, roles: frozenset[str], subject: Mapping[str, Any],
                    req: AccessRequest) -> str | None:
        for role, perm in policy.permissions(roles):
            if perm.action != req.action:
                continue
            bound = perm.bind(subject)
            if bound is not None and topics.covers(bound, req.topic):
                return f"{role}:{perm.action}:{perm.pattern}"
        return None
