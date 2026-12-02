"""Policy model (the PAP artefact): RBAC roles with inheritance + ABAC constraints.

A policy document is JSON, versioned, validated as a whole and swapped atomically into the PDP.
An invalid document is rejected entirely; it is never partially loaded.
"""

from __future__ import annotations

import json
import operator
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime, time
from functools import lru_cache
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any

from . import topics

ACTIONS = frozenset({"publish", "subscribe"})
MISSING: Any = object()


class PolicyError(ValueError):
    """The policy document is invalid."""


# --------------------------------------------------------------------------- operators

def parse_version(v: str) -> tuple[int, ...]:
    return tuple(int(part) for part in v.split("."))


_network = lru_cache(maxsize=1024)(lambda cidr: ip_network(cidr, strict=False))


def _in_cidr(ip: str, nets: str | list[str]) -> bool:
    addr = ip_address(ip)
    return any(addr in _network(n) for n in ([nets] if isinstance(nets, str) else nets))


def _time_between(now: datetime | time, window: list[str]) -> bool:
    start, end = (time.fromisoformat(w) for w in window)
    t = now.time() if isinstance(now, datetime) else now
    return start <= t < end if start <= end else (t >= start or t < end)  # wraps midnight


OPERATORS: dict[str, Callable[[Any, Any], bool]] = {
    "eq": operator.eq,
    "ne": operator.ne,
    "gt": operator.gt,
    "gte": operator.ge,
    "lt": operator.lt,
    "lte": operator.le,
    "in": lambda a, b: a in b,
    "not_in": lambda a, b: a not in b,
    "in_cidr": _in_cidr,
    "version_gte": lambda a, b: parse_version(a) >= parse_version(b),
    "time_between": _time_between,
}


def resolve(ctx: Mapping[str, Any], path: str) -> Any:
    """Resolve a dotted attribute path such as ``subject.trust_score``; MISSING if absent."""
    node: Any = ctx
    for part in path.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return MISSING
        node = node[part]
    return node


def _fmt(v: Any) -> str:
    return v.strftime("%H:%M") if isinstance(v, datetime) else repr(v)


# --------------------------------------------------------------------------- ABAC model

@dataclass(frozen=True, slots=True)
class AttrRef:
    """A condition value that refers to another attribute, e.g. ``subject.allowed_cidr``."""
    path: str


@dataclass(frozen=True, slots=True)
class Condition:
    attr: str
    op: str
    value: Any

    def __post_init__(self) -> None:
        if self.op not in OPERATORS:
            raise PolicyError(f"unknown operator {self.op!r}")

    def violation(self, ctx: Mapping[str, Any]) -> str | None:
        """None if satisfied, otherwise a human-readable reason. Missing data fails closed."""
        actual = resolve(ctx, self.attr)
        expected = resolve(ctx, self.value.path) if isinstance(self.value, AttrRef) else self.value
        if actual is MISSING or expected is MISSING:
            return f"{self.attr}: attribute missing (fail-closed)"
        try:
            if OPERATORS[self.op](actual, expected):
                return None
        except (TypeError, ValueError) as exc:
            return f"{self.attr}: cannot evaluate {self.op} ({exc}) (fail-closed)"
        return f"{self.attr}={_fmt(actual)} fails {self.op} {_fmt(expected)}"


@dataclass(frozen=True, slots=True)
class Target:
    """Which requests a constraint applies to. Empty sets mean 'any'."""
    actions: frozenset[str] = frozenset()
    resources: tuple[str, ...] = ("#",)
    subject_types: frozenset[str] = frozenset()
    roles: frozenset[str] = frozenset()

    def applies(self, subject_type: Any, roles: frozenset[str], action: str, topic: str) -> bool:
        return (
            (not self.actions or action in self.actions)
            and (not self.subject_types or subject_type in self.subject_types)
            and (not self.roles or not self.roles.isdisjoint(roles))
            and any(topics.overlaps(r, topic) for r in self.resources)
        )


@dataclass(frozen=True, slots=True)
class Constraint:
    """ABAC rule: if the target matches, ALL conditions must hold, otherwise the request is denied."""
    id: str
    description: str
    target: Target
    conditions: tuple[Condition, ...]
    on_violation: tuple[str, ...] = ()  # obligations the PEP must fulfil on deny

    def violation(self, ctx: Mapping[str, Any]) -> str | None:
        for cond in self.conditions:
            if (msg := cond.violation(ctx)) is not None:
                return msg
        return None


# --------------------------------------------------------------------------- RBAC model

_PLACEHOLDER = re.compile(r"\{subject\.([a-z_]+)\}")
_SAFE_LEVEL = re.compile(r"^[A-Za-z0-9_.\-]+$")


@dataclass(frozen=True, slots=True)
class Permission:
    action: str
    pattern: str  # MQTT filter, may contain {subject.<attr>} placeholders

    def __post_init__(self) -> None:
        if self.action not in ACTIONS:
            raise PolicyError(f"unknown action {self.action!r}")
        topics.validate(_PLACEHOLDER.sub("x", self.pattern), allow_wildcards=True)

    def bind(self, subject: Mapping[str, Any]) -> str | None:
        """Substitute placeholders. Returns None if a value is missing or unsafe: an attribute such
        as id='x/#' must never widen a grant (topic-injection defence)."""
        ok = True

        def sub(m: re.Match[str]) -> str:
            nonlocal ok
            value = subject.get(m.group(1))
            if not isinstance(value, str) or not _SAFE_LEVEL.match(value):
                ok = False
                return ""
            return value

        bound = _PLACEHOLDER.sub(sub, self.pattern)
        return bound if ok else None


@dataclass(frozen=True, slots=True)
class Role:
    name: str
    permissions: tuple[Permission, ...]
    inherits: tuple[str, ...] = ()


class PolicySet:
    def __init__(self, version: str, roles: Mapping[str, Role], constraints: Iterable[Constraint]):
        self.version = version
        self.roles = dict(roles)
        self.constraints = tuple(constraints)
        ids = [c.id for c in self.constraints]
        if len(ids) != len(set(ids)):
            raise PolicyError("duplicate constraint id")
        # Role hierarchy is compiled once at load time (cycle detection + transitive closure).
        self._closure = {name: self._expand(name, ()) for name in self.roles}

    def _expand(self, name: str, path: tuple[str, ...]) -> frozenset[str]:
        if name in path:
            raise PolicyError(f"role inheritance cycle: {' -> '.join((*path, name))}")
        if name not in self.roles:
            raise PolicyError(f"unknown role {name!r}")
        out = {name}
        for parent in self.roles[name].inherits:
            out |= self._expand(parent, (*path, name))
        return frozenset(out)

    def effective_roles(self, assigned: Iterable[str]) -> frozenset[str]:
        """Assigned roles plus inherited ones. Unknown roles grant nothing."""
        return frozenset().union(*(self._closure.get(r, ()) for r in assigned))

    def permissions(self, roles: frozenset[str]) -> Iterator[tuple[str, Permission]]:
        for role in sorted(roles):
            for perm in self.roles[role].permissions:
                yield role, perm

    # ---- loading

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> PolicySet:
        try:
            roles = {
                name: Role(
                    name,
                    tuple(Permission(a, p) for a, p in spec.get("permissions", [])),
                    tuple(spec.get("inherits", ())),
                )
                for name, spec in doc["roles"].items()
            }
            constraints = [_constraint(c) for c in doc.get("constraints", [])]
            return cls(str(doc["version"]), roles, constraints)
        except PolicyError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise PolicyError(f"malformed policy: {exc!r}") from exc

    @classmethod
    def load(cls, path: str | Path) -> PolicySet:
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def _constraint(c: Mapping[str, Any]) -> Constraint:
    t = c.get("target", {})
    conditions = tuple(
        Condition(x["attr"], x["op"], AttrRef(x["value"]["attr"]) if isinstance(x["value"], dict) else x["value"])
        for x in c["all"]
    )
    if not conditions:
        raise PolicyError(f"constraint {c['id']!r} has no conditions")
    return Constraint(
        id=c["id"],
        description=c.get("description", ""),
        target=Target(
            actions=frozenset(t.get("actions", ())),
            resources=tuple(t.get("resources", ("#",))),
            subject_types=frozenset(t.get("subject_types", ())),
            roles=frozenset(t.get("roles", ())),
        ),
        conditions=conditions,
        on_violation=tuple(c.get("on_violation", ())),
    )
