"""MQTT topic utilities: validation, least-privilege coverage and conservative overlap.

Two different relations are needed and mixing them up is a classic authorization bug:

* ``covers(grant, requested)``  -> every topic matched by ``requested`` is also matched by
  ``grant``. Used for RBAC grants (least privilege: a grant must fully contain the request).
* ``overlaps(a, b)``            -> at least one topic is matched by both. Used to decide whether
  an ABAC constraint applies (fail-safe: if a request *could* touch a protected topic, the
  constraint applies; otherwise subscribing to ``#`` would bypass a constraint on ``secure/#``).
"""

from __future__ import annotations


class TopicError(ValueError):
    """Malformed topic or topic filter."""


def validate(topic: str, *, allow_wildcards: bool) -> None:
    if not topic or "\x00" in topic or len(topic.encode()) > 65_535:
        raise TopicError(f"invalid topic {topic!r}")
    levels = topic.split("/")
    for i, level in enumerate(levels):
        if "#" in level or "+" in level:
            if not allow_wildcards:
                raise TopicError("wildcards are not allowed in a publish topic")
            if level not in ("#", "+"):
                raise TopicError("a wildcard must occupy a whole topic level")
            if level == "#" and i != len(levels) - 1:
                raise TopicError("'#' must be the last topic level")


def covers(grant: str, requested: str) -> bool:
    """True if filter ``grant`` matches every topic that ``requested`` (topic or filter) matches."""
    g, r = grant.split("/"), requested.split("/")
    for i, gl in enumerate(g):
        if gl == "#":
            return True  # also matches the parent level: 'a/#' covers 'a'
        if i >= len(r) or r[i] == "#":
            return False
        if gl != "+" and gl != r[i]:
            return False  # literal grant level vs. different literal or '+' request level
    return len(g) == len(r)


def overlaps(a: str, b: str) -> bool:
    """True if some concrete topic is matched by both filters."""
    x, y = a.split("/"), b.split("/")
    for i in range(max(len(x), len(y))):
        if i >= len(x):
            return y[i] == "#"
        if i >= len(y):
            return x[i] == "#"
        if x[i] == "#" or y[i] == "#":
            return True
        if x[i] != "+" and y[i] != "+" and x[i] != y[i]:
            return False
    return True
