"""Run with:  python -m unittest -v    (or pytest, if installed)."""

from __future__ import annotations

import unittest
from datetime import UTC, datetime, time

from iotac import AccessRequest, PolicyError, PolicySet
from iotac import topics
from iotac.fleet import Clock, build_world
from iotac.policy import OPERATORS

NOON = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
DEV = {"source_ip": "10.20.1.11", "time": NOON}


class TopicTests(unittest.TestCase):
    def test_covers(self) -> None:
        cases = [
            ("a/+/c", "a/b/c", True), ("a/#", "a", True), ("a/#", "a/b/+", True), ("a/+", "a/+", True),
            ("a/b", "a/+", False), ("a/+", "a/#", False), ("a/+/c", "a/b", False), ("fleet/#", "#", False),
        ]
        for grant, req, expected in cases:
            with self.subTest(grant=grant, req=req):
                self.assertEqual(topics.covers(grant, req), expected)

    def test_overlaps(self) -> None:
        cases = [("#", "secure/x", True), ("a/+/c", "a/b/#", True), ("a/b", "a/c", False), ("a", "a/#", True), ("a/b", "a", False)]
        for a, b, expected in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(topics.overlaps(a, b), expected)
                self.assertEqual(topics.overlaps(b, a), expected)

    def test_validate_rejects_bad_wildcards(self) -> None:
        for bad in ("a/#/b", "a/b+", ""):
            with self.subTest(bad=bad), self.assertRaises(topics.TopicError):
                topics.validate(bad, allow_wildcards=True)
        with self.assertRaises(topics.TopicError):
            topics.validate("a/+", allow_wildcards=False)


class PolicyTests(unittest.TestCase):
    def test_role_cycle_rejected(self) -> None:
        doc = {"version": "1", "roles": {"a": {"inherits": ["b"]}, "b": {"inherits": ["a"]}}}
        with self.assertRaisesRegex(PolicyError, "cycle"):
            PolicySet.from_dict(doc)

    def test_unknown_operator_rejected(self) -> None:
        doc = {"version": "1", "roles": {}, "constraints": [{"id": "x", "all": [{"attr": "a", "op": "regex", "value": 1}]}]}
        with self.assertRaises(PolicyError):
            PolicySet.from_dict(doc)

    def test_time_window_wraps_midnight(self) -> None:
        between = OPERATORS["time_between"]
        self.assertTrue(between(time(23, 30), ["22:00", "06:00"]))
        self.assertTrue(between(time(5, 59), ["22:00", "06:00"]))
        self.assertFalse(between(time(14, 0), ["22:00", "06:00"]))


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.w = build_world(Clock(NOON))

    def decide(self, sid: str, action: str, topic: str, env: dict | None = None):
        return self.w.engine.decide(AccessRequest(sid, action, topic, DEV if env is None else env))

    def test_healthy_device_permitted(self) -> None:
        self.assertTrue(self.decide("therm-01", "publish", "fleet/site-a/therm-01/telemetry").allowed)

    def test_spoofing_denied_by_rbac(self) -> None:
        d = self.decide("therm-01", "publish", "fleet/site-a/therm-02/telemetry")
        self.assertFalse(d.allowed)
        self.assertTrue(d.reasons[0].startswith("rbac:"))

    def test_outdated_firmware_blocked_from_data_plane_not_ota(self) -> None:
        d = self.decide("therm-02", "publish", "fleet/site-a/therm-02/telemetry")
        self.assertFalse(d.allowed)
        self.assertIn("firmware-compliance", d.reasons[0])
        self.assertTrue(self.decide("therm-02", "subscribe", "ota/site-a/therm-02/#").allowed)

    def test_missing_attribute_fails_closed(self) -> None:
        d = self.decide("therm-01", "publish", "fleet/site-a/therm-01/telemetry", env={"time": NOON})
        self.assertFalse(d.allowed)
        self.assertIn("missing", d.reasons[0])

    def test_placeholder_injection_does_not_widen_grant(self) -> None:
        self.w.attributes.register("evil", type="device", roles=["sensor"], site="site-a", id="+",
                                   firmware_version="2.4.1", firmware_signed=True, allowed_cidr="10.20.0.0/16")
        self.assertFalse(self.decide("evil", "publish", "fleet/site-a/therm-01/telemetry").allowed)

    def test_constraint_applies_on_overlap(self) -> None:
        policy = PolicySet.from_dict({
            "version": "t", "roles": {"admin": {"permissions": [["subscribe", "#"]]}},
            "constraints": [{"id": "secure-mfa", "target": {"resources": ["secure/#"]},
                             "all": [{"attr": "env.mfa", "op": "eq", "value": True}]}],
        })
        self.w.engine.load(policy)
        self.w.attributes.register("root", type="user", roles=["admin"])
        self.assertFalse(self.decide("root", "subscribe", "#", env={"mfa": False}).allowed)
        self.assertTrue(self.decide("root", "subscribe", "public/#", env={"mfa": False}).allowed)

    def test_trust_drop_takes_effect_immediately(self) -> None:
        topic = "fleet/site-a/valve-07/telemetry"
        self.assertTrue(self.decide("valve-07", "publish", topic).allowed)
        self.w.attributes.update("valve-07", anomaly_score=1.0)  # trust 1.0 -> 0.6
        self.assertTrue(self.decide("valve-07", "publish", topic).allowed)
        self.w.attributes.update("valve-07", failed_auth=1)       # trust -> 0.55
        d = self.decide("valve-07", "publish", topic)
        self.assertFalse(d.allowed)
        self.assertIn("device-trust", d.reasons[0])

    def test_auto_quarantine_revokes_live_subscription(self) -> None:
        pep = self.w.pep
        valve = pep.connect("valve-07", "10.20.1.17")
        self.assertTrue(pep.subscribe(valve, "fleet/site-a/valve-07/cmd/#").allowed)
        self.w.attributes.update("valve-07", anomaly_score=1.0, failed_auth=5)  # trust 0.35 < 0.4
        self.assertEqual(self.w.attributes.subject("valve-07")["status"], "quarantined")
        self.assertEqual(valve.subscriptions, set())
        self.assertIn("alert:soc", pep.alerts[0])

    def test_rbac_denials_feed_trust_score(self) -> None:
        therm = self.w.pep.connect("therm-01", "10.20.1.11")
        for _ in range(3):
            self.w.pep.publish(therm, "fleet/site-a/therm-02/cmd/set", {})
        self.assertEqual(self.w.attributes.subject("therm-01")["trust_score"], 0.85)

    def test_audit_chain_detects_tampering(self) -> None:
        therm = self.w.pep.connect("therm-01", "10.20.1.11")
        for _ in range(5):
            self.w.pep.publish(therm, "fleet/site-a/therm-01/telemetry", {"value": 20})
        self.assertIsNone(self.w.audit.verify())
        body, h = self.w.audit._entries[2]
        self.w.audit._entries[2] = (body.replace("permit", "deny"), h)
        self.assertEqual(self.w.audit.verify(), 2)


if __name__ == "__main__":
    unittest.main()
