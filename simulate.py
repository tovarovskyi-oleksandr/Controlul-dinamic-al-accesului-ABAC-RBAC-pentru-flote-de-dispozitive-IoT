"""End-to-end demo: static scenarios, a live compromise with automatic quarantine, and a PDP benchmark.

    python simulate.py            # all phases
    python simulate.py bench 200000
"""

from __future__ import annotations

import asyncio
import json
import statistics
import sys
from collections import Counter
from datetime import UTC, datetime
from time import perf_counter, perf_counter_ns

from iotac import AccessRequest, PolicySet
from iotac.fleet import POLICY_PATH, Clock, build_world

DAY = datetime(2026, 12, 2, 14, 0, tzinfo=UTC)
NIGHT = datetime(2026, 12, 2, 23, 30, tzinfo=UTC)
DEVICE_IP, MGMT_IP, FOREIGN_IP = "10.20.1.11", "10.10.5.5", "192.168.1.50"


def phase_scenarios() -> bool:
    print("=== Phase 1: decision scenarios ===")
    w = build_world(Clock(DAY))
    pep, ok = w.pep, True

    def check(label: str, sid: str, action: str, topic: str, expect: bool, *, ip: str = DEVICE_IP, mfa: bool = False) -> None:
        nonlocal ok
        session = pep.connect(sid, ip, mfa=mfa)
        d = pep.subscribe(session, topic) if action == "subscribe" else pep.publish(session, topic, {"value": 21.0})
        ok &= d.allowed == expect
        mark = "ok " if d.allowed == expect else "BAD"
        print(f"[{mark}] {d.effect.upper():6} {label:44} {sid:8} {action:9} {topic}")
        if not d.allowed:
            for r in d.reasons:
                print(f"{'':16}- {r}")

    check("healthy sensor, own topic", "therm-01", "publish", "fleet/site-a/therm-01/telemetry", True)
    check("spoofing another device's topic", "therm-01", "publish", "fleet/site-a/therm-02/telemetry", False)
    check("valid credentials from foreign network", "therm-01", "publish", "fleet/site-a/therm-01/telemetry", False, ip=FOREIGN_IP)
    check("outdated firmware -> data plane", "therm-02", "publish", "fleet/site-a/therm-02/telemetry", False)
    check("outdated firmware -> OTA plane still open", "therm-02", "subscribe", "ota/site-a/therm-02/#", True)
    check("unsigned firmware (low trust)", "therm-03", "publish", "fleet/site-a/therm-03/telemetry", False)
    check("actuator inherits sensor permissions", "valve-07", "subscribe", "fleet/site-a/valve-07/cmd/#", True)
    check("gateway reads its site", "gw-a", "subscribe", "fleet/site-a/+/telemetry", True)
    check("gateway reads another site", "gw-a", "subscribe", "fleet/site-b/+/telemetry", False)
    check("gateway wildcard escalation", "gw-a", "subscribe", "fleet/#", False)
    check("operator command without MFA", "alice", "publish", "fleet/site-a/valve-07/cmd/set", False, ip=MGMT_IP)
    check("operator command with MFA", "alice", "publish", "fleet/site-a/valve-07/cmd/set", True, ip=MGMT_IP, mfa=True)
    check("operator command from device VLAN", "alice", "publish", "fleet/site-a/valve-07/cmd/set", False, mfa=True)
    check("firmware command at 14:00", "alice", "publish", "fleet/site-a/valve-07/cmd/firmware", False, ip=MGMT_IP, mfa=True)
    w.clock.t = NIGHT
    check("firmware command at 23:30", "alice", "publish", "fleet/site-a/valve-07/cmd/firmware", True, ip=MGMT_IP, mfa=True)
    check("admin subscribes to all fleet data", "bob", "subscribe", "fleet/#", True, ip=MGMT_IP)
    check("admin subscribes to '#' (incl. $SYS/ota)", "bob", "subscribe", "#", False, ip=MGMT_IP)

    print("\n-- hot policy reload (PAP raises minimum firmware to 2.5.0, no restart) --")
    doc = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    doc["version"] = "2026.12.2"
    for c in doc["constraints"]:
        if c["id"] == "firmware-compliance":
            c["all"][1]["value"] = "2.5.0"
    w.engine.load(PolicySet.from_dict(doc))
    check("therm-01 (2.4.1) after reload", "therm-01", "publish", "fleet/site-a/therm-01/telemetry", False)
    check("valve-07 (2.5.0) after reload", "valve-07", "publish", "fleet/site-a/valve-07/state", True)

    print("\n-- administrative quarantine revokes a live subscription --")
    valve = pep.connect("valve-07", DEVICE_IP)
    pep.subscribe(valve, "fleet/site-a/valve-07/cmd/#")
    w.attributes.update("valve-07", status="quarantined")
    print(f"revoked: {pep.revocations}   remaining subscriptions: {sorted(valve.subscriptions)}")
    ok &= not valve.subscriptions

    print(f"\naudit entries: {len(w.audit)}, chain intact: {w.audit.verify() is None}")
    print(f"phase 1: {'all decisions as expected' if ok else 'UNEXPECTED DECISIONS'}\n")
    return ok


async def phase_compromise(duration_s: float = 1.5) -> None:
    print("=== Phase 2: live compromise of valve-07 -> trust decay -> automatic quarantine ===")
    w = build_world()
    pep = w.pep
    received: list[str] = []
    therm = pep.connect("therm-01", DEVICE_IP)
    valve = pep.connect("valve-07", "10.20.1.17", on_message=lambda t, p: received.append(t))
    pep.subscribe(valve, "fleet/site-a/valve-07/cmd/#")
    alice = pep.connect("alice", MGMT_IP, mfa=True)

    stop = asyncio.Event()
    stats: Counter[tuple[str, str]] = Counter()
    timeline: dict[str, float] = {}
    msgs_after_compromise = 0

    async def healthy() -> None:
        while not stop.is_set():
            d = pep.publish(therm, "fleet/site-a/therm-01/telemetry", {"value": 21.4})
            stats["therm-01", d.effect] += 1
            await asyncio.sleep(0.02)

    async def operator() -> None:
        while not stop.is_set():
            pep.publish(alice, "fleet/site-a/valve-07/cmd/set", {"position": 40})
            await asyncio.sleep(0.05)

    async def valve_device() -> None:
        nonlocal msgs_after_compromise
        for _ in range(10):
            stats["valve-07", pep.publish(valve, "fleet/site-a/valve-07/telemetry", {"value": 35.0}).effect] += 1
            await asyncio.sleep(0.02)
        timeline["compromised"] = perf_counter()
        i = 0
        while not stop.is_set():
            # Spoofed physically impossible readings + lateral movement into a neighbour's command topic.
            d = pep.publish(valve, "fleet/site-a/valve-07/telemetry", {"value": 900.0})
            stats["valve-07", d.effect] += 1
            if "first_deny" not in timeline:
                msgs_after_compromise += 1
                if not d.allowed:
                    timeline["first_deny"] = perf_counter()
                    print(f"first deny after {msgs_after_compromise} malicious messages: {d.reasons[0]}")
            if i % 3 == 0:
                pep.publish(valve, "fleet/site-a/therm-01/cmd/set", {"heater": "on"})
            if "quarantined" not in timeline and w.attributes.subject("valve-07")["status"] == "quarantined":
                timeline["quarantined"] = perf_counter()
            i += 1
            await asyncio.sleep(0.001)

    async def stopper() -> None:
        await asyncio.sleep(duration_s)
        stop.set()

    await asyncio.gather(healthy(), operator(), valve_device(), stopper())

    v = w.attributes.subject("valve-07")
    t0 = timeline["compromised"]
    print(f"valve-07 final: status={v['status']} trust={v['trust_score']} anomaly={v.get('anomaly_score')} "
          f"failed_auth={v.get('failed_auth')}")
    for event in ("first_deny", "quarantined"):
        if event in timeline:
            print(f"  {event:12} {1000 * (timeline[event] - t0):7.2f} ms after compromise")
    print(f"  subscriptions revoked: {pep.revocations}")
    print(f"  commands delivered to valve-07: {len(received)} (stop after revocation)")
    print(f"  therm-01 (healthy) decisions: {dict((str(k[1]), n) for k, n in stats.items() if k[0] == 'therm-01')}")
    print(f"  valve-07 decisions:           {dict((str(k[1]), n) for k, n in stats.items() if k[0] == 'valve-07')}")
    print(f"  SOC alerts raised: {len(pep.alerts)}; first: {pep.alerts[0] if pep.alerts else '-'}")
    print(f"  audit entries: {len(w.audit)}, chain intact: {w.audit.verify() is None}\n")


def phase_benchmark(n: int = 100_000) -> None:
    print(f"=== Phase 3: PDP micro-benchmark ({n:,} decisions, single thread) ===")
    w = build_world(Clock(NIGHT))
    dev = {"source_ip": DEVICE_IP, "time": NIGHT}
    ops = {"source_ip": MGMT_IP, "mfa": True, "time": NIGHT}
    mix = [
        AccessRequest("therm-01", "publish", "fleet/site-a/therm-01/telemetry", dev),   # permit
        AccessRequest("therm-01", "publish", "fleet/site-a/therm-02/telemetry", dev),   # rbac deny
        AccessRequest("therm-02", "publish", "fleet/site-a/therm-02/telemetry", dev),   # abac deny
        AccessRequest("gw-a", "subscribe", "fleet/site-a/+/telemetry", dev),            # permit
        AccessRequest("alice", "publish", "fleet/site-a/valve-07/cmd/firmware", ops),   # permit
    ]
    for r in mix * 200:  # warm-up
        w.engine.decide(r)
    lat = []
    start = perf_counter()
    for i in range(n):
        t = perf_counter_ns()
        w.engine.decide(mix[i % len(mix)])
        lat.append(perf_counter_ns() - t)
    elapsed = perf_counter() - start
    q = statistics.quantiles(lat, n=100)
    print(f"throughput {n / elapsed:,.0f} decisions/s | latency p50 {q[49] / 1000:.1f} us, "
          f"p95 {q[94] / 1000:.1f} us, p99 {q[98] / 1000:.1f} us")


if __name__ == "__main__":
    if sys.argv[1:2] == ["bench"]:
        phase_benchmark(int(sys.argv[2]) if len(sys.argv) > 2 else 100_000)
    else:
        all_ok = phase_scenarios()
        asyncio.run(phase_compromise())
        phase_benchmark()
        sys.exit(0 if all_ok else 1)
