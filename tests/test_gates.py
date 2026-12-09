"""Offline unit tests for gate logic (no network, no credentials).

Run: python3 tests/test_gates.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# screener.py loads config at import time; point it at the example.
os.environ["UR_SCREENER_CONFIG"] = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "config.example.json")

from ur_screener import checks as CK
from ur_screener import screener as S
from ur_screener import ur_api as R


def fake_rec(**over):
    rec = {"provider_client_id": "pid-test", "exit_ip": "203.0.113.7",
           "ip_api": {"status": "success", "countryCode": "SG",
                      "isp": "Example Telecom", "org": "Example Telecom",
                      "as": "AS64500 Example", "hosting": False,
                      "proxy": False, "mobile": False},
           "ippure": {"ok": True, "fraud_score": 3,
                      "is_residential": True, "is_broadcast": False}}
    rec.update(over)
    return rec


def patch_checkers(human=80.0, scam=2, ip2_fraud=10, ip2_proxy=False,
                   blacklist=None, dc="No"):
    CK.human_ratio = lambda ip: {"ok": True, "human_pct": human,
                                 "bot_pct": 100 - human}
    R.scamalytics_check = lambda ip: {
        "ok": True, "fraud_score": scam, "blacklist_hits": blacklist or [],
        "datacenter": dc, "server": "No"}
    R.ip2location_check = lambda ip: {
        "ok": True, "is_proxy": ip2_proxy, "fraud_score": ip2_fraud}
    CK.geo_consistent = lambda ip, cc: {
        "countries_seen": [cc, cc], "consistent": True}


CFG_SG = {"human_min_pct": 50.0,
          "strict_tier": {"ippure_max": 10, "scam_max": 10,
                            "ip2_proxy_allowed": False,
                            "require_residential": True},
          "daily_tier": {"ippure_max": 20, "scam_max": 20,
                         "ip2_fraud_max": 60}}


def test_strict_tier_passes():
    patch_checkers()
    rec = S.gates(fake_rec(), "SG", CFG_SG)
    assert rec["gate_pass"], rec["gate_reasons"]
    assert rec["tier"] == "strict"


def test_daily_tier_when_not_residential():
    patch_checkers()
    rec = fake_rec(ippure={"ok": True, "fraud_score": 15,
                           "is_residential": False})
    rec = S.gates(rec, "SG", CFG_SG)
    assert rec["tier"] == "daily", rec["gate_reasons"]
    assert rec["gate_pass"]


def test_blacklist_vetoes():
    patch_checkers(blacklist=["Spamhaus"])
    rec = S.gates(fake_rec(), "SG", CFG_SG)
    assert not rec["gate_pass"]
    assert any("blacklist" in r for r in rec["gate_reasons"])


def test_human_floor():
    patch_checkers(human=23.0)
    rec = S.gates(fake_rec(), "SG", CFG_SG)
    assert not rec["gate_pass"]
    assert any("human ratio" in r for r in rec["gate_reasons"])


def test_datacenter_veto():
    patch_checkers(dc="Yes")
    rec = S.gates(fake_rec(), "SG", CFG_SG)
    assert not rec["gate_pass"]


def test_dc_keywords():
    assert R.dc_hit({"isp": "Hetzner Online", "org": "", "as": ""})
    assert not R.dc_hit({"isp": "Example Telecom", "org": "", "as": ""})


def test_stab_summary():
    rounds = [{"ok_reads": 3, "reads": ["203.0.113.7"] * 3,
               "speed": {"mbps": 10.0}},
              {"ok_reads": 3, "reads": ["203.0.113.7"] * 3,
               "speed": {"mbps": 12.0}},
              {"ok_reads": 2, "reads": ["203.0.113.7", None, "203.0.113.7"],
               "speed": {"mbps": 11.0}}]
    s = CK.stab_summary(rounds)
    assert s["ok_reads"] == 8 and s["total_reads"] == 9
    assert s["distinct_ips"] == ["203.0.113.7"]
    assert s["min_mbps"] == 10.0 and s["max_mbps"] == 12.0


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for t in tests:
        t()
        print(f"PASS {t.__name__}")
    print(f"{len(tests)} tests passed")
