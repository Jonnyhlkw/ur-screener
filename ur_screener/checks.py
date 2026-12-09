"""Quality gates: geo cross-checks, human-traffic ratio, stability rounds."""
import json, os, re, subprocess, time

from . import ur_api as R


def geo_cross(ip):
    """Cross-check the exit IP's country across ip-api / ipwho.is / ipinfo."""
    out = {"ip_api": R.ip_api_curl(ip)}
    for name, url in (("ipwhois", f"https://ipwho.is/{ip}"),
                      ("ipinfo", f"https://ipinfo.io/{ip}/json")):
        try:
            r = subprocess.run(["curl", "-s", "--max-time", "20", url],
                               capture_output=True, text=True, timeout=30)
            out[name] = json.loads(r.stdout) if r.stdout.strip() else {"error": "empty"}
        except Exception as e:
            out[name] = {"error": str(e)[:160]}
    cc = []
    ia = out.get("ip_api") or {}
    if ia.get("status") == "success":
        cc.append(ia.get("countryCode"))
    iw = out.get("ipwhois") or {}
    if iw.get("success"):
        cc.append(iw.get("country_code"))
    ii = out.get("ipinfo") or {}
    if ii.get("country"):
        cc.append(ii.get("country"))
    out["countries_seen"] = cc
    return out


def geo_consistent(ip, cc):
    g = geo_cross(ip)
    seen = g.get("countries_seen") or []
    g["consistent"] = bool(seen) and len(seen) >= 2 and all(x == cc for x in seen)
    return g


def human_ratio(ip):
    """Human-vs-bot traffic ratio for the exit IP (ippure.com).

    The page renders a zh/en mixed label; the regex matches both.
    Checker traffic goes through CHECK_PROXY (see ur_api._fetch_text).
    """
    last = "pattern_not_found"
    for proxy in (os.environ.get("CHECK_PROXY"), "socks5h://127.0.0.1:9050"):
        if not proxy:
            continue
        try:
            _status, text = R._fetch_text(f"https://ippure.com/?ip={ip}",
                                          proxy=proxy, timeout_ms=90000)
            m = re.search(r"(?:人机流量比\s*)?human\s*([\d.]+)%\s*bot\s*([\d.]+)%",
                          text, re.I)
            if m:
                return {"ok": True, "human_pct": float(m.group(1)),
                        "bot_pct": float(m.group(2))}
        except Exception as e:
            last = str(e)[:160]
    return {"ok": False, "error": last}


def stab_round(purl, tag, download_bytes=25000000):
    """One stability round: 3 egress reads + a bulk download + latency."""
    reads = []
    for _ in range(3):
        eg = R.egress_once(purl)
        if not eg.get("ip") and eg.get("error") in ("timeout",
                                                    "subprocess_timeout"):
            time.sleep(60)
            eg = R.egress_once(purl)
        reads.append(eg.get("ip"))
        time.sleep(5)
    ok_reads = sum(1 for x in reads if x)
    dl = R.download_test(purl, nbytes=download_bytes, timeout=240)
    if not dl.get("ok") and dl.get("error") in ("timeout",
                                                "subprocess_timeout"):
        time.sleep(60)
        dl = R.download_test(purl, nbytes=download_bytes, timeout=240)
    r = {"tag": tag, "at": R.now_iso(), "reads": reads,
         "ok_reads": ok_reads, "speed": dl,
         "latency_ms": R.latency_test(purl)}
    R.log(f"stab {tag}: reads={reads} ok={ok_reads}/3 "
          f"speed={dl.get('mbps')} Mbps")
    return r


def stab_summary(rounds):
    total_ok = sum(r["ok_reads"] for r in rounds)
    total = 3 * len(rounds)
    speeds = [r["speed"]["mbps"] for r in rounds
              if (r["speed"] or {}).get("mbps")]
    ips = {x for r in rounds for x in r["reads"] if x}
    return {"ok_reads": total_ok, "total_reads": total,
            "success_rate": round(total_ok / total, 3) if total else 0,
            "speeds": speeds,
            "min_mbps": min(speeds) if speeds else None,
            "max_mbps": max(speeds) if speeds else None,
            "distinct_ips": sorted(ips)}
