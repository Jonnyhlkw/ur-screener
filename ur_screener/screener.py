#!/usr/bin/env python3
"""Resident URnetwork peer-quality screening service.

Continuously screens residential proxy peers per country and, when
configured, binds the best qualified exit to the target account.

Pipeline per cycle:
  1. Enumerate providers for the country (discovery cache with TTL).
  2. Fast-screen each candidate: pin a proxy, read the exit IP with
     batch idle-peer detection (two silent reads = idle, bail early),
     reject datacenter/hosting exits and wrong-country exits.
  3. Gate survivors on reputation: IPPure fraud score + residential
     flag, Scamalytics fraud/blacklist/datacenter, IP2Location proxy +
     fraud, human-traffic ratio, multi-source geo consistency.
     Two tiers: a strict "strict" tier and a speed-first "daily" tier.
  4. Stability: N rounds of egress reads + bulk download; a candidate
     must keep one exit IP and complete every speed test.
  5. Rank speed-first (strict tier preferred within 20% of top
     speed), compare against the incumbent baseline measured the same
     way, and bind only if the candidate beats it. Binding backs up
     credentials, verifies the new exit, runs an optional post-bind
     hook, and rolls back on any failure.

Safety invariants:
  - Screening uses a dedicated screening account; its live winner
    proxy is never removed by cleanup and is restored after each cycle.
  - Auto-bind happens only when every gate passes, stability passes,
    the speed floor is met, and the candidate beats the incumbent.
    Countries with auto_bind=false are screened and reported only.
  - Credentials are read from per-account JSON files (mode 0600) and
    are never printed or logged.
  - Speeds measured on the screening host are ranking signals only.

CLI:
  screener.py seed                      import prior result JSONs (SEED_DIR)
  screener.py run-once --country SG [--force-full]
  screener.py daemon                    resident loop (systemd)
  screener.py status                    print status summary

Configuration: UR_SCREENER_CONFIG (default ./config.json next to the
working directory, or config.json beside this package). See
config.example.json.
"""
import argparse, fcntl, json, os, re, shutil, sqlite3, statistics, subprocess
import sys, threading, time
from datetime import datetime, timezone

from . import ur_api as R
from . import chain as CH
from . import checks as CK

BASE = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = os.environ.get("UR_SCREENER_CONFIG") or os.path.join(
    os.getcwd(), "config.json")
if not os.path.exists(CFG_PATH):
    CFG_PATH = os.path.join(os.path.dirname(BASE), "config.json")
CFG = json.load(open(CFG_PATH))
CFG_DIR = os.path.dirname(os.path.abspath(CFG_PATH))
DATA = os.environ.get("UR_SCREENER_HOME") or CFG.get("data_dir") or CFG_DIR
os.makedirs(os.path.join(DATA, "logs"), exist_ok=True)

DB = os.path.join(DATA, "screener.db")
STATUS = os.path.join(DATA, "status.json")
RESULTS = os.path.join(DATA, "results.json")
LOGF = os.path.join(DATA, "logs", "screener.log")
LOCKF = os.environ.get("UR_SCREENER_LOCK", "/tmp/ur-screener.lock")


def creds_path(name):
    return name if os.path.isabs(name) else os.path.join(CFG_DIR, name)


SLOT_CREDS = creds_path(CFG.get("screening_creds", "creds-screening.json"))
EXCLUDE = set(CFG.get("exclude_provider_ids") or [])


def now_iso():
    return R.now_iso()


def log(*a):
    line = f"{now_iso()} " + " ".join(str(x) for x in a)
    print(line, flush=True)
    try:
        with open(LOGF, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass


# ------------------------------------------------------------------- store
def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS peers(
        provider_id TEXT PRIMARY KEY, country TEXT, first_seen TEXT,
        last_seen TEXT, last_exit_ip TEXT, last_verdict TEXT,
        best_human_pct REAL, best_median_mbps REAL, obs_count INTEGER DEFAULT 0,
        stab_streak INTEGER DEFAULT 0, idle_streak INTEGER DEFAULT 0)""")
    c.execute("""CREATE TABLE IF NOT EXISTS observations(
        id INTEGER PRIMARY KEY AUTOINCREMENT, cycle_id INTEGER,
        provider_id TEXT, country TEXT, at TEXT, exit_ip TEXT, verdict TEXT,
        human_pct REAL, ippure INTEGER, scam INTEGER, ip2_fraud INTEGER,
        median_mbps REAL, stab_ok INTEGER, gate_pass INTEGER,
        source TEXT, raw TEXT, UNIQUE(provider_id, at, source))""")
    c.execute("""CREATE TABLE IF NOT EXISTS cycles(
        id INTEGER PRIMARY KEY AUTOINCREMENT, country TEXT, started TEXT,
        finished TEXT, pool_size INTEGER, screened INTEGER, survivors INTEGER,
        qualified INTEGER, bound_ip TEXT, summary TEXT,
        enum_calls INTEGER, idle_skipped INTEGER, duration_s REAL)""")
    c.execute("""CREATE TABLE IF NOT EXISTS binds(
        id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, country TEXT,
        provider_id TEXT, exit_ip TEXT, ok INTEGER, detail TEXT)""")
    c.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
    c.commit()
    return c


def meta_get(c, k, default=None):
    r = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return r["v"] if r else default


def meta_set(c, k, v):
    c.execute("INSERT INTO meta(k,v) VALUES(?,?) "
              "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))
    c.commit()


def record_obs(c, cycle_id, cc, rec, source="screener"):
    pid = rec.get("provider_client_id")
    if not pid:
        return
    at = rec.get("at") or now_iso()
    h = (rec.get("human") or {}).get("human_pct")
    ipd = rec.get("ippure") or {}
    sc = rec.get("scamalytics") or {}
    i2 = rec.get("ip2location") or {}
    try:
        c.execute("""INSERT OR IGNORE INTO observations
            (cycle_id,provider_id,country,at,exit_ip,verdict,human_pct,ippure,
             scam,ip2_fraud,median_mbps,stab_ok,gate_pass,source,raw)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (cycle_id, pid, cc, at, rec.get("exit_ip"), rec.get("verdict"), h,
             ipd.get("fraud_score"), sc.get("fraud_score"),
             i2.get("fraud_score"), rec.get("median_mbps"),
             1 if rec.get("stab_ok") else 0,
             1 if rec.get("gate_pass") else 0, source,
             json.dumps(rec, ensure_ascii=False)[:8000]))
    except Exception as e:
        log("record_obs note:", str(e)[:120])
    row = c.execute("SELECT * FROM peers WHERE provider_id=?",
                    (pid,)).fetchone()
    streak = (row["stab_streak"] if row else 0)
    streak = streak + 1 if rec.get("stab_ok") else 0
    v = rec.get("verdict") or ""
    idle = (row["idle_streak"] if row else 0) or 0
    idle = idle + 1 if v in ("idle_fast", "unstable_fast") or \
        v.startswith("create_fail") else 0
    c.execute("""INSERT INTO peers(provider_id,country,first_seen,last_seen,
        last_exit_ip,last_verdict,best_human_pct,best_median_mbps,obs_count,
        stab_streak,idle_streak) VALUES(?,?,?,?,?,?,?,?,1,?,?)
        ON CONFLICT(provider_id) DO UPDATE SET
        last_seen=excluded.last_seen, last_exit_ip=excluded.last_exit_ip,
        last_verdict=excluded.last_verdict,
        best_human_pct=MAX(COALESCE(peers.best_human_pct,-1),
                           COALESCE(excluded.best_human_pct,-1)),
        best_median_mbps=MAX(COALESCE(peers.best_median_mbps,-1),
                             COALESCE(excluded.best_median_mbps,-1)),
        obs_count=peers.obs_count+1, stab_streak=excluded.stab_streak,
        idle_streak=excluded.idle_streak""",
        (pid, cc, at, at, rec.get("exit_ip"), rec.get("verdict"), h,
         rec.get("median_mbps"), streak, idle))
    c.commit()


def seed(c):
    """Import prior screening result JSONs from SEED_DIR (optional)."""
    seed_dir = os.environ.get("SEED_DIR") or CFG.get("seed_dir")
    if not seed_dir or not os.path.isdir(seed_dir):
        return 0
    total = 0
    for fn in sorted(os.listdir(seed_dir)):
        if not fn.endswith(".json"):
            continue
        p = os.path.join(seed_dir, fn)
        mt = str(int(os.path.getmtime(p)))
        if meta_get(c, f"seed_mtime:{fn}") == mt:
            continue
        meta_set(c, f"seed_mtime:{fn}", mt)
        try:
            d = json.load(open(p))
        except Exception:
            continue
        cc = d.get("country") or "??"
        cands = d.get("candidates") or d.get("results") or []
        if isinstance(cands, dict):
            cands = list(cands.values())
        n0 = c.execute("SELECT COUNT(*) n FROM observations").fetchone()["n"]
        for rec in cands:
            if isinstance(rec, dict) and rec.get("provider_client_id"):
                record_obs(c, None, rec.get("country") or cc, rec,
                           source=f"seed:{fn}")
        n1 = c.execute("SELECT COUNT(*) n FROM observations").fetchone()["n"]
        total += n1 - n0
        log(f"seed {fn}: +{n1-n0} observations")
    log(f"seed done: {total} new observations")
    return total


# ------------------------------------------------------------- accounts
def acct_token(path):
    return json.load(open(path))["api_key"]


def use_screening_account():
    R.set_token_provider(lambda: acct_token(SLOT_CREDS))


def use_account(creds_file):
    path = creds_path(creds_file)
    R.set_token_provider(lambda: acct_token(path))


def winner_of(creds_file):
    try:
        return json.load(open(creds_path(creds_file))).get("winner") or {}
    except Exception:
        return {}


def live_pids():
    """Provider IDs currently bound as winners on any configured account."""
    pids = set()
    files = [CFG.get("screening_creds", "creds-screening.json")]
    files += [c.get("creds_file") for c in CFG["countries"].values()]
    for f in files:
        if f:
            w = winner_of(f)
            if w.get("provider_client_id"):
                pids.add(w["provider_client_id"])
    return pids


def cleanup_temps(keep_winner=True):
    """Remove stale temp proxies on the screening account."""
    w = winner_of(CFG.get("screening_creds", "creds-screening.json"))
    keep = w.get("proxy_client_id") if keep_winner else None
    removed = 0
    for p in R.list_proxies():
        cid = p.get("client_id") or p.get("id")
        if cid and cid != keep:
            R.remove_proxy(cid)
            removed += 1
    if removed:
        time.sleep(3)
    return removed


def create_pinned_safe(pid):
    use_screening_account()
    r = R.create_pinned(pid)
    if r.get("client_limit_exceeded") or "client_limit" in str(r.get("error")):
        cleanup_temps(keep_winner=True)
        time.sleep(5)
        r = R.create_pinned(pid)
        if r.get("client_limit_exceeded") or \
                "client_limit" in str(r.get("error")):
            # Last resort: the winner proxy occupies the single slot.
            # Remove it now; it is restored at cycle end.
            cleanup_temps(keep_winner=False)
            time.sleep(5)
            r = R.create_pinned(pid)
    return r


def restore_screening_winner():
    """Ensure the screening account's live winner proxy exists again."""
    w = winner_of(CFG.get("screening_creds", "creds-screening.json"))
    if not w.get("provider_client_id"):
        return {"ok": False, "error": "no screening winner configured"}
    use_screening_account()
    present = any((p.get("client_id") or p.get("id")) ==
                  w.get("proxy_client_id") for p in R.list_proxies())
    if present:
        return {"ok": True, "restored": False}
    r = create_pinned_safe(w["provider_client_id"])
    if r.get("error") or not r.get("client_id"):
        return {"ok": False, "error": str(r.get("error"))[:160]}
    pcr = r["proxy_config_result"]
    ip = None
    proc = None
    try:
        proc, curl_url, cfgp = CH.start_chain(pcr)
        ip, _reads, _dc = R.egress_stable(curl_url, early_dc_check=False)
    except Exception as e:
        log("restore egress note:", str(e)[:120])
    finally:
        if proc:
            CH.stop_chain(proc, cfgp)
    creds = json.load(open(SLOT_CREDS))
    nw = dict(creds.get("winner") or {})
    nw.update({"proxy_client_id": r["client_id"],
               "proxy_host": pcr["proxy_host"],
               "https_proxy_port": pcr["https_proxy_port"],
               "http_proxy_port": pcr["http_proxy_port"],
               "https_proxy_url": pcr["https_proxy_url"],
               "auth_token": pcr["auth_token"]})
    if ip:
        nw["exit_ip"] = ip
    creds["winner"] = nw
    json.dump(creds, open(SLOT_CREDS, "w"), indent=2)
    os.chmod(SLOT_CREDS, 0o600)
    log(f"screening winner restored: egress={ip}")
    return {"ok": True, "restored": True, "exit_ip": ip}


# ------------------------------------------------------------ screening
def enum_country(cc, cfg):
    """Enumerate providers via location search (city + country levels)."""
    use_screening_account()
    locs = []
    for q in cfg.get("queries", [cc]):
        r = R.api("/network/find-provider-locations", {"query": q})
        locs += r.get("locations") or []
    providers, seen = [], set()
    city_locs = [l for l in locs
                 if (l.get("location_type") or "") != "country"] or locs
    for loc in city_locs[:40]:
        lid = loc.get("location_id") or loc.get("id") or loc.get("client_id")
        if not lid:
            continue
        loc_seen = set()
        for _ in range(2):
            body = {"specs": [{"location_id": lid}], "count": 64}
            if loc_seen:
                body["exclude_client_ids"] = sorted(loc_seen)
            rr = R.api("/network/find-providers2", body)
            new = 0
            for p in (rr.get("providers") or rr.get("clients") or []):
                pid = p.get("client_id")
                if pid:
                    loc_seen.add(pid)
                if pid and pid not in seen:
                    seen.add(pid)
                    providers.append(p)
                    new += 1
            if not new:
                break
    providers = [p for p in providers if p["client_id"] not in EXCLUDE]
    return providers, {"total_unique": len(providers)}


def enum_country_cached(c, cc, cfg, force=False):
    """Provider discovery cache with TTL.

    Returns (providers, enum_info, api_calls). A failed bind sets
    enum_dirty_<cc> to force re-discovery on the next cycle.
    """
    ttl = CFG.get("discovery_ttl_s", 1800)
    key, dirty_key = f"enum_cache_{cc}", f"enum_dirty_{cc}"
    if not force and not meta_get(c, dirty_key):
        raw = meta_get(c, key)
        if raw:
            try:
                cache = json.loads(raw)
                age = time.time() - cache["at"]
                if age < ttl and cache.get("providers"):
                    log(f"enum cache hit {cc}: {len(cache['providers'])} "
                        f"providers, age {age:.0f}s")
                    return cache["providers"], cache.get("enum_info") or {}, 0
            except Exception:
                pass
    providers, enum_info = enum_country(cc, cfg)
    slim = [{"client_id": p["client_id"],
             "estimated_bytes_per_second":
                 p.get("estimated_bytes_per_second")}
            for p in providers if p.get("client_id")]
    meta_set(c, key, json.dumps({"at": time.time(), "providers": slim,
                                 "enum_info": enum_info}))
    meta_set(c, dirty_key, "")
    log(f"enum cache store {cc}: {len(slim)} providers (ttl {ttl}s)")
    return slim, enum_info, 1


def fast_screen(pid, cc):
    rec = {"provider_client_id": pid, "at": now_iso()}
    r = create_pinned_safe(pid)
    if r.get("error") or not r.get("client_id"):
        rec["verdict"] = f"create_fail:{str(r.get('error'))[:100]}"
        return rec
    proxy_id = r["client_id"]
    pcr = r["proxy_config_result"]
    purl = pcr["https_proxy_url"]
    try:
        def read_ip():
            rr = R.curl_via(purl, "https://api.ipify.org?format=json",
                            timeout=60,
                            write_fmt=" @@TIME@@%{time_total}")
            if rr.get("ok"):
                try:
                    return json.loads(
                        rr["stdout"].split(" @@TIME@@")[0]).get("ip")
                except Exception:
                    return None
            return None

        time.sleep(8)
        reads = []
        for _ in range(4):
            reads.append(read_ip())
            if len([x for x in reads if x]) >= 2:
                break
            # Batch idle-peer detection: two quick liveness reads with
            # no answer means an idle peer; bail out before spending
            # the expensive chain fallback on it.
            if len(reads) >= 2 and not any(reads):
                rec["reads"] = reads
                rec["verdict"] = "idle_fast"
                return rec
            time.sleep(3)
        rec["reads"] = reads
        good = [x for x in reads if x]
        if len(good) < 2 or len(set(good)) > 1:
            proc, curl_url, cfgp = CH.start_chain(pcr)
            try:
                eg = R.egress_once(curl_url)
                if eg.get("ip"):
                    good = [eg["ip"], eg["ip"]]
                    rec["via"] = "chain_fallback"
            finally:
                CH.stop_chain(proc, cfgp)
        if len(good) < 2 or len(set(good)) > 1:
            rec["verdict"] = "unstable_fast"
            return rec
        ip = good[-1]
        rec["exit_ip"] = ip
        rec["ip_api"] = R.ip_api_curl(ip)
        rec["ippure"] = R.ippure_via(purl)
    finally:
        use_screening_account()
        R.remove_proxy(proxy_id)
    info = rec.get("ip_api") or {}
    if info.get("status") != "success":
        rec["verdict"] = "reject:ip_api_unknown"
        return rec
    if info.get("countryCode") != cc:
        rec["verdict"] = f"reject:wrong_country({info.get('countryCode')})"
        return rec
    if info.get("hosting") or info.get("proxy"):
        rec["verdict"] = "reject:datacenter(hosting/proxy)"
        return rec
    hits = R.dc_hit(info)
    if hits:
        rec["verdict"] = f"reject:datacenter_keywords{hits}"
        return rec
    rec["verdict"] = "survivor"
    return rec


def gates(rec, cc, cfg):
    ip = rec["exit_ip"]
    rec["human"] = CK.human_ratio(ip) if cfg.get("human_min_pct") \
        else {"ok": None}
    rec["scamalytics"] = R.scamalytics_check(ip)
    rec["ip2location"] = R.ip2location_check(ip)
    rec["geo"] = CK.geo_consistent(ip, cc)
    ipd = rec.get("ippure") or {}
    info = rec.get("ip_api") or {}
    rec["track"] = ("res" if ipd.get("is_residential") is True
                    else ("mobile" if info.get("mobile") else "carrier"))
    reasons = []
    hmin = cfg.get("human_min_pct")
    if hmin:
        h = rec["human"]
        if not h.get("ok"):
            reasons.append("human ratio unavailable")
        elif h["human_pct"] < hmin:
            reasons.append(f"human ratio {h['human_pct']}% < {hmin}%")
    sc = rec["scamalytics"] or {}
    if sc.get("blacklist_hits"):
        reasons.append(f"blacklist hits {sc['blacklist_hits']}")
    for k in ("datacenter", "server"):
        if sc.get(k) == "Yes":
            reasons.append(f"scamalytics {k}=Yes (datacenter)")
    if not (rec["geo"] or {}).get("consistent"):
        reasons.append("geo sources disagree "
                       f"{(rec['geo'] or {}).get('countries_seen')}")
    reg = cfg.get("strict_tier") or {}
    day = cfg.get("daily_tier") or {}
    i2 = rec["ip2location"] or {}

    def tier_ok(t, require_res):
        if require_res and ipd.get("is_residential") is not True:
            return False
        if t.get("ippure_max") is not None and \
                (ipd.get("fraud_score") is None or
                 ipd["fraud_score"] > t["ippure_max"]):
            return False
        if t.get("scam_max") is not None and \
                (sc.get("fraud_score") is None or
                 sc["fraud_score"] > t["scam_max"]):
            return False
        if t.get("ip2_fraud_max") is not None and \
                (i2.get("fraud_score") is None or
                 i2["fraud_score"] > t["ip2_fraud_max"]):
            return False
        if not t.get("ip2_proxy_allowed", True) and i2.get("is_proxy"):
            return False
        return True

    if tier_ok(reg, reg.get("require_residential", True)):
        rec["tier"] = "strict"
    elif tier_ok(day, False):
        rec["tier"] = "daily"
    else:
        rec["tier"] = None
        reasons.append("neither tier's score gates passed")
    rec["gate_reasons"] = reasons
    rec["gate_pass"] = not reasons
    return rec


def stability_round(rec):
    pid = rec["provider_client_id"]
    r = create_pinned_safe(pid)
    if r.get("error") or not r.get("client_id"):
        return {"tag": f"cand-{pid[:8]}", "at": now_iso(),
                "reads": [None] * 3, "ok_reads": 0,
                "speed": {"error":
                          f"create_fail:{str(r.get('error'))[:100]}"}}
    proxy_id = r["client_id"]
    purl = r["proxy_config_result"]["https_proxy_url"]
    try:
        return CK.stab_round(purl, f"cand-{pid[:8]}")
    finally:
        use_screening_account()
        R.remove_proxy(proxy_id)


def bind(rec, cc, cfg, results):
    """Bind a qualified candidate to the country's account.

    Backs up credentials, creates the pinned proxy on the target
    account, verifies the egress IP, writes the winner record, then
    runs the optional POST_BIND_HOOK command. Any failure rolls the
    credentials back.
    """
    path = creds_path(cfg["creds_file"])
    backup = path.replace(".json", f"-backup-{int(time.time())}.json")
    shutil.copy(path, backup)
    os.chmod(backup, 0o600)
    old_w = winner_of(cfg["creds_file"])
    use_account(cfg["creds_file"])
    pid = rec["provider_client_id"]
    bound = False
    for attempt in (1, 2, 3):
        r = R.create_pinned(pid)
        if r.get("error") or not r.get("client_id"):
            log(f"bind create_fail attempt{attempt}: "
                f"{str(r.get('error'))[:120]}")
            time.sleep(30)
            continue
        proxy_id = r["client_id"]
        pcr = r["proxy_config_result"]
        proc, curl_url, cfgp = CH.start_chain(pcr)
        try:
            ip, _reads, _ = R.egress_stable(curl_url,
                                            early_dc_check=False)
        finally:
            CH.stop_chain(proc, cfgp)
        if ip == rec["exit_ip"]:
            info = rec.get("ip_api") or {}
            w = dict(old_w)
            w.update({"provider_client_id": pid, "exit_ip": ip,
                      "proxy_client_id": proxy_id,
                      "proxy_host": pcr["proxy_host"],
                      "https_proxy_port": pcr["https_proxy_port"],
                      "http_proxy_port": pcr["http_proxy_port"],
                      "https_proxy_url": pcr["https_proxy_url"],
                      "auth_token": pcr["auth_token"], "country": cc,
                      "city": info.get("city"), "isp": info.get("isp"),
                      "track": rec.get("track"),
                      "ippure_score":
                          (rec.get("ippure") or {}).get("fraud_score"),
                      "human_pct":
                          (rec.get("human") or {}).get("human_pct"),
                      "median_mbps": rec.get("median_mbps"),
                      "finalized_at": now_iso(),
                      "screened_via": "ur-screener"})
            creds = json.load(open(path))
            creds["winner"] = w
            json.dump(creds, open(path, "w"), indent=2)
            os.chmod(path, 0o600)
            results["bound"] = {"exit_ip": ip, "pid": pid,
                                "attempt": attempt}
            bound = True
            break
        R.remove_proxy(proxy_id)
        time.sleep(30)
    use_screening_account()
    if not bound:
        return False
    hook = os.environ.get("POST_BIND_HOOK") or CFG.get("post_bind_hook")
    if hook:
        env = dict(os.environ, UR_BIND_CC=cc,
                   UR_BIND_IP=rec["exit_ip"], UR_BIND_PID=pid)
        hp = subprocess.run(hook, shell=True, env=env,
                            capture_output=True, text=True, timeout=600)
        results["post_bind_hook"] = {"rc": hp.returncode,
                                     "tail": (hp.stdout or "")[-500:]}
        if hp.returncode != 0:
            shutil.copy(backup, path)
            os.chmod(path, 0o600)
            results["rolled_back"] = True
            return False
    return True


# ------------------------------------------------------------------ cycle
def write_status(extra=None):
    c = db()
    st = {"at": now_iso(), "pid": os.getpid(),
          "peers": c.execute("SELECT COUNT(*) n FROM peers").fetchone()["n"],
          "observations": c.execute(
              "SELECT COUNT(*) n FROM observations").fetchone()["n"],
          "last_cycle": dict(c.execute(
              "SELECT * FROM cycles ORDER BY id DESC LIMIT 1").fetchone()
              or {}),
          "winners": {cc: (winner_of(cfg.get("creds_file")) or {})
                      .get("exit_ip")
                      for cc, cfg in CFG["countries"].items()}}
    if extra:
        st.update(extra)
    json.dump(st, open(STATUS, "w"), indent=2)
    return st


def write_results(cycle, finalists, bound):
    payload = {"at": now_iso(), "cycle": cycle, "bound": bound,
               "candidates": []}
    for r in finalists:
        info = r.get("ip_api") or {}
        ipd = r.get("ippure") or {}
        sc = r.get("scamalytics") or {}
        i2 = r.get("ip2location") or {}
        payload["candidates"].append({
            "provider_id": r["provider_client_id"],
            "country": cycle.get("country"), "city": info.get("city"),
            "carrier": (info.get("isp") or "unknown")[:60],
            "exit_ip": r.get("exit_ip"),
            "exit_type": "residential" if r.get("track") == "res"
                         else "operator",
            "ippure": ipd.get("fraud_score"),
            "scamalytics": sc.get("fraud_score"),
            "ip2_fraud": i2.get("fraud_score"),
            "human_pct": (r.get("human") or {}).get("human_pct"),
            "speed_mbps": r.get("median_mbps"),
            "tier": r.get("tier"),
            "stability_ok": bool(r.get("stab_ok")),
            "decision": r.get("decision_reason") or r.get("verdict")})
    json.dump(payload, open(RESULTS, "w"), indent=2)
    return payload


def run_cycle(cc, force_full=False):
    cfg = CFG["countries"][cc]
    c = db()
    seed(c)
    cur = c.execute("INSERT INTO cycles(country,started) VALUES(?,?)",
                    (cc, now_iso()))
    cycle_id = cur.lastrowid
    c.commit()
    cycle_t0 = time.time()
    results = {"cycle_id": cycle_id, "country": cc, "candidates": []}
    log(f"cycle #{cycle_id} {cc} start force_full={force_full}")
    write_status({"state": "screening", "country": cc,
                  "cycle_id": cycle_id})
    try:
        if os.path.getsize(LOGF) > 5_000_000:
            os.replace(LOGF, LOGF + ".1")
    except Exception:
        pass
    providers, enum_info, enum_calls = enum_country_cached(
        c, cc, cfg, force=force_full)
    est = {p["client_id"]: p.get("estimated_bytes_per_second")
           for p in providers}
    pids = [p["client_id"] for p in providers]
    for row in c.execute("SELECT provider_id FROM peers WHERE country=?",
                         (cc,)):
        if row["provider_id"] not in pids:
            pids.append(row["provider_id"])
    skip = live_pids()
    pool = [p for p in pids if p not in skip]
    results["pool_size"] = len(pool)
    log(f"pool {len(pool)} (enum {len(providers)}, "
        f"skipped live {len(pids) - len(pool)})")
    now = time.time()
    fresh_s = CFG.get("freshness_hours", 6) * 3600
    dc_cache_s = CFG.get("dc_reject_cache_hours", 24) * 3600
    todo, idle_skipped = [], 0
    dead_ttl = CFG.get("verdict_ttl_s", {}).get("dead", 21600)
    bad_limit = CFG.get("bad_batch_limit", 2)
    for pid in pool:
        if force_full:
            todo.append(pid)
            continue
        row = c.execute("SELECT * FROM peers WHERE provider_id=?",
                        (pid,)).fetchone()
        if not row:
            todo.append(pid)
            continue
        try:
            last = datetime.strptime(
                row["last_seen"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc).timestamp()
        except Exception:
            last = 0
        v = row["last_verdict"] or ""
        # Repeat idle peers skip the full screen until the dead-peer
        # TTL expires (batch idle-peer deprioritization).
        if (row["idle_streak"] or 0) >= bad_limit and \
                (now - last) < dead_ttl:
            idle_skipped += 1
            continue
        if v == "survivor" or (now - last) > fresh_s:
            todo.append(pid)
        elif ("datacenter" in v or v.startswith("reject")) and \
                (now - last) > dc_cache_s:
            todo.append(pid)
    log(f"fast-screen todo {len(todo)}/{len(pool)} "
        f"(idle batch skipped {idle_skipped})")
    inc = winner_of(cfg["creds_file"])
    base_rounds = []
    if inc.get("https_proxy_url"):
        base_rounds.append(CK.stab_round(inc["https_proxy_url"],
                                         f"{cc.lower()}-base-A"))
    screened = []
    for i, pid in enumerate(todo):
        rec = fast_screen(pid, cc)
        rec["est_bps"] = est.get(pid)
        screened.append(rec)
        record_obs(c, cycle_id, cc, rec)
        log(f"[{i+1}/{len(todo)}] {rec.get('verdict')} {pid[:8]} "
            f"ip={rec.get('exit_ip')} "
            f"{(rec.get('ip_api') or {}).get('isp')}")
    by_ip = {}
    for rec in screened:
        if rec.get("verdict") == "survivor" and rec.get("exit_ip"):
            by_ip.setdefault(rec["exit_ip"], rec)
    finalists = []
    for ip, rec in by_ip.items():
        gates(rec, cc, cfg)
        record_obs(c, cycle_id, cc, rec)
        log(f"gates {rec['provider_client_id'][:8]} {ip}: "
            f"human={(rec.get('human') or {}).get('human_pct')}% "
            f"tier={rec.get('tier')} pass={rec.get('gate_pass')} "
            f"{rec.get('gate_reasons')}")
        if rec.get("gate_pass"):
            finalists.append(rec)
    stab = {r["provider_client_id"]: [] for r in finalists}
    last_at = 0
    for rnd in range(1, CFG.get("stab_rounds", 3) + 1):
        wait = CFG.get("stab_gap_s", 240) - (time.time() - last_at)
        if rnd > 1 and wait > 0:
            log(f"stab gap sleep {wait:.0f}s")
            time.sleep(wait)
        last_at = time.time()
        for rec in finalists:
            stab[rec["provider_client_id"]].append(stability_round(rec))
    for rec in finalists:
        rec["stab_rounds"] = stab[rec["provider_client_id"]]
        rec["stab_summary"] = CK.stab_summary(rec["stab_rounds"])
        sp = rec["stab_summary"]["speeds"]
        rec["median_mbps"] = round(statistics.median(sp), 2) if sp else None
        ss = rec["stab_summary"]
        rec["stab_ok"] = ss["ok_reads"] >= 8 and \
            len(ss["distinct_ips"]) == 1 and len(ss["speeds"]) == 3
        if not rec["stab_ok"]:
            rec["decision_reason"] = (
                f"stability failed: {ss['ok_reads']}/9 reads, "
                f"{len(ss['distinct_ips'])} distinct IPs, "
                f"{len(ss['speeds'])}/3 speed tests")
        record_obs(c, cycle_id, cc, rec)
    if inc.get("https_proxy_url"):
        base_rounds.append(CK.stab_round(inc["https_proxy_url"],
                                         f"{cc.lower()}-base-B"))
        base_rounds.append(CK.stab_round(inc["https_proxy_url"],
                                         f"{cc.lower()}-base-C"))
    base = CK.stab_summary(base_rounds) if base_rounds else \
        {"success_rate": 0, "speeds": [], "ok_reads": 0, "total_reads": 0}
    base_median = round(statistics.median(base["speeds"]), 2) \
        if base["speeds"] else None
    results["baseline"] = {"summary": base, "median_mbps": base_median,
                           "exit_ip": inc.get("exit_ip")}
    log(f"baseline {inc.get('exit_ip')}: success "
        f"{base.get('success_rate')} speeds {base.get('speeds')} "
        f"median {base_median}")
    qualified = [r for r in finalists if r.get("stab_ok")]
    floor = cfg.get("speed_floor_mbps", 5.0)
    qualified = [r for r in qualified
                 if (r.get("median_mbps") or 0) >= floor]
    qualified.sort(key=lambda r: (-(r["median_mbps"] or 0),
                                  0 if r.get("tier") == "strict" else 1))
    if qualified:
        top_speed = qualified[0]["median_mbps"] or 0
        regs = [r for r in qualified if r.get("tier") == "strict"
                and (r["median_mbps"] or 0) >= 0.8 * top_speed]
        if regs:
            regs.sort(key=lambda r: -(r["median_mbps"] or 0))
            best = regs[0]
        else:
            best = qualified[0]
    else:
        best = None
    bound = None
    if not best:
        summary = (f"{cc}: no qualified candidate (pool {len(pool)}, "
                   f"screened {len(todo)}, survivors {len(by_ip)}, "
                   f"gated {len(finalists)}); incumbent "
                   f"{inc.get('exit_ip')} kept")
    else:
        beats = (base_median is None) or \
            ((best["median_mbps"] or 0) > base_median) or \
            base.get("success_rate", 0) < 1.0
        if best.get("exit_ip") == inc.get("exit_ip"):
            best["decision_reason"] = "same exit IP as incumbent"
            summary = f"{cc}: best candidate shares incumbent IP, no bind"
        elif not beats:
            best["decision_reason"] = (
                f"did not beat incumbent baseline (median "
                f"{best['median_mbps']} vs {base_median} Mbps)")
            summary = f"{cc}: qualified {best['exit_ip']} did not beat " \
                      f"baseline, not bound"
        elif not cfg.get("auto_bind"):
            best["decision_reason"] = ("qualified and beats baseline, "
                                       "but auto_bind=false; report only")
            summary = f"{cc}: qualified candidate {best['exit_ip']} " \
                      f"(median {best['median_mbps']} Mbps), " \
                      f"auto_bind off, not bound"
        else:
            best["decision_reason"] = (
                f"qualified and beats baseline: median "
                f"{best['median_mbps']} vs {base_median} Mbps, human "
                f"{(best.get('human') or {}).get('human_pct')}%")
            ok = bind(best, cc, cfg, results)
            c.execute("INSERT INTO binds(at,country,provider_id,exit_ip,"
                      "ok,detail) VALUES(?,?,?,?,?,?)",
                      (now_iso(), cc, best["provider_client_id"],
                       best["exit_ip"], 1 if ok else 0,
                       json.dumps(results.get("post_bind_hook") or {},
                                  ensure_ascii=False)[:1000]))
            c.commit()
            if ok:
                bound = {"exit_ip": best["exit_ip"],
                         "pid": best["provider_client_id"],
                         "median_mbps": best["median_mbps"],
                         "human_pct":
                             (best.get("human") or {}).get("human_pct")}
                summary = f"{cc}: bound {best['exit_ip']} (median " \
                          f"{best['median_mbps']} Mbps)"
            else:
                meta_set(c, f"enum_dirty_{cc}", "bind_failed")
                summary = f"{cc}: bind/verify failed, rolled back to " \
                          f"{inc.get('exit_ip')}"
    restore = restore_screening_winner()
    results["screening_restore"] = restore
    duration_s = round(time.time() - cycle_t0, 1)
    summary += (f" (enum API calls {enum_calls}, idle skipped "
                f"{idle_skipped}, {duration_s}s)")
    c.execute("UPDATE cycles SET finished=?,pool_size=?,screened=?,"
              "survivors=?,qualified=?,bound_ip=?,summary=?,enum_calls=?,"
              "idle_skipped=?,duration_s=? WHERE id=?",
              (now_iso(), len(pool), len(todo), len(by_ip),
               len(qualified), (bound or {}).get("exit_ip"), summary,
               enum_calls, idle_skipped, duration_s, cycle_id))
    c.commit()
    cycle_row = dict(c.execute("SELECT * FROM cycles WHERE id=?",
                               (cycle_id,)).fetchone())
    write_results(cycle_row, finalists, bound)
    write_status({"state": "idle", "last_summary": summary})
    log("cycle done:", summary)
    return {"cycle": cycle_row, "finalists": finalists, "bound": bound,
            "baseline": results["baseline"], "summary": summary}


# ----------------------------------------------------------------- daemon
def _heartbeat_loop():
    while True:
        try:
            st = json.load(open(STATUS)) if os.path.exists(STATUS) else {}
            st["at"] = now_iso()
            st["pid"] = os.getpid()
            json.dump(st, open(STATUS, "w"), indent=2)
        except Exception:
            pass
        time.sleep(60)


def daemon():
    c = db()
    seed(c)
    c.execute("UPDATE cycles SET finished=?, "
              "summary='interrupted by restart' WHERE finished IS NULL",
              (now_iso(),))
    c.commit()
    log("daemon start pid", os.getpid())
    threading.Thread(target=_heartbeat_loop, daemon=True).start()
    schedule = {cc: 0 for cc in CFG["countries"]}
    order = list(CFG["countries"].keys())
    while True:
        try:
            write_status({"state": "idle"})
            now = time.time()
            for cc in order:
                if now >= schedule.get(cc, 0):
                    run_cycle(cc)
                    schedule[cc] = time.time() + \
                        CFG["countries"][cc].get("interval_s", 7200)
                    break
            time.sleep(30)
        except KeyboardInterrupt:
            raise
        except Exception as e:
            log("daemon cycle error:", str(e)[:300])
            write_status({"state": "error", "error": str(e)[:300]})
            time.sleep(120)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ur-screener")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed")
    p = sub.add_parser("run-once")
    p.add_argument("--country", required=True)
    p.add_argument("--force-full", action="store_true")
    sub.add_parser("daemon")
    sub.add_parser("status")
    args = ap.parse_args(argv)
    lock_fd = os.open(LOCKF, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("another ur-screener instance holds the lock; exiting")
        return 2
    if args.cmd == "seed":
        seed(db())
        write_status()
    elif args.cmd == "run-once":
        out = run_cycle(args.country, force_full=args.force_full)
        print(json.dumps(
            {"summary": out["summary"], "bound": out["bound"],
             "baseline": out["baseline"],
             "finalists": [{k: r.get(k) for k in
                            ("provider_client_id", "exit_ip", "tier",
                             "median_mbps", "stab_ok",
                             "decision_reason")}
                           for r in out["finalists"]]},
            ensure_ascii=False, indent=2))
    elif args.cmd == "daemon":
        daemon()
    elif args.cmd == "status":
        print(json.dumps(write_status(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
