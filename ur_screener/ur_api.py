"""URnetwork (BringYour) API client and egress/reputation helpers.

The API token is supplied by the caller through ``set_token_provider`` so
this module never knows where credentials live. API calls go through curl
with a 0600 temp config file, so the bearer token never appears in argv.
Set ``UR_API_PROXY`` (e.g. ``socks5h://127.0.0.1:9050``) to route API
traffic through a proxy.
"""
import json, os, re, subprocess, tempfile, time
from datetime import datetime, timezone

API_BASE = os.environ.get("UR_API_BASE", "https://api.bringyour.com")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")

_token_provider = None


def set_token_provider(fn):
    """fn() -> bearer token string for the currently active account."""
    global _token_provider
    _token_provider = fn


def _token():
    if _token_provider is None:
        raise RuntimeError("token provider not set; call set_token_provider()")
    return _token_provider()


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(*a):
    print(now_iso(), *a, flush=True)


def _curl_api_once(path, body, method):
    tok = _token()
    body_path = None
    cfg_fd, cfg_path = tempfile.mkstemp(prefix="urapi-", dir="/tmp")
    try:
        lines = [f'url = "{API_BASE}{path}"',
                 f'request = "{method}"',
                 'header = "Content-Type: application/json"',
                 f'header = "Authorization: Bearer {tok}"',
                 'silent', 'max-time = 60']
        proxy = os.environ.get("UR_API_PROXY")
        if proxy:
            lines.append(f'proxy = "{proxy}"')
        if body is not None:
            bfd, body_path = tempfile.mkstemp(prefix="urbody-", dir="/tmp")
            os.write(bfd, json.dumps(body).encode())
            os.close(bfd)
            os.chmod(body_path, 0o600)
            lines.append(f'data-binary = "@{body_path}"')
        os.write(cfg_fd, ("\n".join(lines) + "\n").encode())
        os.close(cfg_fd)
        os.chmod(cfg_path, 0o600)
        out = subprocess.run(["curl", "-K", cfg_path], capture_output=True,
                             text=True, timeout=75)
        if out.returncode != 0:
            return {"error": f"curl_rc_{out.returncode}"}
        try:
            return json.loads(out.stdout)
        except Exception:
            return {"error": "api_parse_fail", "head": out.stdout[:120]}
    finally:
        for p in (cfg_path, body_path):
            if p:
                try:
                    os.remove(p)
                except Exception:
                    pass


def api(path, body=None, method="POST"):
    """API call with bounded retries on transport errors."""
    last = None
    for attempt in range(4):
        r = _curl_api_once(path, body, method)
        err = r.get("error") if isinstance(r, dict) else None
        if not (isinstance(err, str) and err.startswith("curl_rc")):
            return r
        last = r
        log("api retry", attempt + 1, path, r.get("error"))
        time.sleep(5 * (attempt + 1))
    return last or {"error": "api_failed"}


def list_proxies():
    r = api("/network/proxies", None, method="GET")
    return r.get("clients") or r.get("proxies") or []


_last_create = 0.0


def create_pinned(provider_id):
    """Create a proxy pinned to one provider. Creates are spaced >=13s
    apart to stay well inside API rate limits."""
    global _last_create
    wait = 13 - (time.time() - _last_create)
    if wait > 0:
        time.sleep(wait)
    _last_create = time.time()
    body = {"proxy_config": {"initial_device_state": {"location": {
        "connect_location_id": {"client_id": provider_id}}}}}
    return api("/network/auth-client", body)


def remove_proxy(proxy_id):
    r = api("/network/remove-client", {"client_id": proxy_id})
    time.sleep(2)
    return r


# ------------------------------------------------------------------ egress
def curl_via(proxy_url, url, timeout=30, write_fmt=None, extra=None,
             verbose=False):
    cmd = ["curl", "-s", "-m", str(timeout), "-x", proxy_url]
    if verbose:
        cmd.insert(2, "-v")
    if extra:
        cmd += extra
    if write_fmt:
        cmd += ["-w", write_fmt]
    cmd += [url]
    t0 = time.time()
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout + 15)
        dt = round(time.time() - t0, 2)
        if out.returncode == 28:
            return {"ok": False, "error": "timeout", "wall_s": dt}
        if out.returncode != 0:
            return {"ok": False, "error": f"curl_rc_{out.returncode}",
                    "wall_s": dt}
        return {"ok": True, "stdout": out.stdout, "wall_s": dt}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "subprocess_timeout",
                "wall_s": round(time.time() - t0, 2)}
    except Exception as e:
        return {"ok": False, "error": str(e)[:150],
                "wall_s": round(time.time() - t0, 2)}


def egress_once(proxy_url):
    r = curl_via(proxy_url, "https://api.ipify.org?format=json", timeout=30,
                 write_fmt="\n@@TIME@@%{time_total}")
    if not r["ok"]:
        return {"ip": None, "error": r["error"], "wall_s": r["wall_s"]}
    body, _, t = r["stdout"].partition("\n@@TIME@@")
    try:
        ip = json.loads(body)["ip"]
    except Exception:
        return {"ip": None, "error": "parse_fail", "wall_s": r["wall_s"]}
    return {"ip": ip, "time_total_s": float(t) if t else r["wall_s"]}


DC_KEYWORDS = ["amazon", "google", "microsoft", "azure", "digitalocean",
               "ovh", "hetzner", "vultr", "linode", "akamai", "cloudflare",
               "oracle", "alibaba", "tencent", "contabo", "leaseweb",
               "choopa", "m247", "datacamp", "packethub", "cogent",
               "gocodeit", "3xk", "hostpapa", "atlas networks",
               "huawei", "bytedance", "byteplus", "volcengine",
               "hostinger", "scaleway", "upcloud", "gcore", "cdn77",
               "fastly", "zenlayer", "cdnetworks", "wangsu",
               "chinanetcenter", "ucloud", "qingcloud", "baidu",
               "kingsoft", "jd cloud", "rackspace", "softlayer",
               "keycdn", "bunnycdn", "stackpath", "limelight",
               "edgecast", "quantil", "section.io", "cachefly",
               "hosting", "datacenter", "data center", "cloud services",
               "vps", "dedicated server"]


def dc_hit(info):
    """Datacenter/hosting keyword hits in an ip-api record (ISP/org/AS)."""
    hay = " ".join(str(info.get(k, "")) for k in ("isp", "org", "as")).lower()
    return [k for k in DC_KEYWORDS if k in hay]


def egress_stable(proxy_url, need=3, max_attempts=6, early_dc_check=True):
    """Read the exit IP until ``need`` consecutive reads agree.

    Transient errors (timeout / TLS reset) are retried with a pause and do
    not count as attempts. With ``early_dc_check``, the first successful
    read is checked against ip-api and a datacenter verdict returns
    ``("__DC__", reads, info)`` immediately.
    """
    reads, retries, attempts = [], 0, 0
    while attempts < max_attempts:
        r = egress_once(proxy_url)
        if (not r["ip"] and r.get("error") in
                ("timeout", "subprocess_timeout", "curl_rc_35")
                and retries < 8):
            retries += 1
            log("    egress retry", retries, r.get("error"))
            time.sleep(40)
            continue
        attempts += 1
        reads.append(r)
        good = [x["ip"] for x in reads if x["ip"]]
        if early_dc_check and len(good) == 1:
            info = ip_api_curl(good[0])
            if info.get("hosting") or info.get("proxy") or dc_hit(info):
                return "__DC__", reads, info
        if len(good) >= need and len(set(good[-need:])) == 1:
            return good[-1], reads, None
        if len(set(good)) > 1:
            return None, reads, None
        time.sleep(2)
    return None, reads, None


def download_test(proxy_url, nbytes=1000000, timeout=90):
    r = curl_via(proxy_url,
                 f"https://speed.cloudflare.com/__down?bytes={nbytes}",
                 timeout=timeout,
                 write_fmt="%{speed_download} %{http_code} %{size_download} %{time_total}",
                 extra=["-o", "/dev/null"])
    if not r["ok"]:
        return {"ok": False, "error": r["error"]}
    p = r["stdout"].strip().split()
    try:
        return {"ok": True, "mbps": round(float(p[0]) * 8 / 1e6, 2),
                "http_code": p[1], "bytes": int(float(p[2])),
                "time_total_s": float(p[3])}
    except Exception:
        return {"ok": False, "error": "parse_fail"}


def latency_test(proxy_url):
    r = curl_via(proxy_url, "https://api.ipify.org?format=json", timeout=30,
                 write_fmt="\n@@TIME@@%{time_total}")
    if r["ok"]:
        _, _, t = r["stdout"].partition("\n@@TIME@@")
        try:
            return round(float(t) * 1000)
        except Exception:
            return None
    return None


# -------------------------------------------------------------- reputation
def ip_api_curl(ip):
    out = subprocess.run(
        ["curl", "-s", "-m", "25", "-A", UA,
         f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,"
         "regionName,city,isp,org,as,proxy,hosting,mobile,query"],
        capture_output=True, text=True, timeout=40)
    try:
        return json.loads(out.stdout)
    except Exception:
        return {"status": "fail", "error": "parse_fail"}


def ippure_via(proxy_url):
    """IPPure self-check through the candidate proxy itself."""
    r = curl_via(proxy_url, "https://my.ippure.com/v1/info", timeout=30)
    if not r["ok"]:
        return {"ok": False, "error": r["error"]}
    try:
        d = json.loads(r["stdout"])
        return {"ok": True, "fraud_score": d.get("fraudScore"),
                "is_residential": d.get("isResidential"),
                "is_broadcast": d.get("isBroadcast"), "ip": d.get("ip")}
    except Exception:
        return {"ok": False, "error": "parse_fail"}


def _fetch_text(url, proxy=None, timeout_ms=240000, wait_selector=None):
    """Fetch a JS-heavy checker page with Scrapling's StealthyFetcher.

    ``proxy`` defaults to the CHECK_PROXY env var (a SOCKS5/HTTP proxy
    used only for checker pages, never for candidate traffic).
    """
    from scrapling.fetchers import StealthyFetcher
    proxy = proxy or os.environ.get("CHECK_PROXY", "socks5h://127.0.0.1:9050")
    kw = dict(proxy=proxy, headless=True, network_idle=True,
              solve_cloudflare=True, timeout=timeout_ms, retries=1)
    if wait_selector:
        kw["wait_selector"] = wait_selector
        kw["wait_selector_state"] = "visible"
    page = StealthyFetcher.fetch(url, **kw)
    text = page.get_all_text(separator=" ") if hasattr(page, "get_all_text") else ""
    if not text:
        text = " ".join(page.css("body *::text").getall())
    return page.status, re.sub(r"\s+", " ", text)


def scamalytics_check(ip):
    try:
        status, text = _fetch_text(f"https://scamalytics.com/ip/{ip}")
        res = {"ok": False, "status": status}
        m = re.search(r"Fraud Score:\s*(\d+)", text)
        if m:
            res["ok"] = True
            res["fraud_score"] = int(m.group(1))
        m = re.search(r"Risk:\s*([A-Za-z]+)", text)
        if m:
            res["risk"] = m.group(1).lower()
        for label, key in [("Residential Proxy", "residential_proxy"),
                           ("Anonymizing VPN", "vpn"),
                           ("Tor Exit Node", "tor"), ("Server", "server"),
                           ("Datacenter", "datacenter"),
                           ("Public Proxy", "public_proxy"),
                           ("Web Proxy", "web_proxy")]:
            m = re.search(re.escape(label) + r"\s+(Yes|No|Unknown)\b",
                          text, re.I)
            if m and key not in res:
                res[key] = m.group(1).capitalize()
        hits = []
        for name in ["Firehol", "IPsum", "Spamhaus", "X4Bnet", "Barracuda",
                     "SORBS"]:
            m = re.search(re.escape(name) + r"(?:\s+\w+){0,3}?\s+(Yes|No)\b",
                          text, re.I)
            if m and m.group(1).lower() == "yes":
                hits.append(name)
        res["blacklist_hits"] = hits
        return res
    except Exception as e:
        return {"ok": False, "error": str(e)[:250]}


def ip2location_check(ip):
    try:
        status, text = _fetch_text(f"https://www.ip2location.com/demo/{ip}",
                                   timeout_ms=90000)
        res = {"ok": False, "status": status}
        m = re.search(r"Anonymous Proxy\s+(Yes|No)", text)
        if m:
            res["ok"] = True
            res["is_proxy"] = (m.group(1) == "Yes")
        m = re.search(r"Proxy Type\s+(\S+)", text)
        if m:
            res["proxy_type"] = m.group(1)
        m = re.search(r"Fraud Score\s+(\d+)", text)
        if m:
            res["fraud_score"] = int(m.group(1))
        m = re.search(r"Provider\s+(\S+)", text)
        if m:
            res["provider"] = m.group(1)
        return res
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}
