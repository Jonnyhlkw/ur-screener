"""Temporary sing-box chain for egress verification.

Some URnetwork edge endpoints are only reachable through a local relay
chain (HTTP inbound -> UR edge over TLS). ``start_chain`` builds a
throwaway sing-box config for one candidate proxy and returns a local
HTTP proxy URL that tests can curl through.

Environment:
  SING_BOX_BIN       path to the sing-box binary (default: from PATH)
  CHAIN_PORT         local inbound port (default 18123)
  CHAIN_DETOUR_SOCKS optional SOCKS5 detour for the edge connection,
                     e.g. "127.0.0.1:9050" for a local Tor client;
                     set to "none" to connect directly (default: none)
"""
import json, os, shutil, socket, subprocess, tempfile, time

CHAIN_PORT = int(os.environ.get("CHAIN_PORT", "18123"))


def _sing_box_bin():
    return os.environ.get("SING_BOX_BIN") or shutil.which("sing-box") or "sing-box"


def _wait_port(port, timeout=12):
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = socket.socket()
        s.settimeout(1)
        try:
            s.connect(("127.0.0.1", port))
            s.close()
            return True
        except Exception:
            time.sleep(0.3)
    return False


def start_chain(pcr):
    """Start a temp sing-box chain for one proxy_config_result.

    Returns (proc, local_proxy_url, cfg_path). Caller must stop_chain().
    """
    host = f"{pcr['auth_token'].lower()}.{pcr['proxy_host']}"
    detour = os.environ.get("CHAIN_DETOUR_SOCKS", "none")
    outbounds = []
    ur_out = {"type": "http", "tag": "ur-out", "server": host,
              "server_port": pcr["https_proxy_port"],
              "tls": {"enabled": True, "server_name": host}}
    if detour and detour != "none":
        dhost, _, dport = detour.partition(":")
        outbounds.append({"type": "socks", "tag": "detour-out",
                          "server": dhost, "server_port": int(dport or 9050),
                          "version": "5"})
        ur_out["detour"] = "detour-out"
    outbounds.append(ur_out)
    cfg = {
        "log": {"level": "warn"},
        "inbounds": [{"type": "http", "tag": "in", "listen": "127.0.0.1",
                      "listen_port": CHAIN_PORT}],
        "outbounds": outbounds,
        "route": {"final": "ur-out"},
    }
    fd, cfg_path = tempfile.mkstemp(prefix="ur-chain-", suffix=".json",
                                    dir="/tmp")
    os.write(fd, json.dumps(cfg).encode())
    os.close(fd)
    os.chmod(cfg_path, 0o600)
    logf = open("/tmp/ur-chain.log", "ab")
    proc = subprocess.Popen([_sing_box_bin(), "run", "-c", cfg_path],
                            stdout=logf, stderr=logf)
    if not _wait_port(CHAIN_PORT):
        try:
            proc.kill()
        except Exception:
            pass
        raise RuntimeError("chain sing-box failed to listen")
    # Warm-up request: the first request through a fresh chain often
    # times out while tunnels establish; its result is discarded.
    try:
        subprocess.run(["curl", "-s", "-m", "45", "-x",
                        f"http://127.0.0.1:{CHAIN_PORT}", "-o", "/dev/null",
                        "https://api.ipify.org?format=json"],
                       capture_output=True, timeout=55)
    except Exception:
        pass
    return proc, f"http://127.0.0.1:{CHAIN_PORT}", cfg_path


def stop_chain(proc, cfg_path):
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        os.remove(cfg_path)
    except Exception:
        pass
