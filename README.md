# ur-screener

> 原作者：[@Jonnyhlkw](https://x.com/Jonnyhlkw)（X）

A resident screening service that continuously evaluates the quality of
[URnetwork](https://ur.network) (BringYour) residential proxy peers and
keeps the best qualified exit bound to your account.

Residential proxy pools are noisy: many peers are datacenter exits in
disguise, unstable, slow, or flagged by reputation databases.
ur-screener runs the full evaluation loop on a schedule so a small
server can maintain a clean, fast, stable exit per country without
manual babysitting.

## What it does

Per country, per cycle:

1. **Discover** providers through the URnetwork API (with a TTL
   discovery cache, so repeated cycles don't re-enumerate the pool).
2. **Fast-screen** every candidate: pin a proxy to the provider, read
   its exit IP, and reject datacenter/hosting exits and wrong-country
   exits. Idle peers are detected in batch (two silent liveness reads)
   and skipped early instead of burning time on full tests.
3. **Gate** survivors on reputation and purity:
   - IPPure fraud score + residential/broadcast flags (checked through
     the candidate proxy itself)
   - Scamalytics fraud score, blacklist hits, datacenter flags
   - IP2Location anonymous-proxy flag + fraud score
   - Human-vs-bot traffic ratio (optional per-country floor)
   - Geo consistency across ip-api, ipwho.is and ipinfo
   - Two tiers: a strict *strict* tier (low fraud scores, true
     residential) and a speed-first *daily* tier.
4. **Stability-test** finalists over multiple rounds (egress reads +
   bulk download + latency). A candidate must keep one exit IP and
   complete every speed test.
5. **Rank and bind**: speed-first ranking (strict tier preferred
   within 20% of the top speed), compared against the incumbent exit
   measured the same way. Binding backs up credentials, verifies the
   new exit, runs an optional post-bind hook, and rolls back on any
   failure. Countries with `auto_bind: false` are screened and
   reported only.

All observations are kept in SQLite, so verdicts carry history:
repeat idle peers are deprioritized, datacenter rejects are cached,
and stability streaks accumulate across cycles.

## Requirements

- Python 3.10+
- `curl`
- `sing-box` (used for a temporary local relay chain during egress
  verification; set `SING_BOX_BIN` if it is not on PATH)
- A URnetwork account API key per country you screen, plus one
  dedicated *screening* account used to probe candidates
- Optional: [Scrapling](https://github.com/D4Vinci/Scrapling) for the
  JS-heavy reputation pages (Scamalytics, IP2Location, IPPure human
  ratio). Without it those gates report "unavailable".
- Optional: a local Tor client if you want API/checker traffic routed
  through it (`UR_API_PROXY`, `CHECK_PROXY`, `CHAIN_DETOUR_SOCKS`).

## Quick start

```bash
git clone https://github.com/Jonnyhlkw/ur-screener.git
cd ur-screener
cp config.example.json config.json        # edit countries/thresholds
cp creds.example.json creds-screening.json  # add your API key, chmod 600
cp creds.example.json creds-sg.json         # one per country
chmod 600 creds-*.json
python3 -m ur_screener status
python3 -m ur_screener run-once --country SG
python3 -m ur_screener daemon             # resident loop
```

A systemd unit example is in `systemd/ur-screener.service.example`.

## Configuration

`config.json` (see `config.example.json`):

| Key | Meaning |
| --- | --- |
| `screening_creds` | Credentials file for the probing account |
| `countries.<CC>.creds_file` | Credentials file for that country's account |
| `countries.<CC>.auto_bind` | Bind automatically when a candidate wins (default false in the example) |
| `countries.<CC>.queries` | Location search terms for provider discovery |
| `countries.<CC>.human_min_pct` | Minimum human-traffic ratio, or null to skip |
| `countries.<CC>.speed_floor_mbps` | Minimum median speed to qualify |
| `countries.<CC>.strict_tier` / `daily_tier` | Fraud-score ceilings per tier |
| `countries.<CC>.interval_s` | Daemon cycle interval |
| `discovery_ttl_s` | Provider discovery cache TTL |
| `freshness_hours` | Skip re-screening peers seen more recently than this |
| `dc_reject_cache_hours` | How long datacenter rejects stay cached |
| `stab_rounds` / `stab_gap_s` | Stability rounds and the gap between them |
| `bad_batch_limit` | Idle streak at which a peer is batch-skipped |
| `exclude_provider_ids` | Provider IDs never to screen |
| `post_bind_hook` | Shell command run after a successful bind (env: `UR_BIND_CC`, `UR_BIND_IP`, `UR_BIND_PID`); non-zero exit rolls the bind back |

Environment variables: `UR_SCREENER_CONFIG`, `UR_SCREENER_HOME`
(data dir), `UR_API_PROXY`, `CHECK_PROXY`, `CHAIN_DETOUR_SOCKS`,
`SING_BOX_BIN`, `CHAIN_PORT`, `POST_BIND_HOOK`, `SEED_DIR`.

Credentials files are small JSON documents: `{"api_key": "...",
"winner": {...}}`. The `winner` object is written by the screener
when it binds an exit; keep the files at mode 0600 and never commit
them (they are gitignored).

## Outputs

- `status.json` — heartbeat + last cycle summary + current winners
- `results.json` — latest cycle's finalists with scores and decisions
- `screener.db` — SQLite history (peers, observations, cycles, binds)
- `logs/screener.log`

Speeds are measured from the screening host and are ranking signals
only; end-user latency depends on where the client sits.

## Responsible use

This tool evaluates proxy exit quality for your own URnetwork
accounts. It spaces API calls conservatively (proxy creation is
rate-limited in code), probes each candidate briefly, and removes
every temporary proxy it creates. Use it within URnetwork's terms of
service and the terms of the reputation services it queries; you are
responsible for your own compliance. It is not a traffic-generation
or abuse tool.

## License

MIT — see [LICENSE](LICENSE).
