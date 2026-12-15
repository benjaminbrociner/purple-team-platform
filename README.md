# Purple Team Platform

![license: MIT](https://img.shields.io/badge/license-MIT-green) ![python: 3.10+](https://img.shields.io/badge/python-3.10+-blue) ![MITRE ATT&CK: 50 techniques](https://img.shields.io/badge/MITRE%20ATT%26CK-50%20techniques-red)

A single-host purple team lab: simulate an ATT&CK technique on this PC, watch the
sensors (Wazuh, Suricata, Zeek) catch it or not, get AI triage of every alert, and
measure detection gaps. Alerts are correlated into incidents (attack sessions) that you
triage as a whole, and the platform's own simulations are closed by provenance, not by
signature.

![Purple Team Platform architecture](purple-team-architecture.svg)

**In numbers**

| | |
|---|---|
| ATT&CK coverage | 50 techniques across all 15 tactics |
| Detection content | 65 hand-written Wazuh rules (58 detections + 7 tuning), 8 custom Suricata rules, 19 evidence-scoped suppressions |
| Validation | 49/49 techniques detected on this host, mean time to detect **1.1 s** |
| Tests | 325 offline tests on the reference host + 176 rule test cases replayed in live Wazuh |

**Stack:** Python, Wazuh (SIEM), Suricata (IDS), Zeek, auditd, SQLite, WebSockets, local LLM via LM Studio, systemd, Docker.

> ⚠️ This platform runs real attack techniques. Run it only on machines you own or are authorised to test.
> All services listen on `127.0.0.1` only, require a per-install API token, and attack targets are
> limited to lab address space (see [Security model](#security-model)).

## Getting started

**What you need:** one Linux PC you own (built and tested on Ubuntu 26.04) with `sudo` access,
Docker for the Wazuh stack and Python 3.10+. LM Studio is optional: without it everything
works except the AI triage and rule drafting.

```bash
git clone https://github.com/benjaminbrociner/purple-team-platform.git ~/purple-team-platform
cd ~/purple-team-platform
```

The setup guide assumes the repository is at `~/purple-team-platform`. Then follow
[`COMMANDS_TO_START`](COMMANDS_TO_START): Part A is the one-time install (sensors, Wazuh,
Python environment, systemd services), Part B the daily start-up and
health check, Part C a first attack-detect-triage run.

To only run the offline tests, no sensors or Wazuh are needed:

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]" && .venv/bin/python -m pytest -q
```

## Dashboards

| Page | URL |
|---|---|
| SOC dashboard (live alerts + AI triage) | http://127.0.0.1:8080/dashboard.html |
| Incidents (correlated attack sessions) | http://127.0.0.1:8080/incidents.html |
| Investigate (pivot on an entity) | http://127.0.0.1:8080/investigate.html |
| Cases (investigation records) | http://127.0.0.1:8080/cases.html |
| Offensive HUD (kill-chain board, 50 techniques, all 15 tactics) | http://127.0.0.1:8080/offensive.html |
| Operations (multi-step scenarios, blind exercises) | http://127.0.0.1:8080/operations.html |
| Validation HUD (detection gaps + rules) | http://127.0.0.1:8080/validation.html |
| ATT&CK coverage map (whole matrix; downloads your tested coverage as an ATT&CK Navigator layer) | http://127.0.0.1:8080/attack-map.html |
| Wazuh dashboard (SIEM) | https://127.0.0.1 (self-signed cert) |

The first time a page loads it asks for the API token (`cat ~/.config/purple-team-platform/api_token`);
it is kept in that browser's localStorage.

## Services

| Port | Service | Runs as | Code |
|---|---|---|---|
| 8080 | HUD web pages | `purple-hud.service` | `docs/*.html` |
| 8765 | Defensive WebSocket + AI | `purple-defensive.service` | `defensive/` |
| 8081 | Offensive API | `purple-offensive.service` | `offensive/` |
| 8082 | Validation API | `purple-validation.service` | `validation/` |
| 1234 | LM Studio (local LLM) | LM Studio app | external, start it manually |
| 443 / 9200 / 55000 | Wazuh dashboard / indexer / manager API | `wazuh-docker/single-node` | |

Restart after code changes:

```bash
sudo systemctl restart purple-defensive purple-offensive purple-validation
```

Logs go to journald:

```bash
journalctl -u purple-defensive -u purple-offensive -u purple-validation -f
```

The gap analysis also writes its own run log to `data/validation/runner_debug.log`.

First-time host setup and the daily health check (Suricata, Zeek, Wazuh + agent, systemd
units, LM Studio) are in [`COMMANDS_TO_START`](COMMANDS_TO_START).

## Data flow

```
Sensors -> defensive/connectors.py -> suppression list -> SQLite (data/defensive/platform.db)
        -> WebSocket 8765 -> dashboard.html
        -> AI triage via LM Studio (skipped for suppressed alerts and simulations)
        -> defensive/correlation.py groups stored alerts into incidents -> incidents.html
           (via the validation API on 8082; triage writes go back over WebSocket 8765)
```

Sensor inputs:

| Sensor | Source | Notes |
|---|---|---|
| auditd | every program start by your user (key `audit-wazuh-c`) | -> Wazuh agent -> manager |
| Suricata | `/var/log/suricata/eve.json` | alerts + DNS/flow metadata (ET rules + `rules/suricata/local.rules`); watches the real NIC, so network techniques fire against a LAN target, not 127.0.0.1 |
| Zeek | `/opt/zeek/logs/current/{dns,conn}.log` | network metadata panel only |
| Wazuh | read straight from the manager container (`docker exec ... tail -F alerts.json`) | |
| Test feed | `data/wazuh_logs/alerts.json` | append Wazuh-format JSON to inject a test alert |
| Offensive | `data/offensive/execution_log.json` | shown as "Simulation" cards, never as detections; also the provenance record auto-triage uses to prove a detection was ours |

## Detection content

Everything is versioned in this repository.

| Path | What it is |
|---|---|
| `docs/attack_matrix.json` | MITRE ATT&CK Enterprise matrix (from [mitre/cti](https://github.com/mitre/cti)) for the coverage map |
| `offensive/command_generator.py` | the 50-technique catalog (id, command, telemetry, expected detection) |
| `scripts/build_attack_matrix.py` | rebuild `docs/attack_matrix.json` from a fresh MITRE STIX download |
| `rules/wazuh/local_rules.xml` | hand-written Wazuh rules (MITRE-tagged) + Wazuh-side tuning |
| `rules/wazuh/adopted_rules.xml` | AI drafts deployed from the Validation HUD (tested before deploy) |
| `rules/suricata/local.rules` | custom Suricata rules (scan, sweep, traversal, brute force, DNS tunnelling, DNS ANY); deploy with `sudo bash scripts/deploy_suricata_rules.sh` (validates + live reload). They fire when the HUD target is a LAN host (loopback isn't monitored); the T1190 rules need an HTTP service on the target's port 8080 and the sweep rule a CIDR target |
| `rules/suppressions.yml` | platform suppressions (evidence kept, hidden + no AI triage) |
| `scripts/wazuh_rules.py` | `test` replays every technique payload, attack variants and normal commands through Wazuh's own engine (API logtest); `deploy` does XML check -> upload -> test -> restart manager and rolls back if anything fails; `rootcheck` runs a real rootcheck scan |

Command-line helpers:

```bash
.venv/bin/python -m defensive.suppression [--propose]        # impact of the suppression list / suggest new entries
.venv/bin/python -m defensive.correlation                    # incidents in the terminal
.venv/bin/python -m validation.auto_triage [--apply]         # close detections proven to be simulations
.venv/bin/python -m validation.incident_report <technique|alert id>   # SOC write-up (Markdown)
```

## The purple team loop

1. **Offensive HUD:** check the Readiness panel (auditd, telemetry reaching Wazuh, SSH target,
   Wazuh agent, tools), then run a technique. Each run is watched live for up to 2 minutes:
   the card shows which Wazuh/Suricata rule caught it and how many seconds it took.
   "Denied as expected" = a non-root attempt that fails on purpose (still detectable).
2. **SOC dashboard:** alerts are grouped; click one for evidence, AI verdict and triage.
   Set a status (New / Investigating / True positive / False positive / Closed) with notes.
   "Incident report" writes a SOC-style Markdown report from the stored evidence.
3. **Incidents page:** the same alerts grouped by actor + time (a new incident after 10 quiet
   minutes; adjustable), shown as an ATT&CK kill chain. Expand one to triage all of its alerts
   at once. "Auto-close simulations" closes only detections *proven* to be your own runs: the
   offensive engine executed the same technique ≤60 s before, and (on this host) the command
   had no login session. Your own shell/editor activity and anything already triaged stay open.
4. **Validation HUD:** "Run Gap Analysis".
   *DETECTED* = a Wazuh/Suricata alert with the same MITRE ID within 10 minutes of the latest run.
   Every miss is diagnosed by replaying its telemetry through the live Wazuh rules:
   - **Telemetry gap:** a deployed rule would catch it, but the events never arrived. Fix the
     pipeline (Readiness panel); no new rule needed.
   - **Rule gap:** nothing catches it. The local LLM drafts Sigma + Wazuh rules in
     `rules/drafts/`, and each Wazuh draft is replayed in Wazuh: it must fire on the technique,
     catch the attack variants and stay quiet on normal commands.
5. **Deploy to Wazuh** (only enabled for drafts that pass that test): re-tests the draft, gives it
   a free rule id (100300-100499), adds it to `rules/wazuh/adopted_rules.xml`, runs the full rule
   test suite and restarts the manager. Anything failing is rolled back. "Remove" undoes it.
   For drafts that don't pass: copy the good parts into `rules/wazuh/local_rules.xml` by hand,
   add test cases in `validation/wazuh_deploy.py`, then run `.venv/bin/python scripts/wazuh_rules.py deploy`.
6. **Re-run the technique:** the Offensive HUD shows the new rule catching it.

"Clear Data" on the Validation HUD empties the execution log, the gap report and the drafted
rules for a fresh run. The alert database and the run history (the coverage trend) are kept.

### Investigate, cases and operations

- **Investigate** (`investigate.html`): pivot on any entity found in the alerts (user, process,
  command line, file, IP, domain, host, technique). One page shows its timeline, the incidents it
  appears in, the ATT&CK techniques around it and the entities that co-occur with it, each one a
  further pivot. Search is substring-based over the last 7 days (`defensive/entities.py`).
- **Cases** (`cases.html`): escalate one or more incidents into a case (the "Case" button on the
  Incidents page). A case collects the alerts, auto-extracted observables you can flag as IOCs, a
  checklist generated from the ATT&CK tactics involved, a timeline of notes and decisions, and a
  verdict. Closing a case can triage all of its alerts at once; "Report" renders a Markdown case
  report (`defensive/cases.py`).
- **Operations** (`operations.html`): chain catalog techniques into a scenario (recon sweep,
  credential theft and exfiltration, persistence foothold, impair-then-impact, living-off-the-land
  C2, privilege-escalation hunt) and run it in the open, or **blind**: the platform picks the
  scenario, optionally mixes in harmless admin "noise" commands, and hides what ran (validation
  results and simulation attribution are withheld) until you submit the techniques you identified.
  The score shows precision, recall and F1, and for every step whether the sensors caught it and
  whether you found it (`offensive/operations.py`).

### Your decision on every gap

When an attack gets through because no rule matches it, the Validation HUD shows the proposed
rule (tested in Wazuh) and you choose:

| Choice | Effect |
|---|---|
| Add rule to Wazuh | deploy it (only if its test passes; rolled back if anything fails) |
| Keep undetected | accept the risk, with a reason -> `rules/gap_decisions.yml` |
| Regenerate | ask the AI for a different proposal |

Kept-undetected techniques are excluded from coverage % but keep showing their proposed rule
("Decide again" to reconsider). They are the validation **self-check**: each must keep showing as
MISSED. If one is ever DETECTED (self-check BROKEN), a rule started matching it or alerts are
attributed to the wrong technique. Every rule deploy also fails if it would detect one of them.
T1049 (`ss -tan`) is kept undetected by default.

## Attack targets

The "Target" selector in the Offensive HUD decides where an attack runs:

- **localhost (default):** host techniques run on this PC; network techniques hit 127.0.0.1.
- **a VM you add (SSH):** host techniques run *on* the VM over SSH (so the VM's own Wazuh agent
  catches them); network techniques (nmap, SSH brute force) run from this host against the VM's IP.

Add a target with the **+** button (name, IP, SSH user/port, and a key path or password).
"Test" runs `id` over SSH to check reachability and auth. Targets are saved in
`offensive/targets.yaml` (gitignored; `chmod 600` as it may hold a password; prefer a key).
For host techniques to be *detected* on a VM, the VM needs auditd + a Wazuh agent enrolled to
your manager, with the same rules (`rules/wazuh/local_rules.xml`) loaded. Password auth needs
`sshpass` on this host (`sudo apt install sshpass`); key auth needs no extra packages.

Scope limits (`offensive/targets.py`): targets must be in lab address space (RFC 1918, loopback,
link-local, CGNAT 100.64/10, IPv6 ULA); ranges are limited to /24; SSH targets must be a single
host; hostnames must resolve into that space (re-checked on every run); key paths must be inside
the service account's `~/.ssh`.

## Security model

The platform executes attack commands, so its own attack surface matters:

- **Localhost only.** All services bind to 127.0.0.1 (`common/web.py`); the Wazuh ports too, once
  bound as in `COMMANDS_TO_START` step A4.
- **API token.** Every request to the offensive (8081) and validation (8082) APIs needs
  `Authorization: Bearer <token>`, and the triage WebSocket (8765) needs `?token=<token>`.
  The token is generated on first start into `~/.config/purple-team-platform/api_token` (0600,
  outside the repository; override with `PTP_API_TOKEN_FILE`), so other local accounts can reach
  the ports but can't run attacks or read alerts. The HUD asks for it once (`docs/hud.js`).
- **Browser attacks.** CORS only allows the HUD origin, POSTs must be JSON (so a cross-site form
  can't trigger an attack), the Host header must be a localhost name (DNS rebinding), and the
  WebSocket checks the Origin.
- **No third-party scripts.** The pages use a static stylesheet built from their own classes
  (`scripts/build_hud_css.py` -> `docs/hud.css`) instead of a CDN runtime. Alert content is
  attacker-influenced and is always HTML-escaped; the pages use no inline event handlers.
- **Commands.** Only fixed catalog commands run. The only user value substituted into a shell
  command is the target host, which is validated as an IP, CIDR or hostname. SSH passwords
  are passed to `sshpass` through the environment, never on the command line.
- **LLM-drafted rules.** Drafts are parsed and restricted to plain detection rules (level 3-15,
  no `overwrite`, no `noalert`, no options/lists), replayed in Wazuh, and deployed only on your
  click, after the full rule test suite passes; any failure rolls back.

## Noise tuning

The queue started at ~2400 visible alerts, nearly all benign host/editor background.
The workflow that took it to a few hundred real detections without hiding any attack:

1. `python -m defensive.suppression --propose` clusters what's still visible.
2. Find the cause: for auditd alerts, walk the ppid chain in `/var/log/audit/audit.log`
   to the program that launched it.
3. Add an entry scoped to the full exact command line (`aN: '^$'` = "no more arguments")
   with the evidence in `reason`. Never suppress what you can't explain.
4. Run `.venv/bin/python -m pytest tests/test_suppression_safety.py`. It checks every catalog
   command line against every entry: validation ignores suppressed alerts, so an over-broad
   entry would silently lower coverage.

## auditd capture notes

Detection needs auditd to *capture* the execve, then Wazuh to match it. Two host-level gaps the
Validation HUD labelled "telemetry gap, not a rule gap" (both fixed; T1078 and T1570 are now
detected live):

- **setuid binaries (su, sudo):** the offensive engine runs as a systemd service with no login UID,
  and the audit rule for root execs requires `auid>=1000`. Fixed by the path-based rules added to
  `scripts/setup_host_telemetry.sh` (re-run it with sudo).
- **Audit backlog overflow:** heavy bursts can overflow the default backlog (8192); the setup
  script now sets `-b 32768`.

Re-run `sudo bash scripts/setup_host_telemetry.sh`, then re-run the attacks.

**Rule tests vs reality:** real execve events carry PATH records, and some built-in Wazuh rules
key on them (92603 claimed every `scp` as T1021.004 while the PATH-less test events let our
T1570 rule win). The test events now mirror real auditd; if logtest and a live alert ever
disagree on the rule id, make the local rule a child of the built-in that won.

**`audit.exe` vs `audit.command`:** `audit.exe` is what the kernel *ran*, often not the command's name.
Scripts run their interpreter (ufw -> python3, adduser -> perl, which/service -> dash) and
symlinks resolve elsewhere (pkill -> pgrep, iptables -> xtables-nft-multi). To match a tool by
the name it was invoked with, use `audit.command`. `common/wazuh_api.resolve_exec` builds test
events the way the kernel resolves binaries here, and `tests/test_rule_exe_resolution.py`
fails if a rule's exe regex can't match what a named tool really runs.

Heavy concurrent activity can interleave audit records mid-event; the agent then sends the
event in pieces and nothing matches. Don't run setup scripts or upgrades during a catalog run.

## Quick checks

Inject a test alert (should appear on the SOC dashboard within ~2 s):

```bash
echo '{"rule":{"id":"100100","level":10,"description":"Test alert","mitre":{"id":["T1059.004"]}},"agent":{"name":"test"}}' \
  >> data/wazuh_logs/alerts.json
```

Generate a real Wazuh alert (rule 5404, T1548.003) without a real sudo attempt:

```bash
logger -p auth.alert -t sudo "    $USER : 3 incorrect password attempts ; TTY=pts/9 ; PWD=$HOME ; USER=root ; COMMAND=/usr/bin/echo test"
```

| Check | Command |
|---|---|
| Is auditd feeding Wazuh? | `sudo ausearch -k audit-wazuh-c -ts recent \| tail` |
| Is the LLM up? | `curl -s http://127.0.0.1:1234/v1/models` |
| Offline tests (325 on the reference host; one file adds a case per installed tool, so the count differs between machines) | `.venv/bin/python -m pytest -q` (needs `pip install -e ".[dev]"`) |
| Suricata rule syntax (no root) | `suricata -T -c /etc/suricata/suricata.yaml -S rules/suricata/local.rules -l "$(mktemp -d)"` |
| Rule tests in live Wazuh (176 cases) | `.venv/bin/python scripts/wazuh_rules.py test` |

## Configuration

- AI model / URL: `common/config.py` (env vars `AI_MODEL`, `AI_BASE_URL`).
- Wazuh manager API (rule tests and deploys): env `WAZUH_API_URL` (default `https://127.0.0.1:55000`),
  `WAZUH_API_USER` (default `wazuh-wui`) and `WAZUH_API_PASSWORD`. Without the password variable it is
  read from `wazuh-docker/single-node/WAZUH_CREDENTIALS.txt`. `WAZUH_MIN_REQUEST_INTERVAL` (default
  `0.28` s) keeps the rule test suite under Wazuh's 300 requests/minute API limit.
- Rule-drafting temperature: env `RULE_TEMPERATURE` (default `0.1`; "Regenerate" uses `0.7` to get a
  different proposal).
- Rule-drafting model: env `RULE_AI_MODEL` (default: the triage model). LM Studio's "only keep
  last JIT loaded model" setting unloads a second model whenever an alert is triaged.
- Wazuh container name: env var `WAZUH_CONTAINER` (default `single-node-wazuh.manager-1`).
- Wazuh is deployed from [wazuh/wazuh-docker](https://github.com/wazuh/wazuh-docker) (single-node) into `wazuh-docker/`,
  which is not part of this repository; its credentials stay local. Upstream publishes its ports on
  all interfaces: `COMMANDS_TO_START` step A4 binds them to 127.0.0.1 before first boot.
- API token location: env `PTP_API_TOKEN_FILE` (default `~/.config/purple-team-platform/api_token`).
- HUD styles: after adding utility classes to a page, run `.venv/bin/python scripts/build_hud_css.py`.
- Host telemetry (auditd, HUD localhost bind, optional localhost-only sshd for T1110):
  `sudo bash scripts/setup_host_telemetry.sh [--with-sshd]`

## License

[MIT](LICENSE)
