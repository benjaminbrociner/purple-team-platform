"""Offensive engine API (http://127.0.0.1:8081).

    GET  /api/techniques                 technique catalog (with expected telemetry/detection)
    GET  /api/preflight                  is everything in place for the attacks to be detectable?
    POST /api/execute {technique_id}     run one technique on this host
    GET  /api/detection?technique_id=&since=   did a sensor alert for it arrive after `since`?
"""

import asyncio
import json
import os
import shutil
import socket
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from aiohttp import web

from common.web import BIND_HOST, cors_and_json_guard
from offensive.command_generator import CATALOG, OffensiveCommandGenerator, TECHNIQUES

EXECUTION_LOG = "data/offensive/execution_log.json"
DB_PATH = "data/defensive/platform.db"
COMMAND_TIMEOUT = 60
DETECTION_SOURCES = ("Wazuh", "Wazuh EDR", "Suricata")

running = set()   # techniques currently executing (no double launches)


# ------------------------------------------------------------------ helpers

def port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), timeout=1):
            return True
    except OSError:
        return False


async def service_active(name: str) -> bool:
    proc = await asyncio.create_subprocess_exec("systemctl", "is-active", name,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await proc.communicate()
    return out.decode().strip() == "active"


def technique_matches(alert_tech: str, executed_tech: str) -> bool:
    return (alert_tech == executed_tech or executed_tech.startswith(alert_tech + ".")
            or alert_tech.startswith(executed_tech + "."))


def db_rows(query: str, params=()):
    if not os.path.exists(DB_PATH):
        return []
    with closing(sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)) as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(query, params).fetchall()


def classify(technique: dict, returncode: int, output: str):
    """-> (outcome, hint). Outcomes: executed, denied_expected, prerequisite_missing, failed."""
    text = output.lower()
    if technique["id"].startswith("T1110") and ("connection refused" in text or "timed out" in text):
        return "prerequisite_missing", ("No SSH server on 127.0.0.1:22, so there is nothing to log the attempt. "
                                        "Run: sudo bash scripts/setup_host_telemetry.sh --with-sshd")
    if returncode == 0:
        return "executed", None
    if technique.get("expected_result") == "denied":
        return "denied_expected", technique.get("denied_reason")
    if returncode == 127 or "not found" in text:
        return "prerequisite_missing", "A required program is missing on this host."
    return "failed", None


# ------------------------------------------------------------------ handlers

async def list_techniques(request):
    from validation.decisions import load as load_decisions
    decisions = load_decisions()   # techniques you chose to keep undetected (Validation HUD)
    return web.json_response({"techniques": [
        {**t, "kept_undetected": t["id"] in decisions, "keep_reason": (decisions.get(t["id"]) or {}).get("reason")}
        for t in TECHNIQUES]})


async def preflight(request):
    """Checks that the attacks can actually produce detectable telemetry."""
    checks = []

    def add(cid, label, ok, detail, fix=None):
        checks.append({"id": cid, "label": label, "ok": ok, "detail": detail, "fix": fix})

    auditd = await service_active("auditd")
    add("auditd", "auditd (process telemetry)", auditd,
        "running" if auditd else "not running: no process telemetry, host techniques can't be detected",
        None if auditd else "sudo bash scripts/setup_host_telemetry.sh")

    # End-to-end proof: has any of our command rules fired in the last 24h?
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    try:
        rows = db_rows("SELECT received_at FROM alerts WHERE source='Wazuh' AND raw_payload LIKE '%purple_lab%' "
                       "AND received_at >= ? ORDER BY received_at DESC LIMIT 1", (since,))
    except sqlite3.Error:
        rows = []
    add("audit_pipeline", "Command telemetry reaching Wazuh", bool(rows),
        f"last command-rule alert {rows[0]['received_at'][:19].replace('T', ' ')} UTC" if rows
        else "no command-rule alert in 24h yet (run T1082 to test; if still nothing, the audit rules aren't loaded)",
        None if rows else "sudo auditctl -l | grep audit-wazuh-c   (should list 4 rules)")

    sshd = port_open(22)
    add("sshd", "SSH server on 127.0.0.1:22 (T1110.001 target)", sshd,
        "listening" if sshd else "not listening: T1110.001 has nothing to attack",
        None if sshd else "sudo bash scripts/setup_host_telemetry.sh --with-sshd")

    hud = port_open(8080)
    add("hud", "HUD web server :8080 (T1105 download source)", hud, "listening" if hud else "not listening",
        None if hud else "sudo systemctl restart purple-hud")

    defensive = port_open(8765)
    add("defensive", "Defensive server :8765 (stores alerts)", defensive, "listening" if defensive else "not listening",
        None if defensive else "sudo systemctl restart purple-defensive")

    try:
        from common.wazuh_api import WazuhAPI
        api = WazuhAPI(timeout=5)
        agent = (await asyncio.to_thread(api.request, "GET", "/agents?agents_list=001&select=status"))["data"]["affected_items"][0]
        ok = agent.get("status") == "active"
        add("wazuh", "Wazuh manager + agent", ok, f"agent 001 {agent.get('status')}",
            None if ok else "docker ps; sudo systemctl restart wazuh-agent")
    except Exception as e:
        add("wazuh", "Wazuh manager + agent", False, f"API unreachable ({type(e).__name__})",
            "cd wazuh-docker/single-node && docker compose up -d")

    missing = [t for t in ("nmap", "wget", "shred", "base64", "ssh", "grep") if not shutil.which(t)]
    add("tools", "Attack tools installed", not missing, "all present" if not missing else f"missing: {', '.join(missing)}",
        None if not missing else f"sudo apt install {' '.join(missing)}")

    ready = {c["id"]: c["ok"] for c in checks}
    ready["nmap"] = shutil.which("nmap") is not None
    return web.json_response({"checks": checks, "ready": ready})


async def execute_attack(request):
    data = await request.json()
    technique_id = data.get("technique_id")

    try:
        plan = await OffensiveCommandGenerator().generate_command(technique_id)
    except KeyError:
        return web.json_response({"success": False, "technique_id": technique_id, "command": "",
                                  "outcome": "failed", "reason": f"Unknown technique {technique_id!r}"}, status=400)
    if technique_id in running:
        return web.json_response({"success": False, "technique_id": technique_id, "command": plan["command"],
                                  "outcome": "busy", "reason": "This technique is already running."}, status=409)

    running.add(technique_id)
    try:
        executed_at = datetime.now(timezone.utc).isoformat()
        proc = await asyncio.create_subprocess_shell(
            plan["command"], stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=COMMAND_TIMEOUT)
            returncode = proc.returncode
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            stdout, stderr, returncode = b"", f"Timed out after {COMMAND_TIMEOUT}s".encode(), -1
    finally:
        running.discard(technique_id)

    out = stdout.decode(errors="replace").strip()
    err = stderr.decode(errors="replace").strip()
    outcome, hint = classify(CATALOG[technique_id], returncode, out + "\n" + err)
    reason = (out if returncode == 0 else err or out) or "Executed silently (no output)."

    receipt = {
        "execution_id": f"exec-{int(datetime.now().timestamp() * 1000)}",
        "technique_id": technique_id,
        "command": plan["command"],
        "executed_at": executed_at,
        "exit_code": returncode,
        "outcome": outcome,
        "output": reason[:500],
    }
    os.makedirs(os.path.dirname(EXECUTION_LOG), exist_ok=True)
    with open(EXECUTION_LOG, "a") as f:
        f.write(json.dumps(receipt) + "\n")

    return web.json_response({
        "technique_id": technique_id,
        "command": plan["command"],
        "executed_at": executed_at,
        "success": returncode == 0,
        "outcome": outcome,
        "hint": hint,
        "reason": reason[:300],
    })


async def detection(request):
    """First sensor alert for a technique since a run started (what the HUD polls)."""
    technique_id = request.query.get("technique_id", "")
    try:
        since = datetime.fromisoformat(request.query.get("since", "").replace("Z", "+00:00"))
    except ValueError:
        return web.json_response({"error": "bad 'since'"}, status=400)
    # Stored times are UTC ISO strings compared as text, so the bounds must be UTC too.
    since = since.replace(tzinfo=timezone.utc) if since.tzinfo is None else since.astimezone(timezone.utc)
    lower = (since - timedelta(seconds=5)).isoformat()
    upper = (since + timedelta(minutes=10)).isoformat()
    try:
        rows = db_rows(f"SELECT alert_id, received_at, source, rule_name, raw_payload FROM alerts "
                       f"WHERE source IN ({','.join('?' * len(DETECTION_SOURCES))}) AND suppressed_by IS NULL AND received_at >= ? AND received_at <= ? "
                       f"ORDER BY received_at", (*DETECTION_SOURCES, lower, upper))
    except sqlite3.Error as e:
        return web.json_response({"detected": False, "error": str(e)})
    for row in rows:
        alert = json.loads(row["raw_payload"])
        if any(technique_matches(t, technique_id) for t in alert.get("mitre_techniques") or []):
            received = datetime.fromisoformat(row["received_at"])
            rule = alert.get("payload", {}).get("rule", {})
            return web.json_response({
                "detected": True, "alert_id": row["alert_id"], "source": row["source"],
                "rule_name": row["rule_name"], "rule_id": rule.get("id"), "level": rule.get("level"),
                "delay_seconds": round(max(0.0, (received - since).total_seconds()), 1),
            })
    return web.json_response({"detected": False})


async def preflight_options(request):
    return web.Response()  # headers added by cors_and_json_guard


app = web.Application(middlewares=[cors_and_json_guard])
app.router.add_route("OPTIONS", "/{tail:.*}", preflight_options)
app.router.add_get("/api/techniques", list_techniques)
app.router.add_get("/api/preflight", preflight)
app.router.add_get("/api/detection", detection)
app.router.add_post("/api/execute", execute_attack)

if __name__ == "__main__":
    web.run_app(app, host=BIND_HOST, port=8081)
