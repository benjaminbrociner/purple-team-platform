"""Offensive engine API (http://127.0.0.1:8081).

    GET  /api/techniques                 technique catalog (with expected telemetry/detection)
    GET  /api/preflight                  is everything in place for the attacks to be detectable?
    POST /api/execute {technique_id, target}   run a technique locally, against a target IP, or on a VM over SSH
    GET  /api/detection?technique_id=&since=   did a sensor alert for it arrive after `since`?
    GET  /api/targets                    saved attack targets (localhost + your VMs)
    POST /api/targets/add|delete|test    manage targets / test SSH connectivity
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

from common.auth import load_or_create_token, token_path
from common.web import BIND_HOST, cors_and_json_guard, json_body
from offensive import targets as targets_mod
from offensive.command_generator import CATALOG, OffensiveCommandGenerator, TECHNIQUES

EXECUTION_LOG = "data/offensive/execution_log.json"
DB_PATH = "data/defensive/platform.db"
COMMAND_TIMEOUT = 60
DETECTION_SOURCES = ("Wazuh", "Wazuh EDR", "Suricata")

running = set()   # (technique_id, target) pairs currently executing (no double launches)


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


SSH_ERRORS = {
    "permission denied": "SSH rejected the login. Check the target's user and key/password.",
    "connection refused": "Nothing is listening on the target's SSH port.",
    "connection timed out": "Couldn't reach the target (firewall or wrong IP?).",
    "no route to host": "The target IP isn't reachable from this host.",
    "could not resolve": "The target hostname didn't resolve.",
    "host key verification failed": "The target's SSH host key changed; remove its line from ~/.ssh/known_hosts.",
}


def classify(technique: dict, returncode: int, output: str, remote: bool = False):
    """-> (outcome, hint). Outcomes: executed, denied_expected, prerequisite_missing, failed."""
    text = output.lower()
    if remote:
        for needle, msg in SSH_ERRORS.items():
            if needle in text:
                return "prerequisite_missing", f"SSH to the target failed: {msg}"
    if technique["id"].startswith("T1110") and ("connection refused" in text or "timed out" in text):
        return "prerequisite_missing", ("No SSH server on the target, so there's nothing to log the attempt. "
                                        "On this host: sudo bash scripts/setup_host_telemetry.sh --with-sshd")
    if returncode == 0:
        return "executed", None
    if technique.get("expected_result") == "denied":
        return "denied_expected", technique.get("denied_reason")
    if returncode == 127 or "not found" in text:
        return "prerequisite_missing", "A required program is missing on the target."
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


async def _run(argv_or_cmd, shell: bool, timeout: int = COMMAND_TIMEOUT, env=None):
    if shell:
        proc = await asyncio.create_subprocess_shell(argv_or_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    else:
        proc = await asyncio.create_subprocess_exec(*argv_or_cmd, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.PIPE, env=env)
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return stdout, stderr, proc.returncode
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return b"", f"Timed out after {timeout}s".encode(), -1


def plan_execution(technique: dict, command: str, target: dict):
    """Returns (argv_or_cmd, shell, remote, where) for this technique against this target.

    - network techniques always run FROM this host against the target IP;
    - host techniques run locally (local target) or ON the target over SSH (ssh target).
    """
    host = target["host"]
    if technique.get("scope") == "network":
        return command.replace("{target}", host), True, False, f"this host → {host}"
    if target["mode"] == "ssh":
        return targets_mod.ssh_argv(target, command), False, True, f"{target['name']} ({host}) via SSH"
    return command, True, False, "this host"


async def run_technique(technique_id, target_name="localhost", operation_id=None):
    """Run one catalog technique on a target and log the provenance receipt.

    Returns (http_status, body). Shared by /api/execute and multi-step operations, so
    both run, classify and log exactly the same way.
    """
    try:
        plan = await OffensiveCommandGenerator().generate_command(technique_id)
    except KeyError:
        return 400, {"success": False, "technique_id": technique_id, "command": "",
                     "outcome": "failed", "reason": f"Unknown technique {technique_id!r}"}
    try:
        target = targets_mod.get_target(target_name)
    except targets_mod.TargetError as e:
        return 400, {"success": False, "technique_id": technique_id, "command": plan["command"],
                     "outcome": "failed", "reason": str(e)}
    in_scope, why = await asyncio.to_thread(targets_mod.resolve_in_scope, target["host"])
    if not in_scope:        # re-checked on every run: a hostname may resolve differently now
        return 400, {"success": False, "technique_id": technique_id, "command": plan["command"],
                     "outcome": "failed", "reason": why}

    technique = CATALOG[technique_id]
    argv_or_cmd, shell, remote, where = plan_execution(technique, plan["command"], target)
    if remote:
        ok, why = targets_mod.ssh_available_for(target)
        if not ok:
            return 400, {"success": False, "technique_id": technique_id, "command": plan["command"],
                         "outcome": "prerequisite_missing", "reason": why, "ran_on": where}

    key = (technique_id, target["name"])
    if key in running:
        return 409, {"success": False, "technique_id": technique_id, "command": plan["command"],
                     "outcome": "busy", "reason": "This technique is already running on this target."}

    running.add(key)
    try:
        executed_at = datetime.now(timezone.utc).isoformat()
        stdout, stderr, returncode = await _run(argv_or_cmd, shell, env=targets_mod.ssh_env(target) if remote else None)
    finally:
        running.discard(key)

    out = stdout.decode(errors="replace").strip()
    err = stderr.decode(errors="replace").strip()
    outcome, hint = classify(technique, returncode, out + "\n" + err, remote=remote)
    reason = (out if returncode == 0 else err or out) or "Executed silently (no output)."
    shown = plan["command"].replace("{target}", target["host"])

    receipt = {
        "execution_id": f"exec-{int(datetime.now().timestamp() * 1000)}",
        "technique_id": technique_id,
        "command": shown,
        "target": target["name"],
        "target_host": target["host"],
        "ran_on": where,
        "executed_at": executed_at,
        "exit_code": returncode,
        "outcome": outcome,
        "output": reason[:500],
    }
    if operation_id:
        receipt["operation_id"] = operation_id
    os.makedirs(os.path.dirname(EXECUTION_LOG), exist_ok=True)
    with open(EXECUTION_LOG, "a") as f:
        f.write(json.dumps(receipt) + "\n")

    return 200, {
        "technique_id": technique_id,
        "command": shown,
        "ran_on": where,
        "target": target["name"],
        "executed_at": executed_at,
        "success": returncode == 0,
        "outcome": outcome,
        "hint": hint,
        "reason": reason[:300],
    }


async def execute_attack(request):
    data = await json_body(request)
    status, body = await run_technique(str(data.get("technique_id") or ""), str(data.get("target") or "localhost"))
    return web.json_response(body, status=status)


# ------------------------------------------------------------------ targets

async def list_targets_handler(request):
    return web.json_response({"targets": targets_mod.list_targets(), "sshpass": bool(shutil.which("sshpass"))})


async def add_target_handler(request):
    try:
        saved = targets_mod.add_target(await json_body(request))
        return web.json_response({"status": "ok", "target": saved})
    except targets_mod.TargetError as e:
        return web.json_response({"status": "error", "message": str(e)}, status=400)


async def delete_target_handler(request):
    name = str((await json_body(request)).get("name", ""))
    ok = targets_mod.remove_target(name)
    return web.json_response({"status": "ok" if ok else "error",
                              "message": "" if ok else f"No target {name!r}."}, status=200 if ok else 404)


async def test_target_handler(request):
    """Runs a harmless `id` over SSH to confirm the target is reachable and auth works."""
    name = str((await json_body(request)).get("name", ""))
    try:
        target = targets_mod.get_target(name)
    except targets_mod.TargetError as e:
        return web.json_response({"ok": False, "detail": str(e)}, status=400)
    if target["mode"] == "local":
        return web.json_response({"ok": True, "detail": "Local target (this host); no SSH needed."})
    ok_pass, why = targets_mod.ssh_available_for(target)
    if not ok_pass:
        return web.json_response({"ok": False, "detail": why})
    in_scope, why = await asyncio.to_thread(targets_mod.resolve_in_scope, target["host"])
    if not in_scope:
        return web.json_response({"ok": False, "detail": why})
    stdout, stderr, rc = await _run(targets_mod.ssh_argv(target, "id; uname -a"), shell=False, timeout=20,
                                    env=targets_mod.ssh_env(target))
    out = (stdout or stderr).decode(errors="replace").strip()
    if rc == 0:
        return web.json_response({"ok": True, "detail": f"Connected. Remote identity: {out[:150]}"})
    _, hint = classify({"id": ""}, rc, out, remote=True)
    return web.json_response({"ok": False, "detail": hint or out[:200] or "SSH failed."})


def find_detection(technique_id, since):
    """First sensor alert for a technique within [since-5s, since+10min] (shared by the HUD and operations)."""
    since = since.replace(tzinfo=timezone.utc) if since.tzinfo is None else since.astimezone(timezone.utc)
    # Stored times are UTC ISO strings compared as text, so the bounds must be UTC too.
    lower = (since - timedelta(seconds=5)).isoformat()
    upper = (since + timedelta(minutes=10)).isoformat()
    try:
        rows = db_rows(f"SELECT alert_id, received_at, source, rule_name, raw_payload FROM alerts "
                       f"WHERE source IN ({','.join('?' * len(DETECTION_SOURCES))}) AND suppressed_by IS NULL AND received_at >= ? AND received_at <= ? "
                       f"ORDER BY received_at", (*DETECTION_SOURCES, lower, upper))
    except sqlite3.Error as e:
        return {"detected": False, "error": str(e)}
    for row in rows:
        alert = json.loads(row["raw_payload"])
        if any(technique_matches(t, technique_id) for t in alert.get("mitre_techniques") or []):
            received = datetime.fromisoformat(row["received_at"])
            rule = alert.get("payload", {}).get("rule", {})
            return {"detected": True, "alert_id": row["alert_id"], "source": row["source"],
                    "rule_name": row["rule_name"], "rule_id": rule.get("id"), "level": rule.get("level"),
                    "delay_seconds": round(max(0.0, (received - since).total_seconds()), 1)}
    return {"detected": False}


async def detection(request):
    """First sensor alert for a technique since a run started (what the HUD polls)."""
    try:
        since = datetime.fromisoformat(request.query.get("since", "").replace("Z", "+00:00"))
    except ValueError:
        return web.json_response({"error": "bad 'since'"}, status=400)
    return web.json_response(find_detection(request.query.get("technique_id", ""), since))


# ------------------------------------------------------------------ operations (scenarios, blind exercises)

from offensive import operations as ops_mod

_op_tasks = set()   # keep references so running operations aren't garbage-collected


async def list_scenarios(request):
    return web.json_response({"scenarios": ops_mod.scenarios()})


async def start_operation(request):
    b = await json_body(request)
    try:
        op = ops_mod.create(scenario=str(b.get("scenario") or "random"), blind=bool(b.get("blind")),
                            size=b.get("size") or None, delay=b.get("delay") or 4, noise=bool(b.get("noise")),
                            target=str(b.get("target") or "localhost"))
    except (ValueError, TypeError) as e:
        return web.json_response({"error": str(e)}, status=409)
    task = asyncio.create_task(ops_mod.run(op, run_technique))
    _op_tasks.add(task)
    task.add_done_callback(_op_tasks.discard)
    return web.json_response(ops_mod.public(op))


async def list_operations(request):
    return web.json_response({"operations": [ops_mod.public(o) for o in ops_mod.all_ops()[:50]]})


async def get_operation(request):
    try:
        return web.json_response(ops_mod.public(ops_mod.load(request.query.get("id", ""))))
    except KeyError as e:
        return web.json_response({"error": str(e).strip("'\"")}, status=404)


async def answer_operation(request):
    b = await json_body(request)
    answer = [str(t) for t in (b.get("techniques") or [])][:100]
    try:
        op = ops_mod.submit(str(b.get("id", "")), answer, find_detection)
    except KeyError as e:
        return web.json_response({"error": str(e).strip("'\"")}, status=404)
    except ValueError as e:
        return web.json_response({"error": str(e)}, status=409)
    return web.json_response(op)


async def reveal_operation(request):
    b = await json_body(request)
    try:
        op = ops_mod.reveal(str(b.get("id", "")), find_detection)
    except KeyError as e:
        return web.json_response({"error": str(e).strip("'\"")}, status=404)
    except ValueError as e:
        return web.json_response({"error": str(e)}, status=409)
    return web.json_response(op)


async def preflight_options(request):
    return web.Response()  # headers added by cors_and_json_guard


app = web.Application(middlewares=[cors_and_json_guard])
app.router.add_route("OPTIONS", "/{tail:.*}", preflight_options)
app.router.add_get("/api/techniques", list_techniques)
app.router.add_get("/api/preflight", preflight)
app.router.add_get("/api/detection", detection)
app.router.add_post("/api/execute", execute_attack)
app.router.add_get("/api/targets", list_targets_handler)
app.router.add_post("/api/targets/add", add_target_handler)
app.router.add_post("/api/targets/delete", delete_target_handler)
app.router.add_post("/api/targets/test", test_target_handler)
app.router.add_get("/api/scenarios", list_scenarios)
app.router.add_get("/api/operations", list_operations)
app.router.add_post("/api/operations", start_operation)
app.router.add_get("/api/operation", get_operation)
app.router.add_post("/api/operation/answer", answer_operation)
app.router.add_post("/api/operation/reveal", reveal_operation)

if __name__ == "__main__":
    load_or_create_token()
    print(f"API token: {token_path()} (the HUD asks for it once)")
    ops_mod.mark_interrupted()
    web.run_app(app, host=BIND_HOST, port=8081)
