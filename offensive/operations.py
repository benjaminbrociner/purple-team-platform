"""Multi-step operations (adversary scenarios) and blind exercises — MITRE Caldera style.

A scenario chains catalog techniques into one realistic operation (recon, then credential
theft, then exfiltration...). Run it in the open to watch detection step by step, or BLIND:
the platform picks the attack, hides what it did, and you investigate with the SOC tools
(incidents, investigate, cases). Then you submit the techniques you identified and get
scored, step by step: detected by the sensors? found by you?

Blind optionally adds decoy "noise": harmless admin commands between steps (id, uname -r,
ps -ef...) that trip the same discovery rules as real recon, so not every alert is the
attacker. Telling them apart is the exercise.

While a blind exercise is unrevealed, data/offensive/active_exercise.json exists; the
validation API reads it and withholds what would give the answer away (simulation
attribution, executed-command lines in reports, validation results).

Operations are saved in data/offensive/operations/<id>.json.
"""

import asyncio
import json
import os
import random
from datetime import datetime, timezone

from offensive.command_generator import CATALOG

OPS_DIR = "data/offensive/operations"
ACTIVE_FILE = "data/offensive/active_exercise.json"

SCENARIOS = {
    "recon-sweep": {
        "name": "Opportunistic recon sweep",
        "description": "An intruder with a shell on the box works out where they are: system, users, "
                       "processes, files, security tools and network.",
        "steps": ["T1082", "T1033", "T1087.001", "T1057", "T1083", "T1518.001", "T1016"],
    },
    "cred-theft-exfil": {
        "name": "Credential theft and exfiltration",
        "description": "Recon, hunting for secrets and password hashes, staging them in an archive, "
                       "then sending them out over an alternative protocol.",
        "steps": ["T1082", "T1033", "T1552.001", "T1003.008", "T1552.004", "T1560.001", "T1048.003"],
    },
    "persistence-foothold": {
        "name": "Persistence foothold",
        "description": "A script dropped in /tmp pulls a tool down, then the actor makes sure they "
                       "survive a reboot (cron, shell startup file, a new account) and covers tracks.",
        "steps": ["T1059.004", "T1105", "T1053.003", "T1546.004", "T1136.001", "T1070.006"],
    },
    "impair-then-impact": {
        "name": "Impair defenses, then impact",
        "description": "Ransomware-style precursor: find the security tools, try to kill the agent, "
                       "drop the firewall and audit rules, delete evidence, stop services, destroy data.",
        "steps": ["T1518.001", "T1562.001", "T1562.004", "T1562.012", "T1070.004", "T1489", "T1485"],
    },
    "lotl-c2": {
        "name": "Living-off-the-land C2",
        "description": "Built-in tools only: download a stage, run it with python, decode an obfuscated "
                       "command, then beacon out and exfiltrate to a web service.",
        "steps": ["T1105", "T1059.006", "T1140", "T1132.001", "T1071.001", "T1567.002"],
    },
    "privesc-hunt": {
        "name": "Privilege escalation hunt",
        "description": "Looking for a way to root: interesting files, setuid binaries, library "
                       "preloading, a known account, and reading the hash file.",
        "steps": ["T1083", "T1548.001", "T1574.006", "T1078", "T1003.008"],
    },
}

# Harmless, read-only things admins and desktop tools run all day. Several trip the same
# discovery rules as an intruder's recon, which is exactly why they make good decoys.
NOISE = ["uptime", "df -h / | tail -n 1", "id", "uname -r", "ps -ef | head -n 5", "free -m | head -n 2",
         "ls -la /var/log | head -n 5", "cat /etc/os-release | head -n 2", "who", "date"]


def _now():
    return datetime.now(timezone.utc).isoformat()


def _path(op_id):
    if not op_id.replace("-", "").isalnum():
        raise KeyError(f"no operation {op_id}")
    return os.path.join(OPS_DIR, f"{op_id}.json")


def save(op):
    os.makedirs(OPS_DIR, exist_ok=True)
    tmp = _path(op["id"]) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(op, f, indent=1)
    os.replace(tmp, _path(op["id"]))


def load(op_id):
    try:
        with open(_path(op_id)) as f:
            return json.load(f)
    except FileNotFoundError:
        raise KeyError(f"no operation {op_id}")


def all_ops():
    if not os.path.isdir(OPS_DIR):
        return []
    ops = []
    for name in os.listdir(OPS_DIR):
        if name.endswith(".json"):
            try:
                with open(os.path.join(OPS_DIR, name)) as f:
                    ops.append(json.load(f))
            except (OSError, json.JSONDecodeError):
                continue
    return sorted(ops, key=lambda o: o["created_at"], reverse=True)


def active_blind():
    return next((o for o in all_ops() if o["blind"] and not o["revealed"]), None)


def _set_active_flag(op):
    if op and op["blind"] and not op["revealed"]:
        os.makedirs(os.path.dirname(ACTIVE_FILE), exist_ok=True)
        with open(ACTIVE_FILE, "w") as f:
            json.dump({"id": op["id"], "started_at": op["created_at"]}, f)
    elif os.path.exists(ACTIVE_FILE):
        os.remove(ACTIVE_FILE)


def scenarios():
    return [{"id": sid, "name": s["name"], "description": s["description"],
             "steps": [{"technique_id": t, "name": CATALOG[t]["name"], "tactic": CATALOG[t]["tactic"]} for t in s["steps"]]}
            for sid, s in SCENARIOS.items()]


def create(scenario="random", blind=False, size=None, delay=4, noise=False, target="localhost", rng=random):
    """Plan a new operation. Raises ValueError if another one is running or a blind one is unrevealed."""
    ops = all_ops()
    if any(o["status"] == "running" for o in ops):
        raise ValueError("Another operation is still running; wait for it to finish.")
    if any(o["blind"] and not o["revealed"] for o in ops):
        raise ValueError("A blind exercise is waiting for your answer; submit or reveal it first.")
    if scenario == "random":
        scenario = rng.choice(sorted(SCENARIOS))
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}")
    steps = list(SCENARIOS[scenario]["steps"])
    if size:
        size = max(2, min(10, int(size)))
        if size < len(steps):          # drop some steps; the scenario's own order is the story, keep it
            keep = sorted(rng.sample(range(len(steps)), size))
            steps = [steps[i] for i in keep]
        elif size > len(steps):        # pad with other host techniques, each slotted in by tactic
            from defensive.correlation import TACTIC_ORDER
            rank = lambda t: TACTIC_ORDER.index(CATALOG[t]["tactic"]) if CATALOG[t]["tactic"] in TACTIC_ORDER else 99
            extra = [t["id"] for t in CATALOG.values() if t.get("scope", "host") == "host" and t["id"] not in steps]
            for t in rng.sample(sorted(extra), size - len(steps)):
                pos = max((i + 1 for i, s in enumerate(steps) if rank(s) <= rank(t)), default=0)
                steps.insert(pos, t)    # after the last step of the same or an earlier tactic
    op = {
        "id": "OP-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"),
        "scenario": scenario, "name": SCENARIOS[scenario]["name"], "blind": bool(blind), "noise": bool(noise),
        "target": target, "delay": max(1, min(60, int(delay))), "created_at": _now(), "finished_at": None,
        "status": "running", "revealed": not blind,
        "steps": [{"n": i + 1, "technique_id": t, "status": "pending"} for i, t in enumerate(steps)],
        "noise_runs": [], "answer": None, "score": None,
    }
    save(op)
    _set_active_flag(op)
    return op


async def _noise(op, rng):
    cmd = rng.choice(NOISE)
    proc = await asyncio.create_subprocess_shell(cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    await proc.wait()
    op["noise_runs"].append({"at": _now(), "command": cmd})


async def run(op, run_fn, rng=random):
    """Execute the steps in order. run_fn(technique_id, target, operation_id) -> (status, body)."""
    try:
        for step in op["steps"]:
            if op["noise"]:
                for _ in range(rng.randint(1, 2)):
                    await _noise(op, rng)
            step["status"] = "running"
            save(op)
            status, body = await run_fn(step["technique_id"], op["target"], op["id"])
            step.update({"status": "done" if status == 200 else "failed", "executed_at": body.get("executed_at"),
                         "outcome": body.get("outcome"), "command": body.get("command"), "reason": body.get("reason")})
            save(op)
            await asyncio.sleep(op["delay"])
        op["status"] = "finished"
    except Exception as e:                                   # never leave an operation "running" forever
        op["status"], op["error"] = "failed", f"{type(e).__name__}: {e}"
    op["finished_at"] = _now()
    save(op)


def mark_interrupted():
    """Operations left 'running' by a restart of the offensive service."""
    for op in all_ops():
        if op["status"] == "running":
            op["status"], op["finished_at"] = "interrupted", _now()
            save(op)


def _matches(answer, key):
    return answer == key or answer == key.split(".")[0]      # naming the parent technique counts


def score(op, answer, detect_fn):
    """Compare the analyst's techniques with what ran, and with what the sensors caught."""
    key = list(dict.fromkeys(s["technique_id"] for s in op["steps"] if s["status"] == "done"))
    answer = list(dict.fromkeys(a.strip().upper() for a in answer if a and a.strip()))
    found = [k for k in key if any(_matches(a, k) for a in answer)]
    wrong = [a for a in answer if not any(_matches(a, k) for k in key)]
    steps = []
    for s in op["steps"]:
        if s["status"] != "done":
            continue
        det = detect_fn(s["technique_id"], datetime.fromisoformat(s["executed_at"])) if s.get("executed_at") else {"detected": False}
        you = s["technique_id"] in found
        steps.append({**s, "name": CATALOG[s["technique_id"]]["name"], "tactic": CATALOG[s["technique_id"]]["tactic"],
                      "detection": det, "found_by_you": you,
                      "lesson": ("caught by sensors and by you" if det.get("detected") and you else
                                 "sensors alerted, but you missed it: a triage gap" if det.get("detected") else
                                 "no alert, yet you found it: good hunting" if you else
                                 "no alert and not found: a detection gap")})
    precision = (len(answer) - len(wrong)) / len(answer) if answer else 0.0
    recall = len(found) / len(key) if key else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    started = datetime.fromisoformat(op["created_at"])
    return {"answered_at": _now(), "minutes_taken": round((datetime.now(timezone.utc) - started).total_seconds() / 60, 1),
            "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
            "found": found, "missed": [k for k in key if k not in found], "wrong": wrong, "steps": steps}


def submit(op_id, answer, detect_fn):
    op = load(op_id)
    if op["status"] == "running":
        raise ValueError("The operation is still running; wait until every step has executed.")
    if op["answer"] is not None:
        raise ValueError("This exercise was already answered.")
    op["answer"] = list(answer)
    op["score"] = score(op, answer, detect_fn)
    op["revealed"] = True
    save(op)
    _set_active_flag(None)
    return op


def reveal(op_id, detect_fn):
    """Give up / end without answering: reveal and show what the sensors caught."""
    op = load(op_id)
    if op["status"] == "running":
        raise ValueError("The operation is still running.")
    if not op["revealed"] or op["score"] is None:
        op["score"] = score(op, op["answer"] or [], detect_fn)
        op["revealed"] = True
        save(op)
    _set_active_flag(None)
    return op


def public(op):
    """What the UI may see: blind and unrevealed operations show progress only."""
    if op["revealed"]:
        return op
    return {"id": op["id"], "blind": True, "name": "Blind exercise", "status": op["status"],
            "created_at": op["created_at"], "finished_at": op["finished_at"], "revealed": False, "noise": op["noise"],
            "steps": [{"n": s["n"], "status": s["status"]} for s in op["steps"]], "answer": None, "score": None}
