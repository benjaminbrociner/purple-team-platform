"""Validation engine: did the sensors catch the attacks we ran?

Detection: for every run in the offensive execution log, look for an alert from a real
sensor (Wazuh or Suricata) with the same MITRE technique (or its parent/sub-technique)
that arrived within DETECTION_WINDOW of that run. A technique counts as DETECTED if its
LATEST run was detected; the detection rate across all runs is reported too. Records
written by the offensive engine itself ("offensive-engine") never count.

Remediation: for every missed technique, the local LLM drafts a Sigma rule and a Wazuh
rule. Drafts are checked for syntax and then tested in Wazuh's own engine (API logtest):
the Wazuh draft must fire on the technique's real process telemetry and must NOT fire
on normal commands. Nothing is deployed: drafts are saved to rules/drafts/ for review.

History: every run is appended to data/validation/history.jsonl.
"""

import asyncio
import json
import os
import re
import sqlite3
import sys
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime, timedelta, timezone

import aiohttp

from common.config import AI_MODEL, AI_BASE_URL
from validation.rule_validator import RuleValidator

EXEC_LOG = "data/offensive/execution_log.json"
DB_PATH = "data/defensive/platform.db"
REPORT_PATH = "data/validation/gap_report.json"
HISTORY_PATH = "data/validation/history.jsonl"
DRAFTS_DIR = "rules/drafts"

DETECTION_SOURCES = {"Wazuh", "Wazuh EDR", "Suricata"}
DETECTION_WINDOW = timedelta(minutes=10)
CLOCK_SKEW = timedelta(seconds=5)
AI_TIMEOUT = aiohttp.ClientTimeout(total=300)

# Model for drafting rules: RULE_AI_MODEL, else the triage model. With LM Studio's "only keep
# last JIT-loaded model" setting, a second model gets unloaded mid-answer whenever the SOC
# dashboard triages an alert. To use a bigger model, load both in LM Studio (or turn that
# setting off) and set RULE_AI_MODEL, e.g. RULE_AI_MODEL=qwen2.5-coder-14b-instruct.
RULE_MODEL = os.getenv("RULE_AI_MODEL") or AI_MODEL

DRAFT_RULE_ID_BASE = 100500          # drafts are renumbered into 100500-100599 for testing
DRAFT_RULE_IDS = range(100500, 100600)
DRAFT_LEVELS = range(3, 16)          # a draft must raise a real alert (level 0 = silence)
# Elements a Wazuh rule draft may use. Anything else (lists, options such as no_log, var
# definitions...) is rejected before the draft is uploaded to the manager.
DRAFT_ELEMENTS = {"root", "group", "rule", "if_sid", "if_group", "if_matched_sid", "field", "match", "regex",
                  "description", "mitre", "id", "same_field", "different_field", "same_source_ip"}
BENIGN_SAMPLES = [                   # normal activity a draft must NOT alert on
    ["ls", "-la"], ["cat", "README.md"], ["grep", "analyst", "/etc/passwd"], ["git", "status"],
    ["python3", "-m", "pytest"], ["rm", "-f", "/tmp/build.o"], ["curl", "-s", "https://example.com"],
    ["ssh", "git@github.com"], ["code", "."],
]


def catalog():
    try:
        from offensive.command_generator import CATALOG
        return CATALOG
    except Exception:
        return {}


# ---------------------------------------------------------------------------- loading

def parse_time(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def load_executions(path=EXEC_LOG):
    executions = []
    if not os.path.exists(path):
        return executions
    with open(path, "r", errors="ignore") as f:
        for line in f:
            line = line.replace("\x00", "").strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("technique_id"):
                executions.append(record)
    return executions


def load_sensor_alerts(db_path=DB_PATH):
    """Returns [(received_at, technique_id, source, rule_name)] from real sensors."""
    alerts = []
    if not os.path.exists(db_path):
        return alerts
    try:
        with closing(sqlite3.connect(db_path)) as conn:
            for (raw,) in conn.execute("SELECT raw_payload FROM alerts WHERE source IN ('Wazuh', 'Wazuh EDR', 'Suricata') AND suppressed_by IS NULL"):
                try:
                    alert = json.loads(raw)
                except (json.JSONDecodeError, TypeError):
                    continue
                if alert.get("source") not in DETECTION_SOURCES:
                    continue
                received = parse_time(alert.get("received_at"))
                if not received:
                    continue
                for tech in alert.get("mitre_techniques", []) or []:
                    alerts.append((received, tech, alert.get("source"), alert.get("rule_name", "")))
    except sqlite3.Error:
        pass
    return alerts


# ---------------------------------------------------------------------------- correlation

def technique_matches(alert_tech: str, executed_tech: str) -> bool:
    """T1059 alert covers a T1059.001 execution and vice versa."""
    return (alert_tech == executed_tech
            or executed_tech.startswith(alert_tech + ".")
            or alert_tech.startswith(executed_tech + "."))


def match_run(executed_at, tech, alerts):
    """Earliest sensor alert for `tech` inside the detection window of one run."""
    best = None
    for received, alert_tech, source, rule_name in alerts:
        if (technique_matches(alert_tech, tech)
                and executed_at - CLOCK_SKEW <= received <= executed_at + DETECTION_WINDOW):
            if best is None or received < best[0]:
                best = (received, source, rule_name)
    if not best:
        return None
    return {"source": best[1], "rule_name": best[2], "alert_time": best[0].isoformat(),
            "delay_seconds": round(max(0.0, (best[0] - executed_at).total_seconds()), 1)}


def correlate(executions, alerts):
    cat = catalog()
    by_tech = {}
    for ex in executions:
        by_tech.setdefault(ex["technique_id"], []).append(ex)

    results = []
    for tech, runs in sorted(by_tech.items()):
        timed = sorted((t, r) for t, r in ((parse_time(r.get("executed_at")), r) for r in runs) if t)
        run_results = [(t, match_run(t, tech, alerts)) for t, _ in timed]
        detected_runs = sum(1 for _, ev in run_results if ev)
        last_time, last_ev = run_results[-1] if run_results else (None, None)
        latest_evidence = next((ev for _, ev in reversed(run_results) if ev), None)
        info = cat.get(tech, {})
        results.append({
            "technique_id": tech,
            "name": info.get("name", ""),
            "tactic": info.get("tactic", "Retired / unknown"),
            "in_catalog": tech in cat,
            "executions": len(runs),
            "detected_runs": detected_runs,
            "detected": last_ev is not None,                  # state of the latest run
            "last_executed": last_time.isoformat() if last_time else None,
            "evidence": last_ev or latest_evidence,
            "expected_detection": info.get("detection"),
        })
    return results


# ---------------------------------------------------------------------------- drafting

def strip_fences(text: str) -> str:
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)   # reasoning models
    return re.sub(r"```[a-zA-Z]*\n?", "", text).strip()


def split_rule_output(text: str):
    """Split LLM output into (sigma_yaml, wazuh_xml). Either may be ''."""
    text = strip_fences(text)
    m = re.search(r"<(group|rule)\b", text)
    if not m:
        return text.strip().strip("-").strip(), ""
    sigma = text[:m.start()].strip()
    sigma = re.sub(r"\n?-{3,}\s*$", "", sigma).strip()
    return sigma, text[m.start():].strip()


RULE_ATTRIBUTES = {"id", "level", "frequency", "timeframe", "ignore"}


def validate_wazuh_xml(xml_text: str):
    """LLM output is untrusted: only plain detection rules that raise a real alert get through.

    Rejected: malformed XML, overwrite= (replacing a built-in rule), noalert= or level 0
    (a "rule" that silences events), and any element outside DRAFT_ELEMENTS.
    """
    try:
        root = ET.fromstring(f"<root>{xml_text}</root>")  # rule files hold several <group>s
    except ET.ParseError as e:
        return False, f"XML parse error: {e}"
    if re.search(r"\boverwrite\s*=", xml_text):
        return False, "Draft tries to overwrite a built-in rule (not allowed)."
    unexpected = sorted({el.tag for el in root.iter()} - DRAFT_ELEMENTS)
    if unexpected:
        return False, f"Draft uses elements that aren't allowed in a detection rule: {', '.join(unexpected)}"
    rules = list(root.iter("rule"))
    if not rules or any(not (r.get("id") or "").isdigit() for r in rules):
        return False, "No <rule id=...> in the Wazuh draft."
    if len(rules) > len(DRAFT_RULE_IDS):
        return False, "Too many rules in one draft."
    for r in rules:
        extra = sorted(set(r.attrib) - RULE_ATTRIBUTES)
        if extra:
            return False, f"Rule {r.get('id')} uses attributes that aren't allowed: {', '.join(extra)}"
        level = r.get("level", "")
        if not level.isdigit() or int(level) not in DRAFT_LEVELS:
            return False, (f"Rule {r.get('id')} has level {level or 'none'}: a draft must alert "
                           f"(level {DRAFT_LEVELS.start}-{DRAFT_LEVELS.stop - 1}).")
    return True, "Well-formed XML."


def renumber_rules(xml_text: str, base: int = DRAFT_RULE_ID_BASE):
    """Gives draft rules unique ids (100500+) and fixes references between them."""
    old_ids = re.findall(r"<rule\b[^>]*\bid=\"(\d+)\"", xml_text)
    mapping = {old: str(base + i) for i, old in enumerate(dict.fromkeys(old_ids))}

    def fix_rule(m):
        return re.sub(r'\bid="(\d+)"', lambda n: f'id="{mapping.get(n.group(1), n.group(1))}"', m.group(0))

    xml_text = re.sub(r"<rule\b[^>]*>", fix_rule, xml_text)
    xml_text = re.sub(r"<(if_sid|if_matched_sid)>([^<]+)</\1>",
                      lambda m: f"<{m.group(1)}>" + ", ".join(mapping.get(x.strip(), x.strip()) for x in m.group(2).split(",")) + f"</{m.group(1)}>",
                      xml_text)
    return xml_text, list(mapping.values())


def decoded_fields(argv):
    exe = f"/usr/bin/{argv[0]}"
    parts = [f"audit.exe={exe}"] + [f'audit.execve.a{i}="{a}"' for i, a in enumerate(argv) if " " not in a]
    return " ".join(parts + ["audit.uid=1000", "audit.key=audit-wazuh-c"])


def build_prompt(tech: str, info: dict) -> str:
    samples = "\n".join(f"  - {decoded_fields(a)}" for a in info.get("sample_argv") or [])
    return f"""You are a detection engineer writing rules for Wazuh 4.7 on a Linux host monitored with auditd.

Technique: {tech} {info.get('name', '')} (tactic: {info.get('tactic', '')})
What the attacker ran: {info.get('command', '')}

auditd records every process start. Wazuh decodes each one and it matches the built-in
rule 80792 ("Audit: Command"). Decoded fields for the processes this attack starts:
{samples}
Arguments that contain spaces are NOT decoded (auditd hex-encodes them), so never rely on them.

Write:
1. A Sigma rule (YAML) with: title, id (a UUID), status: experimental, description,
   logsource (product: linux, service: auditd), detection (with a condition), level,
   and tags (attack.{tech.lower()}).
2. A Wazuh rule file: <group name="local,purple_draft,"> containing one or more <rule> elements with
   ids between 100500 and 100599, level between 5 and 12, <if_sid>80792</if_sid>,
   <field name="audit.exe" type="pcre2">...</field> (optionally more audit.* fields),
   a <description>, and <mitre><id>{tech}</id></mitre>. Never use the overwrite attribute.

Keep the conditions specific so normal activity (ls, cat on ordinary files, git, editors,
package managers) does not alert.
Output ONLY the YAML, then a line containing only ---, then the XML. No markdown, no explanations."""


async def draft_remediation_rules(session, model: str, tech: str, info: dict):
    """Returns (content, error). Exactly one of them is None."""
    payload = {"model": model, "messages": [{"role": "user", "content": build_prompt(tech, info)}],
               "temperature": float(os.getenv("RULE_TEMPERATURE", "0.1")), "max_tokens": 2048}
    try:
        async with session.post(f"{AI_BASE_URL}/chat/completions", json=payload) as resp:
            data = await resp.json(content_type=None)
            if "choices" not in data:
                return None, f"LM Studio returned no choices (HTTP {resp.status}): {str(data)[:200]}"
            return data["choices"][0]["message"]["content"].strip(), None
    except Exception as e:
        return None, f"Could not reach LM Studio at {AI_BASE_URL} ({type(e).__name__}: {e})"


def draft_base(tech: str) -> str:
    return os.path.join(DRAFTS_DIR, tech.replace(".", "_").lower() + "_auto")


def save_drafts(tech: str, content: str):
    """Writes syntax-valid drafts; returns a list of problems (empty if both are valid)."""
    base = draft_base(tech)
    sigma, xml = split_rule_output(content)
    problems = []

    ok, msg = RuleValidator.validate_sigma_yaml(sigma) if sigma else (False, "No Sigma YAML in AI output.")
    if ok:
        with open(base + ".yml", "w") as f:
            f.write(sigma + "\n")
    else:
        problems.append(f"Sigma: {msg}")

    ok_xml, msg_xml = validate_wazuh_xml(xml) if xml else (False, "No Wazuh XML in AI output.")
    if ok_xml:
        xml, _ = renumber_rules(xml)
        with open(base + "_wazuh.xml", "w") as f:
            f.write(xml + "\n")
    else:
        problems.append(f"Wazuh: {msg_xml}")

    if problems:
        with open(base + ".INVALID.txt", "w") as f:
            f.write("# AI draft failed validation:\n# " + "\n# ".join(problems) + "\n\n" + content + "\n")
    return problems


# ---------------------------------------------------------------------------- testing drafts in Wazuh

def test_wazuh_draft(api, tech: str, xml: str, sample_argv, variant_argv=None):
    """Uploads the draft temporarily and replays telemetry through Wazuh logtest."""
    from common.wazuh_api import audit_execve_event

    if not sample_argv:
        return {"status": "untestable", "detail": "No process telemetry for this technique to replay."}
    ok, msg = validate_wazuh_xml(xml)
    if not ok:
        return {"status": "invalid", "detail": msg}
    xml, ids = renumber_rules(xml)
    filename = f"purple_draft_{tech.replace('.', '_').lower()}.xml"
    result = {"status": "does_not_fire", "detail": "", "fired_on": [], "false_positives": [], "missed_variants": []}
    warnings = []
    api.put_rule_file(filename, xml)
    try:
        for argv in sample_argv:
            rule, token = api.logtest(audit_execve_event(argv))
            api.end_logtest_session(token)
            if any("ERROR" in m for m in api.last_messages):
                return {"status": "invalid", "detail": "Wazuh rejected the rule file: " + " ".join(api.last_messages)[:300]}
            for m in api.last_messages:
                if "WARNING" in m and m not in warnings:
                    warnings.append(m)
            mitre = rule.get("mitre", {}).get("id", [])
            if rule.get("id") not in ids and int(rule.get("level", 0) or 0) > 0 and any(technique_matches(m, tech) for m in mitre):
                result.setdefault("covered_by", set()).add(rule.get("id"))
            if rule.get("id") in ids:
                result["fired_on"].append({"argv": " ".join(argv), "rule": rule.get("id"), "level": rule.get("level"),
                                           "alerts": int(rule.get("level", 0) or 0) > 0,
                                           "mitre_ok": any(technique_matches(m, tech) for m in mitre)})
        for argv in variant_argv or []:
            rule, token = api.logtest(audit_execve_event(argv))
            api.end_logtest_session(token)
            if rule.get("id") not in ids or int(rule.get("level", 0) or 0) == 0:
                result["missed_variants"].append(" ".join(argv))
        for argv in BENIGN_SAMPLES:
            rule, token = api.logtest(audit_execve_event(argv))
            api.end_logtest_session(token)
            if rule.get("id") in ids:
                result["false_positives"].append(" ".join(argv))
    finally:
        try:
            api.delete_rule_file(filename)
        except Exception as e:
            result["detail"] += f" WARNING: could not remove {filename} from the manager: {e}"

    if result["fired_on"]:
        all_mitre = all(f["mitre_ok"] for f in result["fired_on"])
        all_alert = all(f["alerts"] for f in result["fired_on"])
        clean = all_mitre and all_alert and not result["false_positives"] and not result["missed_variants"]
        result["status"] = "fires" if clean else "fires_with_issues"
        issues = []
        if not all_alert:
            issues.append("matches at level 0: it would silence the events instead of alerting")
        if result["missed_variants"]:
            n = len(variant_argv or [])
            issues.append(f"overfitted: misses {len(result['missed_variants'])}/{n} variants ({'; '.join(result['missed_variants'])})")
        if not all_mitre:
            issues.append("missing/wrong MITRE tag")
        if result["false_positives"]:
            issues.append(f"also fires on normal activity: {', '.join(result['false_positives'])}")
        result["detail"] = ("; ".join(issues) or
                            f"Fired on {len(result['fired_on'])}/{len(sample_argv)} sample event(s) and all variants, no false positives.") + result["detail"]
    elif result.get("covered_by"):
        result["status"] = "already_covered"
        result["detail"] = (f"Deployed rule(s) {', '.join(sorted(result['covered_by']))} already detect this telemetry, "
                            "so this draft is not needed. A miss here means the events never reached Wazuh.") + result["detail"]
    else:
        result["detail"] = "Did not fire on the technique's own telemetry." + result["detail"]
    result.pop("covered_by", None)
    if warnings:
        result["detail"] += " Wazuh warnings: " + " | ".join(w[:160] for w in warnings[:3])
    return result


def diagnose_misses(results, cat):
    """For each missed technique, replays its telemetry through the LIVE Wazuh rules.

    If deployed rules already fire on it, the gap is upstream (telemetry never reached Wazuh:
    auditd rules, agent, sshd...), not a missing rule, so no draft is needed.
    Returns the set of techniques whose telemetry is already covered.
    """
    from common.wazuh_api import WazuhAPI, audit_execve_event
    try:
        api = WazuhAPI()
    except Exception:
        return set()
    covered = set()
    for r in results:
        info = cat.get(r["technique_id"], {})
        if r["detected"] or not info.get("sample_argv"):
            if not r["detected"] and not info.get("sample_argv"):
                r["diagnosis"] = (f"Telemetry isn't a process start. Expected detection: {info.get('detection')}. "
                                  "Check its prerequisites on the Offensive HUD (Readiness).")
            continue
        fired = []
        try:
            for argv in info["sample_argv"]:
                rule, token = api.logtest(audit_execve_event(argv))
                api.end_logtest_session(token)
                mitre = rule.get("mitre", {}).get("id", [])
                if int(rule.get("level", 0) or 0) > 0 and any(technique_matches(m, r["technique_id"]) for m in mitre):
                    fired.append(rule.get("id"))
        except Exception:
            continue
        if fired and len(fired) == len(info["sample_argv"]):
            covered.add(r["technique_id"])
            r["diagnosis"] = (f"Telemetry gap, not a rule gap: deployed rule(s) {', '.join(sorted(set(fired)))} fire on this "
                              "technique's events in Wazuh's engine, so the events never reached Wazuh. Check the "
                              "Readiness panel on the Offensive HUD (auditd rules loaded? agent active?).")
        else:
            r["diagnosis"] = "Rule gap: no deployed rule fires on this technique's telemetry. See the AI draft."
    return covered


def self_check(kept_results, decisions, cat):
    """Every technique you chose to keep undetected must run and still be reported as MISSED.

    This is a negative control: it proves the dashboard reports attacks that get through,
    instead of silently showing everything green.
    """
    from common.wazuh_api import WazuhAPI, audit_execve_event
    if not decisions:
        return {"status": "no_control", "detail": "No technique is kept undetected, so nothing proves gap reporting works. "
                                                   "Choose \"Keep undetected\" on a proposed rule to create one."}
    ran = {r["technique_id"]: r for r in kept_results}
    if not ran:
        names = ", ".join(sorted(decisions))
        return {"status": "not_run", "techniques": sorted(decisions),
                "detail": f"Run the technique(s) you kept undetected ({names}) from the Offensive HUD, then Run Gap Analysis."}
    detected = [r for r in ran.values() if r["detected"]]
    if detected:
        ev = detected[0].get("evidence") or {}
        return {"status": "broken", "techniques": [r["technique_id"] for r in detected],
                "detail": f"{detected[0]['technique_id']} is kept undetected but was DETECTED ({ev.get('source')}: "
                          f"{ev.get('rule_name')}). A rule now matches it, or alerts are being matched to the wrong "
                          "technique. Coverage numbers can't be trusted until this is explained."}
    firing = {}
    try:
        api = WazuhAPI()
        for tech in ran:
            for argv in cat.get(tech, {}).get("sample_argv") or []:
                rule, token = api.logtest(audit_execve_event(argv))
                api.end_logtest_session(token)
                if int(rule.get("level", 0) or 0) > 0:
                    firing.setdefault(tech, set()).add(rule.get("id"))
    except Exception:
        pass
    if firing:
        tech, ids = next(iter(firing.items()))
        return {"status": "warning", "techniques": sorted(firing),
                "detail": f"{tech} is kept undetected, but deployed rule(s) {', '.join(sorted(ids))} now match its telemetry; "
                          "it will show as detected on its next run."}
    names = ", ".join(f"{t} ({r['executions']} run(s))" for t, r in sorted(ran.items()))
    not_run = sorted(set(decisions) - set(ran))
    return {"status": "ok", "techniques": sorted(ran),
            "detail": f"Kept undetected and correctly reported as MISSED: {names}. Gap reporting works."
                      + (f" Not run yet: {', '.join(not_run)}." if not_run else "")}


def test_all_drafts(cat):
    """Re-tests every Wazuh draft on disk so results reflect the current manager ruleset."""
    try:
        from common.wazuh_api import WazuhAPI
        api = WazuhAPI()
    except Exception as e:
        return {}, f"Wazuh API unavailable: {e}"
    tests = {}
    for name in sorted(os.listdir(DRAFTS_DIR)):
        if not name.endswith("_auto_wazuh.xml"):
            continue
        tech_key = name[: -len("_auto_wazuh.xml")]
        tech = next((t for t in cat if t.replace(".", "_").lower() == tech_key), tech_key.upper().replace("_", "."))
        try:
            with open(os.path.join(DRAFTS_DIR, name)) as f:
                xml = f.read()
        except FileNotFoundError:
            continue   # removed meanwhile (e.g. Clear Data)
        try:
            info = cat.get(tech, {})
            tests[name] = {"technique_id": tech, **test_wazuh_draft(api, tech, xml, info.get("sample_argv"), info.get("variant_argv"))}
        except Exception as e:
            tests[name] = {"technique_id": tech, "status": "error", "detail": f"{type(e).__name__}: {e}"}
    return tests, None


# ---------------------------------------------------------------------------- main

def append_history(report):
    entry = {
        "generated_at": report["generated_at"],
        "total": report["total_emulations"],
        "detected": report["detected_count"],
        "coverage_pct": report["coverage_pct"],
        "mttd_seconds": report["mttd_seconds"],
        "techniques": {r["technique_id"]: r["detected"] for r in report["results"]},
        "self_check": report["self_check"]["status"],
    }
    with open(HISTORY_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")


async def main(draft: bool = True, only: str = None):
    """Full analysis. only=TECHNIQUE: just (re)draft and test that technique's rule (HUD "Regenerate")."""
    print("=== PURPLE TEAM PLATFORM - VALIDATION ENGINE ===")
    os.makedirs(DRAFTS_DIR, exist_ok=True)
    try:   # an interrupted earlier analysis may have left a test draft on the manager
        from common.wazuh_api import WazuhAPI
        from validation.wazuh_deploy import cleanup_stale_drafts
        await asyncio.to_thread(cleanup_stale_drafts, WazuhAPI(), print)
    except Exception as e:
        print(f"[!] Could not check the manager for leftover drafts: {e}")
    os.makedirs(os.path.dirname(REPORT_PATH), exist_ok=True)
    cat = catalog()
    from validation.decisions import load as load_decisions
    from validation.wazuh_deploy import adopted_techniques
    decisions = load_decisions()
    adopted = adopted_techniques()

    executions = load_executions()
    all_results = correlate(executions, load_sensor_alerts())
    for r in all_results:
        r["kept_undetected"] = decisions.get(r["technique_id"])
        r["adopted_rule"] = adopted.get(r["technique_id"])
    kept = [r for r in all_results if r["in_catalog"] and r["kept_undetected"]]
    results = [r for r in all_results if r["in_catalog"] and not r["kept_undetected"]]   # scored techniques
    retired = [r for r in all_results if not r["in_catalog"]]
    missed = [r["technique_id"] for r in results if not r["detected"]]
    print(f"[*] {len(executions)} executions, {len(results)} scored techniques, {len(missed)} missed, "
          f"{len(kept)} kept undetected" + (f", {len(retired)} retired IDs ignored" if retired else ""))

    # Diagnose every miss (scored + kept): telemetry gap (a rule exists) vs rule gap (needs a rule)
    covered = await asyncio.to_thread(diagnose_misses, results + kept, cat)
    if covered:
        print(f"[*] Telemetry gaps (deployed rules already detect them): {', '.join(sorted(covered))}")

    # Propose a rule for every rule gap, including techniques you kept undetected, so you can
    # always see what you declined. Nothing is deployed: you decide on the Validation HUD.
    candidates = missed + [r["technique_id"] for r in kept if not r["detected"]]
    if only:
        candidates = [only]
    has_draft = lambda t: any(n.startswith(os.path.basename(draft_base(t)) + ".") or n.startswith(os.path.basename(draft_base(t)) + "_")
                              for n in os.listdir(DRAFTS_DIR))
    to_draft = [] if not draft else [t for t in candidates if t not in adopted and t not in covered and not has_draft(t)]
    ai_errors, model = [], None
    if to_draft:
        async with aiohttp.ClientSession(timeout=AI_TIMEOUT) as session:
            model = RULE_MODEL
            for tech in to_draft:
                info = cat.get(tech, {})
                if not info.get("sample_argv"):
                    print(f"[=] {tech}: no process telemetry; detection relies on: {info.get('detection')}")
                    continue
                print(f"[*] Drafting a rule proposal for {tech} with {model}...")
                content, error = await draft_remediation_rules(session, model, tech, info)
                if error:
                    print(f"[!] {tech}: {error}")
                    ai_errors.append(f"{tech}: {error}")
                    continue
                for problem in save_drafts(tech, content):
                    print(f"[!] {tech}: {problem}")
                    ai_errors.append(f"{tech}: {problem}")

    check = await asyncio.to_thread(self_check, kept, decisions, cat)
    print(f"[*] Self-check: {check['status']} - {check['detail']}")

    print("[*] Testing proposed Wazuh rules with logtest...")
    draft_tests, api_error = await asyncio.to_thread(test_all_drafts, cat)
    if api_error:
        ai_errors.append(api_error)
    for name, t in draft_tests.items():
        print(f"    {name}: {t['status']} - {t.get('detail', '')}")

    delays = [r["evidence"]["delay_seconds"] for r in results if r["detected"] and r.get("evidence")]
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "detection_window_minutes": DETECTION_WINDOW.total_seconds() / 60,
        "total_emulations": len(results),
        "detected_count": len(results) - len(missed),
        "gap_count": len(missed),
        "coverage_pct": round(100 * (len(results) - len(missed)) / len(results), 1) if results else 0.0,
        "mttd_seconds": round(sum(delays) / len(delays), 1) if delays else None,
        "results": results,
        "kept": kept,
        "decisions": decisions,
        "self_check": check,
        "retired": retired,
        "catalog": [{"id": t, "name": i.get("name"), "tactic": i.get("tactic"), "kept_undetected": t in decisions}
                    for t, i in cat.items()],
        "draft_tests": draft_tests,
        "rule_model": model,
        "ai_errors": ai_errors,
    }
    with open(REPORT_PATH, "w") as f:
        json.dump(report, f, indent=4)
    if not only:
        append_history(report)
    print(f"=== VALIDATION COMPLETE: {report['detected_count']}/{report['total_emulations']} detected ===")


if __name__ == "__main__":
    # --no-drafts: coverage check only (no LLM drafting), e.g. right after running attacks
    # --only T1049: (re)draft and test just that technique (used by the HUD's "Regenerate")
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
    sys.exit(asyncio.run(main(draft="--no-drafts" not in sys.argv, only=only)))
