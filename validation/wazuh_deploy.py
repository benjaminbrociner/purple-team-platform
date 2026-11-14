"""Test, deploy and adopt Wazuh rules (shared by scripts/wazuh_rules.py and the Validation HUD).

Rule files (versioned in this project, uploaded to the manager's etc/rules/):
    rules/wazuh/local_rules.xml    -> local_rules.xml           hand-written rules + tuning
    rules/wazuh/adopted_rules.xml  -> purple_adopted_rules.xml  AI drafts you deployed from the HUD

Every deploy: XML check -> back up manager copies -> upload -> full test suite in Wazuh's own
engine (logtest) -> restart manager. Any failure restores the previous files and skips the restart.
"""

import re
import time
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from common.wazuh_api import WazuhAPI, WazuhAPIError, WazuhNotFound, audit_execve_event as ev

ROOT = Path(__file__).resolve().parent.parent
RULE_FILES = {
    "local_rules.xml": ROOT / "rules/wazuh/local_rules.xml",
    "purple_adopted_rules.xml": ROOT / "rules/wazuh/adopted_rules.xml",
}
ADOPTED = RULE_FILES["purple_adopted_rules.xml"]
ADOPTED_ID_RANGE = range(100300, 100500)
ADOPTED_HEADER = """<!--
  Rules adopted from AI drafts via the Validation HUD. Each block was tested in Wazuh before
  deployment: fires on the technique's telemetry and its variants, silent on normal commands.
  Remove a block from the HUD (or delete it here and run scripts/wazuh_rules.py deploy).
-->
"""

# (name, argv, expected rule id or None for "must not alert above level 0", expected MITRE id[, exe])
CASES = [
    # --- must detect ---
    ("T1082 uname",                 ["uname", "-a"],                                   "100200", "T1082"),
    ("T1082 os-release read",       ["cat", "/etc/os-release"],                        "100201", "T1082"),
    ("T1033 whoami",                ["whoami"],                                        "100202", "T1033"),
    ("T1033 id",                    ["id"],                                            "100202", "T1033"),
    ("T1046 nmap",                  ["nmap", "-sT", "-p", "22,80", "127.0.0.1"],       "100210", "T1046"),
    ("T1046 netcat -z",             ["nc", "-zv", "127.0.0.1", "1-1000"],             "100211", "T1046"),
    ("T1552.001 grep password",     ["grep", "-rnI", "password", "/tmp/purple_decoy"], "100220", "T1552.001"),
    ("T1552.001 recursive /etc",    ["grep", "-rnI", "password", "/etc"],              "100221", "T1552.001"),
    ("T1003.008 cat shadow",        ["cat", "/etc/shadow"],                            "100230", "T1003.008"),
    ("T1003.008 unshadow",          ["unshadow", "/etc/passwd", "/etc/shadow"],        "100231", "T1003.008"),
    ("T1136.001 useradd",           ["useradd", "purple_lab_user"],                    "100240", "T1136.001", "/usr/sbin/useradd"),
    ("T1140 base64 -d",             ["base64", "-d"],                                  "100250", "T1140"),
    ("T1070.004 shred",             ["shred", "-u", "/tmp/purple_artifact.log"],       "100260", "T1070.004"),
    ("T1070.003 history wipe",      ["rm", "-f", "/home/analyst/.bash_history"],          "100261", "T1070.003"),
    ("T1070.002 log deletion",      ["rm", "/var/log/auth.log"],                       "100262", "T1070.002"),
    ("T1105 wget to /tmp",          ["wget", "-q", "http://127.0.0.1:8080/x", "-O", "/tmp/purple_tool.bin"], "100270", "T1105"),
    ("T1105 curl -o /dev/shm",      ["curl", "-s", "-o", "/dev/shm/x", "http://e.com/x"], "100270", "T1105"),
    # --- must NOT alert (false-positive guards) ---
    ("FP: grep in /etc/passwd",     ["grep", "analyst", "/etc/passwd"],                   None, None),
    ("FP: passwd reads shadow",     ["passwd", "/etc/shadow"],                         None, None, "/usr/bin/passwd"),
    ("FP: cat a normal file",       ["cat", "README"],                                 None, None),
    ("FP: rm a temp file",          ["rm", "-f", "/tmp/build.o"],                      None, None),
    ("FP: base64 encode",           ["base64", "file.bin"],                            None, None),
    ("FP: curl to stdout",          ["curl", "-s", "https://example.com"],             None, None),
    ("FP: ls",                      ["ls", "-la"],                                     None, None),
]

# Non-audit events: (name, event, location, log_format, expected rule id, expect_alert)
# (Rootcheck tuning can't be replayed by logtest: internal decoder. Use `rootcheck`.)
RAW_CASES = [
    ("Tuning: dpkg half-configured",
     "2026-11-14 10:00:00 status half-configured libfoo:amd64 1.2.3",
     "/var/log/dpkg.log", "syslog", "2904", False),
    ("Tuning: dpkg installed still alerts",
     "2026-11-14 10:00:01 status installed nmap:amd64 7.94",
     "/var/log/dpkg.log", "syslog", "2902", True),
]


def technique_matches(alert_tech: str, executed_tech: str) -> bool:
    return (alert_tech == executed_tech or executed_tech.startswith(alert_tech + ".")
            or alert_tech.startswith(executed_tech + "."))


# ------------------------------------------------------------------------------ tests

def run_tests(api: WazuhAPI, log=print, cases=None) -> bool:
    """Full regression suite against the rules currently on the manager."""
    ok_all = True
    row = lambda name, want, got, ok: log(f"{name[:38]:38} {want:10} {got:10} {'PASS' if ok else 'FAIL'}")
    log(f"{'case':38} {'expected':10} {'got':10} result")
    for case in (CASES if cases is None else cases):
        name, argv, want_id, want_mitre = case[:4]
        exe = case[4] if len(case) > 4 else None
        rule, token = api.logtest(ev(argv, exe=exe))
        api.end_logtest_session(token)
        got_id, level = rule.get("id"), int(rule.get("level", 0) or 0)
        ok = (got_id == want_id and want_mitre in rule.get("mitre", {}).get("id", [])) if want_id else level == 0
        ok_all &= ok
        row(name, str(want_id or "no alert"), f"{got_id}(L{level})" if got_id else "none", ok)

    for name, event, location, log_format, want_id, want_alert in RAW_CASES:
        rule, token = api.logtest(event, log_format=log_format, location=location)
        api.end_logtest_session(token)
        got_id, level = rule.get("id"), int(rule.get("level", 0) or 0)
        ok = got_id == want_id and (level > 0) == want_alert
        ok_all &= ok
        row(name, f"{want_id}{'' if want_alert else '(L0)'}", f"{got_id}(L{level})" if got_id else "none", ok)

    # Every catalog technique: deployed rules must catch the payload AND its variants,
    # except techniques you chose to keep undetected (rules/gap_decisions.yml): those must stay silent.
    from offensive.command_generator import TECHNIQUES
    from validation.decisions import kept_undetected
    kept = kept_undetected()
    for t in TECHNIQUES:
        for kind, argvs in (("sample", t.get("sample_argv")), ("variant", t.get("variant_argv"))):
            for argv in argvs or []:
                rule, token = api.logtest(ev(argv))
                api.end_logtest_session(token)
                mitre = rule.get("mitre", {}).get("id", [])
                level = int(rule.get("level", 0) or 0)
                if t["id"] in kept:
                    # You chose to keep it undetected; a rule that starts matching it breaks the self-check.
                    ok, want = level == 0, "no alert"
                else:
                    ok, want = level > 0 and any(technique_matches(m, t["id"]) for m in mitre), t["id"]
                ok_all &= ok
                row(f"{t['id']} {'KEPT ' if t['id'] in kept else ''}{kind}: {' '.join(argv)}", want,
                    f"{rule.get('id')}(L{rule.get('level', 0)})" if rule.get("id") else "none", ok)

    # Correlation: 4 discovery commands in one session -> burst rule 100203
    token, fired = None, False
    for argv in (["uname", "-a"], ["whoami"], ["id"], ["cat", "/etc/os-release"]):
        rule, token = api.logtest(ev(argv), token=token)
        fired = fired or rule.get("id") == "100203"
    api.end_logtest_session(token)
    ok_all &= fired
    row("Discovery burst (4 in 60s)", "100203", "100203" if fired else "not fired", fired)
    log(f"\n{'ALL PASSED' if ok_all else 'SOME TESTS FAILED'}")
    return ok_all


# ------------------------------------------------------------------------------ deploy

def well_formed(xml: str):
    try:
        ET.fromstring(f"<root>{xml}</root>")  # rule files hold several top-level <group>s
        return True, ""
    except ET.ParseError as e:
        return False, f"{e} (common cause: a double hyphen inside an XML comment)"


def has_rules(xml: str) -> bool:
    return bool(re.search(r"<rule\b", xml))


def cleanup_stale_drafts(api: WazuhAPI, log=print):
    """Removes purple_draft_*.xml test files left on the manager by an interrupted analysis.

    The runner uploads each draft temporarily and deletes it in a `finally`, but a SIGTERM
    (e.g. restarting purple-validation mid-analysis) skips that. A leftover draft would be
    loaded by the next manager restart without having been reviewed.
    """
    items = api.request("GET", "/rules/files?search=purple_draft&limit=500")["data"]["affected_items"]
    for f in items:
        name = f.get("filename", "")
        if name.startswith("purple_draft_") and name.endswith(".xml"):
            api.delete_rule_file(name)
            log(f"Removed leftover test file {name} from the manager")


def _manager_copy(api: WazuhAPI, manager_name: str):
    """Current manager copy of a rule file, or None if it doesn't exist. Unreachable -> raises."""
    try:
        return api.get_rule_file(manager_name)
    except WazuhNotFound:
        return None


def deploy(api: WazuhAPI, log=print) -> bool:
    """Uploads all project rule files, tests, restarts the manager.

    Returns True when the tested rules are on the manager (project and manager agree), even if
    the restart couldn't be confirmed in time. Returns False when nothing was changed or the
    previous rules were restored.
    """
    desired = {}
    for manager_name, path in RULE_FILES.items():
        xml = path.read_text() if path.exists() else ""
        if xml and has_rules(xml):
            ok, err = well_formed(xml)
            if not ok:
                log(f"{path.relative_to(ROOT)} is not well-formed XML: {err}. Nothing was uploaded.")
                return False
            desired[manager_name] = xml
        else:
            desired[manager_name] = None          # nothing to deploy: make sure it's absent

    # Back up the manager's copies first. If Wazuh can't be reached, change nothing.
    try:
        cleanup_stale_drafts(api, log)
        backups = {name: _manager_copy(api, name) for name in RULE_FILES}
    except WazuhAPIError as e:
        log(f"Wazuh API not available ({e}). Nothing was changed.")
        return False

    def restore():
        problems = []
        for manager_name, xml in backups.items():
            try:
                if xml is None:
                    try:
                        api.delete_rule_file(manager_name)
                    except WazuhNotFound:
                        pass
                else:
                    api.put_rule_file(manager_name, xml)
            except Exception as e:
                problems.append(f"{manager_name}: {e}")
        if problems:
            log("!! Could not fully restore the previous rules: " + "; ".join(problems))
            log("!! The manager may be in a mixed state. When Wazuh is reachable again, run:")
            log("!!     .venv/bin/python scripts/wazuh_rules.py deploy")
        return not problems

    try:
        for manager_name, xml in desired.items():
            if xml is not None:
                api.put_rule_file(manager_name, xml)
                log(f"Uploaded {manager_name}")
            elif backups.get(manager_name) is not None:
                api.delete_rule_file(manager_name)
                log(f"Removed {manager_name} from the manager (no rules left)")
        log("Testing with Wazuh logtest...\n")
        passed = run_tests(api, log=log)
    except Exception as e:
        log(f"\nDeploy failed: {e}")
        passed = False

    if not passed:
        if restore():
            log("\nRestored the previous rules. Manager NOT restarted.")
        return False

    log("\nRestarting the Wazuh manager to load the rules for live traffic...")
    try:
        ok = api.restart_manager()
    except Exception as e:
        ok = False
        log(f"Restart request failed: {e}")
    if ok:
        log("Manager running again.")
    else:
        # The tested files ARE on the manager; reverting only the project side would make the
        # two disagree. Keep both, and say so.
        log("!! Rules are uploaded and tested, but the manager restart wasn't confirmed within 2 minutes.")
        log("!! Wazuh loads them as soon as it finishes restarting. Check: docker logs single-node-wazuh.manager-1")
    return True


# ------------------------------------------------------------------------------ adopting drafts

def used_rule_ids() -> set:
    ids = set()
    for path in RULE_FILES.values():
        if path.exists():
            ids.update(int(x) for x in re.findall(r"<rule\b[^>]*\bid=\"(\d+)\"", path.read_text()))
    return ids


def assign_ids(xml: str):
    """Renumbers a draft's rules into free ids in 100300-100499 (fixing internal if_sid refs)."""
    used = used_rule_ids()
    free = (i for i in ADOPTED_ID_RANGE if i not in used)
    old_ids = list(dict.fromkeys(re.findall(r"<rule\b[^>]*\bid=\"(\d+)\"", xml)))
    try:
        mapping = {old: str(next(free)) for old in old_ids}
    except StopIteration:
        raise ValueError("No free rule ids left in 100300-100499")
    xml = re.sub(r"<rule\b[^>]*>", lambda m: re.sub(r'\bid="(\d+)"', lambda n: f'id="{mapping.get(n.group(1), n.group(1))}"', m.group(0)), xml)
    xml = re.sub(r"<(if_sid|if_matched_sid)>([^<]+)</\1>",
                 lambda m: f"<{m.group(1)}>" + ", ".join(mapping.get(x.strip(), x.strip()) for x in m.group(2).split(",")) + f"</{m.group(1)}>",
                 xml)
    return xml, list(mapping.values())


def adopted_techniques() -> dict:
    """{technique: {"ids": [...], "adopted_at": str, "note": str}} from adopted_rules.xml."""
    if not ADOPTED.exists():
        return {}
    out = {}
    for m in re.finditer(r"<!-- BEGIN (\S+) adopted (\S+) (.*?) -->(.*?)<!-- END \1 -->", ADOPTED.read_text(), re.S):
        out[m.group(1)] = {"adopted_at": m.group(2), "note": m.group(3),
                           "ids": re.findall(r"<rule\b[^>]*\bid=\"(\d+)\"", m.group(4))}
    return out


def _write_adopted(blocks: str):
    ADOPTED.parent.mkdir(parents=True, exist_ok=True)
    ADOPTED.write_text(ADOPTED_HEADER + blocks.strip() + ("\n" if blocks.strip() else ""))


def _current_blocks() -> str:
    if not ADOPTED.exists():
        return ""
    text = ADOPTED.read_text()
    return text[len(ADOPTED_HEADER):] if text.startswith(ADOPTED_HEADER) else text


def adopt(api: WazuhAPI, tech: str, draft_xml: str, note: str, log=print) -> bool:
    """Adds a tested draft to adopted_rules.xml and deploys. Reverts the file on failure."""
    if tech in adopted_techniques():
        log(f"{tech} already has an adopted rule; remove it first.")
        return False
    xml, ids = assign_ids(draft_xml)
    note = re.sub(r"-{2,}", "-", note.replace(">", ""))[:200]   # safe inside an XML comment
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    block = f"<!-- BEGIN {tech} adopted {stamp} {note} -->\n{xml.strip()}\n<!-- END {tech} -->\n"
    before = ADOPTED.read_text() if ADOPTED.exists() else None
    _write_adopted(_current_blocks() + "\n" + block)
    log(f"Added {tech} to rules/wazuh/adopted_rules.xml as rule id(s) {', '.join(ids)}")
    try:
        ok = deploy(api, log=log)
    except Exception as e:
        log(f"Deploy error: {e}")
        ok = False
    if ok:
        return True
    if before is None:
        ADOPTED.unlink(missing_ok=True)
    else:
        ADOPTED.write_text(before)
    log(f"Reverted rules/wazuh/adopted_rules.xml (adoption of {tech} undone).")
    return False


def remove_adopted(api: WazuhAPI, tech: str, log=print) -> bool:
    before = ADOPTED.read_text() if ADOPTED.exists() else ""
    blocks, n = re.subn(rf"<!-- BEGIN {re.escape(tech)} adopted .*?<!-- END {re.escape(tech)} -->\n?", "", _current_blocks(), flags=re.S)
    if not n:
        log(f"No adopted rule for {tech}.")
        return False
    _write_adopted(blocks)
    log(f"Removed {tech} from rules/wazuh/adopted_rules.xml")
    try:
        ok = deploy(api, log=log)
    except Exception as e:
        log(f"Deploy error: {e}")
        ok = False
    if ok:
        return True
    ADOPTED.write_text(before)
    log("Deploy failed; restored rules/wazuh/adopted_rules.xml.")
    return False


# ------------------------------------------------------------------------------ rootcheck

def rootcheck_check(api: WazuhAPI, agent: str = "001", wait: int = 600, log=print) -> bool:
    """Runs a real rootcheck scan and reports container-layer vs host findings."""
    api.request("PUT", f"/rootcheck?agents_list={agent}")
    log(f"Rootcheck scan started on agent {agent} - waiting for it to finish...")
    deadline = time.time() + wait
    while time.time() < deadline:
        time.sleep(15)
        last = api.request("GET", f"/rootcheck/{agent}/last_scan")["data"]["affected_items"][0]
        if last.get("end") and last.get("start") and last["end"] >= last["start"]:
            break
    items = api.request("GET", f"/rootcheck/{agent}?limit=500&search=" + urllib.parse.quote("written permissions"))["data"]["affected_items"]
    container = [i for i in items if "/var/lib/containerd/" in i.get("log", "") or "/var/lib/docker/" in i.get("log", "")]
    log(f"Rootcheck findings: {len(items)} world-writable, {len(container)} inside container layers (tuned to level 0)")
    log("Those still exist in the rootcheck database (evidence kept) but no longer raise alerts.")
    return True
