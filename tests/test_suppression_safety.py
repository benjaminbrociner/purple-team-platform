"""rules/suppressions.yml must never hide an attack.

Validation only counts alerts that are NOT suppressed, so one over-broad entry would
silently lower detection coverage and blind the SOC dashboard. These tests check every
entry against every command line in the offensive catalog, plus attacker-style variants,
and that the known benign noise is still caught (so a refactor can't quietly undo tuning).
"""

import re
from pathlib import Path

import pytest

from defensive.suppression import Suppressor
from offensive.command_generator import TECHNIQUES

ROOT = Path(__file__).resolve().parent.parent
SUPPRESSOR = Suppressor(str(ROOT / "rules/suppressions.yml"))
WAZUH_ENTRIES = [e for e in SUPPRESSOR.entries if e["source"] == "Wazuh"]


def wazuh_alert(rule_id, argv):
    # Wazuh's audit decoder only exposes a0..a7, so model exactly that.
    execve = {f"a{i}": a for i, a in enumerate(argv[:8])}
    return {"source": "Wazuh", "payload": {"rule": {"id": str(rule_id)},
                                           "data": {"audit": {"execve": execve}}}}


def _argvs(value):
    if not value:
        return []
    return [value] if isinstance(value[0], str) else [a for a in value if a]


CATALOG_ARGVS = [(t["id"], argv) for t in TECHNIQUES
                 for argv in _argvs(t.get("sample_argv")) + _argvs(t.get("variant_argv"))]


def _conditional(entry):
    """Entries with match/match_any conditions only hide SOME alerts of their rules;
    blanket entries (rule/signature id only) hide every alert of those rules."""
    return bool(entry["match"] or entry["match_any"])


# ---- the catalog is never suppressed ---------------------------------------------

def test_catalog_has_command_lines_to_check():
    assert len(CATALOG_ARGVS) > 100


@pytest.mark.parametrize("entry", [e for e in WAZUH_ENTRIES if e["rule_ids"] and _conditional(e)],
                         ids=lambda e: e["id"])
def test_no_entry_hides_a_catalog_command_line(entry):
    # Worst case: pretend the catalog command fired one of the very rules this entry targets.
    hidden = [(tech, " ".join(argv), rid) for tech, argv in CATALOG_ARGVS for rid in entry["rule_ids"]
              if SUPPRESSOR.match(wazuh_alert(rid, argv)) is entry]
    assert not hidden, f"{entry['id']} would hide catalog commands: {hidden[:5]}"


def _catalog_detection_ids():
    ids = set()
    for t in TECHNIQUES:
        ids |= {int(x) for x in re.findall(r"\b(\d{3,7})\b", t.get("detection") or "")}
    suricata = (ROOT / "rules/suricata/local.rules").read_text()
    ids |= {int(x) for x in re.findall(r"\bsid:(\d+);", suricata)}
    return ids


def test_blanket_entries_dont_cover_catalog_detection_rules():
    """Entries matched only by rule id / signature id hide EVERY alert of that rule,
    so those ids must not be ones that detect a catalog technique."""
    detection_ids = _catalog_detection_ids()
    for e in SUPPRESSOR.entries:
        if _conditional(e):
            continue
        overlap = ({int(r) for r in e["rule_ids"]} | set(e["signature_ids"])) & detection_ids
        assert not overlap, f"{e['id']} blanket-suppresses detection rule(s) {sorted(overlap)}"


# ---- attacker variants of the suppressed noise still alert -------------------------

MUST_ALERT = [
    ("100200", "uname -a"), ("100200", "uname -r"), ("100200", "uname"), ("100200", "uname -s -n"),
    ("100202", "id"), ("100202", "id -un"), ("100202", "id -u root"), ("100202", "whoami"),
    ("92604", "ps aux"), ("92604", "ps -ef"),
    ("92604", "/bin/ps -axwwo pid= -o ppid= -o user= -o args="),
    ("92604", "/usr/bin/ps -ax -o pid=,ppid=,pcpu=,pmem=,command= -U 0"),
    ("100284", "getent passwd"), ("100284", "/usr/bin/getent passwd"), ("100284", "getent passwd 0"),
    ("100284", "getent passwd 1001"), ("100284", "getent passwd 1000 0"), ("100284", "getent group"),
    ("100282", "find /etc -name *.conf"), ("100282", "find /etc/debuginfod -name *.urls -print0 -delete"),
    ("100282", "find /etc/debuginfod -name *.key -print0"), ("100282", "find /etc/dracut.conf.d -name *.conf"),
    ("92601", "python3 /tmp/purple_py.ABC.py"), ("92601", "python3 /tmp/stage2.py"),
    ("92601", "python3 /tmp/.hidden/x.py"), ("92601", "python3 /tmp/claude-1001/x.py"),
    ("100600", "/bin/bash /tmp/evil.sh"),
]

KNOWN_NOISE = [
    ("92604", "/bin/ps -axwwo pid= -o ppid= -o rss= -o comm=", "desktop-app-process-monitor"),
    ("92604", "/usr/bin/ps -ax -o pid=,ppid=,pcpu=,pmem=,command=", "vscode-process-explorer"),
    ("100284", "/usr/bin/getent passwd 1000", "own-account-lookup"),
    ("100200", "uname -s", "editor-platform-probe"), ("100200", "uname -m", "editor-platform-probe"),
    ("100200", "uname -rs", "editor-platform-probe"),
    ("100202", "id -u", "login-shell-uid-check"),
    ("100282", "find /etc/debuginfod -name *.certpath -print0", "debuginfod-profile-script"),
    ("100282", "find /etc/debuginfod -name *.urls -print0", "debuginfod-profile-script"),
    ("100282", "find /etc/dracut.conf.d -maxdepth 1 -type f -iname crypt-public-key*.gpg",
     "dracut-initramfs-gpg-lookup"),
    ("92601", "python3 /tmp/claude-1000/-home-user-project/x/scratchpad/t.py", "editor-tool-scratchpad"),
    ("100600", "/bin/bash /usr/bin/ldd /tmp/claude-1000/-home-user/x/sc", "editor-tool-scratchpad"),
]

SURICATA_NOISE_AND_ATTACKS = [
    # (signature, dest_ip, dest_port, expected entry id or None)
    (2056212, "192.168.1.50", "631", "lan-printer-discovery"),
    (2056212, "10.0.0.20", "631", "lan-printer-discovery"),
    (2056212, "203.0.113.9", "631", None),          # IPP to a public address still alerts
    (2056212, "192.168.1.50", "8631", None),
]


@pytest.mark.parametrize("sid,dest_ip,dest_port,entry_id", SURICATA_NOISE_AND_ATTACKS)
def test_printer_discovery_only_on_the_local_network(sid, dest_ip, dest_port, entry_id):
    alert = {"source": "Suricata", "payload": {"alert": {"signature_id": sid}, "dest_ip": dest_ip,
                                               "dest_port": int(dest_port)}}
    entry = SUPPRESSOR.match(alert)
    assert (entry and entry["id"]) == entry_id


@pytest.mark.parametrize("rule_id,cmd", MUST_ALERT)
def test_attacker_variants_still_alert(rule_id, cmd):
    assert SUPPRESSOR.match(wazuh_alert(rule_id, cmd.split())) is None


@pytest.mark.parametrize("rule_id,cmd,entry_id", KNOWN_NOISE)
def test_known_noise_is_still_suppressed(rule_id, cmd, entry_id):
    entry = SUPPRESSOR.match(wazuh_alert(rule_id, cmd.split()))
    assert entry is not None and entry["id"] == entry_id


# ---- hygiene -----------------------------------------------------------------------

def test_every_entry_documents_why_and_when():
    import yaml
    raw = yaml.safe_load((ROOT / "rules/suppressions.yml").read_text())["suppressions"]
    assert len(raw) == len(SUPPRESSOR.entries) > 0
    for e in raw:
        assert e.get("reason") and len(str(e["reason"]).split()) >= 8, f"{e['id']}: explain the evidence"
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(e.get("added", ""))), f"{e['id']}: missing 'added' date"
    assert len({e["id"] for e in raw}) == len(raw), "duplicate suppression ids"
