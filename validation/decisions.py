"""Your decisions about techniques that get through (rules/gap_decisions.yml).

    keep_undetected  You reviewed the proposed rule and chose NOT to add it: an accepted gap.
                     The technique is left out of coverage %, and the validation self-check
                     requires it to keep showing as MISSED (proof that gap reporting works).

Managed from the Validation HUD ("Keep undetected" / "Decide again"); the file is versioned
with the project so the reasons stay documented.
"""

import logging
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)
_last_good = {}   # used if the file is ever unreadable, so HUDs and deploys don't break

ROOT = Path(__file__).resolve().parent.parent
DECISIONS_FILE = ROOT / "rules/gap_decisions.yml"
HEADER = """# Techniques you chose to keep UNDETECTED (accepted gaps), managed from the Validation HUD.
# Each one must keep showing as MISSED: the validation self-check fails if one gets detected.
# Remove an entry (or click "Decide again" on the HUD) to get a rule proposal again.
"""


def load() -> dict:
    """{technique: {"decision": "keep_undetected", "reason": str, "decided_at": str}}"""
    global _last_good
    if not DECISIONS_FILE.exists():
        _last_good = {}
        return {}
    try:
        data = yaml.safe_load(DECISIONS_FILE.read_text()) or {}
        if not isinstance(data, dict):
            raise ValueError("top level is not a mapping")
    except (yaml.YAMLError, ValueError, OSError) as e:
        logger.error(f"{DECISIONS_FILE} is unreadable ({e}); using the last good copy")
        return dict(_last_good)
    _last_good = {str(k): v for k, v in (data.get("decisions") or {}).items()
                  if isinstance(v, dict) and v.get("decision") == "keep_undetected"}
    return dict(_last_good)


def _save(decisions: dict):
    """Atomic write: readers (HUD polls, deploy tests) never see a half-written file."""
    DECISIONS_FILE.parent.mkdir(parents=True, exist_ok=True)
    body = yaml.safe_dump({"decisions": decisions}, sort_keys=True, allow_unicode=True, width=100)
    fd, tmp = tempfile.mkstemp(dir=DECISIONS_FILE.parent, prefix=".gap_decisions.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(HEADER + body)
        os.replace(tmp, DECISIONS_FILE)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def put(technique: str, entry: dict):
    """Restores an existing decision exactly (same reason and date)."""
    decisions = load()
    decisions[technique] = dict(entry)
    _save(decisions)


def keep_undetected(technique: str, reason: str):
    decisions = load()
    decisions[technique] = {
        "decision": "keep_undetected",
        "reason": (reason or "").strip()[:500] or "No reason given",
        "decided_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }
    _save(decisions)
    return decisions[technique]


def clear(technique: str) -> bool:
    decisions = load()
    if technique not in decisions:
        return False
    del decisions[technique]
    _save(decisions)
    return True


def kept_undetected() -> set:
    return set(load())
