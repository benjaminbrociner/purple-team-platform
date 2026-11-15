"""Every tool a Wazuh rule names by audit.exe must really run as that exe on this host.

audit.exe is what the kernel actually executed, which is often NOT the command's name:
scripts run their interpreter (ufw -> python3, adduser -> perl, which -> dash) and
symlinks resolve elsewhere (pkill -> pgrep, iptables -> xtables-nft-multi, awk -> mawk).
On 2026-11-15 eight rules were silently blind this way while their logtest cases passed.
Rules that care about the invoked name should use audit.command instead (see the
comment on those rules in local_rules.xml).
"""

import re
import shutil
from pathlib import Path

import pytest

from common.wazuh_api import resolve_exec

ROOT = Path(__file__).resolve().parent.parent
SEARCH_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
RULES = (ROOT / "rules/wazuh/local_rules.xml").read_text()


def exe_rules():
    for rid, body in re.findall(r'<rule id="(\d+)"(.*?)</rule>', RULES, re.S):
        m = re.search(r'<field name="audit\.exe" type="pcre2">([^<]+)</field>', body)
        if m:
            yield rid, m.group(1)


def named_tools(pattern):
    return re.findall(r"[A-Za-z0-9_.+-]+", re.sub(r"[\\$^()|/]", " ", pattern))


CASES = [(rid, pattern, tool) for rid, pattern in exe_rules() for tool in named_tools(pattern)
         if shutil.which(tool, path=SEARCH_PATH)]


def test_there_are_installed_tools_to_check():
    assert len(CASES) > 20


@pytest.mark.parametrize("rid,pattern,tool", CASES, ids=[f"{r}-{t}" for r, _, t in CASES])
def test_rule_exe_regex_matches_what_really_runs(rid, pattern, tool):
    exe, _, _ = resolve_exec([tool])
    assert re.search(pattern, exe), (
        f"rule {rid}: `{tool}` really runs {exe}, which {pattern!r} doesn't match; "
        f"key the rule on audit.command instead (or add the real exe)")
