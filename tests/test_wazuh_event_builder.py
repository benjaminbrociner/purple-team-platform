"""The synthesized auditd events used by the Wazuh rule test suite must look like real ones.

If they don't, a rule test can pass while production picks a different rule: on
2026-11-15 the built-in 92603 (needs audit.file.name, which only the PATH record provides)
claimed every real scp event, while the PATH-less test events let our T1570 rule win.
"""

import os
import re
import shutil

import pytest

from common.wazuh_api import audit_execve_event, resolve_exec


def records(event):
    # Record boundaries are "type=" NOT preceded by a letter (PATH has its own "nametype=").
    return re.split(r"(?<![a-z])type=", event)[1:]


def test_event_has_the_same_records_as_real_auditd():
    ev = audit_execve_event(["scp", "/tmp/x", "u@t:/tmp/"])
    kinds = [r.split()[0] for r in records(ev)]
    assert kinds == ["SYSCALL", "EXECVE", "CWD", "PATH", "PATH", "PROCTITLE"]


def test_path_records_name_the_binary_then_the_loader():
    ev = audit_execve_event(["scp", "/tmp/x", "u@t:/tmp/"])
    paths = [r for r in records(ev) if r.startswith("PATH")]
    assert 'item=0 name="/usr/bin/scp"' in paths[0]
    assert 'item=1 name="/lib64/ld-linux-x86-64.so.2"' in paths[1]


def test_proctitle_is_the_nul_joined_argv_in_hex():
    argv = ["scp", "-o", "BatchMode=yes", "/tmp/x", "u@t:/tmp/"]
    ev = audit_execve_event(argv)
    hexed = ev.split("proctitle=")[1].strip()
    assert bytes.fromhex(hexed).decode() == "\0".join(argv)


@pytest.mark.skipif(os.path.realpath(shutil.which("cp") or "") != "/usr/bin/gnucp", reason="cp is not gnucp here")
def test_gnu_aliased_tools_keep_the_invoked_path_but_the_real_exe():
    # Ubuntu 26.04: `cp` runs /usr/bin/gnucp; PATH shows what was invoked.
    ev = audit_execve_event(["cp", "/etc/passwd", "/tmp/p"])
    assert 'exe="/usr/bin/gnucp"' in ev
    assert 'item=0 name="/usr/bin/cp"' in ev


def test_args_with_spaces_are_hex_encoded_like_auditd():
    ev = audit_execve_event(["sh", "-c", "echo hi"])
    assert 'a2=' + "echo hi".encode().hex().upper() in ev


# ---- binaries are resolved like the kernel does on this host -------------------------


def _installed(name):
    return shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin")


@pytest.mark.skipif(not _installed("pkill"), reason="procps not installed")
def test_symlinked_tool_reports_its_real_exe_but_keeps_the_invoked_name():
    exe, argv, paths = resolve_exec(["pkill", "-f", "x"])
    assert exe == os.path.realpath(_installed("pkill"))          # /usr/bin/pgrep on this host
    assert argv == ["pkill", "-f", "x"] and paths == [_installed("pkill")]
    assert 'comm="pkill"' in audit_execve_event(["pkill", "-f", "x"])


@pytest.mark.skipif(not _installed("ufw"), reason="ufw not installed")
def test_script_runs_its_interpreter_like_the_kernel():
    exe, argv, paths = resolve_exec(["ufw", "disable"])
    interp = argv[0]
    assert exe == os.path.realpath(interp)                        # python3.x
    assert argv[-2:] == [_installed("ufw"), "disable"]            # interpreter, script, args
    assert paths == [_installed("ufw"), interp]
    ev = audit_execve_event(["ufw", "disable"])
    assert len([r for r in records(ev) if r.startswith("PATH")]) == 3   # script, interpreter, loader
    assert 'comm="ufw"' in ev


def test_unknown_tool_falls_back_to_a_usr_bin_guess():
    exe, argv, paths = resolve_exec(["definitely-not-installed-tool", "-x"])
    assert exe == "/usr/bin/definitely-not-installed-tool" and argv[0] == "definitely-not-installed-tool"
