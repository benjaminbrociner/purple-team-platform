"""Tests for attack targets: validation, no SSH-option injection, and command planning."""

import pytest

from offensive import targets as T
from offensive.api import plan_execution


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(T, "TARGETS_FILE", str(tmp_path / "targets.yaml"))
    return T


def test_localhost_is_always_present_and_first(store):
    lst = store.list_targets()
    assert lst[0] == {"name": "localhost", "host": "127.0.0.1", "mode": "local"}


def test_add_validates_and_hides_password(store):
    saved = store.add_target({"name": "WS01", "host": "10.10.10.21", "mode": "ssh",
                              "user": "lab", "password": "s3cret"})
    assert "password" not in saved
    public = [t for t in store.list_targets() if t["name"] == "WS01"][0]
    assert "password" not in public and public["has_password"] is True
    assert store.get_target("WS01")["password"] == "s3cret"      # internal use keeps it


@pytest.mark.parametrize("host", ["10.10.10.5", "10.10.10.0/24", "lab-dc01", "::1", "dc01.lab.local"])
def test_valid_hosts(host):
    assert T.valid_host(host)


@pytest.mark.parametrize("host", ["-oProxyCommand=evil", "", "a b", "10.0.0.1; rm -rf /", "$(whoami)"])
def test_rejects_dangerous_hosts(host):
    assert not T.valid_host(host)


def test_rejects_option_injection_in_user_and_host(store):
    for bad in [{"name": "x", "host": "-oProxyCommand=touch /tmp/pwn", "mode": "ssh", "user": "lab", "key": "/k"},
                {"name": "x", "host": "10.0.0.1", "mode": "ssh", "user": "-oProxyCommand=evil", "key": "/k"}]:
        with pytest.raises(T.TargetError):
            store.add_target(bad)


def test_ssh_argv_is_safe_and_well_formed():
    t = {"name": "WS01", "host": "10.10.10.21", "mode": "ssh", "user": "lab", "port": 2222, "key": "/home/analyst/.ssh/k"}
    argv = T.ssh_argv(t, "whoami && id")
    assert argv[0] == "ssh"                          # no sshpass without a password
    assert "lab@10.10.10.21" in argv and argv[-1] == "whoami && id"
    assert "-p" in argv and "2222" in argv and "/home/analyst/.ssh/k" in argv
    assert "BatchMode=yes" in argv                   # key auth -> never prompt
    # the destination can't be read as an option
    assert not argv[-2].startswith("-")


def test_password_target_uses_sshpass_prefix():
    t = {"name": "WS01", "host": "10.0.0.5", "mode": "ssh", "user": "lab", "password": "pw"}
    argv = T.ssh_argv(t, "id")
    assert argv[:3] == ["sshpass", "-p", "pw"] and "BatchMode=no" in argv


# ---- planning: where does each technique run? --------------------------------

NETWORK = {"id": "T1046", "scope": "network"}
HOST = {"id": "T1082", "scope": "host"}
LOCAL = {"name": "localhost", "host": "127.0.0.1", "mode": "local"}
VM = {"name": "WS01", "host": "10.10.10.21", "mode": "ssh", "user": "lab", "key": "/k"}


def test_network_technique_runs_locally_against_target_ip():
    cmd, shell, remote, where = plan_execution(NETWORK, "nmap -sT {target}", VM)
    assert cmd == "nmap -sT 10.10.10.21" and shell and not remote   # scan FROM this host


def test_host_technique_local_runs_in_shell_here():
    cmd, shell, remote, where = plan_execution(HOST, "whoami", LOCAL)
    assert cmd == "whoami" and shell and not remote


def test_host_technique_on_vm_runs_over_ssh():
    argv, shell, remote, where = plan_execution(HOST, "whoami", VM)
    assert remote and not shell and argv[0] == "ssh" and argv[-1] == "whoami"
    assert "via SSH" in where
