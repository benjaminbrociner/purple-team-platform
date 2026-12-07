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
    t = {"name": "WS01", "host": "10.10.10.21", "mode": "ssh", "user": "lab", "port": 2222, "key": "/srv/lab/.ssh/k"}
    argv = T.ssh_argv(t, "whoami && id")
    assert argv[0] == "ssh"                          # no sshpass without a password
    assert "lab@10.10.10.21" in argv and argv[-1] == "whoami && id"
    assert "-p" in argv and "2222" in argv and "/srv/lab/.ssh/k" in argv
    assert "BatchMode=yes" in argv                   # key auth -> never prompt
    # the destination can't be read as an option
    assert not argv[-2].startswith("-")
    assert T.ssh_env(t) is None


def test_password_never_on_the_command_line():
    t = {"name": "WS01", "host": "10.0.0.5", "mode": "ssh", "user": "lab", "password": "pw"}
    argv = T.ssh_argv(t, "id")
    assert argv[:2] == ["sshpass", "-e"] and "BatchMode=no" in argv
    assert "pw" not in argv                          # `ps` shows argv to every local user
    assert T.ssh_env(t)["SSHPASS"] == "pw"


# ---- scope: only lab address space, small ranges, keys from ~/.ssh ---------------

@pytest.mark.parametrize("host", ["10.10.10.5", "192.168.1.0/24", "172.16.5.9", "100.101.102.103", "127.0.0.1",
                                  "fd00::5", "10.0.0.0/30"])
def test_lab_addresses_are_in_scope(host):
    assert T.scope_problem(host) is None


@pytest.mark.parametrize("host", ["8.8.8.8", "0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/16", "2001:db8::1",
                                  "1.1.1.0/24", "172.32.0.1"])
def test_public_or_huge_targets_are_out_of_scope(host):
    assert T.scope_problem(host)


def test_ssh_target_must_be_a_single_host(store):
    with pytest.raises(T.TargetError, match="single host"):
        store.add_target({"name": "net", "host": "10.0.0.0/24", "mode": "ssh", "user": "lab", "password": "x"})


def test_public_target_rejected_on_add(store):
    with pytest.raises(T.TargetError, match="outside lab"):
        store.add_target({"name": "pub", "host": "8.8.8.8", "mode": "local"})


def test_hostname_must_resolve_into_lab_space(monkeypatch):
    fake = {"lab-vm": "10.0.0.7", "evil.example": "203.0.113.9"}
    monkeypatch.setattr(T.socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", (fake[h], 0))])
    assert T.resolve_in_scope("lab-vm") == (True, "")
    ok, why = T.resolve_in_scope("evil.example")
    assert not ok and "203.0.113.9" in why


def test_key_path_must_be_inside_ssh_dir(store, tmp_path, monkeypatch):
    home_ssh = tmp_path / ".ssh"
    home_ssh.mkdir()
    monkeypatch.setattr(T, "ssh_dir", lambda: home_ssh)
    ok = {"name": "vm", "host": "10.0.0.5", "mode": "ssh", "user": "lab", "key": str(home_ssh / "lab_key")}
    assert store.add_target(ok)["key"] == str(home_ssh / "lab_key")
    for bad in ["/etc/shadow", str(home_ssh / ".." / "secret"), "relative/key"]:
        with pytest.raises(T.TargetError):
            store.add_target({**ok, "key": bad})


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
