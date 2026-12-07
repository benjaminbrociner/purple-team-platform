"""Attack targets for the offensive engine.

A target is either:
  - local   : run host-based techniques on THIS PC (the default, "localhost").
  - ssh     : run host-based techniques ON a remote VM over SSH, so the VM's own
              auditd + Wazuh agent produce the telemetry.

Network-facing techniques (nmap, SSH brute force) always run FROM this host against the
target's IP, whatever its mode -- that's how network recon works.

Saved targets live in offensive/targets.yaml (gitignored: it can hold an SSH password).
The API never returns the password; `localhost` is always available and isn't stored.

Scope: targets are limited to lab address space (private, loopback, link-local and CGNAT
ranges), CIDR ranges to at most /24 (IPv6: /120), and hostnames must resolve into that
space when a technique runs. SSH key paths must be inside the service account's ~/.ssh.
"""

import ipaddress
import os
import re
import shutil
import socket
import tempfile
from pathlib import Path

import yaml

TARGETS_FILE = os.path.join(os.path.dirname(__file__), "targets.yaml")

NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-]{1,40}$")
USER_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._\-]{0,31}$")        # not starting with '-'
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.(?!-)[A-Za-z0-9-]{1,63})*$")

LOCALHOST = {"name": "localhost", "host": "127.0.0.1", "mode": "local"}

# Lab address space: the only places this engine may attack.
LAB_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",       # RFC 1918
    "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",      # loopback, link-local, CGNAT (e.g. Tailscale)
    "::1/128", "fc00::/7", "fe80::/10",                     # IPv6 loopback, ULA, link-local
)]
MIN_PREFIX = {4: 24, 6: 120}           # a CIDR target covers at most 256 addresses


class TargetError(ValueError):
    pass


def in_lab_space(addr) -> bool:
    addr = ipaddress.ip_address(addr) if not isinstance(addr, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else addr
    return any(addr.version == n.version and addr in n for n in LAB_NETWORKS)


def valid_host(host: str) -> bool:
    """IPv4 (optionally /CIDR), IPv6, or a hostname. Never something starting with '-'."""
    if not host or host.startswith("-"):
        return False
    try:
        ipaddress.ip_network(host, strict=False)   # accepts plain IPs and CIDR
        return True
    except ValueError:
        return bool(HOSTNAME_RE.match(host))


def scope_problem(host: str, allow_cidr: bool = True):
    """Why `host` is outside the lab scope, or None. IP literals and CIDRs only (no DNS)."""
    try:
        net = ipaddress.ip_network(host, strict=False)
    except ValueError:
        return None                                 # a hostname: checked by resolve_in_scope()
    if "/" in host:
        if not allow_cidr:
            return "An SSH target must be a single host, not a range."
        if net.prefixlen < MIN_PREFIX[net.version]:
            return f"Range {host} is too large: at most /{MIN_PREFIX[net.version]}."
    if not (in_lab_space(net.network_address) and in_lab_space(net.broadcast_address)):
        return f"{host} is outside lab address space (private, loopback, link-local, CGNAT ranges only)."
    return None


def resolve_in_scope(host: str):
    """(ok, reason). Hostnames must resolve, and only to lab addresses."""
    problem = scope_problem(host)
    if problem:
        return False, problem
    try:
        ipaddress.ip_network(host, strict=False)
        return True, ""
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False, f"Target hostname {host!r} does not resolve."
    outside = sorted({i[4][0] for i in infos if not in_lab_space(i[4][0].split("%")[0])})
    if outside:
        return False, f"{host} resolves to {', '.join(outside)}, outside lab address space."
    return True, ""


def ssh_dir() -> Path:
    return Path.home() / ".ssh"


def check_key_path(key: str) -> str:
    """The key path, if it points inside ~/.ssh of the account the engine runs as."""
    path = Path(os.path.expanduser(key))
    if not path.is_absolute():
        raise TargetError("SSH key: use an absolute path (or ~/.ssh/...).")
    real, allowed = Path(os.path.realpath(path)), Path(os.path.realpath(ssh_dir()))
    if allowed not in real.parents:
        raise TargetError(f"SSH key must be inside {ssh_dir()}.")
    return key


def _validate(t: dict) -> dict:
    name = str(t.get("name", "")).strip()
    host = str(t.get("host", "")).strip()
    mode = t.get("mode", "ssh")
    if not NAME_RE.match(name):
        raise TargetError("Name: use letters, numbers, spaces, . _ - (max 40).")
    if name.lower() == "localhost":
        raise TargetError("'localhost' is reserved.")
    if not valid_host(host):
        raise TargetError(f"Host {host!r} is not a valid IP, CIDR or hostname.")
    if mode not in ("local", "ssh"):
        raise TargetError("Mode must be 'local' or 'ssh'.")
    problem = scope_problem(host, allow_cidr=(mode != "ssh"))
    if problem:
        raise TargetError(problem)
    clean = {"name": name, "host": host, "mode": mode}
    if mode == "ssh":
        user = str(t.get("user", "")).strip()
        if not USER_RE.match(user):
            raise TargetError("SSH user: letters, numbers, . _ - (not starting with '-').")
        port = t.get("port", 22)
        try:
            port = int(port)
            assert 1 <= port <= 65535
        except (TypeError, ValueError, AssertionError):
            raise TargetError("SSH port must be 1-65535.")
        clean.update(user=user, port=port)
        key = str(t.get("key", "")).strip()
        password = str(t.get("password", "")).strip()
        if key:
            clean["key"] = check_key_path(key)
        if password:
            clean["password"] = password
        if not key and not password:
            raise TargetError("An SSH target needs a key path or a password.")
    return clean


def _load_raw() -> list:
    if not os.path.exists(TARGETS_FILE):
        return []
    try:
        data = yaml.safe_load(open(TARGETS_FILE).read()) or {}
    except (yaml.YAMLError, OSError):
        return []
    return [t for t in (data.get("targets") or []) if isinstance(t, dict)]


def _save_raw(targets: list):
    body = yaml.safe_dump({"targets": targets}, sort_keys=False, allow_unicode=True)
    header = ("# Attack targets for the offensive engine (managed from the Offensive HUD).\n"
              "# Gitignored: may contain an SSH password. Prefer key-based auth.\n")
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(TARGETS_FILE), prefix=".targets.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(header + body)
        os.chmod(tmp, 0o600)                 # it can hold a password
        os.replace(tmp, TARGETS_FILE)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def list_targets(include_secrets: bool = False) -> list:
    """All targets, localhost first. Secrets (password) stripped unless asked."""
    out = [dict(LOCALHOST)]
    for t in _load_raw():
        try:
            t = _validate(t)
        except TargetError:
            continue
        t["has_password"] = bool(t.get("password"))
        if not include_secrets:
            t.pop("password", None)
        out.append(t)
    return out


def get_target(name: str) -> dict:
    if not name or name.lower() == "localhost":
        return dict(LOCALHOST)
    for t in _load_raw():
        try:
            t = _validate(t)
        except TargetError:
            continue
        if t["name"] == name:
            return t
    raise TargetError(f"Unknown target {name!r}.")


def add_target(t: dict) -> dict:
    clean = _validate(t)
    ok, why = resolve_in_scope(clean["host"])
    if not ok:
        raise TargetError(why)
    targets = [x for x in _load_raw() if str(x.get("name", "")).strip() != clean["name"]]
    targets.append(clean)
    _save_raw(targets)
    return {k: v for k, v in clean.items() if k != "password"}


def remove_target(name: str) -> bool:
    targets = _load_raw()
    kept = [x for x in targets if str(x.get("name", "")).strip() != name]
    if len(kept) == len(targets):
        return False
    _save_raw(kept)
    return True


# --------------------------------------------------------------------------- SSH

def ssh_available_for(target: dict):
    """Returns (ok, reason). Password auth needs sshpass installed."""
    if target.get("password") and not shutil.which("sshpass"):
        return False, "This target uses a password, but 'sshpass' isn't installed (sudo apt install sshpass), or switch to a key."
    return True, ""


def ssh_argv(target: dict, remote_command: str) -> list:
    """Builds the argv to run `remote_command` on the target over SSH.

    Host and user are validated (never starting with '-'), so they can't be read as ssh
    options. The remote command is passed as a single argument and runs in the VM's shell.
    A password is never put on the command line (visible to every local user in `ps`):
    `sshpass -e` reads it from the SSHPASS environment variable, see ssh_env().
    """
    pre = ["sshpass", "-e"] if target.get("password") else []
    argv = pre + [
        "ssh", "-n",
        "-o", "BatchMode=" + ("no" if target.get("password") else "yes"),
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=10",
        "-o", "LogLevel=ERROR",
        "-p", str(target.get("port", 22)),
    ]
    if target.get("key"):
        argv += ["-i", target["key"]]
    argv += [f'{target["user"]}@{target["host"]}', remote_command]
    return argv


def ssh_env(target: dict):
    """Environment for ssh_argv(): carries the password for `sshpass -e`, else None (inherit)."""
    if not target.get("password"):
        return None
    return {**os.environ, "SSHPASS": target["password"]}
