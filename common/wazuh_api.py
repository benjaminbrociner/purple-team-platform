"""Minimal client for the local Wazuh manager API (https://127.0.0.1:55000).

Used to test rules with Wazuh's own engine (logtest), upload rule files and restart
the manager. Credentials come from env vars WAZUH_API_USER / WAZUH_API_PASSWORD, or
from wazuh-docker/single-node/WAZUH_CREDENTIALS.txt (the wazuh-wui line).
"""

import base64
import json
import os
import re
import shutil
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path

API_URL = os.getenv("WAZUH_API_URL", "https://127.0.0.1:55000")
CREDENTIALS_FILE = Path(__file__).resolve().parent.parent / "wazuh-docker/single-node/WAZUH_CREDENTIALS.txt"

# The manager uses a self-signed certificate and only listens on 127.0.0.1.
_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE


class WazuhAPIError(RuntimeError):
    pass


class WazuhUnreachable(WazuhAPIError):
    """Connection refused, timeout, TLS error: the manager API didn't answer."""


class WazuhNotFound(WazuhAPIError):
    """The API answered, and the requested item (e.g. a rule file) doesn't exist."""


def _network_error(e, what):
    return WazuhUnreachable(f"{what}: {type(e).__name__}: {getattr(e, 'reason', e)}")


def _credentials():
    user = os.getenv("WAZUH_API_USER", "wazuh-wui")
    password = os.getenv("WAZUH_API_PASSWORD")
    if not password and CREDENTIALS_FILE.exists():
        m = re.search(rf"user: {re.escape(user)}\s+password: (\S+)", CREDENTIALS_FILE.read_text())
        password = m.group(1) if m else None
    if not password:
        raise WazuhAPIError(f"No Wazuh API password: set WAZUH_API_PASSWORD or check {CREDENTIALS_FILE}")
    return user, password


# Wazuh's API caps requests at 300/min by default. The rule test suite makes one logtest
# request per technique sample/variant (~180 now), so stay comfortably under that.
MIN_REQUEST_INTERVAL = float(os.getenv("WAZUH_MIN_REQUEST_INTERVAL", "0.28"))  # ~214 req/min
_last_request_at = [0.0]


class WazuhAPI:
    def __init__(self, url: str = API_URL, timeout: float = 30):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self._token = None
        self._token_time = 0.0
        self.last_messages = []

    @staticmethod
    def _throttle():
        wait = MIN_REQUEST_INTERVAL - (time.time() - _last_request_at[0])
        if wait > 0:
            time.sleep(wait)
        _last_request_at[0] = time.time()

    def _auth(self):
        # Tokens last 900s by default; refresh a bit early.
        if self._token and time.time() - self._token_time < 600:
            return self._token
        self._throttle()
        user, password = _credentials()
        req = urllib.request.Request(f"{self.url}/security/user/authenticate?raw=true", method="POST")
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode())
        try:
            with urllib.request.urlopen(req, context=_SSL, timeout=self.timeout) as r:
                self._token = r.read().decode().strip()
        except urllib.error.HTTPError as e:
            raise WazuhAPIError(f"authentication failed: HTTP {e.code}") from e
        except (urllib.error.URLError, OSError) as e:   # refused, timeout, TLS
            raise _network_error(e, "authenticate") from e
        self._token_time = time.time()
        return self._token

    def request(self, method: str, path: str, body=None, content_type="application/json", raw=False):
        self._throttle()
        data = None
        if body is not None:
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        req = urllib.request.Request(f"{self.url}{path}", data=data, method=method)
        req.add_header("Authorization", f"Bearer {self._auth()}")
        if data is not None:
            req.add_header("Content-Type", content_type)
        try:
            with urllib.request.urlopen(req, context=_SSL, timeout=self.timeout) as r:
                payload = r.read().decode()
        except urllib.error.HTTPError as e:
            raise WazuhAPIError(f"{method} {path} -> HTTP {e.code}: {e.read().decode()[:300]}") from e
        except (urllib.error.URLError, OSError) as e:   # refused, timeout, TLS
            raise _network_error(e, f"{method} {path}") from e
        if raw:
            return payload
        result = json.loads(payload)
        if result.get("error") not in (0, None):
            raise WazuhAPIError(f"{method} {path}: {json.dumps(result)[:400]}")
        return result

    # ---- logtest -----------------------------------------------------------------

    def logtest(self, event: str, token: str = None, log_format: str = "audit",
                location: str = "/var/log/audit/audit.log"):
        """Runs one event through the manager's decoders and rules.

        Returns (rule_dict_or_empty, token). Reuse the token to test frequency rules.
        """
        body = {"event": event, "log_format": log_format, "location": location}
        if token:
            body["token"] = token
        data = self.request("PUT", "/logtest", body)["data"]
        self.last_messages = data.get("messages", [])  # e.g. ruleset load errors
        return data.get("output", {}).get("rule", {}), data.get("token")

    def end_logtest_session(self, token: str):
        try:
            self.request("DELETE", f"/logtest/sessions/{token}")
        except WazuhAPIError:
            pass

    # ---- rule files --------------------------------------------------------------

    def get_rule_file(self, filename: str) -> str:
        """Returns the file's XML. Raises WazuhNotFound if it doesn't exist.

        Careful: for a missing file Wazuh answers HTTP 200 with a JSON error body
        (code 1415), which raw mode would otherwise return as if it were the file.
        """
        payload = self.request("GET", f"/rules/files/{filename}?raw=true", raw=True)
        if payload.lstrip().startswith("{"):
            try:
                body = json.loads(payload)
            except json.JSONDecodeError:
                return payload
            failed = (body.get("data") or {}).get("failed_items") or []
            if failed:
                err = failed[0].get("error", {})
                if err.get("code") == 1415:
                    raise WazuhNotFound(f"rule file not found: {filename}")
                raise WazuhAPIError(f"GET rule file {filename}: {err.get('message', body)}")
        return payload

    def put_rule_file(self, filename: str, xml: str):
        return self.request("PUT", f"/rules/files/{filename}?overwrite=true", xml,
                            content_type="application/octet-stream")

    def delete_rule_file(self, filename: str):
        return self.request("DELETE", f"/rules/files/{filename}")

    # ---- manager -----------------------------------------------------------------

    def restart_manager(self, wait: float = 120) -> bool:
        self.request("PUT", "/manager/restart")
        time.sleep(5)
        deadline = time.time() + wait
        while time.time() < deadline:
            try:
                self._token = None
                status = self.request("GET", "/manager/status")["data"]["affected_items"][0]
                if status.get("wazuh-analysisd") == "running" and status.get("wazuh-remoted") == "running":
                    return True
            except Exception:
                pass
            time.sleep(3)
        return False


# ---- helpers for building test events ---------------------------------------------

_seq = [int(time.time()) % 100000]


_SEARCH_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# Fallback only, for tools not installed on this host. On Ubuntu 26.04 some GNU tools sit
# beside uutils under a gnu-prefixed name (cp -> /usr/bin/gnucp).
_GNU_ALIAS = {"cp": "gnucp", "mv": "gnumv", "rm": "gnurm"}


def resolve_exec(argv):
    """What the kernel would record for this exec ON THIS HOST: (exe, audited argv, paths).

    Real exe values often differ from the command name, and rules keyed on the name then
    miss real attacks: pkill runs /usr/bin/pgrep, iptables runs xtables-nft-multi, uutils
    tools run from /usr/lib/cargo/bin/coreutils/, and a script like ufw runs its #!
    interpreter (exe python3.14, argv "/usr/bin/python3 /usr/sbin/ufw disable").
    `paths` are the PATH records' names (script, interpreter) before the loader.
    """
    name = argv[0]
    path = name if "/" in name else shutil.which(name, path=_SEARCH_PATH)
    if not path:
        base = name.split("/")[-1]
        guess = name if name.startswith("/") else f"/usr/bin/{base}"
        return f"/usr/bin/{_GNU_ALIAS.get(base, base)}", list(argv), [guess]
    real = os.path.realpath(path)
    try:
        with open(real, "rb") as f:
            head = f.readline(256)
    except OSError:
        head = b""
    if head.startswith(b"#!"):
        interp, *opt = head[2:].decode(errors="replace").strip().split(None, 1)
        return os.path.realpath(interp), [interp, *opt, path, *argv[1:]], [path, interp]
    return real, list(argv), [path]


def audit_execve_event(argv, exe=None, uid=1000, auid=4294967295, cwd="/home/analyst"):
    """Builds an auditd SYSCALL+EXECVE+CWD+PATH+PROCTITLE event in the grouped form the agent sends.

    The binary is resolved like the kernel resolves it on this host (resolve_exec), and
    arguments containing spaces are hex-encoded exactly like auditd does, so tests reflect
    what Wazuh will really see.
    """
    _seq[0] += 1
    ts, n = f"{int(time.time())}.000", _seq[0]
    base = argv[0].split("/")[-1]
    real_exe, argv, paths = resolve_exec(argv)
    exe = exe or real_exe
    comm = base[:15]

    def enc(a):
        return a.encode().hex().upper() if (" " in a or '"' in a) else f'"{a}"'

    args = " ".join(f"a{i}={enc(a)}" for i, a in enumerate(argv))
    # Real execve events also carry PATH records (the binary or script as invoked, a script's
    # interpreter, then the dynamic loader) and a PROCTITLE. Keep them: built-in rules key on
    # the fields they produce (e.g. 92603 needs audit.file.name), and without them a test can
    # pass while the real event is claimed by a different rule (T1570/scp, 2026-11-15).
    proctitle = "\0".join(argv).encode().hex().upper()
    names = paths + ["/lib64/ld-linux-x86-64.so.2"]
    path_records = "".join(
        f'type=PATH msg=audit({ts}:{n}): item={i} name="{p}" inode={7602188 + i} dev=103:02 mode=0100755 '
        f'ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0 '
        for i, p in enumerate(names))
    return (f'type=SYSCALL msg=audit({ts}:{n}): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 '
            f'items={len(names)} ppid=1000 pid=2000 auid={auid} uid={uid} gid={uid} euid={uid} suid={uid} fsuid={uid} '
            f'egid={uid} sgid={uid} fsgid={uid} tty=(none) ses=4294967295 comm="{comm}" exe="{exe}" '
            f'key="audit-wazuh-c" type=EXECVE msg=audit({ts}:{n}): argc={len(argv)} {args} '
            f'type=CWD msg=audit({ts}:{n}): cwd="{cwd}" '
            f'{path_records}'
            f'type=PROCTITLE msg=audit({ts}:{n}): proctitle={proctitle}')
