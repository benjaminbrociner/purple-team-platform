"""Per-install API token for the platform's local services.

The offensive API (:8081), the validation API (:8082) and the defensive WebSocket (:8765)
only listen on 127.0.0.1, but every local process and every other local account can reach
127.0.0.1. The token makes "can reach the port" different from "may run attacks or read
alerts": only someone who can read the token file (the account the services run as) can.

The token is generated on first start and stored outside the repository:

    $PTP_API_TOKEN_FILE, else $XDG_CONFIG_HOME/purple-team-platform/api_token
    (default ~/.config/purple-team-platform/api_token), mode 0600.

The HUD pages ask for it once and keep it in the browser's localStorage (docs/hud.js).
"""

import hmac
import os
import secrets
import tempfile
from pathlib import Path


def token_path() -> Path:
    explicit = os.getenv("PTP_API_TOKEN_FILE")
    if explicit:
        return Path(explicit).expanduser()
    base = os.getenv("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "purple-team-platform" / "api_token"


def load_or_create_token(path: Path = None) -> str:
    """Returns the install's token, creating it (0600) if it doesn't exist yet.

    Safe when several services start at the same time: the file is written to a temp
    file first and linked into place atomically, so a reader never sees a partial token
    and only one generated token wins.
    """
    path = Path(path) if path else token_path()
    try:
        token = path.read_text().strip()
        if token:
            return token
        exists = True                       # present but empty: replace it
    except FileNotFoundError:
        exists = False
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".api_token.")
    try:
        with os.fdopen(fd, "w") as f:      # mkstemp creates the file with mode 0600
            f.write(secrets.token_urlsafe(32) + "\n")
        if exists:
            os.replace(tmp, path)
        else:
            try:
                os.link(tmp, path)          # fails if another service created it first
            except FileExistsError:
                pass
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return path.read_text().strip()


def token_matches(supplied: str, expected: str) -> bool:
    return bool(supplied) and bool(expected) and hmac.compare_digest(supplied.encode(), expected.encode())
