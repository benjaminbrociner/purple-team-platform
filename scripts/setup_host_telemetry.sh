#!/usr/bin/env bash
# Purple team lab: host telemetry setup. Run with sudo:
#
#     sudo bash scripts/setup_host_telemetry.sh              # auditd + HUD localhost fix
#     sudo bash scripts/setup_host_telemetry.sh --with-sshd  # also an SSH server on 127.0.0.1 only (for T1110)
#
# Safe to run more than once.
set -euo pipefail
trap 'echo -e "\n!! FAILED at line $LINENO: $BASH_COMMAND\n   Please send this output so it can be fixed." >&2' ERR

if [[ $EUID -ne 0 ]]; then echo "Run with sudo." >&2; exit 1; fi
WITH_SSHD=0; [[ "${1:-}" == "--with-sshd" ]] && WITH_SSHD=1
step() { echo -e "\n==> $*"; }

# ---------------------------------------------------------------------------
# 1. auditd: process-execution telemetry (the Linux equivalent of Sysmon Event ID 1)
# ---------------------------------------------------------------------------
step "Installing auditd"
apt-get update -qq
apt-get install -y auditd

step "Writing audit rules to /etc/audit/rules.d/50-purple-team.rules"
cat > /etc/audit/rules.d/50-purple-team.rules <<'EOF'
## Purple team lab: log every program start (execve) by regular users and by root
## when a logged-in user is behind it (sudo). Key "audit-wazuh-c" maps to Wazuh rule 80792.
## A bigger backlog so bursts of attacks aren't dropped (default 8192 overflows under load).
-b 32768
-a always,exit -F arch=b64 -S execve -F euid>=1000 -k audit-wazuh-c
-a always,exit -F arch=b32 -S execve -F euid>=1000 -k audit-wazuh-c
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
-a always,exit -F arch=b32 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
## Privilege/access binaries by PATH, so they are caught even when the caller has no login UID
## (e.g. the offensive engine running as a systemd service). Covers su/sudo/newgrp (setuid)
## and ssh/scp (remote access / lateral movement).
-a always,exit -F arch=b64 -S execve -F path=/usr/bin/su -k audit-wazuh-c
-a always,exit -F arch=b64 -S execve -F path=/usr/bin/sudo -k audit-wazuh-c
-a always,exit -F arch=b64 -S execve -F path=/usr/bin/newgrp -k audit-wazuh-c
-a always,exit -F arch=b64 -S execve -F path=/usr/bin/ssh -k audit-wazuh-c
-a always,exit -F arch=b64 -S execve -F path=/usr/bin/scp -k audit-wazuh-c
EOF

step "Using RAW log format (what Wazuh's auditd decoder expects)"
sed -i 's/^log_format *=.*/log_format = RAW/' /etc/audit/auditd.conf

step "Starting auditd and loading the rules"
systemctl enable auditd >/dev/null
systemctl restart auditd
sleep 1
augenrules --load || echo "   (augenrules returned $?; loading the rules directly instead)"
if ! auditctl -l | grep -q audit-wazuh-c; then
  echo "   augenrules did not load the purple team rules; loading them with auditctl -R:"
  auditctl -R /etc/audit/rules.d/50-purple-team.rules
fi
echo "   Active audit rules:"
auditctl -l | sed 's/^/     /'
if ! auditctl -l | grep -q audit-wazuh-c; then
  echo "!! The execve rules are still not active. Please send this output." >&2
  exit 1
fi

step "Self-test: run a command as ${SUDO_USER:-nobody} and find it in the audit log"
sudo -u "${SUDO_USER:-nobody}" uname -a >/dev/null
sleep 2
if ausearch -k audit-wazuh-c -x uname -ts recent >/dev/null 2>&1; then
  echo "OK: program starts are being logged to /var/log/audit/audit.log"
else
  echo "!! No uname event found. Output of 'auditctl -s':" >&2
  auditctl -s >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 2. HUD page server: listen on 127.0.0.1 only
# ---------------------------------------------------------------------------
HUD=/etc/systemd/system/purple-hud.service
if [[ -f $HUD ]] && ! grep -q -- "--bind 127.0.0.1" $HUD; then
  step "Binding the HUD page server (port 8080) to 127.0.0.1"
  sed -i 's|http.server 8080|http.server 8080 --bind 127.0.0.1|' $HUD
  systemctl daemon-reload
  systemctl restart purple-hud
fi

# ---------------------------------------------------------------------------
# 3. Optional: SSH server on localhost only, so T1110 (brute force) has a target
# ---------------------------------------------------------------------------
if [[ $WITH_SSHD -eq 1 ]]; then
  step "Installing OpenSSH server restricted to 127.0.0.1"
  apt-get install -y openssh-server
  mkdir -p /etc/ssh/sshd_config.d
  cat > /etc/ssh/sshd_config.d/50-purple-lab-localhost.conf <<'EOF'
# Purple team lab: only reachable from this PC (target for the T1110 simulation)
ListenAddress 127.0.0.1
PermitRootLogin no
EOF
  systemctl daemon-reload            # Ubuntu's ssh.socket reads ListenAddress via a generator
  systemctl restart ssh.socket 2>/dev/null || true
  systemctl restart ssh 2>/dev/null || systemctl restart sshd
  sleep 1
  LISTEN=$(ss -ltnH '( sport = :22 )' | awk '{print $4}')
  if [[ -z "$LISTEN" ]]; then
    echo "WARNING: sshd is not listening; check 'systemctl status ssh'" >&2
  elif echo "$LISTEN" | grep -qvE '^127\.0\.0\.1:22$'; then
    echo "SAFETY STOP: sshd is listening on a non-localhost address. Disabling it." >&2
    ss -ltn '( sport = :22 )'
    systemctl disable --now ssh.socket ssh 2>/dev/null || true
    exit 1
  else
    echo "OK: sshd listens on 127.0.0.1:22 only"
  fi
fi

echo -e "\nDone. The Wazuh agent picks up /var/log/audit/audit.log automatically (central config)."
