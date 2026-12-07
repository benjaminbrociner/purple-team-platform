#!/usr/bin/env bash
# Purple team lab: deploy the custom Suricata network-detection rules.
#
#     sudo bash scripts/deploy_suricata_rules.sh
#
# Installs rules/suricata/local.rules into Suricata, validates them with
# Suricata's own engine, and live-reloads the running service (no restart,
# no dropped packets). Safe to run repeatedly.
#
# Check the syntax first without root (loads only these rules):
#     suricata -T -c /etc/suricata/suricata.yaml -S rules/suricata/local.rules -l "$(mktemp -d)"
#
# NOTE: these rules watch the MONITORED interface (the NIC in suricata.yaml), so they fire
# against a target on your LAN (a VM, another host). Traffic to 127.0.0.1
# never crosses that NIC, so run the network techniques with the HUD target
# set to a LAN IP — not localhost — to exercise them.
set -euo pipefail
trap 'echo -e "\n!! FAILED at line $LINENO: $BASH_COMMAND" >&2' ERR
if [[ $EUID -ne 0 ]]; then echo "Run with sudo." >&2; exit 1; fi

SRC="$(cd "$(dirname "$0")/.." && pwd)/rules/suricata/local.rules"
DST=/var/lib/suricata/rules/local.rules
YAML=/etc/suricata/suricata.yaml
step() { echo -e "\n==> $*"; }

[[ -f $SRC ]] || { echo "Missing $SRC" >&2; exit 1; }

step "Installing rules -> $DST"
install -m 644 "$SRC" "$DST"

step "Registering local.rules in $YAML (rule-files)"
if ! grep -qE '^\s*-\s*local\.rules\s*$' "$YAML"; then
  # add it right after the existing 'suricata.rules' entry
  sed -i '/^\s*-\s*suricata\.rules\s*$/a\  - local.rules' "$YAML"
  echo "   added"
else
  echo "   already present"
fi

step "Validating the full ruleset with Suricata's engine (suricata -T)"
if ! suricata -T -c "$YAML" -S "$DST" >/tmp/suri_test.$$ 2>&1; then
  grep -iE "error" /tmp/suri_test.$$ >&2 || cat /tmp/suri_test.$$ >&2
  rm -f /tmp/suri_test.$$; echo "!! Validation failed; NOT reloading." >&2; exit 1
fi
rm -f /tmp/suri_test.$$
echo "   OK"

step "Live-reloading Suricata rules (no restart)"
if command -v suricatasc >/dev/null && suricatasc -c reload-rules 2>/dev/null | grep -qi '"return": "OK"'; then
  echo "   reloaded via suricatasc"
else
  systemctl kill -s USR2 suricata 2>/dev/null && echo "   reloaded via SIGUSR2" || systemctl reload suricata
fi

step "Loaded purple-team signatures"
if command -v suricatasc >/dev/null; then
  COUNT=$(grep -c '^alert' "$DST" || true)
  echo "   $COUNT rules installed; recent alerts will appear in /var/log/suricata/eve.json"
fi
echo -e "\nDone. The defensive engine tails eve.json and shows Suricata hits on the SOC dashboard."
