#!/usr/bin/env bash
# Config drift check: compare production files vs repo (read-only SSH).
# Usage: scripts/check-drift.sh [repo_root]
# Exit 0 = no drift, 1 = drift found, 2 = unreachable node.
set -uo pipefail
REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519_vps}"
KH="${KNOWN_HOSTS:-/tmp/yamabiko_known_hosts}"
PANEL_HOST="${PANEL_HOST:-130.61.21.67}"
NODES="${NODES:-130.61.21.67 45.196.237.235 8.209.253.31 23.238.10.199 178.253.245.108}"
ssh_ro() { ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=8 -o UserKnownHostsFile="$KH" "root@$1" "$2"; }
drift=0; unreachable=0
check() { # host remote_path repo_path label
  local want got
  want="$(sha256sum "$REPO/$3" 2>/dev/null | awk '{print $1}')"
  got="$(ssh_ro "$1" "sha256sum $2 2>/dev/null" | awk '{print $1}')"
  if [[ -z "$got" ]]; then echo "MISSING  $1 $4 ($2)"; drift=1
  elif [[ "$want" == "$got" ]]; then echo "OK       $1 $4"
  else echo "DRIFT    $1 $4 repo=${want:0:12} prod=${got:0:12}"; drift=1; fi
}
for f in panel.py db.py index.html; do
  check "$PANEL_HOST" "/opt/stacks/tsubasa-panel/$f" "ops/tsubasa-panel/$f" "panel/$f"
done
check "$PANEL_HOST" "/opt/stacks/tsubasa-panel/agent/agent.py" "ops/tsubasa-panel/agent/agent.py" "panel/agent.py"
check "$PANEL_HOST" "/opt/stacks/tsubasa-panel/agent/agent_install.sh" "ops/tsubasa-panel/agent/agent_install.sh" "panel/agent_install.sh"
for ip in $NODES; do
  ssh_ro "$ip" true 2>/dev/null || { echo "UNREACH  $ip"; unreachable=1; continue; }
  check "$ip" "/usr/local/sbin/tsubasa-agent.py" "ops/tsubasa-panel/agent/agent.py" "agent.py"
done
[[ $unreachable -eq 1 ]] && exit 2
exit $drift
