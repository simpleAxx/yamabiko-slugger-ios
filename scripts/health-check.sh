#!/usr/bin/env bash
# Yamabiko health check: panel availability, node services, disk.
# Designed to feed the existing morning briefing (07:23) and ad-hoc checks:
# prints one line per check, ALERT lines for problems, exit 1 if any alert.
# Alert channel: briefing cron includes this output; for immediate alerts set
# ALERT_WEBHOOK to a URL accepting POST {"text": "..."} (optional).
set -uo pipefail
KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519_vps}"
KH="${KNOWN_HOSTS:-/tmp/yamabiko_known_hosts}"
PANEL_HOST="${PANEL_HOST:-130.61.21.67}"
NODES="${NODES:-130.61.21.67 45.196.237.235 8.209.253.31 23.238.10.199 178.253.245.108}"
DISK_WARN="${DISK_WARN:-85}"
alerts=()
ssh_ro() { ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KH" "root@$1" "$2"; }
# Panel local availability (via panel host loopback, bypasses Cloudflare Access)
code="$(ssh_ro "$PANEL_HOST" 'curl -s -o /dev/null -w %{http_code} --max-time 5 http://127.0.0.1:8780/233/' 2>/dev/null)"
if [[ "$code" == "200" ]]; then echo "OK    panel local /233 = 200"
else echo "ALERT panel local /233 = ${code:-unreachable}"; alerts+=("panel /233 ${code:-unreachable}"); fi
for ip in $NODES; do
  out="$(ssh_ro "$ip" 'echo "$(systemctl is-active tsubasa-tun) $(systemctl is-active tsubasa-agent) $(df --output=pcent / | tail -1 | tr -dc 0-9) $(/usr/local/bin/tsubasa-tun -version 2>/dev/null | awk "{print \$2}")"' 2>/dev/null)"
  if [[ -z "$out" ]]; then echo "ALERT $ip unreachable"; alerts+=("$ip unreachable"); continue; fi
  read -r tun agent disk ver <<<"$out"
  line="OK    $ip tun=$tun agent=$agent disk=${disk}% tun_ver=$ver"
  if [[ "$tun" != "active" || "$agent" != "active" || "${disk:-0}" -ge "$DISK_WARN" ]]; then
    line="ALERT $ip tun=$tun agent=$agent disk=${disk}% tun_ver=$ver"; alerts+=("$ip tun=$tun agent=$agent disk=${disk}%")
  fi
  echo "$line"
done
if [[ ${#alerts[@]} -gt 0 ]]; then
  if [[ -n "${ALERT_WEBHOOK:-}" ]]; then
    python3 -c 'import json,sys,urllib.request;urllib.request.urlopen(urllib.request.Request(sys.argv[1],data=json.dumps({"text":"Yamabiko ALERT: "+"; ".join(sys.argv[2:])}).encode(),headers={"Content-Type":"application/json"}),timeout=10)' "$ALERT_WEBHOOK" "${alerts[@]}" || true
  fi
  exit 1
fi
echo "ALL OK"
