#!/usr/bin/env bash
# ==============================================================================
# Tsubasa 节点一键接入面板脚本（支持新机安装 & 现有节点无损迁移）
# ==============================================================================
set -euo pipefail

PANEL_URL="${PANEL_URL:-}"
AGENT_TOKEN="${AGENT_TOKEN:-}"
PORT="${PORT:-15300}"
HOP="${HOP:-15000-15999}"
OBFS_PREFIX="${OBFS_PREFIX:-tls}"
TUN_ADDR="${TUN_ADDR:-10.9.0.1/24}"
IFACE="${IFACE:-}"
INSTALL_BIN="/usr/local/bin/tsubasa-tun"
ETC_DIR="/etc/tsubasa"
TUN_ENV="/etc/tsubasa/tun.env"
PEERS_PATH="/etc/tsubasa/peers.toml"
PORTHOP_NFT="/etc/tsubasa/porthop.nft"
QUOTA_STATE_DIR="/var/lib/tsubasa-quota"
QUOTA_LOCK="/var/lib/tsubasa-quota/LOCKED"
AGENT_PY="/usr/local/sbin/tsubasa-agent.py"
AGENT_CONF="/etc/tsubasa/agent.json"
AGENT_SVC="/etc/systemd/system/tsubasa-agent.service"
TUN_SVC="/etc/systemd/system/tsubasa-tun.service"
HOP_SVC="/etc/systemd/system/tsubasa-porthop.service"
CTL_SOCK="/run/tsubasa/control.sock"
REPO="AFK-in-RL/tsubasa"
NODE_NAME="${NODE_NAME:-}"
MESH_AUTOJOIN="${MESH_AUTOJOIN:-0}"
MESH_DIR="/etc/tsubasa/mesh"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "[ERR] 请用 root 运行" >&2
    exit 1
fi
if [[ -z "$PANEL_URL" || -z "$AGENT_TOKEN" ]]; then
    echo "[ERR] 缺少 PANEL_URL 或 AGENT_TOKEN 环境变量" >&2
    exit 1
fi

PANEL_URL="${PANEL_URL%/}"

# Trust chain: panel must be HTTPS (loopback exempt for local testing);
# agent token, peers passwords and tasks travel over this channel.
case "$PANEL_URL" in
    https://*) ;;
    http://127.0.0.1*|http://localhost*|http://\[::1\]*) ;;
    *) echo "[ERR] PANEL_URL 必须是 https://（本地回环除外）: $PANEL_URL" >&2; exit 1 ;;
esac
# Field validation before anything is interpolated into units/env/nft.
[[ "$PORT" =~ ^[0-9]{1,5}$ ]] && (( PORT >= 1 && PORT <= 65535 )) || { echo "[ERR] PORT 非法" >&2; exit 1; }
[[ "$HOP" == "none" || "$HOP" =~ ^[0-9]{1,5}-[0-9]{1,5}$ ]] || { echo "[ERR] HOP 非法" >&2; exit 1; }
case "$OBFS_PREFIX" in tls|none|off) ;; *) echo "[ERR] OBFS_PREFIX 非法" >&2; exit 1 ;; esac
[[ "$TUN_ADDR" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]{1,2}$ ]] || { echo "[ERR] TUN_ADDR 非法" >&2; exit 1; }
if [[ -n "$IFACE" && ! "$IFACE" =~ ^[A-Za-z0-9_.-]{1,15}$ ]]; then echo "[ERR] IFACE 非法" >&2; exit 1; fi
if [[ -n "${LOOK_NAME:-}" && ! "$LOOK_NAME" =~ ^[A-Za-z0-9.-]{1,253}$ ]]; then echo "[ERR] LOOK_NAME 非法" >&2; exit 1; fi
if [[ -n "$NODE_NAME" && ! "$NODE_NAME" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then echo "[ERR] NODE_NAME 非法" >&2; exit 1; fi
case "$MESH_AUTOJOIN" in 0|1) ;; *) echo "[ERR] MESH_AUTOJOIN 非法" >&2; exit 1 ;; esac
CURL_HTTPS=(curl -fsSL --proto '=https' --proto-redir '=https')
case "$PANEL_URL" in http://*) CURL_PANEL=(curl -fsSL) ;; *) CURL_PANEL=("${CURL_HTTPS[@]}") ;; esac

echo "[INFO] 1/5 安装基础依赖..."
if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl tar ca-certificates python3 nftables vnstat >/dev/null
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q curl tar ca-certificates python3 nftables vnstat >/dev/null
elif command -v yum >/dev/null 2>&1; then
    yum install -y -q curl tar ca-certificates python3 nftables vnstat >/dev/null
fi

if [[ -z "$IFACE" ]]; then
    IFACE="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
    [[ -n "$IFACE" ]] || IFACE="$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
    [[ -n "$IFACE" ]] || IFACE="eth0"
fi

echo "[INFO] 2/5 检查/安装 tsubasa-tun..."
install -d -m 0750 "$ETC_DIR" "$QUOTA_STATE_DIR"
if [[ ! -x "$INSTALL_BIN" ]]; then
    ARCH="$(uname -m)"
    case "$ARCH" in
        x86_64|amd64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *) echo "[ERR] 不支持的架构: $ARCH" >&2; exit 1 ;;
    esac
    TAG="$("${CURL_HTTPS[@]}" --max-time 15 --max-filesize 1048576 "https://api.github.com/repos/${REPO}/releases/latest" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')"
    [[ "$TAG" =~ ^v?[0-9]+(\.[0-9]+)*$ ]] || { echo "[ERR] 发布 tag 非法: $TAG" >&2; exit 1; }
    VER="${TAG#v}"
    TMPD="$(mktemp -d)"
    ASSET="tsubasa-${VER}-linux-${ARCH}.tar.gz"
    "${CURL_HTTPS[@]}" --max-time 120 --max-filesize 209715200 "https://github.com/${REPO}/releases/download/${TAG}/${ASSET}" -o "${TMPD}/${ASSET}"
    # Mandatory integrity check against the release SHA256SUMS (fail closed).
    "${CURL_HTTPS[@]}" --max-time 15 --max-filesize 1048576 "https://github.com/${REPO}/releases/download/${TAG}/SHA256SUMS-${VER}" -o "${TMPD}/SHA256SUMS"
    EXPECTED="$(awk -v a="$ASSET" '$2 == a || $2 == "*"a {print $1}' "${TMPD}/SHA256SUMS" | head -n1)"
    [[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]] || { echo "[ERR] SHA256SUMS 无 ${ASSET} 条目，拒绝安装未验签二进制" >&2; exit 1; }
    ACTUAL="$(sha256sum "${TMPD}/${ASSET}" | awk '{print $1}')"
    [[ "$ACTUAL" == "$EXPECTED" ]] || { echo "[ERR] SHA256 不一致，拒绝安装" >&2; exit 1; }
    # Safe extraction: reject absolute/parent paths and links.
    python3 - "$TMPD" "$ASSET" <<'PYEOF'
import sys, tarfile
tmpd, asset = sys.argv[1], sys.argv[2]
with tarfile.open(f"{tmpd}/{asset}", "r:gz") as tf:
    for m in tf.getmembers():
        if m.name.startswith("/") or ".." in m.name.split("/") or m.issym() or m.islnk():
            raise SystemExit(f"unsafe tar member: {m.name}")
        if m.size > 200 * 1024 * 1024:
            raise SystemExit("tar member too large")
    tf.extractall(tmpd, filter="data")
PYEOF
    FOUND="$(find "$TMPD" -type f -name 'tsubasa-tun' | head -n1)"
    install -m 0755 "$FOUND" "$INSTALL_BIN"
    rm -rf "$TMPD"
    echo "[OK] 已安装 tsubasa-tun ${VER}"
else
    echo "[OK] 保留现有 tsubasa-tun: $("$INSTALL_BIN" -version 2>&1 | head -n1)"
fi

echo "[INFO] 3/5 拉取面板 Agent 与初始配置..."
"${CURL_PANEL[@]}" --max-time 20 --max-filesize 4194304 "${PANEL_URL}/agent/agent.py" -o "${AGENT_PY}.tmp"
# Verify against the panel-published hash (same-origin integrity pin).
"${CURL_PANEL[@]}" --max-time 10 --max-filesize 4096 "${PANEL_URL}/agent/agent.py.sha256" -o "${AGENT_PY}.sha256"
EXPECTED_AGENT="$(awk '{print $1}' "${AGENT_PY}.sha256" | head -n1)"
ACTUAL_AGENT="$(sha256sum "${AGENT_PY}.tmp" | awk '{print $1}')"
rm -f "${AGENT_PY}.sha256"
[[ "$EXPECTED_AGENT" =~ ^[0-9a-f]{64}$ && "$ACTUAL_AGENT" == "$EXPECTED_AGENT" ]] || { echo "[ERR] agent.py SHA256 校验失败，拒绝安装" >&2; rm -f "${AGENT_PY}.tmp"; exit 1; }
python3 -m py_compile "${AGENT_PY}.tmp"
install -m 0755 "${AGENT_PY}.tmp" "$AGENT_PY"
rm -f "${AGENT_PY}.tmp"

# JSON via python: URL/token quoting cannot break out of the document.
PANEL_URL="$PANEL_URL" AGENT_TOKEN="$AGENT_TOKEN" AGENT_CONF="$AGENT_CONF" python3 - <<'PYEOF'
import json, os
conf = {"panel_url": os.environ["PANEL_URL"],
        "agent_token": os.environ["AGENT_TOKEN"], "interval": 30}
fd = os.open(os.environ["AGENT_CONF"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(conf, f, ensure_ascii=False, indent=2)
    f.write("\n")
PYEOF
chmod 600 "$AGENT_CONF"

# 如果已有 tun.env，保留现有参数并仅注入 -multi -peers -control
# 如果不存在 tun.env，生成全新配置
if [[ ! -f "$PEERS_PATH" ]]; then
    # 立即从面板拉一次初始 peers.toml（若现有 tun.env 有密码则先作为过渡）
    INIT_PW="$(python3 -c 'import os,secrets; p="/etc/tsubasa/tun.env"; pw=""
if os.path.exists(p):
    for l in open(p):
        if l.startswith("TSUBASA_PASSWORD="): pw=l.split("=",1)[1].strip().strip("\"\x27")
print(pw or secrets.token_urlsafe(24))')"
    cat > "$PEERS_PATH" <<EOF
[_bootstrap]
password = "${INIT_PW}"
ips = "10.9.0.2/32"
EOF
    chmod 600 "$PEERS_PATH"
fi

cat > /etc/sysctl.d/99-tsubasa.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sysctl --system >/dev/null 2>&1 || true

echo "[INFO] 4/5 配置 tsubasa-tun.service（启用 -peers 热重载）..."
if [[ -f "$TUN_ENV" ]]; then
    python3 - "$TUN_ENV" "$PEERS_PATH" "$CTL_SOCK" "$MESH_DIR" <<'PY'
import os, shlex, sys
p, peers, sock, mesh_dir = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
mesh_joined = (os.path.isfile(os.path.join(mesh_dir, "key"))
               and os.path.isfile(os.path.join(mesh_dir, "network")))
lines = open(p, "r", encoding="utf-8").read().splitlines()
out = []
for l in lines:
    if l.startswith("TSUBASA_PASSWORD="):
        continue
    if l.startswith("TSUBASA_FLAGS="):
        toks = shlex.split(l.split("=", 1)[1])
        nt = []; i = 0; hp = hc = hm = hmesh = False
        while i < len(toks):
            t = toks[i]
            if t in ("-tcp-listen", "-tcp-cert", "-tcp-key", "-tcp-masquerade"):
                i += 2; continue
            if t == "-obfs-prefix" and i + 1 < len(toks) and toks[i + 1] not in ("tls", "none"):
                nt.extend(["-obfs-prefix", "tls"]); i += 2; continue
            if t == "-peers" and i + 1 < len(toks):
                nt.extend(["-peers", peers]); hp = True; i += 2; continue
            if t == "-control" and i + 1 < len(toks):
                nt.extend(["-control", f"unix:{sock}"]); hc = True; i += 2; continue
            if t == "-multi":
                hm = True
            if t == "-mesh" and i + 1 < len(toks):
                # Keep an existing mesh identity wired up on reinstall;
                # normalize to the canonical dir.
                if mesh_joined and not hmesh:
                    nt.extend(["-mesh", mesh_dir]); hmesh = True
                i += 2; continue
            nt.append(t); i += 1
        if not hm: nt.append("-multi")
        if not hp: nt.extend(["-peers", peers])
        if not hc: nt.extend(["-control", f"unix:{sock}"])
        if mesh_joined and not hmesh: nt.extend(["-mesh", mesh_dir])
        out.append("TSUBASA_FLAGS=" + " ".join(nt))
    else:
        out.append(l)
open(p, "w", encoding="utf-8").write("\n".join(out) + "\n")
PY
    chmod 600 "$TUN_ENV"
else
    case "$OBFS_PREFIX" in tls|none|off) ;; *) OBFS_PREFIX="tls" ;; esac
    LOOK_MODE="${LOOK_MODE:-}"
    LOOK_NAME="${LOOK_NAME-}"  # empty = follow client's chosen site
    FLAGS="-mode server -listen :${PORT} -tun-addr ${TUN_ADDR} -gateway -multi -peers ${PEERS_PATH} -streams -fec"
    # True TCP fallback: UDP + fake-TCP on the same port (314.03
    # -transport auto replaces the retired pre-312 -tcp-listen).
    if "$INSTALL_BIN" -h 2>&1 | grep -q -- "-transport"; then
        FLAGS="${FLAGS} -transport auto"
    fi
    if [[ "$LOOK_MODE" == "quic" ]]; then
        FLAGS="${FLAGS} -look quic"
        if [[ -n "$LOOK_NAME" ]]; then
            SITE="$LOOK_NAME"; [[ "$SITE" == *:* ]] || SITE="${SITE}:443"
            FLAGS="${FLAGS} -look-site ${SITE}"
        fi
    elif [[ "$OBFS_PREFIX" != "off" ]]; then
        FLAGS="${FLAGS} -obfs -obfs-prefix ${OBFS_PREFIX}"
    fi
    MEM_KB=$(awk '/MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 1048576)
    MEM_MB=$((MEM_KB / 1024))
    if [[ "$MEM_MB" -le 768 ]]; then
        GL="120MiB"; GC="50"; CW="16M"
    elif [[ "$MEM_MB" -le 2048 ]]; then
        GL="400MiB"; GC="80"; CW="32M"
    else
        GL="600MiB"; GC="100"; CW=""
    fi
    if [[ -n "$CW" ]] && "$INSTALL_BIN" -h 2>&1 | grep -q -- "-conn-window"; then
        FLAGS="${FLAGS} -conn-window ${CW}"
    fi
    FLAGS="${FLAGS} -control unix:${CTL_SOCK}"
    cat > "$TUN_ENV" <<EOF
GOMEMLIMIT=${GL}
GOGC=${GC}
TSUBASA_FLAGS=${FLAGS}
YAMABIKO_PORT=${PORT}
YAMABIKO_HOP=${HOP}
YAMABIKO_TUN_ADDR=${TUN_ADDR}
YAMABIKO_OBFS_PREFIX=${OBFS_PREFIX}
YAMABIKO_LOOK_MODE=${LOOK_MODE}
YAMABIKO_LOOK_NAME=${LOOK_NAME}
EOF
    chmod 600 "$TUN_ENV"
fi

cat > "$TUN_SVC" <<EOF
[Unit]
Description=Tsubasa TUN VPN Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=tsubasa
RuntimeDirectoryMode=0750
EnvironmentFile=${TUN_ENV}
ExecStart=/bin/sh -c 'exec ${INSTALL_BIN} \$TSUBASA_FLAGS'
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH

[Install]
WantedBy=multi-user.target
EOF

install -d -m 0755 "${TUN_SVC}.d" "${HOP_SVC}.d"
cat > "${TUN_SVC}.d/quota.conf" <<EOF
[Unit]
ConditionPathExists=!${QUOTA_LOCK}
EOF
cat > "${HOP_SVC}.d/quota.conf" <<EOF
[Unit]
ConditionPathExists=!${QUOTA_LOCK}
EOF

# 仅在没有 porthop 配置且设置了 HOP 时创建
if [[ ! -f "$HOP_SVC" && -n "$HOP" && "$HOP" != "none" ]]; then
    cat > "$PORTHOP_NFT" <<EOF
table inet tsubasa_hop {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "${IFACE}" udp dport ${HOP} counter redirect to :${PORT}
    }
}
EOF
    cat > "$HOP_SVC" <<EOF
[Unit]
Description=Tsubasa UDP Port Hopping (${HOP} -> ${PORT})
After=network-online.target tsubasa-tun.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'nft delete table inet tsubasa_hop 2>/dev/null || true; nft -f ${PORTHOP_NFT}'
ExecStop=/bin/sh -c 'nft delete table inet tsubasa_hop 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF
fi

echo "[INFO] 5/5 启用 vnstat 与 tsubasa-agent.service..."
systemctl enable --now vnstat.service >/dev/null 2>&1 || true

# 停用旧的独立 quota timer（由 tsubasa-agent 统一接管，防止双倍采样或冲突）
if systemctl list-unit-files tsubasa-quota-guard.timer >/dev/null 2>&1; then
    systemctl disable --now tsubasa-quota-guard.timer >/dev/null 2>&1 || true
fi

cat > "$AGENT_SVC" <<EOF
[Unit]
Description=Tsubasa Panel Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 ${AGENT_PY}
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
if [[ ! -f "$QUOTA_LOCK" ]]; then
    systemctl enable --now tsubasa-tun.service
    systemctl restart tsubasa-tun.service
    if [[ -f "$HOP_SVC" ]]; then
        systemctl enable --now tsubasa-porthop.service
    fi
fi
systemctl enable --now tsubasa-agent.service
systemctl restart tsubasa-agent.service
echo "[OK] 节点已成功接入统一面板: ${PANEL_URL}"

# Mesh auto-join: the panel mints a relay,exit,leave invite at task
# delivery over the authenticated agent channel (never in this script or
# the install command) and the agent redeems it idempotently. Wait here
# so "install command finished" also means "joined the mesh". Already
# joined nodes (identity files present) skip straight through.
if [[ "$MESH_AUTOJOIN" == "1" ]]; then
    mesh_joined() { [[ -f "${MESH_DIR}/key" && -f "${MESH_DIR}/network" ]]; }
    mesh_flag_on() { grep -q -- "-mesh ${MESH_DIR}" "$TUN_ENV" 2>/dev/null; }
    if mesh_joined && mesh_flag_on; then
        echo "[OK] Mesh 组网: ${NODE_NAME:-本节点} 此前已入网，跳过（不重复入网）"
    else
        echo "[INFO] Mesh 组网: 等待面板自动下发邀请并入网（${NODE_NAME:-本节点}，最长约 3 分钟）..."
        joined=0
        for _ in $(seq 1 36); do
            if mesh_joined && mesh_flag_on && systemctl is-active --quiet tsubasa-tun.service; then
                joined=1; break
            fi
            sleep 5
        done
        if [[ "$joined" == "1" ]]; then
            echo "[OK] Mesh 组网: ${NODE_NAME:-本节点} 已自动加入组网（relay,exit,leave）"
        else
            echo "[WARN] Mesh 组网: 3 分钟内未确认入网；节点代理已可用，面板会自动重试入网，请稍后在面板 Mesh 列表确认" >&2
        fi
    fi
fi
