#!/usr/bin/env bash
# ==============================================================================
# WhiteRTC — Complete Production VPS Deployment Script
# Deploys Core Dataplane (:server) + Control Plane (:backend) + whitertc-admin CLI
# ==============================================================================
set -euo pipefail

VPS_HOST="${1:-ruserver}"
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKIP_BUILD="${SKIP_BUILD:-0}"
BUILD_NATIVE="${BUILD_NATIVE:-0}"
TELEGRAM_BOT_TOKEN="${TELEGRAM_BOT_TOKEN:-}"
TELEGRAM_ADMIN_ID="${TELEGRAM_ADMIN_ID:-}"

echo "=================================================================="
echo "🚀 WhiteRTC: Deploying production stack to $VPS_HOST"
echo "=================================================================="

# 1. Build artifacts
if [ "$SKIP_BUILD" != "1" ]; then
    echo "==> [1/6] Building GraalVM native core (:server) and native control plane (:backend)..."
    cd "$PROJECT_ROOT"

    if [ "$BUILD_NATIVE" = "1" ] || [ ! -f "$PROJECT_ROOT/server/build/native/nativeCompile/whitertc-server" ]; then
        echo "==> Building GraalVM native AOT core binary..."
        "$PROJECT_ROOT/build_server_native.sh"
    fi

    if [ "$BUILD_NATIVE" = "1" ] || [ ! -f "$PROJECT_ROOT/backend/build/native/nativeCompile/whitertc-backend" ]; then
        echo "==> Building GraalVM native AOT backend binary..."
        "$PROJECT_ROOT/build_backend_native.sh"
    fi
else
    echo "==> [1/6] Skipping build step (SKIP_BUILD=1)..."
fi

# 2. Check VPS SSH connectivity
echo "==> [2/6] Checking connection to VPS ($VPS_HOST)..."
ssh "$VPS_HOST" "echo 'SSH connection OK'"

# 3. Prepare directories and stop previous services
echo "==> [3/6] Stopping existing services and preparing directories on VPS..."
ssh "$VPS_HOST" "
sudo mkdir -p /opt/whitertc/core /opt/whitertc/backend /opt/whitertc/data
sudo chown -R \$(id -u):\$(id -g) /opt/whitertc
sudo chmod 700 /opt/whitertc/data
sudo systemctl stop whitertc.service whitertc-backend.service whitertc-core.service 2>/dev/null || true
sudo systemctl disable whitertc.service 2>/dev/null || true
"

# 4. Upload distributions and CLI utility
echo "==> [4/6] Synchronizing files to VPS..."
BACKEND_NATIVE_SRC="$PROJECT_ROOT/backend/build/native/nativeCompile/whitertc-backend"
BACKEND_JAR="$PROJECT_ROOT/backend/build/libs/backend-all.jar"
if [ -f "$BACKEND_NATIVE_SRC" ]; then
    echo "==> Copying native backend binary ($BACKEND_NATIVE_SRC)..."
    rsync -avzP "$BACKEND_NATIVE_SRC" "$VPS_HOST:/opt/whitertc/backend/whitertc-backend" 2>/dev/null || scp "$BACKEND_NATIVE_SRC" "$VPS_HOST:/opt/whitertc/backend/whitertc-backend"
    if [ -f "$(dirname "$BACKEND_NATIVE_SRC")/libmanagement_ext.so" ]; then
        scp "$(dirname "$BACKEND_NATIVE_SRC")/libmanagement_ext.so" "$VPS_HOST:/opt/whitertc/backend/libmanagement_ext.so" 2>/dev/null || true
    fi
    ssh "$VPS_HOST" "chmod +x /opt/whitertc/backend/whitertc-backend && rm -f /opt/whitertc/backend/backend.jar"
elif [ -f "$BACKEND_JAR" ]; then
    echo "==> Copying backend Fat JAR ($BACKEND_JAR)..."
    rsync -avzP "$BACKEND_JAR" "$VPS_HOST:/opt/whitertc/backend/backend.jar" 2>/dev/null || scp "$BACKEND_JAR" "$VPS_HOST:/opt/whitertc/backend/backend.jar"
    ssh "$VPS_HOST" "rm -f /opt/whitertc/backend/whitertc-backend"
elif [ -d "$PROJECT_ROOT/backend/build/install/backend" ]; then
    scp -r "$PROJECT_ROOT/backend/build/install/backend/"* "$VPS_HOST:/opt/whitertc/backend/"
fi

# Native core binary management
NATIVE_BIN_SRC=""
if [ -f "$PROJECT_ROOT/server/build/native/nativeCompile/whitertc-server" ]; then
    NATIVE_BIN_SRC="$PROJECT_ROOT/server/build/native/nativeCompile/whitertc-server"
elif [ -f "$PROJECT_ROOT/server/build/native/nativeCompile/white-proxy-server" ]; then
    NATIVE_BIN_SRC="$PROJECT_ROOT/server/build/native/nativeCompile/white-proxy-server"
fi

if [ -n "$NATIVE_BIN_SRC" ]; then
    echo "==> Copying native core binary ($NATIVE_BIN_SRC)..."
    rsync -avzP "$NATIVE_BIN_SRC" "$VPS_HOST:/opt/whitertc/core/whitertc-server" || scp "$NATIVE_BIN_SRC" "$VPS_HOST:/opt/whitertc/core/whitertc-server"
    if [ -f "$(dirname "$NATIVE_BIN_SRC")/libmanagement_ext.so" ]; then
        scp "$(dirname "$NATIVE_BIN_SRC")/libmanagement_ext.so" "$VPS_HOST:/opt/whitertc/core/libmanagement_ext.so" 2>/dev/null || true
    fi
    ssh "$VPS_HOST" "chmod +x /opt/whitertc/core/whitertc-server"
else
    ssh "$VPS_HOST" "rm -f /opt/whitertc/core/whitertc-server"
fi

# Install whitertc-admin into /usr/local/bin
ADMIN_SRC=""
if [ -f "$PROJECT_ROOT/whitertc-admin" ]; then
    ADMIN_SRC="$PROJECT_ROOT/whitertc-admin"
elif [ -f "$PROJECT_ROOT/white-admin" ]; then
    ADMIN_SRC="$PROJECT_ROOT/white-admin"
fi

if [ -n "$ADMIN_SRC" ]; then
    echo "==> Installing whitertc-admin CLI utility ($ADMIN_SRC)..."
    scp "$ADMIN_SRC" "$VPS_HOST:/tmp/whitertc-admin"
    ssh "$VPS_HOST" "sudo mv /tmp/whitertc-admin /usr/local/bin/whitertc-admin && sudo chmod +x /usr/local/bin/whitertc-admin && sudo ln -sf /usr/local/bin/whitertc-admin /usr/bin/whitertc-admin"
fi

# 5. Configure system, network, firewall and systemd services on VPS
echo "==> [5/6] Configuring kernel network stack, NAT, iptables and systemd..."
ssh "$VPS_HOST" "sudo bash -s -- '${TELEGRAM_BOT_TOKEN}' '${TELEGRAM_ADMIN_ID}'" << 'REMOTE_SCRIPT_EOF'
set -euo pipefail

TG_BOT_TOKEN="${1:-}"
TG_ADMIN_ID="${2:-}"

# Install necessary packages depending on distro
if command -v apt-get &> /dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq openjdk-21-jre-headless iptables iproute2 curl qrencode python3 iptables-persistent netfilter-persistent ethtool > /dev/null 2>&1 || true
elif command -v dnf &> /dev/null; then
    dnf install -y -q java-21-openjdk-headless iptables iproute curl qrencode python3 ethtool > /dev/null 2>&1 || true
elif command -v yum &> /dev/null; then
    yum install -y -q java-21-openjdk-headless iptables iproute curl qrencode python3 ethtool > /dev/null 2>&1 || true
fi

# Pre-load kernel modules and tune Conntrack hashsize
mkdir -p /etc/modules-load.d /etc/modprobe.d
cat << 'EOF' > /etc/modules-load.d/whitertc.conf
tcp_bbr
sch_fq
nf_conntrack
EOF
echo "options nf_conntrack hashsize=262144" > /etc/modprobe.d/conntrack.conf
modprobe tcp_bbr 2>/dev/null || true
modprobe sch_fq 2>/dev/null || true
modprobe nf_conntrack 2>/dev/null || true

# Udev rule for automatic txqueuelen and loose rp_filter on dynamic tun interfaces
mkdir -p /etc/udev/rules.d
cat << 'EOF' > /etc/udev/rules.d/90-whitertc-tun.rules
ACTION=="add", SUBSYSTEM=="net", KERNEL=="tun*", ATTR{tx_queue_len}="4000", RUN+="/sbin/sysctl -w net.ipv4.conf.%k.rp_filter=2"
EOF
udevadm control --reload-rules 2>/dev/null && udevadm trigger 2>/dev/null || true

# Linux kernel tuning (High-Throughput WebRTC UDP + Forwarding Overlay)
cat << 'SYSCTL_EOF' > /etc/sysctl.d/99-whitertc.conf
# 1. Routing & ICMP
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv6.conf.default.forwarding = 1
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# 2. Reverse Path Filtering (Loose mode)
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2

# 3. Core buffers & NAPI queues
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.core.rmem_default = 8388608
net.core.wmem_default = 8388608
net.core.netdev_max_backlog = 50000
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 4000
net.core.somaxconn = 65535
vm.min_free_kbytes = 65536

# 4. UDP Memory & Buffers
net.ipv4.udp_mem = 262144 524288 1048576
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384

# 5. TCP Tuning & Congestion Control
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_rmem = 4096 87380 67108864
net.ipv4.tcp_wmem = 4096 65536 67108864
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_reordering = 12
net.ipv4.tcp_max_reordering = 300
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_sack = 1
net.ipv4.tcp_dsack = 1
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_timestamps = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15

# 6. Conntrack & NAT Optimization
net.netfilter.nf_conntrack_max = 1048576
net.netfilter.nf_conntrack_udp_timeout = 10
net.netfilter.nf_conntrack_udp_timeout_stream = 30
net.netfilter.nf_conntrack_generic_timeout = 30
net.netfilter.nf_conntrack_icmp_timeout = 10
net.netfilter.nf_conntrack_tcp_timeout_established = 43200
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 15
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
SYSCTL_EOF
sysctl --system > /dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-whitertc.conf > /dev/null 2>&1 || true

# Detect main WAN network interface and public IP
WAN_IFACE=$(ip -4 route show default 2>/dev/null | awk '{print $5}' | head -n1 || echo "eth0")
DETECTED_IP=$(curl -s4 --max-time 3 https://api.ipify.org 2>/dev/null || curl -s4 --max-time 3 https://ifconfig.me 2>/dev/null || ip -4 addr show dev "$WAN_IFACE" | grep -oP '(?<=inet\s)\d+(\.\d+){3}' | head -n1 || echo "127.0.0.1")

# Configure iptables NAT for 10.8.0.0/24 subnet
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IFACE" -j MASQUERADE 2>/dev/null || \
iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IFACE" -j MASQUERADE

iptables -C FORWARD -s 10.8.0.0/24 -j ACCEPT 2>/dev/null || \
iptables -A FORWARD -s 10.8.0.0/24 -j ACCEPT

iptables -C FORWARD -d 10.8.0.0/24 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
iptables -A FORWARD -d 10.8.0.0/24 -m state --state RELATED,ESTABLISHED -j ACCEPT

# TCP MSS Clamping: Strict static clamp for MTU 1120 (1120 - 40 = 1080) to eliminate PMTUD Black Hole
iptables -t mangle -C FORWARD -i tun0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1080 2>/dev/null || \
iptables -t mangle -A FORWARD -i tun0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1080

iptables -t mangle -C FORWARD -o tun0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1080 2>/dev/null || \
iptables -t mangle -A FORWARD -o tun0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1080

# Persist firewall rules across reboots
if command -v netfilter-persistent &> /dev/null; then
    netfilter-persistent save > /dev/null 2>&1 || true
    systemctl enable netfilter-persistent > /dev/null 2>&1 || true
fi

# Open ports in firewalld (if active)
if command -v firewall-cmd &> /dev/null && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port=3478/udp --add-port=7882/udp --add-port=50001-50022/udp --add-port=8085/tcp > /dev/null 2>&1 || true
    firewall-cmd --reload > /dev/null 2>&1 || true
fi

# Open ports in ufw (if active)
if command -v ufw &> /dev/null && ufw status | grep -qw "active"; then
    ufw allow 3478/udp > /dev/null 2>&1 || true
    ufw allow 7882/udp > /dev/null 2>&1 || true
    ufw allow 50001:50022/udp > /dev/null 2>&1 || true
    ufw allow 8085/tcp > /dev/null 2>&1 || true
fi

# Generate config.env (preserving existing secret on upgrade)
CONFIG_ENV="/opt/whitertc/config.env"
if [ ! -f "$CONFIG_ENV" ]; then
    EXISTING_SECRET=$(grep -oP '(?<="sharedSecret": ")[^"]+' /opt/whitertc/config.json 2>/dev/null || grep -oP '(?<=sharedSecret:\s)[^\s,]+' /opt/whitertc/config.json 2>/dev/null || true)
    if [ -n "$EXISTING_SECRET" ]; then
        GENERATED_SECRET="$EXISTING_SECRET"
    else
        GENERATED_SECRET=$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 32)
    fi
    cat << ENV_EOF > "$CONFIG_ENV"
PUBLIC_HOST=${DETECTED_IP}
WHITE_PROXY_PUBLIC_HOST=${DETECTED_IP}
WHITE_PROXY_PORTS=3478,7882,50001-50022
WHITE_PROXY_TUN_IFACE=tun0
WHITE_PROXY_SERVER_IP=10.8.0.1
WHITE_PROXY_SUBNET=10.8.0.0/24
WHITE_PROXY_MTU=1120
WHITE_PROXY_HTTP_PORT=8089
WHITE_PROXY_HTTP_HOST=127.0.0.1

WHITE_PROXY_CORE_SECRET=${GENERATED_SECRET}
CORE_SECRET=${GENERATED_SECRET}
CORE_RPC_URL=http://127.0.0.1:8089/core/rpc

BACKEND_PORT=8085
DB_PATH=/opt/whitertc/data/white_proxy.db

# Telegram Bot Administration (optional)
TELEGRAM_BOT_TOKEN=${TG_BOT_TOKEN}
TELEGRAM_ADMIN_ID=${TG_ADMIN_ID}
ENV_EOF
    chmod 600 "$CONFIG_ENV"
else
    sed -i 's/^WHITE_PROXY_PORTS=.*/WHITE_PROXY_PORTS=3478,7882,50001-50022/' "$CONFIG_ENV" 2>/dev/null || true
    sed -i 's/BACKEND_PORT=8080/BACKEND_PORT=8085/' "$CONFIG_ENV" 2>/dev/null || true
    sed -i 's/WHITE_PROXY_MTU=.*/WHITE_PROXY_MTU=1120/' "$CONFIG_ENV" 2>/dev/null || true
    if ! grep -q "WHITE_PROXY_HTTP_HOST=" "$CONFIG_ENV"; then
        echo "WHITE_PROXY_HTTP_HOST=127.0.0.1" >> "$CONFIG_ENV"
    fi
    if [ -n "$TG_BOT_TOKEN" ]; then
        if grep -q "TELEGRAM_BOT_TOKEN=" "$CONFIG_ENV"; then
            sed -i "s|^TELEGRAM_BOT_TOKEN=.*|TELEGRAM_BOT_TOKEN=${TG_BOT_TOKEN}|" "$CONFIG_ENV"
        else
            echo "TELEGRAM_BOT_TOKEN=${TG_BOT_TOKEN}" >> "$CONFIG_ENV"
        fi
    fi
    if [ -n "$TG_ADMIN_ID" ]; then
        if grep -q "TELEGRAM_ADMIN_ID=" "$CONFIG_ENV"; then
            sed -i "s|^TELEGRAM_ADMIN_ID=.*|TELEGRAM_ADMIN_ID=${TG_ADMIN_ID}|" "$CONFIG_ENV"
        else
            echo "TELEGRAM_ADMIN_ID=${TG_ADMIN_ID}" >> "$CONFIG_ENV"
        fi
    fi
fi

# Service 1: whitertc-core.service (Data Plane)
CORE_BIN="/opt/whitertc/core/bin/server"
if [ -f "/opt/whitertc/core/whitertc-server" ]; then
    CORE_BIN="/opt/whitertc/core/whitertc-server"
fi

cat << CORE_SVC_EOF > /etc/systemd/system/whitertc-core.service
[Unit]
Description=WhiteRTC WebRTC Dataplane Server (Core)
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/whitertc
EnvironmentFile=/opt/whitertc/config.env
ExecStart=${CORE_BIN}
Restart=always
RestartSec=3
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
CORE_SVC_EOF

# Service 2: whitertc-backend.service (Control Plane)
BACKEND_EXEC="/opt/whitertc/backend/bin/backend"
if [ -x "/opt/whitertc/backend/whitertc-backend" ]; then
    BACKEND_EXEC="/opt/whitertc/backend/whitertc-backend -Xmx64m"
elif [ -f "/opt/whitertc/backend/backend.jar" ]; then
    JAVA_BIN="/usr/bin/java"
    if [ -x "/opt/jre21/bin/java" ]; then
        JAVA_BIN="/opt/jre21/bin/java"
    elif [ -x "/usr/local/bin/java" ]; then
        JAVA_BIN="/usr/local/bin/java"
    elif command -v java >/dev/null 2>&1; then
        JAVA_BIN="$(command -v java)"
    fi
    BACKEND_EXEC="${JAVA_BIN} -Xms64m -Xmx384m -jar /opt/whitertc/backend/backend.jar"
fi

cat << BACKEND_SVC_EOF > /etc/systemd/system/whitertc-backend.service
[Unit]
Description=WhiteRTC Control Plane Backend & Admin API
After=whitertc-core.service network.target
Wants=whitertc-core.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/whitertc
EnvironmentFile=/opt/whitertc/config.env
ExecStart=${BACKEND_EXEC}
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
BACKEND_SVC_EOF

chmod +x /opt/whitertc/core/bin/* /opt/whitertc/backend/bin/* 2>/dev/null || true

systemctl daemon-reload
systemctl enable whitertc-core.service whitertc-backend.service
systemctl restart whitertc-core.service
sleep 2
systemctl restart whitertc-backend.service
sleep 2
REMOTE_SCRIPT_EOF

# 6. Health check and service status
echo "==> [6/6] Checking services and core health status..."
ssh "$VPS_HOST" "
echo '--- whitertc-core status ---'
sudo systemctl status whitertc-core.service --no-pager -n 5 || true
echo '--- whitertc-backend status ---'
sudo systemctl status whitertc-backend.service --no-pager -n 5 || true
echo '--- Testing Core <-> Backend link ---'
sleep 3
sudo whitertc-admin info || true
"

echo "=================================================================="
echo "🎉 WhiteRTC deployment completed successfully!"
echo "👉 To manage users, connect to the VPS via SSH and run:"
echo "   ssh $VPS_HOST"
echo "   whitertc-admin"
echo "   # or add a user directly:"
echo "   whitertc-admin add <name> 30"
echo "=================================================================="
