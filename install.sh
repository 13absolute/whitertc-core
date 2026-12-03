#!/usr/bin/env bash
# ==============================================================================
# WhiteRTC Server & Control Plane — Production One-Line Installer
# Repository: https://github.com/13absolute/whitertc-core
# ==============================================================================
set -euo pipefail

# ANSI Colors
CLR_RESET="\033[0m"
CLR_BOLD="\033[1m"
CLR_RED="\033[31m"
CLR_GREEN="\033[32m"
CLR_YELLOW="\033[33m"
CLR_BLUE="\033[34m"
CLR_MAGENTA="\033[35m"
CLR_CYAN="\033[36m"
CLR_GRAY="\033[90m"

GITHUB_REPO="13absolute/whitertc-core"
RELEASE_TAG="${RELEASE_TAG:-latest}"
INSTALL_DIR="/opt/whitertc"
DATA_DIR="$INSTALL_DIR/data"
CONFIG_ENV="$INSTALL_DIR/config.env"
NON_INTERACTIVE="${NON_INTERACTIVE:-0}"
TG_BOT_TOKEN="${TG_BOT_TOKEN:-}"
TG_ADMIN_ID="${TG_ADMIN_ID:-}"

# Parse optional command-line flags
for arg in "$@"; do
    case "$arg" in
        --non-interactive|-y)
            NON_INTERACTIVE=1
            ;;
        --tg-token=*)
            TG_BOT_TOKEN="${arg#*=}"
            ;;
        --tg-admin=*)
            TG_ADMIN_ID="${arg#*=}"
            ;;
        --tag=*)
            RELEASE_TAG="${arg#*=}"
            ;;
    esac
done

echo -e "${CLR_CYAN}${CLR_BOLD}"
echo "======================================================================"
echo "          🛡️  WhiteRTC High-Performance L3 Overlay VPN               "
echo "              Automated Production Server Installer                   "
echo "======================================================================"
echo -e "${CLR_RESET}"

# 1. Root check
if [ "$(id -u)" -ne 0 ]; then
    echo -e "${CLR_RED}Ошибка: этот скрипт должен выполняться с правами root (sudo bash install.sh)${CLR_RESET}"
    exit 1
fi

# 2. Interactive Telegram Bot configuration prompt (if terminal attached and not yet set)
if [ -t 0 ] || [ -e /dev/tty ]; then
    TTY_DEV="/dev/tty"
else
    TTY_DEV=""
fi

if [ "$NON_INTERACTIVE" != "1" ] && [ -z "$TG_BOT_TOKEN" ] && [ -n "$TTY_DEV" ]; then
    echo -e "${CLR_YELLOW}📱 Настройка Telegram-бота (опционально):${CLR_RESET}"
    read -r -p "Хотите подключить Telegram-бота для управления сервером? [y/N]: " ENABLE_TG < "$TTY_DEV" || ENABLE_TG="n"
    if [[ "$ENABLE_TG" =~ ^[YyДд]$ ]]; then
        read -r -p "Введите Telegram Bot Token (от @BotFather): " TG_BOT_TOKEN < "$TTY_DEV" || true
        read -r -p "Введите ваш Telegram Chat ID (число): " TG_ADMIN_ID < "$TTY_DEV" || true
    fi
fi

# 3. Install OS dependencies
echo -e "\n${CLR_BLUE}==> [1/6] Установка системных зависимостей...${CLR_RESET}"
if command -v apt-get &> /dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq openjdk-21-jre-headless iptables iproute2 curl qrencode python3 iptables-persistent netfilter-persistent ethtool > /dev/null
elif command -v dnf &> /dev/null; then
    dnf install -y -q java-21-openjdk-headless iptables iproute curl qrencode python3 ethtool > /dev/null
elif command -v yum &> /dev/null; then
    yum install -y -q java-21-openjdk-headless iptables iproute curl qrencode python3 ethtool > /dev/null
else
    echo -e "${CLR_RED}Неподдерживаемый пакетный менеджер. Убедитесь, что установлены Java 21, iptables, iproute2, curl, python3.${CLR_RESET}"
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

# 4. Kernel Tuning (sysctl)
echo -e "${CLR_BLUE}==> [2/6] Применение сетевых оптимизаций ядра Linux (BBR, буферы сокетов, conntrack)...${CLR_RESET}"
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

# 5. Network Interface & Firewall (NAT Masquerade & TCP MSS Clamping)
echo -e "${CLR_BLUE}==> [3/6] Настройка маршрутизации, TCP MSS Clamping и iptables NAT...${CLR_RESET}"
WAN_IFACE=$(ip -4 route show default 2>/dev/null | awk '{print $5}' | head -n1 || echo "eth0")
DETECTED_IP=$(curl -s4 --max-time 3 https://api.ipify.org 2>/dev/null || curl -s4 --max-time 3 https://ifconfig.me 2>/dev/null || ip -4 addr show dev "$WAN_IFACE" | grep -oP '(?<=inet\s)\d+(\.\d+){3}' | head -n1 || echo "127.0.0.1")

iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IFACE" -j MASQUERADE 2>/dev/null || \
iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IFACE" -j MASQUERADE

iptables -C FORWARD -s 10.8.0.0/24 -j ACCEPT 2>/dev/null || \
iptables -A FORWARD -s 10.8.0.0/24 -j ACCEPT

iptables -C FORWARD -d 10.8.0.0/24 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
iptables -A FORWARD -d 10.8.0.0/24 -m state --state RELATED,ESTABLISHED -j ACCEPT

# Strict TCP MSS Clamping for MTU 1120 (1120 - 40 = 1080) in both directions to eliminate PMTUD Black Hole
iptables -t mangle -C FORWARD -i tun0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1080 2>/dev/null || \
iptables -t mangle -A FORWARD -i tun0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1080

iptables -t mangle -C FORWARD -o tun0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1080 2>/dev/null || \
iptables -t mangle -A FORWARD -o tun0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1080

if command -v netfilter-persistent &> /dev/null; then
    netfilter-persistent save > /dev/null 2>&1 || true
    systemctl enable netfilter-persistent > /dev/null 2>&1 || true
fi

# Firewall opening (UFW / Firewalld)
if command -v ufw &> /dev/null && ufw status | grep -qw "active"; then
    ufw allow 3478/udp > /dev/null 2>&1 || true
    ufw allow 7882/udp > /dev/null 2>&1 || true
    ufw allow 50001:50022/udp > /dev/null 2>&1 || true
    ufw allow 8085/tcp > /dev/null 2>&1 || true
fi
if command -v firewall-cmd &> /dev/null && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port=3478/udp --add-port=7882/udp --add-port=50001-50022/udp --add-port=8085/tcp > /dev/null 2>&1 || true
    firewall-cmd --reload > /dev/null 2>&1 || true
fi

# 6. Prepare directories
mkdir -p "$INSTALL_DIR/core" "$INSTALL_DIR/backend" "$DATA_DIR"
chmod 700 "$DATA_DIR"

# 7. Download Release Binaries from GitHub Releases
echo -e "${CLR_BLUE}==> [4/6] Загрузка скомпилированных артефактов из GitHub ($GITHUB_REPO)...${CLR_RESET}"

if [ "$RELEASE_TAG" = "latest" ]; then
    DOWNLOAD_URL_BASE="https://github.com/$GITHUB_REPO/releases/latest/download"
else
    DOWNLOAD_URL_BASE="https://github.com/$GITHUB_REPO/releases/download/$RELEASE_TAG"
fi

echo -e "  Скачивание нативного датаплейна ${CLR_CYAN}whitertc-server${CLR_RESET}..."
curl -fsSL --retry 3 "$DOWNLOAD_URL_BASE/whitertc-server" -o "$INSTALL_DIR/core/whitertc-server"
chmod +x "$INSTALL_DIR/core/whitertc-server"

echo -e "  Скачивание нативного контрол-плейна ${CLR_CYAN}whitertc-backend${CLR_RESET}..."
if curl -fsSL --retry 3 "$DOWNLOAD_URL_BASE/whitertc-backend" -o "$INSTALL_DIR/backend/whitertc-backend"; then
    chmod +x "$INSTALL_DIR/backend/whitertc-backend"
    rm -f "$INSTALL_DIR/backend/backend.jar"
    BACKEND_EXEC="/opt/whitertc/backend/whitertc-backend -Xmx64m"
else
    echo -e "  Нативный бинарник не найден, скачивание ${CLR_CYAN}backend.jar${CLR_RESET}..."
    curl -fsSL --retry 3 "$DOWNLOAD_URL_BASE/backend.jar" -o "$INSTALL_DIR/backend/backend.jar"
    BACKEND_EXEC="/usr/bin/java -Xmx512m -jar /opt/whitertc/backend/backend.jar"
fi

echo -e "  Скачивание утилиты управления ${CLR_CYAN}whitertc-admin${CLR_RESET}..."
curl -fsSL --retry 3 "$DOWNLOAD_URL_BASE/whitertc-admin" -o "/usr/local/bin/whitertc-admin"
chmod +x "/usr/local/bin/whitertc-admin"
ln -sf "/usr/local/bin/whitertc-admin" "/usr/bin/whitertc-admin"

# 8. Configure config.env (preserve existing secret on upgrade)
echo -e "${CLR_BLUE}==> [5/6] Конфигурация параметров окружения...${CLR_RESET}"
if [ ! -f "$CONFIG_ENV" ]; then
    GENERATED_SECRET=$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 32)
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
DB_PATH=${DATA_DIR}/white_proxy.db

TELEGRAM_BOT_TOKEN=${TG_BOT_TOKEN}
TELEGRAM_ADMIN_ID=${TG_ADMIN_ID}
ENV_EOF
    chmod 600 "$CONFIG_ENV"
else
    # Update public IP and bot tokens if supplied
    sed -i "s/^PUBLIC_HOST=.*/PUBLIC_HOST=${DETECTED_IP}/" "$CONFIG_ENV"
    sed -i "s/^WHITE_PROXY_PUBLIC_HOST=.*/WHITE_PROXY_PUBLIC_HOST=${DETECTED_IP}/" "$CONFIG_ENV"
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

# 9. Register systemd services
cat << 'CORE_SVC_EOF' > /etc/systemd/system/whitertc-core.service
[Unit]
Description=WhiteRTC WebRTC Dataplane Server (Core)
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/whitertc
EnvironmentFile=/opt/whitertc/config.env
ExecStart=/opt/whitertc/core/whitertc-server
Restart=always
RestartSec=3
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
CORE_SVC_EOF

cat << BACKEND_SVC_EOF > /etc/systemd/system/whitertc-backend.service
[Unit]
Description=WhiteRTC Control Plane Backend
After=network.target whitertc-core.service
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

systemctl daemon-reload
systemctl enable whitertc-core.service whitertc-backend.service > /dev/null 2>&1
systemctl restart whitertc-core.service whitertc-backend.service

# 10. Verification and initial user generation
echo -e "${CLR_BLUE}==> [6/6] Проверка статуса сервисов и инициализация...${CLR_RESET}"
sleep 3

for i in {1..15}; do
    if curl -s "http://127.0.0.1:8085/api/rpc" > /dev/null 2>&1 || [ $? -eq 52 ]; then
        break
    fi
    sleep 1
done

echo -e "\n${CLR_GREEN}${CLR_BOLD}======================================================================${CLR_RESET}"
echo -e "${CLR_GREEN}${CLR_BOLD}   🎉 УСТАНОВКА УСПЕШНО ЗАВЕРШЕНА! WhiteRTC ГОТОВ К РАБОТЕ!          ${CLR_RESET}"
echo -e "${CLR_GREEN}${CLR_BOLD}======================================================================${CLR_RESET}"
echo -e " Публичный хост:      ${CLR_CYAN}${DETECTED_IP}${CLR_RESET}"
echo -e " Dataplane (WebRTC):  ${CLR_CYAN}3478, 7882, 50001-50022 UDP${CLR_RESET}"
echo -e " Control Plane (RPC): ${CLR_CYAN}8085 TCP${CLR_RESET}"
if [ -n "$TG_BOT_TOKEN" ]; then
    echo -e " Telegram Bot:        ${CLR_GREEN}АКТИВИРОВАН${CLR_RESET}"
else
    echo -e " Telegram Bot:        ${CLR_GRAY}Не настроен (можно указать в /opt/whitertc/config.env)${CLR_RESET}"
fi
echo -e " Утилита управления:  ${CLR_YELLOW}whitertc-admin${CLR_RESET} (доступна глобально)"
echo -e "----------------------------------------------------------------------"

# Check if users already exist, if not — create first client
USER_COUNT=$(python3 -c '
import urllib.request, json
try:
    req = urllib.request.Request("http://127.0.0.1:8085/api/rpc", data=json.dumps({"type":"list_users"}).encode(), headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(req, timeout=3) as resp:
        data = json.loads(resp.read().decode())
        print(len(data.get("users", [])))
except Exception:
    print("-1")
' 2>/dev/null || echo "-1")

if [ "$USER_COUNT" = "0" ]; then
    echo -e "${CLR_BOLD}Создание первого клиента 'admin' (срок: 365 дн)...${CLR_RESET}"
    whitertc-admin add admin 365 || true
else
    echo -e "${CLR_BOLD}Текущий список клиентов ноды:${CLR_RESET}"
    whitertc-admin list || true
fi

echo -e "${CLR_GREEN}${CLR_BOLD}======================================================================${CLR_RESET}"
echo -e "${CLR_CYAN}💡 Для управления сервером просто введите команду: ${CLR_BOLD}whitertc-admin${CLR_RESET}\n"
