#!/bin/bash
# ==============================================================================
# WhiteRTC - VPS Deployment & Service Setup Script
# ==============================================================================
set -euo pipefail

APP_NAME="white-proxy"
INSTALL_DIR="/opt/${APP_NAME}"
SERVICE_FILE="/etc/systemd/system/${APP_NAME}.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NATIVE_BIN="${SCRIPT_DIR}/build/native/nativeCompile/white-proxy-server"
JAR_SOURCE_DIR="${SCRIPT_DIR}/build/libs"
FAT_JAR="${JAR_SOURCE_DIR}/server-all.jar"

DEFAULT_PORT="${WHITE_PROXY_PORT:-3478}"
DEFAULT_SECRET="${WHITE_PROXY_SECRET:-white-proxy-secret-key-32b-long!!}"
DEFAULT_SUBNET="${WHITE_PROXY_SUBNET:-10.8.0.0/24}"

echo "=================================================================="
echo "🚀 Развертывание WhiteRTC TURN Dataplane Server"
echo "=================================================================="

# 1. Проверка прав root
if [ "$EUID" -ne 0 ]; then
    echo "❌ Ошибка: Скрипт развертывания должен быть запущен с правами root (sudo)!"
    exit 1
fi

mkdir -p "$INSTALL_DIR"

# 2. Определение режима запуска: Нативный бинарник (Native ELF) vs Fat JAR (JVM)
if [ -f "$NATIVE_BIN" ]; then
    echo "⚡ Обнаружен нативный бинарник GraalVM ($NATIVE_BIN)!"
    echo "📦 Проверка системных утилит ядра (iptables, iproute)..."
    if ! command -v iptables &> /dev/null; then
        if command -v apt-get &> /dev/null; then
            apt-get update -qq && apt-get install -y -qq iptables iproute2
        elif command -v dnf &> /dev/null; then
            dnf install -y -q iptables iproute
        elif command -v yum &> /dev/null; then
            yum install -y -q iptables iproute
        fi
    fi

    cp "$NATIVE_BIN" "${INSTALL_DIR}/${APP_NAME}"
    cp -f "$(dirname "$NATIVE_BIN")"/*.so "${INSTALL_DIR}/" 2>/dev/null || true
    chmod +x "${INSTALL_DIR}/${APP_NAME}"
    EXEC_CMD="${INSTALL_DIR}/${APP_NAME}"
    MODE_DESC="Native AOT Binary (Ultra-low RAM, No JVM needed)"
elif [ -f "$FAT_JAR" ]; then
    echo "☕ Обнаружен Fat JAR ($FAT_JAR). Запуск в среде OpenJDK 21..."
    if ! command -v java &> /dev/null; then
        echo "📦 Java не найдена. Установка JRE..."
        if command -v apt-get &> /dev/null; then
            apt-get update -qq && apt-get install -y -qq openjdk-21-jre-headless iptables iproute2
        elif command -v dnf &> /dev/null; then
            dnf install -y -q java-21-openjdk-headless iptables iproute
        fi
    fi

    cp "$FAT_JAR" "${INSTALL_DIR}/${APP_NAME}.jar"
    EXEC_CMD="/usr/bin/java -Xms128m -Xmx512m -jar ${INSTALL_DIR}/${APP_NAME}.jar"
    MODE_DESC="JVM HotSpot (OpenJDK 21)"
else
    echo "❌ Ошибка: Не найден ни нативный бинарник ($NATIVE_BIN), ни Fat JAR ($FAT_JAR)."
    echo "Соберите проект перед развертыванием:"
    echo "• Нативный бинарник: ./gradlew :server:nativeCompile"
    echo "• Либо Fat JAR:     ./gradlew :server:buildFatJar"
    exit 1
fi

# 3. Настройка сетевого экрана (firewalld при наличии)
if systemctl is-active --quiet firewalld 2>/dev/null; then
    echo "🔥 Настройка firewalld (порты ${DEFAULT_PORT}/udp и 8080/tcp)..."
    firewall-cmd --permanent --add-port="${DEFAULT_PORT}/udp" > /dev/null 2>&1 || true
    firewall-cmd --permanent --add-port="8080/tcp" > /dev/null 2>&1 || true
    firewall-cmd --reload > /dev/null 2>&1 || true
fi

# 3. Включение постоянного IP-форвардинга в ядре Linux
echo "🔧 Настройка параметров ядра Linux (IP Forwarding)..."
cat > /etc/sysctl.d/99-whiteproxy.conf << EOF
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
EOF
sysctl --system > /dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-whiteproxy.conf > /dev/null 2>&1

# 4. Конфигурация системного сервиса systemd
echo "⚙️ Создание службы systemd (${SERVICE_FILE})..."
cat > "$SERVICE_FILE" << EOF
[Unit]
Description=WhiteRTC TURN Dataplane Server (${MODE_DESC})
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
Environment="WHITE_PROXY_PORT=${DEFAULT_PORT}"
Environment="WHITE_PROXY_SECRET=${DEFAULT_SECRET}"
Environment="WHITE_PROXY_SUBNET=${DEFAULT_SUBNET}"
ExecStart=${EXEC_CMD}
Restart=always
RestartSec=5
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

# 7. Перезагрузка systemd и запуск службы
echo "🔄 Активация и запуск службы..."
systemctl daemon-reload
systemctl enable "$APP_NAME"
systemctl restart "$APP_NAME"

echo "=================================================================="
echo "✅ Сервер WhiteRTC успешно установлен и запущен!"
echo "Статус службы:"
systemctl status "$APP_NAME" --no-pager -l || true
echo "=================================================================="
echo "Параметры для клиента в приложении:"
echo "• IP VPS:       $(curl -s https://api.ipify.org || echo '<ваш_IP_сервера>')"
echo "• Порт UDP:     ${DEFAULT_PORT}"
echo "• Ключ (Noise): ${DEFAULT_SECRET}"
echo "=================================================================="
