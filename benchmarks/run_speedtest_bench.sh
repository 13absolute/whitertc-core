#!/usr/bin/env bash
set -euo pipefail
export PATH="/home/esoda/Android/Sdk/platform-tools:$PATH"

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DETECTED_SERIAL=$(adb get-serialno 2>/dev/null | grep -v "unknown" | head -n 1 || echo "")
export ANDROID_SERIAL="${ANDROID_SERIAL:-${DETECTED_SERIAL}}"
VPS_HOST="${VPS_HOST:-${1:-nlproxy}}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
LOG_FILE="${BENCH_DIR}/bench_${TIMESTAMP}.log"
JSON_FILE="${BENCH_DIR}/latest.json"
KERNEL_LOG="${BENCH_DIR}/kernel_${TIMESTAMP}.log"
SRV_LOG="${BENCH_DIR}/srv_${TIMESTAMP}.log"

VPS_PCAP="${BENCH_DIR}/bench_vps_${TIMESTAMP}.pcap"
EMU_PCAP="${BENCH_DIR}/bench_emu_${TIMESTAMP}.pcap"

echo "======================================================="
echo "==> ЗАПУСК АВТОМАТИЗИРОВАННОГО БЕНЧМАРКА СКОРОСТИ..."
echo "==> VPS Host:       $VPS_HOST"
echo "==> Android Device: ${ANDROID_SERIAL:-<default>}"
echo "==> Клиентский лог: $LOG_FILE"
echo "==> JSON результат: $JSON_FILE"
echo "==> Лог ядра VPS:   $KERNEL_LOG"
echo "==> Лог ядра White: $SRV_LOG"
echo "======================================================="

# Сбор серверных логов в фоне
ssh "$VPS_HOST" "whitertc-admin logs -f" > "$SRV_LOG" 2>/dev/null &
SRV_PID=$!

# Сбор сетевых метрик ядра Linux на VPS (UDP drops, SNMP, ss -ti)
ssh "$VPS_HOST" "bash -c '
while true; do
  ts=\$(date +%s%3N)
  snmp=\$(grep \"^Udp: \" /proc/net/snmp 2>/dev/null | tail -n 1)
  tcps=\$(ss -ti -H \"( sport = :8089 or dport = :8089 )\" 2>/dev/null | tr \"\n\" \" \")
  echo \"epoch=\$ts snmp=[\$snmp] tcp=[\$tcps]\"
  sleep 1
done
'" > "$KERNEL_LOG" 2>/dev/null &
KERNEL_PID=$!

# Запуск опционального сбора дампов пакетов (128 байт заголовок)
ssh "$VPS_HOST" "tcpdump -i any -n -s 128 '(port 8089 or port 8625 or portrange 50001-50024 or port 3478 or port 7882)' -w /tmp/bench_${TIMESTAMP}.pcap 2>/dev/null" >/dev/null 2>&1 &
TCPDUMP_VPS_PID=$!

adb shell "tcpdump -i any -n -s 128 '(port 8089 or port 8625 or portrange 50001-50024 or port 3478 or port 7882)' -w /sdcard/bench_${TIMESTAMP}.pcap 2>/dev/null" >/dev/null 2>&1 &
TCPDUMP_EMU_PID=$!

cleanup() {
  kill "$KERNEL_PID" "$SRV_PID" "${LOGCAT_PID:-}" 2>/dev/null || true
  ssh "$VPS_HOST" "pkill -f 'tcpdump.*bench_${TIMESTAMP}'" 2>/dev/null || true
  adb shell "pkill -f 'tcpdump.*bench_${TIMESTAMP}'" 2>/dev/null || true
}
trap cleanup EXIT

# Сброс предыдущего состояния приложения
adb shell am force-stop com.whitertc

# Очистка старых логов logcat
adb logcat -c

# Запуск приложения с флагом auto_benchmark
echo "==> Запуск приложения WhiteRTC в режиме авто-бенчмарка..."
adb shell am start -n com.whitertc/.MainActivity --ez auto_benchmark true

IN_JSON=0
> "$JSON_FILE"
> "$LOG_FILE"

# Фоновый сбор логов в файл с параллельным чтением
adb logcat -v tag -s SPEEDTEST-BENCH:V TURN-DIAG:V WhiteTunnelEngine:I WhiteVpnService:I >> "$LOG_FILE" 2>&1 &
LOGCAT_PID=$!

tail -n +1 -F "$LOG_FILE" 2>/dev/null | while read -r line; do
    echo "$line"

    if [[ "$line" == *"BENCHMARK_JSON_START"* ]]; then
        IN_JSON=1
        > "$JSON_FILE"
        continue
    elif [[ "$line" == *"BENCHMARK_JSON_END"* ]]; then
        IN_JSON=0
        continue
    fi

    if [ "$IN_JSON" -eq 1 ]; then
        clean_json_line=$(echo "$line" | sed 's/^.*SPEEDTEST-BENCH: //')
        echo "$clean_json_line" >> "$JSON_FILE"
    fi

    if [[ "$line" == *"BENCHMARK_COMPLETE"* ]]; then
        echo ""
        echo "======================================================="
        echo "==> БЕНЧМАРК УСПЕШНО ЗАВЕРШЕН!"
        echo "==> Результаты сохранены в: $LOG_FILE и $JSON_FILE"
        echo "======================================================="
        kill "$LOGCAT_PID" 2>/dev/null || true
        pkill -P $$ tail 2>/dev/null || true
        break
    fi
done

sleep 2
cleanup

# Копирование дампов при наличии
echo "==> Проверка PCAP дампов пакетов..."
adb pull "/sdcard/bench_${TIMESTAMP}.pcap" "$EMU_PCAP" 2>/dev/null || true
adb shell "rm -f /sdcard/bench_${TIMESTAMP}.pcap" 2>/dev/null || true
scp "$VPS_HOST:/tmp/bench_${TIMESTAMP}.pcap" "$VPS_PCAP" 2>/dev/null || true
ssh "$VPS_HOST" "rm -f /tmp/bench_${TIMESTAMP}.pcap" 2>/dev/null || true

echo ""
echo "==> ЗАПУСК АНАЛИЗАТОРА ДИАГНОСТИКИ..."
python3 "${BENCH_DIR}/analyze_diag.py" "$LOG_FILE" "$SRV_LOG" "$KERNEL_LOG" || true
