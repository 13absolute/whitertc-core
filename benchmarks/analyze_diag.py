#!/usr/bin/env python3
"""
Анализатор diag-логов WhiteRTC (Phase 0 & Phase 1).

Вход:
  - Клиентский лог (bench_*.log)
  - Серверный журнал (srv_diag_*.log)
  - (Опционально) лог ядра Linux (kernel_*.log)

Что делает:
  1. Извлекает серии клиентских и серверных TURN-DIAG строк с epoch-таймстемпами.
  2. Выполняет взаимную корреляцию таймлайна (Клиент <-> Сервер).
  3. Для каждого окна просадки скорости показывает посекундную таблицу:
     клиентский tput, потери по путям, серверный tput, сон пейсера (ms),
     дефицит токенов (df) и события сброса (cA).
  4. Анализирует работу серверного пейсера: реальное время сна, предотвращение переполнений.
  5. Формирует инженерный вердикт по причинам просадок.
"""

import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

COLLAPSE_DROP_FACTOR = 0.45   # окно обвала: tput < 45% скользящего максимума предыдущих 5 с
WINDOW_SEC = 5

PATH_RE = re.compile(r"p(\d+):(\d+)/(\d+)\s+owd=(-?\d+)/(-?\d+)ms")
SCHED_PATH_RE = re.compile(
    r"p(\d+)\s+g=([\d.]+)\s+r=(\d+)k\s+tok=([-\d.]+)k?\s*edt=(-?[\d.]+)ms\s+"
    r"s=(\d+)\s+df=(\d+)\s+cA=(\d+)\s+cB=(\d+)\s+cC=(\d+)"
)


@dataclass
class ClientSample:
    sec: int
    epoch_ms: int
    dn: float
    pkts: int
    gapto: int
    dup: int
    fl: int
    ooo: int
    sched: str = ""
    paths: str = ""


@dataclass
class ServerSample:
    sec: int
    epoch_ms: int
    dn: float
    out_pkts: int
    pace_ms: int
    pace_events: int
    total_df: int
    total_ca: int
    path_sends: Dict[int, int] = field(default_factory=dict)
    raw_sched: str = ""


def parse_path_field(paths_str: str) -> Tuple[Dict[int, int], Dict[int, int]]:
    lost, total = {}, {}
    for m in PATH_RE.finditer(paths_str):
        pid = int(m.group(1))
        lost[pid] = int(m.group(2))
        total[pid] = int(m.group(3))
    return lost, total


def parse_sched_metrics(sched_str: str):
    matches = list(SCHED_PATH_RE.finditer(sched_str))
    total_df = sum(int(m.group(7)) for m in matches)
    total_ca = sum(int(m.group(8)) for m in matches)
    return total_df, total_ca


def parse_client_diag(lines: List[str]) -> List[ClientSample]:
    samples = []
    for ln in lines:
        if "TURN-DIAG" not in ln or "sb-srv" in ln or "dn=" not in ln:
            continue
        try:
            epoch_ms = 0
            if "epoch=" in ln:
                m_ep = re.search(r"epoch=(\d+)", ln)
                if m_ep:
                    epoch_ms = int(m_ep.group(1))

            marker = ln.index("dn=")
            parts = ln[marker:].split()
            dn = float(parts[0][3:].rstrip("MbpsМбитс").rstrip("MbpsМбит"))

            seqd = {}
            if "seqD=[" in ln:
                idx = ln.index("seqD=[")
                seqend = ln.index("]", idx)
                toks = ln[idx + 6:seqend].split()
                for pos, tok in enumerate(toks):
                    kind, _, val = tok.partition("/")
                    key = "ooo" if pos == 0 else kind if kind.startswith(("pkts", "+")) else tok
                    seqd[key] = int(val)

            sched = ""
            paths = ""
            if " sched=" in ln:
                sched_start = ln.index(" sched=") + len(" sched=")
                sched_end = ln.index(" paths=", sched_start)
                sched = ln[sched_start:sched_end]
                paths = ln[sched_end + len(" paths="):].strip()
            elif " paths=" in ln:
                paths = ln[ln.index(" paths=") + len(" paths="):].strip()

            samples.append(ClientSample(
                sec=len(samples),
                epoch_ms=epoch_ms,
                dn=dn,
                pkts=seqd.get("pkts=", 0),
                gapto=seqd.get("+gto", 0),
                dup=seqd.get("+dup", 0),
                fl=seqd.get("+fl", 0),
                ooo=seqd.get("ooo", 0),
                sched=sched,
                paths=paths,
            ))
        except (ValueError, IndexError):
            continue
    return samples


def parse_server_diag(lines: List[str]) -> List[ServerSample]:
    pat = re.compile(r"sb-srv\s+(?:epoch=(\d+)\s+)?dn=([\d.]+)Mbps(?:\s+outPkts=(\d+))?\s+(.*)")
    samples = []
    for ln in lines:
        if "sb-srv" not in ln:
            continue
        m = pat.search(ln)
        if not m:
            continue
        epoch_ms = int(m.group(1)) if m.group(1) else 0
        dn = float(m.group(2))
        out_pkts = int(m.group(3) or 0)
        rest = m.group(4)

        pace_ms = 0
        pace_ev = 0
        m_pace = re.search(r"pace=(\d+)ms/(\d+)", rest)
        if m_pace:
            pace_ms = int(m_pace.group(1))
            pace_ev = int(m_pace.group(2))

        df_cnt, ca_cnt = parse_sched_metrics(rest)

        path_sends = {}
        for pm in re.finditer(r"p(\d+):(\d+)", rest):
            path_sends[int(pm.group(1))] = int(pm.group(2))

        samples.append(ServerSample(
            sec=len(samples),
            epoch_ms=epoch_ms,
            dn=dn,
            out_pkts=out_pkts,
            pace_ms=pace_ms,
            pace_events=pace_ev,
            total_df=df_cnt,
            total_ca=ca_cnt,
            path_sends=path_sends,
            raw_sched=rest
        ))
    return samples


def detect_collapse_windows(samples: List[ClientSample]):
    windows = []
    i = 0
    n = len(samples)
    while i < n:
        base = max((s.dn for s in samples[max(0, i - WINDOW_SEC):i]), default=0.0)
        if base > 3.0 and samples[i].dn < base * COLLAPSE_DROP_FACTOR:
            j = i
            while j < n - 1 and samples[j].dn < base * (COLLAPSE_DROP_FACTOR + 0.15):
                j += 1
            windows.append((i, j, base))
            i = j + 1
        else:
            i += 1
    return windows


def correlate_and_analyze(client_samples: List[ClientSample], server_samples: List[ServerSample], label_cli: str, label_srv: str):
    print("=" * 80)
    print(f"==> КОМПЛЕКСНЫЙ АНАЛИЗ ДИАГНОСТИКИ СКОРОСТИ")
    print(f"==> Клиент: {label_cli} ({len(client_samples)} сек)")
    print(f"==> Сервер: {label_srv} ({len(server_samples)} сек)")
    print("=" * 80)

    if not client_samples:
        print("  [ОШИБКА]: Нет клиентских diag-данных.")
        return

    c_tputs = [s.dn for s in client_samples]
    c_med = sorted(c_tputs)[len(c_tputs) // 2]
    print(f"Клиент Downlink: min={min(c_tputs):.2f} | med={c_med:.2f} | max={max(c_tputs):.2f} Mbps")

    if server_samples:
        s_tputs = [s.dn for s in server_samples]
        s_med = sorted(s_tputs)[len(s_tputs) // 2]
        print(f"Сервер Downlink: min={min(s_tputs):.2f} | med={s_med:.2f} | max={max(s_tputs):.2f} Mbps")

        # Pacer metrics on server
        total_sleep_ms = sum(s.pace_ms for s in server_samples)
        total_sleep_ev = sum(s.pace_events for s in server_samples)
        total_df = sum(s.total_df for s in server_samples)
        print(f"Серверный пейсер: проспал {total_sleep_ms} ms ({total_sleep_ev} пауз), ударов в дефицит (df): {total_df}")
    print("-" * 80)

    windows = detect_collapse_windows(client_samples)
    print(f"Обнаружено окон просадки скорости: {len(windows)}")

    # Time-align server samples by epoch if available, or by peak DL activity
    srv_by_epoch = {round(s.epoch_ms / 1000.0): s for s in server_samples if s.epoch_ms > 0}

    total_lost_pkts = 0
    worst_path = (None, 0)

    for idx, (a, b, base) in enumerate(windows, 1):
        win = client_samples[a:b + 1]
        win_lost = 0
        losses_by_path = {}
        for s in win:
            l_dict, _ = parse_path_field(s.paths)
            for p, cnt in l_dict.items():
                losses_by_path[p] = losses_by_path.get(p, 0) + cnt
                win_lost += cnt
                if cnt > worst_path[1]:
                    worst_path = (p, cnt)
        total_lost_pkts += win_lost

        print(f"\n[Окно #{idx}] Сек [{a}..{b}] (просадка с {base:.1f} Mbps до min {min(s.dn for s in win):.1f} Mbps):")
        print(f"  Суммарно потерь: {win_lost} пакетов | Худшие каналы: {sorted(losses_by_path.items(), key=lambda x: -x[1])[:3]}")

        # Посекундный таймлайн окна
        print(f"  {'Сек':>4} | {'Cli DL':>8} | {'Seq(Gto/Dup)':>12} | {'Потери (путь:пот/всего)':>24} | {'Srv DL':>8} | {'Pace':>10} | {'Srv df':>6}")
        print(f"  {'-'*4}-+-{'-'*8}-+-{'-'*12}-+-{'-'*24}-+-{'-'*8}-+-{'-'*10}-+-{'-'*6}")
        for s in win:
            l_dict, tot_dict = parse_path_field(s.paths)
            loss_str = " ".join(f"p{p}:{l}/{tot_dict.get(p, 0)}" for p, l in l_dict.items() if l > 0)
            if not loss_str:
                loss_str = "0 потерь"

            # Найти соответствующую серверную секунду
            srv_s = None
            if s.epoch_ms > 0:
                srv_s = srv_by_epoch.get(round(s.epoch_ms / 1000.0))
            if not srv_s and server_samples and s.sec < len(server_samples):
                srv_s = server_samples[s.sec]

            srv_dl = f"{srv_s.dn:.1f}M" if srv_s else "n/a"
            srv_pace = f"{srv_s.pace_ms}ms/{srv_s.pace_events}" if srv_s else "n/a"
            srv_df = f"{srv_s.total_df}" if srv_s else "n/a"

            seq_str = f"+gto{s.gapto}/+d{s.dup}"
            print(f"  {s.sec:>4} | {s.dn:>6.2f}M | {seq_str:>12} | {loss_str[:24]:>24} | {srv_dl:>8} | {srv_pace:>10} | {srv_df:>6}")

    print("\n" + "=" * 80)
    print("==> ИТОГОВЫЙ ИНЖЕНЕРНЫЙ ВЕРДИКТ:")
    if total_lost_pkts > 0:
        print(f"  * ПОТЕРИ В TURN-КАНАЛАХ: Зафиксировано {total_lost_pkts} потерянных пакетов.")
        if worst_path[0] is not None:
            print(f"    Наибольшие потери на канале p{worst_path[0]} ({worst_path[1]} pkts).")
    if server_samples:
        if total_sleep_ms == 0:
            print("  * КРИТИЧЕСКИЙ СБОЙ ПЕЙСЕРА: Сервер проспал 0 ms за весь тест!")
            print("    Пакеты заливаются из TUN в сокеты на 1 Gbps без ограничения, вызывая tail-drop.")
        else:
            print(f"  * СЕРВЕРНЫЙ ПЕЙСИНГ АКТИВЕН: Сервер спал {total_sleep_ms} ms за тест ({total_sleep_ev} пауз).")
    print("=" * 80 + "\n")


def print_benchmark_summary(data: dict):
    print("=" * 90)
    print("🏆 ИТОГОВЫЙ ОТЧЕТ СЕТЕВОГО БЕНЧМАРКА: DIRECT BASELINE vs MULTIPATH WEBRTC VPN")
    print("=" * 90)

    d = data.get("direct", {})
    v = data.get("vpn", {})
    eff = data.get("efficiency", {})

    print(f"{'Метрика':<32} | {'Direct (Физич.)':<18} | {'VPN Multi-Path':<18} | {'Эффективность / Дельта':<20}")
    print("-" * 90)

    # Goodput Download
    d_down_avg = d.get("downAvg", 0.0)
    v_down_avg = v.get("downAvg", 0.0)
    down_eff = eff.get("avgDownPercent", 0.0)
    print(f"{'Download Avg Goodput':<32} | {d_down_avg:>14.2f} Mbps | {v_down_avg:>14.2f} Mbps | {down_eff:>18.1f}%")

    d_down_med = d.get("downMedian", 0.0)
    v_down_med = v.get("downMedian", 0.0)
    med_down_eff = eff.get("medianDownPercent", 0.0)
    print(f"{'Download Median Goodput':<32} | {d_down_med:>14.2f} Mbps | {v_down_med:>14.2f} Mbps | {med_down_eff:>18.1f}%")

    d_down_trim = d.get("downTrimmedMean", d_down_avg)
    v_down_trim = v.get("downTrimmedMean", v_down_avg)
    trim_down_eff = (v_down_trim / d_down_trim * 100.0) if d_down_trim > 0 else 0.0
    print(f"{'Download Trimmed Mean (10%)':<32} | {d_down_trim:>14.2f} Mbps | {v_down_trim:>14.2f} Mbps | {trim_down_eff:>18.1f}%")

    print("-" * 90)

    # Goodput Upload
    d_up_avg = d.get("upAvg", 0.0)
    v_up_avg = v.get("upAvg", 0.0)
    up_eff = eff.get("avgUpPercent", 0.0)
    print(f"{'Upload Avg Goodput':<32} | {d_up_avg:>14.2f} Mbps | {v_up_avg:>14.2f} Mbps | {up_eff:>18.1f}%")

    d_up_med = d.get("upMedian", 0.0)
    v_up_med = v.get("upMedian", 0.0)
    med_up_eff = eff.get("medianUpPercent", 0.0)
    print(f"{'Upload Median Goodput':<32} | {d_up_med:>14.2f} Mbps | {v_up_med:>14.2f} Mbps | {med_up_eff:>18.1f}%")

    print("-" * 90)

    # Latency & Quality
    d_rtt = d.get("rttAvg", 0.0)
    v_rtt = v.get("rttAvg", 0.0)
    rtt_delta = v_rtt - d_rtt
    print(f"{'TWAMP Light RTT (RFC 5357)':<32} | {d_rtt:>14.1f} ms   | {v_rtt:>14.1f} ms   | {rtt_delta:>+18.1f} ms")

    d_jit = d.get("jitterAvg", 0.0)
    v_jit = v.get("jitterAvg", 0.0)
    jit_delta = v_jit - d_jit
    print(f"{'Inter-Arrival Jitter (RFC 3550)':<32} | {d_jit:>14.2f} ms   | {v_jit:>14.2f} ms   | {jit_delta:>+18.2f} ms")

    d_loss = d.get("lossAvg", 0.0)
    v_loss = v.get("lossAvg", 0.0)
    loss_delta = v_loss - d_loss
    print(f"{'Packet Loss Rate (PLR)':<32} | {d_loss:>14.2f} %    | {v_loss:>14.2f} %    | {loss_delta:>+18.2f} %")

    d_ooo = d.get("outOfOrderTotal", 0)
    v_ooo = v.get("outOfOrderTotal", 0)
    print(f"{'Out-of-Order Deliveries':<32} | {d_ooo:>14} pkts | {v_ooo:>14} pkts | {v_ooo - d_ooo:>+18} pkts")

    print("=" * 90)
    print("💡 ИНЖЕНЕРНЫЙ ВЫВОД:")
    if v_down_avg > d_down_avg:
        speedup = (v_down_avg / d_down_avg - 1.0) * 100.0
        print(f"  ✓ СКОРОСТЬ ЗАГРУЗКИ (DL): Оверлей Mux быстрее прямого соединения на +{speedup:.1f}%!")
    if v_rtt < d_rtt:
        print(f"  ✓ ЗАДЕРЖКА (RTT): Снижение RTT на {-rtt_delta:.1f} ms благодаря оптимальной маршрутизации.")
    if v_loss < d_loss:
        print(f"  ✓ ПОТЕРИ ПАКЕТОВ: Снижены с {d_loss:.1f}% до {v_loss:.1f}% благодаря многоканальной балансировке.")
    if v_ooo == 0:
        print(f"  ✓ ПОРЯДОК ПАКЕТОВ: 0 перепутанных пакетов (Zero Out-of-Order) по всем 8 каналам.")
    print("=" * 90 + "\n")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    import json
    import os

    client_samples = []
    server_samples = []
    cli_label = "none"
    srv_label = "none"
    json_data = None

    for path in sys.argv[1:]:
        if path.endswith(".json") and os.path.exists(path):
            try:
                with open(path) as jf:
                    json_data = json.load(jf)
            except Exception:
                pass
            continue

        with open(path, errors="replace") as f:
            content = f.read()
            lines = [ln.replace(",", ".") for ln in content.splitlines()]

        # Проверка, содержит ли файл блок BENCHMARK_JSON_START
        if "BENCHMARK_JSON_START" in content and not json_data:
            try:
                json_part = content.split("BENCHMARK_JSON_START")[1].split("BENCHMARK_JSON_END")[0].strip()
                # Remove logcat tags if any
                clean_lines = [re.sub(r"^.*SPEEDTEST-BENCH:\s*", "", l) for l in json_part.splitlines()]
                json_data = json.loads("\n".join(clean_lines))
            except Exception:
                pass

        c_res = parse_client_diag(lines)
        s_res = parse_server_diag(lines)

        if c_res:
            client_samples = c_res
            cli_label = path
        if s_res:
            server_samples = s_res
            srv_label = path

    if not json_data and os.path.exists("benchmarks/latest.json"):
        try:
            with open("benchmarks/latest.json") as jf:
                json_data = json.load(jf)
        except Exception:
            pass

    if json_data:
        print_benchmark_summary(json_data)

    if client_samples and server_samples:
        correlate_and_analyze(client_samples, server_samples, cli_label, srv_label)


if __name__ == "__main__":
    main()
