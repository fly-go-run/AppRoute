"""Recompute the paired AppRoute benchmark from the harness JSON lines."""
import json
import math
import random
import sys
from pathlib import Path
from statistics import fmean, geometric_mean, median

REFERENCE = "6bb9fa710d0d2fe90f9431c68216d047b360bf96f86732e44b394a2fc0061784"
MODES = {"direct": "直连", "socks5": "SOCKS5 上游", "ss": "Shadowsocks AES-128-GCM"}
# Metric, label, divisor for display
RATE = [
    ("D_MiBs", "下载 MiB/s", 1),
    ("U_MiBs", "上传 MiB/s", 1),
    ("echo_s", "长连接回显 次/s", 1),
    ("connect_s", "新连接 次/s", 1),
    ("udp_s", "UDP 回显 包/s", 1),
]
CPU = [
    ("cpu_D_GB", "下载 CPU ms/GB", 1e6),
    ("cpu_U_GB", "上传 CPU ms/GB", 1e6),
    ("cpu_echo", "回显 CPU µs/次", 1e3),
    ("cpu_connect", "建连 CPU µs/次", 1e3),
    ("cpu_udp", "UDP CPU µs/包", 1e3),
]
OTHER = [
    ("p50_us", "建连 P50 µs", 1),
    ("p95_us", "建连 P95 µs", 1),
    ("rss_MiB", "峰值 RSS MiB", 1),
]
CORES = ("concord", "approute")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    with path.open(encoding="utf-8") as f:
        meta = json.loads(next(f))
        rows = [json.loads(line) for line in f]
    require(meta["reference"] == REFERENCE, "unrecognized reference")
    stages = meta.get("connect_only", False)
    require((stages or meta["udp"]) and meta["cases"] == ",".join(MODES), "need all three routes")
    metrics = RATE + CPU + OTHER
    if stages:
        metrics = [("open_p50_us", "", 1), ("echo_close_p50_us", "", 1), RATE[3], CPU[3], *OTHER]
    n = meta["rounds"]
    require(n >= 2, "need at least two paired rounds")
    expected = [(mode, r + 1, core) for mode in MODES for r in range(n)
                for core in (CORES if r % 2 == 0 else CORES[::-1])]
    require([(r["mode"], r["round"], r["core"]) for r in rows] == expected,
            "incomplete, duplicate or out-of-order run")
    data = {mode: [] for mode in MODES}
    for r in rows:
        mode, m = r["mode"], r["metrics"]
        for key, _, _ in metrics:
            require(math.isfinite(m[key]) and m[key] > 0, f"invalid metric {key}")
        require(0.75 < m["sampled_ms"] / m["lifetime_ms"] < 1.03, "CPU check failed")
        if not stages:
            require(0 <= m["udp_lost"] <= 64, "invalid UDP loss count")
        if mode != "direct":
            for stage in (("connect",) if stages else ("D", "U", "E", "connect", "udp")):
                require(m[f"upstream_{stage}_ms"] > 0, "upstream idle")
        if len(data[mode]) < r["round"]:
            data[mode].append({})
        data[mode][-1][r["core"]] = m
    return meta, data


def interval(values):
    ordered = sorted(values)
    return ordered[int(len(ordered) * .025)], ordered[int(len(ordered) * .975)]


def fmt(estimate, bootstrap):
    lo, hi = interval(bootstrap)
    return f"{estimate - 1:+.1%} | {lo - 1:+.1%} 至 {hi - 1:+.1%}"


def stages_report(meta, data):
    print("# SOCKS5 建连分段计时\n")
    print(f"每条线路 {meta['rounds']} 对进程，16 并发，每轮 {meta['connections']} 条新连接。"
          "每列展示各轮中位数。握手从发起 TCP 连接到读完本地 SOCKS5 成功应答，"
          "第二段从收到应答到完成单字节回显并关闭。每列分别计算分位数，不能直接相加。\n")
    print("| 线路 | 内核 | 握手 P50 µs | 回显及关闭 P50 µs | 全程 P50 µs | 全程 P95 µs | 连接/s | CPU µs/次 |")
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for mode, pairs in data.items():
        for c, label in zip(CORES, ("FlClashCore", "AppRoute")):
            cells = [MODES[mode], label]
            for key in ("open_p50_us", "echo_close_p50_us", "p50_us", "p95_us", "connect_s", "cpu_connect"):
                scale = 1000 if key == "cpu_connect" else 1
                cells.append(f"{median(p[c][key] for p in pairs) / scale:,.1f}")
            print("| " + " | ".join(cells) + " |")
    print("\n不同内核发送客户端应答的时机可能不同。以全程指标判断端到端体验。"
          "此项使用新进程单独测量，不与经过持续负载预热的综合测试合并。")


def report(meta, data):
    if meta.get("connect_only"):
        return stages_report(meta, data)
    n = meta["rounds"]
    rng = random.Random(961)
    print("# AppRoute Rust 与 FlClash v0.9.6 内核实测\n")
    print(f"macOS {meta['arch']}，每条线路 {n} 对新进程，预热 {meta['warm']}，"
          f"计时 {meta['window']}，建连每轮 {meta['connections']} 次。"
          "下表的百分比均为 AppRoute 相对 FlClashCore 的变化。\n")
    point = {}
    draws = {}
    for mode, pairs in data.items():
        # Resample *whole* pairs. Preserve within-round correlations across
        # workload types but resample independent routes separately.
        picks = [rng.choices(range(n), k=n) for _ in range(10000)]
        for key, _, _ in RATE + CPU + OTHER:
            ratios = [p["approute"][key] / p["concord"][key] for p in pairs]
            point[mode, key] = fmean(ratios)
            draws[mode, key] = [sum(ratios[i] for i in sample) / n for sample in picks]

    def summary(label, metrics):
        keys = [(mode, k) for mode in MODES for k, _, _ in metrics]
        estimate = geometric_mean(point[k] for k in keys)
        bootstrap = [geometric_mean(v) for v in zip(*(draws[k] for k in keys))]
        print(f"| {label} | {fmt(estimate, bootstrap)} |")

    print("| 等权几何平均 | 相对变化 | 配对自助法 95% 区间 |")
    print("| --- | ---: | ---: |")
    summary("15 项处理速率 ↑", RATE)
    summary("仅 TCP 的 12 项处理速率 ↑", RATE[:-1])
    summary("15 项单位工作量 CPU ↓", CPU)
    summary("3 项建连 P95 ↓", OTHER[1:2])
    summary("3 项峰值 RSS ↓", OTHER[2:])
    print("\n原始值列为各自中位数。变化列先在每一对进程内相除，再对比值取算术平均，"
          "因此与中位数直接相除可能有差异。综合分对这些平均比值等权取几何平均。"
          "区间按线路分别对整对进程有放回重采样 10,000 次，未校正多重比较。"
          "区间跨零时方向不确定。\n")
    for mode, pairs in data.items():
        print(f"## {MODES[mode]}\n")
        print("| 指标 | FlClashCore | AppRoute | 相对变化 | 95% 区间 |")
        print("| --- | ---: | ---: | ---: | ---: |")
        for key, label, scale in RATE + CPU + OTHER:
            a, b = [median(p[c][key] for p in pairs) / scale for c in CORES]
            diff = fmt(point[mode, key], draws[mode, key])
            print(f"| {label} | {a:,.2f} | {b:,.2f} | {diff} |")
        a, b = [sum(p[c]["udp_lost"] for p in pairs) for c in CORES]
        print(f"\n计时阶段合计未收到的 UDP 回包数为 FlClashCore {a} 个，AppRoute {b} 个。\n")
    print("详见[测量方法与限制](../duel/README.md)。")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 report.py RESULTS.jsonl")
    report(*load(Path(sys.argv[1])))
