#!/usr/bin/env python3
"""Local AppRoute recovery and endurance lab. See rust-core/tests/stability/README.md."""
import argparse
import concurrent.futures
import datetime
import json
import math
import os
from pathlib import Path
import platform
import signal
import statistics
import subprocess as sp
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("mac", "ios", "android", "router")
STOP = threading.Event()


def measure(target, rows, args):
    def check(ok, reason):
        if not ok:
            raise ValueError(reason)

    check(rows and rows[0]["phase"] == "start" and rows[-1]["phase"] == "end", "缺少开始或结束记录")
    start, end = rows[0], rows[-1]
    check(end["ms"] >= args.seconds * 1000, "运行时间不足")
    check(all(a["ms"] <= b["ms"] for a, b in zip(rows, rows[1:])), "时钟倒退")
    check(all(r["rss"] > 0 and r["fd"] > 0 for r in rows), "资源读数无效")
    rounds = [r for r in rows if r["phase"] == "recovered"]
    idle = [r for r in rows if r["phase"] == "idle"]
    mac = target == "mac"
    check(len(rounds) >= (13 if mac else 51) and end["round"] == len(rounds), "恢复轮次不足")
    phases = ["start"] + ([] if mac else ["stall"]) + ["idle"] * math.ceil(args.idle / 10)
    phases += ["recovered"] * len(rounds) + ["end"]
    check([r["phase"] for r in rows] == phases, "测试阶段或采样缺失")
    if idle:
        check(rounds[0]["ms"] - idle[0]["ms"] >= args.idle * 1000, "空转时间不足")
    for i, r in enumerate(rounds, 1):
        check(r["round"] == i, f"第 {i} 轮记录不连续")
        check(r["rejected"] == (280 if mac else 2600) + 52 * (i - 1), f"第 {i} 轮故障注入不足")
        for key in (("tcp", "udp", "dns") if target in ("ios", "android") else ("tcp",)):
            check(r[key] == i * 20, f"第 {i} 轮 {key} 数据校验不足")
    settled = max(r["fd"] for r in idle + rounds + [end])
    check(settled <= start["fd"] + 2, f'清理后描述符从 {start["fd"]} 升至 {settled}')
    times = sorted(r["first_ms"] for r in rounds)
    check(times[-1] <= args.recovery_ms, f"恢复耗时 {times[-1]} ms 超限")
    # A single allocation spike is not a leak. Compare five-sample windows.
    rss = [r["rss"] for r in idle + rounds]
    growth = max(statistics.median(rss[i:i+5]) for i in range(len(rss)-4)) - statistics.median(rss[:5])
    check(growth <= args.rss_growth_mib * 1024, f"常驻内存增长 {growth/1024:.1f} MiB 超限")
    metrics = dict(seconds=end["ms"]/1000, rounds=len(rounds), rejected=rounds[-1]["rejected"],
                tcp=rounds[-1]["tcp"], udp=rounds[-1].get("udp"), dns=rounds[-1].get("dns"),
                fd_start=start["fd"], fd_settled_max=settled, fd_end=end["fd"],
                rss_growth_mib=round(growth/1024, 2), p95_ms=times[math.ceil(.95*len(times))-1],
                max_ms=times[-1])
    if "before_drain" in rounds[0]:
        metrics.update(fd_before_drain_max=max(r["before_drain"] for r in rounds),
                       drain_max_ms=max(r["drain_ms"] for r in rounds))
    return metrics


def stop_process(proc):
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(12)
        except sp.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()


def run(target, args, log):
    env = dict(os.environ, AR_LAB_SECONDS=str(args.seconds), AR_LAB_IDLE=str(args.idle),
               MOBILE_TEST="recovery", AR_LAB_RAPID=str(int(args.rapid)))
    env.pop("AR_LAB_PORT", None)

    def capture(*cmd):
        return sp.check_output(cmd, env=env, text=True, timeout=60, stderr=log).strip()

    def execute(*cmd):
        proc = sp.Popen(cmd, stdout=log, stderr=sp.STDOUT, env=env, start_new_session=True)
        deadline = time.monotonic() + args.seconds + 1200
        try:
            while proc.poll() is None:
                if STOP.wait(.5):
                    raise RuntimeError("测试已取消")
                if time.monotonic() > deadline:
                    raise TimeoutError("构建或测试超时")
            if proc.returncode:
                raise RuntimeError(f"{cmd[0]} 退出码 {proc.returncode}")
        finally:
            stop_process(proc)

    def mobile(device):
        if args.capacity:
            env["MOBILE_TEST"] = "capacity"
            execute("scripts/test-rust-mobile.sh", target, device)
            env["MOBILE_TEST"] = "recovery"
        execute("scripts/test-rust-mobile.sh", target, device)

    if target == "mac":
        execute("scripts/test-rust-macos.sh", "--recovery")
    elif target == "ios":
        sim = ("xcrun", "simctl")
        runtimes = json.loads(capture(*sim, "list", "runtimes", "-j"))["runtimes"]
        runtime = max((r for r in runtimes if r["isAvailable"] and ".iOS-" in r["identifier"]),
                      key=lambda r: tuple(map(int, r["version"].split("."))))
        phone = next(d["identifier"] for d in runtime["supportedDeviceTypes"] if d["productFamily"] == "iPhone")
        uid = capture(*sim, "create", f"AppRoute-Lab-{os.getpid()}", phone, runtime["identifier"])
        try:
            print(runtime["identifier"], phone, uid, file=log, flush=True)
            execute(*sim, "bootstatus", uid, "-b")
            mobile(uid)
        finally:
            capture(*sim, "delete", uid)
    elif target == "android":
        sdk = Path(env.get("ANDROID_HOME", Path.home()/"Library/Android/sdk"))
        adb = (sdk/"platform-tools/adb", "-P", env.get("ANDROID_ADB_SERVER_PORT", "5037"))
        execute("scripts/build-rust-core.sh", "android")
        serial = f"emulator-{args.port}"
        if serial in capture(*adb, "devices"):
            raise RuntimeError(f"{serial} 已在使用")
        device = (*adb, "-s", serial)
        print(args.avd, serial, file=log, flush=True)
        emulator = sp.Popen([sdk/"emulator/emulator", "-avd", args.avd, "-port", str(args.port),
                             "-no-window", "-no-audio", "-no-boot-anim", "-no-snapshot", "-read-only",
                             "-gpu", "swiftshader_indirect", "-no-metrics"],
                            stdout=log, stderr=sp.STDOUT, start_new_session=True)
        try:
            for _ in range(150):
                if STOP.wait(1) or emulator.poll() is not None:
                    raise RuntimeError("模拟器已退出")
                try:
                    if capture(*device, "shell", "getprop", "sys.boot_completed") == "1":
                        break
                except sp.CalledProcessError:
                    pass
            else:
                raise TimeoutError("模拟器启动超时")
            if capture(*device, "emu", "avd", "name").splitlines()[0] != args.avd:
                raise RuntimeError("模拟器名称不匹配")
            mobile(serial)
        finally:
            stop_process(emulator)
    elif platform.system() == "Linux":
        execute("scripts/stability-router.sh")
    else:
        status = sp.run(["container", "system", "status"], text=True, timeout=30,
                        stdout=sp.PIPE, stderr=sp.STDOUT).stdout
        started = "not running" in status
        if started:
            capture("container", "system", "start")
        try:
            execute("scripts/stability-router.sh")
        finally:
            if started and not capture("container", "list", "--quiet"):
                capture("container", "system", "stop")


def test(target, args):
    print(f"{target} 开始", flush=True)
    path = args.out / f"{target}.log"
    data = {}
    try:
        with path.open("w") as log:
            run(target, args, log)
    except Exception as exc:
        data["error"] = str(exc) or type(exc).__name__
    try:
        rows = []
        capacity_ok = False
        with path.open(errors="replace") as log, (args.out / f"{target}.jsonl").open("w") as out:
            for line in log:
                if "PASS TCP=256 UDP=256" in line:
                    capacity_ok = True
                if "LAB phase=" in line:
                    fields = dict(item.split("=") for item in line.split("LAB ", 1)[1].split())
                    row = {k: v if k == "phase" else int(v) for k, v in fields.items()}
                    rows.append(row)
                    print(json.dumps(row), file=out)
        data.update(measure(target, rows, args))
        if args.capacity and target in ("ios", "android"):
            if not capacity_ok:
                raise ValueError("缺少移动端并发测试结果")
            data["capacity"] = True
    except (ValueError, KeyError) as exc:
        data.setdefault("error", str(exc))
    if "error" in data and rows:
        data["last_sample"] = rows[-1]
    print(target, data, flush=True)
    return data


def main():
    os.chdir(ROOT)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--targets", nargs="+", choices=TARGETS,
                   default=["router"] if platform.system() == "Linux" else TARGETS)
    p.add_argument("--seconds", type=int, default=0)
    p.add_argument("--idle", type=int, default=0)
    p.add_argument("--rss-growth-mib", type=int, default=32)
    p.add_argument("--recovery-ms", type=int, default=5000)
    p.add_argument("--rapid", action="store_true", help="不在轮次间等待，持续施压至指定时长")
    p.add_argument("--capacity", action="store_true", help="移动端另测 256 TCP 与 256 UDP 并发和内存压力")
    p.add_argument("--avd", default="AppRoute_API35")
    p.add_argument("--port", type=int, default=5584, choices=range(5554, 5683, 2), metavar="PORT")
    p.add_argument("--out", type=Path, default=Path(".build/stability") / datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    args = p.parse_args()
    if args.rss_growth_mib < 0 or args.recovery_ms < 0:
        p.error("阈值必须为非负数")
    if not 0 <= args.idle <= args.seconds <= 604800 or len(set(args.targets)) != len(args.targets):
        p.error("请选择不重复的平台，且 0 ≤ idle ≤ seconds ≤ 604800")
    args.out.mkdir(mode=0o700, parents=True)
    print(args.out.resolve(), flush=True)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: STOP.set())
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(args.targets)) as pool:
        results = dict(zip(args.targets, pool.map(lambda t: test(t, args), args.targets)))
    summary = {"options": vars(args), "results": results, "host": platform.platform()}
    try:
        summary["revision"] = sp.check_output(["git", "rev-parse", "HEAD"], text=True, stderr=sp.DEVNULL).strip()
        summary["dirty"] = bool(sp.check_output(["git", "status", "--porcelain"], stderr=sp.DEVNULL))
    except (OSError, sp.CalledProcessError):
        pass
    (args.out/"summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=str)+"\n")
    with (args.out/"summary.md").open("w") as f:
        print("# AppRoute 断网恢复测试\n", file=f)
        if "revision" in summary:
            state = "，含本地改动" if summary["dirty"] else ""
            print(f'版本 {summary["revision"][:10]}{state}。\n', file=f)
        print(f"每端至少运行 {args.seconds} 秒，首轮断网空转 {args.idle} 秒。故障注入次数只统计预期拒绝。\n", file=f)
        if args.rapid:
            print("连续施压，轮次间不额外等待。\n", file=f)
        if args.capacity:
            for t, r in results.items():
                if r.get("capacity"):
                    print(f"{t} 另通过 256 路 TCP 和 256 路 UDP 同时活跃的压力测试。\n", file=f)
        print("|平台|秒|轮次|故障注入|TCP|UDP|DNS|描述符 初始/清理后最高/结束|常驻内存增幅 MiB|恢复 P95/最慢 ms|结果|", file=f)
        print("|" + "---|" * 11, file=f)
        for t, r in results.items():
            if "error" in r:
                print(f'|{t}||||||||||失败，{r["error"]}，见 [{t}.log]({t}.log)|', file=f)
            else:
                print(f'|{t}|{r["seconds"]:.1f}|{r["rounds"]}|{r["rejected"]}|{r["tcp"]}|{r["udp"] or "—"}|'
                      f'{r["dns"] or "—"}|{r["fd_start"]}/{r["fd_settled_max"]}/{r["fd_end"]}|'
                      f'{r["rss_growth_mib"]}|{r["p95_ms"]}/{r["max_ms"]}|[通过]({t}.jsonl)|', file=f)
    return int(any("error" in r for r in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
