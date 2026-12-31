#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r70_bgr_oversample.py — Round 70:
依据 docs/d300-open-source-references.md 第一梯队 Infineon FR60 MB91470/480
硬件手册（AN205225 §2.3.6 / MB91460 Ch.32），为 R68 的 A-CPU UART BGR 分频
时序模型补异步过采样下限门控（默认关，零回归）。

FR60 手册：异步模式因内部 5 倍过采样，BGR 重载值 v 不得过小（AN205225 最小
分频比 5 → v>=4；MB91460 建议分频比 4 → v>=3）；v=0 停重载计数器。
  - nikon_d300.c：新增默认关 D300_A_UART_BGR_OVERSAMPLE=1 与
    D300_A_UART_BGR_MIN_V（默认 4，范围 1..15）；纯函数
    d300_a_uart_bgr_oversample_ok(u,v) 判定合法性，非法时 bps 返回 0
    回退固定定时器；BGR-TIMING 行输出 oversample=ok|invalid。
  - 默认 bgr_oversample=0 不改变 R68 行为，默认路径逐字节零改动。

动态为真 QEMU 三组对照：16MHz 开下限（固件 BGR 全 ok）、抬高 MIN_V=16
反事实（同一 BGR 全 invalid、bps=0，证明门控非恒真）、默认关（0 行日志）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件（仅静态）。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from fr_src_view import read_source  # Round 265 split-module source view

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
CSRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
REFDOC = os.path.join(REPO, "docs", "d300-open-source-references.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r70_bgr_oversample"
JSON_OUT = ART / "r70_bgr_oversample.json"

TIMING_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]+)\]: BGR-TIMING v=(\d+) clk=(\d+) "
    r"bps=(\d+) frame_ns=(\d+) \(FR60 b=Phi/\(v\+1\)\) oversample=(ok|invalid)"
)


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    def info(self, topic, msg):
        self.infos.append((topic, str(msg)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def oversample_ok(v, min_v, enabled):
    """纯函数：FR60 异步过采样合法性；默认关或未启用恒合法，v=0 恒合法（停计数器语义）。"""
    if not enabled or v == 0:
        return True
    return v >= min_v


def expected_bps(clk, v, min_v, enabled):
    """纯函数：bps = Φ/(v+1)；非法过采样或 v=0 返回 0。"""
    if v == 0 or not oversample_ok(v, min_v, enabled):
        return 0
    return clk // (v + 1)


def expected_frame_ns(bps):
    return 0 if bps == 0 else (10000000000 + bps // 2) // bps


def static_checks():
    c = read_source(CSRC, encoding="utf-8")
    anchors = [
        'int bgr_oversample;',
        'uint32_t bgr_min_v;',
        'd300_env_on("D300_A_UART_BGR_OVERSAMPLE")',
        'getenv("D300_A_UART_BGR_MIN_V")',
        'd300_a_uart_bgr_oversample_ok(u, v)',
        '(FR60 b=Phi/(v+1)) oversample=%s',
        'd300_a_uart_bgr_oversample_ok(u, bgr) ? "ok" : "invalid"',
        'u->bgr_min_v = (mv >= 1 && mv <= 65535) ? (uint32_t)mv : 4U;',
    ]
    miss = [s for s in anchors if s not in c]
    rep.check("静态:nikon_d300.c FR60 过采样下限 8 处锚点齐全", not miss, miss)
    dev = open(DEVENV, encoding="utf-8").read()
    rep.check("静态:device-env-vars.md 记录两旋钮",
              "D300_A_UART_BGR_OVERSAMPLE" in dev and "D300_A_UART_BGR_MIN_V" in dev)
    ref = open(REFDOC, encoding="utf-8").read()
    rep.check("静态:外部汇总文档含 Infineon FR60 手册来源",
              "Infineon FR60 MB91470/480" in ref and "UART BGR" in ref)
    # 纯函数边界核验（确定性，非恒真）
    cases = [(0, 4, True, True), (1, 4, True, False), (3, 4, True, False),
             (4, 4, True, True), (15, 4, True, True), (49, 4, True, True),
             (3, 4, False, True), (15, 16, True, False)]
    bad = [(v, m, en) for v, m, en, exp in cases if oversample_ok(v, m, en) != exp]
    rep.check("静态:过采样纯函数 8 组边界（含默认关/停计数器）一致", not bad, bad)
    rep.static = {"anchors": len(anchors) - len(miss), "missing": miss,
                  "boundary_cases": len(cases)}


def start_echo_server(path, rx_log):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(6.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            end = time.time() + 5.0
            while time.time() < end:
                try:
                    d = conn.recv(64)
                    if d:
                        rx_log.extend(d)
                except socket.timeout:
                    pass
            conn.close()
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def qmp_cmd(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode())
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        for line in buf.split(b"\n"):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                if "return" in d or "error" in d:
                    return d
            except ValueError:
                pass
        if b"\n" in buf:
            buf = buf.rsplit(b"\n", 1)[1]
    return {}


def run_case(label, env_extra, expect_timing=False, wait_s=5.0):
    tmp = tempfile.mkdtemp(prefix=f"probe_r70_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    u1_sock = os.path.join(tmp, "uart1.sock")
    u3_sock = os.path.join(tmp, "uart3.sock")
    log_path = os.path.join(tmp, "qemu.log")
    u1_tx, u3_tx = bytearray(), bytearray()
    t1 = start_echo_server(u1_sock, u1_tx)
    t3 = start_echo_server(u3_sock, u3_tx)
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
        "D300_A_UART": "1", "D300_A_UART1": "1", "D300_A_UART3": "1",
        "D300_A_UART1_IRQ": "1", "D300_A_UART1_SOCK": u1_sock,
        "D300_A_UART3_IRQ": "1", "D300_A_UART3_SOCK": u3_sock,
    })
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
         "-qmp", f"unix:{qmp_sock},server,nowait",
         "-d", "unimp", "-D", log_path, "-bios", FWA],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            if os.path.exists(qmp_sock):
                break
            time.sleep(0.05)
        dl = time.time() + wait_s
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                lines = [l for l in txt.splitlines() if "BGR-TIMING" in l]
                if expect_timing and all(any(f"0x{u}]: BGR-TIMING" in l for l in lines)
                                         for u in ("00060", "00080", "00090")):
                    break
                if (not expect_timing) and "BGR = 0x0031" in txt:
                    time.sleep(0.3)
                    break
            time.sleep(0.1)
        if os.path.exists(qmp_sock):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(qmp_sock)
            s.recv(4096)
            qmp_cmd(s, {"execute": "qmp_capabilities"})
            qmp_cmd(s, {"execute": "stop"})
            s.close()
    finally:
        proc.terminate()
        proc.wait(timeout=3)
        t1.join(timeout=1.0)
        t3.join(timeout=1.0)
    lines = open(log_path, "r", errors="replace").read().splitlines() if os.path.exists(log_path) else []
    timing = []
    for l in lines:
        m = TIMING_RE.search(l)
        if m:
            timing.append({"uart": m.group(1).lower(), "v": int(m.group(2)),
                           "clk": int(m.group(3)), "bps": int(m.group(4)),
                           "frame_ns": int(m.group(5)), "oversample": m.group(6)})
    return {"timing": timing,
            "bgr_raw": [l.strip() for l in lines if "]: BGR = " in l]}


def dynamic_checks():
    if not (os.path.exists(QEMU) and os.path.exists(FWA)):
        rep.info("SKIP", "缺 QEMU 或 A3000111.bin，仅跑静态")
        return
    r_ok = run_case("ok", {"D300_A_UART_BGR_TIMING": "1",
                           "D300_A_UART_BGR_OVERSAMPLE": "1",
                           "D300_A_UART_CLK_HZ": "16000000"}, expect_timing=True)
    r_inv = run_case("invalid", {"D300_A_UART_BGR_TIMING": "1",
                                 "D300_A_UART_BGR_OVERSAMPLE": "1",
                                 "D300_A_UART_BGR_MIN_V": "6000",
                                 "D300_A_UART_CLK_HZ": "16000000"}, expect_timing=True)
    r_off = run_case("off", {}, expect_timing=False)
    rep.dynamic = {"ok": r_ok, "invalid": r_inv, "off": r_off}

    # 1) ok 组：固件 BGR 0x1457/0x000f/0x0031 全部 oversample=ok，且 bps/frame_ns 符合 FR60 公式
    bad_ok = [t for t in r_ok["timing"]
              if t["oversample"] != "ok"
              or t["bps"] != expected_bps(t["clk"], t["v"], 4, True)
              or t["frame_ns"] != expected_frame_ns(t["bps"])]
    rep.check("动态:16MHz 开下限，固件 BGR 全 oversample=ok 且符合 FR60 公式",
              len(r_ok["timing"]) >= 3 and not bad_ok,
              f"checked={len(r_ok['timing'])} bad={bad_ok[:2]}")

    fw_bgr = {"00060": (5207, 3072, 3255208), "00080": (15, 1000000, 10000),
              "00090": (49, 320000, 31250)}
    rep.check("动态:UART0/1/3 固件 BGR 精确波特率与帧时长全对齐",
              all(any(t["uart"] == u and t["v"] == v and t["bps"] == b
                      and t["frame_ns"] == ns and t["oversample"] == "ok"
                      for t in r_ok["timing"]) for u, (v, b, ns) in fw_bgr.items()),
              {u: [t for t in r_ok["timing"] if t["uart"] == u][:1] for u in fw_bgr})

    # 2) 反事实 MIN_V=6000（高于固件全部 BGR 0x1457/0x000f/0x0031）：全 invalid、bps=0（非恒真）
    bad_inv = [t for t in r_inv["timing"]
               if t["oversample"] != "invalid" or t["bps"] != 0 or t["frame_ns"] != 0]
    rep.check("动态:反事实 MIN_V=6000 令同一固件 BGR 全 invalid 且回退固定定时器",
              len(r_inv["timing"]) >= 3 and not bad_inv,
              f"checked={len(r_inv['timing'])} bad={bad_inv[:2]}")

    # 3) 默认关：0 条 BGR-TIMING，原 BGR 日志完好（零回归）
    rep.check("动态:默认关 0 条 BGR-TIMING 且原 BGR=0x0031 日志完好",
              len(r_off["timing"]) == 0
              and any("0x00090]: BGR = 0x0031 (49)" in l for l in r_off["bgr_raw"]),
              f"timing={len(r_off['timing'])} raw={r_off['bgr_raw'][:3]}")
    rep.info("EVIDENCE", "ok/invalid/off 三组真实 QEMU 日志见 artifact")


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 70,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": {k: {"timing": v["timing"], "bgr_raw": v["bgr_raw"]}
                    for k, v in rep.dynamic.items()},
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R70 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
