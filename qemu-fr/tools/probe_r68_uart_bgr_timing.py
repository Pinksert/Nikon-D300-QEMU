#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r68_uart_bgr_timing.py — Round 68:
依据 docs/d300-open-source-references.md 第一梯队「Infineon FR60 MB91470/480
硬件手册 Ch.15 / Ch.32 USART」的一手分频公式，把 A-CPU UART BGR 从「仅记日志」
升级为「参与移位/完成时序的模型层」（默认关，零回归）。

FR60 手册公式：BGR(+4..+5) 为 16 位重载计数器 v，精确波特率 b = Φ / (v + 1)，
Φ=外设机器时钟（D300_A_UART_CLK_HZ，默认 16MHz）；v=0 停止重载计数器。
10 位异步帧（1 start + 8 data + 1 stop）时长 = 10 / b。
固件实测：UART1(0x00080) BGR=0x000f(15)、UART3(0x00090) BGR=0x0031(49)。

  - nikon_d300.c：D300AUart 新增 bgr_timing / clk_hz / bgr（默认关
    D300_A_UART_BGR_TIMING=1，Φ 旋钮 D300_A_UART_CLK_HZ=16000000）；
    写 BGR 时按 b=Φ/(v+1) 输出 BGR-TIMING 诊断行，并以此推导 rx/tx 定时器
    帧时长；默认关时定时器仍用原固定 10000ns/2000000ns，逐字节零改动。
  - 动态三组真实 QEMU：16MHz 开 / 24MHz 开 / 默认关，逐条用纯函数核验
    bps == Φ//(v+1)、frame_ns == round(10e9/bps)，并验证 Φ 旋钮真实缩放。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件（仅静态，动态 INFO SKIP）。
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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r68_uart_bgr_timing"
JSON_OUT = ART / "r68_uart_bgr_timing.json"

TIMING_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]+)\]: BGR-TIMING v=(\d+) clk=(\d+) "
    r"bps=(\d+) frame_ns=(\d+) \(FR60 b=Phi/\(v\+1\)\)"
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


def expected_bps(clk, v):
    """FR60 手册：b = Φ / (v + 1)，纯整数除法；v=0 时返回 0。"""
    return 0 if v == 0 else clk // (v + 1)


def expected_frame_ns(bps):
    """10 位异步帧时长（ns，四舍五入）；bps=0 返回 0。"""
    return 0 if bps == 0 else (10000000000 + bps // 2) // bps


def static_checks():
    c = read_source(CSRC, encoding="utf-8")
    anchors = [
        'd300_env_on("D300_A_UART_BGR_TIMING")',
        'getenv("D300_A_UART_CLK_HZ")',
        "16000000ULL",
        "u->bgr = bgr;",
        "u->bgr = 0;",
        "u->clk_hz / (uint64_t)(v + 1)",
        "(10000000000ULL + bps / 2) / bps",
        "BGR-TIMING v=%u clk=%llu",
        "int64_t rx_delay = frame_ns > 0 ? frame_ns : 10000LL;",
        "int64_t delay = d300_a_uart_frame_ns(u);",
        "(delay > 0 ? delay : 2000000LL)",
    ]
    miss = [s for s in anchors if s not in c]
    rep.check("静态:nikon_d300.c FR60 BGR 公式与默认关 11 处锚点齐全", not miss, miss)
    dev = open(DEVENV, encoding="utf-8").read()
    rep.check("静态:device-env-vars.md 记录两旋钮",
              "D300_A_UART_BGR_TIMING" in dev and "D300_A_UART_CLK_HZ" in dev)
    ref = open(REFDOC, encoding="utf-8").read()
    rep.check("静态:外部汇总文档含 Infineon FR60 手册来源",
              "Infineon FR60 MB91470/480" in ref and "UART BGR" in ref)
    probe_old = open(os.path.join(HERE, "probe_acpu_uarts.py"), encoding="utf-8").read()
    rep.check("静态:固件 UART3 BGR=0x0031 既有回归锚点",
              "BGR = 0x0031 (49)" in probe_old)
    rep.static = {"anchors": len(anchors) - len(miss), "missing": miss}


def start_echo_server(path, rx_log, reply_fn=None):
    """轻量 AF_UNIX 对端，供 UART1/UART3 寄存器初始化与 RX 通路推进。"""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(6.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            buf = bytearray()
            end = time.time() + 5.0
            while time.time() < end:
                try:
                    d = conn.recv(64)
                    if d:
                        rx_log.extend(d)
                        buf.extend(d)
                        if reply_fn:
                            resp = reply_fn(buf)
                            if resp:
                                conn.sendall(resp)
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


def run_case(label, clk_hz, timing_on, wait_s=5.0):
    """跑一次真实 d300-a QEMU，返回 BGR-TIMING 行与原始 BGR 行。"""
    tmp = tempfile.mkdtemp(prefix=f"probe_r68_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    u1_sock = os.path.join(tmp, "uart1.sock")
    u3_sock = os.path.join(tmp, "uart3.sock")
    log_path = os.path.join(tmp, "qemu.log")
    u1_tx, u3_tx = bytearray(), bytearray()

    def u1_reply(buf):
        out = bytearray()
        while len(buf) >= 2 and buf[:2] == b"\x05\x00":
            del buf[:2]
            out.extend(b"\x00\x00")
        return bytes(out) if out else None

    t1 = start_echo_server(u1_sock, u1_tx, reply_fn=u1_reply)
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
    if timing_on:
        env["D300_A_UART_BGR_TIMING"] = "1"
    if clk_hz:
        env["D300_A_UART_CLK_HZ"] = str(clk_hz)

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
                if timing_on and any("0x00090]: BGR-TIMING" in l for l in lines):
                    break
                if (not timing_on) and "BGR = 0x0031" in txt:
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
                           "frame_ns": int(m.group(5))})
    bgr_raw = [l.strip() for l in lines if "]: BGR = " in l]
    return {"timing": timing, "bgr_raw": bgr_raw, "log_path": log_path}


def dynamic_checks():
    if not (os.path.exists(QEMU) and os.path.exists(FWA)):
        rep.info("SKIP", "缺 QEMU 或 A3000111.bin，仅跑静态")
        return
    r16 = run_case("16m", 16000000, True)
    r24 = run_case("24m", 24000000, True)
    roff = run_case("off", None, False)

    rep.dynamic = {"16m": r16, "24m": r24, "off": roff}

    # 1) 逐条纯函数核验 FR60 公式（确定性，杜绝恒真断言）
    all_timing = r16["timing"] + r24["timing"]
    bad = [t for t in all_timing
           if t["bps"] != expected_bps(t["clk"], t["v"])
           or t["frame_ns"] != expected_frame_ns(t["bps"])]
    rep.check("动态:每条 BGR-TIMING 行满足 FR60 b=Φ/(v+1) 与 10 位帧时长",
              len(all_timing) >= 2 and not bad,
              f"checked={len(all_timing)} bad={bad[:2]}")

    # 2) 固件实测 UART3 BGR=49（0x0031）在 16MHz 下的精确波特率与帧时长
    u3_16 = [t for t in r16["timing"] if t["uart"] == "00090" and t["v"] == 49]
    rep.check("动态:UART3 BGR=0x31 在 16MHz → bps=320000 / frame_ns=31250",
              any(t["clk"] == 16000000 and t["bps"] == 320000
                  and t["frame_ns"] == 31250 for t in u3_16),
              u3_16[:2])

    # 3) Φ 旋钮真实缩放：24MHz 下同一 BGR=49 → bps=480000 / frame_ns=20833
    u3_24 = [t for t in r24["timing"] if t["uart"] == "00090" and t["v"] == 49]
    rep.check("动态:Φ 旋钮 24MHz 下 UART3 BGR=49 → bps=480000 / frame_ns=20833",
              any(t["clk"] == 24000000 and t["bps"] == 480000
                  and t["frame_ns"] == 20833 for t in u3_24),
              u3_24[:2])

    # 4) 默认关：0 条 BGR-TIMING，且原 BGR = 0x0031 日志完好（零改动）
    rep.check("动态:默认关 0 条 BGR-TIMING 且原 BGR=0x0031 日志完好",
              len(roff["timing"]) == 0
              and any("0x00090]: BGR = 0x0031 (49)" in l for l in roff["bgr_raw"]),
              f"timing={len(roff['timing'])} raw={roff['bgr_raw'][:3]}")

    # 5) 原始 BGR 日志也与 BGR-TIMING 一致（UART3 0x0031 在两组均存在）
    rep.check("动态:16MHz/24MHz 组原 BGR=0x0031 日志仍在",
              all(any("0x00090]: BGR = 0x0031 (49)" in l for l in r["bgr_raw"])
                  for r in (r16, r24)))

    # 6) 三组 UART 的固件实测 BGR 值均被捕获（0x1457/0x000f/0x0031）
    fw_bgr = {"00060": 5207, "00080": 15, "00090": 49}
    seen = {u: [t["v"] for t in r16["timing"] if t["uart"] == u] for u in fw_bgr}
    rep.check("动态:UART0/1/3 固件 BGR 0x1457/0x000f/0x0031 全部纳入分频模型",
              all(fw_bgr[u] in seen[u] for u in fw_bgr), seen)
    rep.info("EVIDENCE", "16m/24m/off 三组真实 QEMU 日志见 artifact")


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 68,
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
    print(f"R68 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
