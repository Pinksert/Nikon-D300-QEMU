#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r206_uart_rx_line.py — Round 206:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.5.1 Fig.24-13（接收时序/起始边沿与位中点采样）、§24.4.2 Table 24-6、
§24.4.4 Table 24-8、§24.4.3 Table 24-7、§24.4.8 BGR，落地 A-CPU UART1
连续异步接收线路默认关模型（D300_A_UART_RX_LINE=1）。

闭环 KNOWN_ISSUES.md §一 P2 §4 遗留：「RX 连续异步线路/起始边沿检测与
噪声/时钟容差」。在 Round 199 采样网格之上增加连续电平段、空闲→起始边沿
检测、毛刺最小脉宽过滤、伪起始中点拒绝与时钟偏差采样漂移模型。

静态核验：C/H 锚点、默认关接线与 meson、中英 env 文档同步、独立 Python
规格重放 13 条样例（8 帧 + 双帧连续 + 毛刺过滤 + 3 条反事实）与边界值。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_RX_LINE=1 + _SELFTEST=1：真实纯函数重放 13 条样例；
  2) 16 MHz 注入 4 字节：PLAN/SAMPLE/FRAME 逐采样点/解码 0 失配；
  3) 8 MHz 反事实：位周期/总时长 2×；
  4) CLK_PPM=200000 反事实：rx_bit_ns=1200、采样漂移解码失配；
  5) 默认关 + 同刺激：0 条 RX-LINE 行（默认路径零改动反事实）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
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
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
RXLINE_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rxline.c")
RXLINE_H = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rxline.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r206_uart_rx_line"
JSON_OUT = ART / "r206_uart_rx_line.json"

INJECT = bytes([0x55, 0xAA, 0x0F, 0xF0])

TEST_RE = re.compile(
    r"FR-UART-RXLINE-TEST: tag=(\S+) smr=0x([0-9a-fA-F]{2}) "
    r"escr=0x([0-9a-fA-F]{2}) data=0x([0-9a-fA-F]{3}) "
    r"bit_ns=(-?\d+) idle_ns=(-?\d+) ppm=(-?\d+) min_active=(-?\d+) "
    r"rc=(-?\d+) exp_rc=(-?\d+) edge=(-?\d+) exp_edge=(-?\d+) "
    r"rejected=(\d) exp_rejected=(\d) nbits=(-?\d+) exp_nbits=(-?\d+) "
    r"data_out=0x([0-9a-fA-F]{3}) exp_data=0x([0-9a-fA-F]{3}) "
    r"err=0x([0-9a-fA-F]{2}) exp_err=0x([0-9a-fA-F]{2}) "
    r"rc2=(-?\d+) edge2=(-?\d+) data2=0x([0-9a-fA-F]{3}) "
    r"err2=0x([0-9a-fA-F]{2}) (PASS|FAIL)"
)
PLAN_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RX-LINE PLAN idx=(\d+) "
    r"data=0x([0-9a-fA-F]{2}) smr=0x([0-9a-fA-F]{2}) "
    r"escr=0x([0-9a-fA-F]{2}) bgr=0x([0-9a-fA-F]{4}) "
    r"clk=(\d+) bps=(\d+) bit_ns=(-?\d+) idle_ns=(-?\d+) "
    r"segs=(-?\d+) total_ns=(-?\d+) idle_lvl=([01]) start_lvl=([01]) "
    r"min_active=(-?\d+) ppm=(-?\d+) start=(-?\d+)"
)
SAMPLE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RX-LINE SAMPLE "
    r"idx=(\d+) pos=(-?\d+) off=(-?\d+) lvl=([01])"
)
FRAME_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RX-LINE FRAME idx=(\d+) "
    r"data_in=0x([0-9a-fA-F]{2}) edge=(-?\d+) start_sample=(-?\d+) "
    r"frame_ns=(-?\d+) rx_bit_ns=(-?\d+) data=0x([0-9a-fA-F]{3}) "
    r"err=0x([0-9a-fA-F]{2}) nbits=(-?\d+) start=(-?\d+) total=(-?\d+)"
)

ESCR_ESBL, ESCR_INV, ESCR_PEN, ESCR_P, ESCR_LMASK = 0x40, 0x20, 0x10, 0x08, 0x07
SMR_MD_MASK, SMR_SBL, SMR_BDS = 0xE0, 0x10, 0x04

# 与 d300_uart_rxline.c rxline_selftest_vec 顺序一致
SELFTEST_VEC = [
    dict(tag="8n1_0x55_1m", smr=0x00, escr=0x00, data=0x055, bit_ns=1000,
         idle_ns=1000, ppm=0, min_active=500, glitch=False, glitch_ns=0,
         glitch_gap_ns=0, rc=10, edge=1000, rejected=0, nbits=10,
         out=0x055, err=0x00, second=None),
    dict(tag="8n1_0xff_3125ns", smr=0x00, escr=0x00, data=0x0FF, bit_ns=3125,
         idle_ns=3125, ppm=0, min_active=1562, glitch=False, glitch_ns=0,
         glitch_gap_ns=0, rc=10, edge=3125, rejected=0, nbits=10,
         out=0x0FF, err=0x00, second=None),
    dict(tag="8e2_0xff_1m", smr=0x10, escr=0x10, data=0x0FF, bit_ns=1000,
         idle_ns=1000, ppm=0, min_active=500, glitch=False, glitch_ns=0,
         glitch_gap_ns=0, rc=12, edge=1000, rejected=0, nbits=12,
         out=0x0FF, err=0x00, second=None),
    dict(tag="8n1_0x55_inv_500ns", smr=0x00, escr=0x20, data=0x055, bit_ns=500,
         idle_ns=500, ppm=0, min_active=250, glitch=False, glitch_ns=0,
         glitch_gap_ns=0, rc=10, edge=500, rejected=0, nbits=10,
         out=0x055, err=0x00, second=None),
    dict(tag="7o1_0x55_1m", smr=0x00, escr=0x1B, data=0x055, bit_ns=1000,
         idle_ns=1000, ppm=0, min_active=500, glitch=False, glitch_ns=0,
         glitch_gap_ns=0, rc=10, edge=1000, rejected=0, nbits=10,
         out=0x055, err=0x00, second=None),
    dict(tag="m2_9bit_msb_2stop", smr=0x54, escr=0x04, data=0x1FF, bit_ns=1000,
         idle_ns=1000, ppm=0, min_active=500, glitch=False, glitch_ns=0,
         glitch_gap_ns=0, rc=12, edge=1000, rejected=0, nbits=12,
         out=0x1FF, err=0x00, second=None),
    dict(tag="5n1_0x1a_1m", smr=0x00, escr=0x01, data=0x01A, bit_ns=1000,
         idle_ns=1000, ppm=0, min_active=500, glitch=False, glitch_ns=0,
         glitch_gap_ns=0, rc=7, edge=1000, rejected=0, nbits=7,
         out=0x01A, err=0x00, second=None),
    dict(tag="8o1_0x00_inv_1m", smr=0x00, escr=0x38, data=0x000, bit_ns=1000,
         idle_ns=1000, ppm=0, min_active=500, glitch=False, glitch_ns=0,
         glitch_gap_ns=0, rc=11, edge=1000, rejected=0, nbits=11,
         out=0x000, err=0x00, second=None),
    dict(tag="two_frames_cont", smr=0x00, escr=0x00, data=0x055, bit_ns=1000,
         idle_ns=1000, ppm=0, min_active=500, glitch=False, glitch_ns=0,
         glitch_gap_ns=0, rc=10, edge=1000, rejected=0, nbits=10,
         out=0x055, err=0x00,
         second=dict(data=0x0AA, edge=12000, out=0x0AA, err=0x00)),
    dict(tag="glitch_filtered", smr=0x00, escr=0x00, data=0x055, bit_ns=1000,
         idle_ns=1000, ppm=0, min_active=500, glitch=True, glitch_ns=300,
         glitch_gap_ns=1700, rc=10, edge=3000, rejected=0, nbits=10,
         out=0x055, err=0x00, second=None),
    dict(tag="glitch_unfiltered_neg", smr=0x00, escr=0x00, data=0x055,
         bit_ns=1000, idle_ns=1000, ppm=0, min_active=0, glitch=True,
         glitch_ns=300, glitch_gap_ns=1700, rc=0, edge=1000, rejected=1,
         nbits=0, out=0x000, err=0x00, second=None),
    dict(tag="clock_skew_pos_neg", smr=0x00, escr=0x00, data=0x055,
         bit_ns=1000, idle_ns=1000, ppm=200000, min_active=500,
         glitch=False, glitch_ns=0, glitch_gap_ns=0, rc=10, edge=1000,
         rejected=0, nbits=10, out=0x0EB, err=0x00, second=None),
    dict(tag="clock_skew_neg_neg", smr=0x00, escr=0x00, data=0x055,
         bit_ns=1000, idle_ns=1000, ppm=-200000, min_active=500,
         glitch=False, glitch_ns=0, glitch_gap_ns=0, rc=10, edge=1000,
         rejected=0, nbits=10, out=0x029, err=0x00, second=None),
]


class Reporter:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


# ---------- 独立 Python 规格重放（MB91610 Ch.24） ----------
def data_bits(escr):
    return (8, 5, 6, 7, 9, 0, 0, 0)[escr & ESCR_LMASK]


def stop_bits(smr, escr):
    return 1 + (1 if smr & SMR_SBL else 0) + 2 * (1 if escr & ESCR_ESBL else 0)


def parity_en(smr, escr):
    return bool((escr & ESCR_PEN) and (smr & SMR_MD_MASK) == 0)


def inv(escr):
    return bool(escr & ESCR_INV)


def msb_first(smr):
    return (smr & SMR_MD_MASK) == 0x40 and bool(smr & SMR_BDS)


def frame_len(smr, escr):
    db = data_bits(escr)
    if db == 0:
        return 0
    return 1 + db + (1 if parity_en(smr, escr) else 0) + stop_bits(smr, escr)


def parity_bit(data, db, odd):
    ones = bin(data & ((1 << db) - 1)).count("1")
    return (ones & 1) ^ (1 if odd else 0)


def wave_bits(smr, escr, data):
    db = data_bits(escr)
    length = frame_len(smr, escr)
    if db == 0 or length == 0:
        return []
    ie = inv(escr)
    msb = msb_first(smr)
    idle = 0 if ie else 1
    start = 1 if ie else 0
    bits = [start]
    for idx in range(db):
        shift = (db - 1 - idx) if msb else idx
        b = (data >> shift) & 1
        bits.append(b ^ 1 if ie else b)
    if parity_en(smr, escr):
        p = parity_bit(data, db, bool(escr & ESCR_P))
        bits.append(p ^ 1 if ie else p)
    bits.extend([idle] * stop_bits(smr, escr))
    return bits


def deinv(bit, escr):
    return (bit == 0) if inv(escr) else (bit != 0)


def decode(smr, escr, bits):
    db = data_bits(escr)
    msb = msb_first(smr)
    val = 0
    for idx in range(db):
        shift = (db - 1 - idx) if msb else idx
        val |= (1 if deinv(bits[1 + idx], escr) else 0) << shift
    return val


def errors(smr, escr, bits):
    err = 0
    db = data_bits(escr)
    length = frame_len(smr, escr)
    stop0 = db + 1 + (1 if parity_en(smr, escr) else 0)
    if any(not deinv(bits[p], escr) for p in range(stop0, length)):
        err |= 0x10
    if parity_en(smr, escr):
        expect = parity_bit(decode(smr, escr, bits), db, bool(escr & ESCR_P))
        got = 1 if deinv(bits[db + 1], escr) else 0
        if got != expect:
            err |= 0x20
    return err


def add_seg(segs, dur, lvl):
    if dur <= 0:
        return
    if segs and segs[-1][2] == lvl:
        segs[-1] = (segs[-1][0], segs[-1][1] + dur, lvl)
    else:
        off = sum(s[1] for s in segs)
        segs.append((off, dur, lvl))


def idle_level(escr):
    return 0 if inv(escr) else 1


def start_level(escr):
    return 1 if inv(escr) else 0


def line_build(smr, escr, data, bit_ns, idle_ns):
    segs = []
    add_seg(segs, idle_ns, idle_level(escr))
    for b in wave_bits(smr, escr, data):
        add_seg(segs, bit_ns, b)
    return segs


def line_glitch(smr, escr, data, bit_ns, idle_ns, glitch_ns, gap_ns):
    segs = []
    add_seg(segs, idle_ns, idle_level(escr))
    add_seg(segs, glitch_ns, start_level(escr))
    add_seg(segs, gap_ns, idle_level(escr))
    for b in wave_bits(smr, escr, data):
        add_seg(segs, bit_ns, b)
    return segs


def line_level_at(segs, escr, total_ns, t_ns):
    if t_ns < 0 or t_ns >= total_ns:
        return idle_level(escr)
    for off, dur, lvl in segs:
        if t_ns < off + dur:
            return lvl
    return idle_level(escr)


def trunc_div(a, b):
    return a // b if a >= 0 else -((-a) // b)


def rx_bit_ns(bit_ns, ppm):
    if bit_ns <= 0:
        return 0
    r = bit_ns + trunc_div(bit_ns * ppm, 1000000)
    return r if r > 0 else 0


def detect_start(segs, escr, from_ns, min_active):
    idle = idle_level(escr)
    start = start_level(escr)
    for i, (off, dur, lvl) in enumerate(segs):
        prev = idle if i == 0 else segs[i - 1][2]
        if off < from_ns:
            continue
        if lvl != start or prev != idle:
            continue
        if dur < min_active:
            continue
        return off
    return None


def receive(segs, smr, escr, bit_ns, from_ns=0, min_active=0, ppm=0):
    total = sum(s[1] for s in segs)
    edge = detect_start(segs, escr, from_ns, min_active)
    out = dict(start_found=edge is not None, rejected=False, edge=edge,
               rc=0, nbits=0, data=0, err=0, samples=[], sample_ns=[],
               rx_bit_ns=rx_bit_ns(bit_ns, ppm))
    if edge is None:
        return out
    rb = out["rx_bit_ns"]
    if rb <= 0:
        out["rejected"] = True
        return out
    nb = frame_len(smr, escr)
    for pos in range(nb):
        off = rb // 2 + pos * rb
        out["sample_ns"].append(off)
        out["samples"].append(line_level_at(segs, escr, total, edge + off))
    if out["samples"][0] != start_level(escr):
        out["rejected"] = True
        return out
    out["rc"] = nb
    out["nbits"] = nb
    out["data"] = decode(smr, escr, out["samples"])
    out["err"] = errors(smr, escr, out["samples"])
    return out


def spec_replay(v):
    if v["glitch"]:
        segs = line_glitch(v["smr"], v["escr"], v["data"], v["bit_ns"],
                           v["idle_ns"], v["glitch_ns"], v["glitch_gap_ns"])
    else:
        segs = line_build(v["smr"], v["escr"], v["data"], v["bit_ns"],
                          v["idle_ns"])
        if v["second"]:
            for b in ([v["idle_ns"]] if v["idle_ns"] > 0 else []):
                add_seg(segs, b, idle_level(v["escr"]))
            for b in wave_bits(v["smr"], v["escr"], v["second"]["data"]):
                add_seg(segs, v["bit_ns"], b)
    rx = receive(segs, v["smr"], v["escr"], v["bit_ns"], 0,
                 v["min_active"], v["ppm"])
    rx2 = None
    if v["second"] and rx["rc"] > 0:
        frm = rx["edge"] + rx["rc"] * v["bit_ns"]
        rx2 = receive(segs, v["smr"], v["escr"], v["bit_ns"], frm,
                      v["min_active"], v["ppm"])
    return segs, rx, rx2


def qmp_cmd(sock, cmd):
    sock.sendall((json.dumps(cmd) + "\n").encode("utf-8"))
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if b"\n" in buf:
            try:
                return json.loads(buf.split(b"\n")[0].decode("utf-8"))
            except ValueError:
                pass
    return {}


def start_uart_server(path, period_s=0.08):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(4.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            t0 = time.time()
            idx = 0
            next_t = t0 + 0.5
            end = t0 + 4.0
            while time.time() < end:
                if idx < len(INJECT) and time.time() >= next_t:
                    conn.sendall(bytes([INJECT[idx]]))
                    idx += 1
                    next_t = next_t + period_s
                try:
                    conn.recv(64)
                except socket.timeout:
                    pass
            conn.close()
        except OSError:
            pass
        finally:
            srv.close()

    threading.Thread(target=run, daemon=True).start()


def run_case(label, env_extra, wait_s=4.0, inject=False):
    tmp = tempfile.mkdtemp(prefix=f"probe_r206_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    u1_sock = os.path.join(tmp, "uart1.sock")
    log_path = os.path.join(tmp, "qemu.log")
    if inject:
        start_uart_server(u1_sock)
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
        "D300_A_UART": "1", "D300_A_UART1": "1",
        "D300_A_UART1_IRQ": "1",
        "D300_A_UART3": "1", "D300_A_UART3_IRQ": "1",
        "D300_A_UART_BGR_TIMING": "1",
        "D300_A_UART_FIFO_FBYTE": "1",
        "D300_A_UART_FRAME_FMT": "1",
    })
    if inject:
        env["D300_A_UART1_SOCK"] = u1_sock
    for k in ("D300_A_UART_RX_LINE", "D300_A_UART_RX_LINE_SELFTEST",
              "D300_A_UART_RX_LINE_CLK_PPM", "D300_A_UART_CLK_HZ"):
        env.pop(k, None)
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
                if label == "selftest" and txt.count("FR-UART-RXLINE-TEST:") >= len(SELFTEST_VEC):
                    break
                if ((label.startswith("on") or label == "ppm")
                        and txt.count("RX-LINE FRAME ") >= len(INJECT)):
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
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() \
        if os.path.exists(log_path) else []
    tests = [TEST_RE.match(l.strip()).groups() for l in lines if TEST_RE.match(l.strip())]
    frames = []
    cur = None
    for l in lines:
        s = l.strip()
        m = PLAN_RE.search(s)
        if m:
            g = m.groups()
            cur = {
                "base": g[0], "idx": int(g[1]), "data_in": int(g[2], 16),
                "smr": int(g[3], 16), "escr": int(g[4], 16),
                "bgr": int(g[5], 16), "clk": int(g[6]), "bps": int(g[7]),
                "bit_ns": int(g[8]), "idle_ns": int(g[9]),
                "segs": int(g[10]), "total_ns": int(g[11]),
                "idle_lvl": int(g[12]), "start_lvl": int(g[13]),
                "min_active": int(g[14]), "ppm": int(g[15]),
                "start": int(g[16]), "samples": [], "frame": None,
            }
            frames.append(cur)
            continue
        m = SAMPLE_RE.search(s)
        if m and cur is not None:
            g = m.groups()
            cur["samples"].append({
                "idx": int(g[1]), "pos": int(g[2]), "off": int(g[3]),
                "lvl": int(g[4]),
            })
            continue
        m = FRAME_RE.search(s)
        if m and cur is not None:
            g = m.groups()
            cur["frame"] = {
                "idx": int(g[1]), "data_in": int(g[2], 16),
                "edge": int(g[3]), "start_sample": int(g[4]),
                "frame_ns": int(g[5]), "rx_bit_ns": int(g[6]),
                "data": int(g[7], 16), "err": int(g[8], 16),
                "nbits": int(g[9]), "start": int(g[10]), "total": int(g[11]),
            }
    all_lines = [l for l in lines if "RX-LINE " in l]
    skip_lines = [l for l in lines if "RX-LINE SKIP" in l]
    return {
        "lines": lines, "tests": tests, "frames": frames,
        "rxline_lines": all_lines, "skips": skip_lines,
    }


def static_checks():
    h = open(RXLINE_H, encoding="utf-8").read()
    c = open(RXLINE_C, encoding="utf-8").read()
    anchors_h = [
        "void d300_uart_rxline_init(D300UartRxLine *line, uint8_t smr, uint8_t escr,",
        "bool d300_uart_rxline_add_seg(D300UartRxLine *line, int64_t duration_ns,",
        "int d300_uart_rxline_append(D300UartRxLine *line, uint8_t smr, uint8_t escr,",
        "int d300_uart_rxline_build(uint8_t smr, uint8_t escr, uint16_t data,",
        "int d300_uart_rxline_level_at(const D300UartRxLine *line, int64_t t_ns);",
        "int64_t d300_uart_rxline_rx_bit_ns(int64_t bit_ns, int32_t clk_ppm);",
        "bool d300_uart_rxline_detect_start(const D300UartRxLine *line,",
        "int d300_uart_rxline_receive(const D300UartRxLine *line, int64_t from_ns,",
        "void d300_uart_rxline_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_rxline.h 连续线路/起始检测 API 齐全", not miss_h, miss_h)
    anchors_c = [
        "void d300_uart_rxline_init(D300UartRxLine *line, uint8_t smr, uint8_t escr,",
        "bool d300_uart_rxline_add_seg(D300UartRxLine *line, int64_t duration_ns,",
        "int d300_uart_rxline_append(D300UartRxLine *line, uint8_t smr, uint8_t escr,",
        "int d300_uart_rxline_build(uint8_t smr, uint8_t escr, uint16_t data,",
        "int d300_uart_rxline_level_at(const D300UartRxLine *line, int64_t t_ns)",
        "int64_t d300_uart_rxline_rx_bit_ns(int64_t bit_ns, int32_t clk_ppm)",
        "bool d300_uart_rxline_detect_start(const D300UartRxLine *line,",
        "int d300_uart_rxline_receive(const D300UartRxLine *line, int64_t from_ns,",
        "static const RxLineVec rxline_selftest_vec[]",
        "void d300_uart_rxline_selftest(void)",
        "FR-UART-RXLINE-TEST:",
        "Fig.24-13",
        "Table 24-6",
        "Table 24-7",
        "Table 24-8",
        "MB91610",
    ]
    miss_c = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_rxline.c 一手 Fig.24-13/Table 24-6/7/8 锚点齐全",
              not miss_c, miss_c)
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_rxline.h"',
        'u->rx_line = d300_env_on("D300_A_UART_RX_LINE");',
        'D300_A_UART_RX_LINE_CLK_PPM',
        "RX-LINE PLAN idx=%u",
        "RX-LINE SAMPLE idx=%u",
        "RX-LINE FRAME idx=%u",
        "RX-LINE REJECT idx=%u",
        "d300_a_uart_rxline_diag(u, b);",
        "d300_uart_rxline_selftest();",
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART1 默认关 RX_LINE 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_rxline.c",
              "'d300_uart_rxline.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_RX_LINE", "D300_A_UART_RX_LINE_SELFTEST",
                "D300_A_UART_RX_LINE_CLK_PPM"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    # 独立 Python 规格重放 13 条样例
    bad = []
    for v in SELFTEST_VEC:
        segs, rx, rx2 = spec_replay(v)
        if rx["edge"] != v["edge"] or rx["rc"] != v["rc"] \
                or int(rx["rejected"]) != v["rejected"]:
            bad.append((v["tag"], "meta", rx, v))
            continue
        if v["rc"] > 0:
            if (rx["data"], rx["err"], rx["nbits"]) != (v["out"], v["err"], v["nbits"]):
                bad.append((v["tag"], "rx", rx))
        if v["second"]:
            s = v["second"]
            if rx2 is None or (rx2["edge"], rx2["data"], rx2["err"]) != \
                    (s["edge"], s["out"], s["err"]):
                bad.append((v["tag"], "second", rx2))
    rep.check("静态:独立 Python 规格重放 13 条连续线路样例 0 失配",
              not bad, bad[:3])
    rep.check("静态:13 条样例含 10 条理想解码 + 2 条时钟失配 + 1 条毛刺拒绝（非恒真）",
              len(SELFTEST_VEC) == 13
              and sum(1 for v in SELFTEST_VEC
                      if v["rc"] > 0 and v["out"] == v["data"]) == 10
              and sum(1 for v in SELFTEST_VEC
                      if v["rc"] > 0 and v["out"] != v["data"]) == 2
              and sum(1 for v in SELFTEST_VEC if v["rejected"]) == 1)

    # 边界值：反相极性 / 毛刺阈值 / rx_bit_ns
    inv_segs = line_build(0x00, 0x20, 0x55, 1000, 1000)
    inv_rx = receive(inv_segs, 0x00, 0x20, 1000, 0, 500, 0)
    rep.check("静态:ESCR:INV 反相线路 idle=0/start=1 边沿 1000 解码 0x55",
              inv_segs[0][2] == 0 and inv_segs[1][2] == 1
              and inv_rx["edge"] == 1000 and inv_rx["data"] == 0x55
              and inv_rx["err"] == 0)
    gl_segs = line_glitch(0x00, 0x00, 0x55, 1000, 1000, 300, 1700)
    hit = detect_start(gl_segs, 0x00, 0, 300)
    miss = detect_start(gl_segs, 0x00, 0, 301)
    rep.check("静态:毛刺最小脉宽边界 exact-300 接受 / 301 跳过至 3000",
              hit == 1000 and miss == 3000)
    rep.check("静态:rx_bit_ns 边界 0ppm→1000、±200k→1200/800、非法→0",
              rx_bit_ns(1000, 0) == 1000
              and rx_bit_ns(1000, 200000) == 1200
              and rx_bit_ns(1000, -200000) == 800
              and rx_bit_ns(1000, -2000000) == 0
              and rx_bit_ns(0, 0) == 0
              and rx_bit_ns(3125, 0) == 3125)
    rep.check("静态:时钟容差 ±5% 仍解 0x55、±20% 漂移失配（反事实分离）",
              receive(line_build(0, 0, 0x55, 1000, 1000), 0, 0, 1000, 0, 500, 50000)["data"] == 0x55
              and receive(line_build(0, 0, 0x55, 1000, 1000), 0, 0, 1000, 0, 500, -50000)["data"] == 0x55
              and receive(line_build(0, 0, 0x55, 1000, 1000), 0, 0, 1000, 0, 500, 200000)["data"] == 0xEB
              and receive(line_build(0, 0, 0x55, 1000, 1000), 0, 0, 1000, 0, 500, -200000)["data"] == 0x29)
    rep.static["selftest_vectors"] = len(SELFTEST_VEC)


def _check_frames(frames, clk_exp, bps_exp, bit_ns_exp, ppm_exp, label):
    if not frames:
        rep.check(f"动态:{label} 至少出现 1 帧 RX-LINE", len(frames) > 0,
                  "frames=0")
        return
    bad = []
    for i, fr in enumerate(frames):
        fm = fr["frame"]
        if fm is None or len(fr["samples"]) != fm.get("nbits", 0):
            bad.append(("incomplete", fr["idx"], len(fr["samples"]),
                        None if fm is None else fm["nbits"]))
            continue
        if (fr["bgr"] != 0x000F or fr["clk"] != clk_exp
                or fr["bps"] != bps_exp or fr["bit_ns"] != bit_ns_exp
                or fr["idle_ns"] != bit_ns_exp or fr["min_active"] != bit_ns_exp // 2
                or fr["ppm"] != ppm_exp):
            bad.append(("cfg", fr["idx"], fr["bgr"], fr["clk"], fr["bps"],
                        fr["bit_ns"], fr["idle_ns"], fr["min_active"], fr["ppm"]))
            continue
        bits = wave_bits(fr["smr"], fr["escr"], fr["data_in"])
        segs = line_build(fr["smr"], fr["escr"], fr["data_in"],
                          fr["bit_ns"], fr["idle_ns"])
        total_ns = sum(s[1] for s in segs)
        if (fr["segs"] != len(segs) or fr["total_ns"] != total_ns
                or fr["idle_lvl"] != idle_level(fr["escr"])
                or fr["start_lvl"] != start_level(fr["escr"])):
            bad.append(("plan", fr["idx"], fr["segs"], len(segs),
                        fr["total_ns"], total_ns))
            continue
        ideal = receive(segs, fr["smr"], fr["escr"], fr["bit_ns"], 0,
                        fr["min_active"], ppm_exp)
        if (fm["idx"] != fr["idx"] or fm["data_in"] != fr["data_in"]
                or fm["edge"] != fr["start"] + fr["idle_ns"]
                or fm["rx_bit_ns"] != rx_bit_ns(fr["bit_ns"], ppm_exp)
                or fm["frame_ns"] != len(bits) * fr["bit_ns"]
                or fm["nbits"] != len(bits)
                or fm["data"] != ideal["data"] or fm["err"] != ideal["err"]
                or fm["start_sample"] != fm["edge"] + ideal["sample_ns"][0]
                or fm["start"] != i * total_ns or fm["total"] != (i + 1) * total_ns):
            bad.append(("frame", fr["idx"], fm, ideal, total_ns))
            continue
        for pos, sm in enumerate(fr["samples"]):
            if (sm["idx"] != fr["idx"] or sm["pos"] != pos
                    or sm["off"] != ideal["sample_ns"][pos]
                    or sm["lvl"] != ideal["samples"][pos]):
                bad.append(("sample", fr["idx"], pos, sm,
                            ideal["sample_ns"][pos], ideal["samples"][pos]))
                break
    rep.check(f"动态:{label} 全部 RX-LINE 帧逐采样点/解码/误码 0 失配",
              not bad, bad[:2])


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_RX_LINE": "1",
        "D300_A_UART_RX_LINE_SELFTEST": "1",
    }, wait_s=2.5)
    r_on = run_case("on16", {"D300_A_UART_RX_LINE": "1"}, wait_s=5.0, inject=True)
    r_on8 = run_case("on8", {
        "D300_A_UART_RX_LINE": "1", "D300_A_UART_CLK_HZ": "8000000",
    }, wait_s=5.0, inject=True)
    r_ppm = run_case("ppm", {
        "D300_A_UART_RX_LINE": "1", "D300_A_UART_RX_LINE_CLK_PPM": "200000",
    }, wait_s=5.0, inject=True)
    r_off = run_case("off", {}, wait_s=3.5, inject=True)

    tests = r_test["tests"]
    rep.dynamic["selftest"] = {
        "test_count": len(tests),
        "tests": [{
            "tag": t[0], "smr": int(t[1], 16), "escr": int(t[2], 16),
            "data": int(t[3], 16), "bit_ns": int(t[4]), "idle_ns": int(t[5]),
            "ppm": int(t[6]), "min_active": int(t[7]), "rc": int(t[8]),
            "exp_rc": int(t[9]), "edge": int(t[10]), "exp_edge": int(t[11]),
            "rejected": int(t[12]), "exp_rejected": int(t[13]),
            "nbits": int(t[14]), "exp_nbits": int(t[15]),
            "data_out": int(t[16], 16), "exp_data": int(t[17], 16),
            "err": int(t[18], 16), "exp_err": int(t[19], 16),
            "rc2": int(t[20]), "edge2": int(t[21]),
            "data2": int(t[22], 16), "err2": int(t[23], 16),
            "verdict": t[24],
        } for t in tests],
    }
    rep.check("动态:开 D300_A_UART_RX_LINE 自检重放全部 13 条样例",
              len(tests) == len(SELFTEST_VEC),
              f"got={len(tests)} expect={len(SELFTEST_VEC)}")
    bad = []
    for t, v in zip(tests, SELFTEST_VEC):
        if t[24] != "PASS" or t[0] != v["tag"] \
                or int(t[8]) != v["rc"] or int(t[10]) != v["edge"] \
                or int(t[12]) != v["rejected"]:
            bad.append((t[0], t[8], t[10], t[12], t[24]))
        if v["rc"] > 0:
            if int(t[16], 16) != v["out"] or int(t[18], 16) != v["err"]:
                bad.append((t[0], t[16], t[18]))
        if v["second"]:
            s = v["second"]
            if (int(t[20]), int(t[21]), int(t[22], 16), int(t[23], 16)) != \
                    (v["nbits"], s["edge"], s["out"], s["err"]):
                bad.append((t[0], "second", t[20:24]))
    rep.check("动态:13 条 FR-UART-RXLINE-TEST 经真实纯函数 0 失配",
              not bad, bad[:3])
    rep.check("动态:自检 tag/参数/期望值与 Python 规格表逐项一致",
              [t[0] for t in tests] == [v["tag"] for v in SELFTEST_VEC]
              and all(int(t[4]) == v["bit_ns"] and int(t[5]) == v["idle_ns"]
                      and int(t[6]) == v["ppm"] and int(t[7]) == v["min_active"]
                      and int(t[1], 16) == v["smr"] and int(t[2], 16) == v["escr"]
                      and int(t[3], 16) == v["data"]
                      for t, v in zip(tests, SELFTEST_VEC)))

    on_frames = r_on["frames"]
    rep.dynamic["on16"] = {
        "frame_count": len(on_frames),
        "skips": len(r_on["skips"]),
        "frames": [{
            "idx": fr["idx"], "data_in": fr["data_in"], "smr": fr["smr"],
            "escr": fr["escr"], "bgr": fr["bgr"], "clk": fr["clk"],
            "bps": fr["bps"], "bit_ns": fr["bit_ns"],
            "idle_ns": fr["idle_ns"], "segs": fr["segs"],
            "total_ns": fr["total_ns"], "ppm": fr["ppm"],
            "start": fr["start"], "frame": fr["frame"],
            "sample_count": len(fr["samples"]),
        } for fr in on_frames],
    }
    rep.check("动态:16 MHz 注入 4 字节均产生完整 RX-LINE 帧",
              len(on_frames) >= len(INJECT), f"frames={len(on_frames)}")
    _check_frames(on_frames, 16_000_000, 1_000_000, 1000, 0, "16MHz")
    rep.check("动态:16 MHz 帧 data_in 与注入字节序列一致且多值非恒真",
              [fr["data_in"] for fr in on_frames[:len(INJECT)]] == list(INJECT),
              [fr["data_in"] for fr in on_frames[:len(INJECT)]])
    rep.check("动态:16 MHz 解码字节序列与注入一致（0x55/AA/0F/F0）",
              [fr["frame"]["data"] for fr in on_frames[:len(INJECT)]] ==
              list(INJECT) and all(fr["frame"]["err"] == 0 for fr in on_frames[:len(INJECT)]),
              [fr["frame"] for fr in on_frames[:len(INJECT)]])
    rep.check("动态:16 MHz 无 RX-LINE SKIP",
              len(r_on["skips"]) == 0, r_on["skips"][:2])

    on8_frames = r_on8["frames"]
    rep.dynamic["on8"] = {
        "frame_count": len(on8_frames),
        "skips": len(r_on8["skips"]),
        "frames": [{
            "idx": fr["idx"], "data_in": fr["data_in"], "smr": fr["smr"],
            "escr": fr["escr"], "idle_ns": fr["idle_ns"],
            "total_ns": fr["total_ns"], "clk": fr["clk"],
            "bps": fr["bps"], "bit_ns": fr["bit_ns"], "frame": fr["frame"],
        } for fr in on8_frames],
    }
    rep.check("动态:8 MHz 反事实注入产生完整 RX-LINE 帧",
              len(on8_frames) >= len(INJECT), f"frames={len(on8_frames)}")
    _check_frames(on8_frames, 8_000_000, 500_000, 2000, 0, "8MHz")
    rep.check("动态:8 MHz bit_ns/idle/total 均为 16 MHz 的 2 倍",
              len(on8_frames) >= 1
              and all(fr["bit_ns"] == 2000 and fr["idle_ns"] == 2000
                      and fr["total_ns"] == 22000
                      and fr["frame"]["frame_ns"] == 20000
                      for fr in on8_frames),
              [(fr["bit_ns"], fr["idle_ns"], fr["total_ns"],
                fr["frame"]["frame_ns"]) for fr in on8_frames[:2]])

    ppm_frames = r_ppm["frames"]
    rep.dynamic["ppm200k"] = {
        "frame_count": len(ppm_frames),
        "frames": [{
            "idx": fr["idx"], "data_in": fr["data_in"], "smr": fr["smr"],
            "escr": fr["escr"], "ppm": fr["ppm"], "frame": fr["frame"],
        } for fr in ppm_frames],
    }
    rep.check("动态:+200000 ppm 反事实产生完整 RX-LINE 帧",
              len(ppm_frames) >= len(INJECT), f"frames={len(ppm_frames)}")
    _check_frames(ppm_frames, 16_000_000, 1_000_000, 1000, 200000, "PPM200k")
    rep.check("动态:+200000 ppm 帧 0 在固件 SMR 0x4f（MSB-first）下 0x55→0x2B（≠注入，非恒真）",
              len(ppm_frames) >= 1
              and ppm_frames[0]["smr"] == 0x4F
              and ppm_frames[0]["frame"]["data"] == 0x2B
              and ppm_frames[0]["frame"]["data"] != ppm_frames[0]["data_in"]
              and ppm_frames[0]["frame"]["rx_bit_ns"] == 1200,
              ppm_frames[0]["frame"] if ppm_frames else "none")

    rep.dynamic["off"] = {
        "rxline_lines": len(r_off["rxline_lines"]),
        "rx_log_lines": sum(1 for l in r_off["lines"] if ": rx 0x" in l),
    }
    rep.check("动态:默认关组 0 条 RX-LINE 行（默认 RX 路径逐字节零改动）",
              len(r_off["rxline_lines"]) == 0, r_off["rxline_lines"][:3])
    rep.check("动态:默认关组仍收到注入字节（同刺激正对照）",
              rep.dynamic["off"]["rx_log_lines"] >= 1,
              rep.dynamic["off"]["rx_log_lines"])


def main():
    for p in (QEMU, FWA):
        if not os.path.exists(p):
            print(f"缺少 QEMU/固件: {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    data = {
        "round": 206,
        "topic": "FR80 MB91610 UART continuous asynchronous RX line / start-edge / noise & clock tolerance model",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.5.1 Fig.24-13 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.4.3 Table 24-7 / §24.4.8 BGR",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r206_uart_rx_line: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
