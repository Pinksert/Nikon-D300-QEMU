#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r199_uart_rx_timing.py — Round 199:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.5.1 Fig.24-13（串行接收时序）、§24.4.2 Table 24-6（SMR:MD/BDS）、
§24.4.4 Table 24-8（ESCR:INV/L/PEN/P/ESBL）、§24.4.3 Table 24-7（PE/FRE）、
§24.4.8 BGR 分频，落地 A-CPU UART1 自主逐位 RX 虚拟时钟采样定时引擎默认关
模型（D300_A_UART_RX_TIMING=1，默认 RX 路径逐字节零改动）。

闭环 KNOWN_ISSUES.md §4 P2 遗留：「接收侧自主逐位采样定时未建模」。
与 Round 190 发送侧 TX 虚拟时钟定时引擎互补；Round 85 提供逐位逻辑电平
采样与 PE/FRE 误码纯函数，本圆补上虚拟时钟逐位中点采样点网格与 QEMUTimer
推进（采样点 floor((2*pos+1)*bit_ns/2)）。

静态核验：C/H 锚点、默认关接线与 meson、中英 env 文档同步、独立 Python
规格重放 bit_ns/采样点网格/10 条样例，含奇数 bit_ns 与 PE/FRE 反事实。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_RX_TIMING=1 + _SELFTEST=1：真实纯函数重放 10 条样例；
  2) RX_TIMING=1 + UART1 AF_UNIX 字节注入（16 MHz）：PLAN/SAMPLE/END 行
     逐帧按独立规格重放 0 失配，采样点/电平/解码/误码全核对；
  3) 8 MHz 反事实：bit_ns/sample0/last/frame_ns 为 16 MHz 的 2 倍；
  4) 默认关 + 同刺激：0 条 RX-TIMING 行（默认路径零改动反事实）。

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
RXTIMEC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rxtiming.c")
RXTIMEH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rxtiming.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r199_uart_rx_timing"
JSON_OUT = ART / "r199_uart_rx_timing.json"

INJECT = bytes([0x55, 0xAA, 0x0F, 0xF0])

TEST_RE = re.compile(
    r"FR-UART-RXTIMING-TEST: (\S+) smr=0x([0-9a-fA-F]{2}) "
    r"escr=0x([0-9a-fA-F]{2}) data=0x([0-9a-fA-F]{3}) "
    r"bit_ns=(-?\d+) nbits=(-?\d+) sample0=(-?\d+) last=(-?\d+) "
    r"frame_ns=(-?\d+) data_out=0x([0-9a-fA-F]{3}) err=0x([0-9a-fA-F]{2}) "
    r"expect_bits=(-?\d+) expect_sample0=(-?\d+) expect_last=(-?\d+) "
    r"expect_data=0x([0-9a-fA-F]{3}) expect_err=0x([0-9a-fA-F]{2}) "
    r"(PASS|FAIL)"
)
PLAN_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RX-TIMING PLAN "
    r"data=0x([0-9a-fA-F]{2}) smr=0x([0-9a-fA-F]{2}) "
    r"escr=0x([0-9a-fA-F]{2}) bgr=0x([0-9a-fA-F]{4}) "
    r"clk=(\d+) bps=(\d+) bit_ns=(-?\d+) bits=(-?\d+) "
    r"frame_ns=(-?\d+) sample0=(-?\d+) last=(-?\d+) start=(-?\d+)"
)
SAMPLE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RX-TIMING SAMPLE "
    r"idx=(-?\d+) off=(-?\d+) due=(-?\d+) now=(-?\d+) lvl=([01])"
)
END_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RX-TIMING END "
    r"idx=(-?\d+) off=(-?\d+) due=(-?\d+) now=(-?\d+) "
    r"data=0x([0-9a-fA-F]{3}) err=0x([0-9a-fA-F]{2})"
)

ESCR_ESBL, ESCR_INV, ESCR_PEN, ESCR_P, ESCR_LMASK = 0x40, 0x20, 0x10, 0x08, 0x07
SMR_MD_MASK, SMR_SBL, SMR_BDS = 0xE0, 0x10, 0x04

# 与 d300_uart_rxtiming.c rxtiming_selftest_vec 顺序一致
# (tag, smr, escr, data, bit_ns, neg_bits|None, exp_bits, exp_s0, exp_last,
#  exp_data, exp_err)
SELFTEST_VEC = [
    ("8n1_0x55_1m",         0x00, 0x00, 0x055, 1000, None,
     10, 500, 9500, 0x055, 0x00),
    ("8n1_0xff_3125ns",     0x00, 0x00, 0x0FF, 3125, None,
     10, 1562, 29687, 0x0FF, 0x00),
    ("8e2_0xff_1m",         0x10, 0x10, 0x0FF, 1000, None,
     12, 500, 11500, 0x0FF, 0x00),
    ("8n1_0x55_inv_500ns",  0x00, 0x20, 0x055, 500, None,
     10, 250, 4750, 0x055, 0x00),
    ("7o1_0x55_1m",         0x00, 0x1B, 0x055, 1000, None,
     10, 500, 9500, 0x055, 0x00),
    ("m2_9bit_msb_2stop",   0x54, 0x04, 0x1FF, 1000, None,
     12, 500, 11500, 0x1FF, 0x00),
    ("5n1_0x1a_1m",         0x00, 0x01, 0x01A, 1000, None,
     7, 500, 6500, 0x01A, 0x00),
    ("8o1_0x00_inv_1m",     0x00, 0x38, 0x000, 1000, None,
     11, 500, 10500, 0x000, 0x00),
    ("8n1_stop_low_neg",    0x00, 0x00, 0x055, 1000,
     [0, 1, 0, 1, 0, 1, 0, 1, 0, 0], 10, 500, 9500, 0x055, 0x10),
    ("8e2_parity_flip_neg", 0x10, 0x10, 0x0FF, 1000,
     [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], 12, 500, 11500, 0x0FF, 0x20),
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


# ---------- 独立 Python 规格重放（FR80 MB91610 Ch.24） ----------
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


def bit_ns_spec(bps):
    if bps == 0:
        return 0
    return (1000000000 + bps // 2) // bps


def sample_ns_spec(pos, bit_ns):
    if pos < 0 or bit_ns <= 0 or pos >= 16:
        return -1
    return ((2 * pos + 1) * bit_ns) // 2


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
    tmp = tempfile.mkdtemp(prefix=f"probe_r199_{label}_")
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
    for k in ("D300_A_UART_RX_TIMING", "D300_A_UART_RX_TIMING_SELFTEST",
              "D300_A_UART_CLK_HZ"):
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
                if label == "selftest" and txt.count("FR-UART-RXTIMING-TEST:") >= len(SELFTEST_VEC):
                    break
                if label.startswith("on") and txt.count("RX-TIMING END ") >= len(INJECT):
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
                "base": g[0], "data": int(g[1], 16), "smr": int(g[2], 16),
                "escr": int(g[3], 16), "bgr": int(g[4], 16),
                "clk": int(g[5]), "bps": int(g[6]), "bit_ns": int(g[7]),
                "bits": int(g[8]), "frame_ns": int(g[9]),
                "sample0": int(g[10]), "last": int(g[11]),
                "start": int(g[12]), "samples": [], "end": None,
            }
            frames.append(cur)
            continue
        m = SAMPLE_RE.search(s)
        if m and cur is not None:
            g = m.groups()
            cur["samples"].append({
                "idx": int(g[1]), "off": int(g[2]), "due": int(g[3]),
                "now": int(g[4]), "lvl": int(g[5]),
            })
            continue
        m = END_RE.search(s)
        if m and cur is not None:
            g = m.groups()
            cur["end"] = {
                "idx": int(g[1]), "off": int(g[2]), "due": int(g[3]),
                "now": int(g[4]), "data": int(g[5], 16),
                "err": int(g[6], 16),
            }
    abort_lines = [l for l in lines if "RX-TIMING ABORT" in l]
    skip_lines = [l for l in lines if "RX-TIMING SKIP" in l]
    rx_timing_lines = [l for l in lines if "RX-TIMING " in l]
    return {
        "lines": lines, "tests": tests, "frames": frames,
        "aborts": abort_lines, "skips": skip_lines,
        "rx_timing_lines": rx_timing_lines,
    }


def static_checks():
    c = open(RXTIMEC, encoding="utf-8").read()
    h = open(RXTIMEH, encoding="utf-8").read()
    anchors_h = [
        "int64_t d300_uart_rxtiming_bit_ns(uint64_t bps);",
        "int64_t d300_uart_rxtiming_sample_ns(int pos, int64_t bit_ns);",
        "int d300_uart_rxtiming_build(uint8_t smr, uint8_t escr, uint16_t data,",
        "bool d300_uart_rxtiming_eval(uint8_t smr, uint8_t escr, const uint8_t *samples,",
        "void d300_uart_rxtiming_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_rxtiming.h 纯函数声明齐全", not miss_h, miss_h)
    anchors_c = [
        "int64_t d300_uart_rxtiming_bit_ns(uint64_t bps)",
        "int64_t d300_uart_rxtiming_sample_ns(int pos, int64_t bit_ns)",
        "int d300_uart_rxtiming_build(uint8_t smr, uint8_t escr, uint16_t data,",
        "bool d300_uart_rxtiming_eval(uint8_t smr, uint8_t escr, const uint8_t *samples,",
        "static const RxTimingVec rxtiming_selftest_vec[]",
        "void d300_uart_rxtiming_selftest(void)",
        "FR-UART-RXTIMING-TEST:",
        "Fig.24-13",
        "Table 24-6",
        "Table 24-7",
        "Table 24-8",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_rxtiming.c 一手 Fig.24-13/Table 24-6/7/8 锚点齐全",
              not miss, miss)
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_rxtiming.h"',
        'u->rx_timing = d300_env_on("D300_A_UART_RX_TIMING");',
        "RX-TIMING PLAN data=0x%02x",
        "RX-TIMING SAMPLE idx=%d",
        "RX-TIMING END idx=%d",
        "d300_a_uart_rxtiming_start(u, b);",
        "d300_a_uart_rxtiming_cancel(u);",
        "d300_uart_rxtiming_selftest();",
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART1 默认关 RX_TIMING 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_rxtiming.c",
              "'d300_uart_rxtiming.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_RX_TIMING", "D300_A_UART_RX_TIMING_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    # 独立 Python 规格重放 bit_ns / 采样点边界（含奇数 bit_ns、非法入参）
    cases = [
        (1000000, 1000), (500000, 2000), (320000, 3125), (7, 142857143),
        (3000000, 333), (0, 0), (1, 1000000000),
    ]
    bad = [(bps, bit_ns_spec(bps), exp) for bps, exp in cases
           if bit_ns_spec(bps) != exp]
    rep.check("静态:独立 Python 规格重放 bit_ns 7 条边界 0 失配", not bad, bad)
    rep.check("静态:采样点中点网格奇数 bit_ns 取整与非法入参（非恒真）",
              sample_ns_spec(0, 3125) == 1562
              and sample_ns_spec(9, 3125) == 29687
              and sample_ns_spec(0, 1000) == 500
              and sample_ns_spec(9, 1000) == 9500
              and sample_ns_spec(-1, 1000) == -1
              and sample_ns_spec(0, 0) == -1
              and sample_ns_spec(16, 1000) == -1)
    rep.check("静态:BGR 分频 16MHz/(15+1)=1Mbps、8MHz/(15+1)=500kbps",
              16_000_000 // 16 == 1_000_000
              and 8_000_000 // 16 == 500_000
              and bit_ns_spec(1_000_000) == 1000
              and bit_ns_spec(500_000) == 2000)

    bad = []
    for tag, smr, escr, data, bns, neg, nb, s0, last, ed, ee in SELFTEST_VEC:
        if neg is None:
            bits = wave_bits(smr, escr, data)
        else:
            bits = list(neg)
        got = (len(bits), sample_ns_spec(0, bns),
               sample_ns_spec(len(bits) - 1, bns),
               decode(smr, escr, bits), errors(smr, escr, bits))
        if got != (nb, s0, last, ed, ee) or len(bits) != frame_len(smr, escr):
            bad.append((tag, got, (nb, s0, last, ed, ee)))
    rep.check("静态:独立 Python 规格重放 10 条 RX 采样定时/误码样例 0 失配",
              not bad, bad)
    rep.check("静态:PE/FRE 误码与干净帧正交（反事实非恒真）",
              errors(0x00, 0x00, SELFTEST_VEC[8][5]) == 0x10
              and errors(0x10, 0x10, SELFTEST_VEC[9][5]) == 0x20
              and errors(0x00, 0x00, wave_bits(0x00, 0x00, 0x55)) == 0x00
              and errors(0x00, 0x20, wave_bits(0x00, 0x20, 0x55)) == 0x00)
    rep.static["selftest_vectors"] = len(SELFTEST_VEC)


def _check_frames(frames, clk_exp, bps_exp, bit_ns_exp, label):
    if not frames:
        rep.check(f"动态:{label} 至少出现 1 帧 RX-TIMING", len(frames) > 0,
                  f"frames={len(frames)}")
        return
    bad = []
    for fr in frames:
        if fr["bits"] <= 0 or len(fr["samples"]) != fr["bits"] or fr["end"] is None:
            bad.append(("incomplete", fr["data"], len(fr["samples"]), fr["bits"]))
            continue
        if (fr["bgr"] != 0x000F or fr["clk"] != clk_exp or fr["bps"] != bps_exp
                or fr["bit_ns"] != bit_ns_exp):
            bad.append(("cfg", fr["bgr"], fr["clk"], fr["bps"], fr["bit_ns"]))
        bits = wave_bits(fr["smr"], fr["escr"], fr["data"])
        nbits = fr["bits"]
        if len(bits) != nbits:
            bad.append(("nbits", fr["data"], len(bits), nbits))
            continue
        grid = [sample_ns_spec(i, fr["bit_ns"]) for i in range(nbits)]
        if (fr["frame_ns"] != nbits * fr["bit_ns"]
                or fr["sample0"] != grid[0] or fr["last"] != grid[-1]):
            bad.append(("plan_grid", fr["frame_ns"], fr["sample0"],
                        fr["last"], grid[0], grid[-1]))
        for i, sm in enumerate(fr["samples"]):
            if (sm["idx"] != i or sm["off"] != grid[i]
                    or sm["due"] != fr["start"] + grid[i]
                    or sm["now"] < sm["due"] or sm["lvl"] != bits[i]):
                bad.append(("sample", i, sm, grid[i], bits[i]))
                break
        end = fr["end"]
        if (end["idx"] != nbits or end["off"] != fr["frame_ns"]
                or end["due"] != fr["start"] + fr["frame_ns"]
                or end["now"] < end["due"]
                or end["data"] != decode(fr["smr"], fr["escr"], bits)
                or end["err"] != errors(fr["smr"], fr["escr"], bits)):
            bad.append(("end", end, fr["frame_ns"], fr["start"]))
        if fr["data"] != end["data"] or end["err"] != 0:
            bad.append(("decode", fr["data"], end))
    rep.check(f"动态:{label} 全部 RX-TIMING 帧逐采样点/解码/误码 0 失配",
              not bad, bad[:3])


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_RX_TIMING": "1",
        "D300_A_UART_RX_TIMING_SELFTEST": "1",
    }, wait_s=2.5)
    r_on = run_case("on16", {
        "D300_A_UART_RX_TIMING": "1",
    }, wait_s=5.0, inject=True)
    r_on8 = run_case("on8", {
        "D300_A_UART_RX_TIMING": "1",
        "D300_A_UART_CLK_HZ": "8000000",
    }, wait_s=5.0, inject=True)
    r_off = run_case("off", {}, wait_s=3.5, inject=True)

    tests = r_test["tests"]
    rep.dynamic["selftest"] = {
        "test_count": len(tests),
        "tests": [{
            "tag": t, "smr": int(s, 16), "escr": int(e, 16),
            "data": int(d, 16), "bit_ns": int(bns), "nbits": int(nb),
            "sample0": int(s0), "last": int(last), "frame_ns": int(fn),
            "data_out": int(do, 16), "err": int(er, 16),
            "expect_bits": int(eb), "expect_sample0": int(es0),
            "expect_last": int(el), "expect_data": int(ed, 16),
            "expect_err": int(ee, 16), "verdict": vd,
        } for t, s, e, d, bns, nb, s0, last, fn, do, er, eb, es0, el, ed, ee, vd
          in tests],
    }
    rep.check("动态:开 D300_A_UART_RX_TIMING 自检重放全部 10 条样例",
              len(tests) == len(SELFTEST_VEC),
              f"got={len(tests)} expect={len(SELFTEST_VEC)}")
    bad = [x for x in tests if x[16] != "PASS" or x[5] != x[11]
           or x[6] != x[12] or x[7] != x[13] or x[8] != str(int(x[4]) * int(x[5]))
           or x[9] != x[14] or x[10] != x[15]]
    rep.check("动态:10 条 FR-UART-RXTIMING-TEST 经真实纯函数 0 失配",
              not bad, bad[:3])
    got_tags = [x[0] for x in tests]
    exp_tags = [v[0] for v in SELFTEST_VEC]
    got_rows = [x[:16] for x in tests]
    exp_rows = [(tag, f"{smr:02x}", f"{escr:02x}", f"{data:03x}",
                 str(bns), str(nb), str(s0), str(last), str(nb * bns),
                 f"{ed:03x}", f"{ee:02x}", str(nb), str(s0), str(last),
                 f"{ed:03x}", f"{ee:02x}")
                for tag, smr, escr, data, bns, neg, nb, s0, last, ed, ee
                in SELFTEST_VEC]
    rep.check("动态:自检 tag/参数/期望值与样例表逐项一致",
              got_tags == exp_tags and got_rows == exp_rows,
              {"tags_ok": got_tags == exp_tags,
               "row_mismatch": [g for g, e in zip(got_rows, exp_rows) if g != e][:2]})

    on_frames = r_on["frames"]
    rep.dynamic["on16"] = {
        "frame_count": len(on_frames),
        "aborts": len(r_on["aborts"]),
        "skips": len(r_on["skips"]),
        "frames": [{
            "data": fr["data"], "smr": fr["smr"], "escr": fr["escr"],
            "bgr": fr["bgr"], "clk": fr["clk"], "bps": fr["bps"],
            "bit_ns": fr["bit_ns"], "bits": fr["bits"],
            "frame_ns": fr["frame_ns"], "sample0": fr["sample0"],
            "last": fr["last"], "start": fr["start"],
            "sample_count": len(fr["samples"]),
            "first_sample": fr["samples"][0] if fr["samples"] else None,
            "end": fr["end"],
        } for fr in on_frames],
    }
    rep.check("动态:16 MHz 注入 4 字节均产生完整 RX-TIMING 帧",
              len(on_frames) >= len(INJECT),
              f"frames={len(on_frames)}")
    _check_frames(on_frames, 16_000_000, 1_000_000, 1000, "16MHz")
    rep.check("动态:16 MHz 帧起始字节与注入字节序列一致且多值非恒真",
              [fr["data"] for fr in on_frames[:len(INJECT)]] == list(INJECT),
              [fr["data"] for fr in on_frames[:len(INJECT)]])
    rep.check("动态:16 MHz 无 RX-TIMING ABORT/SKIP",
              len(r_on["aborts"]) == 0 and len(r_on["skips"]) == 0,
              {"aborts": r_on["aborts"][:2], "skips": r_on["skips"][:2]})

    on8_frames = r_on8["frames"]
    rep.dynamic["on8"] = {
        "frame_count": len(on8_frames),
        "aborts": len(r_on8["aborts"]),
        "skips": len(r_on8["skips"]),
        "frames": [{
            "data": fr["data"], "bit_ns": fr["bit_ns"],
            "frame_ns": fr["frame_ns"], "sample0": fr["sample0"],
            "last": fr["last"], "clk": fr["clk"], "bps": fr["bps"],
            "sample_count": len(fr["samples"]), "end": fr["end"],
        } for fr in on8_frames],
    }
    rep.check("动态:8 MHz 反事实注入产生完整 RX-TIMING 帧",
              len(on8_frames) >= len(INJECT),
              f"frames={len(on8_frames)}")
    _check_frames(on8_frames, 8_000_000, 500_000, 2000, "8MHz")
    rep.check("动态:8 MHz bit_ns/sample0/last/frame_ns 均为 16 MHz 的 2 倍",
              len(on8_frames) >= 1
              and all(fr["bit_ns"] == 2000 and fr["sample0"] == 1000
                      and fr["last"] == 19000 and fr["frame_ns"] == 20000
                      for fr in on8_frames),
              [(fr["bit_ns"], fr["sample0"], fr["last"], fr["frame_ns"])
               for fr in on8_frames[:2]])

    rep.dynamic["off"] = {
        "rx_timing_lines": len(r_off["rx_timing_lines"]),
        "rx_log_lines": sum(1 for l in r_off["lines"] if ": rx 0x" in l),
    }
    rep.check("动态:默认关组 0 条 RX-TIMING 行（默认 RX 路径逐字节零改动）",
              len(r_off["rx_timing_lines"]) == 0,
              r_off["rx_timing_lines"][:3])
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
        "round": 199,
        "topic": "FR80 MB91610 UART bit-level RX virtual-clock sampling timing engine",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.5.1 Fig.24-13 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.4.3 Table 24-7 / §24.4.8 BGR",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r199_uart_rx_timing: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
