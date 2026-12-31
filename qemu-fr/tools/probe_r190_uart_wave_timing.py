#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r190_uart_wave_timing.py — Round 190:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.5.3 Fig.24-16/24-17、§24.4.2 Table 24-6、§24.4.4 Table 24-8、
§24.6 Fig.24-21、§24.4.8 BGR，落地 A-CPU UART1 自主逐位 TX 虚拟时钟
定时引擎（D300_A_UART_WAVE_TIMING=1，默认关，TDR 写路径默认逐字节零改动）。

推进 KNOWN_ISSUES.md §4 开放项：「脱离虚拟时钟的自主逐位电压/边沿定时
引擎与真机停止位级时序仍未建模、TX FIFO 未与真实移位寄存器电压/边沿绑定」。

一手规格点（延续 Round 84/68）：
  - 单比特周期 bit_ns = round(1e9 / bps)，bps = Φ / (BGR + 1)；
  - 一帧 7..15 位（1 起始 + 5..9 数据 + 可选校验 + 1..4 停止）；
  - 同位连续位合并为连续电平段，段边界（含停止位结束）为虚拟时钟
    QEMUTimer 到期点；每段记录 offset_ns / duration_ns / level；
  - ESCR:INV 整体反相，停止位 mark/idle 电平随 INV 翻转。

静态核验：C/H 锚点、A-CPU 接线与 meson、中英 env 文档同步、纯 Python
独立规格重放 8 条样例（bit_ns=500/1000/3125 及 8MHz/320kbps 缩放）、
INV/停止位合并/非法入参反事实证明非恒真。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_WAVE_TIMING=1 + _SELFTEST=1：8 条样例经真实纯函数 PASS；
  2) 16MHz 自然 UART1 TDR 写：WAVE-TIMING PLAN/SEG/END 与独立规格逐段
     0 失配，due==start+off、now>=due，至少 2 帧定时结束；
  3) D300_A_UART_CLK_HZ=8000000 反事实：bps=500000、bit_ns=2000（2×）；
  4) 默认关 + 同刺激：WAVE-STATE>0 但 0 条 WAVE-TIMING（零改动反事实）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from fr_src_view import read_source  # Round 265 split-module source view

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
WTC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_wavetiming.c")
WTH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_wavetiming.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r190_uart_wave_timing"
JSON_OUT = ART / "r190_uart_wave_timing.json"

TEST_RE = re.compile(
    r"FR-UART-WAVETIMING-TEST: (\S+) smr=0x([0-9a-fA-F]{2}) "
    r"escr=0x([0-9a-fA-F]{2}) data=0x([0-9a-fA-F]{3}) "
    r"bit_ns=(\d+) bits=(\d+) runs=(\d+) edges=(\d+) frame_ns=(\d+) "
    r"segs=\[([^\]]*)\] expect=\[([^\]]*)\] (PASS|FAIL)"
)
PLAN_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: WAVE-TIMING PLAN data=0x([0-9a-fA-F]{2}) "
    r"smr=0x([0-9a-fA-F]{2}) escr=0x([0-9a-fA-F]{2}) bgr=0x([0-9a-fA-F]{4}) "
    r"clk=(\d+) bps=(\d+) bit_ns=(\d+) bits=(\d+) runs=(\d+) edges=(\d+) "
    r"frame_ns=(\d+) start=(\d+)"
)
SEG_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: WAVE-TIMING SEG idx=(\d+) off=(\d+) "
    r"dur=(\d+) due=(-?\d+) now=(-?\d+) lvl=(\d+)"
)
END_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: WAVE-TIMING END idx=(\d+) off=(\d+) "
    r"due=(-?\d+) now=(-?\d+)"
)
STATE_RE = re.compile(r"FR-A-UART\[0x[0-9a-fA-F]{5}\]: WAVE-STATE ")

ESCR_ESBL, ESCR_INV, ESCR_PEN, ESCR_P, ESCR_LMASK = 0x40, 0x20, 0x10, 0x08, 0x07
SMR_MD_MASK, SMR_SBL, SMR_BDS = 0xE0, 0x10, 0x04

MANUAL_VEC = [
    ("8n1_0x55_1m",          0x00, 0x00, 0x0055, 1000,
     "0:1000:0,1000:1000:1,2000:1000:0,3000:1000:1,4000:1000:0,"
     "5000:1000:1,6000:1000:0,7000:1000:1,8000:1000:0,9000:1000:1", 10),
    ("8n1_0xff_3125ns",      0x00, 0x00, 0x00FF, 3125,
     "0:3125:0,3125:28125:1", 2),
    ("8e2_0xff_1m",          0x10, 0x10, 0x00FF, 1000,
     "0:1000:0,1000:8000:1,9000:1000:0,10000:2000:1", 4),
    ("8n1_0x55_inv_500ns",   0x00, 0x20, 0x0055, 500,
     "0:500:1,500:500:0,1000:500:1,1500:500:0,2000:500:1,"
     "2500:500:0,3000:500:1,3500:500:0,4000:500:1,4500:500:0", 10),
    ("7o1_0x55_1m",          0x00, 0x1B, 0x0055, 1000,
     "0:1000:0,1000:1000:1,2000:1000:0,3000:1000:1,4000:1000:0,"
     "5000:1000:1,6000:1000:0,7000:3000:1", 8),
    ("m2_9bit_msb_2stop",    0x54, 0x04, 0x01FF, 1000,
     "0:1000:0,1000:11000:1", 2),
    ("5n1_0x1a_1m",          0x00, 0x01, 0x001A, 1000,
     "0:2000:0,2000:1000:1,3000:1000:0,4000:3000:1", 4),
    ("8o1_0x00_inv_1m",      0x00, 0x38, 0x0000, 1000,
     "0:9000:1,9000:2000:0", 2),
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


def data_bits(escr):
    return (8, 5, 6, 7, 9, 0, 0, 0)[escr & ESCR_LMASK]


def stop_bits(smr, escr):
    return 1 + (1 if smr & SMR_SBL else 0) + 2 * (1 if escr & ESCR_ESBL else 0)


def parity_en(smr, escr):
    return bool((escr & ESCR_PEN) and (smr & SMR_MD_MASK) == 0)


def msb_first(smr):
    return (smr & SMR_MD_MASK) == 0x40 and bool(smr & SMR_BDS)


def frame_len(smr, escr):
    db = data_bits(escr)
    if db == 0:
        return 0
    return 1 + db + (1 if parity_en(smr, escr) else 0) + stop_bits(smr, escr)


def wave_bits(smr, escr, data):
    db = data_bits(escr)
    length = frame_len(smr, escr)
    if db == 0 or length == 0:
        return []
    ie = bool(escr & ESCR_INV)
    msb = msb_first(smr)
    idle = 0 if ie else 1
    start = 1 if ie else 0
    bits = [start]
    for idx in range(db):
        shift = (db - 1 - idx) if msb else idx
        b = (data >> shift) & 1
        bits.append(b ^ 1 if ie else b)
    if parity_en(smr, escr):
        ones = bin(data & ((1 << db) - 1)).count("1")
        p = (ones & 1) ^ (1 if (escr & ESCR_P) else 0)
        bits.append(p ^ 1 if ie else p)
    bits.extend([idle] * stop_bits(smr, escr))
    return bits


def build_segments(smr, escr, data, bit_ns):
    bits = wave_bits(smr, escr, data)
    if not bits or bit_ns <= 0:
        return [], 0, []
    segs = []
    for idx, level in enumerate(bits):
        if not segs or segs[-1][2] != level:
            segs.append([idx * bit_ns, bit_ns, level])
        else:
            segs[-1][1] += bit_ns
    return segs, len(bits) * bit_ns, bits


def segs_str(segs):
    return ",".join(f"{off}:{dur}:{lvl}" for off, dur, lvl in segs)


def bit_ns_round(bps):
    if bps == 0:
        return 0
    return (1_000_000_000 + bps // 2) // bps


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
        if b"\n" in buf:
            buf = buf.rsplit(b"\n", 1)[1]
    return {}


def run_case(label, env_extra, wait_s=4.0, min_end=None, min_plan=None,
             min_state=None, min_tests=None):
    tmp = tempfile.mkdtemp(prefix=f"probe_r190_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
        "D300_A_UART": "1", "D300_A_UART1": "1",
        "D300_A_UART3": "1", "D300_A_UART3_IRQ": "1",
        "D300_A_UART_BGR_TIMING": "1",
        "D300_A_UART_FIFO_FBYTE": "1",
        "D300_A_UART_FRAME_FMT": "1",
    })
    for k in ("D300_A_UART_WAVE", "D300_A_UART_WAVE_LOG",
              "D300_A_UART_WAVE_SELFTEST",
              "D300_A_UART_WAVE_TIMING", "D300_A_UART_WAVE_TIMING_SELFTEST",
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
        deadline = time.time() + wait_s
        while time.time() < deadline:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                done = True
                if min_end is not None:
                    done &= txt.count("WAVE-TIMING END") >= min_end
                if min_plan is not None:
                    done &= txt.count("WAVE-TIMING PLAN") >= min_plan
                if min_state is not None:
                    done &= len(STATE_RE.findall(txt)) >= min_state
                if min_tests is not None:
                    done &= txt.count("FR-UART-WAVETIMING-TEST:") >= min_tests
                if done:
                    break
            time.sleep(0.05)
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
    return {"lines": lines}


def parse_log(lines):
    tests = []
    plans = []
    active = None
    for line in lines:
        m = TEST_RE.search(line)
        if m:
            g = m.groups()
            tests.append({
                "tag": g[0], "smr": int(g[1], 16), "escr": int(g[2], 16),
                "data": int(g[3], 16), "bit_ns": int(g[4]),
                "bits": int(g[5]), "runs": int(g[6]), "edges": int(g[7]),
                "frame_ns": int(g[8]), "segs": g[9], "expect": g[10],
                "verdict": g[11],
            })
            continue
        m = PLAN_RE.search(line)
        if m:
            g = m.groups()
            if active is not None and active["end"] is None:
                active["restarted"] = True
            active = {
                "base": int(g[0], 16), "data": int(g[1], 16),
                "smr": int(g[2], 16), "escr": int(g[3], 16),
                "bgr": int(g[4], 16), "clk": int(g[5]),
                "bps": int(g[6]), "bit_ns": int(g[7]),
                "bits": int(g[8]), "runs": int(g[9]), "edges": int(g[10]),
                "frame_ns": int(g[11]), "start": int(g[12]),
                "segs_seen": [], "end": None, "restarted": False,
            }
            plans.append(active)
            continue
        m = SEG_RE.search(line)
        if m and active is not None:
            g = m.groups()
            active["segs_seen"].append({
                "idx": int(g[1]), "off": int(g[2]), "dur": int(g[3]),
                "due": int(g[4]), "now": int(g[5]), "lvl": int(g[6]),
            })
            continue
        m = END_RE.search(line)
        if m and active is not None:
            g = m.groups()
            active["end"] = {
                "idx": int(g[1]), "off": int(g[2]),
                "due": int(g[3]), "now": int(g[4]),
            }
    return tests, plans


def validate_plan(pl):
    segs, frame_ns, _ = build_segments(pl["smr"], pl["escr"], pl["data"],
                                       pl["bit_ns"])
    errs = []
    if pl["bits"] != frame_len(pl["smr"], pl["escr"]):
        errs.append("bits")
    if pl["runs"] != len(segs):
        errs.append("runs")
    if pl["edges"] != max(0, len(segs) - 1):
        errs.append("edges")
    if pl["frame_ns"] != frame_ns:
        errs.append("frame_ns")
    if pl["bit_ns"] != bit_ns_round(pl["bps"]):
        errs.append("bit_ns")
    exp_bps = pl["clk"] // (pl["bgr"] + 1)
    if pl["bps"] != exp_bps:
        errs.append("bps")
    # 首段（idx=0）在 PLAN 后立即输出，后续段由 QEMUTimer 推进；
    # 对已见段检查序号、off/dur/lvl 与独立规格一致、due==start+off、now>=due。
    expect_seen = len(segs) if pl["end"] else max(1, len(pl["segs_seen"]))
    if len(pl["segs_seen"]) != expect_seen:
        errs.append(f"seen={len(pl['segs_seen'])} expect={expect_seen}")
    for i, seen in enumerate(pl["segs_seen"]):
        if i >= len(segs):
            errs.append("extra_seg")
            break
        off, dur, lvl = segs[i]
        if seen["idx"] != i:
            errs.append(f"idx@{i}")
        if (seen["off"], seen["dur"], seen["lvl"]) != (off, dur, lvl):
            errs.append(f"seg@{i}")
        if seen["due"] != pl["start"] + off:
            errs.append(f"due@{i}")
        if seen["now"] < seen["due"]:
            errs.append(f"now@{i}")
    if pl["end"]:
        e = pl["end"]
        if e["idx"] != len(segs):
            errs.append("end_idx")
        if e["off"] != frame_ns or e["due"] != pl["start"] + frame_ns:
            errs.append("end_due")
        if e["now"] < e["due"]:
            errs.append("end_now")
    return errs


def static_checks():
    c = open(WTC, encoding="utf-8").read()
    h = open(WTH, encoding="utf-8").read()
    anchors_h = [
        "D300_UART_WAVETIMING_MAX_SEGS 16",
        "typedef struct D300UartWaveSeg",
        "typedef struct D300UartWaveTiming",
        "int64_t d300_uart_wavetiming_bit_ns(uint64_t bps);",
        "int d300_uart_wavetiming_build(uint8_t smr, uint8_t escr, uint16_t data,",
        "int d300_uart_wavetiming_edges(const D300UartWaveTiming *plan);",
        "void d300_uart_wavetiming_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_wavetiming.h 连续电平段与纯函数声明齐全",
              not miss_h, miss_h)
    anchors_c = [
        "MB91610",
        "Fig.24-16/24-17",
        "Table 24-6",
        "Table 24-8",
        "Fig.24-21",
        "§24.4.8",
        "int64_t d300_uart_wavetiming_bit_ns(uint64_t bps)",
        "int d300_uart_wavetiming_build(uint8_t smr, uint8_t escr, uint16_t data,",
        "int d300_uart_wavetiming_edges(const D300UartWaveTiming *plan)",
        "static const WaveTimingVec wave_timing_selftest_vec[]",
        "FR-UART-WAVETIMING-TEST:",
        "void d300_uart_wavetiming_selftest(void)",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_wavetiming.c 一手锚点与纯函数/8 样例自检齐全",
              not miss, miss)
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_wavetiming.h"',
        'u->wave_timing = d300_env_on("D300_A_UART_WAVE_TIMING");',
        "d300_a_uart_wavetiming_cb",
        "d300_a_uart_wavetiming_start(u, b);",
        "d300_a_uart_wavetiming_cancel(u);",
        "d300_uart_wavetiming_selftest();",
        "WAVE-TIMING PLAN",
        "WAVE-TIMING SEG",
        "WAVE-TIMING END",
        'd300_env_on("D300_A_UART_WAVE_TIMING_SELFTEST")',
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART1 默认关定时引擎接线齐全",
              not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_wavetiming.c",
              "'d300_uart_wavetiming.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_WAVE_TIMING",
                "D300_A_UART_WAVE_TIMING_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    # 纯 Python 规格重放：bit_ns 舍入与 BGR 分频
    cases = [(0, 0), (1_000_000, 1000), (500_000, 2000),
             (320_000, 3125), (3_000_000, 333), (7, 142857143)]
    bad = [(bps, bit_ns_round(bps), exp) for bps, exp in cases
           if bit_ns_round(bps) != exp]
    rep.check("静态:bit_ns=round(1e9/bps) 含 0/320k/7bps 边界 0 失配",
              not bad, bad)
    bgr_cases = [(16_000_000, 15, 1_000_000), (16_000_000, 49, 320_000),
                 (8_000_000, 15, 500_000)]
    bad = [(clk, bgr) for clk, bgr, bps in bgr_cases
           if clk // (bgr + 1) != bps]
    rep.check("静态:BGR b=Φ/(v+1) 16/8MHz→1M/500k/320k bps 非恒真",
              not bad and 1_000_000 != 500_000 and 320_000 != 1_000_000, bad)
    rep.static["bit_ns_cases"] = len(cases)
    rep.static["bgr_cases"] = len(bgr_cases)

    # 8 条独立样例重放（含 1 条 8MHz 缩放 2000ns 反事实）
    nmis = []
    for tag, smr, escr, data, bit_ns, expect, nruns in MANUAL_VEC:
        segs, frame_ns, bits = build_segments(smr, escr, data, bit_ns)
        got = segs_str(segs)
        if got != expect or len(segs) != nruns or frame_ns != len(bits) * bit_ns:
            nmis.append((tag, got, expect))
    rep.check("静态:独立规格重放 8 条逐位定时样例 0 失配",
              not nmis, nmis[:2])
    segs8, frame8, _ = build_segments(0x00, 0x00, 0x55, 2000)
    rep.check("静态:8MHz 反事实 bit_ns=2000→10 位帧 20000ns（2× 16MHz）",
              frame8 == 20000 and segs8[0] == [0, 2000, 0]
              and segs8[1] == [2000, 2000, 1], (frame8, segs8[:2]))
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    # 非恒真反事实证明：INV 翻转、停止位合并、非法 ESC:L=101 空帧
    segs_n, _, _ = build_segments(0x00, 0x00, 0xFF, 1000)
    segs_i, _, _ = build_segments(0x00, 0x20, 0xFF, 1000)
    rep.check("静态:ESCR:INV 翻转起始/数据/停止电平（非恒真）",
              segs_n[0][2] == 0 and segs_n[-1][2] == 1
              and segs_i[0][2] == 1 and segs_i[-1][2] == 0
              and segs_n != segs_i)
    segs_e2, frame_e2, _ = build_segments(0x10, 0x10, 0xFF, 1000)
    rep.check("静态:8E2 停止位持续 2000ns=2 位且帧长 12000ns（反事实）",
              segs_e2[-1][1] == 2000 and frame_e2 == 12000
              and segs_e2[0][1] == 1000)
    rep.check("静态:非法 ESC:L=101 返回空帧、bit_ns<=0 返回空段（反事实）",
              build_segments(0x00, 0x05, 0x55, 1000)[1] == 0
              and build_segments(0x00, 0x00, 0x55, 0)[0] == [])


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_WAVE_TIMING": "1",
        "D300_A_UART_WAVE_TIMING_SELFTEST": "1",
    }, wait_s=2.5, min_tests=8)
    tests, _ = parse_log(r_test["lines"])
    rep.check("动态:开 D300_A_UART_WAVE_TIMING 自检重放全部 8 条样例",
              len(tests) == len(MANUAL_VEC),
              f"got={len(tests)} expect={len(MANUAL_VEC)}")
    bad = [t["tag"] for t in tests if t["verdict"] != "PASS"]
    rep.check("动态:8 条 FR-UART-WAVETIMING-TEST 真实纯函数 0 FAIL",
              len(tests) == len(MANUAL_VEC) and not bad, bad[:4])
    exp = [(tag, smr, escr, data, bit_ns, expect)
           for tag, smr, escr, data, bit_ns, expect, _ in MANUAL_VEC]
    got = [(t["tag"], t["smr"], t["escr"], t["data"], t["bit_ns"], t["segs"])
           for t in tests]
    rep.check("动态:每条自检 tag/smr/escr/data/bit_ns/segs 与独立规格一致",
              got == exp)
    rep.dynamic["selftest"] = {
        "count": len(tests),
        "tags": [t["tag"] for t in tests],
        "all_pass": bool(tests) and all(t["verdict"] == "PASS" for t in tests),
    }

    r_on = run_case("on16", {
        "D300_A_UART_WAVE": "1",
        "D300_A_UART_WAVE_LOG": "1",
        "D300_A_UART_WAVE_TIMING": "1",
    }, wait_s=5.0, min_end=2, min_plan=2, min_state=2)
    _, plans16 = parse_log(r_on["lines"])
    completed16 = [p for p in plans16 if p["end"]]
    rep.check("动态:16MHz 自然 UART1 TDR 写产生 PLAN≥2 且至少 2 帧定时 END",
              len(plans16) >= 2 and len(completed16) >= 2,
              f"plans={len(plans16)} completed={len(completed16)}")
    bad = [(p["data"], validate_plan(p)) for p in plans16 if validate_plan(p)]
    rep.check("动态:16MHz 全部 PLAN/SEG/END 与独立规格 0 失配",
              len(plans16) >= 2 and not bad, bad[:3])
    rep.check("动态:16MHz bps=1000000 bit_ns=1000 bgr=0x000f 非恒真",
              bool(plans16)
              and all(p["bps"] == 1_000_000 and p["bit_ns"] == 1000
                      and p["bgr"] == 0x000F and p["clk"] == 16_000_000
                      for p in plans16))
    rep.check("动态:至少一帧完成全部段并记录 now>=due 与停止位末尾 END",
              bool(completed16) and all(
                  p["end"]["now"] >= p["start"] + p["frame_ns"]
                  for p in completed16))
    data_seen16 = sorted({p["data"] for p in plans16})
    rep.check("动态:自然 TDR 数据非单一（含 0x00 与至少 1 个非零字节）",
              len(data_seen16) >= 2 and 0x00 in data_seen16 and any(data_seen16),
              [hex(x) for x in data_seen16])
    rep.dynamic["on16"] = {
        "plans": len(plans16), "completed": len(completed16),
        "data_seen": [hex(x) for x in data_seen16],
        "sample_plan": plans16[0] if plans16 else None,
        "sample_end": completed16[0]["end"] if completed16 else None,
        "wavestate_lines": len([l for l in r_on["lines"] if STATE_RE.search(l)]),
    }

    r_8m = run_case("on8", {
        "D300_A_UART_WAVE_TIMING": "1",
        "D300_A_UART_CLK_HZ": "8000000",
    }, wait_s=5.0, min_end=1, min_plan=1)
    _, plans8 = parse_log(r_8m["lines"])
    completed8 = [p for p in plans8 if p["end"]]
    rep.check("动态:8MHz 反事实产生 PLAN≥1 且至少 1 帧定时 END",
              len(plans8) >= 1 and len(completed8) >= 1,
              f"plans={len(plans8)} completed={len(completed8)}")
    bad8 = [(p["data"], validate_plan(p)) for p in plans8 if validate_plan(p)]
    rep.check("动态:8MHz 全部 PLAN/SEG/END 0 失配且 bps=500000 bit_ns=2000",
              len(plans8) >= 1 and not bad8
              and all(p["bps"] == 500_000 and p["bit_ns"] == 2000
                      and p["bgr"] == 0x000F and p["clk"] == 8_000_000
                      for p in plans8), bad8[:3])
    rep.check("动态:16MHz→8MHz 逐位周期翻倍 frame_ns 翻倍（反事实非恒真）",
              bool(plans16) and bool(plans8)
              and plans16[0]["bit_ns"] * 2 == plans8[0]["bit_ns"]
              and plans16[0]["frame_ns"] * 2 == plans8[0]["frame_ns"],
              (plans16[0]["bit_ns"] if plans16 else None,
               plans8[0]["bit_ns"] if plans8 else None))
    rep.dynamic["on8"] = {
        "plans": len(plans8), "completed": len(completed8),
        "sample_plan": plans8[0] if plans8 else None,
    }

    r_off = run_case("off", {
        "D300_A_UART_WAVE": "1",
        "D300_A_UART_WAVE_LOG": "1",
    }, wait_s=3.0, min_state=2)
    off_lines = r_off["lines"]
    n_state = len([l for l in off_lines if STATE_RE.search(l)])
    n_plan = len([l for l in off_lines if PLAN_RE.search(l)])
    n_seg = len([l for l in off_lines if SEG_RE.search(l)])
    n_end = len([l for l in off_lines if END_RE.search(l)])
    rep.check("动态:默认关同刺激 WAVE-STATE>0 证明客户机自然 TDR 写发生",
              n_state >= 2, f"wavestate={n_state}")
    rep.check("动态:默认关 0 条 WAVE-TIMING PLAN/SEG/END（零改动反事实）",
              n_plan == 0 and n_seg == 0 and n_end == 0,
              f"plan={n_plan} seg={n_seg} end={n_end}")
    rep.dynamic["off"] = {
        "wavestate": n_state, "plan": n_plan, "seg": n_seg, "end": n_end,
    }


def main():
    if not os.path.exists(QEMU):
        print(f"SKIP: QEMU not found: {QEMU}")
        return 2
    if not os.path.exists(FWA):
        print(f"SKIP: firmware not found: {FWA}")
        return 2
    static_checks()
    dynamic_checks()
    rep.check("汇总:Round 190 全部静态+动态核验通过且无 FAIL",
              rep.n_fail == 0 and rep.n_pass >= 20,
              f"pass={rep.n_pass} fail={rep.n_fail}")
    summary = {
        "round": 190,
        "title": "FR80 UART1 autonomous bit-level TX virtual-clock timing engine",
        "known_issues_ref": "§4 P2 open boundary: autonomous per-bit edge timing / stop-bit level timing not tied to virtual clock",
        "checks_pass": rep.n_pass,
        "checks_fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    ART.mkdir(parents=True, exist_ok=True)
    summary["checks"] = [
        {"name": name, "ok": ok, "detail": detail}
        for name, ok, detail in rep.checks
    ]
    JSON_OUT.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")
    for name, ok, detail in rep.checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))
    print(f"SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL -> {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())