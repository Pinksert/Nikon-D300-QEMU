#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r84_uart_wave.py — Round 84:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.5.3 Fig.24-16/24-17（逐位发送时序）、§24.4.2 Table 24-6
（SMR:MD/BDS 位序）、§24.4.4 Table 24-8（ESCR:INV/L/PEN/P/ESBL）、
§24.6 Fig.24-21（NRZ / inverted NRZ），落地 A-CPU UART1 逐位发送 NRZ
波形引擎的默认关纯函数模型（D300_A_UART_WAVE=1，默认 TDR 写路径逐字节
零改动）。

闭环 Round 78/79/81 §4 遗留：「自主逐位 TX 波形引擎与停止位级时序」、
「ESCR:INV 反相 NRZ 与 BDS MSB/LSB first 未落到逐位波形引擎」。

一手规格点：
  - 空闲/停止位 mark=1，起始位 space=0；ESCR:INV=1 整体反相；
  - 数据位宽 8/5/6/7/9（ESCR:L2L1L0），异步固定 LSB first，仅同步
    mode 2 且 BDS=1 为 MSB first；
  - 校验位偶/奇（PEN 仅 mode 0），停止位数 1 + SBL + 2*ESBL（1..4）；
  - 一帧 = 1 起始 + 数据 + 校验(可选) + 停止 = 7..15 位。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 8 样例重放、
INV/位序/校验/停止位/数据宽度正反事实非恒真。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_WAVE=1 + _SELFTEST=1：经真实纯函数重放 8 条手册波形样例；
  2) D300_A_UART_WAVE=1 + _LOG=1：客户机自然写 UART1 TDR 触发 WAVE-STATE
     行，逐行按纯函数重放 0 失配，smr/escr/data/bits 取值非恒真；
  3) 默认关 + _LOG=1 + 同刺激：0 条 WAVE-STATE（默认路径零改动反事实）。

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
WAVEC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_wave.c")
WAVEH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_wave.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r84_uart_wave"
JSON_OUT = ART / "r84_uart_wave.json"

TEST_RE = re.compile(
    r"FR-UART-WAVE-TEST: (\S+) smr=0x([0-9a-fA-F]{2}) "
    r"escr=0x([0-9a-fA-F]{2}) data=0x([0-9a-fA-F]{3}) "
    r"len=(-?\d+) bits=\[([0-9 ]+)\] expect=\[([0-9 ]+)\] (PASS|FAIL)"
)
STATE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: WAVE-STATE "
    r"smr=0x([0-9a-fA-F]{2}) escr=0x([0-9a-fA-F]{2}) "
    r"data=0x([0-9a-fA-F]{2}) len=(-?\d+) "
    r"idle=(\d+) start=(\d+) stop=(\d+) inv=(\d+) msb=(\d+) "
    r"bits=\[([0-9 ]+)\]"
)

# 顺序与 d300_uart_wave.c 的 wave_selftest_vec 一致
# (tag, smr, escr, data, expect_bits, expect_len)
MANUAL_VEC = [
    ("8n1_0x55",          0x00, 0x00, 0x0055, "0 1 0 1 0 1 0 1 0 1", 10),
    ("8n1_0x55_inv",      0x00, 0x20, 0x0055, "1 0 1 0 1 0 1 0 1 0", 10),
    ("8e2_0xff",          0x10, 0x10, 0x00FF, "0 1 1 1 1 1 1 1 1 0 1 1", 12),
    ("7o1_0x55",          0x00, 0x1B, 0x0055, "0 1 0 1 0 1 0 1 1 1", 10),
    ("m2_9bit_msb_2stop", 0x54, 0x04, 0x01FF, "0 1 1 1 1 1 1 1 1 1 1 1", 12),
    ("5n1_0x1a",          0x00, 0x01, 0x001A, "0 0 1 0 1 1 1", 7),
    ("9n4_0x155",         0x10, 0x44, 0x0155,
     "0 1 0 1 0 1 0 1 0 1 1 1 1 1", 14),
    ("8o1_0x00_inv",      0x00, 0x38, 0x0000, "1 1 1 1 1 1 1 1 1 0 0", 11),
]

ESCR_ESBL, ESCR_INV, ESCR_PEN, ESCR_P, ESCR_LMASK = 0x40, 0x20, 0x10, 0x08, 0x07
SMR_MD_MASK, SMR_SBL, SMR_BDS = 0xE0, 0x10, 0x04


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


# 以下为独立 Python 规格重放（依据 FR80 MB91610 Fig.24-16/17/20/21 与
# Table 24-6/24-8 逐位推导），不调用 C 代码，用于交叉核验。
def data_bits(escr):
    return (8, 5, 6, 7, 9, 0, 0, 0)[escr & ESCR_LMASK]


def stop_bits(smr, escr):
    return 1 + (1 if smr & SMR_SBL else 0) + 2 * (1 if escr & ESCR_ESBL else 0)


def parity_en(smr, escr):
    return bool((escr & ESCR_PEN) and (smr & SMR_MD_MASK) == 0)


def parity_odd(escr):
    return bool(escr & ESCR_P)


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
        p = parity_bit(data, db, parity_odd(escr))
        bits.append(p ^ 1 if ie else p)
    bits.extend([idle] * stop_bits(smr, escr))
    return bits


def bits_str(bits):
    return " ".join(str(b) for b in bits)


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


def run_case(label, env_extra, wait_s=4.0):
    tmp = tempfile.mkdtemp(prefix=f"probe_r84_{label}_")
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
              "D300_A_UART_WAVE_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART-WAVE-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("WAVE-STATE ") >= 8:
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
    states = [STATE_RE.search(l.strip()).groups() for l in lines if STATE_RE.search(l.strip())]
    return {"lines": lines, "tests": tests, "states": states}


def static_checks():
    c = open(WAVEC, encoding="utf-8").read()
    h = open(WAVEH, encoding="utf-8").read()
    anchors_h = [
        "bool d300_uart_wave_inv(uint8_t escr);",
        "uint8_t d300_uart_wave_idle(uint8_t escr);",
        "uint8_t d300_uart_wave_start(uint8_t escr);",
        "uint8_t d300_uart_wave_data_bit(uint16_t data, int data_bits, int idx,",
        "uint8_t d300_uart_wave_parity(uint8_t smr, uint8_t escr, uint16_t data);",
        "int d300_uart_wave_len(uint8_t smr, uint8_t escr);",
        "uint8_t d300_uart_wave_bit(uint8_t smr, uint8_t escr, uint16_t data, int pos);",
        "void d300_uart_wave_render(uint8_t smr, uint8_t escr, uint16_t data,",
        "void d300_uart_wave_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_wave.h 逐位波形纯函数声明齐全", not miss_h, miss_h)
    anchors_c = [
        "bool d300_uart_wave_inv(uint8_t escr)",
        "uint8_t d300_uart_wave_idle(uint8_t escr)",
        "uint8_t d300_uart_wave_start(uint8_t escr)",
        "uint8_t d300_uart_wave_stop(uint8_t escr)",
        "bool d300_uart_wave_msb_first(uint8_t smr)",
        "uint8_t d300_uart_wave_data_bit(uint16_t data, int data_bits, int idx,",
        "uint8_t d300_uart_wave_parity(uint8_t smr, uint8_t escr, uint16_t data)",
        "int d300_uart_wave_len(uint8_t smr, uint8_t escr)",
        "uint8_t d300_uart_wave_bit(uint8_t smr, uint8_t escr, uint16_t data, int pos)",
        "void d300_uart_wave_render(uint8_t smr, uint8_t escr, uint16_t data,",
        "static const WaveVec wave_selftest_vec[]",
        "void d300_uart_wave_selftest(void)",
        "FR-UART-WAVE-TEST:",
        "Fig.24-16/24-17",
        "Fig.24-21",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_wave.c 一手 Fig.24-16/17/21 锚点与 9 纯函数齐全",
              not miss, miss)
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_wave.h"',
        'u->wave = d300_env_on("D300_A_UART_WAVE");',
        'WAVE-STATE smr=0x%02x',
        "d300_a_uart_wave_diag(u, b);",
        "d300_uart_wave_selftest();",
        'd300_env_on("D300_A_UART_WAVE_LOG")',
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 WAVE 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_wave.c",
              "'d300_uart_wave.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_WAVE", "D300_A_UART_WAVE_LOG",
                "D300_A_UART_WAVE_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    bad = []
    for tag, smr, escr, data, expect, expect_len in MANUAL_VEC:
        got = bits_str(wave_bits(smr, escr, data))
        got_len = frame_len(smr, escr)
        if got != expect or got_len != expect_len:
            bad.append((tag, got, got_len, expect, expect_len))
    rep.check("静态:独立 Python 规格重放 8 条 FR80 波形样例 0 失配",
              not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:ESCR:INV 极性翻转空闲/起始/数据与校验（非恒真）",
              wave_bits(0x00, 0x00, 0x55) == [1 - b for b in wave_bits(0x00, 0x20, 0x55)]
              and wave_bits(0x00, 0x00, 0x55)[0] == 0
              and wave_bits(0x00, 0x20, 0x55)[0] == 1)
    rep.check("静态:异步固定 LSB first，仅 mode2+BDS 为 MSB first（反事实）",
              wave_bits(0x00, 0x00, 0x01)[1:9] == [1, 0, 0, 0, 0, 0, 0, 0]
              and wave_bits(0x40, 0x00, 0x01)[1:9] == [1, 0, 0, 0, 0, 0, 0, 0]
              and wave_bits(0x44, 0x00, 0x01)[1:9] == [0, 0, 0, 0, 0, 0, 0, 1]
              and not msb_first(0x24) and not msb_first(0x04)
              and msb_first(0x44))
    rep.check("静态:偶/奇校验位随数据 1 个数与 P 变化（非恒真）",
              parity_bit(0x55, 8, False) == 0 and parity_bit(0x55, 8, True) == 1
              and parity_bit(0xFF, 8, False) == 0
              and parity_en(0x00, 0x10) and not parity_en(0x20, 0x10))
    rep.check("静态:停止位数 1+SBL+2*ESBL 覆盖 1..4、帧长 7..15（反事实）",
              stop_bits(0x00, 0x00) == 1 and stop_bits(0x10, 0x00) == 2
              and stop_bits(0x00, 0x40) == 3 and stop_bits(0x10, 0x40) == 4
              and frame_len(0x00, 0x01) == 7 and frame_len(0x10, 0x44) == 14
              and frame_len(0x00, 0x05) == 0)
    rep.check("静态:数据位宽 8/5/6/7/9 与 101/110/111 禁用（非恒真）",
              [data_bits(x) for x in range(8)] == [8, 5, 6, 7, 9, 0, 0, 0])


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_WAVE": "1",
        "D300_A_UART_WAVE_SELFTEST": "1",
        "D300_A_UART_WAVE_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_WAVE": "1",
        "D300_A_UART_WAVE_LOG": "1",
    }, wait_s=4.5)
    r_off = run_case("off", {"D300_A_UART_WAVE_LOG": "1"}, wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "smr": int(s, 16), "escr": int(e, 16),
                   "data": int(d, 16), "len": int(l), "bits": b,
                   "expect": x, "verdict": vd}
                  for t, s, e, d, l, b, x, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_WAVE 自检重放全部 8 条手册波形样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, g, x, vd) for t, s, e, d, l, g, x, vd in r_test["tests"]
           if g != x or vd != "PASS"]
    rep.check("动态:8 条 FR-UART-WAVE-TEST 经真实纯函数 0 失配", not bad, bad[:5])
    exp = [(tag, f"{smr:02x}", f"{escr:02x}", f"{data:03x}",
            str(expect_len), expect)
           for tag, smr, escr, data, expect, expect_len in MANUAL_VEC]
    got = [(t, s, e, d, l, x)
           for t, s, e, d, l, b, x, vd in r_test["tests"]]
    rep.check("动态:每条 tag/smr/escr/data/len/expect 与手册样例表一致",
              got == exp)

    states = r_on["states"]
    rep.dynamic["on"] = {
        "state_count": len(states),
        "samples": [{"base": b, "smr": int(s, 16), "escr": int(e, 16),
                     "data": int(d, 16), "len": int(l), "bits": bs}
                    for b, s, e, d, l, idle, start, stop, iv, msb, bs
                    in states[:30]],
    }
    rep.check("动态:客户机自然写 UART1 TDR 触发 WAVE-STATE 行",
              len(states) >= 1, f"state_count={len(states)}")

    bad_seq = []
    for (b, s, e, d, l, idle, start, stop, iv, msb, bs) in states:
        smr, escr, data = int(s, 16), int(e, 16), int(d, 16)
        exp_idle = 0 if inv(escr) else 1
        got_row = (l, idle, start, stop, iv, msb, bs)
        want_row = (str(frame_len(smr, escr)),
                    str(exp_idle),
                    str(1 - exp_idle),          # start 与空闲相反（space）
                    str(exp_idle),              # stop 与空闲同为 mark
                    str(1 if inv(escr) else 0),
                    str(1 if msb_first(smr) else 0),
                    bits_str(wave_bits(smr, escr, data)))
        if got_row != want_row:
            bad_seq.append((b, s, e, d, got_row, want_row))
    rep.check("动态:全部 WAVE-STATE 行按 FR80 逐位波形纯函数重放 0 失配",
              not bad_seq and len(states) >= 1, bad_seq[:3])

    smr_dist = sorted(set(int(x[1], 16) for x in states))
    escr_dist = sorted(set(int(x[2], 16) for x in states))
    data_dist = sorted(set(int(x[3], 16) for x in states))
    len_dist = sorted(set(int(x[4]) for x in states))
    bits_dist = sorted(set(x[10] for x in states))
    rep.dynamic["on"].update({
        "smr_dist": smr_dist, "escr_dist": escr_dist,
        "data_dist": data_dist, "len_dist": len_dist,
        "bits_dist_count": len(bits_dist),
    })
    rep.check("动态:客户机自然 TDR 数据多值非恒真",
              len(data_dist) >= 2, f"data_dist={data_dist[:16]}")
    rep.check("动态:客户机自然帧波形串多值非恒真",
              len(bits_dist) >= 2, f"bits_dist_count={len(bits_dist)}")
    rep.dynamic["on"]["natural_inv_msb"] = {
        "inv_values": sorted(set(int(x[8]) for x in states)),
        "msb_values": sorted(set(int(x[9]) for x in states)),
    }

    off_all = [l for l in r_off["lines"] if "WAVE-STATE " in l]
    rep.dynamic["off"] = {"wave_state_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 WAVE-STATE（默认 TDR 写路径逐字节零改动）",
              len(off_all) == 0, off_all[:3])


def main():
    for p in (QEMU, FWA):
        if not os.path.exists(p):
            print(f"缺少 QEMU/固件: {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    data = {
        "round": 84,
        "topic": "FR80 MB91610 UART bit-by-bit TX NRZ waveform / stop-bits / INV / BDS",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.5.3 Fig.24-16/17 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r84_uart_wave: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
