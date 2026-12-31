#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r85_uart_rxwave.py — Round 85:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.5.1 Fig.24-13（串行接收时序与误码时 RDR 无效）、§24.4.3 Table 24-7
（SSR: PE/FRE/ORE/RDRF/REC）、§24.4.2 Table 24-6（SMR:MD/BDS 位序）、
§24.4.4 Table 24-8（ESCR:INV/L/PEN/P/ESBL）、§24.6 Fig.24-21（NRZ/inverted
NRZ）、§24.5 Table 24-12（接收中断条件），落地 A-CPU UART1 逐位接收 NRZ
波形采样与 PE/FRE 误码检测引擎默认关纯函数模型（D300_A_UART_RXWAVE=1，
默认 RX 路径逐字节零改动）。

闭环 Round 77 §4 遗留：「未做 PE（校验错，仅 mode 0 且 ESCR:PEN=1）与
FRE（停止位为 L）的逐位波形级误码注入」，与 Round 84 逐位 TX NRZ 波形
引擎互补构成收发两端逐位逻辑电平规格。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、独立 Python 规格
重放 14 条手册样例、INV/位序/校验/停止位/ORE/REC 正反事实非恒真。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_RXWAVE=1 + _SELFTEST=1：经真实纯函数重放 14 条手册样例；
  2) D300_A_UART_RXWAVE=1 + _LOG=1：经 UART1 AF_UNIX 字节注入触发
     RXWAVE-STATE 行，逐行按独立逐位采样纯函数重放 0 失配，data 多值非恒真；
  3) 默认关 + _LOG=1 + 同刺激：0 条 RXWAVE-STATE（默认路径零改动反事实）。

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
RXWAVEC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rxwave.c")
RXWAVEH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rxwave.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r85_uart_rxwave"
JSON_OUT = ART / "r85_uart_rxwave.json"

INJECT = bytes([0x55, 0xAA, 0x00, 0xFF, 0x01, 0x03, 0x05, 0x81, 0x7E])

TEST_RE = re.compile(
    r"FR-UART-RXWAVE-TEST: (\S+) smr=0x([0-9a-fA-F]{2}) "
    r"escr=0x([0-9a-fA-F]{2}) ssr_in=0x([0-9a-fA-F]{2}) "
    r"rdrf_was=(\d+) nbits=(\d+) "
    r"err=0x([0-9a-fA-F]{2}) expect_err=0x([0-9a-fA-F]{2}) "
    r"data=0x([0-9a-fA-F]{3}) expect_data=0x([0-9a-fA-F]{3}) "
    r"ssr=0x([0-9a-fA-F]{2}) expect_ssr=0x([0-9a-fA-F]{2}) (PASS|FAIL)"
)
STATE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RXWAVE-STATE "
    r"smr=0x([0-9a-fA-F]{2}) escr=0x([0-9a-fA-F]{2}) "
    r"data=0x([0-9a-fA-F]{2}) ssr_in=0x([0-9a-fA-F]{2}) "
    r"len=(-?\d+) start_ok=(\d+) parity_ok=(\d+) stop_ok=(\d+) "
    r"err=0x([0-9a-fA-F]{2}) decoded=0x([0-9a-fA-F]{3}) "
    r"ssr=0x([0-9a-fA-F]{2})"
)

# 顺序与 d300_uart_rxwave.c 的 rxwave_selftest_vec 一致
# (tag, smr, escr, ssr_in, rdrf_was, bits, expect_err, expect_data, expect_ssr)
MANUAL_VEC = [
    ("8n1_0x55_ok",          0x00, 0x00, 0x00, 0,
     [0, 1, 0, 1, 0, 1, 0, 1, 0, 1], 0x00, 0x055, 0x04),
    ("8n1_0x55_stop_low",    0x00, 0x00, 0x00, 0,
     [0, 1, 0, 1, 0, 1, 0, 1, 0, 0], 0x10, 0x055, 0x14),
    ("8n1_0x55_start_high",  0x00, 0x00, 0x00, 0,
     [1, 1, 0, 1, 0, 1, 0, 1, 0, 1], 0x10, 0x055, 0x14),
    ("8e2_0xff_ok",          0x10, 0x10, 0x00, 0,
     [0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1], 0x00, 0x0FF, 0x04),
    ("8e2_0xff_parity_flip", 0x10, 0x10, 0x00, 0,
     [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], 0x20, 0x0FF, 0x24),
    ("8e2_0xff_both_err",    0x10, 0x10, 0x00, 0,
     [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0], 0x30, 0x0FF, 0x34),
    ("8n1_0x55_inv_ok",      0x00, 0x20, 0x00, 0,
     [1, 0, 1, 0, 1, 0, 1, 0, 1, 0], 0x00, 0x055, 0x04),
    ("8n1_0x55_inv_stop_err", 0x00, 0x20, 0x00, 0,
     [1, 0, 1, 0, 1, 0, 1, 0, 1, 1], 0x10, 0x055, 0x14),
    ("m2_9bit_msb_ok",       0x54, 0x04, 0x00, 0,
     [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], 0x00, 0x1FF, 0x04),
    ("m2_9bit_msb_stop_err", 0x54, 0x04, 0x00, 0,
     [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0], 0x10, 0x1FF, 0x14),
    ("8o1_0x00_inv_ok",      0x00, 0x38, 0x00, 0,
     [1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0], 0x00, 0x000, 0x04),
    ("8o1_0x00_inv_par_err", 0x00, 0x38, 0x00, 0,
     [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0], 0x20, 0x000, 0x24),
    ("8n1_0x55_ore_compose", 0x00, 0x00, 0x04, 1,
     [0, 1, 0, 1, 0, 1, 0, 1, 0, 1], 0x00, 0x055, 0x0C),
    ("8n1_0x55_rec_read0",   0x00, 0x00, 0x80, 0,
     [0, 1, 0, 1, 0, 1, 0, 1, 0, 0], 0x10, 0x055, 0x14),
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


# 以下为独立 Python 规格重放（依据 FR80 MB91610 Fig.24-13/20/21 与
# Table 24-6/24-7/24-8/24-12 逐位推导），不调用 C 代码，用于交叉核验。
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


def deinv(bit, escr):
    return (bit == 0) if inv(escr) else (bit != 0)


def start_ok(escr, bits):
    return not deinv(bits[0], escr)


def decode(smr, escr, bits):
    db = data_bits(escr)
    msb = msb_first(smr)
    val = 0
    for idx in range(db):
        shift = (db - 1 - idx) if msb else idx
        val |= (1 if deinv(bits[1 + idx], escr) else 0) << shift
    return val


def stop_ok(smr, escr, bits):
    db = data_bits(escr)
    length = frame_len(smr, escr)
    stop0 = db + 1 + (1 if parity_en(smr, escr) else 0)
    return all(deinv(bits[p], escr) for p in range(stop0, length))


def parity_ok(smr, escr, bits):
    if not parity_en(smr, escr):
        return True
    db = data_bits(escr)
    expect = parity_bit(decode(smr, escr, bits), db, parity_odd(escr))
    got = 1 if deinv(bits[db + 1], escr) else 0
    return got == expect


def errors(smr, escr, bits):
    err = 0
    if not start_ok(escr, bits) or not stop_ok(smr, escr, bits):
        err |= 0x10
    if not parity_ok(smr, escr, bits):
        err |= 0x20
    return err


def ssr_on_frame(ssr_in, smr, escr, bits, rdrf_was):
    cur = (ssr_in | 0x04) & ~0x80
    if rdrf_was:
        cur |= 0x08
    return cur | errors(smr, escr, bits)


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


def start_uart_server(path):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(4.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            t0 = time.time()
            injected = False
            end = t0 + 4.0
            while time.time() < end:
                if not injected and (time.time() - t0) >= 0.6:
                    conn.sendall(INJECT)
                    injected = True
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
    tmp = tempfile.mkdtemp(prefix=f"probe_r85_{label}_")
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
    for k in ("D300_A_UART_RXWAVE", "D300_A_UART_RXWAVE_LOG",
              "D300_A_UART_RXWAVE_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART-RXWAVE-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("RXWAVE-STATE ") >= len(INJECT):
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
    c = open(RXWAVEC, encoding="utf-8").read()
    h = open(RXWAVEH, encoding="utf-8").read()
    anchors_h = [
        "bool d300_uart_rxwave_deinv(uint8_t bit, uint8_t escr);",
        "bool d300_uart_rxwave_start_ok(uint8_t escr, const uint8_t *bits);",
        "bool d300_uart_rxwave_stop_ok(uint8_t smr, uint8_t escr, const uint8_t *bits);",
        "bool d300_uart_rxwave_parity_ok(uint8_t smr, uint8_t escr, const uint8_t *bits);",
        "uint16_t d300_uart_rxwave_decode(uint8_t smr, uint8_t escr, const uint8_t *bits);",
        "uint8_t d300_uart_rxwave_errors(uint8_t smr, uint8_t escr, const uint8_t *bits);",
        "uint8_t d300_uart_rxwave_ssr_on_frame(uint8_t ssr, uint8_t smr, uint8_t escr,",
        "void d300_uart_rxwave_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_rxwave.h 逐位采样纯函数声明齐全", not miss_h, miss_h)
    anchors_c = [
        "bool d300_uart_rxwave_deinv(uint8_t bit, uint8_t escr)",
        "bool d300_uart_rxwave_start_ok(uint8_t escr, const uint8_t *bits)",
        "bool d300_uart_rxwave_stop_ok(uint8_t smr, uint8_t escr, const uint8_t *bits)",
        "bool d300_uart_rxwave_parity_ok(uint8_t smr, uint8_t escr, const uint8_t *bits)",
        "uint16_t d300_uart_rxwave_decode(uint8_t smr, uint8_t escr,",
        "uint8_t d300_uart_rxwave_errors(uint8_t smr, uint8_t escr, const uint8_t *bits)",
        "uint8_t d300_uart_rxwave_ssr_on_frame(uint8_t ssr, uint8_t smr, uint8_t escr,",
        "static const RxWaveVec rxwave_selftest_vec[]",
        "void d300_uart_rxwave_selftest(void)",
        "FR-UART-RXWAVE-TEST:",
        "Fig.24-13",
        "Table 24-7",
        "Fig.24-21",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_rxwave.c 一手 Fig.24-13/Table 24-7 锚点与 7 纯函数齐全",
              not miss, miss)
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_rxwave.h"',
        'u->rxwave = d300_env_on("D300_A_UART_RXWAVE");',
        "RXWAVE-STATE smr=0x%02x",
        "d300_a_uart_rxwave_diag(u, b);",
        "d300_uart_rxwave_selftest();",
        'd300_env_on("D300_A_UART_RXWAVE_LOG")',
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 RXWAVE 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_rxwave.c",
              "'d300_uart_rxwave.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_RXWAVE", "D300_A_UART_RXWAVE_LOG",
                "D300_A_UART_RXWAVE_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    bad = []
    for tag, smr, escr, ssr_in, was, bits, ee, ed, es in MANUAL_VEC:
        got = (errors(smr, escr, bits), decode(smr, escr, bits),
               ssr_on_frame(ssr_in, smr, escr, bits, bool(was)))
        if got != (ee, ed, es) or len(bits) != frame_len(smr, escr):
            bad.append((tag, got, (ee, ed, es)))
    rep.check("静态:独立 Python 规格重放 14 条 FR80 接收误码样例 0 失配",
              not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:FRE 起始/停止位错与 PE 校验错正交（非恒真）",
              errors(0x00, 0x00, MANUAL_VEC[1][5]) == 0x10
              and errors(0x10, 0x10, MANUAL_VEC[4][5]) == 0x20
              and errors(0x10, 0x10, MANUAL_VEC[5][5]) == 0x30
              and errors(0x00, 0x00, MANUAL_VEC[0][5]) == 0x00)
    rep.check("静态:ESCR:INV 去反相后正确解码与判错（反事实）",
              decode(0x00, 0x20, MANUAL_VEC[6][5]) == 0x55
              and errors(0x00, 0x20, MANUAL_VEC[6][5]) == 0x00
              and errors(0x00, 0x20, MANUAL_VEC[7][5]) == 0x10)
    rep.check("静态:仅 mode0 且 PEN=1 校验收紧，INV 不改变位序（反事实）",
              parity_en(0x00, 0x10) and not parity_en(0x20, 0x10)
              and not parity_en(0x54, 0x04)
              and decode(0x54, 0x04, MANUAL_VEC[8][5]) == 0x1FF)
    rep.check("静态:ORE 组合与 REC 读恒 0 语义（非恒真）",
              ssr_on_frame(0x04, 0x00, 0x00, MANUAL_VEC[0][5], True) == 0x0C
              and ssr_on_frame(0x80, 0x00, 0x00, MANUAL_VEC[1][5], False) == 0x14)


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_RXWAVE": "1",
        "D300_A_UART_RXWAVE_SELFTEST": "1",
        "D300_A_UART_RXWAVE_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_RXWAVE": "1",
        "D300_A_UART_RXWAVE_LOG": "1",
    }, wait_s=4.5, inject=True)
    r_off = run_case("off", {"D300_A_UART_RXWAVE_LOG": "1"},
                     wait_s=3.0, inject=True)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "smr": int(s, 16), "escr": int(e, 16),
                   "ssr_in": int(si, 16), "rdrf_was": int(w),
                   "nbits": int(nb), "err": int(er, 16),
                   "expect_err": int(eer, 16), "data": int(d, 16),
                   "expect_data": int(ed, 16), "ssr": int(ss, 16),
                   "expect_ssr": int(ess, 16), "verdict": vd}
                  for t, s, e, si, w, nb, er, eer, d, ed, ss, ess, vd
                  in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_RXWAVE 自检重放全部 14 条手册样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    nbits_by_tag = {x[0]: len(x[5]) for x in MANUAL_VEC}
    bad = [(t, er, eer, d, ed, ss, ess, vd)
           for t, s, e, si, w, nb, er, eer, d, ed, ss, ess, vd in r_test["tests"]
           if t not in nbits_by_tag or er != eer or d != ed or ss != ess
           or vd != "PASS" or int(nb) != nbits_by_tag.get(t)]
    rep.check("动态:14 条 FR-UART-RXWAVE-TEST 经真实纯函数 0 失配", not bad, bad[:5])
    exp = [(tag, f"{smr:02x}", f"{escr:02x}", f"{ssr_in:02x}", str(was),
            str(len(bits)), f"{ee:02x}", f"{ee:02x}", f"{ed:03x}",
            f"{ed:03x}", f"{es:02x}", f"{es:02x}")
           for tag, smr, escr, ssr_in, was, bits, ee, ed, es in MANUAL_VEC]
    got = [(t, s, e, si, w, nb, er, eer, d, ed, ss, ess)
           for t, s, e, si, w, nb, er, eer, d, ed, ss, ess, vd in r_test["tests"]]
    rep.check("动态:每条 tag/参数/期望值与手册样例表一致", got == exp)

    states = r_on["states"]
    rep.dynamic["on"] = {
        "state_count": len(states),
        "samples": [{"base": b, "smr": int(s, 16), "escr": int(e, 16),
                     "data": int(d, 16), "ssr_in": int(si, 16),
                     "len": int(l), "start_ok": int(so), "parity_ok": int(po),
                     "stop_ok": int(sto), "err": int(er, 16),
                     "decoded": int(dec, 16), "ssr": int(ss, 16)}
                    for b, s, e, d, si, l, so, po, sto, er, dec, ss
                    in states[:30]],
    }
    rep.check("动态:UART1 socket 注入触发 RXWAVE-STATE 行",
              len(states) >= 1, f"state_count={len(states)}")

    bad_seq = []
    for (b, s, e, d, si, l, so, po, sto, er, dec, ss) in states:
        smr, escr, data, ssr_in = int(s, 16), int(e, 16), int(d, 16), int(si, 16)
        bits = wave_bits(smr, escr, data)
        got_row = (l, so, po, sto, er, dec, ss)
        want_row = (str(frame_len(smr, escr)),
                    str(1 if start_ok(escr, bits) else 0),
                    str(1 if parity_ok(smr, escr, bits) else 0),
                    str(1 if stop_ok(smr, escr, bits) else 0),
                    f"{errors(smr, escr, bits):02x}",
                    f"{decode(smr, escr, bits):03x}",
                    f"{ssr_on_frame(ssr_in, smr, escr, bits, bool(ssr_in & 0x04)):02x}")
        if got_row != want_row:
            bad_seq.append((b, s, e, d, si, got_row, want_row))
    rep.check("动态:全部 RXWAVE-STATE 行按 FR80 逐位采样纯函数重放 0 失配",
              not bad_seq and len(states) >= 1, bad_seq[:3])

    data_dist = sorted(set(int(x[3], 16) for x in states))
    ssr_in_dist = sorted(set(int(x[4], 16) for x in states))
    rep.dynamic["on"].update({
        "data_dist": data_dist, "ssr_in_dist": ssr_in_dist,
    })
    rep.check("动态:注入字节数据多值非恒真",
              len(data_dist) >= 3, f"data_dist={data_dist}")
    rep.check("动态:全部注入字节经自洽波形解码无 PE/FRE 误报",
              all(int(x[9], 16) == 0 and int(x[6]) == 1
                  and int(x[7]) == 1 and int(x[8]) == 1 for x in states)
              and len(states) >= 1)

    off_all = [l for l in r_off["lines"] if "RXWAVE-STATE " in l]
    rep.dynamic["off"] = {"rxwave_state_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 RXWAVE-STATE（默认 RX 路径逐字节零改动）",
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
        "round": 85,
        "topic": "FR80 MB91610 UART bit-by-bit RX NRZ sampling / PE / FRE error detection",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.5.1 Fig.24-13 / §24.4.3 Table 24-7 / §24.4.4 Table 24-8 / §24.6 Fig.24-21 / §24.5 Table 24-12",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r85_uart_rxwave: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
