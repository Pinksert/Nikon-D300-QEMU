#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r86_uart_scr.py — Round 86:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4 Table 24-3（UART 位分配，SCR 占高字节 bit15..8）、§24.4.1 /
§24.13.1 Table 24-18（UPCL/RIE/TIE/TBIE/RXE/TXE 位名与读写语义）、
§24.4.3 Table 24-7 / §24.5 Table 24-12（中断条件），落地 A-CPU UART1
SCR(+2) 控制位解码与中断使能聚合默认关纯函数模型（D300_A_UART_SCR=1，
默认 SCR 写路径逐字节零改动、不接管既有中断仲裁）。

闭环 Round 77/78/82/83 反复遗留的「SCR:RIE/TIE/TBIE/UPCL 字节视图位偏移
沿用固件实测、未照搬手册强行接管」边界。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、独立 Python 规格
重放 16 条手册样例、UPCL/RXE/TXE/RIE/TIE/TBIE 各字段非恒真与反事实。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_SCR=1 + _SELFTEST=1：经真实纯函数重放 16 条手册样例；
  2) D300_A_UART_SCR=1 + _LOG=1：客户机自然 SCR(+2) 写产生 SCR-STATE 行，
     逐行按独立纯函数重放 0 失配，scr 多值非恒真；
  3) 默认关 + _LOG=1：同刺激下 0 条 SCR-STATE（默认路径零改动反事实）。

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
SCR_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_scr.c")
SCR_H = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_scr.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r86_uart_scr"
JSON_OUT = ART / "r86_uart_scr.json"

TEST_RE = re.compile(
    r"FR-UART-SCR-TEST: (\S+) scr=0x([0-9a-fA-F]{2}) "
    r"ssr=0x([0-9a-fA-F]{2}) flags=0x([0-9a-fA-F]{2}) "
    r"expect_flags=0x([0-9a-fA-F]{2}) irq=0x([0-9a-fA-F]{2}) "
    r"expect_irq=0x([0-9a-fA-F]{2}) (PASS|FAIL)"
)
STATE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: SCR-STATE "
    r"scr=0x([0-9a-fA-F]{2}) ssr=0x([0-9a-fA-F]{2}) "
    r"flags=0x([0-9a-fA-F]{2}) irq=0x([0-9a-fA-F]{2})"
)

# 顺序与 d300_uart_scr.c 的 scr_selftest_vec 一致
# (tag, scr, ssr, exp_flags, exp_irq)
# flags: bit0=UPCL,1=RXE,2=TXE,3=RIE,4=TIE,5=TBIE
# irq:   bit0=rx,1=tx,2=idle
MANUAL_VEC = [
    ("reset_zero",        0x00, 0x00, 0x00, 0x00),
    ("all_en_idle_ssr",   0x1F, 0x00, 0x3E, 0x00),
    ("upcl_only",         0x80, 0x00, 0x01, 0x00),
    ("upcl_en_all",       0x9F, 0x07, 0x3F, 0x07),
    ("rx_rdrf_rie",       0x12, 0x04, 0x0A, 0x01),
    ("rx_rdrf_no_rie",    0x02, 0x04, 0x02, 0x00),
    ("rx_pe_rie",         0x12, 0x20, 0x0A, 0x01),
    ("rx_fre_rie",        0x12, 0x10, 0x0A, 0x01),
    ("rx_ore_rie",        0x12, 0x08, 0x0A, 0x01),
    ("rx_rec_read0",      0x12, 0x80, 0x0A, 0x00),
    ("tx_tdre_tie",       0x09, 0x02, 0x14, 0x02),
    ("tx_tdre_no_tie",    0x01, 0x02, 0x04, 0x00),
    ("tx_tbi_tbie",       0x05, 0x01, 0x24, 0x04),
    ("tx_tbi_no_tbie",    0x01, 0x01, 0x04, 0x00),
    ("tx_rdrf_no_tx_irq", 0x09, 0x04, 0x14, 0x00),
    ("reserved_bits",     0x60, 0x00, 0x00, 0x00),
]

UPCL, RIE, TIE, TBIE, RXE, TXE = 0x80, 0x10, 0x08, 0x04, 0x02, 0x01
SSR_RDRF, SSR_ORE, SSR_FRE, SSR_PE = 0x04, 0x08, 0x10, 0x20
SSR_TDRE, SSR_TBI = 0x02, 0x01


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


# 独立 Python 规格重放（依据 FR80 MB91610 Table 24-3/24-18/24-7/§24.5 Table 24-12）
def decode_flags(scr):
    return ((0x01 if scr & UPCL else 0)
            | (0x02 if scr & RXE else 0)
            | (0x04 if scr & TXE else 0)
            | (0x08 if scr & RIE else 0)
            | (0x10 if scr & TIE else 0)
            | (0x20 if scr & TBIE else 0))


def decode_irq(scr, ssr):
    rx = bool(scr & RIE) and bool(ssr & (SSR_RDRF | SSR_PE | SSR_FRE | SSR_ORE))
    tx = bool(scr & TIE) and bool(ssr & SSR_TDRE)
    idle = bool(scr & TBIE) and bool(ssr & SSR_TBI)
    return (0x01 if rx else 0) | (0x02 if tx else 0) | (0x04 if idle else 0)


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


def run_case(label, env_extra, wait_s=3.0):
    tmp = tempfile.mkdtemp(prefix=f"probe_r86_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    log_path = os.path.join(tmp, "qemu.log")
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
    for k in ("D300_A_UART_SCR", "D300_A_UART_SCR_LOG",
              "D300_A_UART_SCR_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART-SCR-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("SCR-STATE ") >= 4:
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
    c = open(SCR_C, encoding="utf-8").read()
    h = open(SCR_H, encoding="utf-8").read()
    anchors_h = [
        "bool d300_uart_scr_upcl(uint8_t scr);",
        "bool d300_uart_scr_rxe(uint8_t scr);",
        "bool d300_uart_scr_txe(uint8_t scr);",
        "bool d300_uart_scr_rie(uint8_t scr);",
        "bool d300_uart_scr_tie(uint8_t scr);",
        "bool d300_uart_scr_tbie(uint8_t scr);",
        "bool d300_uart_scr_rx_irq(uint8_t scr, uint8_t ssr);",
        "bool d300_uart_scr_tx_irq(uint8_t scr, uint8_t ssr);",
        "bool d300_uart_scr_idle_irq(uint8_t scr, uint8_t ssr);",
        "void d300_uart_scr_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_scr.h 9 纯函数声明齐全", not miss_h, miss_h)
    anchors_c = [
        "bool d300_uart_scr_upcl(uint8_t scr)",
        "bool d300_uart_scr_rx_irq(uint8_t scr, uint8_t ssr)",
        "bool d300_uart_scr_tx_irq(uint8_t scr, uint8_t ssr)",
        "bool d300_uart_scr_idle_irq(uint8_t scr, uint8_t ssr)",
        "static const ScrVec scr_selftest_vec[]",
        "void d300_uart_scr_selftest(void)",
        "FR-UART-SCR-TEST:",
        "Table 24-3",
        "Table 24-18",
        "Table 24-12",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_scr.c 一手 Table 24-3/24-18/24-12 锚点与纯函数齐全",
              not miss, miss)
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_scr.h"',
        'u->scr = d300_env_on("D300_A_UART_SCR");',
        "SCR-STATE scr=0x%02x",
        "d300_uart_scr_selftest();",
        'd300_env_on("D300_A_UART_SCR_LOG")',
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 SCR 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_scr.c",
              "'d300_uart_scr.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_SCR", "D300_A_UART_SCR_LOG",
                "D300_A_UART_SCR_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    bad = []
    for tag, scr, ssr, ef, ei in MANUAL_VEC:
        got = (decode_flags(scr), decode_irq(scr, ssr))
        if got != (ef, ei):
            bad.append((tag, got, (ef, ei)))
    rep.check("静态:独立 Python 规格重放 16 条 FR80 SCR 控制位样例 0 失配",
              not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:UPCL/RXE/TXE/RIE/TIE/TBIE 各位独立非恒真（反事实）",
              decode_flags(0x80) == 0x01 and decode_flags(0x02) == 0x02
              and decode_flags(0x01) == 0x04 and decode_flags(0x10) == 0x08
              and decode_flags(0x08) == 0x10 and decode_flags(0x04) == 0x20
              and decode_flags(0x60) == 0x00)
    rep.check("静态:三类中断与 RIE/TIE/TBIE 及 SSR 正交（非恒真）",
              decode_irq(0x12, 0x04) == 0x01
              and decode_irq(0x02, 0x04) == 0x00
              and decode_irq(0x09, 0x02) == 0x02
              and decode_irq(0x05, 0x01) == 0x04
              and decode_irq(0x12, 0x80) == 0x00
              and decode_irq(0x09, 0x04) == 0x00)
    rep.check("静态:接收中断四标志 PE/FRE/ORE/RDRF 均非恒真",
              [decode_irq(0x10, m) for m in (0x04, 0x08, 0x10, 0x20)]
              == [1, 1, 1, 1] and decode_irq(0x10, 0x40) == 0)


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_SCR": "1",
        "D300_A_UART_SCR_SELFTEST": "1",
        "D300_A_UART_SCR_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_SCR": "1",
        "D300_A_UART_SCR_LOG": "1",
    }, wait_s=4.0)
    r_off = run_case("off", {"D300_A_UART_SCR_LOG": "1"},
                     wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "scr": int(s, 16), "ssr": int(ss, 16),
                   "flags": int(f, 16), "expect_flags": int(ef, 16),
                   "irq": int(i, 16), "expect_irq": int(ei, 16),
                   "verdict": vd}
                  for t, s, ss, f, ef, i, ei, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_SCR 自检重放全部 16 条手册样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    exp = [(tag, f"{scr:02x}", f"{ssr:02x}", f"{ef:02x}", f"{ef:02x}",
            f"{ei:02x}", f"{ei:02x}") for tag, scr, ssr, ef, ei in MANUAL_VEC]
    got = [(t, s, ss, f, ef, i, ei)
           for t, s, ss, f, ef, i, ei, vd in r_test["tests"]]
    bad = [(i, g, e) for i, (g, e) in enumerate(zip(got, exp)) if g != e]
    rep.check("动态:16 条 FR-UART-SCR-TEST 顺序/字段/期望 0 失配",
              len(bad) == 0 and len(got) == len(exp)
              and all(vd == "PASS" for _, _, _, _, _, _, _, vd in r_test["tests"]),
              bad[:5])
    rep.check("动态:自检 16/16 PASS 无 FAIL",
              len(r_test["tests"]) == len(MANUAL_VEC)
              and all(vd == "PASS" for _, _, _, _, _, _, _, vd in r_test["tests"]))

    scrs = sorted({int(g[1], 16) for g in got})
    rep.dynamic["on"] = {
        "state_count": len(r_on["states"]),
        "scr_values": sorted({int(s, 16) for _, s, _, _, _ in r_on["states"]}),
        "states": [{"base": b, "scr": int(s, 16), "ssr": int(ss, 16),
                    "flags": int(f, 16), "irq": int(i, 16)}
                   for b, s, ss, f, i in r_on["states"]],
    }
    rep.check("动态:客户机自然 SCR 写产生 SCR-STATE 行",
              len(r_on["states"]) > 0, f"got={len(r_on['states'])}")
    bad_state = [(b, s, ss, f, i, decode_flags(int(s, 16)),
                  decode_irq(int(s, 16), int(ss, 16)))
                 for b, s, ss, f, i in r_on["states"]
                 if int(f, 16) != decode_flags(int(s, 16))
                 or int(i, 16) != decode_irq(int(s, 16), int(ss, 16))]
    rep.check("动态:全部 SCR-STATE 行按独立纯函数重放 0 失配",
              len(bad_state) == 0, bad_state[:5])
    rep.check("动态:客户机自然 SCR 值多值非恒真（非射箭画靶）",
              len(rep.dynamic["on"]["scr_values"]) >= 2,
              rep.dynamic["on"]["scr_values"])
    rep.check("动态:默认关 + _LOG=1 同刺激 0 条 SCR-STATE（反事实）",
              len(r_off["states"]) == 0,
              f"got={len(r_off['states'])}")


def main():
    if not os.path.exists(QEMU) or not os.path.exists(FWA):
        print("MISSING QEMU or FWA", file=sys.stderr)
        return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 86,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {n}" + (f" :: {d}" if not ok and d else ""))
    print(f"TOTAL {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
