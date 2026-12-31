#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r83_uart_rtx.py — Round 83:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.7 Table 24-9 / §24.4.8 Table 24-23 / §24.21.10 Table 24-46，
落地 A-CPU UART1 FCR0:FSET/FLD/FLST 与 FCR1:FLSTE/FDRQ/FTIE/FSEL
发送 FIFO 指针保存/重载/重传丢失的默认关纯函数模型（D300_A_UART_RTX=1，
默认 FCR/TDR 写路径逐字节零改动）。

一手规格点：
  - FSEL=0 → TX=FIFO1、1 → TX=FIFO2（与 RX FIFO 编号相反）；
  - FSET=1 保存发送 FIFO 当前读指针（写 0 无效果）；
  - FLSTE=1 且写指针 == FSET 保存点时写 FIFO → FLST=1（重传数据丢失）；
  - FLD=1 且 FLST=0 且 TX FIFO 禁能时重载读指针 = FSET 保存点；
  - FLST 由写 1 到 FCR0:FLST 或复位对应 TX FIFO 的 FCLx 清 0；
  - 发送 FIFO 中断条件 FTIE && FDRQ。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 38 样例重放、
FSEL/FSET/FLSTE/FLST/FLD/FTIE 正反事实非恒真。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_RTX=1 + _SELFTEST=1：经真实纯函数重放 38 条手册样例；
  2) D300_A_UART_RTX=1 + _LOG=1：客户机自然写 FCR/FBYTE 触发 RTX-STATE
     行，逐行按纯函数与状态机重放 0 失配，fcr0/fcr1 取值非恒真；
  3) 默认关 + _LOG=1 + 同刺激：0 条 RTX-STATE（默认路径零改动反事实）。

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
RTXC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rtx.c")
RTXH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_rtx.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r83_uart_rtx"
JSON_OUT = ART / "r83_uart_rtx.json"

TEST_RE = re.compile(
    r"FR-UART-RTX-TEST: (\S+) fcr1=0x([0-9a-fA-F]{2}) "
    r"fcr0=0x([0-9a-fA-F]{2}) sv=(-?\d+) rp=(-?\d+) wp=(-?\d+) "
    r"srp=(-?\d+) flst=(-?\d+) got=(-?\d+) expect=(-?\d+) (PASS|FAIL)"
)
STATE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: RTX-STATE (\S+) "
    r"fcr1=0x([0-9a-fA-F]{2}) fcr0=0x([0-9a-fA-F]{2}) "
    r"tx_fifo=(\d+) fe_on=(\d+) flste=(\d+) fdrq=(\d+) tx_irq=(\d+) "
    r"fset=(\d+) fld=(\d+) flst_wr=(\d+) sv=(\d+) rp=(\d+) wp=(\d+) "
    r"srp=(\d+) clr_flst=(\d+) clr_fcl=(\d+) flst=(\d+) rp_out=(\d+)"
)

# 顺序与 d300_uart_rtx.c 的 rtx_selftest_vec 一致
# (tag, op, fcr1, fcr0, saved_valid, rp, wp, saved_rp, flst, expect)
# op: 0=tx_fifo,1=tx_fe_mask,2=tx_fe_on,3=flste,4=fdrq,5=tx_irq,
#     6=fset_save,7=flst_on_tdr,8=flst_clr,9=flst_clr_on_fcl,10=fld_reload
MANUAL_VEC = [
    ("txfifo_fsel0_fifo1",   0, 0x04, 0x0f, 0, 5, 3, 2, 0, 0),
    ("txfifo_fsel1_fifo2",   0, 0x05, 0x0f, 0, 5, 3, 2, 0, 1),
    ("txfifo_fcr1_0c",       0, 0x0c, 0x0f, 0, 5, 3, 2, 0, 0),
    ("txfifo_fcr1_0d",       0, 0x0d, 0x0f, 0, 5, 3, 2, 0, 1),
    ("txfemask_fsel0_fe1",   1, 0x04, 0x0f, 0, 5, 3, 2, 0, 0x01),
    ("txfemask_fsel1_fe2",   1, 0x05, 0x0f, 0, 5, 3, 2, 0, 0x02),
    ("txfeon_fsel0_fe1_on",  2, 0x04, 0x01, 0, 5, 3, 2, 0, 1),
    ("txfeon_fsel0_fe2_no",  2, 0x04, 0x02, 0, 5, 3, 2, 0, 0),
    ("txfeon_fsel1_fe1_no",  2, 0x05, 0x01, 0, 5, 3, 2, 0, 0),
    ("txfeon_fsel1_fe2_on",  2, 0x05, 0x02, 0, 5, 3, 2, 0, 1),
    ("flste_fcr1_04_no",     3, 0x04, 0x0f, 0, 5, 3, 2, 0, 0),
    ("flste_fcr1_14_yes",    3, 0x14, 0x0f, 0, 5, 3, 2, 0, 1),
    ("flste_fcr1_10_yes",    3, 0x10, 0x0f, 0, 5, 3, 2, 0, 1),
    ("fdrq_fcr1_00_no",      4, 0x00, 0x0f, 0, 5, 3, 2, 0, 0),
    ("fdrq_fcr1_04_yes",     4, 0x04, 0x0f, 0, 5, 3, 2, 0, 1),
    ("fdrq_fcr1_0c_yes",     4, 0x0c, 0x0f, 0, 5, 3, 2, 0, 1),
    ("txirq_ftie0_fdrq1",    5, 0x04, 0x0f, 0, 5, 3, 2, 0, 0),
    ("txirq_ftie1_fdrq1",    5, 0x06, 0x0f, 0, 5, 3, 2, 0, 1),
    ("txirq_ftie1_fdrq0",    5, 0x02, 0x0f, 0, 5, 3, 2, 0, 0),
    ("fset_wr1_save5",       6, 0x04, 0x10, 1, 5, 3, 2, 0, 5),
    ("fset_wr0_keep2",       6, 0x04, 0x00, 1, 5, 3, 2, 0, 2),
    ("fset_flst_wr1_save7",  6, 0x04, 0x50, 1, 7, 3, 2, 1, 7),
    ("flst_hit_wp3_saved3",  7, 0x14, 0x0f, 1, 5, 3, 3, 0, 1),
    ("flst_miss_wp4_saved3", 7, 0x14, 0x0f, 1, 5, 4, 3, 0, 0),
    ("flst_flste0_no",       7, 0x04, 0x0f, 1, 5, 3, 3, 0, 0),
    ("flst_nosaved_no",      7, 0x14, 0x0f, 0, 5, 3, 3, 0, 0),
    ("flstclr_wr1_clear",    8, 0x04, 0x40, 0, 5, 3, 2, 1, 0),
    ("flstclr_wr1_already0", 8, 0x04, 0x40, 0, 5, 3, 2, 0, 0),
    ("flstclr_wr0_keep",     8, 0x04, 0x00, 0, 5, 3, 2, 1, 1),
    ("flstfcl_fsel0_cl1",    9, 0x04, 0x04, 0, 5, 3, 2, 1, 0),
    ("flstfcl_fsel0_cl2_no", 9, 0x04, 0x08, 0, 5, 3, 2, 1, 1),
    ("flstfcl_fsel1_cl2",    9, 0x05, 0x08, 0, 5, 3, 2, 1, 0),
    ("flstfcl_fsel1_cl1_no", 9, 0x05, 0x04, 0, 5, 3, 2, 1, 1),
    ("fld_ok_reload2",      10, 0x04, 0x20, 1, 5, 3, 2, 0, 2),
    ("fld_flst1_no",        10, 0x04, 0x20, 1, 5, 3, 2, 1, 5),
    ("fld_fe_on_no",        10, 0x04, 0x21, 1, 5, 3, 2, 0, 5),
    ("fld_wr0_no",          10, 0x04, 0x00, 1, 5, 3, 2, 0, 5),
    ("fld_nosaved_no",      10, 0x04, 0x20, 0, 5, 3, 2, 0, 5),
]

FCR1_FSEL, FCR1_FTIE, FCR1_FDRQ, FCR1_FRIIE, FCR1_FLSTE = 0x01, 0x02, 0x04, 0x08, 0x10
FCR0_FE1, FCR0_FE2, FCR0_FCL1, FCR0_FCL2 = 0x01, 0x02, 0x04, 0x08
FCR0_FSET, FCR0_FLD, FCR0_FLST = 0x10, 0x20, 0x40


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


def tx_fifo(fcr1):
    return 1 if (fcr1 & FCR1_FSEL) else 0


def tx_fe_mask(fcr1):
    return FCR0_FE2 if tx_fifo(fcr1) else FCR0_FE1


def tx_fe_on(fcr0, fcr1):
    return (fcr0 & tx_fe_mask(fcr1)) != 0


def flste_enabled(fcr1):
    return (fcr1 & FCR1_FLSTE) != 0


def fdrq(fcr1):
    return (fcr1 & FCR1_FDRQ) != 0


def tx_irq(fcr1):
    return (fcr1 & (FCR1_FTIE | FCR1_FDRQ)) == (FCR1_FTIE | FCR1_FDRQ)


def fset_save(fcr0, saved_rp, rp):
    return rp if (fcr0 & FCR0_FSET) else saved_rp


def flst_on_tdr(fcr1, saved_valid, wp, saved_rp):
    return flste_enabled(fcr1) and saved_valid and wp == saved_rp


def flst_clr(fcr0, flst):
    return False if (fcr0 & FCR0_FLST) else flst


def flst_clr_on_fcl(fcr0, fcr1, flst):
    clr_mask = FCR0_FCL2 if tx_fifo(fcr1) else FCR0_FCL1
    return False if (fcr0 & clr_mask) else flst


def fld_reload(fcr0, flst, fe_on, saved_valid, saved_rp, rp):
    return saved_rp if ((fcr0 & FCR0_FLD) and not flst
                        and not fe_on and saved_valid) else rp


def pure(op, fcr1, fcr0, sv, rp, wp, srp, flst):
    if op == 0:
        return tx_fifo(fcr1)
    if op == 1:
        return tx_fe_mask(fcr1)
    if op == 2:
        return int(tx_fe_on(fcr0, fcr1))
    if op == 3:
        return int(flste_enabled(fcr1))
    if op == 4:
        return int(fdrq(fcr1))
    if op == 5:
        return int(tx_irq(fcr1))
    if op == 6:
        return fset_save(fcr0, srp, rp)
    if op == 7:
        return int(flst_on_tdr(fcr1, bool(sv), wp, srp))
    if op == 8:
        return int(flst_clr(fcr0, bool(flst)))
    if op == 9:
        return int(flst_clr_on_fcl(fcr0, fcr1, bool(flst)))
    return fld_reload(fcr0, bool(flst), tx_fe_on(fcr0, fcr1),
                      bool(sv), srp, rp)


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
    tmp = tempfile.mkdtemp(prefix=f"probe_r83_{label}_")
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
    })
    for k in ("D300_A_UART_RTX", "D300_A_UART_RTX_LOG",
              "D300_A_UART_RTX_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART-RTX-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("RTX-STATE ") >= 8:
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
    c = open(RTXC, encoding="utf-8").read()
    h = open(RTXH, encoding="utf-8").read()
    anchors_h = [
        "#include \"d300_uart_fcr.h\"",
        "int     d300_uart_rtx_tx_fifo(uint8_t fcr1);",
        "bool    d300_uart_rtx_flst_on_tdr(uint8_t fcr1, bool saved_valid,",
        "int     d300_uart_rtx_fld_reload(uint8_t fcr0, bool flst, bool tx_fe_on,",
        "void    d300_uart_rtx_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_rtx.h FSET/FLD/FLST 函数声明齐全", not miss_h, miss_h)
    anchors_c = [
        "int d300_uart_rtx_tx_fifo(uint8_t fcr1)",
        "uint8_t d300_uart_rtx_tx_fe_mask(uint8_t fcr1)",
        "bool d300_uart_rtx_tx_fe_on(uint8_t fcr0, uint8_t fcr1)",
        "bool d300_uart_rtx_flste_enabled(uint8_t fcr1)",
        "bool d300_uart_rtx_fdrq(uint8_t fcr1)",
        "bool d300_uart_rtx_tx_irq(uint8_t fcr1)",
        "int d300_uart_rtx_fset_save(uint8_t fcr0, int saved_rp, int rp)",
        "bool d300_uart_rtx_flst_on_tdr(uint8_t fcr1, bool saved_valid,",
        "bool d300_uart_rtx_flst_clr(uint8_t fcr0, bool flst)",
        "bool d300_uart_rtx_flst_clr_on_fcl(uint8_t fcr0, uint8_t fcr1, bool flst)",
        "int d300_uart_rtx_fld_reload(uint8_t fcr0, bool flst, bool tx_fe_on,",
        "static const RtxVec rtx_selftest_vec[]",
        "void d300_uart_rtx_selftest(void)",
        "FR-UART-RTX-TEST:",
        "Table 24-9",
        "Table 24-46",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_rtx.c 一手 Table 24-9/24-46 锚点与 11 纯函数齐全",
              not miss, miss)
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_rtx.h"',
        'u->rtx = d300_env_on("D300_A_UART_RTX");',
        "RTX-STATE %s fcr1=0x%02x",
        "d300_a_uart_rtx_on_fcr0(u, b)",
        "d300_uart_rtx_flst_on_tdr(fcr1, u->rtx_saved_valid != 0,",
        "d300_uart_rtx_selftest();",
        'd300_env_on("D300_A_UART_RTX_LOG")',
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 RTX 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_rtx.c",
              "'d300_uart_rtx.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_RTX", "D300_A_UART_RTX_LOG",
                "D300_A_UART_RTX_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)

    bad = []
    for (tag, op, fcr1, fcr0, sv, rp, wp, srp, flst, expect) in MANUAL_VEC:
        got = pure(op, fcr1, fcr0, sv, rp, wp, srp, flst)
        if got != expect:
            bad.append((tag, got, expect))
    rep.check("静态:纯函数重放 38 条 FR80 手册样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:FSEL 选 TX FIFO 与 RX 相反（非恒真）",
              tx_fifo(0x04) == 0 and tx_fifo(0x05) == 1
              and tx_fe_mask(0x04) == FCR0_FE1 and tx_fe_mask(0x05) == FCR0_FE2)
    rep.check("静态:FSET=1 才保存读指针、写 0 保持（反事实）",
              fset_save(0x10, 2, 5) == 5 and fset_save(0x00, 2, 5) == 2)
    rep.check("静态:FLST 置位需 FLSTE=1 && saved_valid && wp==srp（反事实）",
              flst_on_tdr(0x14, True, 3, 3)
              and not flst_on_tdr(0x14, True, 4, 3)
              and not flst_on_tdr(0x04, True, 3, 3)
              and not flst_on_tdr(0x14, False, 3, 3))
    rep.check("静态:FLST 复位仅对应 TX FIFO 的 FCLx / 写 1 FLST（反事实）",
              not flst_clr_on_fcl(0x04, 0x04, True)
              and flst_clr_on_fcl(0x08, 0x04, True)
              and not flst_clr_on_fcl(0x08, 0x05, True)
              and flst_clr_on_fcl(0x04, 0x05, True)
              and not flst_clr(0x40, True) and flst_clr(0x00, True))
    rep.check("静态:FLD 重载需 FLD=1 && !FLST && TX FIFO 禁能 && 已保存（反事实）",
              fld_reload(0x20, False, False, True, 2, 5) == 2
              and fld_reload(0x20, True, False, True, 2, 5) == 5
              and fld_reload(0x20, False, True, True, 2, 5) == 5
              and fld_reload(0x00, False, False, True, 2, 5) == 5
              and fld_reload(0x20, False, False, False, 2, 5) == 5)
    rep.check("静态:发送 FIFO 中断 FTIE && FDRQ 非恒真",
              not tx_irq(0x04) and tx_irq(0x06) and not tx_irq(0x02))


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_RTX": "1",
        "D300_A_UART_RTX_SELFTEST": "1",
        "D300_A_UART_RTX_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_RTX": "1",
        "D300_A_UART_RTX_LOG": "1",
    }, wait_s=4.5)
    r_off = run_case("off", {"D300_A_UART_RTX_LOG": "1"}, wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "fcr1": int(f1, 16), "fcr0": int(f0, 16),
                   "sv": int(sv), "rp": int(rp), "wp": int(wp),
                   "srp": int(srp), "flst": int(flst),
                   "got": int(got), "expect": int(exp), "verdict": vd}
                  for t, f1, f0, sv, rp, wp, srp, flst, got, exp, vd
                  in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_RTX 自检重放全部 38 条手册样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, g, x, vd) for t, f1, f0, sv, rp, wp, srp, flst, g, x, vd
           in r_test["tests"] if int(g) != int(x) or vd != "PASS"]
    rep.check("动态:38 条 FR-UART-RTX-TEST 经真实纯函数 0 失配", not bad, bad[:5])
    exp = [(tag, f"{fcr1:02x}", f"{fcr0:02x}", str(sv), str(rp), str(wp),
            str(srp), str(flst), str(expect))
           for tag, op, fcr1, fcr0, sv, rp, wp, srp, flst, expect in MANUAL_VEC]
    got = [(t, f1, f0, sv, rp, wp, srp, flst, x)
           for t, f1, f0, sv, rp, wp, srp, flst, g, x, vd in r_test["tests"]]
    rep.check("动态:每条 tag/fcr1/fcr0/sv/rp/wp/srp/flst/expect 与手册样例表一致",
              got == exp)

    states = r_on["states"]
    rep.dynamic["on"] = {
        "state_count": len(states),
        "events": sorted(set(x[1] for x in states)),
        "samples": [{"base": b, "event": ev, "fcr1": int(f1, 16),
                     "fcr0": int(f0, 16), "tx_fifo": int(tf), "fe_on": int(fe),
                     "flste": int(flste), "fdrq": int(fdrq), "tx_irq": int(ti),
                     "flst": int(flst), "rp_out": int(rpo)}
                    for b, ev, f1, f0, tf, fe, flste, fdrq, ti, fs, fd, fw,
                    sv, rp, wp, srp, cflst, cfcl, flst, rpo in states[:30]],
    }
    rep.check("动态:客户机自然写 FCR/FBYTE 触发 RTX-STATE 行",
              len(states) >= 1, f"state_count={len(states)}")

    # 逐行按纯函数 + RTX 状态机确定性重放（诊断行在事件处理后输出快照）
    rp, wp, saved_rp, saved_valid, flst = 0, 0, 0, False, False
    bad_seq = []
    for (b, ev, f1, f0, tf, fe, flste, fdrq_s, ti, fs, fd, fw,
         sv, rp_s, wp_s, srp_s, cflst, cfcl, flst_s, rpo_s) in states:
        fcr1, fcr0 = int(f1, 16), int(f0, 16)
        # 按事件处理状态（诊断行输出的是处理后快照）
        if ev == "fcr0":
            if fcr0 & FCR0_FSET:
                saved_rp, saved_valid = rp, True
            flst = flst_clr(fcr0, flst)
            flst = flst_clr_on_fcl(fcr0, fcr1, flst)
            rp = fld_reload(fcr0, flst, tx_fe_on(fcr0, fcr1),
                            saved_valid, saved_rp, rp)
        elif ev == "tdr":
            if flst_on_tdr(fcr1, saved_valid, wp, saved_rp):
                flst = True
            wp = (wp + 1) & 0x3f
        elif ev == "shift":
            rp = (rp + 1) & 0x3f
        exp_now = (
            tx_fifo(fcr1), int(tx_fe_on(fcr0, fcr1)), int(flste_enabled(fcr1)),
            int(fdrq(fcr1)), int(tx_irq(fcr1)), int((fcr0 & FCR0_FSET) != 0),
            int((fcr0 & FCR0_FLD) != 0), int((fcr0 & FCR0_FLST) != 0),
            int(saved_valid), rp, wp, saved_rp,
            int(flst_clr(fcr0, flst)),
            int(flst_clr_on_fcl(fcr0, fcr1, flst)),
            int(flst), rp,
        )
        got_now = (int(tf), int(fe), int(flste), int(fdrq_s), int(ti),
                   int(fs), int(fd), int(fw), int(sv), int(rp_s),
                   int(wp_s), int(srp_s), int(cflst), int(cfcl),
                   int(flst_s), int(rpo_s))
        if got_now != exp_now:
            bad_seq.append((b, ev, f1, f0, got_now, exp_now))
    rep.check("动态:全部 RTX-STATE 行按 FR80 纯函数 + 状态机重放 0 失配",
              not bad_seq and len(states) >= 1, bad_seq[:3])

    fcr0_dist = sorted(set(int(x[3], 16) for x in states))
    events_dist = sorted(set(x[1] for x in states))
    rep.check("动态:客户机自然 FCR0 取值非恒真（多值）",
              len(fcr0_dist) >= 2, f"fcr0_dist={fcr0_dist[:12]}")
    fe_dist = sorted(set(int(x[5]) for x in states))
    flst_wr_dist = sorted(set(int(x[11]) for x in states))
    rep.dynamic["on"]["fcr0_dist"] = fcr0_dist
    rep.dynamic["on"]["events_dist"] = events_dist
    rep.dynamic["on"]["fe_on_dist"] = fe_dist
    rep.dynamic["on"]["flst_wr_dist"] = flst_wr_dist
    rep.check("动态:RTX-STATE 覆盖 fcr/fcr0/tdr 多类事件且 fe_on 非恒真",
              "fcr0" in events_dist and "fcr" in events_dist
              and "tdr" in events_dist and len(fe_dist) >= 2,
              f"events={events_dist} fe_on={fe_dist}")
    rep.check("动态:自然启动 FCR0:FLST/FSET/FLD 写位恒 0（边界如实记录，由 38 条自检覆盖）",
              flst_wr_dist == [0]
              and sorted(set(int(x[9]) for x in states)) == [0]
              and sorted(set(int(x[10]) for x in states)) == [0],
              f"flst_wr={flst_wr_dist}")

    off_all = [l for l in r_off["lines"] if "RTX-STATE " in l]
    rep.dynamic["off"] = {"rtx_state_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 RTX-STATE（默认 FCR/TDR 写路径逐字节零改动）",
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
        "round": 83,
        "topic": "FR80 MB91610 UART FCR0:FSET/FLD/FLST transmit FIFO retransmission control",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.4.7 Table 24-9 / §24.4.8 Table 24-23 / §24.21.10 Table 24-46",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r83_uart_rtx: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
