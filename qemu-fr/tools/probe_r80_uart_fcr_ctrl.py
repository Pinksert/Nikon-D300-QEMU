#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r80_uart_fcr_ctrl.py — Round 80:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.7 FCR1 / §24.4.8 FCR0 / §24.5 Table 24-12，落地 A-CPU UART1
FCR0/FCR1 FIFO 清零与使能控制的默认关纯函数模型
（D300_A_UART_FCR_CTRL=1，默认 FCR0 写路径逐字节零改动）。

一手规格点（按 D300 固件字节视图 +0x0e=FCR1、+0x0f=FCR0）：
  - FCR1:FSEL=0 -> RX=FIFO2 / FE2(0x02) 门控 / FCL2(0x08) 清零；
    FSEL=1 -> RX=FIFO1 / FE1(0x01) 门控 / FCL1(0x04) 清零。
  - 仅选中 FIFO 的 FEx=0 禁用 RX 并清挂起中断、FCLx=1 清 RX 缓冲；
    另一 FIFO 的 FCLx 写 1 不清当前 RX（反事实非恒真来源）。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 20 样例重放、
FSEL 选 FE/FCL 与固件自然序列 0x0c->0x0d->0x0f->0x00 反事实。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_FCR_CTRL=1 + _SELFTEST=1：经真实纯函数重放 20 条手册/固件样例；
  2) D300_A_UART_FCR_CTRL=1 + _LOG=1：客户机自然写 +0x0008f =
     0x0c/0x0d/0x0f/0x00 触发 FCR-CTRL 行，逐行按纯函数重放 0 失配，
     fe/clr/en 取值非恒真；
  3) 默认关 + _LOG=1 + 同刺激：0 条 FCR-CTRL（默认路径零改动反事实）。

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
FCRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_fcr.c")
FCRH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_fcr.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r80_uart_fcr_ctrl"
JSON_OUT = ART / "r80_uart_fcr_ctrl.json"

TEST_RE = re.compile(
    r"FR-UART-FCR-TEST: (\S+) fcr1=0x([0-9a-fA-F]{2}) "
    r"fcr0=0x([0-9a-fA-F]{2}) fifo=(\d+) "
    r"got=0x([0-9a-fA-F]{2}) expect=0x([0-9a-fA-F]{2}) (PASS|FAIL)"
)
FCR_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: FCR-CTRL fcr0=0x([0-9a-fA-F]{2}) "
    r"fcr1=0x([0-9a-fA-F]{2}) rx_fifo=(\d+) fe=(\d+) clr=(\d+) en=(\d+)"
)

# 顺序与 d300_uart_fcr.c 的 fcr_selftest_vec 一致
# (tag, op, fcr1, fcr0, fifo, expect); op: 0=rx_fifo, 1=fe_mask, 2=clr_mask,
# 3=rx_enabled, 4=rx_clear_on_write, 5=fifo_clear
MANUAL_VEC = [
    ("fsel0_rx_fifo2",     0, 0x04, 0x00, 0, 0),
    ("fsel1_rx_fifo1",     0, 0x05, 0x00, 0, 1),
    ("fsel0_fe_mask",      1, 0x04, 0x00, 0, 0x02),
    ("fsel1_fe_mask",      1, 0x05, 0x00, 0, 0x01),
    ("fsel0_clr_mask",     2, 0x04, 0x00, 0, 0x08),
    ("fsel1_clr_mask",     2, 0x05, 0x00, 0, 0x04),
    ("fw_0c_fsel0_dis",    3, 0x04, 0x0C, 0, 0),
    ("fw_0d_fsel0_dis",    3, 0x04, 0x0D, 0, 0),
    ("fw_0f_fsel0_en",     3, 0x04, 0x0F, 0, 1),
    ("fw_00_fsel0_dis",    3, 0x04, 0x00, 0, 0),
    ("fw_0f_fsel1_en",     3, 0x05, 0x0F, 0, 1),
    ("fw_0d_fsel1_en",     3, 0x05, 0x0D, 0, 1),
    ("fw_0c_clr_fsel0",    4, 0x04, 0x0C, 0, 1),
    ("fw_0f_clr_fsel0",    4, 0x04, 0x0F, 0, 1),
    ("fw_04_clr_fsel0_no", 4, 0x04, 0x04, 0, 0),
    ("fw_08_clr_fsel1_no", 4, 0x05, 0x08, 0, 0),
    ("fcl2_for_fifo0",     5, 0x00, 0x0C, 0, 1),
    ("fcl1_for_fifo1",     5, 0x00, 0x0C, 1, 1),
    ("fcl2_not_fifo1",     5, 0x00, 0x08, 1, 0),
    ("fcl1_not_fifo0",     5, 0x00, 0x04, 0, 0),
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


def rx_fifo(fcr1):
    return 1 if (fcr1 & 0x01) else 0


def rx_fe_mask(fcr1):
    return 0x01 if (fcr1 & 0x01) else 0x02


def rx_clr_mask(fcr1):
    return 0x04 if (fcr1 & 0x01) else 0x08


def rx_enabled(fcr0, fcr1):
    return (fcr0 & rx_fe_mask(fcr1)) != 0


def rx_clear_on_write(fcr0, fcr1):
    return (fcr0 & rx_clr_mask(fcr1)) != 0


def fifo_clear(fcr0, fifo):
    return (fcr0 & (0x04 if fifo else 0x08)) != 0


def pure(op, fcr1, fcr0, fifo):
    if op == 0:
        return rx_fifo(fcr1)
    if op == 1:
        return rx_fe_mask(fcr1)
    if op == 2:
        return rx_clr_mask(fcr1)
    if op == 3:
        return int(rx_enabled(fcr0, fcr1))
    if op == 4:
        return int(rx_clear_on_write(fcr0, fcr1))
    return int(fifo_clear(fcr0, fifo))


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
    tmp = tempfile.mkdtemp(prefix=f"probe_r80_{label}_")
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
    })
    for k in ("D300_A_UART_FCR_CTRL", "D300_A_UART_FCR_CTRL_LOG",
              "D300_A_UART_FCR_CTRL_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART-FCR-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("FCR-CTRL ") >= 10:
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
    fcr = [FCR_RE.search(l.strip()).groups() for l in lines if FCR_RE.search(l.strip())]
    return {"lines": lines, "tests": tests, "fcr": fcr}


def static_checks():
    c = open(FCRC, encoding="utf-8").read()
    h = open(FCRH, encoding="utf-8").read()
    anchors_h = [
        "#define D300_UART_FCR1_FSEL  0x01u",
        "#define D300_UART_FCR0_FE1   0x01u",
        "#define D300_UART_FCR0_FE2   0x02u",
        "#define D300_UART_FCR0_FCL1  0x04u",
        "#define D300_UART_FCR0_FCL2  0x08u",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_fcr.h FCR0/FCR1 位定义齐全", not miss_h, miss_h)
    anchors_c = [
        "int d300_uart_fcr_rx_fifo(uint8_t fcr1)",
        "uint8_t d300_uart_fcr_rx_fe_mask(uint8_t fcr1)",
        "uint8_t d300_uart_fcr_rx_clr_mask(uint8_t fcr1)",
        "bool d300_uart_fcr_rx_enabled(uint8_t fcr0, uint8_t fcr1)",
        "bool d300_uart_fcr_rx_clear_on_write(uint8_t fcr0, uint8_t fcr1)",
        "bool d300_uart_fcr_fifo_clear(uint8_t fcr0, int fifo)",
        "static const FcrVec fcr_selftest_vec[]",
        "void d300_uart_fcr_selftest(void)",
        "FR-UART-FCR-TEST:",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_fcr.c 一手 §24.4.7-24.4.8 锚点与 6 纯函数齐全",
              not miss, miss)
    rep.check("静态:d300_uart_fcr.h 函数声明齐全",
              all(k in h for k in ("d300_uart_fcr_rx_enabled",
                                   "d300_uart_fcr_selftest")))
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        'u->fcr_ctrl = d300_env_on("D300_A_UART_FCR_CTRL");',
        "d300_uart_fcr_rx_enabled(b, fcr1)",
        "d300_uart_fcr_rx_clear_on_write(b, fcr1)",
        "FCR-CTRL fcr0=0x%02x",
        'd300_env_on("D300_A_UART_FCR_CTRL")',
        "d300_uart_fcr_selftest();",
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 FCR0 控制接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_fcr.c",
              "'d300_uart_fcr.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_FCR_CTRL", "D300_A_UART_FCR_CTRL_LOG",
                "D300_A_UART_FCR_CTRL_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)

    bad = []
    for tag, op, fcr1, fcr0, fifo, expect in MANUAL_VEC:
        got = pure(op, fcr1, fcr0, fifo)
        if got != expect:
            bad.append((tag, got, expect))
    rep.check("静态:纯函数重放 20 条 FR80 手册/固件样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:FSEL 选 FE/FCL 非恒真（FSEL=0->FE2/FCL2，FSEL=1->FE1/FCL1）",
              rx_fe_mask(0x04) == 0x02 and rx_clr_mask(0x04) == 0x08
              and rx_fe_mask(0x05) == 0x01 and rx_clr_mask(0x05) == 0x04)
    rep.check("静态:固件自然序列 0x0c->0x0d->0x0f->0x00 解码 en=0,0,1,0 且 clr=1,1,1,0",
              [int(rx_enabled(f, 0x04)) for f in (0x0C, 0x0D, 0x0F, 0x00)] == [0, 0, 1, 0]
              and [int(rx_clear_on_write(f, 0x04))
                   for f in (0x0C, 0x0D, 0x0F, 0x00)] == [1, 1, 1, 0])
    rep.check("静态:反事实 FSEL=0 时 FCL1 写 1 不清当前 RX、FCL2 写 1 才清",
              not rx_clear_on_write(0x04, 0x04) and rx_clear_on_write(0x08, 0x04)
              and not rx_clear_on_write(0x08, 0x05) and rx_clear_on_write(0x04, 0x05))


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_FCR_CTRL": "1",
        "D300_A_UART_FCR_CTRL_SELFTEST": "1",
        "D300_A_UART_FCR_CTRL_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_FCR_CTRL": "1",
        "D300_A_UART_FCR_CTRL_LOG": "1",
    }, wait_s=4.5)
    r_off = run_case("off", {"D300_A_UART_FCR_CTRL_LOG": "1"}, wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "fcr1": int(f1, 16), "fcr0": int(f0, 16),
                   "fifo": int(fi), "got": int(g, 16),
                   "expect": int(x, 16), "verdict": vd}
                  for t, f1, f0, fi, g, x, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_FCR_CTRL 自检重放全部 20 条手册/固件样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, g, x, vd) for t, f1, f0, fi, g, x, vd in r_test["tests"]
           if int(g, 16) != int(x, 16) or vd != "PASS"]
    rep.check("动态:20 条 FR-UART-FCR-TEST 经真实纯函数 0 失配", not bad, bad[:5])
    exp = [(tag, f"{fcr1:02x}", f"{fcr0:02x}", f"{fifo}", f"{expect:02x}")
           for tag, op, fcr1, fcr0, fifo, expect in MANUAL_VEC]
    got = [(t, f1, f0, fi, x) for t, f1, f0, fi, g, x, vd in r_test["tests"]]
    rep.check("动态:每条 tag/fcr1/fcr0/fifo/expect 与手册样例表一致", got == exp)

    fcr = r_on["fcr"]
    rep.dynamic["on"] = {
        "fcr_count": len(fcr),
        "samples": [{"base": b, "fcr0": int(f0, 16), "fcr1": int(f1, 16),
                     "rx_fifo": int(rf), "fe": int(fe), "clr": int(cl),
                     "en": int(en)}
                    for b, f0, f1, rf, fe, cl, en in fcr[:40]],
    }
    rep.check("动态:客户机自然写 FCR0(+0x0f) 触发 FCR-CTRL 行",
              len(fcr) >= 10, f"fcr_count={len(fcr)}")

    bad_seq = []
    for b, f0, f1, rf, fe, cl, en in fcr:
        fcr0, fcr1 = int(f0, 16), int(f1, 16)
        exp_rf, exp_fe, exp_cl, exp_en = (rx_fifo(fcr1),
                                          int(rx_enabled(fcr0, fcr1)),
                                          int(rx_clear_on_write(fcr0, fcr1)),
                                          int(rx_enabled(fcr0, fcr1)))
        if (int(rf), int(fe), int(cl), int(en)) != (exp_rf, exp_fe, exp_cl, exp_en):
            bad_seq.append((b, f0, f1, rf, fe, cl, en,
                            exp_rf, exp_fe, exp_cl, exp_en))
    rep.check("动态:全部 FCR-CTRL 行按 FR80 纯函数重放 0 失配",
              not bad_seq and len(fcr) >= 10, bad_seq[:3])

    u1 = [x for x in fcr if x[0] == "00080"]
    rep.check("动态:UART1 自然序列命中固件 0x0c/0x0d/0x0f/0x00 多种 FCR0 值（非恒真）",
              len({x[1] for x in u1}) >= 3
              and {"0c", "0d", "0f"}.issubset({x[1] for x in u1}),
              sorted({x[1] for x in u1})[:8])
    rep.check("动态:UART1 FCR-CTRL 的 fe/en 非恒真，且自然 FCR0 写恒带 FCL 清零(clr=1)",
              len({x[4] for x in u1}) == 2 and len({x[6] for x in u1}) == 2
              and all(x[5] == "1" for x in u1),
              {"fe": sorted({x[4] for x in u1}),
               "clr": sorted({x[5] for x in u1}),
               "en": sorted({x[6] for x in u1})})
    rep.check("动态:20 条自检以 fw_04_clr_fsel0_no/fw_08_clr_fsel1_no 反事实覆盖 clr=0",
              any(t[0] in ("fw_04_clr_fsel0_no", "fw_08_clr_fsel1_no")
                  and t[6] == "PASS" for t in r_test["tests"]))

    off_all = [l for l in r_off["lines"] if "FCR-CTRL " in l]
    rep.dynamic["off"] = {"fcr_ctrl_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 FCR-CTRL（默认 FCR0 写路径逐字节零改动）",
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
        "round": 80,
        "topic": "FR80 MB91610 UART FCR0/FCR1 FIFO clear/enable control (FSEL/FEx/FCLx)",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.4.7 FCR1 / §24.4.8 FCR0 / §24.5 Table 24-12",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r80_uart_fcr_ctrl: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
