#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r82_uart_frii_idle.py — Round 82:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.7 FCR1 / §24.14.2 / §24.21.11 Table 24-47，落地 A-CPU UART1
FCR1:FRIIE 8 时钟接收空闲检测的默认关纯函数模型（D300_A_UART_FRIIE=1，
默认 FCR/FBYTE 写路径逐字节零改动）。

一手规格点：
  - FRIIE=1 且 RX FIFO 数据数未达 FBYTE_RX 设定数（rx_cnt < target）、
    接收空闲 >= 8 个波特率时钟 → SSR:RDRF=1；相等匹配 rx_cnt==target 亦置 RDRF；
    接收中断 RIE=1 && RDRF。
  - 8 时钟计数期间读 RDR → 计数清 0 重计（cnt_on_rdr）；
    接收 FIFO 禁能 → 计数清 0（cnt_on_disable）。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 29 样例重放、
FRIIE/8 时钟边界/清 0 反事实非恒真。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_FRIIE=1 + _SELFTEST=1：经真实纯函数重放 29 条手册样例；
  2) D300_A_UART_FRIIE=1 + _LOG=1：客户机自然写 FCR/FBYTE 触发 FRII-STATE
     行，逐行按纯函数重放 0 失配；
  3) 默认关 + _LOG=1 + 同刺激：0 条 FRII-STATE（默认路径零改动反事实）。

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
FRIIC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_frii.c")
FRIIH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_frii.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r82_uart_frii_idle"
JSON_OUT = ART / "r82_uart_frii_idle.json"

TEST_RE = re.compile(
    r"FR-UART-FRII-TEST: (\S+) fcr1=0x([0-9a-fA-F]{2}) "
    r"fcr0=0x([0-9a-fA-F]{2}) cnt=(-?\d+) target=(-?\d+) idle=(-?\d+) "
    r"got=(-?\d+) expect=(-?\d+) (PASS|FAIL)"
)
STATE_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: FRII-STATE (\S+) "
    r"fcr1=0x([0-9a-fA-F]{2}) fcr0=0x([0-9a-fA-F]{2}) "
    r"cnt=(-?\d+) target=(-?\d+) idle=(-?\d+) "
    r"en=(\d) frii=(\d) match=(\d) idle_rdrf=(\d) rdrf=(\d)"
)

# 顺序与 d300_uart_frii.c 的 frii_selftest_vec 一致
# (tag, op, fcr1, fcr0, cnt, target, idle, rie, expect)
# op: 0=enabled, 1=match, 2=idle_rdrf, 3=rdrf, 4=cnt_on_rdr,
#     5=cnt_on_disable, 6=rx_irq
MANUAL_VEC = [
    ("frii_dis_fcr1_04",    0, 0x04, 0x0f, 2, 8, 12, 0, 0),
    ("frii_en_fcr1_0c",     0, 0x0c, 0x0f, 2, 8, 12, 0, 1),
    ("frii_en_fcr1_08",     0, 0x08, 0x0f, 2, 8, 12, 0, 1),
    ("match_eq_4_4",        1, 0x0c, 0x0f, 4, 4,  0, 0, 1),
    ("match_lt_3_4",        1, 0x0c, 0x0f, 3, 4,  0, 0, 0),
    ("match_gt_5_4",        1, 0x0c, 0x0f, 5, 4,  0, 0, 0),
    ("match_target0_no",    1, 0x0c, 0x0f, 0, 0,  0, 0, 0),
    ("idle_7_no",           2, 0x0c, 0x0f, 2, 8,  7, 0, 0),
    ("idle_8_yes",          2, 0x0c, 0x0f, 2, 8,  8, 0, 1),
    ("idle_12_yes",         2, 0x0c, 0x0f, 2, 8, 12, 0, 1),
    ("idle_eq_target_no",   2, 0x0c, 0x0f, 8, 8, 12, 0, 0),
    ("idle_gt_target_no",   2, 0x0c, 0x0f, 9, 8, 12, 0, 0),
    ("idle_frii_dis_no",    2, 0x04, 0x0f, 2, 8, 12, 0, 0),
    ("idle_target0_no",     2, 0x0c, 0x0f, 0, 0, 12, 0, 0),
    ("rdrf_match_no_idle",  3, 0x0c, 0x0f, 4, 4,  0, 0, 1),
    ("rdrf_idle_no_match",  3, 0x0c, 0x0f, 2, 8,  8, 0, 1),
    ("rdrf_both_no",        3, 0x04, 0x0f, 2, 8, 12, 0, 0),
    ("rdr_cnt3_reset",      4, 0x0c, 0x0f, 2, 8,  3, 0, 0),
    ("rdr_cnt7_reset",      4, 0x0c, 0x0f, 2, 8,  7, 0, 0),
    ("rdr_cnt8_keep",       4, 0x0c, 0x0f, 2, 8,  8, 0, 8),
    ("rdr_frii_dis_keep",   4, 0x04, 0x0f, 2, 8,  3, 0, 3),
    ("dis_fsel0_fe2_off",   5, 0x04, 0x0d, 2, 8,  5, 0, 0),
    ("dis_fsel0_fe2_on",    5, 0x04, 0x0f, 2, 8,  5, 0, 5),
    ("dis_fsel1_fe1_off",   5, 0x05, 0x0e, 2, 8,  5, 0, 0),
    ("dis_fsel1_fe1_on",    5, 0x05, 0x0f, 2, 8,  5, 0, 5),
    ("irq_rie0_no",         6, 0x0c, 0x0f, 2, 8,  8, 0, 0),
    ("irq_rie1_idle_yes",   6, 0x0c, 0x0f, 2, 8,  8, 1, 1),
    ("irq_rie1_match_yes",  6, 0x0c, 0x0f, 4, 4,  0, 1, 1),
    ("irq_rie1_idle7_no",   6, 0x0c, 0x0f, 2, 8,  7, 1, 0),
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


def frii_enabled(fcr1):
    return (fcr1 & 0x08) != 0


def fcr_rx_enabled(fcr0, fcr1):
    fe_mask = 0x01 if (fcr1 & 0x01) else 0x02
    return (fcr0 & fe_mask) != 0


def match_rdrf(cnt, target):
    return target > 0 and cnt == target


def idle_rdrf(fcr1, cnt, target, idle):
    return frii_enabled(fcr1) and cnt >= 0 and cnt < target and idle >= 8


def rdrf(fcr1, cnt, target, idle):
    return match_rdrf(cnt, target) or idle_rdrf(fcr1, cnt, target, idle)


def cnt_on_rdr(fcr1, idle):
    return 0 if (frii_enabled(fcr1) and 0 <= idle < 8) else idle


def cnt_on_disable(fcr0, fcr1, idle):
    return idle if fcr_rx_enabled(fcr0, fcr1) else 0


def rx_irq(fcr1, cnt, target, idle, rie):
    return rie and rdrf(fcr1, cnt, target, idle)


def pure(op, fcr1, fcr0, cnt, target, idle, rie):
    if op == 0:
        return int(frii_enabled(fcr1))
    if op == 1:
        return int(match_rdrf(cnt, target))
    if op == 2:
        return int(idle_rdrf(fcr1, cnt, target, idle))
    if op == 3:
        return int(rdrf(fcr1, cnt, target, idle))
    if op == 4:
        return cnt_on_rdr(fcr1, idle)
    if op == 5:
        return cnt_on_disable(fcr0, fcr1, idle)
    return int(rx_irq(fcr1, cnt, target, idle, bool(rie)))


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
    tmp = tempfile.mkdtemp(prefix=f"probe_r82_{label}_")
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
    for k in ("D300_A_UART_FRIIE", "D300_A_UART_FRIIE_LOG",
              "D300_A_UART_FRIIE_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART-FRII-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("FRII-STATE ") >= 8:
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
    c = open(FRIIC, encoding="utf-8").read()
    h = open(FRIIH, encoding="utf-8").read()
    anchors_h = [
        "#define D300_UART_FRII_IDLE_CLKS 8",
        "bool d300_uart_frii_enabled(uint8_t fcr1);",
        "bool d300_uart_frii_rx_irq(uint8_t fcr1, int rx_cnt, int target,",
        "void d300_uart_frii_selftest(void);",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_frii.h FRIIE 位/8 时钟/函数声明齐全", not miss_h, miss_h)
    anchors_c = [
        "bool d300_uart_frii_enabled(uint8_t fcr1)",
        "bool d300_uart_frii_match_rdrf(int rx_cnt, int target)",
        "bool d300_uart_frii_idle_rdrf(uint8_t fcr1, int rx_cnt, int target,",
        "bool d300_uart_frii_rdrf(uint8_t fcr1, int rx_cnt, int target,",
        "int d300_uart_frii_cnt_on_rdr(uint8_t fcr1, int idle_clocks)",
        "int d300_uart_frii_cnt_on_disable(uint8_t fcr0, uint8_t fcr1,",
        "bool d300_uart_frii_rx_irq(uint8_t fcr1, int rx_cnt, int target,",
        "static const FriiVec frii_selftest_vec[]",
        "void d300_uart_frii_selftest(void)",
        "FR-UART-FRII-TEST:",
        "MB91610",
        "Table 24-47",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_frii.c 一手 Table 24-47 锚点与 7 纯函数齐全", not miss, miss)
    rep.check("静态:d300_uart_frii.h 函数声明齐全",
              all(k in h for k in ("d300_uart_frii_cnt_on_rdr",
                                   "d300_uart_frii_cnt_on_disable",
                                   "d300_uart_frii_selftest")))
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_frii.h"',
        'u->frii = d300_env_on("D300_A_UART_FRIIE");',
        "FRII-STATE %s fcr1=0x%02x",
        "d300_uart_frii_cnt_on_rdr(fcr1, idle)",
        "d300_uart_frii_cnt_on_disable(b, fcr1, idle)",
        "d300_uart_frii_selftest();",
        'd300_env_on("D300_A_UART_FRIIE_LOG")',
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 FRIIE 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_frii.c",
              "'d300_uart_frii.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_FRIIE", "D300_A_UART_FRIIE_LOG",
                "D300_A_UART_FRIIE_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)

    bad = []
    for tag, op, fcr1, fcr0, cnt, target, idle, rie, expect in MANUAL_VEC:
        got = pure(op, fcr1, fcr0, cnt, target, idle, rie)
        if got != expect:
            bad.append((tag, got, expect))
    rep.check("静态:纯函数重放 29 条 FR80 手册样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:8 时钟边界 idle=7 未触发 / idle=8 触发（非恒真）",
              not idle_rdrf(0x0c, 2, 8, 7) and idle_rdrf(0x0c, 2, 8, 8))
    rep.check("静态:FRIIE=0 / rx_cnt>=target 不触发空闲（反事实）",
              not idle_rdrf(0x04, 2, 8, 12)
              and not idle_rdrf(0x0c, 8, 8, 12)
              and not idle_rdrf(0x0c, 9, 8, 12))
    rep.check("静态:读 RDR 仅计数中清 0、计满 8 保持（反事实）",
              cnt_on_rdr(0x0c, 3) == 0 and cnt_on_rdr(0x0c, 8) == 8
              and cnt_on_rdr(0x04, 3) == 3)
    rep.check("静态:RX FIFO 禁能清 0、使能保持（反事实）",
              cnt_on_disable(0x0d, 0x04, 5) == 0
              and cnt_on_disable(0x0f, 0x04, 5) == 5
              and cnt_on_disable(0x0e, 0x05, 5) == 0
              and cnt_on_disable(0x0f, 0x05, 5) == 5)
    rep.check("静态:接收中断 RIE 门控与相等匹配/空闲触发（非恒真）",
              not rx_irq(0x0c, 2, 8, 8, False)
              and rx_irq(0x0c, 2, 8, 8, True)
              and rx_irq(0x0c, 4, 4, 0, True)
              and not rx_irq(0x0c, 2, 8, 7, True))


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_FRIIE": "1",
        "D300_A_UART_FRIIE_SELFTEST": "1",
        "D300_A_UART_FRIIE_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_FRIIE": "1",
        "D300_A_UART_FRIIE_LOG": "1",
    }, wait_s=4.5)
    r_off = run_case("off", {"D300_A_UART_FRIIE_LOG": "1"}, wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "fcr1": int(f1, 16), "fcr0": int(f0, 16),
                   "cnt": int(cnt), "target": int(tgt), "idle": int(idle),
                   "got": int(got), "expect": int(exp), "verdict": vd}
                  for t, f1, f0, cnt, tgt, idle, got, exp, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_FRIIE 自检重放全部 29 条手册样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, g, x, vd) for t, f1, f0, cnt, tgt, idle, g, x, vd in r_test["tests"]
           if int(g) != int(x) or vd != "PASS"]
    rep.check("动态:29 条 FR-UART-FRII-TEST 经真实纯函数 0 失配", not bad, bad[:5])
    exp = [(tag, f"{fcr1:02x}", f"{fcr0:02x}", str(cnt), str(target),
            str(idle), str(expect))
           for tag, op, fcr1, fcr0, cnt, target, idle, rie, expect in MANUAL_VEC]
    got = [(t, f1, f0, cnt, tgt, idle, x)
           for t, f1, f0, cnt, tgt, idle, g, x, vd in r_test["tests"]]
    rep.check("动态:每条 tag/fcr1/fcr0/cnt/target/idle/expect 与手册样例表一致", got == exp)

    states = r_on["states"]
    rep.dynamic["on"] = {
        "state_count": len(states),
        "samples": [{"base": b, "event": ev, "fcr1": int(f1, 16),
                     "fcr0": int(f0, 16), "cnt": int(cnt), "target": int(tgt),
                     "idle": int(idle), "en": int(en), "frii": int(frii),
                     "match": int(m), "idle_rdrf": int(ir), "rdrf": int(r)}
                    for b, ev, f1, f0, cnt, tgt, idle, en, frii, m, ir, r
                    in states[:30]],
    }
    rep.check("动态:客户机自然写 FCR/FBYTE 触发 FRII-STATE 行",
              len(states) >= 1, f"state_count={len(states)}")

    bad_seq = []
    for b, ev, f1, f0, cnt, tgt, idle, en, frii, m, ir, r in states:
        fcr1, fcr0 = int(f1, 16), int(f0, 16)
        cnt, tgt, idle = int(cnt), int(tgt), int(idle)
        exp_t = (int(fcr_rx_enabled(fcr0, fcr1)), int(frii_enabled(fcr1)),
                 int(match_rdrf(cnt, tgt)), int(idle_rdrf(fcr1, cnt, tgt, idle)),
                 int(rdrf(fcr1, cnt, tgt, idle)))
        if (int(en), int(frii), int(m), int(ir), int(r)) != exp_t:
            bad_seq.append((b, ev, f1, f0, cnt, tgt, idle,
                            en, frii, m, ir, r, exp_t))
    rep.check("动态:全部 FRII-STATE 行按 FR80 纯函数重放 0 失配",
              not bad_seq and len(states) >= 1, bad_seq[:3])

    idle_dist = sorted(set(int(x[6]) for x in states))
    rep.check("动态:客户机自然 FCR/FBYTE 写期间空闲时钟 idle 取值非恒真（多值）",
              len(idle_dist) >= 3 and 0 in idle_dist,
              f"distinct={idle_dist[:12]}")

    off_all = [l for l in r_off["lines"] if "FRII-STATE " in l]
    rep.dynamic["off"] = {"frii_state_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 FRII-STATE（默认 FCR/FBYTE 写路径逐字节零改动）",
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
        "round": 82,
        "topic": "FR80 MB91610 UART FCR1:FRIIE 8-clock reception idle detection",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.4.7 / §24.14.2 / Table 24-47",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r82_uart_frii_idle: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
