#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r79_uart_frame_fmt.py — Round 79:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.2 Table 24-6（SMR）/ §24.4.4 Table 24-8（ESCR）/ §24.6
Fig.24-20·21 与 AN99218 §2.2，落地 A-CPU UART ESCR/SMR 帧格式解码的
默认关纯函数模型（D300_A_UART_FRAME_FMT=1，默认 10 位帧逐字节零改动）。

一手规格点：
  - ESCR:L2L1L0 = 000/001/010/011/100 → 8/5/6/7/9 数据位；101/110/111 禁用。
  - 停止位数 = 1 + SMR:SBL + 2*ESCR:ESBL（1..4 位）。
  - ESCR:PEN 仅 mode 0（SMR:MD=000）有效；P=0 偶校验 / 1 奇校验。
  - 一帧 = 1 起始 + 数据位 + 校验位(可选) + 停止位（7..15 位）。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 20 样例重放、
数据位宽/停止位/校验/帧位数四组非恒真反事实。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_FRAME_FMT=1 + _SELFTEST=1：经真实纯函数重放 20 条手册样例；
  2) D300_A_UART_FRAME_FMT=1 + _LOG=1 + BGR_TIMING=1：客户机自然写 SMR=0x4F /
     ESCR=0x00 触发 FRAME-FMT 行，逐行按纯函数重放 0 失配；帧位数 10 与
     BGR-TIMING frame_ns=10000（1 Mbps × 10 位）一致，证明帧位数接入帧时长；
  3) 默认关 + _LOG=1 + 同刺激：0 条 FRAME-FMT（默认路径零改动反事实）。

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
FMTC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_fmt.c")
FMTH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_fmt.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r79_uart_frame_fmt"
JSON_OUT = ART / "r79_uart_frame_fmt.json"

TEST_RE = re.compile(
    r"FR-UART-FMT-TEST: (\S+) smr=0x([0-9a-fA-F]{2}) escr=0x([0-9a-fA-F]{2}) "
    r"data=0x([0-9a-fA-F]{3}) got=0x([0-9a-fA-F]{2}) "
    r"expect=0x([0-9a-fA-F]{2}) (PASS|FAIL)"
)
FMT_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: FRAME-FMT a=0x([0-9a-fA-F]{2}) "
    r"smr=0x([0-9a-fA-F]{2}) escr=0x([0-9a-fA-F]{2}) "
    r"data=(\d+) stop=(\d+) parity=(even|odd|off) frame_bits=(\d+)"
)
BGR_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: BGR-TIMING v=(\d+) clk=(\d+) "
    r"bps=(\d+) frame_ns=(\d+)"
)

# 顺序与 d300_uart_fmt.c 的 fmt_selftest_vec 一致
# (tag, op, smr, escr, data, expect); op: 0=data_bits, 1=stop_bits,
# 2=parity_en, 3=frame_bits, 4=parity_bit
MANUAL_VEC = [
    ("escr_000_8bit",         0, 0x00, 0x00, 0x000, 8),
    ("escr_001_5bit",         0, 0x00, 0x01, 0x000, 5),
    ("escr_010_6bit",         0, 0x00, 0x02, 0x000, 6),
    ("escr_011_7bit",         0, 0x00, 0x03, 0x000, 7),
    ("escr_100_9bit",         0, 0x00, 0x04, 0x000, 9),
    ("escr_101_prohibited",   0, 0x00, 0x05, 0x000, 0),
    ("sbl0_esbl0_1stop",      1, 0x00, 0x00, 0x000, 1),
    ("sbl1_esbl0_2stop",      1, 0x10, 0x00, 0x000, 2),
    ("sbl0_esbl1_3stop",      1, 0x00, 0x40, 0x000, 3),
    ("sbl1_esbl1_4stop",      1, 0x10, 0x40, 0x000, 4),
    ("pen_mode0_even",        2, 0x00, 0x10, 0x000, 1),
    ("pen_mode1_disabled",    2, 0x20, 0x10, 0x000, 0),
    ("frame_8n1",             3, 0x00, 0x00, 0x000, 10),
    ("frame_8e2",             3, 0x10, 0x10, 0x000, 12),
    ("frame_7o4",             3, 0x10, 0x5B, 0x000, 13),
    ("frame_illegal_len",     3, 0x00, 0x05, 0x000, 0),
    ("parity_even_0x55",      4, 0x00, 0x10, 0x055, 0),
    ("parity_odd_0x55",       4, 0x00, 0x18, 0x055, 1),
    ("parity_even_0xFF",      4, 0x00, 0x04, 0x0FF, 0),
    ("parity_odd_0x100_mask", 4, 0x00, 0x18, 0x101, 0),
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
    return (8, 5, 6, 7, 9, 0, 0, 0)[escr & 7]


def stop_bits(smr, escr):
    return 1 + (1 if (smr & 0x10) else 0) + 2 * (1 if (escr & 0x40) else 0)


def parity_en(smr, escr):
    return bool((escr & 0x10) and ((smr & 0xE0) == 0))


def parity_odd(escr):
    return bool(escr & 0x08)


def frame_bits(smr, escr):
    d = data_bits(escr)
    if d == 0:
        return 0
    return 1 + d + (1 if parity_en(smr, escr) else 0) + stop_bits(smr, escr)


def parity_bit(data, d, odd):
    v = data & ((1 << d) - 1)
    return (bin(v).count("1") & 1) ^ (1 if odd else 0)


def pure(op, smr, escr, data):
    if op == 0:
        return data_bits(escr)
    if op == 1:
        return stop_bits(smr, escr)
    if op == 2:
        return 1 if parity_en(smr, escr) else 0
    if op == 3:
        return frame_bits(smr, escr)
    return parity_bit(data, data_bits(escr), parity_odd(escr))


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


def run_case(label, env_extra, wait_s=4.0):
    tmp = tempfile.mkdtemp(prefix=f"probe_r79_{label}_")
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
    for k in ("D300_A_UART_FRAME_FMT", "D300_A_UART_FRAME_FMT_LOG",
              "D300_A_UART_FRAME_FMT_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART-FMT-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("FRAME-FMT ") >= 10 \
                        and txt.count("BGR-TIMING ") >= 3:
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
    fmt = [FMT_RE.search(l.strip()).groups() for l in lines if FMT_RE.search(l.strip())]
    bgr = [BGR_RE.search(l.strip()).groups() for l in lines if BGR_RE.search(l.strip())]
    return {"lines": lines, "tests": tests, "fmt": fmt, "bgr": bgr}


def static_checks():
    c = open(FMTC, encoding="utf-8").read()
    h = open(FMTH, encoding="utf-8").read()
    anchors_h = [
        "#define D300_UART_ESCR_ESBL 0x40u",
        "#define D300_UART_ESCR_PEN  0x10u",
        "#define D300_UART_SMR_SBL     0x10u",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_fmt.h ESCR/SMR 位定义齐全", not miss_h, miss_h)
    anchors_c = [
        "int d300_uart_fmt_data_bits(uint8_t escr)",
        "int d300_uart_fmt_stop_bits(uint8_t smr, uint8_t escr)",
        "bool d300_uart_fmt_parity_en(uint8_t smr, uint8_t escr)",
        "bool d300_uart_fmt_parity_odd(uint8_t escr)",
        "int d300_uart_fmt_frame_bits(uint8_t smr, uint8_t escr)",
        "uint8_t d300_uart_fmt_parity_bit(uint16_t data, int data_bits, bool odd)",
        "static const FmtVec fmt_selftest_vec[]",
        "void d300_uart_fmt_selftest(void)",
        "FR-UART-FMT-TEST:",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_fmt.c 一手 Table 24-6/24-8 锚点与 6 纯函数齐全",
              not miss, miss)
    rep.check("静态:d300_uart_fmt.h 函数声明齐全",
              all(k in h for k in ("d300_uart_fmt_data_bits", "d300_uart_fmt_selftest")))
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        'u->ssr_fmt = d300_env_on("D300_A_UART_FRAME_FMT");',
        "d300_uart_fmt_frame_bits(u->regs[3], u->regs[1])",
        "FRAME-FMT a=0x%02x",
        'd300_env_on("D300_A_UART_FRAME_FMT")',
        "d300_uart_fmt_selftest();",
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关帧格式接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_fmt.c",
              "'d300_uart_fmt.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_FRAME_FMT", "D300_A_UART_FRAME_FMT_LOG",
                "D300_A_UART_FRAME_FMT_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)

    bad = []
    for tag, op, smr, escr, data, expect in MANUAL_VEC:
        got = pure(op, smr, escr, data)
        if got != expect:
            bad.append((tag, got, expect))
    rep.check("静态:纯函数重放 20 条 FR80 手册样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:数据位宽 5..9 与禁用编码 101/110/111 反事实",
              [data_bits(e) for e in range(8)] == [8, 5, 6, 7, 9, 0, 0, 0])
    rep.check("静态:停止位 1..4 由 SBL/ESBL 组合决定（非恒真）",
              [stop_bits(s, e) for s, e in
               [(0, 0), (0x10, 0), (0, 0x40), (0x10, 0x40)]] == [1, 2, 3, 4])
    rep.check("静态:校验仅 mode 0 有效且偶/奇非恒真",
              parity_en(0, 0x10) and not parity_en(0x20, 0x10)
              and parity_bit(0x55, 8, False) == 0
              and parity_bit(0x55, 8, True) == 1)
    rep.check("静态:帧位数 7..15 与非法编码回退 0（反事实）",
              frame_bits(0, 0) == 10 and frame_bits(0x10, 0x5B) == 13
              and frame_bits(0, 0x01) == 7
              and frame_bits(0x10, 0x54) == 15
              and frame_bits(0, 0x05) == 0)


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_FRAME_FMT": "1",
        "D300_A_UART_FRAME_FMT_SELFTEST": "1",
        "D300_A_UART_FRAME_FMT_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_FRAME_FMT": "1",
        "D300_A_UART_FRAME_FMT_LOG": "1",
    }, wait_s=4.5)
    r_off = run_case("off", {"D300_A_UART_FRAME_FMT_LOG": "1"}, wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "smr": int(s, 16), "escr": int(e, 16),
                   "data": int(d, 16), "got": int(g, 16),
                   "expect": int(x, 16), "verdict": vd}
                  for t, s, e, d, g, x, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_FRAME_FMT 自检重放全部 20 条手册样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, g, x, vd) for t, s, e, d, g, x, vd in r_test["tests"]
           if int(g, 16) != int(x, 16) or vd != "PASS"]
    rep.check("动态:20 条 FR-UART-FMT-TEST 经真实纯函数 0 失配", not bad, bad[:5])
    exp = [(tag, f"{smr:02x}", f"{escr:02x}", f"{data:03x}", f"{expect:02x}")
           for tag, op, smr, escr, data, expect in MANUAL_VEC]
    got = [(t, s, e, d, x) for t, s, e, d, g, x, vd in r_test["tests"]]
    rep.check("动态:每条 tag/smr/escr/data/expect 与手册样例表一致", got == exp)

    fmt = r_on["fmt"]
    rep.dynamic["on"] = {
        "fmt_count": len(fmt),
        "bgr_count": len(r_on["bgr"]),
        "samples": [{"base": b, "a": int(a, 16), "smr": int(s, 16),
                     "escr": int(e, 16), "data": int(d), "stop": int(st),
                     "parity": p, "frame_bits": int(fb)}
                    for b, a, s, e, d, st, p, fb in fmt[:20]],
        "bgr": [{"base": b, "v": int(v), "clk": int(clk), "bps": int(bps),
                 "frame_ns": int(ns)}
                for b, v, clk, bps, ns in r_on["bgr"][:6]],
    }
    rep.check("动态:客户机自然写 SMR/ESCR 触发 FRAME-FMT 行",
              len(fmt) >= 10, f"fmt_count={len(fmt)}")
    bad_seq = []
    for b, a, s, e, d, st, p, fb in fmt:
        smr, escr = int(s, 16), int(e, 16)
        exp_d, exp_st, exp_fb = data_bits(escr), stop_bits(smr, escr), frame_bits(smr, escr)
        exp_p = ("odd" if parity_odd(escr) else "even") if parity_en(smr, escr) else "off"
        if (int(d), int(st), p, int(fb)) != (exp_d, exp_st, exp_p, exp_fb):
            bad_seq.append((b, s, e, d, st, p, fb, exp_d, exp_st, exp_p, exp_fb))
    rep.check("动态:全部 FRAME-FMT 行按 FR80 纯函数重放 0 失配",
              not bad_seq and len(fmt) >= 10, bad_seq[:3])

    guest_fmt = [f for f in fmt if int(f[2], 16) == 0x4F and int(f[3], 16) == 0x00]
    rep.check("动态:客户机真实 SMR=0x4F/ESCR=0x00 解码为 8 数据位/1 停止位/无校验/10 位帧",
              len(guest_fmt) >= 1
              and all(int(f[4]) == 8 and int(f[5]) == 1 and f[6] == "off"
                      and int(f[7]) == 10 for f in guest_fmt),
              guest_fmt[:2])
    bgr_u1 = [b for b in r_on["bgr"] if b[0] == "00080" and int(b[3]) == 1000000]
    rep.check("动态:帧位数 10 接入 BGR 帧时长（1 Mbps → frame_ns=10000=10×1e9/1e6）",
              len(bgr_u1) >= 1 and all(int(b[4]) == 10000 for b in bgr_u1),
              bgr_u1[:2])

    off_all = [l for l in r_off["lines"] if "FRAME-FMT " in l]
    rep.dynamic["off"] = {"frame_fmt_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 FRAME-FMT（默认 10 位帧逐字节零改动）",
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
        "round": 79,
        "topic": "FR80 MB91610 UART ESCR/SMR frame format (data bits / parity / stop bits)",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-20·21 + AN99218 §2.2",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r79_uart_frame_fmt: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
