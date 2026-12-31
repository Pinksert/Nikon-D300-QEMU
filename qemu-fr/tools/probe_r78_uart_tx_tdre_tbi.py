#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r78_uart_tx_tdre_tbi.py — Round 78:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.1 Table 24-5 / §24.4.3 Table 24-7 / §24.5.3 Fig.24-16·17 /
§24.5 Table 24-12，落地 A-CPU UART SSR 发送侧 TDRE/TBI 的默认关纯函数模型
（D300_A_UART_TX=1，默认路径逐字节零改动）。

一手规格点（16 位 SSR 高字节视图，字节偏移 +0）：
  - TDRE(bit1)：写 TDR 清 0；数据装入发送移位寄存器、发送开始时置 1（Fig.24-16）；
    SCR:UPCL=1 置 1；TDRE=1 且 SCR:TIE=1 输出发送中断请求（Table 24-12）。
  - TBI(bit0)：写 TDR 清 0；TDRE=1 且无发送进行中（总线空闲）时置 1（Table 24-7）；
    SCR:UPCL=1 置 1；TBI=1 且 SCR:TBIE=1 输出总线空闲中断请求（Table 24-12）。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、纯函数 14 样例重放、
TDRE/TBI/UPCL/中断四组反事实。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART_TX=1 + _SELFTEST=1：经真实纯函数重放 14 条手册样例；
  2) D300_A_UART_TX=1 + _LOG=1：客户机自然写 TDR/SSR 并读 SSR，产生的
     TX-SSR ssr/tdr/shift/idle 全事件按三个 UART 初值逐行时序重放 0 失配；
     tdr 清 TDRE/TBI、shift 置 TDRE、idle 置 TBI 均非恒真；
  3) 默认关 + _LOG=1 + 同刺激：0 条 TX-SSR（零回归反事实）。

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
TXC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_tx.c")
TXH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_tx.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r78_uart_tx_tdre_tbi"
JSON_OUT = ART / "r78_uart_tx_tdre_tbi.json"

TEST_RE = re.compile(
    r"FR-UART-TX-TEST: (\S+) ssr=0x([0-9a-fA-F]{2}) arg=0x([0-9a-fA-F]{2}) "
    r"got=0x([0-9a-fA-F]{2}) expect=0x([0-9a-fA-F]{2}) (PASS|FAIL)"
)
TX_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: TX-SSR "
    r"(ssr|tdr|shift|idle) "
    r"(?:b=0x([0-9a-fA-F]{2}) )?ssr=0x([0-9a-fA-F]{2})->0x([0-9a-fA-F]{2})"
)

SSR_TBI, SSR_TDRE = 0x01, 0x02
SSR_ERR, SSR_REC = 0x38, 0x80

# 顺序与 d300_uart_tx.c 的 tx_selftest_vec 一致
# (tag, op, ssr, arg, expect); op: 0=tdr_write, 1=shift_start,
# 2=tx_complete, 3=upcl, 4=tx_irq, 5=tbi_irq
MANUAL_VEC = [
    ("tdr_write_clears_tdre_tbi",  0, 0x03, 0x00, 0x00),
    ("tdr_write_keeps_rx_err",     0, 0x3F, 0x00, 0x3C),
    ("tdr_write_from_reset",       0, 0x02, 0x00, 0x00),
    ("shift_start_sets_tdre",      1, 0x00, 0x00, 0x02),
    ("shift_start_keeps_tbi_zero", 1, 0x01, 0x00, 0x02),
    ("tx_complete_idle",           2, 0x02, 0x00, 0x03),
    ("tx_complete_busy",           2, 0x02, 0x01, 0x02),
    ("tx_complete_no_tdre",        2, 0x00, 0x00, 0x00),
    ("upcl_sets_tdre_tbi",         3, 0x00, 0x00, 0x03),
    ("upcl_keeps_rx_err",          3, 0x3C, 0x00, 0x3F),
    ("tx_irq_tdre_tie",            4, 0x02, 0x01, 0x01),
    ("tx_irq_tie_disabled",        4, 0x02, 0x00, 0x00),
    ("tbi_irq_tbi_tbie",           5, 0x01, 0x01, 0x01),
    ("tbi_irq_tbie_disabled",      5, 0x03, 0x00, 0x00),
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


def on_tdr_write(ssr):
    return ssr & ~(SSR_TDRE | SSR_TBI)


def on_shift_start(ssr):
    return (ssr | SSR_TDRE) & ~SSR_TBI


def on_tx_complete(ssr, busy):
    return (ssr & ~SSR_TBI) | SSR_TBI if (not busy and (ssr & SSR_TDRE)) else (ssr & ~SSR_TBI)


def on_upcl(ssr):
    return ssr | SSR_TDRE | SSR_TBI


def tx_irq(ssr, tie):
    return 1 if (tie and (ssr & SSR_TDRE)) else 0


def tbi_irq(ssr, tbie):
    return 1 if (tbie and (ssr & SSR_TBI)) else 0


def on_ssr_write(cur, b, tdre_ready):
    """nikon_d300.c 默认 SSR 写路径（ssr_ore=0）+ tdre_ready 强制 TDRE=1。"""
    s = ((cur & ~SSR_ERR) | (b & SSR_REC)) if (b & SSR_REC) else b
    return s | SSR_TDRE if tdre_ready else s


def pure(op, ssr, arg):
    if op == 0:
        return on_tdr_write(ssr)
    if op == 1:
        return on_shift_start(ssr)
    if op == 2:
        return on_tx_complete(ssr, arg != 0)
    if op == 3:
        return on_upcl(ssr)
    if op == 4:
        return tx_irq(ssr, arg != 0)
    return tbi_irq(ssr, arg != 0)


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
    tmp = tempfile.mkdtemp(prefix=f"probe_r78_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
        "D300_A_UART": "1", "D300_A_UART1": "1",
        "D300_A_UART3": "1", "D300_A_UART3_IRQ": "1",
    })
    for k in ("D300_A_UART_TX", "D300_A_UART_TX_LOG", "D300_A_UART_TX_SELFTEST",
              "D300_A_UART_ORE", "D300_A_UART_ORE_LOG", "D300_A_UART_ORE_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART-TX-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("TX-SSR shift") >= 3 \
                        and txt.count("TX-SSR idle") >= 3 \
                        and txt.count("TX-SSR tdr") >= 3:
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
    events = []
    for l in lines:
        m = TX_RE.search(l.strip())
        if m:
            events.append(m.groups())
    return {"lines": lines, "tests": tests, "events": events}


def static_checks():
    c = open(TXC, encoding="utf-8").read()
    h = open(TXH, encoding="utf-8").read()
    anchors_h = [
        "#define D300_UART_SSR_TBI  0x01u",
        "#define D300_UART_SSR_TDRE 0x02u",
        "#define D300_UART_TX_MASK",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_tx.h SSR 位定义齐全", not miss_h, miss_h)
    anchors_c = [
        "uint8_t d300_uart_tx_on_tdr_write(uint8_t ssr)",
        "uint8_t d300_uart_tx_on_shift_start(uint8_t ssr)",
        "uint8_t d300_uart_tx_on_tx_complete(uint8_t ssr, bool busy)",
        "uint8_t d300_uart_tx_on_upcl(uint8_t ssr)",
        "bool d300_uart_tx_irq(uint8_t ssr, bool tie)",
        "bool d300_uart_tbi_irq(uint8_t ssr, bool tbie)",
        "static const TxVec tx_selftest_vec[]",
        "void d300_uart_tx_selftest(void)",
        "FR-UART-TX-TEST:",
        "MB91610",
    ]
    miss = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_tx.c 一手 Table 24-7/24-12/Fig.24-16 锚点与 6 纯函数齐全",
              not miss, miss)
    rep.check("静态:d300_uart_tx.h 函数声明齐全",
              all(k in h for k in ("d300_uart_tx_on_tdr_write", "d300_uart_tx_selftest")))
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        'u->ssr_tx = d300_env_on("D300_A_UART_TX");',
        "d300_uart_tx_on_tdr_write(tx_prev)",
        "d300_uart_tx_on_shift_start(u->regs[0])",
        "d300_uart_tx_on_tx_complete(u->regs[0], false)",
        'd300_env_on("D300_A_UART_TX") && d300_env_on("D300_A_UART_TX_SELFTEST")',
        "FR-A-UART[0x%05llx]: TX-SSR %s",
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART 默认关 TX-SSR 接线齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_tx.c",
              "'d300_uart_tx.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_TX", "D300_A_UART_TX_LOG", "D300_A_UART_TX_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}", key in de and key in dee)

    bad = []
    for tag, op, ssr, arg, expect in MANUAL_VEC:
        got = pure(op, ssr, arg)
        if got != expect:
            bad.append((tag, hex(got), hex(expect)))
    rep.check("静态:纯函数重放 14 条 FR80 手册样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    rep.check("静态:TDRE/TBI 非恒真（写 TDR 清 0、移位启动置 TDRE、空闲置 TBI）",
              on_tdr_write(0x03) == 0x00 and on_shift_start(0x00) == 0x02
              and on_tx_complete(0x02, False) == 0x03
              and on_tx_complete(0x02, True) == 0x02)
    rep.check("静态:写 TDR 仅改 bit1..0，保留 bit7..2 接收/误码位",
              on_tdr_write(0x3F) == 0x3C and on_upcl(0x3C) == 0x3F)
    rep.check("静态:UPCL=1 同时置 TDRE/TBI（Table 24-7 反事实）",
              on_upcl(0x00) == 0x03 and on_upcl(0x03) == 0x03)
    rep.check("静态:发送中断需 TDRE&TIE，总线空闲中断需 TBI&TBIE（Table 24-12）",
              tx_irq(0x02, True) == 1 and tx_irq(0x02, False) == 0
              and tx_irq(0x01, True) == 0
              and tbi_irq(0x01, True) == 1 and tbi_irq(0x03, False) == 0
              and tbi_irq(0x02, True) == 0)


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_TX": "1", "D300_A_UART_TX_SELFTEST": "1",
        "D300_A_UART_TX_LOG": "1",
    }, wait_s=2.5)
    r_on = run_case("on", {
        "D300_A_UART_TX": "1", "D300_A_UART_TX_LOG": "1",
    }, wait_s=4.5)
    r_off = run_case("off", {"D300_A_UART_TX_LOG": "1"}, wait_s=3.0)

    rep.dynamic["selftest"] = {
        "test_count": len(r_test["tests"]),
        "tests": [{"tag": t, "ssr": int(s, 16), "arg": int(a, 16),
                   "got": int(g, 16), "expect": int(e, 16), "verdict": vd}
                  for t, s, a, g, e, vd in r_test["tests"]],
    }
    rep.check("动态:开 D300_A_UART_TX 自检重放全部 14 条 FR80 手册样例",
              len(r_test["tests"]) == len(MANUAL_VEC),
              f"got={len(r_test['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(t, g, e, vd) for t, s, a, g, e, vd in r_test["tests"]
           if int(g, 16) != int(e, 16) or vd != "PASS"]
    rep.check("动态:14 条 FR-UART-TX-TEST 经真实纯函数 0 失配", not bad, bad[:5])
    exp = [(tag, f"{ssr:02x}", f"{arg:02x}", f"{expect:02x}")
           for tag, op, ssr, arg, expect in MANUAL_VEC]
    got = [(t, s, a, e) for t, s, a, g, e, vd in r_test["tests"]]
    rep.check("动态:每条 tag/ssr/arg/expect 与手册样例表一致", got == exp)

    ev = r_on["events"]
    rep.dynamic["on"] = {
        "event_count": len(ev),
        "by_kind": {k: sum(1 for e in ev if e[1] == k)
                    for k in ("ssr", "tdr", "shift", "idle")},
        "events": [{"base": bs, "kind": k, "b": (int(b, 16) if b else None),
                    "prev": int(p, 16), "next": int(nx, 16)}
                   for bs, k, b, p, nx in ev[:60]],
    }
    rep.check("动态:客户机自然触发 TX-SSR ssr/tdr/shift/idle 四类事件",
              all(sum(1 for e in ev if e[1] == k) >= 3
                  for k in ("ssr", "tdr", "shift", "idle")),
              rep.dynamic["on"]["by_kind"])

    bad_seq = []
    cur = {"00060": 0x00, "00080": 0x00, "00090": SSR_TDRE}
    for bs, kind, b, prev_s, next_s in ev:
        if bs not in cur:
            bad_seq.append(("unknown_base", bs))
            continue
        if int(prev_s, 16) != cur[bs]:
            bad_seq.append((f"{kind}.prev", bs, prev_s, hex(cur[bs])))
            continue
        if kind == "ssr":
            cur[bs] = on_ssr_write(cur[bs], int(b, 16), bs == "00090")
        elif kind == "tdr":
            cur[bs] = on_tdr_write(cur[bs])
        elif kind == "shift":
            cur[bs] = on_shift_start(cur[bs])
        else:
            cur[bs] = on_tx_complete(cur[bs], False)
        if int(next_s, 16) != cur[bs]:
            bad_seq.append((f"{kind}.next", bs, next_s, hex(cur[bs])))
    rep.check("动态:三个 A-CPU UART 的全部 TX-SSR 事件按 FR80 纯函数时序重放 0 失配",
              not bad_seq and len(ev) >= 12, bad_seq[:5])

    tdr_clears = [e for e in ev if e[1] == "tdr" and (int(e[3], 16) & 0x03) == 0x03]
    shifts = [e for e in ev if e[1] == "shift" and (int(e[4], 16) & SSR_TDRE)]
    idles = [e for e in ev if e[1] == "idle" and (int(e[4], 16) & SSR_TBI)]
    rep.check("动态:tdr 清 TDRE/TBI、shift 置 TDRE、idle 置 TBI 均出现（非恒真）",
              len(tdr_clears) >= 1 and len(shifts) >= 1 and len(idles) >= 1,
              f"tdr_clears={len(tdr_clears)} shifts={len(shifts)} idles={len(idles)}")

    off_all = [l for l in r_off["lines"] if "TX-SSR" in l]
    rep.dynamic["off"] = {"tx_ssr_lines": off_all[:5]}
    rep.check("动态:默认关组 0 条 TX-SSR（默认路径零改动）",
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
        "round": 78,
        "topic": "FR80 MB91610 UART SSR transmit-side TDRE/TBI state machine",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.4.1 Table 24-5 / §24.4.3 Table 24-7 / §24.5.3 Fig.24-16·17 / §24.5 Table 24-12",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r78_uart_tx_tdre_tbi: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
