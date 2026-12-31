#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r105_uart3_rxgate.py — Round 105:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.2 Table 24-6（SMR:MD2MD1MD0=010 时钟同步）、§24.5.1 Fig.24-13
（SCK 边沿逐字节采样）、§24.5 Table 24-12（RX 中断条件），承接 Round 104
遗留「滑窗未与固件 [0x41848] 长度计数 / [0x41A56] 累加器 RAM 状态绑定」，
落地 A-CPU UART3（0x90..0x97，vec 0x24）固件 0x0AD304..0x0AD322 长度门与
校验门 RAM 状态机默认关诊断模型（D300_A_UART3_RXGATE=1）。

闭环 0x0AD304..0x0AD314 长度门与 0x0AD316..0x0AD322 校验门从静态反汇编
到运行期只读客户机 RAM 状态的联动，服务 KNOWN_ISSUES.md §1 P1「A↔B 真实
IPC」主线。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、10 条长度门/校验门
样例与 7 条末字节累加/失败位置位样例按独立 Python 纯函数重放 0 失配、
eval 三态与 fail_bits 非恒真。
动态核验（真实 QEMU）：
  1) D300_A_UART3_RXGATE=1 + _RXGATE_SELFTEST=1：17 条 FR-UART3-RXGATE-TEST
     样例经真实纯函数重放；
  2) 真实双机 --spi-duplex + D300_A_UART3_RXGATE=1 + _RXGATE_LOG=1：
     客户机自然 UART3 RX 字节流产生 IPC3-RXGATE 行，逐行按独立 Python
     纯函数重放 0 失配，w41848/count/accum/eval 非恒真；
  3) 默认关 + _RXGATE_LOG=1 + 同刺激：0 条 IPC3-RXGATE（默认路径零改动）。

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

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from fr_src_view import read_source  # Round 265 split-module source view
import d300_ab_bridge  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000112.bin")
RXGATEC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart3_rxgate.c")
RXGATEH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart3_rxgate.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r105_uart3_rxgate"
JSON_OUT = ART / "r105_uart3_rxgate.json"

EVAL_RE = re.compile(
    r"FR-UART3-RXGATE-TEST: (\S+) len=(\d+) w41848=0x([0-9a-fA-F]{4}) "
    r"count=(\d+) accum=0x([0-9a-fA-F]{2}) target=(\d+) eval=(\d+) "
    r"last_add=(\d+) exp_target=(\d+) exp_eval=(\d+) exp_last_add=(\d+) "
    r"(PASS|FAIL)"
)
AUX_RE = re.compile(
    r"FR-UART3-RXGATE-TEST: (\S+) a=0x([0-9a-fA-F]{4}) b=0x([0-9a-fA-F]{2}) "
    r"c=(\d+) got=0x([0-9a-fA-F]{4}) exp=0x([0-9a-fA-F]{4}) (PASS|FAIL)"
)
DIAG_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: IPC3-RXGATE rx=0x([0-9a-fA-F]{2}) "
    r"len=(\d+) w41848=0x([0-9a-fA-F]{4}) count=(\d+) accum=0x([0-9a-fA-F]{2}) "
    r"flags=0x([0-9a-fA-F]{4}) target=(\d+) len_pass=(\d+) "
    r"cksum_pass=(\d+) eval=(\d+) last_add=(\d+)"
)

# 顺序与 d300_uart3_rxgate.c 的 rxgate_eval_vec 一致：
# (tag, len, w41848, count, accum, expect_target, expect_eval, expect_last_add)
EVAL_VEC = [
    ("fw_natural_fe",   9, 0x0100, 10, 0xFE,  264, 0, 0),
    ("fw_natural_ff",   9, 0x0101, 10, 0xFF,  265, 0, 0),
    ("synth_fe",        9, 0x0002, 10, 0xFE,   10, 1, 0),
    ("synth_ff",        9, 0x0002, 10, 0xFF,   10, 2, 0),
    ("init_state",      9, 0x0002,  0, 0x00,   10, 0, 0),
    ("mid_count",       9, 0x0002,  9, 0x10,   10, 0, 1),
    ("len10_synth_ff", 10, 0x0002, 11, 0xFF,   11, 2, 0),
    ("wrap_target",     9, 0xFFF8,  0, 0xFF,    0, 2, 0),
    ("cksum_zero",      9, 0x0002, 10, 0x00,   10, 1, 0),
    ("count_past_gate", 9, 0x0002, 11, 0xFE,   10, 0, 0),
]

# 顺序与 d300_uart3_rxgate.c 的 rxgate_aux_vec 一致：
# (tag, a, b, c, expect)  前 3 条 last_add(a,b)，后 4 条 fail_bits(a,c&1,c&2)
AUX_VEC = [
    ("last_add_fe",  0x0002, 0xFE, 0, 0x0100),
    ("last_add_ff",  0x0002, 0xFF, 0, 0x0101),
    ("last_add_00",  0x0002, 0x00, 0, 0x0002),
    ("fail_cksum",   0x20,   0,    1, 0x29),
    ("fail_timeout", 0x20,   0,    2, 0x2C),
    ("fail_both",    0x20,   0,    3, 0x2D),
    ("fail_none",    0x20,   0,    0, 0x20),
]


class Report:
    def __init__(self):
        self.rows = []

    def check(self, name, ok, detail=""):
        self.rows.append({"name": name, "ok": bool(ok), "detail": str(detail)})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    def save(self):
        ART.mkdir(parents=True, exist_ok=True)
        passed = sum(1 for r in self.rows if r["ok"])
        data = {"round": 105, "probe": "probe_r105_uart3_rxgate.py",
                "passed": passed, "total": len(self.rows), "checks": self.rows}
        JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return passed, len(self.rows)


# ---------------- 独立 Python 一手规格纯函数（不调用 C 代码） ----------------
def py_len_target(length, w41848):
    return (length + w41848 - 1) & 0xFFFF


def py_len_pass(count, target):
    return count == target


def py_last_add(w41848, last_b):
    return (w41848 + last_b) & 0xFFFF


def py_cksum_pass(accum):
    return accum == 0xFF


def py_fail_bits(flags, cksum_fail, timeout):
    out = flags
    if cksum_fail:
        out |= 0x09
    if timeout:
        out |= 0x0C
    return out & 0xFF


def py_eval(length, w41848, count, accum):
    target = py_len_target(length, w41848)
    last_add = 1 if count == length else 0
    if not py_len_pass(count, target):
        return target, 0, last_add
    return target, (2 if py_cksum_pass(accum) else 1), last_add


def py_qmp_cmd(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode("utf-8"))
    buf = b""
    sock.settimeout(2.0)
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    while b"\n" in buf:
        line, buf = buf.split(b"\n", 1)
        try:
            return json.loads(line.decode("utf-8"))
        except ValueError:
            pass
    return {}


def run_selftest(wait_s=4.0):
    tmp = tempfile.mkdtemp(prefix="probe_r105_selftest_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_A_UART": "1", "D300_A_UART3": "1",
        "D300_A_UART3_RXGATE": "1", "D300_A_UART3_RXGATE_SELFTEST": "1",
    })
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
                txt = open(log_path, errors="replace").read()
                if txt.count("FR-UART3-RXGATE-TEST:") >= len(EVAL_VEC) + len(AUX_VEC):
                    break
            time.sleep(0.1)
        if os.path.exists(qmp_sock):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(qmp_sock)
            s.recv(4096)
            py_qmp_cmd(s, {"execute": "qmp_capabilities"})
            py_qmp_cmd(s, {"execute": "stop"})
            s.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, errors="replace").read().splitlines() \
        if os.path.exists(log_path) else []
    evals = [EVAL_RE.match(l.strip()).groups() for l in lines if EVAL_RE.match(l.strip())]
    auxs = [AUX_RE.match(l.strip()).groups() for l in lines if AUX_RE.match(l.strip())]
    return {"evals": evals, "auxs": auxs}


def run_bridge(label, watch_a):
    bridge = d300_ab_bridge.SpiDuplexBridge(
        QEMU, FWA, FWB, runtime_a=2.45, runtime_b=9.5,
        watch_a=watch_a or None)
    res = bridge.run(label=label)
    lines = open(res["a_log"], errors="replace").read().splitlines() \
        if os.path.exists(res["a_log"]) else []
    diags = [DIAG_RE.search(l.strip()).groups() for l in lines if DIAG_RE.search(l.strip())]
    return {"res": res, "diags": diags}


def static_checks(rep):
    h = open(RXGATEH, encoding="utf-8").read()
    c = open(RXGATEC, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    m = open(MESON, encoding="utf-8").read()
    d = open(DEVENV, encoding="utf-8").read()
    de = open(DEVENV_EN, encoding="utf-8").read()

    decl = ["d300_uart3_rxgate_len_target", "d300_uart3_rxgate_len_pass",
            "d300_uart3_rxgate_last_add", "d300_uart3_rxgate_cksum_pass",
            "d300_uart3_rxgate_fail_bits", "d300_uart3_rxgate_eval",
            "d300_uart3_rxgate_selftest"]
    miss_h = [x for x in decl if x not in h]
    rep.check("静态:d300_uart3_rxgate.h 7 项声明齐全", not miss_h, miss_h)
    miss_c = [x for x in decl if f"{x}(" not in c]
    rep.check("静态:d300_uart3_rxgate.c 一手 Table 24-6/Fig.24-13/Table 24-12 与纯函数齐全",
              "Table 24-6" in c and "Fig.24-13" in c and "Table 24-12" in c
              and "0x0AD304" in c and "0x0AD316" in c and "0x0AD442" in c
              and not miss_c, miss_c)
    need_n = ['#include "d300_uart3_rxgate.h"', "int uart3_rxgate;",
              'd300_env_on("D300_A_UART3_RXGATE")',
              'd300_env_on("D300_A_UART3_RXGATE_LOG")',
              'd300_env_on("D300_A_UART3_RXGATE_SELFTEST")',
              "IPC3-RXGATE", "d300_uart3_rxgate_selftest();",
              "D300_UART3_RXGATE_W41848_ADDR", "D300_UART3_RXGATE_FLAGS_ADDR"]
    miss_n = [x for x in need_n if x not in n]
    rep.check("静态:nikon_d300.c 默认关 IPC3-RXGATE 接线与只读 RAM 观测齐全",
              not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart3_rxgate.c",
              "'d300_uart3_rxgate.c'" in m)
    for label, doc in (("device-env-vars.md", d), ("device-env-vars.en.md", de)):
        key = "D300_A_UART3_RXGATE=1"
        rep.check(f"静态:{label} 同步 {key}", key in doc and "IPC3-RXGATE" in doc)

    # 独立 Python 规格重放全部 10 条长度门/校验门样例
    mism = []
    for tag, length, w41848, count, accum, exp_t, exp_e, exp_la in EVAL_VEC:
        got_t, got_e, got_la = py_eval(length, w41848, count, accum)
        if got_t != exp_t or got_e != exp_e or got_la != exp_la:
            mism.append((tag, got_t, got_e, got_la, exp_t, exp_e, exp_la))
    rep.check("静态:独立 Python 规格重放 10 条长度门/校验门样例 0 失配",
              not mism, mism)
    # 独立 Python 规格重放全部 7 条末字节累加/失败位置位样例
    mism = []
    for idx, (tag, a, b, c, exp) in enumerate(AUX_VEC):
        got = py_last_add(a, b) if idx < 3 else py_fail_bits(a, (c & 1) != 0, (c & 2) != 0)
        if got != exp:
            mism.append((tag, got, exp))
    rep.check("静态:独立 Python 规格重放 7 条末字节累加/失败位置位样例 0 失配",
              not mism, mism)
    rep.check("静态:eval 0/1/2 三态与 fail_bits 非恒真",
              {py_eval(*v[1:5])[1] for v in EVAL_VEC} == {0, 1, 2}
              and len({py_fail_bits(0x20, bool(c & 1), bool(c & 2))
                       for (_, _, _, c, _) in AUX_VEC[3:]}) >= 3)


def dynamic_checks(rep):
    st = run_selftest()
    rep.check("动态:FR-UART3-RXGATE-TEST 10 条 eval 样例逐条 PASS",
              len(st["evals"]) == len(EVAL_VEC)
              and all(t[11] == "PASS" for t in st["evals"]),
              f"rows={len(st['evals'])}")
    mism = []
    for (tag, length, w, count, accum, exp_t, exp_e, exp_la), t in zip(EVAL_VEC, st["evals"]):
        if (t[0] != tag or int(t[1]) != length or int(t[2], 16) != w
                or int(t[3]) != count or int(t[4], 16) != accum
                or int(t[5]) != exp_t or int(t[6]) != exp_e
                or int(t[7]) != exp_la or int(t[8]) != exp_t
                or int(t[9]) != exp_e or int(t[10]) != exp_la):
            mism.append((tag, t))
    rep.check("动态:10 条 C eval 自检样例与独立 Python 规格 0 失配", not mism, mism[:3])
    rep.check("动态:FR-UART3-RXGATE-TEST 7 条 aux 样例逐条 PASS",
              len(st["auxs"]) == len(AUX_VEC)
              and all(t[6] == "PASS" for t in st["auxs"]),
              f"rows={len(st['auxs'])}")
    mism = []
    for (tag, a, b, c, exp), t in zip(AUX_VEC, st["auxs"]):
        if (t[0] != tag or int(t[1], 16) != a or int(t[2], 16) != b
                or int(t[3]) != c or int(t[4], 16) != exp or int(t[5], 16) != exp):
            mism.append((tag, t))
    rep.check("动态:7 条 C aux 自检样例与独立 Python 规格 0 失配", not mism, mism[:3])

    # 真实双机自然 SPI 字节流
    on = run_bridge("r105_on", {
        "D300_A_UART3_RXGATE": "1", "D300_A_UART3_RXGATE_LOG": "1"})
    dg = on["diags"]
    rep.check("动态:真实双机自然 RX 字节流产生 IPC3-RXGATE 行",
              on["res"]["error"] is None and len(dg) > 0
              and len(on["res"]["cmd02_windows"]) > 0,
              f"rows={len(dg)} cmd02_windows={len(on['res']['cmd02_windows'])}")
    mism, w_vals, count_vals, accum_vals, eval_vals, len_vals = [], set(), set(), set(), set(), set()
    for (addr, rx, ln, w, count, accum, flags, target,
         len_pass, cksum_pass, ev, last_add) in dg:
        li, wi, cnt, ac = int(ln), int(w, 16), int(count), int(accum, 16)
        exp_t, exp_e, exp_la = py_eval(li, wi, cnt, ac)
        exp_lp = 1 if py_len_pass(cnt, exp_t) else 0
        exp_cp = 1 if py_cksum_pass(ac) else 0
        if (addr != "00090" or int(target) != exp_t
                or int(len_pass) != exp_lp or int(cksum_pass) != exp_cp
                or int(ev) != exp_e or int(last_add) != exp_la):
            mism.append((rx, ln, w, count, accum, flags, target,
                         len_pass, cksum_pass, ev, last_add,
                         exp_t, exp_lp, exp_cp, exp_e, exp_la))
        w_vals.add(w)
        count_vals.add(cnt)
        accum_vals.add(ac)
        eval_vals.add(int(ev))
        len_vals.add(li)
    rep.check("动态:IPC3-RXGATE 逐行独立纯函数重放 0 失配", not mism,
              mism[:3] if mism else f"rows={len(dg)}")
    rep.check("动态:自然流 w41848 非恒真（含固件初值 0x0002；末字节累加到 0x0100/0x0101 由纯函数样例覆盖）",
              len(w_vals) >= 2 and "0002" in w_vals, sorted(w_vals)[:8])
    rep.check("动态:自然流 count/accum/eval 非恒真",
              len(count_vals) >= 2 and len(accum_vals) >= 2 and len(eval_vals) >= 2,
              {"count": sorted(count_vals)[:8], "accum": sorted(accum_vals)[:8],
               "eval": sorted(eval_vals)})
    rep.check("动态:自然流读到固件 len 与 flags RAM 状态",
              len(len_vals) >= 1 and 0 in len_vals,
              {"len": sorted(len_vals)[:6]})

    # 默认关零改动反事实
    off = run_bridge("r105_off", {"D300_A_UART3_RXGATE_LOG": "1"})
    rep.check("动态:默认关 + _RXGATE_LOG=1 同刺激 0 条 IPC3-RXGATE",
              off["res"]["error"] is None and len(off["diags"]) == 0,
              f"rows={len(off['diags'])}")

    return {"on_rows": len(dg), "on_w41848": sorted(w_vals)[:8],
            "on_count": sorted(count_vals)[:8], "on_accum": sorted(accum_vals)[:8],
            "on_eval": sorted(eval_vals), "off_rows": len(off["diags"])}


def main():
    if not (os.path.exists(QEMU) and os.path.exists(FWA) and os.path.exists(FWB)):
        print("缺 QEMU 或固件镜像", QEMU, FWA, FWB)
        return 2
    rep = Report()
    static_checks(rep)
    dyn = dynamic_checks(rep)
    passed, total = rep.save()
    print(f"PROBE R105: {passed}/{total} PASS")
    if dyn:
        print("DYN:", json.dumps(dyn, ensure_ascii=False))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
