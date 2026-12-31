#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r104_uart3_frame.py — Round 104:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.2 Table 24-6（SMR:MD2MD1MD0=010 时钟同步）、§24.5.1 Fig.24-13
（SCK 边沿逐字节采样）、§24.5 Table 24-12（RX 中断条件），承接 Round 103
遗留「UART3 字节级 IPC 帧接收与 0x0AD316 校验门运行期自然联动」，落地
A-CPU UART3（0x90..0x97，vec 0x24）11 字节帧滑动窗口与校验门默认关
诊断模型（D300_A_UART3_FRAME=1）。

闭环 0x0AD316 校验门从纯配置契约解码到运行期逐字节 RX 帧聚合的联动，
服务 KNOWN_ISSUES.md §1 P1「A↔B 真实 IPC」主线。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、10 条帧契约样例与
连续滑窗按独立 Python 纯函数重放 0 失配、gate 三态非恒真。
动态核验（真实 QEMU）：
  1) D300_A_UART3_FRAME=1 + _FRAME_SELFTEST=1：10 条 FR-UART3-FRAME-TEST
     样例 + 1 条连续滑窗样例经真实纯函数重放；
  2) 真实双机 --spi-duplex + D300_A_UART3_FRAME=1 + _FRAME_LOG=1：
     客户机自然 UART3 RX 字节流产生 IPC3-FRAME 行，逐行按独立 Python
     滑窗 + 校验门重放 0 失配，pass/fail 双态、gate 非恒真；
  3) 默认关 + _FRAME_LOG=1 + 同刺激：0 条 IPC3-FRAME（默认路径零改动）。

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
FRAMEC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart3_frame.c")
FRAMEH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart3_frame.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r104_uart3_frame"
JSON_OUT = ART / "r104_uart3_frame.json"

TEST_RE = re.compile(
    r"FR-UART3-FRAME-TEST: (\S+) hex=([0-9a-fA-F]+) ready=(\d+) "
    r"gate=(-?\d+) exp=(-?\d+) (PASS|FAIL)"
)
SLIDE_RE = re.compile(
    r"FR-UART3-FRAME-TEST: slide_2frames frames=(\d+) pass=(\d+) "
    r"fail=(\d+) (PASS|FAIL)"
)
FRAME_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: IPC3-FRAME "
    r"frame=([0-9a-fA-F]{22}) gate=(-?\d+) "
    r"frames=(\d+) pass=(\d+) fail=(\d+)"
)

# 顺序与 d300_uart3_frame.c 的 uart3_frame_selftest_vec 一致
FRAME_VEC = [
    ("fw_natural_01_fe", "01000000000000000000fe",  1),
    ("remap_03_fc",      "03000000000000000000fc",  1),
    ("remap_05_fa",      "05000000000000000000fa",  1),
    ("cmd_b0x01_alt",    "01000000000000000000fe",  1),
    ("bad_cksum_01_01",  "0100000000000000000001", -1),
    ("bad_cksum_03_00",  "0300000000000000000000", -1),
    ("mid_byte_nonzero", "01000000000000000001fe",  0),
    ("frame9_nonzero",   "01000000000000000100fe",  0),
    ("all_zero_frame",   "0000000000000000000000", -1),
    ("ff_00_frame",      "ff00000000000000000000",  1),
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
        data = {"round": 104, "probe": "probe_r104_uart3_frame.py",
                "passed": passed, "total": len(self.rows), "checks": self.rows}
        JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return passed, len(self.rows)


# ---------------- 独立 Python 一手规格纯函数（不调用 C 代码） ----------------
def py_frame_gate(win):
    for b in win[1:10]:
        if b != 0:
            return 0
    return 1 if (win[0] + win[10]) == 0xFF else -1


def py_frame_push(state, byte):
    win = state["win"]
    if len(win) < 11:
        win.append(byte)
    else:
        win[:] = win[1:] + [byte]
    if len(win) != 11:
        return False, None
    state["frames"] += 1
    g = py_frame_gate(win)
    if g == 1:
        state["pass"] += 1
    else:
        state["fail"] += 1
    return True, g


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
    tmp = tempfile.mkdtemp(prefix="probe_r104_selftest_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_A_UART": "1", "D300_A_UART3": "1",
        "D300_A_UART3_FRAME": "1", "D300_A_UART3_FRAME_SELFTEST": "1",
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
                if txt.count("FR-UART3-FRAME-TEST:") >= len(FRAME_VEC) + 1:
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
    tests = [TEST_RE.match(l.strip()).groups() for l in lines if TEST_RE.match(l.strip())]
    slides = [SLIDE_RE.match(l.strip()).groups() for l in lines if SLIDE_RE.match(l.strip())]
    return {"tests": tests, "slides": slides}


def run_bridge(label, watch_a):
    bridge = d300_ab_bridge.SpiDuplexBridge(
        QEMU, FWA, FWB, runtime_a=2.45, runtime_b=9.5,
        watch_a=watch_a or None)
    res = bridge.run(label=label)
    lines = open(res["a_log"], errors="replace").read().splitlines() \
        if os.path.exists(res["a_log"]) else []
    frames = [FRAME_RE.search(l.strip()).groups() for l in lines if FRAME_RE.search(l.strip())]
    return {"res": res, "frames": frames}


def static_checks(rep):
    h = open(FRAMEH, encoding="utf-8").read()
    c = open(FRAMEC, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    m = open(MESON, encoding="utf-8").read()
    d = open(DEVENV, encoding="utf-8").read()
    de = open(DEVENV_EN, encoding="utf-8").read()

    decl = ["d300_uart3_frame_reset", "d300_uart3_frame_push",
            "d300_uart3_frame_gate", "d300_uart3_frame_selftest"]
    miss_h = [x for x in decl if x not in h]
    rep.check("静态:d300_uart3_frame.h 4 项声明齐全", not miss_h, miss_h)
    miss_c = [x for x in decl if f"{x}(" not in c]
    rep.check("静态:d300_uart3_frame.c 一手 Table 24-6/Fig.24-13/Table 24-12 与纯函数齐全",
              "Table 24-6" in c and "Fig.24-13" in c and "Table 24-12" in c
              and "0x0AD316" in c and not miss_c, miss_c)
    need_n = ['#include "d300_uart3_frame.h"', "int uart3_frame;",
              "D300Uart3Frame uart3_frame_st;",
              'd300_env_on("D300_A_UART3_FRAME")',
              'd300_env_on("D300_A_UART3_FRAME_LOG")',
              'd300_env_on("D300_A_UART3_FRAME_SELFTEST")',
              "IPC3-FRAME", "d300_uart3_frame_selftest();"]
    miss_n = [x for x in need_n if x not in n]
    rep.check("静态:nikon_d300.c 默认关 IPC3-FRAME 接线与自检齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart3_frame.c",
              "'d300_uart3_frame.c'" in m)
    for label, doc in (("device-env-vars.md", d), ("device-env-vars.en.md", de)):
        key = "D300_A_UART3_FRAME=1"
        rep.check(f"静态:{label} 同步 {key}", key in doc and "IPC3-FRAME" in doc)

    # 独立 Python 规格重放全部 10 条帧契约样例
    mism = []
    for tag, hx, exp in FRAME_VEC:
        win = list(bytes.fromhex(hx))
        st = {"win": [], "frames": 0, "pass": 0, "fail": 0}
        got_ready = False
        for b in win:
            got_ready, _ = py_frame_push(st, b)
        got = py_frame_gate(win)
        if got != exp or not got_ready:
            mism.append((tag, got, exp))
    rep.check("静态:独立 Python 规格重放 10 条帧契约样例 0 失配", not mism, mism)
    rep.check("静态:gate 1/0/-1 三态非恒真",
              py_frame_gate(list(bytes.fromhex("01000000000000000000fe"))) == 1
              and py_frame_gate(list(bytes.fromhex("01000000000000000100fe"))) == 0
              and py_frame_gate(list(bytes.fromhex("0100000000000000000001"))) == -1)

    # 连续两帧滑窗独立重放：22 字节 → 12 窗口
    st = {"win": [], "frames": 0, "pass": 0, "fail": 0}
    for f in ("01000000000000000000fe", "03000000000000000000fc"):
        for b in bytes.fromhex(f):
            py_frame_push(st, b)
    rep.check("静态:连续两帧滑窗 12 窗口 pass/fail 双态非恒真",
              st["frames"] == 12 and st["pass"] >= 1 and st["fail"] >= 1,
              st)


def dynamic_checks(rep):
    st = run_selftest()
    rep.check("动态:FR-UART3-FRAME-TEST 10 条样例逐条 PASS",
              len(st["tests"]) == len(FRAME_VEC)
              and all(t[5] == "PASS" for t in st["tests"]),
              f"rows={len(st['tests'])}")
    mism = []
    for (tag, hx, exp), t in zip(FRAME_VEC, st["tests"]):
        if t[0] != tag or t[1].lower() != hx or int(t[2]) != 1 \
                or int(t[3]) != exp or int(t[4]) != exp:
            mism.append((tag, t))
    rep.check("动态:10 条 C 自检样例与独立 Python 规格 0 失配", not mism, mism)
    rep.check("动态:连续滑窗样例 PASS 且 pass/fail 双态",
              len(st["slides"]) == 1 and st["slides"][0][3] == "PASS"
              and int(st["slides"][0][0]) == 12
              and int(st["slides"][0][1]) >= 1
              and int(st["slides"][0][2]) >= 1,
              st["slides"])

    # 真实双机自然 SPI 字节流（默认 X=0x01）
    on = run_bridge("r104_on", {
        "D300_A_UART3_FRAME": "1", "D300_A_UART3_FRAME_LOG": "1"})
    fr = on["frames"]
    rep.check("动态:真实双机自然 RX 字节流产生 IPC3-FRAME 行",
              on["res"]["error"] is None and len(fr) > 0 and len(on["res"]["cmd02_windows"]) > 0,
              f"frames={len(fr)} cmd02_windows={len(on['res']['cmd02_windows'])}")
    # 逐行按独立 Python 滑窗+校验门重放：首行先用其前 10 字节装填窗口，
    # 之后每行喂入该窗口的末字节（滑动 1 字节），核对 gate 与累计 pass/fail 一致。
    state = {"win": [], "frames": 0, "pass": 0, "fail": 0}
    mism, first_bytes, gate_vals = [], set(), set()
    for idx, (addr, hx, gate, frames, passes, fails) in enumerate(fr):
        if idx == 0:
            for k in range(0, 20, 2):
                py_frame_push(state, int(hx[k:k + 2], 16))
        ready, g = py_frame_push(state, int(hx[-2:], 16))
        if addr != "00090" or not ready or int(gate) != g \
                or int(frames) != state["frames"] \
                or int(passes) != state["pass"] or int(fails) != state["fail"]:
            mism.append((hx, gate, frames, passes, fails, state.copy()))
        first_bytes.add(hx[:2])
        gate_vals.add(int(gate))
    rep.check("动态:IPC3-FRAME 逐行独立滑窗+校验门重放 0 失配", not mism,
              mism[:3] if mism else f"rows={len(fr)}")
    rep.check("动态:自然流 gate 非恒真（通过 1 / 中间非零 0 双态）",
              len(gate_vals) >= 2 and 1 in gate_vals and 0 in gate_vals,
              sorted(gate_vals))
    rep.check("动态:自然流首字节非恒真", len(first_bytes) >= 2, sorted(first_bytes))
    rep.check("动态:自然流存在 gate=1 且 01 00×9 FE 通过 0x0AD316 契约帧",
              any(h == "01000000000000000000fe" and int(g) == 1
                  for (_, h, g, _, _, _) in fr),
              f"pass={state['pass']}")

    # 默认关零改动反事实
    off = run_bridge("r104_off", {"D300_A_UART3_FRAME_LOG": "1"})
    rep.check("动态:默认关 + _FRAME_LOG=1 同刺激 0 条 IPC3-FRAME",
              off["res"]["error"] is None and len(off["frames"]) == 0,
              f"frames={len(off['frames'])}")

    return {"on_frames": len(fr), "on_gates": sorted(gate_vals),
            "on_firsts": sorted(first_bytes), "on_pass": state["pass"],
            "on_fail": state["fail"], "off_frames": len(off["frames"])}


def main():
    if not (os.path.exists(QEMU) and os.path.exists(FWA) and os.path.exists(FWB)):
        print("缺 QEMU 或固件镜像", QEMU, FWA, FWB)
        return 2
    rep = Report()
    static_checks(rep)
    dyn = dynamic_checks(rep)
    passed, total = rep.save()
    print(f"PROBE R104: {passed}/{total} PASS")
    if dyn:
        print("DYN:", json.dumps(dyn, ensure_ascii=False))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
