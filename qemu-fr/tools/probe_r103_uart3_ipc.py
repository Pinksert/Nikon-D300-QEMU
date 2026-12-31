#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r103_uart3_ipc.py — Round 103:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.2 Table 24-6（SMR:MD2MD1MD0=010 时钟同步、BDS、SCKE、SOE）、
§24.4.4 Table 24-8（ESCR:L2L1L0 数据位宽、INV、PEN）、
§24.4.1·§24.13.1 Table 24-18（SCR:UPCL/RIE/TIE/TBIE/RXE/TXE）、
§24.4.8 BGR（b=Φ/(v+1)），以及 Round 50/51/53/56/58 已确证的 A↔B
1 字节全双工 SPI 移位寄存器统一 11 字节帧契约 `X 00×9 Y`、`X+Y==0xFF`、
`frame[9]==0`，落地 A-CPU UART3（A↔B IPC 链路 0x90..0x97，vec 0x24）
寄存器配置与帧契约解码默认关纯函数模型（D300_A_UART3_IPC=1）。

闭环 R102 遗留「UART3（A↔B IPC 链路）SMR 字节视图仍沿用固件实测」，
直接服务 P1 §1 A↔B IPC 主线：R71–R102 的 FR80 精细模型均只接 UART1
（reg_size>=16），本模型首次把 UART3 IPC 物理端口寄存器配置锚定到同家族
一手规格并对照帧契约。

静态核验：C/H 锚点、接线与 meson、中英 env 文档同步、20 条手册/固件/反事实
样例独立 Python 规格重放 0 失配、role/bits/bps/flags/frame 正反事实非恒真。
动态核验（真实 d300-a QEMU）：
  1) D300_A_UART3_IPC=1 + _IPC_SELFTEST=1：20 条 FR-UART3-IPC-TEST 经真实纯函数重放；
  2) D300_A_UART3_IPC=1 + _IPC_LOG=1：客户机自然启动写 UART3 配置寄存器触发
     IPC3-CFG 行，逐行按独立纯函数重放 0 失配，bps/role/flags 非恒真；
  3) 默认关 + _IPC_LOG=1 + 同刺激：0 条 IPC3-CFG（默认路径零改动反事实）。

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
IPCC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart3_ipc.c")
IPCH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart3_ipc.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r103_uart3_ipc"
JSON_OUT = ART / "r103_uart3_ipc.json"

TEST_RE = re.compile(
    r"FR-UART3-IPC-TEST: (\S+) op=(\d+) smr=0x([0-9a-fA-F]{2}) "
    r"escr=0x([0-9a-fA-F]{2}) scr=0x([0-9a-fA-F]{2}) "
    r"bgr=0x([0-9a-fA-F]{4}) got=(\d+) exp=(\d+) (PASS|FAIL)"
)
CFG_RE = re.compile(
    r"FR-A-UART\[0x([0-9a-fA-F]{5})\]: IPC3-CFG "
    r"smr=0x([0-9a-fA-F]{2}) escr=0x([0-9a-fA-F]{2}) "
    r"scr=0x([0-9a-fA-F]{2}) bgr=0x([0-9a-fA-F]{4}) "
    r"role=(-?\d+) bits=(\d+) bps=(\d+) flags=0x([0-9a-fA-F]{2}) cksum=(\d)"
)


class Report:
    def __init__(self):
        self.rows = []

    def check(self, name, ok, detail=""):
        self.rows.append({"name": name, "ok": bool(ok), "detail": str(detail)})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    def save(self):
        ART.mkdir(parents=True, exist_ok=True)
        passed = sum(1 for r in self.rows if r["ok"])
        data = {"round": 103, "probe": "probe_r103_uart3_ipc.py",
                "passed": passed, "total": len(self.rows), "checks": self.rows}
        JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return passed, len(self.rows)


# ---------------- 独立 Python 一手规格纯函数（不调用 C 代码） ----------------
def py_smr_mode(smr):
    return (smr & 0xE0) >> 5


def py_fmt_data_bits(escr):
    return {0: 8, 1: 5, 2: 6, 3: 7, 4: 9}.get(escr & 0x07, 0)


def py_role(smr):
    if py_smr_mode(smr) != 2:
        return -1
    return 1 if (smr & 0x02) else 0


def py_frame_bits(smr, escr):
    if py_smr_mode(smr) != 2:
        return 0
    return py_fmt_data_bits(escr)


def py_bps(bgr, clk_hz=16000000):
    if bgr == 0 or clk_hz == 0:
        return 0
    return clk_hz // (bgr + 1)


def py_scr_flags(scr):
    return ((0x01 if scr & 0x80 else 0)
            | (0x02 if scr & 0x02 else 0)
            | (0x04 if scr & 0x01 else 0)
            | (0x08 if scr & 0x10 else 0)
            | (0x10 if scr & 0x08 else 0)
            | (0x20 if scr & 0x04 else 0))


def py_cksum_ok(x, y):
    return (x + y) == 0xFF


def py_frame_ok(frame, n):
    if n != 11:
        return 0
    if any(frame[i] != 0 for i in range(1, 10)):
        return 0
    return 1 if py_cksum_ok(frame[0], frame[10]) else 0


def py_frame_from_hex(h):
    if h is None:
        return [], 0
    return [int(h[i:i + 2], 16) for i in range(0, len(h), 2)], len(h) // 2


# 顺序与 d300_uart3_ipc.c 的 uart3_ipc_selftest_vec 一致
# (tag, op, smr, escr, scr, bgr, frame_hex, expect)
MANUAL_VEC = [
    ("fw_role_master",       0, 0x43, 0x80, 0x83, 0x0031, None, 1),
    ("fw_frame_bits_8",      1, 0x43, 0x80, 0x83, 0x0031, None, 8),
    ("fw_bgr_0031_320000",   2, 0x43, 0x80, 0x83, 0x0031, None, 320000),
    ("fw_scr_83_flags",      3, 0x43, 0x80, 0x83, 0x0031, None, 0x07),
    ("role_slave_scke0",     0, 0x41, 0x80, 0x83, 0x0031, None, 0),
    ("role_async_mode0",     0, 0x03, 0x80, 0x83, 0x0031, None, (1 << 64) - 1),
    ("role_mode4_i2c",       0, 0x83, 0x80, 0x83, 0x0031, None, (1 << 64) - 1),
    ("bits_escr_5",          1, 0x43, 0x81, 0x83, 0x0031, None, 5),
    ("bits_escr_9",          1, 0x43, 0x84, 0x83, 0x0031, None, 9),
    ("bits_escr_illegal",    1, 0x43, 0x85, 0x83, 0x0031, None, 0),
    ("bits_async_returns0",  1, 0x03, 0x80, 0x83, 0x0031, None, 0),
    ("bps_bgr0_stopped",     2, 0x43, 0x80, 0x83, 0x0000, None, 0),
    ("bps_bgr000f_1000000",  2, 0x43, 0x80, 0x83, 0x000f, None, 1000000),
    ("scr_rie_tie_bie",      3, 0x43, 0x80, 0x9F, 0x0031, None, 0x3F),
    ("scr_zero",             3, 0x43, 0x80, 0x00, 0x0031, None, 0x00),
    ("frame_01_00x9_fe",     4, 0, 0, 0, 0, "01000000000000000000fe", 1),
    ("frame_03_00x9_fc",     4, 0, 0, 0, 0, "03000000000000000000fc", 1),
    ("frame_bad_cksum",      4, 0, 0, 0, 0, "0100000000000000000001", 0),
    ("frame_nonzero_mid",    4, 0, 0, 0, 0, "01000000000000000001fe", 0),
    ("frame_short_10",       4, 0, 0, 0, 0, "010000000000000000fe", 0),
]


def py_expected(op, smr, escr, scr, bgr, frame_hex):
    frame, n = py_frame_from_hex(frame_hex)
    if op == 0:
        return py_role(smr) & ((1 << 64) - 1)
    if op == 1:
        return py_frame_bits(smr, escr)
    if op == 2:
        return py_bps(bgr)
    if op == 3:
        return py_scr_flags(scr)
    return py_frame_ok(frame, n)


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
    tmp = tempfile.mkdtemp(prefix=f"probe_r103_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
        "D300_A_UART": "1", "D300_A_UART1": "1", "D300_A_UART1_IRQ": "1",
        "D300_A_UART3": "1", "D300_A_UART3_IRQ": "1",
        "D300_A_UART_BGR_TIMING": "1",
    })
    for k in ("D300_A_UART3_IPC", "D300_A_UART3_IPC_LOG",
              "D300_A_UART3_IPC_SELFTEST"):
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
                if label == "selftest" and txt.count("FR-UART3-IPC-TEST:") >= len(MANUAL_VEC):
                    break
                if label == "on" and txt.count("IPC3-CFG ") >= 3:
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
    cfgs = [CFG_RE.search(l.strip()).groups() for l in lines if CFG_RE.search(l.strip())]
    return {"lines": lines, "tests": tests, "cfgs": cfgs}


def static_checks(rep):
    h = open(IPCH, encoding="utf-8").read()
    c = open(IPCC, encoding="utf-8").read()
    n = read_source(NIKONC, encoding="utf-8")
    m = open(MESON, encoding="utf-8").read()
    d = open(DEVENV, encoding="utf-8").read()
    de = open(DEVENV_EN, encoding="utf-8").read()

    decl = ["d300_uart3_ipc_role", "d300_uart3_ipc_frame_bits",
            "d300_uart3_ipc_bps", "d300_uart3_ipc_scr_flags",
            "d300_uart3_ipc_frame_cksum_ok", "d300_uart3_ipc_frame_ok",
            "d300_uart3_ipc_selftest"]
    miss_h = [x for x in decl if x not in h]
    rep.check("静态:d300_uart3_ipc.h 7 项声明齐全", not miss_h, miss_h)
    miss_c = [x for x in decl if f"{x}(" not in c]
    rep.check("静态:d300_uart3_ipc.c 一手 Table 24-6/24-8/Table 24-18/§24.4.8 与 6 纯函数+自检齐全",
              "Table 24-6" in c and "Table 24-18" in c and "0xFF" in c and not miss_c, miss_c)
    need_n = ['#include "d300_uart3_ipc.h"', "int uart3_ipc;",
              'd300_env_on("D300_A_UART3_IPC")', 'd300_env_on("D300_A_UART3_IPC_LOG")',
              'd300_env_on("D300_A_UART3_IPC_SELFTEST")',
              "IPC3-CFG", "d300_uart3_ipc_selftest();"]
    miss_n = [x for x in need_n if x not in n]
    rep.check("静态:nikon_d300.c 默认关 IPC3-CFG 接线与自检齐全", not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart3_ipc.c", "'d300_uart3_ipc.c'" in m)
    for label, doc in (("device-env-vars.md", d), ("device-env-vars.en.md", de)):
        key = "D300_A_UART3_IPC=1"
        rep.check(f"静态:{label} 同步 {key}", key in doc and "IPC3-CFG" in doc)

    # 独立 Python 规格重放全部 20 条手册/固件/反事实样例
    mism = []
    for (tag, op, smr, escr, scr, bgr, hx, exp) in MANUAL_VEC:
        got = py_expected(op, smr, escr, scr, bgr, hx)
        if got != exp:
            mism.append((tag, got, exp))
    rep.check("静态:独立 Python 规格重放 20 条 FR80 UART3 IPC 样例 0 失配", not mism, mism)
    rep.check("静态:role 主控/从属/非 mode2 三值非恒真",
              len({py_role(0x43), py_role(0x41), py_role(0x03)}) == 3)
    rep.check("静态:ESCR:L2L1L0 5/6/7/8/9 位宽与非法码非恒真",
              len({py_fmt_data_bits(x) for x in range(8)}) >= 5)
    rep.check("静态:BGR b=Φ/(v+1) 与 v=0 停计数非恒真",
              py_bps(0x0031) == 320000 and py_bps(0x000f) == 1000000 and py_bps(0) == 0)
    rep.check("静态:SCR 控制位紧凑编码 0x83=0x07 / 0x9F=0x3F 非恒真",
              py_scr_flags(0x83) == 0x07 and py_scr_flags(0x9F) == 0x3F and py_scr_flags(0) == 0)
    rep.check("静态:11 字节帧契约正反事实（正常/坏校验/中间非零/短帧）非恒真",
              py_frame_ok([0x01] + [0] * 9 + [0xFE], 11) == 1
              and py_frame_ok([0x01] + [0] * 9 + [0x01], 11) == 0
              and py_frame_ok([0x01] + [0] * 8 + [0x01, 0xFE], 11) == 0
              and py_frame_ok([0x01] + [0] * 8 + [0xFE], 10) == 0)


def dynamic_checks(rep):
    r_sel = run_case("selftest", {"D300_A_UART3_IPC": "1",
                                  "D300_A_UART3_IPC_SELFTEST": "1"})
    r_on = run_case("on", {"D300_A_UART3_IPC": "1", "D300_A_UART3_IPC_LOG": "1"})
    r_off = run_case("off", {"D300_A_UART3_IPC_LOG": "1"})

    rep.check("动态:开 D300_A_UART3_IPC_SELFTEST 自检 20 条全部存在",
              len(r_sel["tests"]) == len(MANUAL_VEC), f"got={len(r_sel['tests'])}")
    vec_by_tag = {v[0]: v for v in MANUAL_VEC}
    mism = []
    for t in r_sel["tests"]:
        tag, op, smr, escr, scr, bgr, got, exp, status = t
        v = vec_by_tag.get(tag)
        if v is None:
            mism.append((tag, "unknown_tag"))
            continue
        e = py_expected(v[1], v[2], v[3], v[4], v[5], v[6])
        if int(got) != e or int(exp) != e or status != "PASS":
            mism.append((tag, got, exp, e, status))
    rep.check("动态:20 条 FR-UART3-IPC-TEST 经真实纯函数 0 失配且全 PASS", not mism, mism)

    rep.check("动态:客户机自然写 UART3 配置寄存器触发 IPC3-CFG 行",
              len(r_on["cfgs"]) >= 3, f"lines={len(r_on['cfgs'])}")
    mism = []
    for c in r_on["cfgs"]:
        base, smr, escr, scr, bgr, role, bits, bps, flags, cksum = c
        exp = (py_role(int(smr, 16)), py_frame_bits(int(smr, 16), int(escr, 16)),
               py_bps(int(bgr, 16)), py_scr_flags(int(scr, 16)),
               1 if py_cksum_ok(0x01, 0xFE) else 0)
        got = (int(role), int(bits), int(bps), int(flags, 16), int(cksum))
        if base != "00090" or got != exp:
            mism.append((c, exp))
    rep.check("动态:全部 IPC3-CFG 行按 FR80 纯函数重放 0 失配", not mism, mism[:3])

    smrs = {c[1] for c in r_on["cfgs"]}
    bgrs = {c[4] for c in r_on["cfgs"]}
    reps = {c[7] for c in r_on["cfgs"]}
    rep.check("动态:客户机自然 UART3 SMR/BGR 多值非恒真",
              len(smrs) >= 2 and len(bgrs) >= 2 and "43" in smrs and "0031" in bgrs,
              f"smrs={sorted(smrs)} bgrs={sorted(bgrs)} bps={sorted(reps)}")
    rep.check("动态:客户机自然 SMR=0x43 解码 mode2 主控 role=1 bits=8 bps=320000 flags=0x07",
              any(c[1] == "43" and c[5] == "1" and c[6] == "8" and c[7] == "320000"
                  and c[8] == "07" for c in r_on["cfgs"]),
              f"sample={r_on['cfgs'][:2] if r_on['cfgs'] else []}")
    off_all = [l for l in r_off["lines"] if "IPC3-CFG " in l]
    rep.check("动态:默认关组 0 条 IPC3-CFG（默认 UART3 配置写路径逐字节零改动）",
              len(off_all) == 0, f"got={len(off_all)}")

    return {"selftest": len(r_sel["tests"]), "on_cfgs": len(r_on["cfgs"]),
            "off_cfgs": len(off_all)}


def main():
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA):
        print("缺 QEMU 或固件", file=sys.stderr)
        return 2
    rep = Report()
    static_checks(rep)
    dyn = dynamic_checks(rep)
    passed, total = rep.save()
    print(f"Summary: {passed}/{total} PASS; dyn={dyn}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
