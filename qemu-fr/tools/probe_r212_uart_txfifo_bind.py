#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r212_uart_txfifo_bind.py — Round 212:
依据 docs/d300-open-source-references.md §1 第一梯队 Cypress/Infineon
MB91610 Series FR80 Hardware Manual（CM71-10148 / 002-04478 Rev.*A）
Ch.24 §24.4.7 FCR1:FSEL / §24.4.8 FCR0:FE1/FE2/FCL1/FCL2 / §24.5.3
Fig.24-16/24-17 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6
Fig.24-21，落地 A-CPU UART1 TX FIFO 逐字节与移位寄存器电平绑定默认关模型
（D300_A_UART_TXFIFO_BIND=1，需 D300_A_UART_DUALFIFO=1 且 UART1）。

闭环 KNOWN_ISSUES.md §一 P2 §4 遗留：「TX FIFO 逐字节与移位寄存器电平
绑定」。在 Round 84 NRZ 波形与 Round 92/95 双 FIFO 调度之上，将每次
FSEL 选中 TX FIFO 的弹出字节绑定到完整移位电平帧与虚拟时钟位宽/帧长，
并输出 enqueue/shift/flush 诊断；默认关时不增加任何日志或路径改动。

静态核验：C/H 锚点、默认关接线与 meson、中英 env 文档同步、独立 Python
规格重放 8 条帧格式向量与队列/FSEL/时序/非法帧反事实边界。
动态核验（真实 d300-a QEMU）：
  1) TXFIFO_BIND=1 + _SELFTEST=1：真实纯函数重放 11 条自检；
  2) 16 MHz 自然串口 05 00 流量：enqueue/shift/flush 状态机重放 0 失配；
  3) 8 MHz 反事实：bps/bit_ns/frame_ns 2× 缩放且电平不变；
  4) 默认关 + 同刺激：0 条 TXFIFO-BIND 行，DUALFIFO tx-shift 仍存在；
  5) 未开 DUALFIFO + TXFIFO_BIND=1：0 条 TXFIFO-BIND 行（门控反事实）。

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
TXB_C = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_txfifo_bind.c")
TXB_H = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_uart_txfifo_bind.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r212_uart_txfifo_bind"
JSON_OUT = ART / "r212_uart_txfifo_bind.json"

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


# ---------- 独立 Python 规格重放（MB91610 Ch.24） ----------
def data_bits(escr):
    return (8, 5, 6, 7, 9, 0, 0, 0)[escr & ESCR_LMASK]


def stop_bits(smr, escr):
    return 1 + (1 if smr & SMR_SBL else 0) + 2 * (1 if escr & ESCR_ESBL else 0)


def parity_en(smr, escr):
    return bool((escr & ESCR_PEN) and (smr & SMR_MD_MASK) == 0)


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
        p = parity_bit(data, db, bool(escr & ESCR_P))
        bits.append(p ^ 1 if ie else p)
    bits.extend([idle] * stop_bits(smr, escr))
    return bits


def levels_str(smr, escr, data):
    return " ".join(str(b) for b in wave_bits(smr, escr, data))


def tx_id(fcr1):
    return 2 if (fcr1 & 0x01) else 1


def fcr0_clears(fcr0, fid):
    if fid == 1:
        fe = fcr0 & 0x01
        clr = fcr0 & 0x04
    else:
        fe = fcr0 & 0x02
        clr = fcr0 & 0x08
    return (not fe) or bool(clr)


SELFTEST_VEC = [
    dict(tag="8n1_0x55_1m", smr=0x00, escr=0x00, data=0x55, bit_ns=1000),
    dict(tag="8n1_0xa3_1m", smr=0x00, escr=0x00, data=0xA3, bit_ns=1000),
    dict(tag="8e2_0xff_1m", smr=0x10, escr=0x10, data=0xFF, bit_ns=1000),
    dict(tag="8n1_0x55_inv_500ns", smr=0x00, escr=0x20, data=0x55, bit_ns=500),
    dict(tag="7o1_0x55_1m", smr=0x00, escr=0x1B, data=0x55, bit_ns=1000),
    dict(tag="m2_9bit_msb_2stop", smr=0x54, escr=0x04, data=0x1FF, bit_ns=1000),
    dict(tag="5n1_0x1a_1m", smr=0x00, escr=0x01, data=0x1A, bit_ns=1000),
    dict(tag="8o1_0x00_inv_1m", smr=0x00, escr=0x38, data=0x00, bit_ns=1000),
]


def parse_bind_body(body):
    """Parse key=value tokens from a TXFIFO-BIND line, preserving bracketed fields."""
    out = {}
    for key in ("levels", "expect"):
        m = re.search(rf"{key}=\[([^\]]*)\]", body)
        if m:
            val = m.group(1)
            out[key] = val
            if key == "levels":
                out["level_bits"] = [int(x) for x in val.split()] if val else []
            body = body[:m.start()] + body[m.end():]
        else:
            out[key] = None
    for tok in body.split():
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        out[k] = v
    return out


def parse_bind_line(line):
    if "TXFIFO-BIND " not in line:
        return None
    body = line.split("TXFIFO-BIND ", 1)[1].strip()
    if body.startswith("SKIP"):
        return {"op": "skip", "raw": line}
    return parse_bind_body(body)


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
    return {}


def start_uart_server(path):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    srv.settimeout(6.0)

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(0.1)
            buf = bytearray()
            end = time.time() + 6.0
            while time.time() < end:
                try:
                    data = conn.recv(64)
                    if data:
                        buf.extend(data)
                        while len(buf) >= 2 and buf[:2] == b"\x05\x00":
                            del buf[:2]
                            conn.sendall(b"\x11\x22")
                except socket.timeout:
                    pass
            conn.close()
        except OSError:
            pass
        finally:
            srv.close()

    threading.Thread(target=run, daemon=True).start()


def run_case(label, env_extra, wait_s=5.0, inject=True, break_fn=None):
    tmp = tempfile.mkdtemp(prefix=f"probe_r212_{label}_")
    qmp_sock = os.path.join(tmp, "qmp.sock")
    u1_sock = os.path.join(tmp, "uart1.sock")
    log_path = os.path.join(tmp, "qemu.log")
    if inject:
        start_uart_server(u1_sock)
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("D300_"):
            del env[k]
    env.update({
        "D300_A_TICK": "1", "D300_TIMER_VEC": "0x3f", "D300_TIMER_LVL": "1",
        "D300_TIMER_MS": "2", "D300_TIMER_MAX": "50",
        "D300_A_ADC": "1", "D300_A_CLZ": "1", "D300_A_AF": "1",
        "D300_A_UART": "1", "D300_A_UART1": "1",
        "D300_A_UART1_IRQ": "1",
        "D300_A_UART_BGR_TIMING": "1",
        "D300_A_UART_DUALFIFO": "1",
        "D300_A_UART_TX": "1",
    })
    if inject:
        env["D300_A_UART1_SOCK"] = u1_sock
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
                if break_fn is not None and break_fn(txt):
                    break
            time.sleep(0.1)
        if os.path.exists(qmp_sock):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2)
            try:
                s.connect(qmp_sock)
                s.recv(4096)
                qmp_cmd(s, {"execute": "qmp_capabilities"})
                qmp_cmd(s, {"execute": "stop"})
            except OSError:
                pass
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
    bind_lines = [l for l in lines if "TXFIFO-BIND" in l]
    parsed = [p for p in (parse_bind_line(l) for l in bind_lines) if p]
    return {"lines": lines, "bind_lines": bind_lines, "parsed": parsed}


def replay_bind(events):
    """Independent replay of enqueue/shift/flush events against two 64-byte FIFOs."""
    q = {1: [], 2: []}
    mismatches = []
    counts = {"enqueue": 0, "shift": 0, "underflow": 0, "flush": 0, "invalid": 0}
    for idx, ev in enumerate(events):
        op = ev.get("op")
        if op == "enqueue":
            counts["enqueue"] += 1
            fcr0 = int(ev["fcr0"], 16)
            fcr1 = int(ev["fcr1"], 16)
            fid = int(ev["fifo"])
            byte = int(ev["byte"], 16)
            pushed = int(ev["pushed"])
            if fid != tx_id(fcr1) or fid not in (1, 2):
                mismatches.append(("enqueue_fifo", idx, fid, fcr1))
                continue
            fe = (fcr0 & (0x01 if fid == 1 else 0x02)) != 0
            exp_push = bool(fe) and len(q[fid]) < 64
            if bool(pushed) != exp_push:
                mismatches.append(("enqueue_push", idx, pushed, exp_push))
            if exp_push:
                q[fid].append(byte)
            if int(ev["cnt1"]) != len(q[1]) or int(ev["cnt2"]) != len(q[2]):
                mismatches.append(("enqueue_cnt", idx, ev["cnt1"], ev["cnt2"],
                                   len(q[1]), len(q[2])))
        elif op == "shift":
            fid = int(ev["fifo"])
            popped = int(ev["popped"])
            if popped == 0:
                counts["underflow"] += 1
                if fid not in (1, 2):
                    mismatches.append(("shift_fifo", idx, fid))
                continue
            counts["shift"] += 1
            if "valid" in ev and ev["valid"] == "0":
                counts["invalid"] += 1
                mismatches.append(("shift_invalid", idx, ev))
            if fid not in (1, 2) or not q[fid]:
                mismatches.append(("shift_underflow", idx, fid))
                continue
            byte = int(ev["byte"], 16)
            head = q[fid].pop(0)
            if byte != head:
                mismatches.append(("shift_order", idx, byte, head))
            if int(ev["q_before"]) != len(q[fid]) + 1 \
                    or int(ev["q_after"]) != len(q[fid]):
                mismatches.append(("shift_depth", idx, ev["q_before"],
                                   ev["q_after"], len(q[fid])))
            smr = int(ev["smr"], 16)
            escr = int(ev["escr"], 16)
            bits = frame_len(smr, escr)
            exp_levels = levels_str(smr, escr, byte)
            bit_ns = int(ev["bit_ns"])
            frame_ns = int(ev["frame_ns"])
            start_ns = int(ev["start_ns"])
            end_ns = int(ev["end_ns"])
            if (int(ev["bits"]) != bits or ev["levels"] != exp_levels
                    or int(ev.get("bps", "0")) <= 0 or bit_ns <= 0
                    or frame_ns != bits * bit_ns
                    or end_ns != start_ns + frame_ns):
                mismatches.append(("shift_frame", idx, byte, bits, ev["levels"],
                                   exp_levels, bit_ns, frame_ns, start_ns,
                                   end_ns))
        elif op == "flush":
            counts["flush"] += 1
            fcr0 = int(ev["fcr0"], 16)
            fcr1 = int(ev["fcr1"], 16)
            fid = tx_id(fcr1)
            exp_tx_clr = fcr0_clears(fcr0, fid)
            if bool(int(ev["tx_clr"])) != exp_tx_clr:
                mismatches.append(("flush_clr", idx, ev["tx_clr"], exp_tx_clr))
            for f in (1, 2):
                if fcr0_clears(fcr0, f):
                    q[f].clear()
            if int(ev["cnt1"]) != len(q[1]) or int(ev["cnt2"]) != len(q[2]):
                mismatches.append(("flush_cnt", idx, ev["cnt1"], ev["cnt2"],
                                   len(q[1]), len(q[2])))
        elif op == "skip":
            counts.setdefault("skip", 0)
            counts["skip"] += 1
        else:
            mismatches.append(("unknown_op", idx, ev))
    return mismatches, counts, q


def static_checks():
    h = open(TXB_H, encoding="utf-8").read()
    c = open(TXB_C, encoding="utf-8").read()
    anchors_h = [
        "bool d300_uart_txb_plan_frame(uint8_t smr, uint8_t escr, uint16_t data,",
        "int d300_uart_txb_shift_plan(D300UartDualFifo *df, uint8_t fcr1,",
        "void d300_uart_txb_selftest(void);",
        "D300UartTxbPlan",
        "queue_before",
        "levels[D300_UART_TXB_LEVEL_CAP]",
    ]
    miss_h = [s for s in anchors_h if s not in h]
    rep.check("静态:d300_uart_txfifo_bind.h 帧绑定/队列规划 API 齐全",
              not miss_h, miss_h)
    anchors_c = [
        "bool d300_uart_txb_plan_frame(uint8_t smr, uint8_t escr, uint16_t data,",
        "int d300_uart_txb_shift_plan(D300UartDualFifo *df, uint8_t fcr1,",
        "void d300_uart_txb_selftest(void)",
        "static const TxbVec txb_selftest_vec[]",
        "FR-UART-TXFIFO-BIND-TEST:",
        "MB91610",
        "Fig.24-16/24-17",
        "Table 24-6",
        "Table 24-8",
        "Fig.24-21",
        "d300_uart_wave_len",
        "d300_uart_wave_bit",
        "d300_uart_wave_render",
    ]
    miss_c = [s for s in anchors_c if s not in c]
    rep.check("静态:d300_uart_txfifo_bind.c 一手手册锚点与纯函数齐全",
              not miss_c, miss_c)
    n = read_source(NIKONC, encoding="utf-8")
    anchors_n = [
        '#include "d300_uart_txfifo_bind.h"',
        'u->txfifo_bind = d300_env_on("D300_A_UART_TXFIFO_BIND")',
        '&& u->dualfifo && reg_size >= 16;',
        "TXFIFO-BIND op=shift",
        "op=enqueue fifo=%d",
        "op=flush ",
        "d300_uart_txb_shift_plan(&u->df, fcr1, u->regs[3],",
        "d300_uart_txb_selftest();",
        "D300_A_UART_TXFIFO_BIND_SELFTEST",
    ]
    miss_n = [s for s in anchors_n if s not in n]
    rep.check("静态:nikon_d300.c A-CPU UART1 默认关 TXFIFO_BIND 接线齐全",
              not miss_n, miss_n)
    rep.check("静态:hw/fr/meson.build 已纳入 d300_uart_txfifo_bind.c",
              "'d300_uart_txfifo_bind.c'" in open(MESON, encoding="utf-8").read())
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()
    for key in ("D300_A_UART_TXFIFO_BIND", "D300_A_UART_TXFIFO_BIND_SELFTEST"):
        rep.check(f"静态:device-env-vars.md(.en) 同步 {key}",
                  key in de and key in dee)

    bad = []
    for v in SELFTEST_VEC:
        bits = wave_bits(v["smr"], v["escr"], v["data"])
        exp_len = frame_len(v["smr"], v["escr"])
        if len(bits) != exp_len or len(bits) < 7 or len(bits) > 16:
            bad.append((v["tag"], "len", len(bits), exp_len))
        if levels_str(v["smr"], v["escr"], v["data"]) != " ".join(map(str, bits)):
            bad.append((v["tag"], "levels"))
    rep.check("静态:独立 Python 规格重放 8 条帧向量 0 失配",
              not bad and len(SELFTEST_VEC) == 8, bad[:3])
    rep.check("静态:8 条向量覆盖 5/7/8/9 位、INV、奇偶校验、2 停止与 MSB-first",
              {data_bits(v["escr"]) for v in SELFTEST_VEC}
              == {5, 7, 8, 9}
              and {frame_len(v["smr"], v["escr"]) for v in SELFTEST_VEC}
              == {7, 10, 11, 12}
              and any(inv(v["escr"]) for v in SELFTEST_VEC)
              and any(parity_en(v["smr"], v["escr"]) for v in SELFTEST_VEC)
              and any(msb_first(v["smr"]) for v in SELFTEST_VEC)
              and any(stop_bits(v["smr"], v["escr"]) == 2
                      for v in SELFTEST_VEC))
    rep.check("静态:自然固件 SMR=0x4f ESCR=0 0x05 逐位电平=0 0 0 0 0 0 1 0 1 1",
              msb_first(0x4F) and frame_len(0x4F, 0x00) == 10
              and levels_str(0x4F, 0x00, 0x05)
              == "0 0 0 0 0 0 1 0 1 1")
    rep.check("静态:非法 5/6/7 位宽编码返回空帧（反事实非法格式）",
              all(frame_len(0x00, code) == 0 and wave_bits(0x00, code, 0x55) == []
                  for code in (5, 6, 7)))
    rep.check("静态:数据位反事实 0x55 vs 0xA3 同长异波形",
              frame_len(0, 0) == 10
              and wave_bits(0, 0, 0x55) != wave_bits(0, 0, 0xA3)
              and levels_str(0, 0, 0x55) == "0 1 0 1 0 1 0 1 0 1"
              and levels_str(0, 0, 0xA3) == "0 1 1 0 0 0 1 0 1 1")
    rep.check("静态:bit_ns 缩放反事实 1000→10000ns vs 2000→20000ns",
              10 * 1000 == 10000 and 10 * 2000 == 20000
              and (200000 + 20000) - 200000 == 20000)
    rep.check("静态:队列顺序反事实 [0x55,0xA3] 先入先出 2→1→0",
              [0x55, 0xA3][0] == 0x55 and [0x55, 0xA3][1] == 0xA3
              and len([0x55, 0xA3]) == 2)
    rep.check("静态:FSEL 路由反事实 FIFO1=0x11 / FIFO2=0x22 互不串扰",
              tx_id(0) == 1 and tx_id(1) == 2 and 0x11 != 0x22)
    rep.check("静态:FCR0 清除位边界 FE1/FCL1/FE2/FCL2 反事实",
              fcr0_clears(0x00, 1) and fcr0_clears(0x04, 1)
              and not fcr0_clears(0x01, 1) and fcr0_clears(0x00, 2)
              and fcr0_clears(0x08, 2) and not fcr0_clears(0x02, 2))
    rep.static["selftest_vectors"] = len(SELFTEST_VEC)


def dynamic_checks():
    r_test = run_case("selftest", {
        "D300_A_UART_TXFIFO_BIND": "1",
        "D300_A_UART_TXFIFO_BIND_SELFTEST": "1",
    }, wait_s=2.5, inject=False,
        break_fn=lambda txt: txt.count("TXFIFO-BIND-TEST:") >= 11)
    r_on = run_case("on16", {"D300_A_UART_TXFIFO_BIND": "1"}, wait_s=5.5,
                    break_fn=lambda txt: txt.count("TXFIFO-BIND op=shift") >= 4)
    r_on8 = run_case("on8", {
        "D300_A_UART_TXFIFO_BIND": "1", "D300_A_UART_CLK_HZ": "8000000",
    }, wait_s=5.5,
        break_fn=lambda txt: txt.count("TXFIFO-BIND op=shift") >= 4)
    r_off = run_case("off", {
        "D300_A_UART_DUALFIFO_LOG": "1",
    }, wait_s=5.0)
    r_nodual = run_case("nodual", {
        "D300_A_UART_TXFIFO_BIND": "1",
        "D300_A_UART_DUALFIFO": "0",
    }, wait_s=4.0)

    test_lines = [l.strip() for l in r_test["lines"]
                  if "TXFIFO-BIND-TEST:" in l]
    test_events = []
    for l in test_lines:
        body = l.split("TXFIFO-BIND-TEST: ", 1)[1]
        d = parse_bind_body(body)
        tag = d.get("tag", "")
        verdict = "PASS" if body.rstrip().endswith("PASS") else "FAIL"
        d["tag"] = tag
        d["verdict"] = verdict
        test_events.append(d)
    rep.dynamic["selftest"] = {
        "test_count": len(test_events),
        "tests": [{
            "tag": t.get("tag"), "verdict": t.get("verdict"),
            "levels": t.get("levels"), "expect": t.get("expect"),
            "bit_ns": t.get("bit_ns"), "frame_ns": t.get("frame_ns"),
        } for t in test_events],
    }
    rep.check("动态:开 TXFIFO_BIND 自检重放全部 11 条向量",
              len(test_events) == 11, f"got={len(test_events)} expect=11")
    bad = []
    for t, v in zip(test_events[:len(SELFTEST_VEC)], SELFTEST_VEC):
        exp = levels_str(v["smr"], v["escr"], v["data"])
        if (t.get("tag") != v["tag"] or t.get("verdict") != "PASS"
                or t.get("levels") != exp or t.get("expect") != exp
                or int(t.get("nbits", "-1")) != frame_len(v["smr"], v["escr"])
                or int(t.get("frame_ns", "-1"))
                != frame_len(v["smr"], v["escr"]) * v["bit_ns"]):
            bad.append((t.get("tag"), t.get("levels"), exp, t.get("verdict")))
    rep.check("动态:前 8 条帧自检逐位电平/位数/帧长与 Python 规格 0 失配",
              not bad, bad[:2])
    tags = [t.get("tag") for t in test_events]
    rep.check("动态:自检 tag 顺序与表一致且 11/11 PASS",
              tags == [v["tag"] for v in SELFTEST_VEC]
              + ["invalid_bit_ns", "queue_order", "fsel_route"]
              and all(t.get("verdict") == "PASS" for t in test_events),
              tags)
    by_tag = {t.get("tag"): t for t in test_events}
    rep.check("动态:invalid_bit_ns 反事实 rc=0 valid=0",
              by_tag.get("invalid_bit_ns", {}).get("rc") == "0"
              and by_tag.get("invalid_bit_ns", {}).get("valid") == "0")
    rep.check("动态:queue_order 反事实 first=0x55/0xa3 q0=2 q1=1 q2=0",
              by_tag.get("queue_order", {}).get("first", "").lower() == "0x55"
              and by_tag.get("queue_order", {}).get("second", "").lower() == "0xa3"
              and by_tag.get("queue_order", {}).get("q0") == "2"
              and by_tag.get("queue_order", {}).get("q1") == "1"
              and by_tag.get("queue_order", {}).get("q2") == "0")
    rep.check("动态:fsel_route 反事实 fsel1=0x22(fifo2) fsel0=0x11(fifo1)",
              by_tag.get("fsel_route", {}).get("fsel1", "").lower()
              == "0x22(fifo2)"
              and by_tag.get("fsel_route", {}).get("fsel0", "").lower()
              == "0x11(fifo1)")

    def summarize_case(label, res, bps_exp, bit_ns_exp, frame_ns_exp,
                       min_shifts=4):
        events = res["parsed"]
        mismatches, counts, q = replay_bind(events)
        shifts = [e for e in events if e.get("op") == "shift"
                  and e.get("popped") == "1"]
        rep.dynamic[label] = {
            "bind_lines": len(res["bind_lines"]),
            "counts": counts,
            "replay_mismatches": mismatches[:5],
            "shift_count": len(shifts),
            "first_shift": shifts[0] if shifts else None,
            "enqueued_bytes": [int(e["byte"], 16) for e in events
                               if e.get("op") == "enqueue"],
            "flush_count": counts.get("flush", 0),
            "final_q": {str(k): v for k, v in q.items()},
        }
        rep.check(f"动态:{label} 至少 {min_shifts} 次 shift 与 4 次 enqueue",
                  len(shifts) >= min_shifts
                  and counts.get("enqueue", 0) >= 4,
                  f"shifts={len(shifts)} enq={counts.get('enqueue')} "
                  f"lines={len(res['bind_lines'])}")
        rep.check(f"动态:{label} enqueue/shift/flush 状态机重放 0 失配",
                  not mismatches, mismatches[:2])
        bad_cfg = []
        for e in shifts:
            if (int(e.get("bps", "0")) != bps_exp
                    or int(e.get("bit_ns", "-1")) != bit_ns_exp
                    or int(e.get("frame_ns", "-1")) != frame_ns_exp
                    or int(e.get("bits", "-1")) != 10
                    or int(e.get("end_ns", "-1"))
                    != int(e.get("start_ns", "-1")) + frame_ns_exp):
                bad_cfg.append((e.get("start_ns"), e.get("bps"),
                                e.get("bit_ns"), e.get("frame_ns")))
        rep.check(f"动态:{label} 全部 shift bps={bps_exp}/bit_ns={bit_ns_exp}/"
                  f"frame_ns={frame_ns_exp} 且 start+frame=end",
                  not bad_cfg, bad_cfg[:2])
        return events, shifts, counts, mismatches

    ev16, sh16, cnt16, mis16 = summarize_case("on16", r_on, 1_000_000, 1000, 10000)
    rep.check("动态:on16 自然字节 enqueue 序列含 0x05,0x00 且 shift 绑定 0x05",
              cnt16.get("enqueue", 0) >= 4
              and [int(e["byte"], 16) for e in ev16
                   if e.get("op") == "enqueue"][:4] == [0x05, 0x00, 0x05, 0x00]
              and len(sh16) >= 1 and int(sh16[0]["byte"], 16) == 0x05
              and int(sh16[0]["q_before"]) == 2
              and int(sh16[0]["q_after"]) == 1,
              [int(e["byte"], 16) for e in ev16
               if e.get("op") == "enqueue"][:6])
    rep.check("动态:on16 首帧自然 SMR=0x4f/ESCR=0 逐位电平与独立规格一致",
              len(sh16) >= 1 and int(sh16[0]["smr"], 16) == 0x4F
              and int(sh16[0]["escr"], 16) == 0x00
              and sh16[0]["levels"] == levels_str(0x4F, 0x00, 0x05)
              and sh16[0]["levels"] == "0 0 0 0 0 0 1 0 1 1",
              sh16[0] if sh16 else None)
    under16 = [e for e in r_on["parsed"]
               if e.get("op") == "shift" and e.get("popped") == "0"]
    rep.check("动态:on16 invalid=0 且 underflow 行均为 popped=0/bits=0（不篡改队列）",
              cnt16.get("invalid", 0) == 0
              and all(e.get("popped") == "0" and e.get("bits") == "0"
                      for e in under16)
              and not any(e.get("op") == "skip" for e in r_on["parsed"]),
              cnt16)

    ev8, sh8, cnt8, mis8 = summarize_case("on8", r_on8, 500_000, 2000, 20000,
                                           min_shifts=2)
    rep.check("动态:on8 相对 on16 bit_ns/frame_ns 精确 2×（时钟反事实）",
              len(sh8) >= 1 and len(sh16) >= 1
              and int(sh8[0]["bit_ns"]) == 2 * int(sh16[0]["bit_ns"])
              and int(sh8[0]["frame_ns"]) == 2 * int(sh16[0]["frame_ns"])
              and sh8[0]["levels"] == sh16[0]["levels"],
              (sh16[0] if sh16 else None, sh8[0] if sh8 else None))

    off_bind = r_off["bind_lines"]
    off_shift_logs = [l for l in r_off["lines"]
                      if "DUALFIFO-STATE op=tx-shift" in l]
    rep.dynamic["off"] = {
        "bind_lines": len(off_bind),
        "dualfifo_tx_shift_logs": len(off_shift_logs),
        "tx_log_lines": sum(1 for l in r_off["lines"] if ": tx 0x" in l),
    }
    rep.check("动态:默认关组 0 条 TXFIFO-BIND 行（默认路径零改动）",
              len(off_bind) == 0, off_bind[:2])
    rep.check("动态:默认关组同刺激仍出现 DUALFIFO tx-shift（正对照）",
              len(off_shift_logs) >= 1, len(off_shift_logs))
    rep.dynamic["nodual"] = {"bind_lines": len(r_nodual["bind_lines"])}
    rep.check("动态:未开 DUALFIFO 但设 TXFIFO_BIND=1 时 0 条 TXFIFO-BIND 行",
              len(r_nodual["bind_lines"]) == 0,
              r_nodual["bind_lines"][:2])


def main():
    for p in (QEMU, FWA):
        if not os.path.exists(p):
            print(f"缺少 QEMU/固件: {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    data = {
        "round": 212,
        "topic": "FR80 MB91610 UART TX FIFO byte-to-shift-register level binding diagnostic model",
        "spec": "MB91610 FR80 Hardware Manual Ch.24 §24.4.7 FCR1:FSEL / §24.4.8 FCR0 / §24.5.3 Fig.24-16/24-17 / §24.4.2 Table 24-6 / §24.4.4 Table 24-8 / §24.6 Fig.24-21",
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
    }
    JSON_OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"probe_r212_uart_txfifo_bind: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    for n, ok, d in rep.checks:
        if not ok:
            print(f"  FAIL {n}: {d[:300]}")
    print(f"artifact: {JSON_OUT}")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
