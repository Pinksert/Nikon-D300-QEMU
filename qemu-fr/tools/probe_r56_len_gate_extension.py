#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r56_len_gate_extension.py — Round 56: 闭环 R49 挂账「[0x41848] 末字节
累加致长度门失配：属固件本意还是模型/状态初始化问题」。

结论：A 侧 UART3 RX 长度门设计正确，[0x41848] 是「扩展长度计数器」：
  - 0x0ACFEE..0x0ACFF4 初始化 [0x41848] = 0x0002；
  - RX ISR state==1 时，若 count == len（[0x41844]，本场景=9），把该字节
    同时累加进 [0x4184C] 与 [0x41848]（16 位，0x0AD2EC..0x0AD2F6）；
  - 长度门 0x0AD304..0x0AD314 期望 count == len + [0x41848] - 1；
  - 校验门 0x0AD316..0x0AD324 期望累加和 [0x41A63] == 0xFF，否则
    0x0AD322 置 [0x41A56] |= 0x09 触发 RLT50 重试。

因此门限要求 11 字节帧 `X 00×9 Y`：`count==len` 处（第 10 字节）必须为
0x00（扩展长度增量 0，[0x41848] 保持 2），长度门目标 = 9+2-1 = 10 在第
11 字节命中，且 X+Y == 0xFF 通过校验：
  - R50/R53 全双工 SPI 桥：`X=0x01`（Clock 0 碰撞字节）、`Y=0xFE`（~0x01）
    → 0x01+0xFE=0xFF，命中 0x0AD316，通过后 B 进 st=0x07；
  - R49/R54/R55 串口 CTR 桥：直接转发 B 的 10 字节 `00×9 FE`，缺碰撞字节
    且 FE 错位落在 count==len 的扩展长度字段 → [0x41848] 0x0002+0x00FE
    = 0x0100，长度门目标 9+0x100-1=264 != 10 → 跳过校验段 → 重发 cmd 0x02；
  - R56 串口桥重映射：把 FE 改为 00 并追加 FF（等价补齐 11 字节 `00×10 FF`）
    → [0x41848] 保持 2、长度门命中 count=10、累加和 0xFF 通过校验。

动态（真实双机 QEMU，reglog-on-pc 无侵入，零内存覆盖、零时序扰动）：
  natural: [0x41A5E]=[1,2,2,2,2] 卡在 2，A 持续重发 cmd 0x02；
  rewrite: [0x41A5E]=[1,2,2,0,49] 脱离卡 2，0x0AD316 命中 r0=0xFF，
           A 停止重发 cmd 0x02，B 返回 cmd01 载荷。
由此定案：长度门失配是桥接字节流少 1 字节 / 错位导致的模型对齐问题，
而非 A 固件缺陷或状态初始化错误；R49 挂账闭环。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EMU_DIR = os.path.join(REPO, "emu")
for p in (HERE, EMU_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r56_len_gate_extension"
JSON_OUT = ART / "r56_len_gate_extension.json"

A_BASE = 0x80000
REG_41844 = 0x41844       # len（期望数据长度）
REG_41848 = 0x41848       # 扩展长度计数器（初值 2）
REG_4184A = 0x4184A       # 接收计数 count
REG_4184C = 0x4184C       # 另一累加计数（初值 [0x41844]+1）
REG_4184E = 0x4184E       # RX 读缓冲基址
REG_A163 = 0x41A63        # 8 位校验累加和
REG_A15B = 0x41A5B        # RX state（0/1/2）
REG_A15E = 0x41A5E        # 当前 TX 命令号
RX_BUF = 0x41952          # RX 写缓冲基址
GATE_LEN = 0x0AD304       # 长度门入口
GATE_CHK = 0x0AD316       # 校验门入口
REGLOG_CMD_PC = 0x0ACF0C  # ldub [0x41A5E], r0 —— 组帧读取命令号
RUNTIME_AFTER_B = 12.0
CMD02_MOSI = [0x02, 0x06, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0xE5, 0x00, 0x00]


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    def info(self, topic, msg):
        self.infos.append((topic, str(msg)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def u16(data, addr):
    return struct.unpack_from(">H", data, addr - A_BASE)[0]


def ldi20_refs(data, target):
    hi4 = (target >> 16) & 0xF
    lo = target & 0xFFFF
    hits = []
    for off in range(0, len(data) - 4, 2):
        w1, w2 = struct.unpack_from(">HH", data, off)
        if (w1 & 0xFF00) == 0x9B00 and (((w1 >> 4) & 0xF) == hi4) and w2 == lo:
            hits.append((A_BASE + off, w1 & 0xF))
    return hits


def gate_target(length, ext_init, ext_byte):
    ext_after = (ext_init + ext_byte) & 0xFFFF
    return length + ext_after - 1


def count_frames(mos, frame):
    return sum(1 for i in range(len(mos) - len(frame) + 1)
               if mos[i:i + len(frame)] == frame)


def static_checks():
    data = Path(FWA).read_bytes()
    refs_41848 = ldi20_refs(data, REG_41848)
    refs_41844 = ldi20_refs(data, REG_41844)
    refs_4184A = ldi20_refs(data, REG_4184A)
    refs_4184C = ldi20_refs(data, REG_4184C)
    rep.check("静态:[0x41848] 有 3 处 ldi:20 引用（初始化/RX poller/RX ISR）",
              len(refs_41848) == 3, [hex(p) for p, _ in refs_41848])
    rep.check("静态:0x0ACFEE 装载 [0x41848]、0x0AD26A poller、0x0AD2B4 ISR",
              set(p for p, _ in refs_41848) == {0x0ACFEE, 0x0AD26A, 0x0AD2B4})
    rep.check("静态:[0x41844] 含长度门 0x0AD304 与末字节段 0x0AD2DC",
              (0x0AD304, 12) in refs_41844 and (0x0AD2DC, 12) in refs_41844)
    rep.check("静态:[0x4184A] 含 RX ISR count 装载 0x0AD29C 与 poller 0x0AD264",
              (0x0AD29C, 8) in refs_4184A and (0x0AD264, 12) in refs_4184A)
    rep.check("静态:[0x4184C] 含初始化 0x0ACFFC 与末字节段 0x0AD294",
              (0x0ACFFC, 12) in refs_4184C and (0x0AD294, 9) in refs_4184C)
    rep.check("静态:0x0ACFEE/0x0ACFFC 两条 ldi:20 立即数分别为 0x41848/0x4184C",
              u16(data, 0x0ACFEE) == 0x9B4C and u16(data, 0x0ACFF0) == 0x1848
              and u16(data, 0x0ACFFC) == 0x9B4C and u16(data, 0x0ACFFE) == 0x184C)

    # 关键指令字逐条核验（不含 4 字节 ldi:20，已在上方单独断言）
    insns = {
        0x0ACFF2: 0xC020,      # ldi:8 #0x2,r0
        0x0ACFF4: 0x15C0,      # sth r12,r0 -> [0x41848]=2
        0x0AD000: 0xA420,      # add #0x2,r0
        0x0AD002: 0xA5F0,      # add2 #-1,r0
        0x0AD004: 0x15C0,      # sth r12,r0 -> [0x4184C]=[0x41844]+1
        0x0AD2B8: 0xA800,      # cmp #0,r0 (state==0)
        0x0AD2C2: 0xA810,      # cmp #1,r0 (state==1)
        0x0AD2CC: 0xA820,      # cmp #2,r0 (state==2)
        0x0AD2E0: 0xA640,      # add r4,r0
        0x0AD2E2: 0x16A0,      # stb r10,r0 -> [0x41A63]+=r4
        0x0AD2E8: 0xAA10,      # cmp r1,r0 (count==len?)
        0x0AD2EA: 0xE306,      # bne -> 0x0AD2F8
        0x0AD2EE: 0xA640,      # add r4,r0
        0x0AD2F0: 0x1590,      # sth r9,r0 -> [0x4184C]+=r4
        0x0AD2F4: 0xA640,      # add r4,r0
        0x0AD2F6: 0x15B0,      # sth r11,r0 -> [0x41848]+=r4
        0x0AD302: 0xEC2C,      # ble -> 0x0AD35C
        0x0AD30C: 0xA610,      # add r1,r0 -> len+[0x41848]
        0x0AD310: 0xA5F0,      # add2 #-1,r0
        0x0AD312: 0xAA01,      # cmp r0,r1
        0x0AD314: 0xE323,      # bne -> 0x0AD35C
        0x0AD318: 0xCFF1,      # ldi:8 #0xFF,r1
        0x0AD31A: 0xAA10,      # cmp r1,r0
        0x0AD322: 0x909A,      # borl #0x9,r10
        0x0AD35E: 0xA410,      # add #0x1,r0
        0x0AD360: 0x1580,      # sth r8,r0 -> [0x4184A]++
    }
    bad = [(hex(p), hex(u16(data, p)), hex(w)) for p, w in insns.items()
           if u16(data, p) != w]
    rep.check("静态:扩展长度链 26 条关键指令字逐条匹配", not bad, bad)
    rep.check("静态:RX 写缓冲 0x41952 与读缓冲 0x4184E 相差 260（解释补字节越界）",
              RX_BUF - REG_4184E == 260)

    # 三种帧格式的形式化门限
    len_v, init2 = 9, 2
    t_nat = gate_target(len_v, init2, 0xFE)
    t_spi = gate_target(len_v, init2, 0x00)
    t_rew = gate_target(len_v, init2, 0x00)
    rep.check("静态:自然 10 字节 FE 帧门限=264，与实际 count=10 失配",
              t_nat == 264 and t_nat != 10, t_nat)
    rep.check("静态:全双工 SPI 帧 `01 00×9 FE` 门限=10、校验 01+FE=0xFF",
              t_spi == 10 and (0x01 + 0xFE) == 0xFF, t_spi)
    rep.check("静态:重映射 11 字节 `00×10 FF` 门限=10、校验 00+FF=0xFF",
              t_rew == 10 and (0x00 + 0xFF) == 0xFF, t_rew)

    rep.static = {
        "a_base": hex(A_BASE), "gate_len": hex(GATE_LEN), "gate_chk": hex(GATE_CHK),
        "reglog_cmd_pc": hex(REGLOG_CMD_PC),
        "init_41848": 2, "init_4184C": "len+1", "len": len_v,
        "ext_init": init2,
        "formal": {
            "natural_FE_10B": {"ext_after": hex((init2 + 0xFE) & 0xFFFF),
                               "gate_target": t_nat, "actual_count": 10, "pass": False},
            "spi_duplex_11B": {"frame": "01 00*9 FE", "ext_after": 2,
                               "gate_target": t_spi, "sum": "0x01+0xFE=0xFF", "pass": True},
            "rewrite_11B": {"frame": "00*10 FF", "ext_after": 2,
                            "gate_target": t_rew, "sum": "0x00+0xFF=0xFF", "pass": True},
        },
        "refs_41848": [[hex(p), r] for p, r in refs_41848],
        "refs_41844": [[hex(p), r] for p, r in refs_41844],
    }


def run_pair(mode, reg_pc, extra_env_a=None):
    """真实双机 QEMU 一对；mode='natural' 原样转发，否则 FE->00+追加 FF。
    extra_env_a：Round 63 可选 A 侧环境变量透传（默认 None，零改动），
    用于验证 C 侧 D300_A_IPC_RESP_FIRST 帧重映射在 CTR 桥的效果。"""
    td = tempfile.mkdtemp(prefix="r56_")
    u1, u3, ctr = (os.path.join(td, x) for x in ("u1", "u3", "ctr"))
    la, lb = (os.path.join(td, x) for x in ("la", "lb"))
    stop = threading.Event()
    events = []
    conn_a, conn_b = [None], [None]
    a_sent = threading.Event()
    cmd02_seen = threading.Event()
    subst = [0]
    t0 = time.time()

    def ev(tag, data):
        events.append([round(time.time() - t0, 3), tag,
                       bytes(data).hex(" ") if isinstance(data, (bytes, bytearray)) else str(data)])

    def serve_u1():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u1); srv.listen(1); srv.settimeout(10.0)
        try:
            c, _ = srv.accept()
            time.sleep(1.0)
            for _ in range(7):
                if stop.is_set(): break
                try: c.sendall(b"\x55\x57")
                except OSError: break
                time.sleep(0.2)
            while not stop.is_set(): time.sleep(0.1)
            c.close()
        finally: srv.close()

    def serve_u3():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(u3); srv.listen(1); srv.settimeout(10.0)
        try:
            c, _ = srv.accept(); conn_a[0] = c; c.settimeout(0.05)
            while not stop.is_set():
                try:
                    data = c.recv(256)
                    if not data: break
                    ev("A->B", data)
                    if data: a_sent.set()
                    if b"\xe5" in data: cmd02_seen.set()
                    if conn_b[0]:
                        try: conn_b[0].sendall(data)
                        except OSError: pass
                except socket.timeout: pass
                except OSError: break
        finally:
            if conn_a[0]:
                try: conn_a[0].close()
                except OSError: pass
            srv.close()

    def serve_ctr():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(ctr); srv.listen(1); srv.settimeout(10.0)
        try:
            c, _ = srv.accept(); conn_b[0] = c; c.settimeout(0.05)
            n = 0
            while not stop.is_set():
                try:
                    data = c.recv(256)
                    if not data: break
                    ev("B->A(raw)", data)
                    for byte in data:
                        if not a_sent.is_set(): a_sent.wait(timeout=4.0)
                        out = byte
                        do_rw = (mode != "natural") and byte == 0xFE and cmd02_seen.is_set() and subst[0] < 4
                        if do_rw:
                            out = 0x00
                            subst[0] += 1
                            ev("REWRITE", "FE->00+FF")
                        if conn_a[0]:
                            try: conn_a[0].sendall(bytes([out]))
                            except OSError: pass
                        if do_rw and conn_a[0]:
                            time.sleep(0.02)
                            try: conn_a[0].sendall(b"\xff")
                            except OSError: pass
                            ev("REWRITE_EXTRA", "FF")
                        n += 1
                        if n == 1: time.sleep(0.05)
                except socket.timeout: pass
                except OSError: break
        finally:
            if conn_b[0]:
                try: conn_b[0].close()
                except OSError: pass
            srv.close()

    for fn in (serve_u1, serve_u3, serve_ctr):
        threading.Thread(target=fn, daemon=True).start()
    time.sleep(0.1)

    env_a = os.environ.copy()
    env_a.update(dict(
        D300_A_ADC="1", D300_A_TICK="1", D300_TIMER_VEC="0x2B", D300_TIMER_MS="2",
        D300_A_DISPATCH="1", D300_A_UART1="1", D300_A_UART1_IRQ="1", D300_A_UART1_SOCK=u1,
        D300_A_UART3="1", D300_A_UART3_IRQ="1", D300_A_UART3_TX_IRQ="1", D300_A_UART3_SOCK=u3,
        D300_A_D592="1", D300_A_AF="1", D300_A_XFER524="1", D300_A_XFER534="1",
        D300_A_RLT50="1", D300_A_RLT50_DELAY_US="500000", D300_A_RLT50_LOG="0",
        D300_A_TICK2="1", D300_TIMER2_VEC="0x13", D300_TIMER2_LVL="0x10",
        D300_TIMER2_MS="2400", D300_TIMER2_MAX="6",
    ))
    if extra_env_a:
        env_a.update(extra_env_a)
    env_b = os.environ.copy()
    env_b.update(dict(
        D300_DISPATCH="1", D300_EVT="1", D300_DONE="1",
        D300_CTR5C_SOCK=ctr, D300_CTR5C_BYTE_MODE="1",
        D300_CTR5C_IRQ_VEC="0x1b", D300_CTR5C_VEC20="1",
        D300_CTR5C_VEC20_LVL="0x08", D300_CTR5C_TX_IRQ="1", D300_FW_DEV="1",
    ))
    pa = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-bios", FWA, "-display", "none", "-serial", "none",
         "-D", la, "-d", "unimp", "-global", "fr-cpu.reglog-on-pc=%s" % reg_pc,
         "-global", "fr-cpu.reglog-max=16"],
        env=env_a, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pb = None
    err = None
    try:
        time.sleep(2.45)
        pb = subprocess.Popen(
            [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
             "-D", lb, "-d", "unimp"],
            env=env_b, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(RUNTIME_AFTER_B)
    except Exception as exc:  # noqa: BLE001
        err = str(exc)
    finally:
        stop.set()
        for p in (pa, pb):
            if p:
                p.terminate()
                try: p.wait(timeout=3)
                except Exception: p.kill()
    regs = []
    try:
        for line in open(la, errors="ignore"):
            if "FR: REG" not in line: continue
            m = re.search(r"r0=0x([0-9a-f]+).*?r9=0x([0-9a-f]+).*?r10=0x([0-9a-f]+).*?r11=0x([0-9a-f]+)", line)
            if m: regs.append(tuple(int(x, 16) for x in m.groups()))
    except OSError as exc:
        err = str(exc)
    shutil.rmtree(td, ignore_errors=True)
    return {"mode": mode, "reg_pc": reg_pc, "subst": subst[0], "regs": regs,
            "events": events, "error": err}


def dynamic_checks():
    missing = [label for label, p in (("QEMU", QEMU), ("FWA", FWA), ("FWB", FWB))
               if not os.path.exists(p)]
    if missing:
        rep.info("SKIP", "缺少 %s，动态用例跳过（仅静态）" % ",".join(missing))
        return

    rn = run_pair("natural", hex(REGLOG_CMD_PC))
    rw = run_pair("rewrite", hex(REGLOG_CMD_PC))
    rg = run_pair("rewrite", hex(GATE_CHK))

    def seq_cmd(r):
        return [v[0] for v in r["regs"]]

    def a2b(r):
        return [e[2] for e in r["events"] if e[1] == "A->B"]

    def b2a(r):
        return [e[2] for e in r["events"] if e[1] == "B->A(raw)"]

    seq_n, seq_w = seq_cmd(rn), seq_cmd(rw)
    a2b_n, a2b_w = a2b(rn), a2b(rw)
    b2a_n = " ".join(b2a(rn))

    rep.check("动态:三例均正常完成无异常", all(r["error"] is None for r in (rn, rw, rg)))
    rep.check("动态:natural 未改写字节（subst=0）", rn["subst"] == 0, rn["subst"])
    rep.check("动态:natural [0x41A5E] 锚点正确（r9=0x41A5E, r11=0x0E6908）",
              len(rn["regs"]) > 0 and all(v[1] == REG_A15E and v[3] == 0x0E6908 for v in rn["regs"]),
              len(rn["regs"]))
    rep.check("动态:natural [0x41A5E] 仅取 {1,2} 且稳定卡在 2",
              len(seq_n) >= 2 and set(seq_n) <= {1, 2} and seq_n.count(2) >= len(seq_n) / 2.0,
              seq_n)
    rep.check("动态:natural A 发出完整 cmd 0x02 帧",
              count_frames(a2b_n, CMD02_MOSI) >= 1 or " ".join(a2b_n).find("02 06 01 11") >= 0,
              a2b_n[:8])
    rep.check("动态:natural B->A 最终响应仍含末字节 fe", "fe" in b2a_n.split()[-3:],
              b2a_n.split()[-5:])

    rep.check("动态:rewrite 桥接确实执行 FE->00+FF 重映射（subst>=1）",
              rw["subst"] >= 1, rw["subst"])
    rep.check("动态:rewrite [0x41A5E] 锚点正确",
              len(rw["regs"]) > 0 and all(v[1] == REG_A15E and v[3] == 0x0E6908 for v in rw["regs"]),
              len(rw["regs"]))
    rep.check("动态:rewrite [0x41A5E] 脱离卡 2，出现非 {1,2} 的新命令号",
              len(seq_w) >= 3 and any(v not in (1, 2) for v in seq_w), seq_w)
    rep.check("动态:rewrite 与 natural 命令号序列不同（应答验收改变调度）",
              seq_w != seq_n, "%s vs %s" % (seq_w, seq_n))
    rep.check("动态:rewrite A->B 帧数少于 natural（停止无休止重发 cmd 0x02）",
              len(a2b_w) < len(a2b_n), "%d vs %d" % (len(a2b_w), len(a2b_n)))
    rep.check("动态:rewrite 校验门 0x0AD316 命中且 r0=0xFF、r10=0x41A63",
              len(rg["regs"]) >= 1 and any(v[0] == 0xFF and v[2] == REG_A163 for v in rg["regs"]),
              [(hex(v[0]), hex(v[2])) for v in rg["regs"][:8]])

    rep.dynamic = {
        "natural": {"subst": rn["subst"], "cmd_seq": seq_n,
                    "a2b_frames": a2b_n, "b2a_chunks": b2a(rn)},
        "rewrite": {"subst": rw["subst"], "cmd_seq": seq_w,
                    "a2b_frames": a2b_w, "b2a_chunks": b2a(rw)},
        "rewrite_gate": {"subst": rg["subst"],
                         "regs": [[hex(x) for x in v] for v in rg["regs"]]},
    }


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 56,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R56 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
