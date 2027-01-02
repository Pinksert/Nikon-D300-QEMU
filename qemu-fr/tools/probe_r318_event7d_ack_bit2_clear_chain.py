#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 318（P1 §1，承接 R316/R317）：`[0x3F409].bit2` 快速清除路径闭包。

R316 观测到外部 UART0 `"SS"` 让 `[0x3F409].bit2` 置位后约百余条指令即被
`0x888E4 bandl #0xB` 清除；R317 将其列为待查的“快速清 bit2 调度来源”。
本轮纯只读闭合该来源：

  * `0x8884A` 是同步事件码 0x7D 投递/确认助手：清 flag8 的 bit13/14
    (`sys_clr_flg(8, 0xFFFF9FFF)`)，以 `r4 = arg5 = 0x7D, r5 = 0` 调
    `0x89724` 投递事件码 0x7D；按 `arg4=r9` 为 1/2 分别写侧带标记
    （`[0x3F5CD]`、`[0x3F8C7].bit6` / `[0x3F4C8]`、`[0x3F8CE].bit4`），
    随后 `sys_wai_flg(flag8, 0x6000, mode=2)` 等待 bit13/14，醒来再次清
    flag8 bit13/14，最后到 `0x888E0/0x888E4` 对 `[0x3F409]` 做
    `bandl #0xB`（mask `0xFB`，只清 bit2），再 `call 0x888F0` 尾清理返回。
  * 全镜像对 `0x8884A` 的直接调用点恰 3 处：`0x88814`、`0x88842` 之前
    `ldi:8 #0x2,r4`；唯一 `0x88A10` 之前 `ldi:8 #0x1,r4`，延迟槽
    `0x88A12 ldi:8 #0x7D,r5`。`0x88A10` 位于函数切片
    `0x889E0..0x88A22`：`0x889E0 st dr1` 后测 `[0x3F5D5].bit0`，两条分支
    （偶发 0x89724 投递）均汇入 `0x88A0E ldi #1,r4` / `0x88A10 call 0x8884A`。
  * 全镜像直接寻址 `[0x3F409]` 的位操作包含 `borl #0x4`（置 bit2，
    0x89744/0x89756）与 `bandl #0xB`（清 bit2，含 0x888E4）；无 stb 写。
    纯函数语义：`bandl #0xB` 对 0x04→0x00、0x08→0x08、0x24→0x20、
    0xFF→0xFB（高半字节保留，仅清 bit2），改掩码 `#0x7` 则 0x04→0x04，
    证明断言非恒真。

真实 QEMU 对照（D0/D1 各 12 s 并行；仅只读 watch + 3 个 PC 采样）：
  * D0：`D300_A_UART=1` 仅 UART0 socket；PC `0x8884A/0x88A10/0x888BE`
    均 0，`uart_raise=0`，`[0x3F409]` 仅开机同值零初始化。
  * D1：叠加 `D300_A_UART0_IRQ=1` + 3.0 s 外部 AF_UNIX 串口 `"SS"`；
    `[0x3F409]` 置 0x04（0x89756）→ 0x00（0x888E4），窗口内先命中
    `0x88A10`（r4=1）→ `0x8884A`（r4=1,r5=0x7D）→ `0x888BE`（wait_stage），
    同时 `[0x3F5CC]` 0x49→0x7D（0x89732）、`[0x3FE6A]` 0x10→0（0x8973E）
    与 `[0x3F409]` 0x04→0x04（0x89744）落在该窗口，闭合“同步事件确认后
    正常清理 bit2”的完整因果链。
  * 纯只读取证：不改 C/H、不新增 env、不写自然 RAM、不伪造 flag/IRQ/poke。

运行（WSL/Linux）：
    python3 -u qemu-fr/tools/probe_r318_event7d_ack_bit2_clear_chain.py
"""
import json
import os
import re
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = (REPO / "results" / "analysis" / "artifacts" /
       "r318_event7d_ack_bit2_clear_chain")
OUT = ART / "r318_event7d_ack_bit2_clear_chain.json"
RUNTIME = 12.0

CLEANUP_ENTRY = 0x08884A
CALLSITE_88A10 = 0x088A10
WAIT_STAGE = 0x0888BE
HANDLER_887A8 = 0x0887A8
WATCH_ADDRS = (0x3F409, 0x3F5CC, 0x3F5D4, 0x3FE6A, 0x3F405, 0x3F04A)

WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9a-f]+) size=(\d+) old=([0-9a-f]+) "
    r"new=([0-9a-f]+).*?pc=0x([0-9a-f]+)", re.I)
REG_PC_RE = re.compile(r"FR: REG pc=0x([0-9a-f]+)", re.I)
STEPS_RE = re.compile(r"steps=(\d+)")
REG_RE = re.compile(r"\br(\d+)=0x([0-9a-f]+)", re.I)


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:7000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""),
              flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _disasm(lo, hi):
    fr_dis.ANNOTATE = True
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _scan_callers(lines, target):
    """从全镜像线性反汇编中提取直接 call 到 target 的调用点。"""
    key = "-> 0x%06x" % target
    sites = []
    for line in lines:
        if key in line and "call" in line:
            sites.append(int(line.split()[0], 16))
    return sorted(sites)


def _scan_byte_ops(lines, addr):
    """保守扫描全镜像中经 ldi:20 #addr 直接寻址该字节的位操作与 stb 写者。"""
    bit_ops = set()
    bit_op_sites = []
    stores = []
    pat_ldi = re.compile(r"^([0-9a-f]{8}).*\bldi:20   #0x%x, (r\d+)\b" %
                         addr)
    for i, line in enumerate(lines):
        m = pat_ldi.search(line)
        if not m:
            continue
        reg = m.group(2)
        for j in range(i + 1, min(len(lines), i + 30)):
            l2 = lines[j]
            if re.search(r"\bldi:20.* " + reg + r"\b", l2):
                break
            if re.search(r"\b(ret|jmp)\b", l2):
                break
            mb = re.search(
                r"^([0-9a-f]{8}).*\b(bandl|bandh|borl|borh|beorl|beorh|"
                r"btstl|btsth)\s+#(0x[0-9a-f]+), " + reg + r"\b", l2)
            if mb:
                key = (mb.group(2), mb.group(3))
                bit_ops.add(key)
                bit_op_sites.append((mb.group(1), key[0], key[1]))
            if re.search(r"\bstb?\s+" + reg + r",", l2):
                stores.append(l2.strip())
    return sorted(bit_ops), sorted(bit_op_sites), stores


def _bandl_byte(old, imm):
    """FR `bandl #imm,Ri` 语义：mask=(imm&0xF)|0xF0，保高半字节。"""
    return old & (((imm & 0x0F) | 0xF0) & 0xFF)


def _ack_clear_byte(arg4, arg5, old):
    """0x8884A 仅在 r4=1 且 r5=0x7D 的确认路径上清 [0x3F409].bit2。"""
    if arg4 != 1 or arg5 != 0x7D:
        return None
    return _bandl_byte(old, 0x0B)


def _parse_watch(path):
    events = []
    if not os.path.exists(path):
        return events
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = WATCH_RE.search(line)
        if not m:
            continue
        events.append({
            "step": int(m.group(1)),
            "addr": int(m.group(2), 16),
            "size": int(m.group(3)),
            "old": int(m.group(4), 16),
            "new": int(m.group(5), 16),
            "pc": int(m.group(6), 16),
        })
    return events


def _parse_regs(lines, pcs):
    events = []
    for line in lines:
        m = REG_PC_RE.search(line)
        if not m:
            continue
        pc = int(m.group(1), 16)
        if pc not in pcs:
            continue
        ms = STEPS_RE.search(line)
        if not ms:
            continue
        regs = {int(k): int(v, 16) for k, v in REG_RE.findall(line)}
        events.append({"pc": pc, "steps": int(ms.group(1)), "regs": regs})
    return events


def _run(label, uart0_irq=False, inject_delay=None, payload=b"SS",
         runtime=RUNTIME):
    td = Path("/tmp") / ("r318_" + label)
    td.mkdir(exist_ok=True)
    sp = str(td / "u0.sock")
    if os.path.exists(sp):
        os.remove(sp)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sp)
    srv.listen(2)
    srv.settimeout(25.0)
    conns = []

    def serve():
        try:
            c, _ = srv.accept()
            conns.append(c)
            c.settimeout(0.2)
            if inject_delay is not None:
                time.sleep(inject_delay)
                c.sendall(payload)
            while True:
                if not c.recv(4096):
                    break
        except OSError:
            pass

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wlog = "/tmp/r318_watch_%s.log" % label
    if os.path.exists(wlog):
        os.remove(wlog)
    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1",
        "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_UART": "1", "D300_A_UART_SOCK": sp,
        "D300_WATCH": ",".join("0x%X" % a for a in WATCH_ADDRS),
        "D300_WATCH_LEN": "1", "D300_WATCH_LOG": wlog,
    })
    if uart0_irq:
        wa["D300_A_UART0_IRQ"] = "1"
    ag = p208._clean_globals(CLEANUP_ENTRY) + [
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % CALLSITE_88A10,
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % WAIT_STAGE,
        "-global", "fr-cpu.reglog-max=100000",
    ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA,
                        str(REPO / "data" / "B3000111.bin"),
                        runtime_b=runtime, reg_pc="0x%X" % CLEANUP_ENTRY,
                        a_globals=ag, watch_a=wa, watch_b=wb, a_debug="unimp")
    r = b.run(label=label)
    time.sleep(0.6)
    lines = Path(r["a_log"]).read_text(encoding="utf-8",
                                       errors="replace").splitlines()
    pcs = (CLEANUP_ENTRY, CALLSITE_88A10, WAIT_STAGE)
    pc_counts = {hex(p): 0 for p in pcs}
    regs = _parse_regs(lines, pcs)
    for e in regs:
        pc_counts[hex(e["pc"])] += 1
    uart_raise = [l[:200] for l in lines
                  if "raise rx irq vec=0x1b" in l.lower()]
    watch = _parse_watch(wlog)
    for c in conns:
        c.close()
    srv.close()
    return {
        "label": label,
        "uart0_irq": uart0_irq,
        "inject_delay": inject_delay,
        "payload": payload.hex() if inject_delay is not None else None,
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"),
        "pc_counts": pc_counts,
        "uart_raise_count": len(uart_raise),
        "uart_raise_sample": uart_raise[:4],
        "reg_events": regs[:80],
        "watch_events": watch,
    }


def static_checks(rep, out):
    print("== 静态：0x8884A 同步事件 0x7D 确认 → 0x888E4 清 "
          "`[0x3F409].bit2` ==", flush=True)
    all_lines = _disasm(BASE, BASE + len(FW.read_bytes()))
    ack = _disasm(0x08884A, 0x088900)
    f89 = _disasm(0x0889E0, 0x088A24)
    tail = _disasm(0x0887C0, 0x0888F0)
    hdr = _disasm(0x088FE0, 0x088820)
    ops, sites, stores = _scan_byte_ops(all_lines, 0x3F409)
    x_8884a = _scan_callers(all_lines, 0x08884A)
    x_889e0 = _scan_callers(all_lines, 0x0889E0)
    x_887a8 = _scan_callers(all_lines, 0x0887A8)
    out["static"] = {
        "ack": ack, "f89": f89, "tail": tail, "ops": ops,
        "sites": sites, "stores": stores, "x_8884a": [hex(x) for x in x_8884a],
        "x_889e0": [hex(x) for x in x_889e0],
        "x_887a8": [hex(x) for x in x_887a8],
    }

    rep.check(
        "静态 S1：0x8884A 是同步事件 0x7D 投递/确认助手——清 flag8 bit13/14 "
        "(`sys_clr_flg(8,0xFFFF9FFF)`)，以 arg5(r6) 调 0x89724（r5=0），"
        "按 arg4(r9)=1/2 分别写侧带标记后于 0x888BE 汇合，"
        "`sys_wai_flg(flag8,0x6000,mode=2)` 等待并再次清 flag8 bit13/14，"
        "最后 0x888E0/0x888E4 对 `[0x3F409]` 执行 `bandl #0xB` 并 call 0x888F0",
        _has(ack, 0x088850, "mov      r5, r6")
        and _has(ack, 0x088852, "mov      r4, r9")
        and _has(ack, 0x088860, "ldi:8    #0x8, r4")
        and _has(ack, 0x088862, "ldi:32   #0xffff9fff, r5")
        and _has(ack, 0x088868, "ldi:8    #0xd1, r12")
        and _has(ack, 0x08886c, "int      #0x40")
        and _has(ack, 0x088870, "ldi:20   #0x89724, r12")
        and _has(ack, 0x088874, "call:d   r12")
        and _has(ack, 0x088876, "ldi:8    #0x0, r5")
        and _has(ack, 0x088878, "cmp      #0x1, r9")
        and _has(ack, 0x08887a, "beq")
        and _has(ack, 0x08887c, "cmp      #0x2, r9")
        and _has(ack, 0x08887e, "beq")
        and _has(ack, 0x088880, "bra")
        and _has(ack, 0x0888be, "ldi:8    #0xd2, r12")
        and _has(ack, 0x0888c2, "ldi:20   #0x6000, r6")
        and _has(ack, 0x0888c8, "ldi:8    #0x8, r5")
        and _has(ack, 0x0888ca, "ldi:8    #0x2, r7")
        and _has(ack, 0x0888ce, "int      #0x40")
        and _has(ack, 0x0888d2, "ldi:32   #0xffff9fff, r5")
        and _has(ack, 0x0888d8, "ldi:8    #0xd1, r12")
        and _has(ack, 0x0888da, "ldi:8    #0x8, r4")
        and _has(ack, 0x0888de, "int      #0x40")
        and _has(ack, 0x0888e0, "ldi:20   #0x3f409, r0")
        and _has(ack, 0x0888e4, "bandl    #0xb, r0")
        and _has(ack, 0x0888e6, "call     op5=0, *8")
        and _has(ack, 0x0888e6, "0x0888f0")
        and _has(ack, 0x0888ee, "ret"),
        {"ack": ack})

    # 三个直接调用点的 r4/r5 约定：只有 0x88A10 传 r4=1，三处 r5 都为 0x7D。
    c_ok = (_has(tail, 0x088812, "ldi:8    #0x2, r4")
            and _has(tail, 0x088814, "call:d   op5=1")
            and _has(tail, 0x088814, "0x08884a")
            and _has(tail, 0x088816, "ldi:8    #0x7d, r5")
            and _has(tail, 0x088840, "ldi:8    #0x2, r4")
            and _has(tail, 0x088842, "call:d   op5=1")
            and _has(tail, 0x088842, "0x08884a")
            and _has(tail, 0x088844, "ldi:8    #0x7d, r5")
            and _has(f89, 0x088a0e, "ldi:8    #0x1, r4")
            and _has(f89, 0x088a10, "call:d   op5=1")
            and _has(f89, 0x088a10, "0x08884a")
            and _has(f89, 0x088a12, "ldi:8    #0x7d, r5")
            and _has(f89, 0x0889e0, "st       dr1")
            and _has(f89, 0x0889ea, "btstl    #0x1, r0")
            and _has(f89, 0x0889ec, "beq")
            and _has(f89, 0x0889ec, "0x088a0e")
            and _has(f89, 0x0889f4, "beq")
            and _has(f89, 0x0889f4, "0x088a0e"))
    rep.check(
        "静态 S2：全镜像直接 call 0x8884A 恰 3 处 "
        "{0x88814,0x88842,0x88A10}；0x88814/0x88842 前 `ldi #2,r4`，"
        "唯一 0x88A10 前 `ldi #1,r4`（延迟槽 0x88A12 装 r5=0x7D），"
        "位于 0x889E0 函数切片（st dr1 / `[0x3F5D5].bit0` 分支汇入 0x88A0E）",
        x_8884a == [0x88814, 0x88842, 0x88A10] and c_ok,
        {"x_8884a": [hex(x) for x in x_8884a], "c_ok": c_ok})

    rep.check(
        "静态 S3：全镜像直接寻址 `[0x3F409]` 位操作含置 bit2 `borl #0x4`"
        "（0x89744/0x89756）与清 bit2 `bandl #0xB`（含 0x888E4），无 stb 写；"
        "`bandl #0xB` mask=0xFB 仅清 bit2 保高半字节",
        ("borl", "0x4") in ops and ("bandl", "0xb") in ops
        and any(s[0] == "000888e4" and s[1] == "bandl" and s[2] == "0xb"
                for s in sites)
        and any(s[0] == "00089756" and s[1] == "borl" and s[2] == "0x4"
                for s in sites)
        and any(s[0] == "00089744" and s[1] == "borl" and s[2] == "0x4"
                for s in sites)
        and not stores,
        {"ops": ops, "sites": sites, "stores": stores[:5]})

    table = [hex(_bandl_byte(v, 0x0B)) for v in (0x00, 0x04, 0x08, 0x24, 0xFF)]
    wrong_mask = [hex(_bandl_byte(v, 0x07)) for v in (0x04, 0x08)]
    ack_tbl = [_ack_clear_byte(1, 0x7D, 0x04), _ack_clear_byte(2, 0x7D, 0x04),
               _ack_clear_byte(1, 0x49, 0x04), _ack_clear_byte(1, 0x7D, 0x08)]
    out["static"]["pure"] = {"bandl_b": table, "wrong_mask": wrong_mask,
                             "ack": [None if x is None else hex(x)
                                     for x in ack_tbl]}
    rep.check(
        "静态 S4：纯函数非恒真——`bandl #0xB`：0x00→0x00、0x04→0x00、"
        "0x08→0x08、0x24→0x20、0xFF→0xFB；改掩码 #0x7 则 0x04 保持 0x04；"
        "`_ack_clear_byte` 仅 r4=1&r5=0x7D 才返回清位结果，r4=2/r5=0x49 "
        "返回 None、old=0x08 保持 0x08",
        table == ["0x0", "0x0", "0x8", "0x20", "0xfb"]
        and wrong_mask == ["0x4", "0x0"]
        and ack_tbl == [0x00, None, None, 0x08],
        {"table": table, "wrong_mask": wrong_mask,
         "ack_tbl": out["static"]["pure"]["ack"]})


def _has_window_pair(run):
    ev = [e for e in run["watch_events"] if e["addr"] == 0x3F409]
    sets = [e for e in ev if e["pc"] == 0x89756 and e["old"] == 0
            and e["new"] == 0x04]
    clrs = [e for e in ev if e["pc"] == 0x888E4 and e["old"] == 0x04
            and e["new"] == 0]
    return bool(sets and clrs), sets, clrs


def dynamic_checks(rep, out):
    print("== 动态：D0/D1 各 12 s 并行（基础 UART0 / IRQ + 外部 SS 注入） ==",
          flush=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        f0 = pool.submit(_run, "r318_uart0_only", False, None, b"", RUNTIME)
        f1 = pool.submit(_run, "r318_irq_ss0", True, 3.0, b"SS", RUNTIME)
        d0 = f0.result()
        d1 = f1.result()
    attempts = 1
    out["runs"] = [d0, d1]
    out["d1_attempts"] = attempts

    rep.check(
        "动态 D1：D0/D1 phase=spi/error=None/b_count>10；D0 uart_raise=0、"
        "D1 uart_raise>0；D0 PC `0x8884A/0x88A10/0x888BE` 全 0，D1 三者"
        "均 >=1；D0 `[0x3F409]` 仅开机 0x80518 同值零初始化",
        all(r["phase"] == "spi" and r["error"] is None
            and (r["b_count"] or 0) > 10 for r in (d0, d1))
        and d0["uart_raise_count"] == 0 and d1["uart_raise_count"] > 0
        and all(v == 0 for v in d0["pc_counts"].values())
        and all(v >= 1 for v in d1["pc_counts"].values())
        and all(e["pc"] == 0x80518 and e["new"] == 0
                for e in d0["watch_events"] if e["addr"] == 0x3F409),
        {"d0": (d0["phase"], d0["error"], d0["b_count"],
                d0["uart_raise_count"], d0["pc_counts"]),
         "d1": (d1["phase"], d1["error"], d1["b_count"],
                d1["uart_raise_count"], d1["pc_counts"])})

    okpair, sets, clrs = _has_window_pair(d1)
    set_step = sets[0]["step"] if sets else None
    clr_step = clrs[-1]["step"] if clrs else None
    regs = d1["reg_events"]
    call_ev = [e for e in regs if e["pc"] == CALLSITE_88A10
               and set_step is not None and clr_step is not None
               and set_step < e["steps"] < clr_step]
    entry_ev = [e for e in regs if e["pc"] == CLEANUP_ENTRY
                and set_step is not None and clr_step is not None
                and set_step < e["steps"] < clr_step]
    wait_ev = [e for e in regs if e["pc"] == WAIT_STAGE
               and set_step is not None and clr_step is not None
               and set_step < e["steps"] < clr_step]
    c1 = call_ev[0] if call_ev else None
    e1 = entry_ev[0] if entry_ev else None
    w1 = wait_ev[0] if wait_ev else None
    seq_ok = (okpair and c1 and e1 and w1
              and set_step < c1["steps"] < e1["steps"] < w1["steps"] < clr_step
              and 1 <= (e1["steps"] - c1["steps"]) <= 10
              and 100 <= (clr_step - set_step) <= 1000
              and e1["regs"].get(4) == 1 and e1["regs"].get(5) == 0x7D
              and c1["regs"].get(4) == 1)
    out["sequence"] = {
        "set_step": set_step, "clear_step": clr_step,
        "call_step": c1["steps"] if c1 else None,
        "entry_step": e1["steps"] if e1 else None,
        "wait_step": w1["steps"] if w1 else None,
        "entry_r4": e1["regs"].get(4) if e1 else None,
        "entry_r5": e1["regs"].get(5) if e1 else None,
        "call_r4": c1["regs"].get(4) if c1 else None,
    }
    rep.check(
        "动态 D2：D1 `[0x3F409]` 0x00→0x04（0x89756）后在窗口内依次命中 "
        "0x88A10(r4=1) → 0x8884A(r4=1,r5=0x7D，间隔 1..10 步) → 0x888BE，"
        "随后 0x888E4 0x04→0x00（置位→清除 100..1000 步）；D0 无此序列",
        bool(seq_ok) and not _has_window_pair(d0)[0],
        {"sequence": out["sequence"], "sets": len(sets), "clrs": len(clrs)})

    win = []
    if set_step is not None and clr_step is not None:
        win = [e for e in d1["watch_events"]
               if set_step <= e["step"] <= clr_step]
    f5cc = [e for e in win if e["addr"] == 0x3F5CC and e["old"] == 0x49
            and e["new"] == 0x7D and e["pc"] == 0x89732]
    f6a = [e for e in win if e["addr"] == 0x3FE6A and e["old"] == 0x10
           and e["new"] == 0 and e["pc"] == 0x8973E]
    f409_same = [e for e in win if e["addr"] == 0x3F409 and e["old"] == 0x04
                 and e["new"] == 0x04 and e["pc"] == 0x89744]
    d0_vals = sorted(set(e["new"] for e in d0["watch_events"]
                         if e["addr"] == 0x3F409))
    rep.check(
        "动态 D3：同一窗口内 `[0x3F5CC]` 0x49→0x7D（0x89732）、`[0x3FE6A]` "
        "0x10→0x00（0x8973E）与 `[0x3F409]` 0x04→0x04（0x89744）均出现，"
        "闭合 0x8884A 以 0x7D 调 0x89724 并随后清 bit2 的因果链；"
        "D0 `[0x3F409]` 观测值只有 {0x00}",
        bool(f5cc and f6a and f409_same) and d0_vals == [0x00],
        {"f5cc": [(hex(e["old"]), hex(e["new"]), hex(e["pc"]))
                  for e in f5cc],
         "f6a": [(hex(e["old"]), hex(e["new"]), hex(e["pc"]))
                 for e in f6a],
         "f409_same": len(f409_same), "d0_vals": [hex(v) for v in d0_vals]})

    cf_arg4_2 = _ack_clear_byte(2, 0x7D, 0x04)
    cf_wrong_mask = _bandl_byte(0x04, 0x07)
    cf_actual = _ack_clear_byte(
        out["sequence"].get("entry_r4") if out["sequence"].get("entry_r4") is not None else 2,
        out["sequence"].get("entry_r5") if out["sequence"].get("entry_r5") is not None else 0,
        0x04)
    out["counterfactual"] = {
        "force_r4_1_r5_7d": "0x0",
        "force_r4_2": None if cf_arg4_2 is None else hex(cf_arg4_2),
        "wrong_mask_0x7": hex(cf_wrong_mask),
        "observed_dynamic_entry": (None if cf_actual is None
                                   else hex(cf_actual)),
    }
    rep.check(
        "反事实 CF：纯函数在 r4=1,r5=0x7D,old=0x04 得 0x00；若走另两个调用点"
        "的 r4=2 则返回 None（不走清 bit2）；改掩码 #0x7 得 0x04 不清 bit2；"
        "动态实际入口 r4/r5 代入得 0x00，证断言非恒真",
        _ack_clear_byte(1, 0x7D, 0x04) == 0x00
        and cf_arg4_2 is None and cf_wrong_mask == 0x04
        and cf_actual == 0x00,
        out["counterfactual"])

    rep.note(
        "boundary",
        "R318 闭合 R316/R317 的快速清 bit2 来源：`0x8884A` 是同步事件码 0x7D "
        "投递/确认助手，先清 flag8 bit13/14 并以 r4=arg5=0x7D 调 0x89724，"
        "按 arg4=1/2 写侧带标记后 `sys_wai_flg(flag8,0x6000,mode=2)` 等待，"
        "醒来再次清 flag8 bit13/14，最后 `0x888E4 bandl #0xB` 清 "
        "`[0x3F409].bit2` 并 call 0x888F0。全镜像直接 call 0x8884A 恰 3 处，"
        "唯一传 r4=1 的是 0x889E0 函数切片内的 0x88A10（0x88814/0x88842 "
        "传 r4=2）。真实 D1 中 `[0x3F409]` 0→4（0x89756）→0（0x888E4）窗口"
        "内按步序命中 0x88A10(r4=1)→0x8884A(r4=1,r5=0x7D)→0x888BE，并伴随"
        "`[0x3F5CC]` 0x49→0x7D（0x89732）、`[0x3FE6A]` 0x10→0（0x8973E）、"
        "`[0x3F409]` 04→04（0x89744），证明 bit2 快速清除是同步 0x7D 确认"
        "完成后的正常清理，而非无关竞态；本轮不改 C/H/env，不宣称自然握手 "
        "ISR 或 A↔B 打通，P1 §1 仍 OPEN。")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 318, "checks": [], "info": []}
    print("== Round 318：同步事件 0x7D 确认后 `[0x3F409].bit2` 快速清除链闭包 ==",
          flush=True)
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["info"] = rep.info
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    passed = sum(1 for c in rep.checks if c["ok"])
    print("RESULT %d PASS / %d FAIL -> %s" %
          (passed, len(rep.checks) - passed, OUT), flush=True)
    return 0 if passed == len(rep.checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
