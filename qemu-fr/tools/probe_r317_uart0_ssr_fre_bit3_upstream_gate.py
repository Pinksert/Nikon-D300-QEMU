#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 317（P1 §1，承接 R316）：`[0x3FE6A].bit3` 自然上游第二道硬门闭合。

R316 已证：0x4B 事件码的两条投递路径之一 `0x89D62` 由派发器 `0x80670
btsth #0x8` 按 `[0x3F405].bit7` 选择性调用，其首次置位 `0x88AE6` 需
UART0 `[0x60].bit4` 成立。R317 继续闭合 `0x89D62` 路径内部最后一跳：

  * `0x89D62` 清 `[0x3F405].bit7` 后，经 `[0x3F0EB].bit0`/`[0x3F5D3].bit3`
    和 `[0x3F5D3].bit0==0` 两门，再到 `0x89D84 ldi #0xe,r0` /
    `0x89D88 btstl #0x2,r0` 检查 `[0x0E].bit1`；
  * 仅 `[0x0E].bit1==1` 时 `0x89D8A bne:d -> 0x89DA4`（延迟槽 `0x89D8C
    ldub r8,r0` 先装 `[0x3FE68]` 计数），若计数 >=0xA 才在 `0x89DB8
    borl #0x8,r0` 置 `[0x3FE6A].bit3` 并经 `0x89DBC call 0x89724` 投递 0x4B；
  * 若 `[0x0E].bit1==0`，则走 `0x89D8C..0x89D9C` 计数递增并重装
    `[0x3F405].bit7`（计数 >0x17 时 `0x89D9E/0x89DA2` 清计数返回），永远
    到不了 `0x89DA8..0x89DB8` 的 bit3 置位/0x4B 投递段；延迟槽使 0x89DA4
    比较的是计数而非常量 0xE。
  * 全镜像直接寻址 `[0x0E]` 的位操作仅：置 bit3（`borl #0x8`）、清 bit3
    （`bandl #0x7`）、置 bit5（`borh #0x2`）、清 bit5（`bandh #0xd`）、
    测试 bit4（`btsth #0x1`）与唯一测试 bit1（`0x89D88 btstl #0x2`）；
    无任何置 bit1 的位写、无 `stb` 写；开机 `0x80174 ldi:8 #0x24` 经
    `0x80178 dmovb #14` 写入 0x24（bit1=0）。故 `[0x0E].bit1` 是静态不变 0。
  * `[0x60]` 是 A 侧 UART0 基址 0x60 的 SSR（`d300_a_uart.h` regs[0] SSR；
    FR80 MB91610 Ch.24 §24.4.3 Table 24-7 / `d300_uart_ore.h`：ORE=0x08
    bit3、FRE=0x10 bit4、PE=0x20 bit5、REC=0x80 bit7）；`0x88AD6 btsth #0x1`
    检查正是 SSR.FRE，`0x88AE6 borh #0x8` 仅在 FRE=1 时置 `[0x3F405].bit7`。
    `0x885A6` 同一 SSR 误码判据按 ORE→r4=2 / FRE→r4=3 / PE→r4=4 调 0x88452
    并在 `0x88606` 写 REC 清误码。

真实 QEMU 对照（2 组 12 s 并行，仅只读诊断 watch + 3 个 PC 采样）：
  * D0：`D300_A_UART=1` 仅 UART0 socket；D1：叠加 `D300_A_UART0_IRQ=1`
    + 3.0 s 外部 AF_UNIX 串口注入 `"SS"`。
  * 两组 `0x80670` 采样数千次且 r0 恒 0x3F405；`0x89D62`/`0x89DB8` 均 0；
    `[0x3F405]` 仅开机同值零初始化（0x80518），无 0x88AE6 置位；`[0x3FE68]`
    仅开机零初始化；`[0x3FE6A]` bit3 无置位；`[0x0E]` 活跃写值均保持
    bit1=0（含开机 0x24 与 0xDE8xx 写 0x04/0x0C/0x24/0x2C）。
  * 纯只读取证：不改 C/H、不新增 env、不写自然 RAM、不伪造 flag/IRQ/poke。

运行（WSL/Linux）：
    python3 -u qemu-fr/tools/probe_r317_uart0_ssr_fre_bit3_upstream_gate.py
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
       "r317_uart0_ssr_fre_bit3_upstream_gate")
OUT = ART / "r317_uart0_ssr_fre_bit3_upstream_gate.json"
RUNTIME = 12.0

DISPATCH_GATE = 0x080670
CALL_D62 = 0x089D62
BIT3_WRITER = 0x089DB8
WATCH_ADDRS = (0x0E, 0x3FE6A, 0x3F405, 0x3FE68, 0x3F5D3, 0x3F0EB,
               0x3F5CC)

WATCH_RE = re.compile(
    r"W step=(\d+) addr=0x([0-9a-f]+) size=(\d+) old=([0-9a-f]+) "
    r"new=([0-9a-f]+).*?pc=0x([0-9a-f]+)", re.I)
REG_PC_RE = re.compile(r"FR: REG pc=0x([0-9a-f]+)", re.I)
R0_RE = re.compile(r"\br0=0x([0-9a-f]+)", re.I)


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


def _rd32(addr):
    data = FW.read_bytes()
    return struct.unpack(">I", data[addr - BASE:addr - BASE + 4])[0]


def _scan_low_byte_ops(addr):
    """保守扫描全镜像中经 ldi:20 #addr 直接寻址该字节的位操作与 stb 写者。"""
    lines = _disasm(BASE, BASE + len(FW.read_bytes()))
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


def _sets_bit(mn, imm, bit):
    """FR 位指令写语义：l 用低 4 位掩码，h 用高 4 位左移 4；btst 只读。"""
    v = int(imm, 16) & 0x0F
    if mn == "borl":
        return bool(v & (1 << bit))
    if mn == "borh":
        return bool((v << 4) & (1 << bit))
    return False


def _ssr_error_code(ssr):
    """0x885C4..0x88600 分支：ORE(0x08)->2、FRE(0x10)->3、PE(0x20)->4。"""
    if ssr & 0x08:
        return 2
    if ssr & 0x10:
        return 3
    if ssr & 0x20:
        return 4
    return 0


def _f405_seed_by_ssr(ssr):
    """0x88AD6 btsth #0x1([0x60]) -> 0x88AE6 置 [0x3F405].bit7 仅需 FRE。"""
    return bool(ssr & 0x10)


def _d62_sets_bit3(f405, f0eb, f5d3, byte0e, counter):
    """0x89D62 单次派发到 0x89DB8 的纯函数（精确到关键掩码与延迟槽）。"""
    if not (f405 & 0x80):
        return False
    if not ((f0eb & 0x01) or (f5d3 & 0x08)):
        return False
    if f5d3 & 0x01:
        return False
    if not (byte0e & 0x02):
        return False
    return counter >= 0x0A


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


def _run(label, uart0_irq=False, inject_delay=None, payload=b"SS",
         runtime=RUNTIME):
    td = Path("/tmp") / ("r317_" + label)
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
    wlog = "/tmp/r317_watch_%s.log" % label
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
    ag = p208._clean_globals(DISPATCH_GATE) + [
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % CALL_D62,
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % BIT3_WRITER,
        "-global", "fr-cpu.reglog-max=100000",
    ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA,
                        str(REPO / "data" / "B3000111.bin"),
                        runtime_b=runtime, reg_pc="0x%X" % DISPATCH_GATE,
                        a_globals=ag, watch_a=wa, watch_b=wb, a_debug="unimp")
    r = b.run(label=label)
    time.sleep(0.6)
    lines = Path(r["a_log"]).read_text(encoding="utf-8",
                                       errors="replace").splitlines()
    pc_counts = {hex(DISPATCH_GATE): 0, hex(CALL_D62): 0,
                 hex(BIT3_WRITER): 0}
    disp_r0 = set()
    for line in lines:
        m = REG_PC_RE.search(line)
        if not m:
            continue
        pc = int(m.group(1), 16)
        key = hex(pc)
        if key in pc_counts:
            pc_counts[key] += 1
        if pc == DISPATCH_GATE:
            m0 = R0_RE.search(line)
            if m0:
                disp_r0.add(int(m0.group(1), 16))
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
        "dispatcher_r0": sorted(hex(x) for x in disp_r0),
        "uart_raise_count": len(uart_raise),
        "uart_raise_sample": uart_raise[:4],
        "watch_events": watch,
    }


def static_checks(rep, out):
    print("== 静态：0x89D62 → `[0x0E].bit1` → `[0x3FE6A].bit3` 与 SSR.FRE 上游 ==",
          flush=True)
    d62 = _disasm(0x089D62, 0x089DC8)
    ssr_tests = _disasm(0x0885A6, 0x08860E)
    boot_cb = _disasm(0x088A96, 0x088AF0)
    boot_init = _disasm(0x080170, 0x080180)
    ops, sites, stores = _scan_low_byte_ops(0x0E)
    out["static"] = {
        "d62": d62, "ssr_tests": ssr_tests, "boot_cb": boot_cb,
        "boot_init": boot_init, "low0e_ops": ops,
        "low0e_sites": sites[:120], "low0e_stores": stores[:20],
    }

    rep.check(
        "静态 S1：0x89D62 清 `[0x3F405].bit7` 后受 `[0x3F0EB].bit0` / "
        "`[0x3F5D3].bit3` 与 `[0x3F5D3].bit0==0` 门控，随后 `0x89D84 ldi #0xe` "
        "/ `0x89D88 btstl #0x2` 判 `[0x0E].bit1`；仅 bit1=1 才 `bne:d -> "
        "0x89DA4`（延迟槽 0x89D8C 装 `[0x3FE68]` 计数），计数 >=0xA 才 "
        "0x89DB8 `borl #0x8` 置 bit3 并 0x89DBC 调 0x89724 投递 0x4B；"
        "bit1=0 只走 0x89D8C..0x89D9C 计数递增/重装 bit7 循环",
        _has(d62, 0x089D72, "bandh    #0x7, r4")
        and _has(d62, 0x089D78, "btstl    #0x1, r0")
        and _has(d62, 0x089D7A, "bne      cc=3, *4")
        and _has(d62, 0x089D7C, "btstl    #0x8, r5")
        and _has(d62, 0x089D7E, "beq      cc=2, *68")
        and _has(d62, 0x089D80, "btstl    #0x1, r5")
        and _has(d62, 0x089D82, "bne      cc=3, *64")
        and _has(d62, 0x089D84, "ldi:20   #0xe, r0")
        and _has(d62, 0x089D88, "btstl    #0x2, r0")
        and _has(d62, 0x089D8A, "bne:d    cc=3, *24")
        and _has(d62, 0x089D8C, "ldub     r8, r0")
        and _has(d62, 0x089DA4, "cmp      #0xa, r0")
        and _has(d62, 0x089DA6, "blt      cc=10, *24")
        and _has(d62, 0x089DB4, "ldi:20   #0x3fe6a, r0")
        and _has(d62, 0x089DB8, "borl     #0x8, r0")
        and _has(d62, 0x089DBA, "ldi:8    #0x4b, r4")
        and _has(d62, 0x089DBC, "call:d   op5=1")
        and _has(d62, 0x089DBC, "0x089724"),
        {"d62": d62})

    bit1_setters = [s for s in sites
                    if _sets_bit(s[1], s[2], 1)]
    expected_ops = [
        ("bandh", "0xd"), ("bandl", "0x7"), ("borh", "0x2"),
        ("borl", "0x8"), ("btsth", "0x1"), ("btstl", "0x2"),
    ]
    rep.check(
        "静态 S2：全镜像直接寻址 `[0x0E]` 的位操作精确为 {bandh #0xd 清 bit5、"
        "bandl #0x7 清 bit3、borh #0x2 置 bit5、borl #0x8 置 bit3、"
        "btsth #0x1 测 bit4、btstl #0x2 测 bit1(仅 0x89D88)}，无任何置 bit1 "
        "写者且无 stb 写；开机 `0x80174 ldi #0x24` 经 `0x80178 dmovb #14` "
        "写入 0x24（bit1=0）→ `[0x0E].bit1` 静态恒 0",
        ops == expected_ops and not bit1_setters and not stores
        and _has(boot_init, 0x080174, "ldi:8    #0x24, r0")
        and _has(boot_init, 0x080178, "dmovb    #14")
        and sum(1 for s in sites if s[1] == "btstl" and s[2] == "0x2") == 1
        and any(s[0] == "00089d88" for s in sites
                if s[1] == "btstl" and s[2] == "0x2"),
        {"ops": ops, "bit1_setters": bit1_setters,
         "stores": stores[:5], "boot_init": boot_init})

    ore_h = (REPO / "qemu-fr" / "hw" / "fr" / "d300_uart_ore.h").read_text(
        encoding="utf-8", errors="replace")
    uart_h = (REPO / "qemu-fr" / "hw" / "fr" / "d300_a_uart.h").read_text(
        encoding="utf-8", errors="replace")
    ssh_hits = (all(k in ore_h for k in (
        "D300_UART_SSR_ORE  0x08u", "D300_UART_SSR_FRE  0x10u",
        "D300_UART_SSR_PE   0x20u", "D300_UART_SSR_REC  0x80u"))
        and "+0:SSR" in uart_h and "Table 24-7" in ore_h)
    code_tbl = [_ssr_error_code(x) for x in (0x00, 0x08, 0x10, 0x20, 0x18)]
    seed_tbl = [_f405_seed_by_ssr(x) for x in (0x00, 0x08, 0x10, 0x20, 0x24)]
    out["static"]["pure_ssr"] = {"codes": code_tbl, "seeds": seed_tbl}
    rep.check(
        "静态 S3：`[0x60]`=UART0 SSR(+0，d300_a_uart.h regs[0]；FR80 MB91610 "
        "Ch.24 §24.4.3 Table 24-7)：bit3 ORE=0x08 / bit4 FRE=0x10 / bit5 "
        "PE=0x20 / bit7 REC=0x80；0x885C4..0x885DA 依次测 ORE/FRE/PE 后按 "
        "ORE→r4=2、FRE→r4=3、PE→r4=4 调 0x88452 并于 0x88606 写 REC；"
        "0x88AD6 `btsth #0x1` 正是测 SSR.FRE，仅 FRE=1 才 0x88AE6 置 "
        "`[0x3F405].bit7`（纯函数非恒真：0x08/0x20/0x24 不置，0x10 才置）",
        ssh_hits
        and _has(ssr_tests, 0x0885C4, "ldi:20   #0x60, r0")
        and _has(ssr_tests, 0x0885C8, "btstl    #0x8, r0")
        and _has(ssr_tests, 0x0885D0, "btsth    #0x1, r0")
        and _has(ssr_tests, 0x0885D8, "btsth    #0x2, r0")
        and _has(ssr_tests, 0x0885EA, "0x088452")
        and _has(ssr_tests, 0x0885EC, "ldi:8    #0x2, r4")
        and _has(ssr_tests, 0x0885F8, "0x088452")
        and _has(ssr_tests, 0x0885FA, "ldi:8    #0x3, r4")
        and _has(ssr_tests, 0x0885FE, "0x088452")
        and _has(ssr_tests, 0x088600, "ldi:8    #0x4, r4")
        and _has(ssr_tests, 0x088602, "ldi:20   #0x60, r0")
        and _has(ssr_tests, 0x088606, "borh     #0x8, r0")
        and _has(boot_cb, 0x088AD2, "ldi:20   #0x60, r0")
        and _has(boot_cb, 0x088AD6, "btsth    #0x1, r0")
        and _has(boot_cb, 0x088AE2, "ldi:20   #0x3f405, r0")
        and _has(boot_cb, 0x088AE6, "borh     #0x8, r0")
        and _has(boot_cb, 0x088AEC, "borh     #0x8, r0")
        and code_tbl == [0, 2, 3, 4, 2]
        and seed_tbl == [False, False, True, False, False],
        {"labels": ssh_hits, "codes": code_tbl, "seeds": seed_tbl})

    # 纯函数边界（非恒真）：所有门都缺一不可；counter 9/10 分界；[0x0E].bit1=0 恒拒。
    t = _d62_sets_bit3
    tt = {
        "all_on_c10": t(0x80, 0x00, 0x08, 0x02, 0x0A),
        "all_on_c09": t(0x80, 0x00, 0x08, 0x02, 0x09),
        "f0eb_path": t(0x80, 0x01, 0x00, 0x02, 0x0A),
        "no_f405": t(0x00, 0x01, 0x08, 0x02, 0x0A),
        "no_f0eb_f5d3bit3": t(0x80, 0x00, 0x00, 0x02, 0x0A),
        "f5d3bit0_blocks": t(0x80, 0x01, 0x01, 0x02, 0x0A),
        "low0e_bit1_off": t(0x80, 0x01, 0x08, 0x00, 0x0A),
        "low0e_bit1_off_c17": t(0x80, 0x01, 0x08, 0x00, 0x17),
        "low0e_bit4_only": t(0x80, 0x01, 0x08, 0x10, 0x0A),
    }
    out["static"]["pure_d62"] = tt
    rep.check(
        "静态 S4：纯函数 `_d62_sets_bit3` 非恒真：仅同时满足 F405.bit7、"
        "(F0EB.bit0 或 F5D3.bit3)、F5D3.bit0=0、`[0x0E].bit1=1`、计数>=0xA "
        "才置 bit3；任一缺失（含 bit1=0 时 counter=0x17）恒 False",
        tt["all_on_c10"] is True and tt["all_on_c09"] is False
        and tt["f0eb_path"] is True and tt["no_f405"] is False
        and tt["no_f0eb_f5d3bit3"] is False
        and tt["f5d3bit0_blocks"] is False
        and tt["low0e_bit1_off"] is False
        and tt["low0e_bit1_off_c17"] is False
        and tt["low0e_bit4_only"] is False,
        tt)


def dynamic_checks(rep, out):
    print("== 动态：2 组 12 s 对照（基础 UART0 / IRQ + 外部 SS 注入） ==",
          flush=True)
    cases = [
        ("r317_uart0_only", False, None, b""),
        ("r317_irq_ss", True, 3.0, b"SS"),
    ]
    with ThreadPoolExecutor(max_workers=2) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    d0, d1 = runs
    out["runs"] = runs

    def _ae(r, addr):
        return [e for e in r["watch_events"] if e["addr"] == addr]

    rep.check(
        "动态 D1：两组 phase=spi/error=None/b_count>10；派发器 0x80670 命中 "
        ">50 且 r0 恒 0x3F405；`0x89D62` 与 bit3 写入点 `0x89DB8` 采样均 0",
        all(r["phase"] == "spi" and r["error"] is None
            and (r["b_count"] or 0) > 10
            and r["pc_counts"][hex(DISPATCH_GATE)] > 50
            and r["dispatcher_r0"] == ["0x3f405"]
            and r["pc_counts"][hex(CALL_D62)] == 0
            and r["pc_counts"][hex(BIT3_WRITER)] == 0
            for r in runs),
        {"states": [(r["label"], r["phase"], r["error"], r["b_count"],
                     r["pc_counts"], r["dispatcher_r0"]) for r in runs]})

    e0e = _ae(d1, 0x0E)
    boot0e = [e for e in e0e if e["pc"] == 0x80178 and e["new"] == 0x24]
    vals = sorted(set(e["new"] for e in e0e))
    rep.check(
        "动态 D2：D0 uart_raise=0、D1 uart_raise>0；两组 `[0x0E]` 写监视均"
        "保持 bit1=0（D1 事件数>=20，含开机 0x80178 写 0x24，活跃值集合 "
        "⊆{0x04,0x0C,0x24,0x2C}），无任何写把 bit1 置 1",
        d0["uart_raise_count"] == 0 and d1["uart_raise_count"] > 0
        and len(boot0e) >= 1
        and len(e0e) >= 20
        and all((v & 0x02) == 0 for v in vals)
        and all((e["new"] & 0x02) == 0 for r in runs for e in _ae(r, 0x0E)),
        {"raise": [d0["uart_raise_count"], d1["uart_raise_count"]],
         "d1_0e_vals": [hex(v) for v in vals],
         "d1_0e_count": len(e0e),
         "d0_0e_count": len(_ae(d0, 0x0E))})

    f405_bad = [e for e in _ae(d1, 0x3F405)
                if e["pc"] != 0x80518 or e["new"] != 0]
    f6a_bad = [e for e in _ae(d1, 0x3FE6A) if (e["new"] & 0x08)]
    f68_bad = [e for e in _ae(d1, 0x3FE68)
               if e["pc"] != 0x80518 or e["new"] != 0]
    f5d3_ev = _ae(d1, 0x3F5D3)
    f0eb_vals = sorted(set(e["new"] for e in _ae(d1, 0x3F0EB)))
    rep.check(
        "动态 D3：D1 `[0x3F405]` 无 0x88AE6/0x89D9A 非零写（仅开机 0x80518 "
        "同值零初始化），`[0x3FE68]` 仅开机零初始化，`[0x3FE6A]` 无 bit3 "
        "置位；`[0x3F5D3]` 自然置 bit3=0x08（pc=0x89E66）且 bit0=0，"
        "`[0x3F0EB]` 观测值 bit0 均为 0",
        not f405_bad and not f6a_bad and not f68_bad
        and any(e["new"] == 0x08 and e["pc"] == 0x89E66 for e in f5d3_ev)
        and all((e["new"] & 0x01) == 0 for e in f5d3_ev)
        and f0eb_vals and all((v & 0x01) == 0 for v in f0eb_vals),
        {"f405_bad": f405_bad[:5], "f6a_bad": f6a_bad[:5],
         "f68_bad": f68_bad[:5],
         "f5d3": [(hex(e["old"]), hex(e["new"]), hex(e["pc"]))
                  for e in f5d3_ev][:10],
         "f0eb": [hex(v) for v in f0eb_vals]})

    # 反事实：动态门态（F405.bit7=0，F5D3.bit3=1，F0EB.bit0=0，bit1=0）
    # 在 bit1 强制为 1 且计数>=0xA 时才可到 bit3；计数 9 仍拒，非恒真。
    cf_on = _d62_sets_bit3(0xFF, 0x00, 0x08, 0x02, 0x0A)
    cf_off = _d62_sets_bit3(0x00, 0x00, 0x08, 0x00, 0x17)
    cf_bit1 = _d62_sets_bit3(0xFF, 0x00, 0x08, 0x02, 0x09)
    out["counterfactual"] = {"force_all_on_c10": cf_on,
                             "actual_observed_gates": cf_off,
                             "force_bit1_c09": cf_bit1}
    rep.check(
        "反事实 CF：同一纯函数中强制 F405.bit7=1+bit1=1+计数=0xA 得 True；"
        "动态实际门态（F405.bit7=0、[0x0E].bit1=0、计数 0x17）得 False；"
        "仅计数 9 仍 False，证断言非恒真",
        cf_on is True and cf_off is False and cf_bit1 is False,
        out["counterfactual"])

    rep.note("boundary",
             "R317 闭合 `[0x3FE6A].bit3` 自然上游第二道硬门：`[0x0E].bit1` "
             "在全镜像无任何置位写者（仅 0x89D88 唯一测试），开机写 0x24 "
             "bit1=0，12 s 动态所有写值保持 bit1=0；因此即使 0x89D62 被 "
             "F405.bit7 门选中，bit1=0 只走计数循环 0x89D8C..0x89D9C，永不"
             "到达 0x89DB8 置 bit3/投递 0x4B。上游 `[0x3F405].bit7` 种子 "
             "0x88AE6 需 UART0 SSR.FRE=1（0x60 bit4，FR80 Table 24-7），"
             "动态外部 SS 仅触发 RX IRQ，无 F405 非零写、0x89D62/0x89DB8 "
             "0 命中。P1 §1 仍 OPEN，不宣称自然握手 ISR 或 A↔B 打通。")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 317, "checks": [], "info": []}
    print("== Round 317：UART0 SSR.FRE 与 `[0x0E].bit1` → `[0x3FE6A].bit3` "
          "上游硬门闭包 ==", flush=True)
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
