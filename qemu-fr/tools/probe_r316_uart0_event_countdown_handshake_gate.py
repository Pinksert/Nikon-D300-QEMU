#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 316（P1 §1，承接 R229）：A 侧 UART0 事件码 `0x4B` → 派发器
`[0x3F409].bit2` → `0x89DCA` 递减计数 → `0x899A0` 握手 ISR 装配链的上游门闭包。

纯只读取证：不改 C/H、不新增 env、不写自然 RAM、不伪造 flag/IRQ/poke。

静态闭包（全镜像反汇编 + 表数据）：

  * 派发器 `0x80588` 在 `0x80746` 用 `btstl #0x4`（掩码 `0x04`）检查
    `[0x3F409].bit2`，置位才在 `0x8074a` 调 `0x89DCA`；
  * 事件投递助手 `0x89724` 把事件码写入 `[0x3F5CC]`（`0x89732`），并在
    `0x89744`/`0x89756` 都执行 `borl #0x4` 置位 `[0x3F409].bit2`；
  * `0x89DCA`：若 `[0x3F5CC]==0` 则 `0x89DE0 bandl #0xb` 清 bit2 并进入
    flag8 `0x2000`/`0x88A24` 分支；若非零且 `[0x3FE6A].bit3`（`0x89E20
    btstl #0x8`）与计数恰为 `0x47`（`0x89E26`）则在 `0x89E2E` 调 `0x899A0`，
    清 `[0x3FE6A].bit3`（`0x89E2C`）后把计数减 1 写回；
  * `0x899A0` 在 `0x89A0A..0x89A12` 把 `0x89B60` 装入 `[0x3F048]`；
  * 镜像另含快速清 bit2 路径 `0x888E4 bandl #0xb`，可在派发器下一次
    `0x80746` 采样前抹掉助手刚置的 `[0x3F409].bit2`；
  * 投递 `0x4B` 的两条静态路径：
    1. `0x89D62`（派发器 `0x80670 btsth #0x8` 检查 `[0x3F405].bit7` 后调用），
       其 bit7 唯一首次置位者 `0x88AE6 borh #0x8` 仅在 `[0x60].bit4`
       （`0x88AD6 btsth #0x1`）成立时运行；
    2. `0x8A6A0`（由 `[0x3FE66]` 按 12 字节项索引 `0xE3C5C` 表，索引 16/17
       项 `0xE3D20`/`0xE3D2C` 等于 `0x8A6A0`，`0x8A712`/`0x8A78A` 投递 `0x4B`）。

真实 QEMU 对照（2 组 12 s 并行，仅诊断写监视 + 3 个只读 PC 采样）：

  * D0：`D300_A_UART=1` 仅 UART0 socket，无 `D300_A_UART0_IRQ`；
  * D1：叠加 `D300_A_UART0_IRQ=1` + 3.0 s 外部 AF_UNIX 串口注入 `"SS"`。
    D0 门控字节无有效非零写；D1 实际调用助手 `0x89724` 投递事件码
    `0x49→0x7D`，`[0x3FE6A]` 仅 bit4 `0x10→0`、bit3 始终 0，
    `[0x3F409].bit2` 置 0x04 后约 140 条指令即被 `0x888E4` 清 0，早于
    派发器下一次 `0x80746` 采样；两组 `0x89DCA`/`0x899A0` 采样 0 命中，
    `0x3F04A` 仅见开机回调 `0x88A96` 的 0x8A，无握手 ISR `0x89B60` 的 0x9B。

运行（WSL/Linux）：
    python3 -u qemu-fr/tools/probe_r316_uart0_event_countdown_handshake_gate.py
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
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = (REPO / "results" / "analysis" / "artifacts" /
       "r316_uart0_event_countdown_handshake_gate")
OUT = ART / "r316_uart0_event_countdown_handshake_gate.json"
RUNTIME = 12.0

DISPATCH_GATE = 0x080746
COUNTDOWN = 0x089DCA
INSTALLER = 0x0899A0
BOOT_CB = 0x088A96
SLOT_WORD = 0x3F048
WATCH_ADDRS = (0x3F409, 0x3F5CC, 0x3FE6A, 0x3F405, 0x3FE66, 0x3F5D3,
               0x3F04A)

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
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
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


def _countdown_step(counter, fe6a, f5d3):
    """0x89DCA 单次派发行为纯函数（掩码来自 0x89E20/0x89DE2/0x89DF2 反汇编）。"""
    if counter == 0:
        flag8 = bool(fe6a & 0x10) or bool(f5d3 & 0x01)
        return {"counter": 0, "called": False, "clear_bit2": True,
                "set_flag8": flag8}
    called = bool(fe6a & 0x08) and counter == 0x47
    return {"counter": (counter - 1) & 0xFF, "called": called,
            "clear_bit2": False, "set_flag8": False}


def _countdown_sequence(code, fe6a, f5d3, steps=90):
    c = code
    calls = []
    for i in range(1, steps + 1):
        if c == 0:
            break
        r = _countdown_step(c, fe6a, f5d3)
        if r["called"]:
            calls.append(i)
        c = r["counter"]
    return {"calls": calls, "remaining": c}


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
    td = Path("/tmp") / ("r316_" + label)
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
    wlog = "/tmp/r316_watch_%s.log" % label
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
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % COUNTDOWN,
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % INSTALLER,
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
    pc_counts = {hex(DISPATCH_GATE): 0, hex(COUNTDOWN): 0, hex(INSTALLER): 0}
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
    print("== 静态：事件码 0x4B → bit2 → 0x89DCA 递减 → 0x899A0 装配链 ==",
          flush=True)
    gate = _disasm(0x080734, 0x080758)
    helper = _disasm(0x089724, 0x08976E)
    countdown = _disasm(0x089DCA, 0x089E38)
    installer = _disasm(0x0899A0, 0x089A24)
    source = (_disasm(0x080668, 0x08067E) + _disasm(0x089D62, 0x089DC6)
              + _disasm(0x088AD2, 0x088AEE) + _disasm(0x0898AA, 0x0898CA)
              + _disasm(0x08A6EE, 0x08A71C) + _disasm(0x08A780, 0x08A79C))
    fast_clear = _disasm(0x0888D2, 0x0888E8)
    out["static"] = {"gate": gate, "helper": helper, "countdown": countdown,
                     "installer": installer, "source": source,
                     "fast_clear": fast_clear}

    rep.check(
        "静态 S1：派发器 0x80746 仅当 `[0x3F409].bit2`（`btstl #0x4`）置位才 "
        "`0x8074a` 调 `0x89DCA`；助手 0x89724 写 `[0x3F5CC]` 并在 "
        "0x89744/0x89756 双路径 `borl #0x4` 置 bit2",
        _has(gate, 0x080734, "ldi:20   #0x3f409, r0")
        and _has(gate, 0x080746, "btstl    #0x4, r0")
        and _has(gate, 0x08074A, "ldi:20   #0x89dca, r12")
        and _has(gate, 0x08074E, "call     r12")
        and _has(helper, 0x089726, "ldi:20   #0x3f409, r6")
        and _has(helper, 0x08972E, "ldi:20   #0x3f5cc, r12")
        and _has(helper, 0x089732, "stb      r12, r4")
        and _has(helper, 0x089744, "borl     #0x4, r6")
        and _has(helper, 0x089756, "borl     #0x4, r6"),
        {"helper": helper[:10]})

    rep.check(
        "静态 S2：0x89DCA 非零分支先测 `[0x3FE6A].bit3`（0x89e20 `btstl #0x8`），"
        "仅在计数 ==0x47 时 0x89e2c 清 bit3 并 0x89e2e 调 0x899A0，随后计数 -1 "
        "写回；零分支 0x89de0 `bandl #0xb` 清 bit2",
        _has(countdown, 0x089DCC, "ldi:20   #0x3f5cc, r8")
        and _has(countdown, 0x089DD2, "ldub     r8, r0")
        and _has(countdown, 0x089DDA, "bne      cc=3")
        and _has(countdown, 0x089DE0, "bandl    #0xb, r0")
        and _has(countdown, 0x089E20, "btstl    #0x8, r4")
        and _has(countdown, 0x089E24, "ldub     r8, r0")
        and _has(countdown, 0x089E26, "ldi:8    #0x47, r1")
        and _has(countdown, 0x089E2C, "bandl    #0x7, r4")
        and _has(countdown, 0x089E2E, "call     op5=0")
        and _has(countdown, 0x089E2E, "0x0899a0")
        and _has(countdown, 0x089E32, "add2     #-1, r0")
        and _has(countdown, 0x089E34, "stb      r8, r0"),
        {"countdown": countdown[:16]})

    rep.check(
        "静态 S3：0x899A0 在 0x89a0a/0x89a0e/0x89a12 把 0x89B60 装入 "
        "`[0x3F048]`，即握手 RX ISR 入口槽",
        _has(installer, 0x089A0A, "ldi:20   #0x89b60, r0")
        and _has(installer, 0x089A0E, "ldi:20   #0x3f048, r12")
        and _has(installer, 0x089A12, "st       r12, r0"),
        {"installer_tail": installer[-6:]})

    rep.check(
        "静态 S4：投递 0x4B 的两条路径均受未自然满足的门控："
        "(a) 0x89D62 需 `[0x3F405].bit7`（0x80670 `btsth #0x8`），其首次置位 "
        "0x88AE6 `borh #0x8` 还需 `[0x60].bit4`（0x88ad6 `btsth #0x1`）；"
        "(b) 0x8A6A0 经 `[0x3FE66]` 索引 0xE3C5C 表，索引 16/17 项 "
        "0xE3D20/0xE3D2C==0x8A6A0，0x8A712/0x8A78A 投递 0x4B",
        _has(source, 0x080670, "btsth    #0x8, r0")
        and _has(source, 0x08067A, "ldi:20   #0x89d62, r12")
        and _has(source, 0x089D72, "bandh    #0x7, r4")
        and _has(source, 0x089DBA, "ldi:8    #0x4b, r4")
        and _has(source, 0x089DBC, "call:d   op5=1")
        and _has(source, 0x089DBC, "0x089724")
        and _has(source, 0x088AD6, "btsth    #0x1, r0")
        and _has(source, 0x088AE2, "ldi:20   #0x3f405, r0")
        and _has(source, 0x088AE6, "borh     #0x8, r0")
        and _has(source, 0x0898AA, "ldi:20   #0x3fe66, r12")
        and _has(source, 0x0898B6, "ldi:20   #0xe3c5c, r12")
        and _has(source, 0x0898C6, "call     r0")
        and _has(source, 0x08A712, "ldi:8    #0x4b, r4")
        and _has(source, 0x08A78A, "ldi:8    #0x4b, r4")
        and _rd32(0xE3D20) == 0x08A6A0
        and _rd32(0xE3D2C) == 0x08A6A0,
        {"tbl": [hex(_rd32(0xE3D20)), hex(_rd32(0xE3D2C))]})

    rep.check(
        "静态 S6：镜像内还有快速清 bit2 路径 0x888e0 `ldi #0x3f409,r0` / "
        "0x888e4 `bandl #0xb,r0`（位于 0x888d2 的 wait_flag/清标志序列之后）；"
        "它可在派发器下一次 0x80746 采样前抹掉助手刚置的 bit2",
        _has(fast_clear, 0x0888E0, "ldi:20   #0x3f409, r0")
        and _has(fast_clear, 0x0888E4, "bandl    #0xb, r0"),
        {"fast_clear": fast_clear})

    # 纯函数边界（非恒真）：递减到 0x47 才装 ISR；flag3 缺失不触发；清零分支清 bit2
    seq_hit = _countdown_sequence(0x4B, 0x08, 0x00)
    seq_nohit = _countdown_sequence(0x4B, 0x00, 0x00)
    seq_7d = _countdown_sequence(0x7D, 0x10, 0x00, steps=200)
    step47 = _countdown_step(0x47, 0x08, 0x00)
    step46 = _countdown_step(0x46, 0x08, 0x00)
    zero_plain = _countdown_step(0x00, 0x00, 0x00)
    zero_f4 = _countdown_step(0x00, 0x10, 0x00)
    zero_f5 = _countdown_step(0x00, 0x00, 0x01)
    out["static"]["pure"] = {
        "seq_hit": seq_hit, "seq_nohit": seq_nohit, "seq_7d": seq_7d,
        "step47": step47, "step46": step46,
        "zero_plain": zero_plain, "zero_f4": zero_f4, "zero_f5": zero_f5,
    }
    rep.check(
        "静态 S5：纯函数边界非恒真：0x4B+flag3 第 5 步唯一触发 0x899A0，"
        "flag3=0 永不触发（含动态观测 0x7D+bit4 序列 0 次）；0x47 触发/0x46 "
        "不触发；计数 0 清 bit2 且 flag8 条件=[0x3FE6A].bit4 或 [0x3F5D3].bit0",
        seq_hit == {"calls": [5], "remaining": 0}
        and seq_nohit == {"calls": [], "remaining": 0}
        and seq_7d == {"calls": [], "remaining": 0}
        and step47["called"] is True and step47["counter"] == 0x46
        and step46["called"] is False and step46["counter"] == 0x45
        and zero_plain["clear_bit2"] is True and zero_plain["set_flag8"] is False
        and zero_f4["set_flag8"] is True and zero_f5["set_flag8"] is True,
        out["static"]["pure"])


def dynamic_checks(rep, out):
    print("== 动态：2 组 12 s 对照（基础 UART0 / IRQ + 外部 SS 注入） ==",
          flush=True)
    cases = [
        ("r316_uart0_only", False, None, b""),
        ("r316_irq_ss", True, 3.0, b"SS"),
    ]
    with ThreadPoolExecutor(max_workers=2) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    d0, d1 = runs
    out["runs"] = runs

    def _nf(r):
        """有效非零写事件（排除开机 0x80518 同值零初始化）。"""
        return [e for e in r["watch_events"]
                if not (e["old"] == 0 and e["new"] == 0)]

    def _addr_events(r, addr):
        return [e for e in r["watch_events"] if e["addr"] == addr]

    rep.check(
        "动态 D1：两组均 phase=spi/error=None/b_count>10；派发器门 0x80746 "
        "命中 >50 且 r0 恒 0x3F409；`0x89DCA`/`0x899A0` 采样 0 命中",
        all(r["phase"] == "spi" and r["error"] is None
            and (r["b_count"] or 0) > 10
            and r["pc_counts"][hex(DISPATCH_GATE)] > 50
            and r["dispatcher_r0"] == ["0x3f409"]
            and r["pc_counts"][hex(COUNTDOWN)] == 0
            and r["pc_counts"][hex(INSTALLER)] == 0
            for r in runs),
        {"states": [(r["label"], r["phase"], r["error"], r["b_count"],
                     r["pc_counts"], r["dispatcher_r0"]) for r in runs]})

    def _gate_clean(r):
        for a in (0x3F409, 0x3F5CC, 0x3FE6A, 0x3F405, 0x3FE66):
            if any(e["new"] != 0 for e in _addr_events(r, a)):
                return False
        return True

    e409 = _addr_events(d1, 0x3F409)
    e5cc = _addr_events(d1, 0x3F5CC)
    e6a = _addr_events(d1, 0x3FE6A)
    set409 = [e for e in e409 if e["new"] == 0x04
              and e["pc"] in (0x89744, 0x89756)]
    clr409 = [e for e in e409 if e["old"] == 0x04 and e["new"] == 0x00
              and e["pc"] == 0x888E4]
    rep.check(
        "动态 D2：D0 全部门控字节无非零写；D1 外部 SS 实际调用助手 0x89724："
        "`[0x3F5CC]` 写 0x49→0x7D（pc=0x89732）、`[0x3FE6A]` 写 0x10→0"
        "（0x8973A/0x8973E，bit3 始终 0）、`[0x3F409]` 置 0x04（0x89744/"
        "0x89756）后被 0x888E4 在下次派发前清 0；`[0x3F405]/[0x3FE66]` 仍无写",
        _gate_clean(d0)
        and any(e["new"] == 0x49 and e["pc"] == 0x89732 for e in e5cc)
        and any(e["new"] == 0x7D and e["pc"] == 0x89732 for e in e5cc)
        and any(e["new"] == 0x10 and e["pc"] == 0x8973A for e in e6a)
        and any(e["new"] == 0x00 and e["pc"] == 0x8973E for e in e6a)
        and all((e["new"] & 0x08) == 0 for e in e6a)
        and len(set409) >= 1 and len(clr409) >= 1
        and e409[-1]["pc"] == 0x888E4 and e409[-1]["new"] == 0
        and all(not any(x["new"] != 0 for x in _addr_events(d1, a))
                for a in (0x3F405, 0x3FE66)),
        {"d0_nf": [(hex(e["addr"]), hex(e["new"]), hex(e["pc"]))
                   for e in _nf(d0)][:20],
         "d1_nf": [(hex(e["addr"]), hex(e["new"]), hex(e["pc"]))
                   for e in _nf(d1)][:20]})

    rep.check(
        "动态 D3：`[0x3F048]` 字 0x3F04A 字节诊断：两组均仅见开机回调 "
        "0x88A96 的 0x8A（pc=0x88A8A），无 0x89B60 的 0x9B；"
        "D1 外部 SS 触发 vec 0x1B RX IRQ（raise>0）仍未改写槽",
        all(any(e["addr"] == 0x3F04A and e["new"] == 0x8A
                and e["pc"] == 0x088A8A for e in _addr_events(r, 0x3F04A))
            and all(e["new"] != 0x9B for e in _addr_events(r, 0x3F04A))
            for r in runs)
        and d0["uart_raise_count"] == 0 and d1["uart_raise_count"] > 0,
        {"slot_events": [(r["label"],
                          [(hex(e["addr"]), hex(e["new"]), hex(e["pc"]))
                           for e in r["watch_events"] if e["addr"] == 0x3F04A])
                         for r in runs],
         "raise": [d0["uart_raise_count"], d1["uart_raise_count"]]})

    # 反事实：同一静态机制，若 0x4B 曾被投递且 flag3 存在，5 次派发即可装 ISR；
    # 缺 flag3 则永不触发；与动态 0x7D + bit3=0 的 0 命中形成对照。
    cf_a = _countdown_sequence(0x4B, 0x08, 0x08)
    cf_b = _countdown_sequence(0x4B, 0x00, 0x08)
    cf_c = _countdown_sequence(0x7D, 0x10, 0x08)
    out["counterfactual"] = {"flag3_on": cf_a, "flag3_off": cf_b,
                             "ss_7d_flag3_off": cf_c}
    rep.check(
        "反事实 CF：同一纯函数模型中 flag3=1 时 0x4B 序列第 5 步命中且仅 1 次，"
        "flag3=0 时 0 次；动态 SS 观测的 0x7D+bit4 序列亦 0 次，非恒真",
        cf_a["calls"] == [5] and cf_b["calls"] == [] and cf_c["calls"] == [],
        out["counterfactual"])

    rep.note("boundary",
             "R316 发现并闭合 UART0 外部 SS 的真实事件路径：SS 令 0x89724 "
             "投递事件码 0x49/0x7D 并置 `[0x3F409].bit2`，但 bit2 在约 140 "
             "条指令后被 0x888E4 `bandl #0xb` 清除，早于下一次派发器 0x80746 "
             "采样；`[0x3FE6A]` 仅 bit4 0x10→0、bit3 始终 0；`0x89DCA`/"
             "`0x899A0`/`0x89B60` 全未触发。0x4B 路径的 `[0x3F405].bit7` "
             "与 `[0x3FE66]` 表索引也保持 0。不宣称自然握手 ISR 或 A↔B "
             "打通，P1 §1 仍 OPEN。")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 316, "checks": [], "info": []}
    print("== Round 316：UART0 事件码 0x4B → 派发器 bit2 → 0x89DCA 递减 → "
          "0x899A0 握手 ISR 装配链上游门 ==", flush=True)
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
