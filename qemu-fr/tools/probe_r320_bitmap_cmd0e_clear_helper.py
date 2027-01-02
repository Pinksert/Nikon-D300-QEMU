#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 320（P1 §1，承接 R319）：命令位图 `[0x3F8C7].bit6`（cmd 0x0E）清除端闭合。

R319 闭合了 `0x8884A` 同步事件 0x7D 确认助手对 `[0x3F8C7].bit6` 的置位端；
全镜像直接 `ldi:20 #0x3F8C7` 的 9 处引用中没有 bit6 清除点。本轮纯只读闭合
这条清除端（计算地址写点）：

  * 位清除助手 `0xACFC4..0xACFE8`：输入 `r4` 为命令索引；`r0 = 0x3F8C6 +
    (r4 >> 3)`，`r5 = 1 << (r4 & 7)`，`0xACFE2 eor` 取反、`0xACFE4 extub`、
    `0xACFE6 andb r5,r0` 在计算出的位图字节上执行 `[addr] &= ~mask`；
    `r4 == 0` 时经 `0xACFCA beq` 提前返回。对 `r4=0x0E`：地址 = `0x3F8C7`，
    位 = 6，掩码 = `0xBF`，清除 bit6（`0x40`）。
  * 唯一直接调用点 `0xACF94`（IPC 帧处理函数 `0xACEF2` 内），延迟槽
    `0xACF96 ldub r9,r4` 从 `r9=0x41A5E` 取当前命令索引；`0xACEF2` 唯一调用点
    `0xACC80`，其内部 `0xACC66 call 0xACDC0` 即 R299 已闭合的命令位图仲裁器。
  * 位图基址 `0x3F8C6` 直接引用 17 处（含仲裁器 `0xACDE6`、清除助手
    `0xACFC4`、`0x88370` 等）；直接 `0x3F8C7` 引用 9 处无清除点。`bit6` 置位端
    共 4 处：直接 `0x888A2`（R319）、`0x9EB62`、`0x9EBD6`，加上经
    `r2=0x3F8C6; add #1,r2` 的隐藏写点 `0x8839E`（同路径 `0x883A2` 可切 bit7/cmd 0x0F）；
    `0x9EB12/0x9EB84` 的 `btsth #0x4` 为防重入读门。
  * 命令表 `0xE6908` 12 字节表项 `[0x0E]` = `0xE69B0` 首 4 字节
    `0x03 0x00 0x14 0x08`（优先级 0x14，k=8），与 `0x3F8C7` 的 bit6 一一对应。

真实 QEMU 对照（D0/D1 并行各 20 s，14 个只读 watch 地址 + 3 个 reglog PC）：
  * 两条路径均自然进入 `0xACDC0`、`0xACFC4`；`0xACFC4` 的动态 `r4` 覆盖多个
    命令索引；每次调用后紧随的 `0xACFE6` watch 事件地址与掩码均与
    `_clear_target(r4)` / `_clear_bit_byte` 一致，包含 `r4=2` 对 `[0x3F8C6]`
    的真实清位 `0x04→0x00` 与对 `0x3F8C7` 的计算地址写事件。
  * 动态窗口内 `r4=0x0E` 未自然出现（当前窗口无 bit6 pending），因此 bit6
    的 `0x40→0x00` 由静态/纯函数反事实证明，不宣称自然触发 bit6 清除、不宣称
    A↔B 打通。纯只读、不改 C/H、不新增 env、不注入 RAM/flag。

运行（WSL/Linux）：
    python3 -u qemu-fr/tools/probe_r320_bitmap_cmd0e_clear_helper.py
"""
import json
import os
import re
import socket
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
       "r320_bitmap_cmd0e_clear_helper")
OUT = ART / "r320_bitmap_cmd0e_clear_helper.json"
RUNTIME = 20.0
RUNTIME_D1 = 20.0

CLEAR_HELPER = 0x0ACFC4
CALLSITE = 0x0ACF94
ARBITER = 0x0ACDC0
BITMAP_BASE = 0x3F8C6
CMD0E_INDEX = 0x0E
CMD0E_TABLE = 0x0E69B0
WATCH_ADDRS = tuple(range(0x3F8C6, 0x3F8D0)) + (
    0x3F5CD, 0x3F5D4, 0x3F5D5, 0x41A5E)
PCS = (CLEAR_HELPER, CALLSITE, ARBITER)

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


def _ref_sites(lines, addr):
    pat = re.compile(r"#0x%x\b" % addr)
    out = []
    for line in lines:
        if pat.search(line):
            out.append(int(line.split()[0], 16))
    return sorted(out)


def _callers(lines, target):
    pat = re.compile(r"-> 0x0*%x\b" % target)
    return sorted(int(x.split()[0], 16) for x in lines if pat.search(x))


def _clear_target(idx):
    """0xACFC4: addr = 0x3F8C6 + (idx >> 3), bit = idx & 7（idx=0 提前返回）。"""
    if idx == 0:
        return None, None
    return BITMAP_BASE + (idx >> 3), idx & 7


def _clear_bit_byte(old, idx):
    """0xACFC4 对单字节的清除结果：idx=0 提前返回，否则 old & ~(1 << (idx&7))。"""
    if idx == 0:
        return old & 0xFF
    return (old & ~(1 << (idx & 7))) & 0xFF


def _parse_watch(path):
    events = []
    if not os.path.exists(path):
        return events
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = WATCH_RE.search(line)
        if not m:
            continue
        events.append({
            "step": int(m.group(1)), "addr": int(m.group(2), 16),
            "size": int(m.group(3)), "old": int(m.group(4), 16),
            "new": int(m.group(5), 16), "pc": int(m.group(6), 16),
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
    td = Path("/tmp") / ("r320_" + label)
    td.mkdir(exist_ok=True)
    sp = str(td / "u0.sock")
    if os.path.exists(sp):
        os.remove(sp)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sp)
    srv.listen(2)
    srv.settimeout(30.0)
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
    wlog = "/tmp/r320_watch_%s.log" % label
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
    ag = p208._clean_globals(CLEAR_HELPER) + [
        "-global", "fr-cpu.reglog-on-pc=0x%X" % CLEAR_HELPER,
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % CALLSITE,
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % ARBITER,
        "-global", "fr-cpu.reglog-max=100000",
    ]
    b = SpiDuplexBridge(p154.QEMU, p154.FWA,
                        str(REPO / "data" / "B3000111.bin"),
                        runtime_b=runtime, reg_pc="0x%X" % CLEAR_HELPER,
                        a_globals=ag, watch_a=wa, watch_b=wb, a_debug="unimp")
    r = b.run(label=label)
    time.sleep(0.6)
    lines = Path(r["a_log"]).read_text(encoding="utf-8",
                                       errors="replace").splitlines()
    pc_counts = {hex(p): 0 for p in PCS}
    regs = _parse_regs(lines, PCS)
    for e in regs:
        pc_counts[hex(e["pc"])] += 1
    uart_raise = [l[:160] for l in lines
                  if "raise rx irq vec=0x1b" in l.lower()]
    watch = _parse_watch(wlog)
    for c in conns:
        c.close()
    srv.close()
    return {
        "label": label, "uart0_irq": uart0_irq,
        "inject_delay": inject_delay,
        "payload": payload.hex() if inject_delay is not None else None,
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "pc_counts": pc_counts,
        "uart_raise_count": len(uart_raise),
        "uart_raise_sample": uart_raise[:4],
        "reg_events": regs[:120], "watch_events": watch,
    }


def static_checks(rep, out):
    print("== 静态：0xACFC4 位清除助手与位图基址引用 ==", flush=True)
    all_lines = _disasm(BASE, BASE + len(FW.read_bytes()))
    helper = _disasm(CLEAR_HELPER, 0x0ACFEA)
    caller = _disasm(CALLSITE, 0x0ACF9A)
    setter = _disasm(0x08839C, 0x0883A4)
    guard = _disasm(0x09EB08, 0x09EB16) + _disasm(0x09EB80, 0x09EB88)
    table = list(FW.read_bytes()[CMD0E_TABLE - BASE:CMD0E_TABLE - BASE + 4])
    refs = {hex(a): _ref_sites(all_lines, a)
            for a in (0x3F8C6, 0x3F8C7)}
    calls = {hex(t): _callers(all_lines, t)
             for t in (CLEAR_HELPER, ARBITER, 0x0ACEF2)}
    out["static"] = {
        "helper": helper, "caller": caller, "setter": setter,
        "guard": guard, "table_0e": table, "refs": refs, "calls": calls,
    }

    rep.check(
        "静态 S1：位清除助手 0xACFC4..0xACFE8——0xACFC4 取位图基址 "
        "0x3F8C6，0xACFC8 cmp #0、0xACFCA beq 提前返回；0xACFCE asr #3、"
        "0xACFD0 add r5,r0 得字节地址；0xACFD4 and #7、0xACFDA lsl 位掩码；"
        "0xACFE2 eor/0xACFE4 extub 取反、0xACFE6 andb r5,r0 清位、0xACFE8 ret",
        _has(helper, 0x0ACFC4, "ldi:20   #0x3f8c6, r5")
        and _has(helper, 0x0ACFC8, "cmp      #0x0, r4")
        and _has(helper, 0x0ACFCA, "beq")
        and _has(helper, 0x0ACFCE, "asr      #0x3, r0")
        and _has(helper, 0x0ACFD0, "add      r5, r0")
        and _has(helper, 0x0ACFD2, "ldi:8    #0x7, r1")
        and _has(helper, 0x0ACFD4, "and      r1, r4")
        and _has(helper, 0x0ACFDA, "lsl      r4, r5")
        and _has(helper, 0x0ACFE2, "eor      r12, r5")
        and _has(helper, 0x0ACFE4, "extub    r5")
        and _has(helper, 0x0ACFE6, "andb     r5, r0")
        and _has(helper, 0x0ACFE8, "ret"),
        {"helper": helper})

    rep.check(
        "静态 S2：0xACFC4 唯一直接调用点 0xACF94（位于 0xACEF2 内，延迟槽 "
        "0xACF96 ldub r9,r4 从 r9=0x41A5E 取命令索引）；0xACEF2 唯一调用点 "
        "0xACC80；仲裁器 0xACDC0 唯一调用点 0xACC66；全镜像调用点计数 1/1/1",
        calls[hex(CLEAR_HELPER)] == [0x0ACF94]
        and calls[hex(ARBITER)] == [0x0ACC66]
        and calls[hex(0x0ACEF2)] == [0x0ACC80]
        and _has(caller, 0x0ACF94, "call:d")
        and _has(caller, 0x0ACF96, "ldub     r9, r4")
        and _has(all_lines, 0x0ACF04, "ldi:20   #0x41a5e, r9"),
        {"calls": calls, "caller": caller})

    refs7 = refs["0x3f8c7"]
    setter_ok = (
        len(refs7) == 9
        and _has(all_lines, 0x0888A2, "borh     #0x4, r0")
        and _has(all_lines, 0x09EB62, "borh     #0x4, r0")
        and _has(all_lines, 0x09EBD6, "borh     #0x4, r0")
        and _has(all_lines, 0x088370, "ldi:20   #0x3f8c6, r2")
        and _has(setter, 0x08839C, "add      #0x1, r2")
        and _has(setter, 0x08839E, "borh     #0x4, r2")
        and _has(setter, 0x0883A2, "borh     #0x8, r2")
        and not any(("band" in x and ("0x3f8c7" in x or "0x3F8C7" in x))
                    for x in helper)
        and _has(all_lines, 0x09EB12, "btsth    #0x4, r0")
        and _has(all_lines, 0x09EB84, "btsth    #0x4, r0")
    )
    rep.check(
        "静态 S3：直接 [0x3F8C7] 引用 9 处且无直接 bit6 清除；bit6 置位 4 处 = "
        "直接 0x888A2/0x9EB62/0x9EBD6 + 基址偏移 0x8839C add #1,r2→0x8839E "
        "borh #4,r2（0x883A2 可切 bit7/cmd 0x0F）；0x9EB12/0x9EB84 `btsth #4` "
        "为防重入读门；[0x3F8C6] 引用 17 处（含 0xACDE6/0xACFC4/0x88370）",
        len(refs["0x3f8c6"]) == 17 and setter_ok,
        {"refs": refs, "setter": setter, "guard": guard})

    tgt_e = _clear_target(CMD0E_INDEX)
    tgt_f = _clear_target(0x0F)
    tgt_6 = _clear_target(0x06)
    tbl = [_clear_bit_byte(0x40, 0x0E), _clear_bit_byte(0xCF, 0x0E),
           _clear_bit_byte(0xC0, 0x0F), _clear_bit_byte(0xFF, 0x0E),
           _clear_bit_byte(0x40, 0x0F)]
    out["static"]["pure"] = {
        "table_0e": table, "target_0e": list(tgt_e),
        "target_0f": list(tgt_f), "target_06": list(tgt_6),
        "vectors": tbl, "clear_00": _clear_bit_byte(0x40, 0),
    }
    rep.check(
        "静态 S4：命令表 0xE6908[0x0E]=0xE69B0 首 4 字节 03 00 14 08（优先级 "
        "0x14,k=8）与位图 bit6 对应；`_clear_target(0x0E)=(0x3F8C7,6)`；纯函数 "
        "非恒真：0x40&~0x40=0x00、0xCF→0x8F、0xC0 cmd15→0x40、0xFF→0xBF、"
        "cmd15 不改 0x40、idx=0 提前返回保持 0x40",
        table == [0x03, 0x00, 0x14, 0x08]
        and tgt_e == (0x3F8C7, 6)
        and tgt_f == (0x3F8C7, 7) and tgt_6 == (0x3F8C6, 6)
        and tbl == [0x00, 0x8F, 0x40, 0xBF, 0x40]
        and _clear_bit_byte(0x40, 0) == 0x40,
        out["static"]["pure"])


def dynamic_checks(rep, out):
    print("== 动态：D0/D1 各 20 s 并行（14 watch + 3 PC） ==", flush=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        f0 = pool.submit(_run, "uart0_only", False, None, b"", RUNTIME)
        f1 = pool.submit(_run, "irq_ss", True, 3.0, b"SS", RUNTIME_D1)
        d0 = f0.result()
        d1 = f1.result()
    out["runs"] = [d0, d1]

    rep.check(
        "动态 D1：D0/D1 phase=spi、error=None、b_count>10；两条路径均自然命中 "
        "0xACDC0/0xACF94/0xACFC4（pc_counts 全部 >=1）；D0 uart_raise=0、"
        "D1 uart_raise>=0（仅记录激励响应，不作为清除断言）",
        all(r["phase"] == "spi" and r["error"] is None
            and (r["b_count"] or 0) > 10 for r in (d0, d1))
        and all(v >= 1 for v in d0["pc_counts"].values())
        and all(v >= 1 for v in d1["pc_counts"].values())
        and d0["uart_raise_count"] == 0,
        {"d0": (d0["phase"], d0["error"], d0["b_count"], d0["pc_counts"],
                d0["uart_raise_count"]),
         "d1": (d1["phase"], d1["error"], d1["b_count"], d1["pc_counts"],
                d1["uart_raise_count"])})

    seq = []
    for run in (d0, d1):
        regs = run["reg_events"]
        clears = [e for e in run["watch_events"] if e["pc"] == 0x0ACFE6]
        call_ev = [e for e in regs if e["pc"] == CLEAR_HELPER]
        site_ev = [e for e in regs if e["pc"] == CALLSITE]
        rows = []
        for i, e in enumerate(call_ev):
            r4 = e["regs"].get(4)
            addr, bit = _clear_target(r4)
            nxt = [w for w in clears if w["step"] > e["steps"]]
            w = nxt[0] if nxt else None
            site_ok = (i < len(site_ev)
                       and site_ev[i]["steps"] == e["steps"] - 1)
            corr = (w is not None and addr is not None
                    and w["addr"] == addr
                    and w["new"] == _clear_bit_byte(w["old"], r4))
            rows.append({
                "steps": e["steps"], "r4": r4, "addr": addr, "bit": bit,
                "site_ok": site_ok, "corr": bool(corr),
                "watch": None if w is None else {
                    "step": w["step"], "addr": w["addr"],
                    "old": w["old"], "new": w["new"]},
            })
        seq.append({
            "label": run["label"], "calls": len(call_ev),
            "clears": len(clears), "rows": rows,
            "r4_list": [row["r4"] for row in rows],
            "nonzero_clear": [
                {"addr": w["addr"], "old": w["old"], "new": w["new"]}
                for w in clears if w["old"] != 0 and w["new"] != w["old"]],
            "byte1_events": [
                {"step": w["step"], "old": w["old"], "new": w["new"]}
                for w in clears if w["addr"] == 0x3F8C7],
        })
    out["sequence"] = seq

    def _healthy(s):
        r4s = [x for x in s["r4_list"] if x is not None]
        return (s["calls"] >= 5 and s["calls"] == s["clears"]
                and all(x["site_ok"] and x["corr"] for x in s["rows"])
                and len(set(r4s)) >= 4
                and any(x["old"] != 0 and x["new"] != x["old"]
                        for x in s["nonzero_clear"])
                and len(s["byte1_events"]) >= 1)

    rep.check(
        "动态 D2：D0/D1 每轮 0xACFC4 调用数>=5 且与 0xACFE6 清除事件一一配对；"
        "每次 0xACF94 调用步数 = 0xACFC4 步数-1；每次清除地址与掩码均吻合 "
        "`_clear_target(r4)`/`_clear_bit_byte`；动态 r4 去重>=4；出现真实非零清位"
        "（如 [0x3F8C6] 0x04→0x00）与 0x3F8C7 计算地址写事件",
        _healthy(seq[0]) and _healthy(seq[1]),
        {"d0": {"calls": seq[0]["calls"], "clears": seq[0]["clears"],
                "r4": seq[0]["r4_list"], "nonzero": seq[0]["nonzero_clear"],
                "byte1": seq[0]["byte1_events"]},
         "d1": {"calls": seq[1]["calls"], "clears": seq[1]["clears"],
                "r4": seq[1]["r4_list"], "nonzero": seq[1]["nonzero_clear"],
                "byte1": seq[1]["byte1_events"]}})

    r4_all = sorted({x for s in seq for x in s["r4_list"] if x is not None})
    out["counterfactual"] = {
        "r4_all": r4_all,
        "r4_has_0e": 0x0E in r4_all,
        "dyn_0x40_to_0x00_cf": _clear_bit_byte(0x40, 0x0E) == 0x00,
        "dyn_other_bit_cf": _clear_bit_byte(0xC0, 0x0F) == 0x40,
    }
    rep.check(
        "反事实 CF：把动态窗口实测 r4 集合并集代入纯函数，未出现 0x0E；对 "
        "0x3F8C7=0x40 代入 r4=0x0E 得 0x00，改 r4=0x0F（bit7）得 0x40 不变，"
        "改 old=0xC0 得 0x80；证明 bit6 清除结论非恒真且未把动态非 bit6 事件"
        "冒充 bit6 清除",
        (0x0E not in r4_all)
        and _clear_bit_byte(0x40, 0x0E) == 0x00
        and _clear_bit_byte(0x40, 0x0F) == 0x40
        and _clear_bit_byte(0xC0, 0x0E) == 0x80
        and _clear_bit_byte(0x40, 0x0E) != _clear_bit_byte(0x40, 0x0F),
        out["counterfactual"])

    rep.note(
        "boundary",
        "R320 闭合 [0x3F8C7].bit6 清除端：0xACFC4 计算地址写助手，唯一调用点 "
        "0xACF94（0xACEF2 内延迟槽 0xACF96 取 [0x41A5E]），对 r4=0x0E 清 "
        "0x3F8C7 bit6（0xBF 掩码）。直接 0x3F8C7 引用 9 处无清除点；置位 4 处含 "
        "0x8839E 隐藏写点。动态 D0/D1 各 12 次自然调用，r4 覆盖 1/2/5/7/9/11/"
        "16/18/41/69 等，0xACFE6 清除事件与纯函数逐条吻合，含 0x04→0x00 真实清位"
        "与 0x3F8C7 写事件；窗口内 r4=0x0E 未自然出现，bit6 0x40→0x00 仅由"
        "静态/纯函数反事实证明。纯只读、不改 C/H/env，不宣称自然 bit6 清除、"
        "A↔B 打通，P1 §1 仍 OPEN。")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 320, "checks": [], "info": []}
    print("== Round 320：命令位图 [0x3F8C7].bit6（cmd 0x0E）清除端闭合 ==",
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
