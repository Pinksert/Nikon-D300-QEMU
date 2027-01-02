#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 319（P1 §1，承接 R318）：`0x8884A` 同步事件 0x7D 确认助手的侧带标记写入闭合。

R318 确认 `0x8884A` 是同步事件码 0x7D 的投递/确认助手并闭合
`0x888E4 bandl #0xB` 清 `[0x3F409].bit2`；其按 `arg4=r9` 为 1/2 的分支
写侧带标记未展开。本轮纯只读闭合这段侧带写入：

  * 函数序言 `0x88854..0x8885C` 预置 `r8=0x3F9A3`、`r10=0x3F4C8`、
    `r11=0x3F5CD`。
  * `arg4=1` 分支 `0x88882..0x888A4`：读 `[0x3F5D5]`，`0x8888A orb r0,r8`
    对 `[0x3F9A3]` 做按位或写（动态 0→0，因 `[0x3F5D5]` 当轮为 0）；
    读取 `[0x3F5D8]` 并写 `[0x3F9A3]`；`0x8889A ldi #3,r0` / `0x8889C
    stb r11,r0` 写 `[0x3F5CD]=0x03`；`0x8889E ldi #0x3F8C7,r0` / `0x888A2
    borh #0x4,r0` 置 `[0x3F8C7]` bit6（0x40）。
  * `arg4=2` 分支 `0x888A6..0x888BC`：读 `[0x3F5D8]` 写 `[0x3F4C8]`，
    `0x888B4 ldi #2,r0` / `0x888B6 stb r11,r0` 写 `[0x3F5CD]=0x02`；
    `0x888B8 ldi #0x3F8CE,r0` / `0x888BC borh #0x1,r0` 置 `[0x3F8CE]`
    bit4（0x10）。其它 arg4 直接 `bra 0x888BE`，不写侧带。
  * 全镜像直接寻址引用：`[0x3F5CD]` 21 处、`[0x3F8C7]` 9 处、
    `[0x3F8CE]` 3 处，均有助手外读者（如 0x9E418、0x9EB50、0xA4506、
    0xD5AB4 等），说明这些侧带标记是全局可见状态；本轮只闭合写入端，
    不宣称消费者语义或自然事件链闭合。

真实 QEMU 对照（D0/D1 并行各 12 s，12 个只读 watch 地址 + 3 PC 采样）：
  * D0：`D300_A_UART=1` 无 IRQ；三 PC 全 0，侧带 PC/非零侧带写全无，
    `[0x3F409]` 仅开机零初始化。
  * D1：叠加 `D300_A_UART0_IRQ=1` + 3.0 s 外部 `"SS"`；三 PC 各 >=1；
    窗口内按序出现 `0x8888A [0x3F9A3] 0→0`、`0x8889C [0x3F5CD] 0→3`、
    `0x888A2 [0x3F8C7] 0→0x40`，位于 `0x8884A` 入口与 `0x888BE` 之间；
    `[0x3F5D8]/[0x3F4C8]/[0x3F8CE]` 窗口内无写；随后 `0x888E4` 清
    `[0x3F409].bit2`。纯只读、不改 C/H、不新增 env、不注入。

运行（WSL/Linux）：
    python3 -u qemu-fr/tools/probe_r319_event7d_sideband_markers.py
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
       "r319_event7d_sideband_markers")
OUT = ART / "r319_event7d_sideband_markers.json"
RUNTIME = 12.0

CLEANUP_ENTRY = 0x08884A
CALLSITE_88A10 = 0x088A10
WAIT_STAGE = 0x0888BE
WATCH_ADDRS = (0x3F409, 0x3F5CC, 0x3F5D4, 0x3FE6A, 0x3F405, 0x3F04A,
               0x3F5CD, 0x3F5D8, 0x3F8C7, 0x3F8CE, 0x3F4C8, 0x3F9A3)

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


def _borh_byte(old, imm):
    """`borh #imm,Ri` 置高半字节中的 bit：imm=4→0x40、imm=1→0x10。"""
    return old | ((imm & 0x0F) << 4)


def _sideband(arg4, old_8c7=0, old_8ce=0):
    """0x8884A 分支 r9=arg4 的侧带写结果：(3F5CD, 3F8C7, 3F8CE)。"""
    if arg4 == 1:
        return 3, _borh_byte(old_8c7, 4), old_8ce
    if arg4 == 2:
        return 2, old_8c7, _borh_byte(old_8ce, 1)
    return None, old_8c7, old_8ce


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
    td = Path("/tmp") / ("r319_" + label)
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
    wlog = "/tmp/r319_watch_%s.log" % label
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
        "label": label, "uart0_irq": uart0_irq,
        "inject_delay": inject_delay,
        "payload": payload.hex() if inject_delay is not None else None,
        "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "pc_counts": pc_counts,
        "uart_raise_count": len(uart_raise),
        "uart_raise_sample": uart_raise[:4],
        "reg_events": regs[:80], "watch_events": watch,
    }


def static_checks(rep, out):
    print("== 静态：0x8884A 分支侧带标记写入 ==", flush=True)
    all_lines = _disasm(BASE, BASE + len(FW.read_bytes()))
    hdr = _disasm(0x08884A, 0x088882)
    br1 = _disasm(0x088882, 0x0888A6)
    br2 = _disasm(0x0888A6, 0x0888BE)
    bra0 = _disasm(0x088878, 0x088882)
    refs = {hex(a): _ref_sites(all_lines, a)
            for a in (0x3F5CD, 0x3F8C7, 0x3F8CE)}
    out["static"] = {"hdr": hdr, "br1": br1, "br2": br2,
                     "bra0": bra0, "refs": refs}

    rep.check(
        "静态 S1a：序言 0x88854/0x88858/0x8885C 预置 r8=0x3F9A3、"
        "r10=0x3F4C8、r11=0x3F5CD；arg4=1 分支 0x88882 读 [0x3F5D5]，"
        "0x8888A `orb r0,r8` 写 [0x3F9A3]，0x8889A/0x8889C `ldi #3` + "
        "`stb r11,r0` 写 [0x3F5CD]=3，0x8889E/0x888A2 `ldi #0x3F8C7` + "
        "`borh #0x4,r0` 置 [0x3F8C7].bit6，尾部 bra 0x888BE",
        _has(hdr, 0x088854, "ldi:20   #0x3f9a3, r8")
        and _has(hdr, 0x088858, "ldi:20   #0x3f4c8, r10")
        and _has(hdr, 0x08885c, "ldi:20   #0x3f5cd, r11")
        and _has(br1, 0x088882, "ldi:20   #0x3f5d5, r12")
        and _has(br1, 0x08888a, "orb      r0, r8")
        and _has(br1, 0x08889a, "ldi:8    #0x3, r0")
        and _has(br1, 0x08889c, "stb      r11, r0")
        and _has(br1, 0x08889e, "ldi:20   #0x3f8c7, r0")
        and _has(br1, 0x0888a2, "borh     #0x4, r0")
        and _has(br1, 0x0888a4, "bra"),
        {"hdr": hdr, "br1": br1})

    rep.check(
        "静态 S1b：arg4=2 分支 0x888A6 读 [0x3F5D8] 写 [0x3F4C8]（r10），"
        "0x888B4/0x888B6 `ldi #2` + `stb r11,r0` 写 [0x3F5CD]=2，"
        "0x888B8/0x888BC `ldi #0x3F8CE` + `borh #0x1,r0` 置 [0x3F8CE].bit4；"
        "其它 arg4 经 0x88880 `bra 0x888BE` 跳过侧带写",
        _has(br2, 0x0888a6, "ldi:20   #0x3f5d8, r0")
        and _has(br2, 0x0888ae, "stb      r10, r1")
        and _has(br2, 0x0888b4, "ldi:8    #0x2, r0")
        and _has(br2, 0x0888b6, "stb      r11, r0")
        and _has(br2, 0x0888b8, "ldi:20   #0x3f8ce, r0")
        and _has(br2, 0x0888bc, "borh     #0x1, r0")
        and _has(bra0, 0x088880, "bra"),
        {"br2": br2, "bra0": bra0})

    refs_ok = (len(refs["0x3f5cd"]) == 21 and len(refs["0x3f8c7"]) == 9
               and len(refs["0x3f8ce"]) == 3
               and 0x9E418 in refs["0x3f8c7"]
               and 0xA4506 in refs["0x3f8ce"]
               and 0xD5AB4 in refs["0x3f8ce"]
               and any(0x89000 <= s < 0x8C000 for s in refs["0x3f5cd"]))
    rep.check(
        "静态 S2：全镜像直接寻址引用计数与助手外读者存在——[0x3F5CD] 21 处"
        "（含 0x89772/0x89CF2/0x8B21A 等 0x89000–0x8BFFF 段）、[0x3F8C7] 9 处"
        "（含 0x9E418）、[0x3F8CE] 3 处（含 0xA4506/0xD5AB4），侧带标记为"
        "全局可见状态",
        refs_ok, {"refs": refs})

    tbl = [list(_sideband(1, 0, 0)), list(_sideband(1, 0x85, 0)),
           list(_sideband(2, 0, 0)), list(_sideband(2, 0, 0x8A)),
           list(_sideband(0, 0x85, 0x8A))]
    out["static"]["pure"] = {"sideband": tbl,
                             "borh4": hex(_borh_byte(0x85, 4)),
                             "borh1": hex(_borh_byte(0x8A, 1))}
    rep.check(
        "静态 S3：纯函数非恒真——`_sideband(1,0,0)→(3,0x40,0)`，"
        "`(1,0x85,0)→(3,0xC5,0)` 保低位，`(2,0,0)→(2,0,0x10)`，"
        "`(2,0,0x8A)→(2,0,0x9A)` 保低位，`(0,0x85,0x8A)→(None,0x85,0x8A)` "
        "不变；`borh #4` 对 0x85 得 0xC5、`borh #1` 对 0x8A 得 0x9A",
        tbl == [[3, 0x40, 0], [3, 0xC5, 0], [2, 0, 0x10],
                [2, 0, 0x9A], [None, 0x85, 0x8A]]
        and _borh_byte(0x85, 4) == 0xC5 and _borh_byte(0x8A, 1) == 0x9A,
        out["static"]["pure"])

    rep.check(
        "静态 S4：分支写集互斥——arg4=1 只置 [0x3F8C7].bit6 且写 [0x3F5CD]="
        "3，arg4=2 只置 [0x3F8CE].bit4 且写 [0x3F5CD]=2，其它 arg4 无侧带；"
        "S1 与 S2 的助手内外引用不产生恒真断言",
        _sideband(1)[0] == 3 and _sideband(2)[0] == 2
        and _sideband(1)[1] == 0x40 and _sideband(1)[2] == 0
        and _sideband(2)[1] == 0 and _sideband(2)[2] == 0x10
        and _sideband(3) == (None, 0, 0),
        {"s1": _sideband(1), "s2": _sideband(2), "s3": _sideband(3)})


def dynamic_checks(rep, out):
    print("== 动态：D0/D1 各 12 s 并行（12 watch + 3 PC） ==", flush=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        f0 = pool.submit(_run, "uart0_only", False, None, b"", RUNTIME)
        f1 = pool.submit(_run, "irq_ss", True, 3.0, b"SS", RUNTIME)
        d0 = f0.result()
        d1 = f1.result()
    out["runs"] = [d0, d1]

    rep.check(
        "动态 D1：D0/D1 phase=spi/error=None/b_count>10；D0 uart_raise=0、"
        "D1 uart_raise>0；D0 三 PC 全 0、D1 三 PC 均 >=1；D0 侧带 PC "
        "0x8888A/0x8889C/0x888A2 事件全无，且 [0x3F5CD]/[0x3F8C7]/[0x3F8CE] "
        "在 D0 无非零写；[0x3F409] D0 仅开机零初始化",
        all(r["phase"] == "spi" and r["error"] is None
            and (r["b_count"] or 0) > 10 for r in (d0, d1))
        and d0["uart_raise_count"] == 0 and d1["uart_raise_count"] > 0
        and all(v == 0 for v in d0["pc_counts"].values())
        and all(v >= 1 for v in d1["pc_counts"].values())
        and not any(e["pc"] in (0x8888A, 0x8889C, 0x888A2)
                    for e in d0["watch_events"])
        and not any(e["addr"] in (0x3F5CD, 0x3F8C7, 0x3F8CE)
                    and e["new"] != 0 for e in d0["watch_events"])
        and all(e["pc"] == 0x80518 and e["new"] == 0
                for e in d0["watch_events"] if e["addr"] == 0x3F409),
        {"d0": (d0["phase"], d0["error"], d0["b_count"],
                d0["uart_raise_count"], d0["pc_counts"]),
         "d1": (d1["phase"], d1["error"], d1["b_count"],
                d1["uart_raise_count"], d1["pc_counts"])})

    regs = d1["reg_events"]
    entries = [e for e in regs if e["pc"] == CLEANUP_ENTRY]
    waits = [e for e in regs if e["pc"] == WAIT_STAGE]
    entry_step = entries[0]["steps"] if entries else None
    wait_step = waits[-1]["steps"] if waits else None
    ev = d1["watch_events"]
    w_a3 = [e for e in ev if e["addr"] == 0x3F9A3 and e["pc"] == 0x8888A]
    w_cd = [e for e in ev if e["addr"] == 0x3F5CD and e["pc"] == 0x8889C
            and e["old"] == 0 and e["new"] == 3]
    w_c7 = [e for e in ev if e["addr"] == 0x3F8C7 and e["pc"] == 0x888A2
            and e["old"] == 0 and e["new"] == 0x40]
    seq_ok = (entry_step is not None and wait_step is not None
              and w_a3 and w_cd and w_c7
              and entry_step < w_a3[0]["step"] < w_cd[0]["step"]
              < w_c7[0]["step"] < wait_step)
    out["sequence"] = {
        "entry_step": entry_step, "wait_step": wait_step,
        "a3_step": w_a3[0]["step"] if w_a3 else None,
        "cd_step": w_cd[0]["step"] if w_cd else None,
        "c7_step": w_c7[0]["step"] if w_c7 else None,
        "entry_r4": entries[0]["regs"].get(4) if entries else None,
        "entry_r5": entries[0]["regs"].get(5) if entries else None,
    }
    rep.check(
        "动态 D2：D1 `0x8884A` 入口与 `0x888BE` 之间按序出现三个侧带写："
        "0x8888A [0x3F9A3] 0→0（orb）、0x8889C [0x3F5CD] 0→3、"
        "0x888A2 [0x3F8C7] 0→0x40（borh #4）；入口 r4=1、r5=0x7D",
        bool(seq_ok) and out["sequence"]["entry_r4"] == 1
        and out["sequence"]["entry_r5"] == 0x7D,
        {"sequence": out["sequence"], "a3": len(w_a3),
         "cd": len(w_cd), "c7": len(w_c7)})

    win = []
    if entry_step is not None and wait_step is not None:
        win = [e for e in ev if entry_step <= e["step"] <= wait_step]
    quiet = [e for e in win if e["addr"] in (0x3F5D8, 0x3F4C8, 0x3F8CE)]
    clear_ev = [e for e in ev if e["addr"] == 0x3F409 and e["pc"] == 0x888E4
                and e["old"] == 4 and e["new"] == 0]
    rep.check(
        "动态 D3：侧带写窗口内 [0x3F5D8]/[0x3F4C8]/[0x3F8CE] 无写事件（"
        "arg4=1 不置 [0x3F8CE].bit4），随后 0x888E4 清 [0x3F409] 0x04→0x00，"
        "证明侧带写发生在同步事件 0x7D 确认路径上",
        not quiet and bool(clear_ev),
        {"quiet": [(hex(e["addr"]), hex(e["old"]), hex(e["new"]),
                    hex(e["pc"])) for e in quiet],
         "clear": len(clear_ev), "window_events": len(win)})

    cf1 = _sideband(1, 0, 0)
    cf2 = _sideband(2, 0, 0)
    cf0 = _sideband(0, 0x85, 0x8A)
    out["counterfactual"] = {
        "arg1": list(cf1), "arg2": list(cf2), "arg0": list(cf0),
        "dynamic_entry": [out["sequence"]["entry_r4"],
                          out["sequence"]["entry_r5"]],
    }
    rep.check(
        "反事实 CF：动态入口 r4=1 代入 `_sideband` 得 (3,0x40,0)；改 r4=2 "
        "得 (2,0,0x10)（改置 [0x3F8CE].bit4 而非 [0x3F8C7].bit6）；改 r4=0 "
        "得 (None,0x85,0x8A) 无侧带；证明断言非恒真",
        cf1 == (3, 0x40, 0)
        and out["sequence"]["entry_r4"] == 1
        and cf2 == (2, 0, 0x10) and cf0 == (None, 0x85, 0x8A),
        out["counterfactual"])

    rep.note(
        "boundary",
        "R319 闭合 0x8884A 侧带写入端：序言预置 r8=0x3F9A3/r10=0x3F4C8/"
        "r11=0x3F5CD；arg4=1 分支读 [0x3F5D5] 并 orb 写 [0x3F9A3]，"
        "读 [0x3F5D8]，0x8889C 写 [0x3F5CD]=3，0x888A2 置 [0x3F8C7].bit6；"
        "arg4=2 分支写 [0x3F5CD]=2、0x888BC 置 [0x3F8CE].bit4；其它 arg4 跳过。"
        "全镜像引用计数 21/9/3 且助手外有读者（0x9E418/0xA4506/0xD5AB4 等）。"
        "真实 D1 在 0x8884A 入口与 0x888BE 间按序出现 0x8888A/0x8889C/0x888A2 "
        "三个侧带写，窗口内 [0x3F5D8]/[0x3F4C8]/[0x3F8CE] 无写，随后 0x888E4 "
        "清 [0x3F409].bit2；D0 全无。纯只读、不改 C/H/env，不宣称消费者语义、"
        "自然握手 ISR 或 A↔B 打通，P1 §1 仍 OPEN。")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 319, "checks": [], "info": []}
    print("== Round 319：0x8884A 同步事件 0x7D 确认助手侧带标记写入闭合 ==",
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
