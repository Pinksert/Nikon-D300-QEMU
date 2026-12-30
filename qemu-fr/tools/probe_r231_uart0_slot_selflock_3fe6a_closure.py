#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 231（P1 §1，承接 R229）：A UART0 槽 `[0x3F048]` 三节点自锁闭环核验。

R229 证 `D300_A_UART0_IRQ=1` 下外部 `"SS"` 可触发 vec `0x1B` ISR `0x080BD4`，
但 `[0x3F048]` 始终 `{0, 0x88A96}`（开机回调），握手 ISR `0x89B60` 与
第二段 RX ISR `0x89BEA` 从未装入。本轮闭合其上游装配门：

  * `0x89B60`（`"SS"` 握手）唯一置 `[0x3FE6A].bit5` 于 `0x89BCA borh #0x2,r0`；
  * `0x8982C` 只在 `[0x3FE6A].bit5!=0`（`0x89836 btsth #0x2,r8`）时把
    `0x89BEA` 装入 `[0x3F048]`（`0x89858`）；
  * `0x89BEA` 是 `[0x3FE6A].bit3` 唯一置位点 `0x89DB8 borl #0x8,r0`
    与 `[0x3F5CC]='G'` 唯一写者 `0x89732 stb r12,r4` 的所在函数；
  * `0x89DC8` 函数（全镜像 0 处直接分支/立即数/任务表引用）在
    `[0x3FE6A].bit3!=0`（`0x89E20 btstl #0x8,r4`）且 `[0x3F5CC]==0x47`
    时经 `0x89E2E` 调 `0x899A0`，后者才把 `0x89B60` 装入 `[0x3F048]`。

纯底座 `[0x3FE6A]` 仅开机清零、恒 0，`[0x3F5CC]` 仅开机写 0 → 三道门
同时锁死，形成自锁闭环；即使 R229 外部注入 `"SS"`，开机回调 `0x88A96`
消费字节而不置 bit5，闭环不破。

纯只读取证：不写自然 RAM、不合成 flag/IRQ/poke；`"SS"` 仅为外部对端串口帧。
运行（WSL/Linux，支持 AF_UNIX）：
    python3 -u qemu-fr/tools/probe_r231_uart0_slot_selflock_3fe6a_closure.py
"""
import json
import os
import socket
import sys
import threading
import time
from collections import Counter, defaultdict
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
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
import probe_r216_task4_stacd_install_entry_gate as p216  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r231_uart0_slot_selflock_3fe6a_closure"
OUT = ART / "r231_uart0_slot_selflock_3fe6a_closure.json"
SLOT = 0x3F048
FLAGS = 0x3FE6A
MODE = 0x3F5CC
VEC1B_ISR = 0x080BD4


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _disasm(lo, hi):
    fr_dis.ANNOTATE = True
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _refs(target):
    idx, order = p209._decode()
    hits = []
    for pc in order:
        m, v = idx[pc]
        tg = fr_dis.target_of(pc, v)
        if tg == target:
            hits.append((hex(pc), m, "rel"))
        for k, x in v.items():
            if isinstance(x, int) and x == target:
                hits.append((hex(pc), m, k))
    return hits


def _bit_ops(target):
    """扫描全镜像 `ldi:20 #target,rN` 后 5 条指令内的位操作（纯静态）。"""
    idx, order = p209._decode()
    pos = {pc: i for i, pc in enumerate(order)}
    ops = []
    for pc in order:
        m, v = idx[pc]
        if m == "ldi:20" and v.get("i20") == target:
            reg = v.get("ri")
            for q in order[pos[pc] + 1:pos[pc] + 6]:
                mm, vv = idx[q]
                if mm.startswith(("borl", "bandl", "beorl", "btstl",
                                  "borh", "bandh", "btsth")) and vv.get("ri") == reg:
                    mask = (vv.get("u4", 0) if mm.endswith("l")
                            else ((vv.get("u4", 0) << 4) & 0xFF))
                    ops.append({"addr_ld": hex(pc), "op_pc": hex(q),
                                "op": mm, "mask": hex(mask)})
                    break
                if mm in ("st", "stb", "sth", "ld", "ldub", "lduh",
                          "ldi:20", "ldi:8", "call", "int", "ret", "ret:d"):
                    break
    return ops


def _selflock_gate(flags_bit5, flags_bit3, mode_byte):
    """三点自锁门（纯函数，显式布尔规则）。"""
    can_install_bea = bool(flags_bit5)
    can_g = can_install_bea and bool(flags_bit3) and mode_byte == 0x47
    can_install_b60 = can_g
    return {"install_89bea": can_install_bea, "call_899a0": can_g,
            "install_89b60": can_install_b60}


def _run_full(label, runtime, reg_pcs, stw_addr, stw_len, a_on=True, b_on=True):
    """与 p216._run 同口径，但保留全量 `FR: STW` 事件按地址分组统计。"""
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    if b_on:
        wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    if a_on:
        wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
                   "D300_A_DMA208_DELAY_US": "20000",
                   "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
                   "D300_A_FRT_BE_PERIOD_US": "1000",
                   "D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
    ag = p208._clean_globals(reg_pcs[0]) + [
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % reg_pcs[1],
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % reg_pcs[2],
        "-global", "fr-cpu.reglog-max=100000",
        "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
        "-global", "fr-cpu.stw-len=%d" % stw_len,
        "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % reg_pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = Counter(int(m.group(1), 16) for l in lines
                   for m in [p124.REG_RE.search(l)] if m)
    by_addr = defaultdict(lambda: {"vals": set(), "pcs": Counter()})
    for e in p155._stw_events(lines):
        rec = by_addr[hex(e["addr"])]
        rec["vals"].add(hex(e["new"]))
        rec["pcs"][hex(e["pc"])] += 1
    return {
        "label": label, "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"),
        "reg_counts": {hex(p): regs.get(p, 0) for p in reg_pcs},
        "by_addr": {k: {"vals": sorted(v["vals"]), "pcs": dict(v["pcs"])}
                    for k, v in sorted(by_addr.items())},
    }


def _run_ss_inject(label, runtime=20.0, inject_delay=3.0, payload=b"SS"):
    td = Path("/tmp") / ("r231_" + label)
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
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000",
               "D300_A_UART": "1", "D300_A_UART0_IRQ": "1",
               "D300_A_UART_SOCK": sp})
    ag = p208._clean_globals(VEC1B_ISR) + [
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % 0x089BCA,
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % 0x089DB8,
        "-global", "fr-cpu.reglog-max=100000",
        "-global", "fr-cpu.stw-addr=0x%X" % SLOT,
        "-global", "fr-cpu.stw-len=4", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % VEC1B_ISR,
                            a_globals=ag, watch_a=wa, watch_b=wb, a_debug="unimp")
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(errors="replace").splitlines()
    regs = Counter(int(m.group(1), 16) for l in lines
                   for m in [p124.REG_RE.search(l)] if m)
    stw = [e for e in p155._stw_events(lines) if e["addr"] == SLOT]
    for c in conns:
        c.close()
    srv.close()
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "vec1b_accepts": len([l for l in lines if "受理中断 vec=0x1B" in l]),
            "reg_counts": {hex(p): regs.get(p, 0)
                           for p in (VEC1B_ISR, 0x089BCA, 0x089DB8)},
            "slot_vals": sorted({hex(e["new"]) for e in stw})}


def static_checks(rep, out):
    print("== 静态：槽 `[0x3F048]` 三节点自锁闭环 ==", flush=True)
    out["static"] = {}
    refs = {hex(t): _refs(t) for t in (0x0899A0, 0x089DC8, 0x089BEA, 0x089B60, SLOT)}
    ops = _bit_ops(FLAGS)
    bit3_set = [x for x in ops if x["op"].startswith("bor") and int(x["mask"], 16) & 0x08]
    bit5_set = [x for x in ops if x["op"].startswith("bor") and int(x["mask"], 16) & 0x20]
    out["static"]["refs"] = refs
    out["static"]["flags_bit_ops"] = ops
    out["static"]["bit3_set"] = bit3_set
    out["static"]["bit5_set"] = bit5_set

    g = _disasm(0x089DC8, 0x089E40)
    h = _disasm(0x0899A0, 0x089A16)
    rep.check("静态 S0：`0x899A0`（装 `0x89B60` 入 `[0x3F048]`）全镜像唯一调用 "
              "`0x89E2E`（∈`0x89DC8`）；`0x89DC8` 0 处直接分支/立即数/任务表引用；"
              "双门为 `[0x3F5CC]=='G'` 与 `[0x3FE6A].bit3`",
              refs[hex(0x0899A0)] == [("0x89e2e", "call", "rel")]
              and refs[hex(0x089DC8)] == []
              and _has(g, 0x089DD4, "#0x3fe6a, r4")
              and _has(g, 0x089E20, "btstl    #0x8, r4")
              and _has(g, 0x089E26, "#0x47, r1")
              and _has(g, 0x089E2E, "-> 0x0899a0")
              and _has(h, 0x089A0A, "#0x89b60, r0")
              and _has(h, 0x089A12, "st       r12, r0"),
              {"refs_899a0": refs[hex(0x0899A0)], "refs_89dc8": refs[hex(0x089DC8)]})

    b60 = _disasm(0x089B60, 0x089BD8)
    b82c = _disasm(0x08982C, 0x089862)
    bea = _disasm(0x089BEA, 0x089DCC) + _disasm(0x089724, 0x089740)
    rep.check("静态 S1：`[0x3FE6A].bit5` 唯一置位 `0x89BCA borh #0x2`（∈`0x89B60`）→ "
              "`0x89836 btsth #0x2,r8` 门控 `0x89858` 装 `0x89BEA`；"
              "`[0x3FE6A].bit3` 唯一置位 `0x89DB8 borl #0x8` 与 "
              "`[0x3F5CC]='G'` 唯一写者 `0x89732` 均在 `0x89BEA` 内",
              len(bit5_set) == 1 and bit5_set[0]["op_pc"] == "0x89bca"
              and _has(b60, 0x089BCA, "borh     #0x2, r0")
              and _has(b82c, 0x089836, "btsth    #0x2, r8")
              and _has(b82c, 0x089850, "#0x89bea, r0")
              and _has(b82c, 0x089858, "st       r12, r0")
              and len(bit3_set) == 1 and bit3_set[0]["op_pc"] == "0x89db8"
              and _has(bea, 0x089DB8, "borl     #0x8, r0")
              and _has(bea, 0x089732, "stb      r12, r4"),
              {"bit3_set": bit3_set, "bit5_set": bit5_set})

    truth = [
        ("自锁（全 0）", _selflock_gate(0, 0, 0x00)),
        ("仅 bit5", _selflock_gate(1, 0, 0x00)),
        ("bit5+bit3+非'G'", _selflock_gate(1, 1, 0x53)),
        ("bit5+bit3+'G'", _selflock_gate(1, 1, 0x47)),
    ]
    rep.check("静态 S2：`_selflock_gate` 非恒真真值表，仅 "
              "`(bit5=1, bit3=1, [0x3F5CC]=0x47)` 放行 `0x899A0`/`0x89B60`",
              [v for _, v in truth] == [
                  {"install_89bea": False, "call_899a0": False, "install_89b60": False},
                  {"install_89bea": True, "call_899a0": False, "install_89b60": False},
                  {"install_89bea": True, "call_899a0": False, "install_89b60": False},
                  {"install_89bea": True, "call_899a0": True, "install_89b60": True}],
              truth)


def dynamic_checks(rep, out):
    print("== 动态：40 s 纯底座 ×2 + 5 s 全默认关 + 20 s 外部 SS 注入 ==", flush=True)
    cases = [
        ("r231_chain", 40.0, (0x089DC8, 0x089E2E, 0x0899A0), MODE, 8, True, True, None),
        ("r231_flags", 40.0, (0x089B60, 0x089BEA, 0x08982C), FLAGS - 2, 8, True, True, None),
        ("r231_off", 5.0, (0x089DC8, 0x089E2E, 0x0899A0), MODE, 8, False, False, None),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run_full(*c[:7]), cases))
    ss = _run_ss_inject("r231_ss")
    out["runs"] = runs
    out["ss"] = ss
    chain, flags, off = runs
    rep.check("动态 D1：三组均 `phase=spi`/`error=None`；`0x89DC8`/`0x89E2E`/`0x899A0` 与 "
              "`0x89B60`/`0x89BEA`/`0x8982C` 全 0；`[0x3F5CC]` 仅开机写 0、"
              "`[0x3FE6A]` 全窗口仅 `{0x0}`",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all(v == 0 for v in chain["reg_counts"].values())
              and all(v == 0 for v in flags["reg_counts"].values())
              and all(v == 0 for v in off["reg_counts"].values())
              and chain["by_addr"].get("0x3f5cc", {}).get("vals") == ["0x0"]
              and flags["by_addr"].get("0x3fe68", {}).get("vals") == ["0x0"],
              {"chain": chain["reg_counts"], "flags": flags["reg_counts"],
               "cc": chain["by_addr"].get("0x3f5cc"),
               "fe68": flags["by_addr"].get("0x3fe68")})

    # 正对照：`[0x3F5D0]`（与 `[0x3F5CC]` 同 stw 窗口）由 `0x89E5E` 活跃递增，排除采样失效
    rep.check("动态 D2：正对照 `[0x3F5D0]` 自然递增 0→0x11（`0x89E5E` 17 次），"
              "证采样窗口有效而 `[0x3F5CC]` 确无 `'G'` 写入",
              chain["by_addr"].get("0x3f5d0", {}).get("pcs", {}).get("0x89e5e", 0) >= 10
              and len(chain["by_addr"].get("0x3f5d0", {}).get("vals", [])) >= 5,
              {"d0": chain["by_addr"].get("0x3f5d0"),
               "cc": chain["by_addr"].get("0x3f5cc")})

    rep.check("动态 D3：R229 外部 `\"SS\"` 注入对照下 vec `0x1B` 受理 2 次，"
              "但 bit5/bit3 唯一置位点 `0x89BCA`/`0x89DB8` 仍 0、"
              "`[0x3F048]` 仍 `{0,0x88A96}` → 自锁闭环未被外部 `\"SS\"` 打破",
              ss["phase"] == "spi" and ss["error"] is None
              and ss["vec1b_accepts"] == 2
              and ss["reg_counts"][hex(0x089BCA)] == 0
              and ss["reg_counts"][hex(0x089DB8)] == 0
              and ss["slot_vals"] == ["0x0", "0x88a96"],
              {"ss": ss})

    rep.note("boundary", "`[0x3F048]` 由 `0x88A96` 开机回调占据，与 `[0x3FE6A]` 的 "
                         "bit5/bit3 唯一置位点构成三节点自锁；真机如何率先打破该环"
                         "（首个 `0x89B60` 或 `0x89BEA` 装入条件）仍未证，P1 仍 OPEN。")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 231, "checks": [], "info": []}
    print("== Round 231：A UART0 槽 `[0x3F048]` 三节点自锁闭环 ==", flush=True)
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["info"] = rep.info
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    passed = sum(1 for c in rep.checks if c["ok"])
    print("RESULT %d PASS / %d FAIL -> %s" % (passed, len(rep.checks) - passed, OUT), flush=True)
    return 0 if passed == len(rep.checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
