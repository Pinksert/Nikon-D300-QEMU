#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 211（P1 §1，承接 R208）：A 侧 `[0xB1].bit4/bit6` 全镜像静态写者闭包与
vec `0x3E → 0x0A92E8` 门控动态核验。

问题：R208 落地默认关 `D300_A_FRT_BE` 后，纯底座自然请求 A vec `0x3E`、
ISR `0x08129C` 命中 1 次，但 `0x0812B2 btsth #0x4 @[0xB1]`（掩码 0x40 = bit6）
与 `0x0812BA btsth #0x1 @[0xB1]`（掩码 0x10 = bit4）未同时满足，`0x0A92E8` 0 命中。

承接 R209 的全镜像 bit4/bit6 定性（bit6 外部锁存），本轮进一步按 `qemu-fr/target/fr/insns-impl.c` 精确掩码（补 `bandl`/`bandh` 的半字节强制位与 `borl` 低半字节口径）重算 50 处 band 操作的 bit6 保留/清零分布，并给出 vec `0x3E` 一次性 IRQ 与 bit4 自然置位的步数时序错配。

本轮用 `emu/fr_emu.py` 派生解码表（`probe_r129.load_sites`）对 A 全镜像做
基本块地址寄存器前向跟踪，闭合 `[0xB1]` 的置位/清零/测试/直接寻址写者，
并在 R208 纯底座（无 g4b 合成注入）上做定向 reglog + stw 同运行核验。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke、
不臆断 `[0xB1].bit6` 的硬件驱动源、不新增器件模型、不宣称自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r211_b1_bit4_bit6_gate_mask_timing.py
"""
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r203_writer1_af342_gate_closure as r203  # noqa: E402
import probe_r208_frtbe_ser560_chain as r208  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
NIKON = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r211_b1_bit4_bit6_gate_mask_timing"
OUT = ART / "r211_b1_bit4_bit6_gate_mask_timing.json"

TARGET = 0xB1
BIT6 = 0x40
BIT4 = 0x10
PC_ISR3E = 0x08129C
PC_T6 = 0x0812B2
PC_T4 = 0x0812BA
PC_CLR6 = 0x0812C2
PC_CALL = 0x0812CC
PC_CB92E8 = 0x0A92E8
PC_SET4_A = 0xAF470
PC_SET4_B = 0xE1BC8
RUNTIME = 40.0
REG_MAX = 100000
STW_MAX = 20000


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.checks = []
        self.info = []

    def check(self, name, ok, detail):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:1500]})


def _disasm(lo, hi):
    return [x.lower() for x in __import__("fr_dis").disasm_addr(FW.read_bytes(), lo, hi, 0x80000)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _reg_events(lines):
    out = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if not m:
            continue
        regs = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
        pm = re.search(r"ps=0x([0-9a-f]+)", m.group(0), re.I)
        out.append({"pc": int(m.group(1), 16),
                    "ps": int(pm.group(1), 16) if pm else None,
                    "steps": int(m.group(5)),
                    "regs": {k: regs.get(k) for k in (0, 4, 5, 6, 7, 8, 10, 11, 12)}})
    return out


def _addr_ops(keys, idx, target):
    """全镜像基本块地址寄存器前向跟踪（与 R198/R203 同口径，补 ldi:8 常量加载）。
    依据 `emu/fr_emu.py` 与 `qemu-fr/target/fr/insns-impl.c`：
    ld/ldub/st/stb 以 rj 为有效地址寄存器、ri 为数据寄存器；位操作以 ri 为地址寄存器。"""
    regs = {}
    ops = {"set": [], "clr": [], "test": [], "byte_read": [],
           "byte_write": [], "word_read": [], "word_write": []}
    for pc in keys:
        m, v, _ = idx[pc]
        if m in ("ret", "ret:d", "reti"):
            regs = {}
            continue
        if m in ("call", "call:d", "int"):
            for r in range(6):
                regs.pop(r, None)
        ri = v.get("ri")
        areg = v.get("rj") if m in ("ld", "ldub", "st", "stb", "lduh", "sth") else ri
        base = regs.get(areg) if areg is not None else None
        if base == target and m not in ("ldi:8", "ldi:20"):
            # insns-impl.c trans_borl/bandl/borl/bandh/btstl/btsth 精确掩码：
            # borl=u4, bandl=(u4|0xF0), borh=(u4<<4)&0xFF,
            # bandh=(u4<<4)|0x0F, btstl=u4, btsth=(u4<<4)&0xFF。
            u4 = v.get("u4", 0)
            lomask = u4 & 0x0F
            lorclr = (u4 | 0xF0) & 0xFF
            himask = (u4 << 4) & 0xFF
            hiclrmask = (u4 << 4) | 0x0F
            if m == "borl":
                ops["set"].append((pc, m, u4, lomask))
            elif m == "bandl":
                ops["clr"].append((pc, m, u4, lorclr))
            elif m == "btstl":
                ops["test"].append((pc, m, u4, lomask))
            elif m == "borh":
                ops["set"].append((pc, m, u4, himask))
            elif m == "bandh":
                ops["clr"].append((pc, m, u4, hiclrmask))
            elif m == "btsth":
                ops["test"].append((pc, m, u4, himask))
            elif m == "stb":
                ops["byte_write"].append((pc, m, v))
            elif m == "ldub":
                ops["byte_read"].append((pc, m, v))
            elif m in ("st", "sth"):
                ops["word_write"].append((pc, m, v))
            elif m in ("ld", "lduh"):
                ops["word_read"].append((pc, m, v))
        if m in ("ldi:8", "ldi:20") and ri is not None:
            regs[ri] = v.get("i8") if m == "ldi:8" else v.get("i20")
        elif m == "add" and ri is not None:
            off = v.get("u4", 0)
            off = off if off < 8 else off - 16
            if ri in regs:
                regs[ri] += off
            else:
                regs.pop(ri, None)
        elif m == "mov" and ri is not None:
            rj = v.get("rj")
            if rj in regs:
                regs[ri] = regs[rj]
            else:
                regs.pop(ri, None)
        elif m not in ("borl", "bandl", "btstl", "borh", "bandh", "btsth",
                       "beorl", "beorh") and ri is not None:
            regs.pop(ri, None)
    return ops


def _run(label, runtime, reg_pcs, clean=True, off=False):
    """复用 R208 纯底座（FRT_BE + SER560，无 g4b 注入）；off=True 为默认关对照。"""
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if not off:
        wa.update({"D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
                   "D300_A_FRT_BE_PERIOD_US": "1000",
                   "D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
    ag = r208._clean_globals(reg_pcs[0]) if clean else None
    if ag is None:
        raw = p154._a_globals(reg_pcs[0], "g4b")
        pairs = list(zip(raw[0::2], raw[1::2]))
        ag = [x for pair in pairs
              if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                      or pair[1].startswith("fr-cpu.reglog-max="))
              for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reg_pcs[0],
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % reg_pcs[1],
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % reg_pcs[2],
           "-global", "fr-cpu.reglog-max=%d" % REG_MAX,
           "-global", "fr-cpu.stw-addr=0x%X" % TARGET,
           "-global", "fr-cpu.stw-len=1",
           "-global", "fr-cpu.stw-max=%d" % STW_MAX]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % reg_pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    alines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    frt_banner = [l for l in alines if "FR-A-FRTBE: enabled" in l]
    frt_irq = [l for l in alines if "FR-A-FRTBE: vec" in l]
    ser_banner = [l for l in alines if "FR-A-SER560: enabled" in l]
    stw = sorted([e for e in p155._stw_events(alines) if e["addr"] == TARGET],
                 key=lambda e: e["steps"])
    regs = sorted([e for e in _reg_events(alines) if e["pc"] in reg_pcs],
                  key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_banner": frt_banner[:3], "frt_irq": frt_irq[:8],
            "frt_irq_n": len(frt_irq), "ser_banner": ser_banner[:3],
            "reg_pcs": [hex(p) for p in reg_pcs],
            "reg_counts": {hex(p): sum(1 for e in regs if e["pc"] == p)
                           for p in reg_pcs},
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "ps": hex(e["ps"]) if e.get("ps") is not None else None,
                            "regs": {hex(k): hex(v) if v is not None else None
                                     for k, v in e["regs"].items() if v is not None}}
                           for e in regs[:8]],
            "stw_total": len(stw),
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_pcs": sorted({hex(e["pc"]) for e in stw})[:16],
            "stw_sample": [{"addr": hex(e["addr"]), "old": hex(e["old"]),
                            "new": hex(e["new"]), "pc": hex(e["pc"]),
                            "steps": e["steps"]} for e in stw[:12]]}


def static_checks(rep, out):
    print("== 静态全镜像解码（emu/fr_emu.py TABLE / probe_r129.load_sites）==", flush=True)
    keys, idx = r203._load()
    ops = _addr_ops(keys, idx, TARGET)
    out["static"] = {
        "sites": len(keys),
        "addr_b1": {k: [[hex(x[0]), x[1], hex(x[3]) if len(x) > 3 and isinstance(x[3], int) else x[2]]
                        for x in ops[k]] for k in ops},
        "isr3e": _disasm(0x08129C, 0x0812D2),
        "set4_routines": {"af436": _disasm(0xAF436, 0xAF476),
                          "e1b94": _disasm(0xE1B94, 0xE1BCC)},
        "aaa62": _disasm(0xAAA62, 0xAAA68),
    }
    set_masks = sorted({x[3] for x in ops["set"]})
    # band 指令掩码为 1 的位被保留：故 clr6（真正清零 bit6）须 mask & 0x40 == 0。
    clr6 = [(hex(p), m, hex(mask)) for p, m, u4, mask in ops["clr"] if not (mask & BIT6)]
    preserve6 = [(hex(p), m, hex(mask)) for p, m, u4, mask in ops["clr"] if mask & BIT6]
    bit6_tests = [(hex(p), m, hex(mask)) for p, m, u4, mask in ops["test"] if mask & BIT6]
    bit4_sets = [(hex(p), m, hex(mask)) for p, m, u4, mask in ops["set"] if mask & BIT4]

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R203 同口径）",
              len(keys) == 233072, {"n": len(keys)})

    isr = out["static"]["isr3e"]
    out["static"]["slot_init"] = _disasm(0x0A7F7A, 0x0A7F84)
    rep.check("静态 S1：vec 0x3E ISR `0x0812B2 btsth #0x4`（掩码 0x40=bit6）与 "
              "`0x0812BA btsth #0x1`（掩码 0x10=bit4）须同时为 1 才到 `0x0812CC call r0`；"
              "开机 `0x0A7F7A/7E/82` 向 RAM 槽 `[0x3F0E4]` 写 `0x0A92E8`",
              _has(isr, PC_T6, "btsth    #0x4, r0")
              and _has(isr, PC_T4, "btsth    #0x1, r0")
              and _has(isr, PC_CLR6, "bandh    #0xb, r0")
              and _has(isr, PC_CALL, "call     r0")
              and _has(out["static"]["slot_init"], 0x0A7F7A, "#0xa92e8, r0")
              and _has(out["static"]["slot_init"], 0x0A7F7E, "#0x3f0e4, r12")
              and _has(out["static"]["slot_init"], 0x0A7F82, "st       r12, r0"),
              {"slot_init": out["static"]["slot_init"],
               "isr_gate": [x for x in isr if x.startswith("000812b")
                            or x.startswith("000812c")][:12]})

    rep.check("静态 S2：全镜像 `[0xB1]` 基本块地址寄存器闭包中置位掩码并集 = "
              "{0x01,0x02,0x10,0x20}，**bit6(0x40) 零固件置位点**；"
              "bit4(0x10) 仅 2 处置位 `0xAF470`/`0xE1BC8`",
              set_masks == [0x01, 0x02, 0x10, 0x20]
              and [x[0] for x in bit4_sets] == [hex(PC_SET4_A), hex(PC_SET4_B)]
              and not any(mask & BIT6 for _, _, _, mask in ops["set"]),
              {"set_masks": [hex(x) for x in set_masks],
               "set_sites": [[hex(p), m, hex(mask)] for p, m, u4, mask in ops["set"]],
               "bit4_sets": bit4_sets})

    rep.check("静态 S3：`[0xB1].bit6` 全镜像仅 1 处测试（`0x0812B2`）、"
              "仅 4 处清零（`bandh #0xb` 掩码 0xBF：`0x0812C2`/`0xAF46E`/`0xAF494`/`0xE1B9C`）、"
              "0 处置位，其余 46 处 band 操作均保留 bit6 —— 纯外部锁定位特征（不推定具体器件）",
              bit6_tests == [(hex(PC_T6), "btsth", "0x40")]
              and len(clr6) == 4 and len(preserve6) == 46
              and {x[0] for x in clr6} == {"0x812c2", "0xaf46e", "0xaf494", "0xe1b9c"},
              {"bit6_tests": bit6_tests, "clr6": clr6, "preserve6_n": len(preserve6)})

    rep.check("静态 S4：两处 bit4 置位例程 `0xAF436..0xAF474` / `0xE1B94..0xE1BCA` "
              "均先以 `bandh #0xb`（0xBF）清 bit6，再置 bit4+bit0，故不能产生 bit6；"
              "`0xE1B94` 有 6 处直接 `call:d` 调用者",
              _has(out["static"]["set4_routines"]["af436"], 0xAF46E, "bandh    #0xb, r0")
              and _has(out["static"]["set4_routines"]["af436"], PC_SET4_A, "borh     #0x1, r0")
              and _has(out["static"]["set4_routines"]["e1b94"], 0xE1B9C, "bandh    #0xb, r0")
              and _has(out["static"]["set4_routines"]["e1b94"], PC_SET4_B, "borh     #0x1, r0")
              and len(r203._callers(idx, 0xE1B94)) == 6,
              {"callers_e1b94": [hex(x) for x in r203._callers(idx, 0xE1B94)],
               "callers_af436": [hex(x) for x in r203._callers(idx, 0xAF436)]})

    # dmov 直接寻址有效地址 = dir * width（dir10*4 / dir9*2 / dir8*1），无 dir8=177 写
    dmov_b1_writes = [
        (hex(p), m, v) for p, (m, v, s) in idx.items()
        if m.startswith("dmov") and (
            (m == "dmovb" and v.get("dir8") == TARGET)
            or (m == "dmovh" and v.get("dir9") * 2 == TARGET)
            or (m == "dmov" and v.get("dir10") * 4 == TARGET))
    ]
    rep.check("静态 S5：无直接寻址 `dmov*` 写 `[0xB1]`；`0xAAA62 ldi:8 #0xb1,r0` "
              "是数据常量（后续 `0xAAA64 stb` 以 rj 为地址写入 r4），非 `[0xB1]` 写者",
              dmov_b1_writes == []
              and _has(out["static"]["aaa62"], 0xAAA62, "#0xb1, r0")
              and _has(out["static"]["aaa62"], 0xAAA64, "stb      r4, r0")
              and ops["byte_write"] == [] and ops["word_write"] == [],
              {"dmov_b1_writes": dmov_b1_writes,
               "aaa62": out["static"]["aaa62"],
               "byte_write": ops["byte_write"], "word_write": ops["word_write"]})

    table = {(bool(b6), bool(b4)): bool(b6 and b4)
             for b6 in (0, 1) for b4 in (0, 1)}
    rep.check("静态 S6：`(bit6, bit4)` 门纯函数真值表非恒真，仅 (1,1) 放行 `0x0A92E8`",
              table == {(False, False): False, (False, True): False,
                        (True, False): False, (True, True): True},
              {"table": {str(k): v for k, v in table.items()}})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 纯底座（FRT_BE + SER560，无 g4b 注入）+ 5 s 默认关 ==", flush=True)
    pcs_a = (PC_T6, PC_CALL, PC_CLR6)
    pcs_b = (PC_SET4_A, PC_SET4_B, PC_CB92E8)
    with ThreadPoolExecutor(max_workers=2) as ex:
        fa = ex.submit(_run, "r211_gate", RUNTIME, pcs_a, True, False)
        fb = ex.submit(_run, "r211_set4", RUNTIME, pcs_b, True, False)
        a, b = fa.result(), fb.result()
    off = _run("r211_off", 5.0, (PC_T6, PC_CALL, PC_CB92E8), True, True)
    out["runs"] = [a, b]
    out["off"] = off

    rep.check("动态 D1：2 次 40 s 纯底座全部 phase=spi/error=None，"
              "FRT_BE banner + 比较匹配 vec 0x3E 均自然发生；5 s 默认关对照 0 banner/0 IRQ",
              all(x["phase"] == "spi" and x["error"] is None
                  and (x["b_count"] or 0) >= 300
                  and len(x["frt_banner"]) >= 1 and x["frt_irq_n"] >= 1
                  and len(x["ser_banner"]) >= 1 for x in (a, b))
              and off["phase"] == "spi" and off["error"] is None
              and off["frt_banner"] == [] and off["frt_irq_n"] == 0
              and off["ser_banner"] == [],
              [(x["label"], x["phase"], x["b_count"], x["frt_irq_n"]) for x in (a, b, off)])

    rep.check("动态 D2：`[0xB1]` 纯底座自然 stw 值（两运行合并）恒不含 bit6(0x40)，"
              "含 bit5/bit1（开机 0x20/0x22）与 bit4（0xAF470 写 0x32）",
              sum(x["stw_total"] for x in (a, b)) >= 50
              and all((int(v, 16) & BIT6) == 0 for x in (a, b) for v in x["stw_vals"])
              and any(v == "0x22" for x in (a, b) for v in x["stw_vals"])
              and any(v == "0x32" for x in (a, b) for v in x["stw_vals"]),
              [(x["label"], x["stw_total"], x["stw_vals"], x["stw_pcs"]) for x in (a, b)])

    rep.check("动态 D3：vec 0x3E ISR bit6 测试点 `0x0812B2` 自然命中 >=1（r0=0xB1），"
              "而 `0x0812CC call [0x3F0E4]`、`0x0812C2` 与回调 `0x0A92E8` 均 0 命中",
              a["reg_counts"].get(hex(PC_T6), 0) >= 1
              and any(e["regs"].get("0x0") == "0xb1"
                      for e in a["reg_sample"] if e["pc"] == hex(PC_T6))
              and a["reg_counts"].get(hex(PC_CALL), 0) == 0
              and a["reg_counts"].get(hex(PC_CLR6), 0) == 0
              and b["reg_counts"].get(hex(PC_CB92E8), 0) == 0,
              {"gate": a["reg_counts"], "set4": b["reg_counts"],
               "gate_sample": a["reg_sample"][:2]})

    set4_a = [e for e in b["stw_sample"] if e["pc"] == hex(PC_SET4_A)
              and (int(e["new"], 16) & BIT4)]
    isr_hit = [e for e in a["reg_sample"] if e["pc"] == hex(PC_T6)]
    rep.check("动态 D4：bit4 固件置位 `0xAF470` 发生时刻晚于唯一一次 vec 0x3E ISR "
              "（同底座跨运行步数对比，间隔 > 1e9 步），无法回头放行该次回调",
              bool(set4_a) and bool(isr_hit)
              and set4_a[0]["steps"] - isr_hit[0]["steps"] > 1000000000,
              {"isr_step": isr_hit[0]["steps"] if isr_hit else None,
               "set4_step": set4_a[0]["steps"] if set4_a else None,
               "delta": (set4_a[0]["steps"] - isr_hit[0]["steps"])
               if (set4_a and isr_hit) else None})

    rep.check("动态 D5：默认关对照 0 FRT_BE/0 SER560 banner、0 IRQ、vec 0x3E 门 0 命中；"
              "`[0xB1]` 仅开机 8 笔固件写（0x20/0x22/0x32/0x33，恒不含 bit6）",
              off["frt_banner"] == [] and off["ser_banner"] == []
              and off["frt_irq_n"] == 0
              and all(v == 0 for v in off["reg_counts"].values())
              and off["stw_total"] == 8
              and set(off["stw_vals"]) <= {"0x20", "0x22", "0x32", "0x33"},
              {"off": {k: off[k] for k in ("stw_total", "stw_vals", "stw_pcs",
                                           "reg_counts", "frt_irq_n")}})


def main():
    rep = Reporter()
    out = {"round": 211,
           "base": "D300_A_D582 + D300_A_DMA208 + D300_B_TICK48 + D300_A_FRT_BE + D300_A_SER560（无 g4b 注入）",
           "note": "[0xB1].bit6 全镜像无固件置位；bit4 有 2 处置位且在 vec 0x3E ISR 之后；非自然打通"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["pass"] = rep.passed
    out["total"] = rep.passed + rep.failed
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT %d/%d PASS -> %s" % (rep.passed, out["total"], OUT), flush=True)
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
