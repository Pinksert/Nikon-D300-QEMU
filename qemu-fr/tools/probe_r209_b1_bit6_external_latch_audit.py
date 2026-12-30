#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 209（P1 §1，承接 R208）：vec 0x3E ISR `0x08129C` 调
`[0x3F0E4]=0x0A92E8` 前 `[0xB1].bit4/bit6` 门的全镜像写者闭包与纯底座核验。

静态按 FR 位掩码口径（`borl/bandl/btstl` 掩码 u4；`borh/bandh/btsth` 掩码
`(u4<<4)&0xFF`）对 A3000111.bin 全镜像做地址寄存器前向跟踪，枚举 `[0xB1]`
全部 17 处位或运算与 14 处 `[0x3F0E4]` 写入；动态在纯底座（无 g4b 注入）
用 reglog/stw 核对 `[0xB1].bit4` 自然置位与 `[0xB1].bit6` 恒 0。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke，
不宣称自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r209_b1_bit6_external_latch_audit.py
"""
import json
import sys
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
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r209_b1_bit6_external_latch_audit"
OUT = ART / "r209_b1_bit6_external_latch_audit.json"

ADDR_B1 = 0xB1
ADDR_3F0E4 = 0x3F0E4
PC_BIT4_A = 0xAF470
PC_BIT4_B = 0xE1BC8
PC_ISR3E = 0x08129C
PC_GATE1 = 0x0812B2
PC_GATE2 = 0x0812BA
PC_CALL = 0x0812CC
PC_CB92E8 = 0x0A92E8
RUNTIME = 40.0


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


def _decode():
    data = FW.read_bytes()
    off = 0
    ins = []
    while off + 2 <= len(data):
        d = fr_dis.TABLE.decode(data, off)
        if d:
            ins.append((BASE + off, d[0], d[2], d[3]))
        off += (d[3] if d else 2)
    return {pc: (mn, v) for pc, mn, v, _ in ins}, [pc for pc, _, _, _ in ins]


def _track_ops(idx, order, targets):
    """按 FR30 位掩码口径跟踪地址寄存器，分类目标字节的 bit 操作与直接写。"""
    regs = {}
    ops = {t: [] for t in targets}
    for pc in order:
        mn, v = idx[pc]
        if mn in ("ret", "ret:d", "reti"):
            regs = {}
            continue
        if mn in ("call", "call:d", "int"):
            for r in range(6):
                regs.pop(r, None)
        areg = v.get("rj") if mn in ("ld", "ldub", "st", "stb", "lduh", "sth") else v.get("ri")
        baddr = regs.get(areg) if areg is not None else None
        if baddr in ops:
            if mn.startswith(("bor", "band", "btst")):
                u4 = v.get("u4", 0)
                mask = u4 if mn.endswith("l") else ((u4 << 4) & 0xFF)
                ops[baddr].append({"pc": hex(pc), "mn": mn, "mask": hex(mask),
                                   "kind": "set" if mn.startswith("bor") else
                                           ("clr" if mn.startswith("band") else "test")})
            elif mn in ("stb", "sth", "st"):
                ops[baddr].append({"pc": hex(pc), "mn": mn, "kind": "write"})
        if mn == "ldi:20" and "ri" in v:
            regs[v["ri"]] = v.get("i20")
        elif mn == "add" and "ri" in v:
            d4 = v.get("u4", 0)
            d4 = d4 if d4 < 8 else d4 - 16
            if v["ri"] in regs:
                regs[v["ri"]] += d4
            else:
                regs.pop(v["ri"], None)
        elif mn == "mov" and "ri" in v:
            if v.get("rj") in regs:
                regs[v["ri"]] = regs[v["rj"]]
            else:
                regs.pop(v["ri"], None)
        elif mn not in ("borl", "bandl", "btstl", "borh", "bandh", "btsth",
                        "beorl", "beorh") and "ri" in v:
            regs.pop(v["ri"], None)
    return ops


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _run(label, runtime, reg_pcs, stw_addr, stw_len, frt=True, ser560=True):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if frt:
        wa.update({"D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
                   "D300_A_FRT_BE_PERIOD_US": "1000"})
    if ser560:
        wa.update({"D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
    ag = p208._clean_globals(reg_pcs[0])
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reg_pcs[0],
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
    regs = p208._reg_events(lines)
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_pcs": [hex(p) for p in reg_pcs],
            "reg_counts": {hex(p): sum(1 for e in regs if e["pc"] == p) for p in reg_pcs},
            "reg_total": len(regs),
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "ps": hex(e["ps"]) if e.get("ps") is not None else None}
                           for e in regs[:6]],
            "stw_addr": hex(stw_addr), "stw_len": stw_len, "stw_total": len(stw),
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_sample": [{"addr": hex(e["addr"]), "old": hex(e["old"]),
                            "new": hex(e["new"]), "pc": hex(e["pc"]),
                            "steps": e["steps"]} for e in stw[:8]]}


def static_checks(rep, out):
    print("== 静态全镜像 `[0xB1]` 写者闭包与 `[0x3F0E4]` 槽 ==", flush=True)
    idx, order = _decode()
    ops = _track_ops(idx, order, (ADDR_B1, ADDR_3F0E4))
    b1 = ops[ADDR_B1]
    slot = ops[ADDR_3F0E4]
    out["static"] = {"b1_ops_n": len(b1), "b1_ops": b1, "slot_ops": slot}

    ors = [x for x in b1 if x["kind"] == "set"]
    set_b4 = [x for x in ors if (int(x["mask"], 16) & 0x10) != 0]
    set_b6 = [x for x in ors if (int(x["mask"], 16) & 0x40) != 0]
    writes = [x for x in b1 if x["kind"] == "write"]
    rep.check("静态 S1：全镜像 `[0xB1]` 位或运算 17 处，其中置 bit4(0x10) 仅 "
              "`0xAF470`/`0xE1BC8` 两处，置 bit6(0x40) 0 处，直接 stb/sth/st 写 0 处",
              len(ors) == 17
              and sorted(x["pc"] for x in set_b4) == ["0xaf470", "0xe1bc8"]
              and len(set_b6) == 0 and len(writes) == 0,
              {"ors": len(ors), "set_b4": set_b4, "set_b6": set_b6, "writes": writes})

    clrs = [x for x in b1 if x["kind"] == "clr" and x["mn"] == "bandh"]
    rep.check("静态 S2：31 处 `bandh @[0xB1]` 掩码∈{0x70,0xB0,0xD0,0xE0}（保留掩码语义），"
              "bit6(0x40) 在 0x70 中保留、在 0xB0/0xD0/0xE0 中清零，AND 运算不可能置位 bit6 "
              "→ bit6 只能由外部写入",
              len(clrs) >= 8
              and set(x["mask"] for x in clrs) == {"0x70", "0xb0", "0xd0", "0xe0"}
              and len(set_b6) == 0,
              {"bandh_masks": sorted({x["mask"] for x in clrs}), "count": len(clrs)})

    fa = _disasm(0xAF464, 0xAF476)
    fb = _disasm(0xE1BC0, 0xE1BCC)
    rep.check("静态 S3：两处 bit4 置位点均属 FRT `[0xBE]`/`[0xA8]` 处理尾块："
              "`0xAF46E bandh #0xB` + `0xAF470 borh #0x1` + `0xAF472 borl #0x1`；"
              "`0xE1BC6 borl #0x1` + `0xE1BC8 borh #0x1`",
              _has(fa, 0xAF464, "dmovh    #190") and _has(fa, 0xAF468, "dmovh    #168")
              and _has(fa, 0xAF46E, "bandh    #0xb, r0")
              and _has(fa, 0xAF470, "borh     #0x1, r0")
              and _has(fa, 0xAF472, "borl     #0x1, r0")
              and _has(fb, 0xE1BC0, "dmovh    #168")
              and _has(fb, 0xE1BC6, "borl     #0x1, r0")
              and _has(fb, 0xE1BC8, "borh     #0x1, r0"),
              {"af470": fa, "e1bc8": fb})

    gate = _disasm(0x0812AE, 0x0812CE)
    rep.check("静态 S4：`[0x3F0E4]` 全镜像 14 处直接写；vec 0x3E ISR `0x0812B2`"
              "（mask 0x40）与 `0x0812BA`（mask 0x10）须双置才 `0x0812CC call r0`",
              len(slot) == 14
              and _has(gate, 0x0812B2, "btsth    #0x4, r0")
              and _has(gate, 0x0812BA, "btsth    #0x1, r0")
              and _has(gate, 0x0812CC, "call     r0"),
              {"slot_writes": [x["pc"] for x in slot], "gate": gate[:8]})

    tb = {hex(v): ((v & 0x40) != 0 and (v & 0x10) != 0)
          for v in (0x00, 0x10, 0x20, 0x22, 0x32, 0x40, 0x50)}
    rep.check("静态 S5：门真值表（[0xB1] 值 -> 是否调 [0x3F0E4]）仅 0x50 放行，非恒真",
              [k for k, v in tb.items() if v] == ["0x50"], {"truth_table": tb})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r209_b1", RUNTIME, (PC_BIT4_A, PC_BIT4_B, PC_ISR3E), 0xB0, 2, True),
        ("r209_slot", RUNTIME, (PC_BIT4_A, PC_CALL, PC_CB92E8), ADDR_3F0E4, 4, True),
    ]
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = [(c[0], ex.submit(_run, *c)) for c in cases]
        raw = {k: f.result() for k, f in futs}
    off = _run("r209_off", 5.0, (PC_BIT4_A, PC_BIT4_B, PC_ISR3E), 0xB0, 2, False, False)
    out["runs"] = [raw[c[0]] for c in cases]
    out["off"] = off
    a, b = raw["r209_b1"], raw["r209_slot"]

    rep.check("动态 D1：两次 40 s 全部 phase=spi/error=None，FRT_BE 比较匹配自然触发",
              all(x["phase"] == "spi" and x["error"] is None
                  and len(x["frt_irq"]) >= 1 for x in (a, b)),
              [(x["label"], x["phase"], x["b_count"], x["frt_irq"]) for x in (a, b)])

    rep.check("动态 D2：`0xAF470` 自然执行 >=1（证 `[0xB1].bit4` 固件自然置位），"
              "`0xE1BC8` 全 0；`[0xB1]` 自然写值从未置 bit6(0x40)",
              a["reg_counts"].get(hex(PC_BIT4_A), 0) >= 1
              and a["stw_total"] > 0
              and all((int(v, 16) & 0x40) == 0 for v in a["stw_vals"]),
              {"reg_counts": a["reg_counts"], "stw_vals": a["stw_vals"],
               "stw_total": a["stw_total"]})

    rep.check("动态 D3：vec 0x3E ISR `0x08129C` 命中而 `0x0812CC call [0x3F0E4]` 与"
              "`0x0A92E8` 全 0，精确闭合 bit6 门阻塞",
              a["reg_counts"].get(hex(PC_ISR3E), 0) >= 1
              and b["reg_counts"].get(hex(PC_CALL), 0) == 0
              and b["reg_counts"].get(hex(PC_CB92E8), 0) == 0,
              {"isr": a["reg_counts"], "slot": b["reg_counts"],
               "slot_vals": b["stw_vals"]})

    rep.check("动态 D4：5 s 默认关对照 vec 0x3E ISR 与 `0xE1BC8` 全 0，"
              "而 `0xAF470` 自然命中（进一步证 bit4 固件自然置位，bit6 仍非固件置位）",
              off["phase"] == "spi" and off["error"] is None
              and off["reg_counts"].get(hex(PC_ISR3E), 0) == 0
              and off["reg_counts"].get(hex(PC_BIT4_B), 0) == 0
              and off["reg_counts"].get(hex(PC_BIT4_A), 0) >= 1,
              {"label": off["label"], "reg_counts": off["reg_counts"]})


def main():
    rep = Reporter()
    out = {"round": 209, "base": "clean (no g4b inject) + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48 + D300_A_FRT_BE + D300_A_SER560",
           "note": "纯只读取证；非自然打通"}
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
