#!/usr/bin/env python3
"""Round 238: P1 FRT compare channel A/B 0xB1 latch contract and FRT_BE arm-bit mismatch audit.

Read-only probe (reglog + stw only; no C model edit, no flag/IRQ injection).

Verifies and closes:
1. Two FRT compare channels share status/control byte [0xB1]:
   - Channel A (Half A): compare reg 0xA8, SW enable bit4 (0x10), HW event latch bit6 (0x40),
     slot [0x3F0E0]; ISR ack clears bit6 (`bandh #0xb` mask (0xB<<4)|0xF = 0xBF).
   - Channel B (Half B): compare reg 0xAA, SW enable bit5 (0x20), HW event latch bit7 (0x80),
     slot [0x3F0E4]; ISR ack clears bit7 (`bandh #0x7` mask (7<<4)|0xF = 0x7F).
2. R208 D300_A_FRT_BE model contract errors (default-off opt-in diagnostic model):
   - Arms on `d->cmp[1] & 0x20` (bit5 of low byte 0xAB of the compare value) instead of
     firmware enable flag `[0xB1].bit5` (`borh #2` at 0xA7FA8 is on r0=r11+1 with r11=0xB0 -> 0xB1).
   - Only maps 0xAA and 0xBE; never maps 0xA8 (written 19 times on base) or 0xB1.
   - Disarms itself (`d->armed = false`) after first match and never sets 0xB1 bit6/bit7 event flags,
     which on real FRT hardware are the compare-match pending latches cleared by the ISR.
3. Counterfactual: D300_A_FRT_BE=0 removes vec 0x3E ISR entry (0x08129C=0) while firmware
   still naturally writes 0xAA (0x271 once) and 0xA8 (19 times) and sets 0xB1 enable bits.
"""
import json
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "emu"))
sys.path.insert(0, str(REPO / "qemu-fr" / "tools"))
from fr_src_view import read_source  # Round 265 split-module source view

import fr_dis  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
import probe_r219_flag1_4000_writer_closure_and_af6b6_erratum as p219  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r225_task1_8133a_wai_flg3_2000_closure as r225  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

fr_dis.ANNOTATE = True
BASE = 0x80000
DATA = (REPO / "data" / "A3000111.bin").read_bytes()
NITA = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
INSNS_C = REPO / "qemu-fr" / "target" / "fr" / "insns-impl.c"
OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r238_frtbe_arm_bit_mismatch_and_b1_latch_contract"
OUT_JSON = OUT_DIR / "r238_frtbe_arm_bit_mismatch_and_b1_latch_contract.json"

MASK_BANDH = lambda u4: (u4 << 4) | 0x0F
MASK_BORH = lambda u4: (u4 << 4) & 0xFF
TASK6_780_MASK = 0x780


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(DATA, lo, hi, BASE)]


def _has(lines, pc, needle):
    pref = f"{pc:08x}"
    return any(l.startswith(pref) and needle in l for l in lines)


def model_arm_after_write(cmp_bytes):
    """Exact R208 model condition: cmp[1] is byte at 0xAB (low byte of 16-bit cmp)."""
    return bool(cmp_bytes[1] & 0x20)


def model_frt_sim(cmp16, n_ticks):
    """Pure simulation of d300_a_frtbe_write + timer_cb from reset (armed=False, cnt=0)."""
    cmp_b = [(cmp16 >> 8) & 0xFF, cmp16 & 0xFF]
    armed = model_arm_after_write(cmp_b)
    cnt = 0
    irq_count = 0
    for _ in range(n_ticks):
        if not armed:
            # timer only re-scheduled on tick while timer active; once unarmed timer callback stops being called
            break
        cnt = (cnt + 1) & 0xFFFF
        if (cnt & 0x1FFF) == (cmp16 & 0x1FFF):
            armed = False
            irq_count += 1
    return {"irq_count": irq_count, "armed_final": armed, "cnt_final": cnt}


def isr_8129c_step(b1, slot_e0, slot_e4):
    """Exact logic of ISR 0x08129C Half A + Half B using C-verified bandh masks."""
    calls = []
    if (b1 & 0x40) and (b1 & 0x10):
        b1 &= MASK_BANDH(0xB)  # 0xBF: clears bit6 before calling [0x3F0E0]
        if slot_e0:
            calls.append("slot_e0")
        else:
            calls.append("fallback_81336_a")
    if (b1 & 0x80) and (b1 & 0x20):
        b1 &= MASK_BANDH(0x7)  # 0x7F: clears bit7 before calling [0x3F0E4]
        if slot_e4:
            calls.append("slot_e4")
        else:
            calls.append("fallback_81336_b")
    return b1, calls


def half_b_chain_sim(mem6_byte, hw_sets_bit7_on_tick2):
    """Simulate two vec 0x3E ISR ticks on Half B with 0xA92E8 -> 0xA9616 chain."""
    # Initial pre-wait arm by 0xA7F7A/0xA7FA8/0xA7FAC: slot=0xA92E8, b1 has bit5 (0x20) and bit1 (0x02).
    b1 = 0x22
    slot_e4 = 0x0A92E8
    flag4 = 0
    cmp_rearms = 0
    trace = []

    def cb_a92e8(b1_in):
        nonlocal slot_e4, flag4, cmp_rearms
        # 0xA930C/0xA9312 clear bit5/bit1, 0xA9320 installs 0xA9616 into [0x3F0E4],
        # 0xA932A writes [0xAA]=[0xBE]+0x7A2, 0xA9330/0xA9336 restore bit5/bit1.
        b1_in &= ~0x22
        slot_e4 = 0x0A9616
        cmp_rearms += 1
        b1_in |= 0x22
        if mem6_byte & 0x02:  # 0xA935A btstl #2 on r0=6 -> [0x6].bit1
            slot_e4 = 0
            flag4 |= 0x100  # 0xA93A6 set_flg(4,0x100)
        # else 0xA9386 bra:d -> 0xA93A8 epilogue: keeps slot=0xA9616, no set_flg
        return b1_in

    def cb_a9616(b1_in):
        nonlocal slot_e4, flag4
        b1_in &= ~0x22
        slot_e4 = 0
        flag4 |= 0x200  # 0xA9636 set_flg(4,0x200)
        return b1_in

    # Tick 1: hardware compare match sets bit7 of 0xB1
    b1 |= 0x80
    # ISR Half B: checks bit7 & bit5, clears bit7, calls [slot_e4]
    if (b1 & 0x80) and (b1 & 0x20):
        b1 &= MASK_BANDH(0x7)
        fn = "0xA92E8" if slot_e4 == 0x0A92E8 else ("0xA9616" if slot_e4 == 0x0A9616 else "none")
        trace.append(f"tick1:call {fn}")
        if slot_e4 == 0x0A92E8:
            b1 = cb_a92e8(b1)
        elif slot_e4 == 0x0A9616:
            b1 = cb_a9616(b1)
    snap1 = {"b1": b1, "slot_e4": slot_e4, "flag4": flag4, "cmp_rearms": cmp_rearms}

    # Tick 2
    if hw_sets_bit7_on_tick2:
        b1 |= 0x80
    if (b1 & 0x80) and (b1 & 0x20):
        b1 &= MASK_BANDH(0x7)
        fn = "0xA92E8" if slot_e4 == 0x0A92E8 else ("0xA9616" if slot_e4 == 0x0A9616 else "none")
        trace.append(f"tick2:call {fn}")
        if slot_e4 == 0x0A92E8:
            b1 = cb_a92e8(b1)
        elif slot_e4 == 0x0A9616:
            b1 = cb_a9616(b1)
    else:
        trace.append("tick2:no_dispatch")
    snap2 = {"b1": b1, "slot_e4": slot_e4, "flag4": flag4, "cmp_rearms": cmp_rearms}
    return snap1, snap2, trace


def b1_block_abstract_census(idx, order):
    labels = set()
    for pc in order:
        m, v = idx[pc]
        if (m.startswith("b") and m not in ("borl", "borh", "bandl", "bandh", "btstl", "btsth")) or m in ("call", "call:d"):
            t = fr_dis.target_of(pc, v)
            if t:
                labels.add(t)
    regs = {}
    hits = []
    for pc in order:
        if pc in labels:
            regs = {}
        m, v = idx[pc]
        if m in ("borh", "borl", "bandh", "bandl", "btsth", "btstl") and regs.get(v.get("ri")) == 0xB1:
            u4 = v["u4"]
            if m == "btsth":
                mask = (u4 << 4) & 0xFF
            elif m == "btstl":
                mask = u4
            elif m == "borh":
                mask = (u4 << 4) & 0xFF
            elif m == "borl":
                mask = u4
            elif m == "bandh":
                mask = (~MASK_BANDH(u4)) & 0xFF
            else:
                mask = (~(u4 | 0xF0)) & 0xFF
            op = "test" if m.startswith("bt") else ("set" if m.startswith("bor") else "clr")
            bits = tuple(b for b in range(8) if (mask >> b) & 1)
            hits.append((op, bits, hex(pc)))
        elif m in ("stb", "sth", "st") and regs.get(v.get("rj")) == 0xB1:
            hits.append(("store", (0, 1, 2, 3, 4, 5, 6, 7), hex(pc)))
        ri = v.get("ri")
        if m.startswith("ldi") and ri is not None:
            val = v.get("i20", v.get("i8", v.get("i32")))
            regs[ri] = val & 0xFFFFFFFF if val is not None else None
        elif m == "mov" and ri is not None:
            regs[ri] = regs.get(v.get("rj"))
        elif m == "add" and ri is not None:
            imm = v.get("u4", v.get("i8", v.get("i20")))
            pv = regs.get(ri)
            regs[ri] = (pv + imm) & 0xFFFFFFFF if (pv is not None and imm is not None) else None
        elif m.startswith(("ld", "sub", "and", "or", "xor", "lsl", "lsr", "asr", "ext", "mulu", "div")) and ri is not None:
            regs[ri] = None
    return hits


def _run_case(label, pcs, stw_addr, stw_len, extra_wa=None):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
    })
    if extra_wa:
        wa.update(extra_wa)
    ag = p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", f"{key}=0x{pc:X}"]
    ag += ["-global", "fr-cpu.reglog-max=100000",
           "-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
           "-global", f"fr-cpu.stw-len={stw_len}",
           "-global", "fr-cpu.stw-max=30000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(r225.REPO / "data" / "B3000111.bin"),
                            runtime_b=40.0, reg_pc="0x%X" % pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    per = {pc: [] for pc in pcs}
    for line in lines:
        m = p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per:
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            per[int(m.group(1), 16)].append((int(m.group(5)), {hex(k): hex(v) for k, v in kv.items()}))
    stw = [e for e in p155._stw_events(lines) if stw_addr <= e["addr"] < stw_addr + stw_len]
    stw_vals = defaultdict(set)
    stw_pcs = defaultdict(lambda: defaultdict(set))
    for e in stw:
        stw_vals[hex(e["addr"])].add(hex(e["new"]))
        stw_pcs[hex(e["addr"])][hex(e["pc"])].add(hex(e["new"]))
    return {
        "label": label,
        "phase": r.get("phase"),
        "error": r.get("error"),
        "b_count": r.get("b_count"),
        "frt_raise_n": sum(1 for l in lines if "FR-A-FRTBE: vec" in l),
        "counts": {hex(p): len(per[p]) for p in pcs},
        "steps_min": {hex(p): (min(s for s, _ in per[p]) if per[p] else None) for p in pcs},
        "first": {hex(p): (per[p][0][1] if per[p] else None) for p in pcs},
        "stw_vals": {k: sorted(v) for k, v in sorted(stw_vals.items())},
        "stw_pcs": {k: {pc: sorted(vs) for pc, vs in sorted(d.items())} for k, d in sorted(stw_pcs.items())},
    }


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


def main():
    rep = Reporter()
    idx, order = p209._decode()
    nita_src = read_source(NITA, encoding="utf-8", errors="replace")
    insns_src = INSNS_C.read_text(encoding="utf-8", errors="replace")
    s0 = nita_src.index("/* ---- R208: A-side FRT")
    s1 = nita_src.index("/* ----", s0 + 20)
    frt_block = nita_src[s0:s1]

    # S1: dmovh scaling (dir9*2) and load vs store direction
    raw_7fa2 = int.from_bytes(DATA[0x0A7FA2 - BASE:0x0A7FA2 - BASE + 2], "big")
    raw_7f98 = int.from_bytes(DATA[0x0A7F98 - BASE:0x0A7F98 - BASE + 2], "big")
    aa_stores = [hex(pc) for pc in order if idx[pc][0] == "dmovh" and idx[pc][1].get("dir9") == 0x55]
    a8_stores = [hex(pc) for pc in order if idx[pc][0] == "dmovh" and idx[pc][1].get("dir9") == 0x54]
    rep.check("静态 S1：`dmovh` 实际字节地址 = `dir9*2`（`insns-impl.c` C 源码核实）："
              "`0xA7FA2` 编码 `0x1955` 为 `dmovr13h` 把 `r13` 半字写入 `0x55*2=0xAA`，`0xA7F98` 编码 "
              "`0x095F` 为 `dmov2r13h` 从 `0x5F*2=0xBE` 读半字入 `r13`；`0xAA` 全部 `dmovh` 写点共 "
              f"{len(aa_stores)} 处，无 `0xAB` 字节控制写",
              raw_7fa2 == 0x1955 and raw_7f98 == 0x095F
              and idx[0x0A7FA2][1]["dir9"] * 2 == 0xAA and idx[0x0A7F98][1]["dir9"] * 2 == 0xBE
              and "fr_dmov_st(ctx, (uint32_t)a->dir9 * 2, cpu_r[13], 2);" in insns_src
              and "fr_dmov_ld(cpu_r[13], (uint32_t)a->dir9 * 2, 2);" in insns_src
              and len(aa_stores) == 10 and "0xa7fa2" in aa_stores and "0xa932a" in aa_stores
              and len(a8_stores) >= 4 and "0xaf468" in a8_stores,
              {"aa_stores": aa_stores, "a8_stores": a8_stores})

    # S2: FRT_BE model source arm-bit misbinding and missing 0xA8 / 0xB1 windows
    rep.check("静态 S2（模型源码契约错误）：R208 `D300_A_FRT_BE` 段内仅以 `d->cmp[1] & D300_A_FRT_BE_ARM`"
              "（`cmp[1]`=`0xAB` 低字节 bit5 `0x20`）作武装位，注释误写 `0xA7FA8 borh #0x2 @[0xAB]`；"
              "模型只注册 `0xAA`（长 2）与 `0xBE`（长 2）窗口，整段不出现 `0xB1` 或 `0xA8` MMIO 注册，"
              "匹配后 `d->armed = false` 且从不写客户机 `0xB1`",
              "#define D300_A_FRT_BE_ARM  0x20u" in frt_block
              and "d->cmp[1] & D300_A_FRT_BE_ARM" in frt_block
              and "d->armed = false;" in frt_block
              and "borh #0x2 @[0xAB]" in frt_block
              and "D300_A_FRT_BE_CMP, &d->iomem_cmp, 3" in nita_src
              and "D300_A_FRT_BE_CNT, &d->iomem_cnt, 3" in nita_src
              and "0xb1" not in frt_block.lower() and "0x0000a8" not in frt_block.lower()
              and "0x0000b1" not in nita_src.lower() and "0x0000b0" not in nita_src.lower()
              and "0x0000a8" not in nita_src.lower()
              and "#define D300_A_FRT_BE_CMP  0x0000AA" in frt_block
              and "#define D300_A_FRT_BE_CNT  0x0000BE" in frt_block,
              {"block_bytes": len(frt_block)})

    # S3: firmware's 0xA7FA8 actually writes [0xB1] bit5 (0x20), not 0xAB
    d7fa4 = _disasm(0x0A7FA0, 0x0A7FB0)
    rep.check("静态 S3（固件真实武装序列）：`0xA7F22 ldi #0xb0, r11` 后经 `r0=r11+1` 执行 `0xA7FA8 borh #0x2`"
              "（掩码 `(2<<4)&0xFF=0x20`）与 `0xA7FAC borl #2`（掩码 `0x02`），作用地址均为 `0xB1`；"
              "`0xA8FA4`/`0xA9330` 同样是 `0xB1` 的 `0x20` 位置位。S3 由动态 D6 `stw` 物理地址进一步实证",
              _has(_disasm(0x0A7F22, 0x0A7F26), 0x0A7F22, "#0xb0, r11")
              and _has(d7fa4, 0x0A7FA4, "mov") and _has(d7fa4, 0x0A7FA6, "add      #0x1, r0")
              and _has(d7fa4, 0x0A7FA8, "borh     #0x2, r0")
              and _has(d7fa4, 0x0A7FAC, "borl     #0x2, r11")
              and _has(d7fa4, 0x0A7FA8, "#0xab") is False,
              {"dis": d7fa4})

    # S4: ISR 0x08129C Half A / Half B ack + callback truth table
    tt = {
        "0x20": isr_8129c_step(0x20, 0xA92E8, 0xA92E8),
        "0xA0": isr_8129c_step(0xA0, 0xAE08A, 0xA92E8),
        "0x50": isr_8129c_step(0x50, 0xAE08A, 0xA92E8),
        "0xF0": isr_8129c_step(0xF0, 0xAE08A, 0xA92E8),
        "0x80_no_en": isr_8129c_step(0x80, 0xAE08A, 0xA92E8),
        "0xA0_null_slot": isr_8129c_step(0xA0, 0xAE08A, 0),
    }
    rep.check("静态 S4（ISR 自清应答真值表）：ISR `0x08129C` 在调用回调前自行清硬件锁存位——Half A"
              "（`bit6 0x40`+`bit4 0x10`）于 `0x812C2 bandh #0xb`（掩码 `0xBF`）清 bit6 后调 `[0x3F0E0]`；"
              "Half B（`bit7 0x80`+`bit5 0x20`）于 `0x812E6 bandh #0x7`（掩码 `0x7F`）清 bit7 后调 `[0x3F0E4]`；"
              "仅事件位无使能位（`0x80`）不分派也不清锁存，槽空则走 `0x81336` 兜底",
              _has(_disasm(0x812C0, 0x812C6), 0x812C2, "bandh    #0xb")
              and _has(_disasm(0x812E4, 0x812EA), 0x812E6, "bandh    #0x7")
              and "fr_bit_rmw(ctx, a->ri, (uint32_t)((a->u4 << 4) | 0x0F), 0);" in insns_src
              and tt["0x20"] == (0x20, [])
              and tt["0xA0"] == (0x20, ["slot_e4"])
              and tt["0x50"] == (0x10, ["slot_e0"])
              and tt["0xF0"] == (0x30, ["slot_e0", "slot_e4"])
              and tt["0x80_no_en"] == (0x80, [])
              and tt["0xA0_null_slot"] == (0x20, ["fallback_81336_b"]),
              tt)

    # S5: 0xB1 firmware bit-op partition (0 firmware setters for bit6/bit7)
    b1_hits = b1_block_abstract_census(idx, order)
    sets_bits = set()
    set_pcs = defaultdict(set)
    clr_pcs = defaultdict(set)
    test_pcs = defaultdict(set)
    stores = []
    for op, bits, pc in b1_hits:
        if op == "set":
            sets_bits.update(bits)
            for b in bits:
                set_pcs[b].add(pc)
        elif op == "clr":
            for b in bits:
                clr_pcs[b].add(pc)
        elif op == "test":
            for b in bits:
                test_pcs[b].add(pc)
        else:
            stores.append(pc)
    rep.check("静态 S5（`0xB1` 位分工闭包）：固件对 `0xB1` 无任何直接 `stb`/`st`/`sth` 全字节写；位 `set` 只涉及"
              " bit `{0,1,4,5}`（软件使能/子标志），对 **bit6/bit7 固件置位点为 0**；bit6/bit7 在固件中只有"
              " `clr`（ISR `0x812C2`/`0x812E6` 与取消辅助函数）和 `test`（bit6 测试唯一 PC `0x812B2`、"
              "bit5 测试唯一 PC `0x812DE`，均在 ISR 内）→ bit6/bit7 确为硬件置位、ISR/软件应答清零的事件锁存位",
              len(stores) == 0
              and sets_bits == {0, 1, 4, 5}
              and len(set_pcs[6]) == 0 and len(set_pcs[7]) == 0
              and "0xaf470" in set_pcs[4]
              and test_pcs[6] == {"0x812b2"} and test_pcs[5] == {"0x812de"}
              and "0x812c2" in clr_pcs[6] and "0x812e6" in clr_pcs[7],
              {"sets_bits": sorted(sets_bits), "clr6_n": len(clr_pcs[6]), "clr7_n": len(clr_pcs[7]),
               "test6": sorted(test_pcs[6]), "test5": sorted(test_pcs[5]), "stores": stores})

    # S6: Half B 0xA92E8 -> 0xA9616 chain parameters and flag4 masks
    s6_92 = _disasm(0x0A9314, 0x0A93A8)
    s6_96 = _disasm(0x0A9616, 0x0A963A)
    rep.check("静态 S6（Half B 回调链参数核实）：`0xA92E8` 把后继一次性回调 `0xA9616` 装入 `[0x3F0E4]`"
              "（`0xA9318`/`0xA931C`/`0xA9320`），写 `[0xAA]=[0xBE]+0x7A2`（`0xA932A`）并按 `[0x6].bit1`"
              "选择立即 `set_flg(4,0x100)`（`0xA93A6`）或保留槽返回；`0xA9616` 清 `0xB1` bit5/bit1、清槽后"
              "无条件 `set_flg(4,0x200)`（`0xA9636`）。`0x100` 与 `0x200` 均在 Task 6 `wai_flg(4,0x780,2)` OR 掩码内",
              _has(s6_92, 0x0A9318, "#0xa9616, r0") and _has(s6_92, 0x0A931C, "#0x3f0e4, r12")
              and _has(s6_92, 0x0A9320, "st")
              and idx[0x0A932A][1]["dir9"] * 2 == 0xAA
              and _has(s6_92, 0x0A935A, "btstl    #0x2, r0")
              and _has(s6_92, 0x0A939C, "ldi:8    #0x4, r4") and _has(s6_92, 0x0A939E, "#0x100, r5")
              and _has(s6_92, 0x0A93A6, "int      #0x40")
              and _has(s6_96, 0x0A962C, "ldi:8    #0x4, r4") and _has(s6_96, 0x0A962E, "#0x200, r5")
              and _has(s6_96, 0x0A9636, "int      #0x40")
              and (0x100 & TASK6_780_MASK) == 0x100 and (0x200 & TASK6_780_MASK) == 0x200,
              {})

    # Dynamic runs (4 x 40 s parallel)
    cases = [
        ("chanA", (0x0AF436, 0x0AF468, 0x0AE08A), 0xA8, 4, {}),
        ("chanB", (0x0A7FA2, 0x0A932A, 0x0A9616), 0xAA, 2, {}),
        ("isrAck", (0x08129C, 0x0812C2, 0x0812E6), 0xB0, 2, {}),
        ("noFrt", (0x0AF468, 0x0A7FA2, 0x08129C), 0xA8, 4, {"D300_A_FRT_BE": "0"}),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        runs = list(ex.map(lambda c: _run_case(*c), cases))
    ra, rb, rc, rd = runs

    rep.check("动态 D1：4 组 40 s 运行全部 `phase=spi`、`error=None`、`b_count>=300`（桥接 B 侧持续活跃）",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) >= 300 for r in runs),
              {"b_count": {r["label"]: r["b_count"] for r in runs}})

    rep.check("动态 D2（通道 A 比较寄存器 `0xA8` 自然写入但槽回调未达）：`0xAF436`（武装辅助函数）与 "
              "`0xAF468`（写 `0xA8` 指令）命中次数相等且 >=10（预跑为各 19 次），`stw` 在 `0xA8` 的写入 PC "
              "唯一为 `0xAF468` 且有多个不同比较值；但 Half A 回调体 `0xAE08A` 计数为 0",
              ra["counts"]["0xaf436"] == ra["counts"]["0xaf468"] >= 10
              and ra["counts"]["0xae08a"] == 0
              and set(ra["stw_pcs"].get("0xa8", {})) == {"0xaf468"}
              and len(ra["stw_vals"].get("0xa8", [])) >= 2,
              {"counts": ra["counts"], "stw_a8": ra["stw_vals"].get("0xa8"), "stw_pcs_a8": ra["stw_pcs"].get("0xa8")})

    rep.check("动态 D3（通道 B `0xAA` 单次写入 `0x271` 恰碰低字节 bit5 奇偶）：40 s 内 `0xAA` 仅被 `0xA7FA2` "
              "写 1 次、值为 `0x271`（`r13=0x271`），其低字节 `0x71` 恰满足 `0x71 & 0x20 != 0`；重武装点 "
              "`0xA932A` 与完成回调 `0xA9616` 均 0 命中",
              rb["counts"]["0xa7fa2"] == 1 and rb["counts"]["0xa932a"] == 0 and rb["counts"]["0xa9616"] == 0
              and rb["stw_vals"].get("0xaa") == ["0x271"]
              and set(rb["stw_pcs"].get("0xaa", {})) == {"0xa7fa2"}
              and int(rb["first"]["0xa7fa2"]["0xd"], 16) == 0x271
              and (0x271 & 0xFF) & 0x20 != 0,
              {"counts": rb["counts"], "stw_aa": rb["stw_vals"].get("0xaa"), "r13": rb["first"]["0xa7fa2"]})

    sim_271 = model_frt_sim(0x271, 0x300)
    sim_251 = model_frt_sim(0x251, 0x300)
    rep.check("动态 D4（模型奇偶依赖非恒真对照）：按模型 C 逻辑纯函数模拟，同样武装意图下比较值 `0x271`"
              "（低字节 `0x71` bit5=1）武装成功并在第 `0x271` 个 tick 触发 1 次 IRQ 后 `armed=False`；"
              "而 `0x251`（清除低字节 bit5 后为 `0x51`，仅差 `0x20` 计数）则完全不武装、0 次 IRQ。证明 R208 模型的"
              "启动取决于比较值 bit5 奇偶而非固件 `0xB1.bit5` 使能位",
              sim_271 == {"irq_count": 1, "armed_final": False, "cnt_final": 0x271}
              and sim_251["irq_count"] == 0 and sim_251["armed_final"] is False
              and model_arm_after_write([0x02, 0x71]) is True
              and model_arm_after_write([0x02, 0x51]) is False
              and model_arm_after_write([0xFF, 0x20]) is True
              and model_arm_after_write([0x00, 0x1F]) is False,
              {"sim_271": sim_271, "sim_251": sim_251})

    rep.check("动态 D5（`vec 0x3E` 仅触发一次且两个应答点均未达）：`isrAck` 组模型 raise 日志恰 1 条、"
              "ISR 入口 `0x08129C` 命中次数与之 1:1；Half A 清 bit6 点 `0x812C2` 与 Half B 清 bit7 点 "
              "`0x812E6` 均 0 → 模型单次触发后自动解除武装，且 ISR 内半段门从未放行",
              rc["frt_raise_n"] == 1 and rc["counts"]["0x8129c"] == rc["frt_raise_n"]
              and rc["counts"]["0x812c2"] == 0 and rc["counts"]["0x812e6"] == 0,
              {"frt_raise_n": rc["frt_raise_n"], "counts": rc["counts"]})

    b1_pcs = set(rc["stw_pcs"].get("0xb1", {}))
    rep.check("动态 D6（`stw` 物理地址实证 `0xA7FA8`/`0xA7FAC` 写的就是 `0xB1` 且 `0xB1` 从不出现 bit6/bit7）："
              "`isrAck` 组 `stw` 记录 `0xA7FA8` 向 `0xB1` 写入 `0x20`（bit5）、`0xA7FAC` 向 `0xB1` 写入 `0x22`"
              "（bit5+bit1）；`0xB1` 全部写入值仅为 `{0x20,0x22,0x32,0x33}`（bit6 `0x40`/bit7 `0x80` 恒 0），"
              "写入 PC 全部属于 5 个已知软件位操作点（ISR 自清点 `0x812C2`/`0x812E6` 从未写入）",
              rc["stw_vals"].get("0xb1") and set(rc["stw_vals"]["0xb1"]) == {"0x20", "0x22", "0x32", "0x33"}
              and rc["stw_pcs"]["0xb1"].get("0xa7fa8") == ["0x20"]
              and rc["stw_pcs"]["0xb1"].get("0xa7fac") == ["0x22"]
              and b1_pcs <= {"0xa7fa8", "0xa7fac", "0xaf46e", "0xaf470", "0xaf472"}
              and all((int(v, 16) & 0xC0) == 0 for v in rc["stw_vals"]["0xb1"]),
              {"b1_vals": rc["stw_vals"].get("0xb1"), "b1_pcs": sorted(b1_pcs), "by_pc": rc["stw_pcs"].get("0xb1")})

    rep.check("动态 D7（`D300_A_FRT_BE=0` 反事实：固件编程独立于模型，IRQ 依赖模型）：显式关 `FRT_BE` 后 "
              "模型 raise 与 ISR `0x08129C` 全 0，但固件向 `0xA8` 写比较值（`0xAF468` 命中与开模型组相同）与"
              "向 `0xAA` 写 `0x271`（`0xA7FA2` 及 `stw` 值一致）仍自然发生 → 固件确实在编程 FRT 比较通道，"
              "模型只供了 IRQ 请求却没供 `0xB1` 事件锁存位",
              rd["frt_raise_n"] == 0 and rd["counts"]["0x8129c"] == 0
              and rd["counts"]["0xaf468"] == ra["counts"]["0xaf468"] >= 10
              and set(rd["stw_pcs"].get("0xa8", {})) == {"0xaf468"}
              and rd["counts"]["0xa7fa2"] == 1 and rd["stw_vals"].get("0xaa") == ["0x271"],
              {"counts_d": rd["counts"], "stw_aa_d": rd["stw_vals"].get("0xaa"), "stw_a8_d": rd["stw_vals"].get("0xa8")})

    # D8: constructive two-stage chain simulation (pure function, with negative control)
    s_pump1, s_pump2, tr_pump = half_b_chain_sim(mem6_byte=0x00, hw_sets_bit7_on_tick2=True)
    s_nohw1, s_nohw2, tr_nohw = half_b_chain_sim(mem6_byte=0x00, hw_sets_bit7_on_tick2=False)
    s_fast1, s_fast2, tr_fast = half_b_chain_sim(mem6_byte=0x02, hw_sets_bit7_on_tick2=True)
    rep.check("动态 D8（Half B 两段链纯函数推演与非恒真反事实）：若硬件在比较匹配时置 `0xB1.bit7`，"
              "第 1 拍 ISR 放行 `0xA92E8`（重武装 `0xAA`、槽改挂 `0xA9616`、ISR 已清 bit7 留下 `0x22`）；"
              "第 2 拍硬件再次置 bit7 则 `0xA9616` 被调并产 `flag4 0x200`（`&0x780 != 0` 可唤醒 Task 6），"
              "或第 1 拍在 `[0x6].bit1=1` 时直接产 `0x100`。反事实：第 2 拍无硬件 bit7 则 `flag4` 仍为 0",
              s_pump1["slot_e4"] == 0x0A9616 and s_pump1["flag4"] == 0 and s_pump1["b1"] == 0x22
              and s_pump1["cmp_rearms"] == 1
              and s_pump2["slot_e4"] == 0 and s_pump2["flag4"] == 0x200 and s_pump2["b1"] == 0
              and (s_pump2["flag4"] & TASK6_780_MASK) != 0
              and s_nohw2["flag4"] == 0 and "tick2:no_dispatch" in tr_nohw
              and s_fast1["flag4"] == 0x100 and s_fast1["slot_e4"] == 0,
              {"pump": [s_pump1, s_pump2], "nohw": [s_nohw1, s_nohw2], "fast1": s_fast1, "tr_pump": tr_pump})

    npass = sum(1 for c in rep.checks if c["ok"])
    art = {
        "round": 238,
        "pass": npass,
        "total": len(rep.checks),
        "checks": rep.checks,
        "runs": runs,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(art, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"SUMMARY: {npass}/{len(rep.checks)} PASS -> {OUT_JSON}", flush=True)
    return 0 if npass == len(rep.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
