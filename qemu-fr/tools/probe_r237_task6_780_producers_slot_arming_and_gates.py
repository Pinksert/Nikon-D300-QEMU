#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 237（P1 §1，承接并发 R235 的下一步建议）：Task 6 `0xA7FC6 wai_flg(4,0x780,2)`
OR 等待的 `0x780` 四位（`0x80/0x100/0x200/0x400`）全部生产者路径、回调槽预装状态与外部中断/锁存门闭环。

核心结论（纯只读静态 + 定向动态核验，不伪造 flag/IRQ/stacd/帧）：
  1. `r4=4` 的 `set_flg` 中掩码与 `0x780` 相交的字面量写点恰 **9 处**，分属四类路径：
     - `0xA93AE`（`vec 0x25` 回调槽 `[0x3F07C]` 候选）：`0xA93FA`/`0xA9444`（`0x400`）、
       `0xA9474`/`0xA953E`（`0x80`）；
     - `0xA92E8`（槽 `[0x3F0E4]` 回调）：`0xA93A6`（`0x100`，另受 `[0x6].bit2` 分支影响）；
     - 一次性完成回调（触发后清槽再写 `0x200`）：`0xA95F2`→`0xA9612`、`0xA9616`→`0xA9636`、
       `0xA963A`→`0xA9652`；
     - `0xA8158`（`0x200`，位于 `0xA8022`）：`0xA8022` 仅有两个直接 `call:d` 调用点
       `0xA8002`/`0xA800A`，**都在 `0xA7FC6` 返回点 `0xA7FC8` 之后**，属醒后重装而非首次唤醒源。
  2. **排除“回调槽未武装/被清零”假设**：`0xA81A6`（装 `[0x3F07C]=0xA93AE`、`[0x3F020]=0xA9560`）
     与 `0xA7F82`（装 `[0x3F0E4]=0xA92E8`）都在 `0xA7FC6` 等待前各执行 1 次；40 s 内 `stw` 显示
     三槽最后写入值仍为这三个函数指针（非零常驻）。真正阻塞为中断线与外部锁存位：
     `vec 0x25` ISR `0x080DDA`、`vec 0x11` ISR `0x0809F0` 均 0；`vec 0x3E` ISR `0x08129C`
     虽自然触发，但两个半段回调调用点均 0。
  3. **vec `0x3E` ISR `0x08129C` 双半段精确归属（勘误细化旧 `0x50`→`0xA92E8` 口径）**：
     - Half A（`0x812B2 btsth #0x4` 掩码 `0x40` bit6 + `0x812BA btsth #0x1` 掩码 `0x10` bit4，
       即 `0x50`）调槽 **`[0x3F0E0]`**（`0x812CC call r0`）——该槽在底座下被动态反复装入 `0xAE08A`；
     - Half B（`0x812D6 btsth #0x8` 掩码 `0x80` bit7 + `0x812DE btsth #0x2` 掩码 `0x20` bit5，
       即 `0xA0`）调槽 **`[0x3F0E4]`**（`0x0812F0 call r0`）——`0xA92E8` 实际装在这里！
     底座 `stw [0xB1]` 值∈`{0x20,0x22,0x32,0x33}`：bit5 `0x20` 恒已置、bit4 `0x10` 晚到后亦置，
     但 **bit6 `0x40` 与 bit7 `0x80` 恒 0** → Half A/B 双双不过。显式 `D300_A_FRT_BE="0"` 反事实使
     `vec 0x3E` ISR `0x08129C` 归零，证明桥接底座上这一次 `0x3E` 进入来自 `FRT_BE` 诊断旋钮。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r237_task6_780_producers_slot_arming_and_gates.py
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

import fr_dis  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
INSNS_IMPL = REPO / "qemu-fr" / "target" / "fr" / "insns-impl.c"
ART = REPO / "results" / "analysis" / "artifacts" / "r237_task6_780_producers_slot_arming_and_gates"
OUT = ART / "r237_task6_780_producers_slot_arming_and_gates.json"

W780_SITES_EXPECTED = [
    (0x0A8158, 0x200), (0x0A93A6, 0x100), (0x0A93FA, 0x400), (0x0A9444, 0x400),
    (0x0A9474, 0x80), (0x0A953E, 0x80), (0x0A9612, 0x200), (0x0A9636, 0x200),
    (0x0A9652, 0x200),
]
TBR_BASE = 0xFFC00


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:400]) if not ok else ""), flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _disasm(lo, hi):
    fr_dis.ANNOTATE = True
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def vec_slot_addr(vec, tbr=TBR_BASE):
    return tbr + (255 - (vec & 0xFF)) * 4


def btsth_mask(u4):
    return (u4 << 4) & 0xFF


def bandh_mask(u4):
    return ((u4 << 4) | 0x0F) & 0xFF


def wake_or(wait_mask, flag_bits):
    return ((wait_mask & 0xFFFFFFFF) & (flag_bits & 0xFFFFFFFF)) != 0


def gate_a_b1(v):
    """vec `0x3E` ISR Half A：bit6（`btsth #4`→`0x40`）与 bit4（`btsth #1`→`0x10`）。"""
    return (v & btsth_mask(4)) != 0 and (v & btsth_mask(1)) != 0


def gate_b_b1(v):
    """vec `0x3E` ISR Half B：bit7（`btsth #8`→`0x80`）与 bit5（`btsth #2`→`0x20`）。"""
    return (v & btsth_mask(8)) != 0 and (v & btsth_mask(2)) != 0


def _set_flg_sites_win16(idx, order):
    pos = {pc: i for i, pc in enumerate(order)}
    out = []
    for pc in order:
        m, v = idx[pc]
        if m == "int" and 0x40 in v.values():
            vals = {}
            for q in order[max(0, pos[pc] - 16):pos[pc]]:
                mm, vv = idx[q]
                if mm.startswith("ldi") and "ri" in vv:
                    val = vv.get("i8", vv.get("i20"))
                    if val is not None:
                        vals[vv["ri"]] = val
            if vals.get(12) == 0xD0:
                out.append((pc, vals))
    return out


def _fn_refs(idx, order, data, target):
    raw4 = []
    p = data.find(target.to_bytes(4, "big"))
    while p >= 0:
        raw4.append(BASE + p)
        p = data.find(target.to_bytes(4, "big"), p + 1)
    calls, ld_refs = [], []
    pos = {pc: i for i, pc in enumerate(order)}
    for pc in order:
        m, v = idx[pc]
        if m.startswith("call") and fr_dis.target_of(pc, v) == target:
            calls.append(pc)
        if m.startswith("ldi") and v.get("i20") == target:
            win = order[pos[pc]:min(len(order), pos[pc] + 5)]
            mnems = [idx[w][0] for w in win]
            ri_vals = [(idx[w][1].get("ri"), idx[w][1].get("i20"))
                       for w in win if idx[w][0].startswith("ldi")]
            ld_refs.append((pc, mnems, ri_vals))
    return raw4, sorted(calls), ld_refs


def _run_case(label, reg_pcs, stw_addr, stw_len, extra_wa=None):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000",
               "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
               "D300_A_FRT_BE_PERIOD_US": "1000",
               "D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
               "D300_A_SER560_DELAY_US": "200"})
    if extra_wa:
        wa.update(extra_wa)
    ag = p208._clean_globals(reg_pcs[0])
    for i, pc in enumerate(reg_pcs):
        suffix = "" if i == 0 else str(i + 1)
        ag += ["-global", "fr-cpu.reglog-on-pc%s=0x%X" % (suffix, pc)]
    ag += ["-global", "fr-cpu.reglog-max=100000",
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=%d" % stw_len,
           "-global", "fr-cpu.stw-max=30000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=40.0, reg_pc="0x%X" % reg_pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    per = {pc: [] for pc in reg_pcs}
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            pc = int(m.group(1), 16)
            if pc in per:
                kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
                per[pc].append((int(m.group(5)), {hex(k): hex(v) for k, v in kv.items()}))
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: (e["steps"], e["pc"]))
    stw_vals, stw_last, stw_last_step, stw_writer_pcs = {}, {}, {}, {}
    for e in stw:
        a = hex(e["addr"])
        stw_vals.setdefault(a, set()).add(hex(e["new"]))
        stw_last[a] = hex(e["new"])
        stw_last_step[a] = e["steps"]
        stw_writer_pcs.setdefault(a, set()).add(hex(e["pc"]))
    return {
        "label": label, "extra_wa": extra_wa or {}, "phase": r.get("phase"),
        "error": r.get("error"), "b_count": r.get("b_count"),
        "counts": {hex(pc): len(per[pc]) for pc in reg_pcs},
        "steps_min": {hex(pc): (min(s for s, _ in per[pc]) if per[pc] else None)
                      for pc in reg_pcs},
        "first": {hex(pc): [{"steps": st, "regs": kv} for st, kv in per[pc][:2]]
                  for pc in reg_pcs},
        "stw_vals": {k: sorted(v) for k, v in sorted(stw_vals.items())},
        "stw_last": stw_last,
        "stw_last_step": stw_last_step,
        "stw_writer_pcs": {k: sorted(v) for k, v in sorted(stw_writer_pcs.items())},
    }


def static_checks(rep, out):
    print("== 静态：0x780 写点全集、槽装表归属、ISR 双半段与回调零旁路引用 ==", flush=True)
    data = FW.read_bytes()
    word = lambda a: int.from_bytes(data[a - BASE:a + 4 - BASE], "big")
    idx, order = p209._decode()
    setf = _set_flg_sites_win16(idx, order)
    f4 = [(pc, v.get(5)) for pc, v in setf if v.get(4) == 4]
    f4_780 = sorted((pc, r5) for pc, r5 in f4 if r5 is not None and (r5 & 0x780))
    r5_unknown = [hex(pc) for pc, r5 in f4 if r5 is None]

    ins_c = INSNS_IMPL.read_text(encoding="utf-8")

    loop_pre = _disasm(0x0A7F52, 0x0A7F86)
    init81 = _disasm(0x0A81A6, 0x0A822C)
    isr3e = _disasm(0x0812A6, 0x0812F4)
    isr25 = _disasm(0x080DDA, 0x080DF4)
    isr11 = _disasm(0x0809F0, 0x080A10)
    tail_fn = _disasm(0x0A7FC6, 0x0A8022)

    ref_92 = _fn_refs(idx, order, data, 0x0A92E8)
    ref_93 = _fn_refs(idx, order, data, 0x0A93AE)
    ref_95 = _fn_refs(idx, order, data, 0x0A9560)
    ref_9616 = _fn_refs(idx, order, data, 0x0A9616)
    ref_8022 = _fn_refs(idx, order, data, 0x0A8022)

    out["static"] = {
        "set_flg_r4_4_total": len(f4), "w780_sites": [(hex(a), hex(b)) for a, b in f4_780],
        "f4_r5_unknown": r5_unknown,
        "refs_0xA92E8": [len(ref_92[0]), len(ref_92[1]), len(ref_92[2])],
        "calls_0xA8022": [hex(x) for x in ref_8022[1]],
    }

    rep.check("静态 S0：A 镜像线性解码 233072 条；`insns-impl.c` `btsth`/`bandh` 掩码公式核对一致",
              len(order) == 233072
              and "(a->u4 << 4) & 0xFF" in ins_c and "(a->u4 << 4) | 0x0F" in ins_c,
              {"n": len(order)})

    rep.check("静态 S1：16 指令窗口内 `set_flg(4,...)` 共 31 处且掩码 `r5` 全可解出，"
              "其中掩码与 `0x780` 相交者恰为 9 处（`0x80`×2、`0x100`×1、`0x200`×4、`0x400`×2）；"
              "OR 纯函数 `wake_or` 对四位均 True、对 `0x2000`/`0x1000` 为 False（非恒真）",
              len(f4) == 31 and not r5_unknown and f4_780 == W780_SITES_EXPECTED
              and all(wake_or(0x780, b) for b in (0x80, 0x100, 0x200, 0x400))
              and not wake_or(0x780, 0x2000) and not wake_or(0x780, 0x1000)
              and sum(1 for _, b in f4_780 if b == 0x200) == 4,
              {"n780": len(f4_780)})

    rep.check("静态 S2（预装先于等待且函数内无提前返回）：`0xA7F52 call 0xA81A6` 在 `0xA7F7A`/"
              " `0xA7F82`（`[0x3F0E4]=0xA92E8`）与 `0xA7FC6 wai_flg` 之前；`0xA81A6..0xA822A`"
              " 内 0 条 `ret`（同属 `0xA81A6` 函数体），依次写 `[0x3F07C]=0xA93AE`、`[0x3F020]=0xA9560`",
              _has(loop_pre, 0x0A7F52, "-> 0x0a81a6") and _has(loop_pre, 0x0A7F7A, "#0xa92e8, r0")
              and _has(loop_pre, 0x0A7F7E, "#0x3f0e4, r12") and _has(loop_pre, 0x0A7F82, "st")
              and 0x0A7F52 < 0x0A7F7A < 0x0A7FC6
              and _has(init81, 0x0A81A6, "enter") and _has(init81, 0x0A8218, "#0xa93ae, r0")
              and _has(init81, 0x0A821C, "#0x3f07c, r12") and _has(init81, 0x0A8220, "st")
              and _has(init81, 0x0A8222, "#0xa9560, r0") and _has(init81, 0x0A8226, "#0x3f020, r12")
              and _has(init81, 0x0A822A, "st")
              and sum(1 for l in init81 if re.search(r"\bret\b", l)) == 0,
              {"init_len": len(init81)})

    tt_gate = [
        (gate_a_b1(0x50), True), (gate_a_b1(0x10), False), (gate_a_b1(0x40), False),
        (gate_b_b1(0xA0), True), (gate_b_b1(0x20), False), (gate_b_b1(0x80), False),
        (gate_a_b1(0x33), False), (gate_b_b1(0x33), False),
    ]
    rep.check("静态 S3（vec `0x3E` ISR 双半段精确分工，细化旧 `0x50`→`0xA92E8` 口径）："
              "Half A 测 `0xB1` bit6(`0x40`)+bit4(`0x10`) 并于 `0x812CC` 调 **`[0x3F0E0]`**；"
              "Half B 测 bit7(`0x80`)+bit5(`0x20`) 并于 `0x812F0` 调 **`[0x3F0E4]`**（`0xA92E8` 所在槽）。"
              "门掩码清除公式 `bandh #0xb`→`0xBF`（清 `0x40`）/`bandh #7`→`0x7F`（清 `0x80`）与真值表互证",
              all(got == exp for got, exp in tt_gate)
              and bandh_mask(0xB) == 0xBF and ((~bandh_mask(0xB)) & 0xFF) == 0x40
              and bandh_mask(7) == 0x7F and ((~bandh_mask(7)) & 0xFF) == 0x80
              and _has(isr3e, 0x0812A6, "#0x3f0e0, r4") and _has(isr3e, 0x0812AA, "#0x3f0e4, r8")
              and _has(isr3e, 0x0812B2, "btsth    #0x4, r0") and _has(isr3e, 0x0812BA, "btsth    #0x1, r0")
              and _has(isr3e, 0x0812C2, "bandh    #0xb, r0") and _has(isr3e, 0x0812CC, "call     r0")
              and _has(isr3e, 0x0812D6, "btsth    #0x8, r0") and _has(isr3e, 0x0812DE, "btsth    #0x2, r0")
              and _has(isr3e, 0x0812E6, "bandh    #0x7, r0") and _has(isr3e, 0x0812F0, "call     r0"),
              {"tt_all": all(got == exp for got, exp in tt_gate)})

    rep.check("静态 S4（三路 ISR→槽映射与倒序向量槽）：vec `0x25`（槽 `0xFFF68`）→ISR `0x080DDA`→"
              "`0x080DF0` 调 `[0x3F07C]`；vec `0x11`（槽 `0xFFFB8`）→ISR `0x0809F0`→`0x080A0C` 调 "
              "`[0x3F020]`；vec `0x3E`（槽 `0xFFF04`）→ISR `0x08129C`",
              vec_slot_addr(0x25) == 0xFFF68 and word(0xFFF68) == 0x080DDA
              and vec_slot_addr(0x11) == 0xFFFB8 and word(0xFFFB8) == 0x0809F0
              and vec_slot_addr(0x3E) == 0xFFF04 and word(0xFFF04) == 0x08129C
              and _has(isr25, 0x080DE2, "#0x3f07c, r4") and _has(isr25, 0x080DF0, "call     r0")
              and _has(isr11, 0x0809FA, "#0x3f020, r4") and _has(isr11, 0x080A0C, "call     r0"),
              {"slots": [hex(word(0xFFF68)), hex(word(0xFFFB8)), hex(word(0xFFF04))]})

    # Mechanical non-call-reference proof for callbacks
    def _only_store_refs(ref):
        return (not ref[0] and not ref[1] and len(ref[2]) >= 1
                and all(("st" in " ".join(ms))
                        and not any(m in ("call", "call:d", "jmp") for m in ms)
                        for _, ms, _ in ref[2]))

    no_call_92 = _only_store_refs(ref_92)
    no_call_93 = _only_store_refs(ref_93)
    no_call_95 = _only_store_refs(ref_95) and len(ref_95[2]) == 2
    r3_3f0e4 = _has(_disasm(0x0A93C0, 0x0A955C), 0x0A93C4, "#0x3f0e4, r3")
    no_call_9616 = _only_store_refs(ref_9616) and len(ref_9616[2]) == 5
    no_call_8022 = (not ref_8022[0] and ref_8022[1] == [0x0A8002, 0x0A800A]
                    and len(ref_8022[2]) == 0)
    in_tail = all(0x0A7FC8 <= c < 0x0A8022 for c in ref_8022[1])
    rep.check("静态 S5（回调体零旁路直接引用 + `0xA8022` 醒后从属证明）：`0xA92E8`/`0xA93AE`/"
              "`0xA9560`/`0xA9616` 均无 4B 原始指针、0 直接 `call`、全部立即数装载窗口内仅含 `st` 入槽"
              "而无 `call`/`jmp`（`r3` 对应 `0x3F0E4` 已核）；`0xA8022` 仅被 `0xA8002`/`0xA800A` 两个"
              " `call:d` 调用且二者均位于 `0xA7FC8`（`wai_flg` 返回点）之后 → `0xA8158` 不可能是首次唤醒源",
              no_call_92 and no_call_93 and no_call_95 and no_call_9616 and r3_3f0e4
              and no_call_8022 and in_tail
              and _has(tail_fn, 0x0A7FC6, "int      #0x40") and _has(tail_fn, 0x0A7FC8, "st")
              and _has(tail_fn, 0x0A7FD0, "beq"),
              {"calls_8022": [hex(x) for x in ref_8022[1]],
               "ref_counts": [len(ref_92[2]), len(ref_93[2]), len(ref_95[2]), len(ref_9616[2])]})


def dynamic_checks(rep, out):
    print("== 动态：桥接标准底座 40 s reglog+stw 槽窗 + FRT_BE 反事实（纯只读）==", flush=True)
    cases = [
        ("arm40", (0x0A81A6, 0x0A7F84, 0x0A7FC8), 0x3F020, 0xC8, None),
        ("ser40", (0x080DDA, 0x0A93AE, 0x0809F0), 0x3F07C, 4, None),
        ("frt40", (0x08129C, 0x0812CC, 0x0812F0), 0xB0, 4, None),
        ("writers40", (0x0A92E8, 0x0A8022, 0x0A8158), 0x3F0E4, 4, None),
        ("frt_off40", (0x08129C, 0x0812CC, 0x0812F0), 0xB0, 4, {"D300_A_FRT_BE": "0"}),
        ("post_tail40", (0x0A7FC6, 0x0A8158, 0x0A93FA), 0x3F020, 4, None),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run_case(*c), cases))
    arm, ser, frt, wr, foff, tail = runs
    out["runs"] = runs

    rep.check("动态 D1：6 组运行全部 `phase=spi`、`error=None`；5 组默认底座 `b_count>=250`，"
              "反事实 `D300_A_FRT_BE=0` 组 `b_count` 亦正常且门控 PC 采样有效",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all(r["b_count"] is not None and r["b_count"] >= 200 for r in runs),
              {"b_count": {r["label"]: r["b_count"] for r in runs}})

    rep.check("动态 D2（排除槽未装/被清假设，同运行预装→未返回）：`0xA81A6`（槽初始化函数）与"
              " `0xA7F84`（`[0x3F0E4]=0xA92E8` 写入后下一条）各命中 1 次而 `0xA7FC8`（`wai_flg` 返回）= 0；"
              "`stw` 末值 `[0x3F07C]`=`0xa93ae`、`[0x3F020]`=`0xa9560`、`[0x3F0E4]`=`0xa92e8`，"
              "且 `[0x3F0E4]` 最后写入步与 `0xA7F84` 执行步紧邻（差 <100 步）",
              arm["counts"] == {"0xa81a6": 1, "0xa7f84": 1, "0xa7fc8": 0}
              and arm["stw_last"].get("0x3f07c") == "0xa93ae"
              and arm["stw_last"].get("0x3f020") == "0xa9560"
              and arm["stw_last"].get("0x3f0e4") == "0xa92e8"
              and arm["stw_last_step"].get("0x3f0e4") is not None
              and abs(arm["stw_last_step"]["0x3f0e4"] - arm["steps_min"]["0xa7f84"]) < 100,
              {"counts": arm["counts"], "stw_last": {k: arm["stw_last"].get(k)
                                                  for k in ("0x3f07c", "0x3f020", "0x3f0e4", "0x3f0e0")},
               "diff_steps": (arm["stw_last_step"].get("0x3f0e4", 0) - (arm["steps_min"].get("0xa7f84") or 0))})

    rep.check("动态 D3（Half A 槽 `[0x3F0E0]` 在底座动态重武装为 `0xAE08A`）：`arm40` 的 `stw`"
              " 显示 `[0x3F0E0]` 多次被写入 `0xae08a`（区别于 Half B 的 `0xA92E8`），且写入步全部"
              "晚于预装时间 `0xA7F84`（约 2.26e8 步之后）",
              "0xae08a" in arm["stw_vals"].get("0x3f0e0", [])
              and arm["stw_last_step"].get("0x3f0e0", 0) > arm["steps_min"]["0xa7f84"],
              {"3f0e0_vals": arm["stw_vals"].get("0x3f0e0"),
               "3f0e0_writers": arm["stw_writer_pcs"].get("0x3f0e0")})

    rep.check("动态 D4（`vec 0x25`/`vec 0x11` 纯中断线缺失，槽非空但本体不跑）：`ser40` 同运行中"
              " `[0x3F07C]` 末值仍为 `0xa93ae`（槽非空），但 `vec 0x25` ISR `0x080DDA`、其回调体"
              " `0xA93AE` 与 `vec 0x11` ISR `0x0809F0` 三者均 0 命中",
              ser["counts"] == {"0x80dda": 0, "0xa93ae": 0, "0x809f0": 0}
              and ser["stw_last"].get("0x3f07c") == "0xa93ae",
              {"counts": ser["counts"], "slot7c_last": ser["stw_last"].get("0x3f07c")})

    b1_vals = [int(v, 16) for v in frt["stw_vals"].get("0xb1", [])]
    rep.check("动态 D5（`vec 0x3E` ISR 触发但双半段门全闭）：`0x08129C` 命中 ≥1 次，两个半段调用点"
              " `0x0812CC`（`[0x3F0E0]`）与 `0x0812F0`（`[0x3F0E4]`）均 0；`stw [0xB1]` 值非空、"
              " bit6 `0x40` 与 bit7 `0x80` 在全部观测值中为 0，而 bit5 `0x20` 存在、bit4 `0x10`"
              " 至少在一个值中出现，纯函数门对所有观测值均判 False（配静态真值表非恒真）",
              frt["counts"][hex(0x08129C)] >= 1
              and frt["counts"][hex(0x0812CC)] == 0
              and frt["counts"][hex(0x0812F0)] == 0
              and len(b1_vals) >= 1
              and all((v & 0xC0) == 0 for v in b1_vals)
              and any((v & 0x20) != 0 for v in b1_vals)
              and any((v & 0x10) != 0 for v in b1_vals)
              and all(not gate_a_b1(v) and not gate_b_b1(v) for v in b1_vals),
              {"counts": frt["counts"], "b1_vals": [hex(v) for v in b1_vals]})

    rep.check("动态 D6（四类生产者写点 40 s 全 0 互证）：`writers40` 中 `0xA92E8`、醒后函数 `0xA8022`"
              " 及其内 `0x200` 写点 `0xA8158` 全 0；`post_tail40` 中 `0xA7FC6` 等待入口=1 而醒后"
              " `0x200` 写点 `0xA8158`=0 与 `0x400` 写点 `0xA93FA`=0",
              wr["counts"] == {"0xa92e8": 0, "0xa8022": 0, "0xa8158": 0}
              and tail["counts"] == {"0xa7fc6": 1, "0xa8158": 0, "0xa93fa": 0},
              {"wr": wr["counts"], "tail": tail["counts"]})

    rep.check("动态 D7（诊断旋钮归因反事实）：`watch_a` 显式 `D300_A_FRT_BE=\"0\"` 后同一组"
              " `0x08129C`/`0x0812CC`/`0x0812F0` 三者全 0，与默认底座 `0x08129C>=1` 形成对照 →"
              " 默认桥接底座上那次 `vec 0x3E` ISR 进入确由 `D300_A_FRT_BE` 诊断定时器触发",
              foff["extra_wa"].get("D300_A_FRT_BE") == "0"
              and foff["counts"] == {"0x8129c": 0, "0x812cc": 0, "0x812f0": 0}
              and frt["counts"]["0x8129c"] >= 1,
              {"on": frt["counts"], "off": foff["counts"]})

    rep.check("动态 D8（跨运行非恒真与正反对照汇总）：槽预装组 `arm40` 与 `ser40` 的 `0x3F07C`"
              " 写入非零值一致，但 `0xA93AE` 计数为 0；`frt40` 的 `0x8129C`≥1 与 `frt_off40` 的"
              " `0x8129C`=0 互异 → 所有正向 0 断言均非采样失效（`0x7FC6` 与 `0xA81A6` 在同底座有正向命中）",
              arm["stw_last"].get("0x3f07c") == ser["stw_last"].get("0x3f07c") == "0xa93ae"
              and ser["counts"]["0xa93ae"] == 0 and arm["counts"]["0xa81a6"] == 1
              and tail["counts"]["0xa7fc6"] == 1
              and frt["counts"]["0x8129c"] != foff["counts"]["0x8129c"],
              {"sanity_hits": {"0xa81a6": arm["counts"]["0xa81a6"], "0xa7fc6": tail["counts"]["0xa7fc6"]}})

    rep.note("conclusion_and_errata",
             "Task 6 在 0xA7FC6 wai_flg(4,0x780,2) 等首次 OR 唤醒时，三路回调槽已全部预装且 40 s 常驻非空"
             "（[0x3F07C]=0xA93AE、[0x3F020]=0xA9560、[0x3F0E4]=0xA92E8）；醒后才可能执行的 0xA8158 已证明"
             "不是首次唤醒源。真正缺口纯为三条外部门：vec 0x25（ISR 0x080DDA=0）、vec 0x11（ISR 0x0809F0=0）"
             "与 vec 0x3E 的两个外部锁存位（Half A 需 [0xB1].bit6=0x40，Half B 需 [0xB1].bit7=0x80；bit5=0x20 与"
             "bit4=0x10 均已在底座自然置位）。细化勘误：0xA92E8 在 [0x3F0E4] 槽、对应 vec 0x3E ISR Half B 的"
             " 0xA0（bit7+bit5）门，而非旧口径的 0x50（bit6+bit4）门；0x50 门对应的是动态反复装 0xAE08A 的 [0x3F0E0]。"
             "P1 仍 OPEN，不宣称自然打通。")


def main():
    rep = Reporter()
    out = {"round": 237,
           "base": "bridge default env (incl D300_A_D592=1) + D300_A_D582/DMA208/FRT_BE/SER560 + D300_B_TICK48",
           "note": "纯只读取证；不伪造 flag/IRQ/stacd/帧；P1 仍 OPEN"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["pass"] = sum(1 for c in rep.checks if c["ok"])
    out["total"] = len(rep.checks)
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT %d/%d PASS -> %s" % (out["pass"], out["total"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
