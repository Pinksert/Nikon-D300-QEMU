#!/usr/bin/env python3
"""Round 249: P1 pure forensics — why supervisor timer 0xACAFE keeps firing to window end yet
never restarts Task 8 after the last restart: port [0x06].bit3 gate rejection (52/52) on Job B
recovery and single-slot timer callback preemption starving timer callback 0xAD430 (352 arms, 0 runs).

Pure read-only probe (no C/H edit, no guest RAM/reg/flag/IRQ injection).
Observation only via reglog-on-pc (<=3 PCs per CPU per run) and non-perturbing stw write-watch.
Diagnostic base uses existing D300_A_FRT_BE_LATCH=1 + bridge a_uart1_late_pairs=6 (non-natural);
cf_default without LATCH and late UART1 bytes verifies baseline stays blocked.

Key verified facts:
1. Timer delivery chain is lossless and single-slotted: vec 0x19 ROM vector slot 0xFFF98 -> 0x80B78,
   which acks timer MMIO 0x57 and calls callback slot [0x3F040] (dummy 0x81336 if 0). All timer
   scheduling API calls go to 0xAD67C(r4=callback, r5=period_code), which uses ONE timer register
   group (0x56/0x57 control, dmovh #80 compare port) and ONE callback slot [0x3F040]. r5==0 cancels
   (stores 0 to [0x3F040] at 0xAD6EA, leaves timer stopped); r5=1..4 stores non-zero r4 at 0xAD69C
   and sets compare constants 0x4E1 / 0x1869 / 0x61A7 / 0xC34F ((p+1) ratios 1:5:20:40). 0xAD74C is a
   bare 'ret' no-op callback used as dummy callback arg on cancel paths.
2. Dynamic 1:1 write-accounting between reglog at 0xAD67C and stw on [0x3F040]: cancel calls
   (0xAD74C, r5=0) equal stw zero stores from PC 0xAD6EA; non-zero callback installs (0xAD430 r5=3,
   0xACAFE r5=1/2, 0xAD4F4 r5=4) equal stw callback stores from PC 0xAD69C one-to-one. vec 0x19 IRQ
   accepts == 0x80B78 wrapper entries == (0xACAFE hits + 0xAD4F4 hits) (e.g. 77 == 77 == 75 + 2),
   proving timer IRQ delivery and slot invocation lose zero events.
3. Despite being installed into [0x3F040] hundreds of times (>=350) always with r5=3 (period code 3,
   compare 0x61A7), timer callback 0xAD430 executes 0 times (0 entry hits at 0xAD430 in the whole run),
   preempted by repeated r5=0 cancellations and shorter-period (r5=1/2) 0xACAFE self-re-registrations
   on the single shared hardware timer before its period-3 counter can expire. Meanwhile 0xAD4F4
   (watchdog) is armed only with r5=4 (longest period 0xC34F, 0xAD6D4 branch count == r5=4 reg count).
4. Supervisor 0xACAFE after the last Task 8 restart runs its bit7==0 path 0xACB3E (46 polls in official
   artifact run, last at 0.99681 of A clock). In that run ALL 46 polls have pending-work flags set (one of
   the 5 halfwords [0x3F8C6+0/2/4/6/8] non-zero, values 0x6000/0x4011) and enter Job B branch
   0xACB72 -> 0xACB7A (46/46). Every one of those 46 recovery attempts fails at the FIRST inner gate
   0xACB7A ('cmp #0x1, r4' after calling 0xAD56C(0)) because r4 (bit 3 of byte [0x06]) is 0 in all 46
   samples (jobb_port_gate run independently measures 46 hits with r4 set strictly [0]). Downstream
   gates 0xACB8A and 0xACB9E and bit6-set action 0xACBB4 all stay 0 hits. Rejected attempts land in
   0xACBC6 which re-registers 0xACAFE via 0xAD67C(r4=0xACAFE, r5=2) and returns.
5. Byte [0x06] is never given bit 3 = 1 by anything: [0x06] lies in d300-a.mmio plain RAM
   (d300_map_ram from FR_MMIO_BASE=0, no MMIO device overlap covering 0x06 — all MMIO subregion bases
   in d300_a_init are >= 0x60). Non-perturbing stw overlap-correct accounting on byte 0x06 (QEMU
   fr_storewatch matches overlapping store ranges, fr_do_store instruments guest store/RMW paths)
   shows only early boot writes (0x80100 storing 0x02 at boot and 0xA7F54 bandl RMW writing 0x00 at
   <0.05 of A clock), ZERO writes producing bit 3 = 1, and final byte value 0x00 — while firmware's
   0xAD584 load of [0x06] executes hundreds of times right up to window end (>0.99 clock ratio).

P1 stays OPEN: terminal gates measured under diagnostic LATCH model + external UART1 socket bytes.
"""
import json
import re
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "emu"))
sys.path.insert(0, str(REPO / "qemu-fr" / "tools"))
from fr_src_view import read_source  # Round 265 split-module source view

import fr_dis  # noqa: E402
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
NIKON_C = read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8", errors="replace")

OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r249_acafe_recovery_port06_gate_and_timer_slot_preemption"
OUT_JSON = OUT_DIR / "r249_acafe_recovery_port06_gate_and_timer_slot_preemption.json"

VEC19_HANDLER = 0x80B78
TIMER_API = 0xAD67C
PORT06_GETTER = 0xAD56C


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(DATA, lo, hi, BASE)]


def _has(lines, pc, needle):
    pref = f"{pc:08x}"
    return any(l.startswith(pref) and needle in l for l in lines)


def _rom_w(addr):
    off = addr - BASE
    return int.from_bytes(DATA[off:off + 4], "big")


def find_direct_calls_a(target):
    hits = []
    for off in range(0, min(len(DATA) - 2, 0x80000), 2):
        w = (DATA[off] << 8) | DATA[off + 1]
        if (w & 0xF000) == 0xD000:
            va = BASE + off
            ls = [x.lower() for x in fr_dis.disasm_addr(DATA, va, va + 4, BASE)]
            if ls and ls[0].startswith(f"{va:08x}") and re.search(r"\bcall(?::d)?\b.*0x0*" + format(target, "x") + r"\b", ls[0]):
                hits.append(va)
    return sorted(set(hits))


def timer_period_const(r5_code):
    """Pure model of 0xAD67C r5 dispatch (0xAD694 cmp #0 beq cancel, 0xAD6A4..0xAD6B4 table).

    Returns ("cancel_stop", 0) for r5==0, ("set_cmp_and_start", cmp16) for r5 in 1..4,
    ("start_keep_prev_cmp", None) for other non-zero r5 (0xAD6B4 bra to 0xAD6DC skips dmovh).
    """
    if r5_code == 0:
        return ("cancel_stop", 0)
    table = {1: 0x4E1, 2: 0x1869, 3: 0x61A7, 4: 0xC34F}
    if r5_code in table:
        return ("set_cmp_and_start", table[r5_code])
    return ("start_keep_prev_cmp", None)


def ad56c_bit3_extract(port6_byte):
    """Pure model of 0xAD586..0xAD58A: r4=(b<<12); lsl2 u4=12 -> amt 28, lsr2 u4=15 -> amt 31.

    Under QEMU trans_lsl2/trans_lsr2 (amt=u4+16) that is (b << 28) >> 31 = (b & 0x08) >> 3 (bit 3).
    """
    return ((port6_byte << 28) & 0xFFFFFFFF) >> 31


def acafe_jobb_gate_chain(r4_port6_bit, b41a56, b41a57, tsk8_state):
    """Pure model of 0xACAFE Job B inner gates 0xACB7A..0xACBB6.

    0xACB7A cmp #1,r4 (bne -> 0xACBC6); 0xACB7E btsth #0x2 mask 0x20 on [0x41A56];
    0xACB86 btstl #0x8 mask 0x08 on [0x41A57] (r0=r8+1); 0xACB8A btsth #0x4 mask 0x40 on [0x41A56];
    0xACB9C ref_tsk(8) state == 0x10 (DORMANT) else 0xACBB8 rearm; pass -> 0xACBB4 set bit6.
    """
    if r4_port6_bit != 1:
        return "reject_port6_not_1"
    if (b41a56 & 0x20) != 0:
        return "reject_41a56_bit5"
    if (b41a57 & 0x08) != 0:
        return "reject_41a57_bit3"
    if (b41a56 & 0x40) != 0:
        return "reject_41a56_bit6"
    if tsk8_state != 0x10:
        return "rearm_acafe_task8_not_dormant"
    return "set_bit6_and_start_timer"


class Rep:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


def _run_case(spec):
    label, a_pcs, a_stw_addr, a_stw_len, latch_on, late_pairs = spec
    b_pcs = (0x12F77A, 0x12E1D2, 0x12E242)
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
    if latch_on:
        wa["D300_A_FRT_BE_LATCH"] = "1"
    ag = p208._clean_globals(a_pcs[0])
    for i, pc in enumerate(a_pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", f"{key}=0x{pc:X}"]
    ag += ["-global", "fr-cpu.reglog-max=400000"]
    if a_stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{a_stw_addr:X}",
               "-global", f"fr-cpu.stw-len={a_stw_len}", "-global", "fr-cpu.stw-max=200000"]
    bg = []
    for i, pc in enumerate(b_pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        bg += ["-global", f"{key}=0x{pc:X}"]
    bg += ["-global", "fr-cpu.reglog-max=200000"]
    kw = dict(a_uart1_late_pairs=late_pairs,
              a_uart1_late_start_s=5.0 if late_pairs else 40.0,
              a_uart1_late_period_s=4.0 if late_pairs else 2.0)

    r = None
    for _ in range(2):
        br = SpiDuplexBridge(p154.QEMU, p154.FWA, str(r225.REPO / "data" / "B3000111.bin"),
                             runtime_b=40.0, reg_pc="0x%X" % a_pcs[0], a_globals=ag, watch_a=wa,
                             watch_b=wb, b_globals=bg, **kw)
        r = br.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break

    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    per_a = {pc: [] for pc in a_pcs}
    for line in la:
        m = p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per_a:
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            per_a[int(m.group(1), 16)].append((int(m.group(5)), kv))

    a_irq_steps = defaultdict(list)
    for line in la:
        m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+) .*?steps=(\d+)", line)
        if m:
            a_irq_steps[int(m.group(1), 16)].append(int(m.group(2)))
    a_tick_max = max(a_irq_steps.get(0x2B, [0])) or max([s for v in a_irq_steps.values() for s in v] or [1])

    # Timer 0xAD67C argument pairs and cancellation/install accounting
    reg67c = per_a.get(TIMER_API, [])
    pair_cnt = Counter((kv.get(4, 0), kv.get(5, 0)) for _, kv in reg67c)
    cancel_n = sum(1 for _, kv in reg67c if kv.get(5, 0) == 0)
    nonzero_r5_but_r4zero = sum(1 for _, kv in reg67c if kv.get(5, 0) != 0 and kv.get(4, 0) == 0)
    r5_values_for_ad430 = sorted({kv.get(5, 0) for _, kv in reg67c if kv.get(4, 0) == 0xAD430})
    ad430_reg_count = sum(1 for _, kv in reg67c if kv.get(4, 0) == 0xAD430)
    ad4f4_period4_count = pair_cnt.get((0xAD4F4, 4), 0)
    r5_eq_4_total = sum(n for (r4, r5), n in pair_cnt.items() if r5 == 4)

    # stw events (filtered by QEMU overlap against configured stw window)
    stw_all = sorted(p155._stw_events(la), key=lambda e: e["steps"])
    stw_truncated = any("FR-STW: 已达上限" in l for l in la)

    # For 0x3F040 slot accounting
    stw_3f040 = [e for e in stw_all if 0x3F040 <= e["addr"] < 0x3F044]
    stw_cancel_by_ad6ea = sum(1 for e in stw_3f040 if e["pc"] == 0xAD6EA and e["new"] == 0)
    stw_install_by_ad69c = sum(1 for e in stw_3f040 if e["pc"] == 0xAD69C and e["new"] != 0)
    stw_val_hist_3f040 = Counter(e["new"] for e in stw_3f040)
    last_stw_3f040 = None
    if stw_3f040:
        le = stw_3f040[-1]
        last_stw_3f040 = {"addr": hex(le["addr"]), "new": hex(le["new"]), "pc": hex(le["pc"]), "step": le["steps"]}

    # For byte 0x06 exact overlap-correct accounting (big-endian stores)
    p06_events = []
    for e in stw_all:
        a0, sz = e["addr"], e["size"]
        if a0 < 0x7 and a0 + sz > 0x6:
            off_in_store = 0x6 - a0  # 0 <= off < sz
            shift = 8 * (sz - 1 - off_in_store)
            new_b = (e["new"] >> shift) & 0xFF
            old_b = (e["old"] >> shift) & 0xFF
            p06_events.append({"pc": hex(e["pc"]), "base_addr": hex(a0), "size": sz,
                              "byte_new_at_6": new_b, "byte_old_at_6": old_b,
                              "step": e["steps"]})

    return {
        "label": label, "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "a_tick_max_step": a_tick_max,
        "v19_n": len(a_irq_steps.get(0x19, [])),
        "v19_last_ratio": (max(a_irq_steps[0x19]) / a_tick_max) if a_irq_steps.get(0x19) else None,
        "a_counts": {hex(k): len(v) for k, v in per_a.items()},
        "a_steps_max": {hex(k): (v[-1][0] if v else None) for k, v in per_a.items()},
        "a_r4_sets": {hex(k): sorted({kv.get(4, 0) for _, kv in v}) for k, v in per_a.items()},
        "a_r4_hist": {hex(k): {hex(kk): vv for kk, vv in Counter(kv.get(4, 0) for _, kv in v).most_common(10)}
                      for k, v in per_a.items()},
        "a_r0_hist": {hex(k): {hex(kk): vv for kk, vv in Counter(kv.get(0, 0) for _, kv in v).most_common(10)}
                      for k, v in per_a.items()},
        "ad67c_cancel_n": cancel_n, "ad67c_install_n": sum(1 for _, kv in reg67c if kv.get(5, 0) != 0),
        "ad67c_nonzero_r5_but_r4zero": nonzero_r5_but_r4zero,
        "ad67c_pairs": {f"{r4:08x}_{r5:08x}": n for (r4, r5), n in pair_cnt.most_common(20)},
        "r5_values_for_ad430": r5_values_for_ad430, "ad430_reg_count": ad430_reg_count,
        "ad4f4_period4_count": ad4f4_period4_count, "r5_eq_4_total": r5_eq_4_total,
        "stw_3f040_total": len(stw_3f040), "stw_cancel_by_ad6ea": stw_cancel_by_ad6ea,
        "stw_install_by_ad69c": stw_install_by_ad69c,
        "stw_val_hist_3f040": {hex(k): v for k, v in stw_val_hist_3f040.most_common(12)},
        "stw_pcs_3f040": sorted({hex(e["pc"]) for e in stw_3f040}), "last_stw_3f040": last_stw_3f040,
        "stw_truncated": stw_truncated, "p06_overlap_events_n": len(p06_events),
        "p06_overlap_events": p06_events[-8:],
        "p06_final_byte": (p06_events[-1]["byte_new_at_6"] if p06_events else None),
        "p06_bit3_set_write_count": sum(1 for e in p06_events if e["byte_new_at_6"] & 0x08),
        "p06_last_write_ratio": (p06_events[-1]["step"] / a_tick_max if p06_events else None),
    }


def main():
    specs = [
        ("tmr_dispatch", (0x80B78, 0xACAFE, 0xAD4F4), 0x3F040, 4, True, 6),
        ("tmr_account", (0xAD67C, 0xAD6D4, 0xACBC6), 0x3F040, 4, True, 6),
        ("ad430_starve", (0xAD430, 0xAD67C, 0xAD4F4), 0x3F040, 4, True, 6),
        ("jobb_counts", (0xACB3E, 0xACB72, 0xACBB4), None, 0, True, 6),
        ("jobb_port_gate", (0xACB7A, 0xACB8A, 0xACB9E), None, 0, True, 6),
        ("port06_stw", (0xAD584, 0xAD56C, 0xACB7A), 0x6, 1, True, 6),
        ("cf_default", (0x81624, 0x89A26, 0x9EBE0), None, 0, False, 0),
    ]
    runs = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        for r in ex.map(_run_case, specs):
            runs[r["label"]] = r

    rep = Rep()

    # S1: 0xACAFE bit7==0 Job B structure and inner gate order
    d_ac = _disasm(0xACAFE, 0xACBDA)
    rep.check("静态 S1（监督定时器 `0xACAFE` 的 bit7==0 分支先判 5 个挂起半字/`[0x41A5F]`，再进 `0xACB72` 恢复分支并把 "
              "`port[0x06].bit3 == 1` 作为第一内门）：`0xACB08 btsth #0x8`（掩码 `0x80`）在 bit7 为 0 时跳 `0xACB3E`；`0xACB3E` 起 "
              "依次对 `[0x3F8C6+0/2/4/6/8]` 五处 `lduh` 做 `cmp #0 / bne -> 0xACB72` 再查 `[0x41A5F]`，全 0 才直接跳 `0xACBC6`；"
              "`0xACB72` 首调 `0xAD56C`（`0xACB76 call:d`），`0xACB7A` 比较 `r4` 与 **`#0x1`** 并在 `0xACB7C bne` 直接退到 "
              "`0xACBC6` 自重装出口；通过所有内门后才在 `0xACBB4` 以 `borh #0x4`（掩码 `0x40`）置 `[0x41A56]` bit6，"
              "而 `0xACBC6`–`0xACBD0` 只把 `r4=0xACAFE, r5=2` 传给 `0xAD67C` 自重启后返回",
              _has(d_ac, 0xACB08, "btsth") and _has(d_ac, 0xACB3E, "#0x3f8c6")
              and _has(d_ac, 0xACB42, "lduh") and _has(d_ac, 0xACB62, "lduh")
              and _has(d_ac, 0xACB6C, "ldub") and _has(d_ac, 0xACB76, "call:d")
              and _has(d_ac, 0xACB7A, "#0x1, r4") and _has(d_ac, 0xACB7C, "bne") and _has(d_ac, 0xACB7C, "0x0acbc6")
              and _has(d_ac, 0xACBB4, "borh     #0x4") and _has(d_ac, 0xACBC6, "#0xacafe")
              and _has(d_ac, 0xACBD0, "#0x2, r5"),
              {"gate_lines": [l for l in d_ac if any(p in l for p in ("0acb3e", "0acb72", "0acb7a", "0acb7c", "0acbb4", "0acbc6"))]})

    # S2: 0xAD56C port 0x06 bit 3 getter & 0x0B bit 3 mask companion
    d_g = _disasm(0xAD56C, 0xAD58C)
    rep.check("静态 S2（`0xAD56C(r4)` 读取地址 `0x06` 字节 bit3 并维护伴生字节 `0x0B` bit3）：`r4==2` 分支 `0xAD57A` 以 "
              "`bandl #0x7`（掩码 `0xF7`）清地址 `0x0B` 的 bit3；`r4==3` 分支 `0xAD582` 以 `borl #0x8` 置 `0x0B` 的 bit3；随后 "
              "`0xAD584` 为 `0a06`（`dmovb #6` 装入 `r13` 方向，区别于 `0x80100` 的 `1a06` 存储方向）经 `mov`/`lsl2`/`lsr2` "
              "提取 `r13` 的 bit3 到 `r4` 返回",
              _has(d_g, 0xAD576, "#0xb") and _has(d_g, 0xAD57A, "bandl") and _has(d_g, 0xAD582, "borl")
              and _has(d_g, 0xAD584, "dmovb    #6") and _has(d_g, 0xAD586, "mov      r13, r4")
              and DATA[0xAD584 - BASE] == 0x0A and DATA[0xAD584 - BASE + 1] == 0x06,
              {"getter_lines": d_g})

    # S3: single timer slot 0x3F040 & 0xAD67C period constants/cancel semantics
    d_t = _disasm(0xAD67C, 0xAD6EE)
    rep.check("静态 S3（`0xAD67C` 是单一共享硬件定时器的装填/取消 API，回调槽唯一为 `[0x3F040]`）：`0xAD67C` 装载 `r6=0x3F040` "
              "并复位 `0x56`/`0x57` 定时器控制位；`r5==0` 走 `0xAD6E8` 把 `0` 写入 `[0x3F040]`（`0xAD6EA`）后直接返回（取消）；"
              "`r5!=0` 在 `r4!=0` 时于 `0xAD69C` 存 `r4` 到槽，并按 `r5=1/2/3/4` 选比较常数 `0x4E1`/`0x1869`/`0x61A7`/`0xC34F` "
              "经 `dmovh #80` 写比较口，最后置 `0x57` 的 `0x08|0x02|0x01` 启动定时器",
              _has(d_t, 0xAD67C, "#0x3f040") and _has(d_t, 0xAD694, "cmp") and _has(d_t, 0xAD69C, "st ")
              and _has(d_t, 0xAD6B6, "#0x4e1") and _has(d_t, 0xAD6C0, "#0x1869")
              and _has(d_t, 0xAD6CA, "#0x61a7") and _has(d_t, 0xAD6D4, "#0xc34f")
              and _has(d_t, 0xAD6BC, "dmovh") and _has(d_t, 0xAD6E0, "borl")
              and _has(d_t, 0xAD6E8, "#0x0, r0") and _has(d_t, 0xAD6EA, "st "),
              {"period_lines": [l for l in d_t if "ldi:20" in l or "dmovh" in l]})

    # S4: vec 0x19 vector slot -> 0x80B78 wrapper -> [0x3F040], and 0xAD74C is bare ret
    v19_slot = 0xFFC00 + (255 - 0x19) * 4
    v19_tgt = _rom_w(v19_slot)
    d_w = _disasm(0x80B78, 0x80BB0)
    rep.check("静态 S4（`vec 0x19` 向量槽 `0xFFF98` 指向 ISR 包装器 `0x80B78`，包装器唯一分发目标为 `[0x3F040]`，"
              "取消路径占位回调 `0xAD74C` 是裸 `ret` 空操作）：ROM 向量槽 `0xFFF98` 的字为 **`0x00080B78`**；`0x80B78` "
              "装载 `0x3F040` 到 `r4`、对 `0x57` 做中断应答 `bandl`、非零时 `call r0`（`0x80B94`）调回调、为 0 时调 "
              "`0x81336`；`0xAD74C` 处唯一一条 2 字节指令为 `9720 ret`（无函数体）",
              v19_tgt == VEC19_HANDLER and v19_slot == 0xFFF98
              and _has(d_w, 0x80B82, "#0x3f040") and _has(d_w, 0x80B8A, "bandl")
              and _has(d_w, 0x80B94, "call     r0") and _has(d_w, 0x80B98, "0x081336")
              and len(fr_dis.disasm_addr(DATA, 0xAD74C, 0xAD74E, BASE)) == 1
              and _has(_disasm(0xAD74C, 0xAD74E), 0xAD74C, "ret"),
              {"vec19_slot": hex(v19_slot), "vec19_tgt": hex(v19_tgt),
               "ad74c_disasm": _disasm(0xAD74C, 0xAD74E)})

    # S5: 0xAD4CC polarity & only 3 direct callers, watchdog 0xAD4F4 registered with r5=4, cancel only from 0xAD4F4
    d_4cc = _disasm(0xAD4CC, 0xAD4F4)
    calls_4cc = find_direct_calls_a(0xAD4CC)
    rep.check("静态 S5（`0xAD4CC` 的极性：`r4!=2` 注册看门狗 `0xAD4F4` 且周期码透传 `r5`；`r4=2` 才取消定时器；全镜像直接调用 "
              "`0xAD4CC` 仅 3 处且取消只由看门狗自身调用）：`0xAD4CC` `r4!=2` 分支（`0xAD4E6` 置 `0x41A56` bit3、`0xAD4E8` "
              "装载 `0xAD4F4` 调 `0xAD67C`）透传调用者 `r5`；`r4==2` 分支（`0xAD4DC` 装载 `0xAD74C`、延迟槽 `0xAD4E2` 置 "
              "`r5=0`）调 `0xAD67C` 取消。直接调用点精确为 `{0xACD70, 0xAD470, 0xAD4F8}`，前两处 `r4=1, r5=4`（最长周期 4 "
              "装看门狗），仅 `0xAD4F8`（位于 `0xAD4F4` 内部）用 `r4=2` 取消",
              _has(d_4cc, 0xAD4D4, "cmp") and _has(d_4cc, 0xAD4DC, "#0xad74c") and _has(d_4cc, 0xAD4E8, "#0xad4f4")
              and _has(d_4cc, 0xAD4E2, "#0x0, r5")
              and calls_4cc == [0xACD70, 0xAD470, 0xAD4F8]
              and _has(_disasm(0xACD6C, 0xACD76), 0xACD6E, "#0x1, r4")
              and _has(_disasm(0xACD6C, 0xACD76), 0xACD72, "#0x4, r5")
              and _has(_disasm(0xAD46C, 0xAD476), 0xAD46E, "#0x1, r4")
              and _has(_disasm(0xAD46C, 0xAD476), 0xAD472, "#0x4, r5")
              and _has(_disasm(0xAD4F4, 0xAD4FC), 0xAD4F6, "#0x2, r4"),
              {"ad4cc_direct_calls": [hex(x) for x in calls_4cc]})

    # S6: [0x06] lies in plain RAM with no MMIO device overlay
    p_init0 = NIKON_C.index("static void d300_a_init(MachineState *machine)")
    p_init1 = NIKON_C.index("\nstatic void ", p_init0 + 10)
    init_body = NIKON_C[p_init0:p_init1]
    raw_bases = re.findall(r"memory_region_add_subregion(?:_overlap)?\(get_system_memory\(\),\s*([^,]+),", init_body)
    resolved_bases = []
    for b in raw_bases:
        b = b.strip()
        if b.startswith("0x") or b.isdigit():
            resolved_bases.append(int(b, 0))
        else:
            m = re.search(r"#define\s+" + re.escape(b) + r"\s+(0x[0-9a-fA-F]+|\d+)", NIKON_C)
            assert m, f"unresolved MMIO base macro {b}"
            resolved_bases.append(int(m.group(1), 0))
    rep.check("静态 S6（地址 `[0x06]` 位于普通 RAM 而非任何外设 MMIO 模型窗口内，硬件设备从不驱动其 bit3）："
              "`d300-a.mmio` 由 `d300_map_ram`（内部用 `memory_region_init_ram_nomigrate` 纯 RAM）从 `FR_MMIO_BASE` 映射；"
              "`d300_a_init` 内全部 `memory_region_add_subregion`/`_overlap` 基址（含 `D300_A_FRT_BE_*` 宏解析后）均 "
              ">= `0x60`，最小字面/宏基址均严格大于 `0x06`；故 `0x06` 没有任何设备模型读写回调接管，只是 RAM 字节",
              "d300_map_ram(machine, \"d300-a.mmio\", FR_MMIO_BASE, FR_MMIO_SIZE)" in NIKON_C
              and "#define FR_MMIO_BASE   0x00000000" in NIKON_C
              and "memory_region_init_ram_nomigrate(mr, NULL, name, size" in NIKON_C
              and len(resolved_bases) >= 8 and min(resolved_bases) >= 0x60 and all(b != 0x6 for b in resolved_bases),
              {"mmio_base_min": hex(min(resolved_bases)) if resolved_bases else None,
               "resolved_bases_sorted": [hex(b) for b in sorted(resolved_bases)]})

    # G1: pure-function truth tables (all 3 evaluated and checked explicitly)
    per_cases = [(0, ("cancel_stop", 0)), (1, ("set_cmp_and_start", 0x4E1)), (2, ("set_cmp_and_start", 0x1869)),
                 (3, ("set_cmp_and_start", 0x61A7)), (4, ("set_cmp_and_start", 0xC34F)),
                 (5, ("start_keep_prev_cmp", None)), (7, ("start_keep_prev_cmp", None))]
    per_ok = all(timer_period_const(c) == exp for c, exp in per_cases)
    # (period + 1) ratios must be exact 1:5:20:40 relative to (0x4E1 + 1 = 1250)
    ratio_ok = [(timer_period_const(k)[1] + 1) // 1250 for k in (1, 2, 3, 4)] == [1, 5, 20, 40]

    bit3_cases = [(0x00, 0), (0x01, 0), (0x07, 0), (0x08, 1), (0x09, 1), (0xF7, 0), (0xF8, 1), (0xFF, 1)]
    bit3_ok = all(ad56c_bit3_extract(b) == exp for b, exp in bit3_cases)

    jb_cases = [
        (0, 0, 0, 0x10, "reject_port6_not_1"),              # port bit3 = 0 (observed runtime case)
        (1, 0x20, 0, 0x10, "reject_41a56_bit5"),            # bit5 0x20 set -> reject even with port=1
        (1, 0, 0x08, 0x10, "reject_41a57_bit3"),            # 0x41A57 bit3 set -> reject
        (1, 0x40, 0, 0x10, "reject_41a56_bit6"),            # bit6 0x40 already set -> reject
        (1, 0x08, 0x07, 0x08, "rearm_acafe_task8_not_dormant"),  # all flag bits clear (0x07 has no 0x08), state 0x08 != DORMANT
        (1, 0, 0, 0x10, "set_bit6_and_start_timer"),        # all clear + DORMANT -> full pass
        (2, 0, 0, 0x10, "reject_port6_not_1"),              # non-1 value 2 rejected (cmp #1 strict)
    ]
    jb_ok = all(acafe_jobb_gate_chain(a, b, c, d) == exp for a, b, c, d, exp in jb_cases)

    rep.check("门控真值表 G1（三组纯函数正反边界真值表与周期比例断言全部实跑通过）：① `timer_period_const` 覆盖取消 `r5=0`、"
              "四个标准周期 1..4（并验证 `(周期值+1)` 比例精确为 `1:5:20:40`）与表外 `r5=5/7`（跳写比较值但启动定时器）分支；"
              "② `ad56c_bit3_extract` 验证从 `0x06` 字节提取的精确是 bit3（`0x08`/`0xF8`→1，`0x01`/`0x07`/`0xF7`→0）；"
              "③ `acafe_jobb_gate_chain` 逐一隔离 `port`/`bit5`/`0x41A57 bit3`/`bit6`/`DORMANT` 五道门各一个独立失败样例加全过正例",
              per_ok and ratio_ok and bit3_ok and jb_ok,
              {"per_results": [timer_period_const(c) for c, _ in per_cases],
               "bit3_results": [ad56c_bit3_extract(b) for b, _ in bit3_cases],
               "jb_results": [acafe_jobb_gate_chain(a, b, c, d) for a, b, c, d, _ in jb_cases]})

    # D1: all 7 runs valid + cf_default non-LATCH baseline blocked
    cfd = runs["cf_default"]
    rep.check("动态 D1（7 组 40 s 运行全部有效进入 `spi` 且非 LATCH 反事实基线被阻断）：全部运行 `phase='spi'`、"
              "`error is None` 且 `b_count > 100`；不开 `LATCH` 且不发晚期 UART1 字节的 `cf_default` 中 `0x81624`、"
              "`0x89A26`、`0x9EBE0` 命中均为 **0**",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) > 100 for r in runs.values())
              and cfd["a_counts"] == {"0x81624": 0, "0x89a26": 0, "0x9ebe0": 0},
              {"phase": {k: r["phase"] for k, r in runs.items()}, "cf_default_a": cfd["a_counts"]})

    # D2: timer delivery chain 1:1 lossless and closed-form dispatch accounting (tmr_dispatch)
    td = runs["tmr_dispatch"]
    rep.check("动态 D2（`vec 0x19` 定时中断到 ISR 包装器再到回调槽的分发链零丢失，闭环计数对账 1:1:1）：`tmr_dispatch` "
              "中 `vec 0x19` 受理次数 `v19_n` == 包装器 `0x80B78` 进入次数 == `0xACAFE` 与 `0xAD4F4` 两个定时回调进入次数之和"
              "（三者在同一次运行内精确相等，且次数 >=20），三者最晚执行步比均 >0.90（定时中断系统一直活到窗口末端，"
              "从未落入哑处理或其他未记账回调）",
              td["v19_n"] == td["a_counts"]["0x80b78"]
              and td["a_counts"]["0x80b78"] == td["a_counts"]["0xacafe"] + td["a_counts"]["0xad4f4"]
              and td["v19_n"] >= 20 and td["v19_last_ratio"] is not None and td["v19_last_ratio"] > 0.9
              and td["a_steps_max"]["0x80b78"] is not None and td["a_steps_max"]["0x80b78"] > int(0.9 * td["a_tick_max_step"])
              and td["a_steps_max"]["0xacafe"] is not None and td["a_steps_max"]["0xacafe"] > int(0.9 * td["a_tick_max_step"]),
              {"v19_n": td["v19_n"], "80b78_n": td["a_counts"]["0x80b78"], "acafe_n": td["a_counts"]["0xacafe"],
               "ad4f4_n": td["a_counts"]["0xad4f4"], "v19_last_ratio": td["v19_last_ratio"]})

    # D3: exact 1:1 stw vs reglog write-accounting on single slot [0x3F040] (tmr_account)
    ta = runs["tmr_account"]
    pairs_ta = ta["ad67c_pairs"]
    rep.check("动态 D3（`0xAD67C` 装填参数与 `[0x3F040]` 槽内实际写入逐笔 1:1 对账，证明槽位单一且无未记账写者）："
              "`tmr_account` 中 `stw` 抓到的 `[0x3F040]` 写者 PC 集合精确为 `{0x80518, 0xad69c, 0xad6ea}` 的子集且非空；"
              "`r5==0` 取消装填次数严格等于 PC `0xAD6EA` 写入 `0` 的笔数（且 >=100）；非取消装填中 `r4==0` 的次数为 **0**，"
              "非零回调装填笔数（PC `0xAD69C`）严格等于 `r5!=0` 装填次数；`r5==4`（最长周期 `0xC34F`）装填总次数 == "
              "`0xAD67C` 内周期 4 常量分支 `0xAD6D4` 执行次数 == 看门狗 `(0xAD4F4, 4)` 参数对次数且 >=1；末态槽值为 `0xacafe`",
              ta["stw_3f040_total"] >= 100
              and set(ta["stw_pcs_3f040"]).issubset({"0x80518", "0xad69c", "0xad6ea"})
              and ta["ad67c_cancel_n"] >= 100 and ta["stw_cancel_by_ad6ea"] == ta["ad67c_cancel_n"]
              and ta["ad67c_nonzero_r5_but_r4zero"] == 0
              and ta["stw_install_by_ad69c"] == ta["ad67c_install_n"]
              and ta["r5_eq_4_total"] == ta["a_counts"]["0xad6d4"] == ta["ad4f4_period4_count"] and ta["r5_eq_4_total"] >= 1
              and (ta["last_stw_3f040"] and ta["last_stw_3f040"]["new"] == "0xacafe"),
              {"stw_3f040_total": ta["stw_3f040_total"], "stw_pcs": ta["stw_pcs_3f040"],
               "cancel_reg_vs_stw": [ta["ad67c_cancel_n"], ta["stw_cancel_by_ad6ea"]],
               "install_stw": ta["stw_install_by_ad69c"], "ad67c_pairs": pairs_ta,
               "last_stw_3f040": ta["last_stw_3f040"]})

    # D4: callback 0xAD430 registered hundreds of times with r5=3 into [0x3F040] yet executes 0 times (ad430_starve)
    az = runs["ad430_starve"]
    stw_ad430_installs = int(az["stw_val_hist_3f040"].get("0xad430", 0))
    rep.check("动态 D4（周期 3 定时回调 `0xAD430` 被反复装进槽 `[0x3F040]` 却从未获得执行——单定时器资源被抢占/取消的实证）："
              "`ad430_starve` 中 `0xAD67C` 以 `r4==0xAD430` 调用的装填次数 >=200，且这些装填的 `r5` 周期码集合精确为 `{3}`；"
              "同运行 `stw` 确认 `[0x3F040]` 实际被写入值 `0xad430` 的笔数与上述装填次数 **严格相等且 >=200**；但函数 `0xAD430` "
              "本身的进入次数（`reglog`）在全窗口内精确为 **0**",
              az["ad430_reg_count"] >= 200 and az["r5_values_for_ad430"] == [3]
              and stw_ad430_installs == az["ad430_reg_count"]
              and az["a_counts"]["0xad430"] == 0,
              {"ad430_reg_count": az["ad430_reg_count"], "r5_for_ad430": az["r5_values_for_ad430"],
               "stw_ad430_installs": stw_ad430_installs, "ad430_exec_n": az["a_counts"]["0xad430"]})

    # D5: supervisor bit7==0 polls actively enter Job B recovery 52+ times but never set bit6 (jobb_counts)
    jc = runs["jobb_counts"]
    rep.check("动态 D5（监督器 `0xACAFE` 的 bit7==0 轮询并非因「无挂起工作」空转：绝大多数轮询进入 `0xACB72` 恢复分支，"
              "但置 bit6 动作 `0xACBB4` 全程为 0）：`jobb_counts` 中 bit7==0 分支入口 `0xACB3E` 命中 >=30 且最晚步比 >0.90；"
              "恢复分支入口 `0xACB72` 命中 >=30、占 `0xACB3E` 的至少一半且 <= `0xACB3E`，最晚步比也 >0.90（直到窗口末端仍在 "
              "尝试恢复）；置 `[0x41A56]` bit6 的目标点 `0xACBB4` 命中精确为 **0**",
              jc["a_counts"]["0xacb3e"] >= 30 and jc["a_counts"]["0xacb72"] >= 30
              and jc["a_counts"]["0xacb72"] <= jc["a_counts"]["0xacb3e"]
              and jc["a_counts"]["0xacb72"] * 2 >= jc["a_counts"]["0xacb3e"]
              and jc["a_steps_max"]["0xacb3e"] is not None and jc["a_steps_max"]["0xacb3e"] > int(0.9 * jc["a_tick_max_step"])
              and jc["a_steps_max"]["0xacb72"] is not None and jc["a_steps_max"]["0xacb72"] > int(0.9 * jc["a_tick_max_step"])
              and jc["a_counts"]["0xacbb4"] == 0,
              {"acb3e": jc["a_counts"]["0xacb3e"], "acb72": jc["a_counts"]["0xacb72"], "acbb4": jc["a_counts"]["0xacbb4"],
               "acb72_last_ratio": jc["a_steps_max"]["0xacb72"] / jc["a_tick_max_step"] if jc["a_steps_max"]["0xacb72"] else None,
               "r0_at_acb72_hist": jc["a_r0_hist"]["0xacb72"]})

    # D6: all Job B attempts fail strictly at first inner gate port 0x06 bit3==1 check (jobb_port_gate)
    jp = runs["jobb_port_gate"]
    rep.check("动态 D6（恢复尝试 100% 卡在第一内门 `0xACB7A`：`0xAD56C(0)` 返回值 `r4` 集合严格只有 `{0}`，下游内门从未到达）："
              "`jobb_port_gate` 中 `0xACB7A`（`cmp #0x1, r4`）命中 >=30 且最晚步比 >0.90；该点 `reglog` 记录的 `r4` 值集合 "
              "精确为 **`[0]`**（52/52 这类采样全为 0，无一次为 1）；通过后续位门才能到达的 `0xACB8A` 与 `ref_tsk` 后比较点 "
              "`0xACB9E` 命中均为 **0**",
              jp["a_counts"]["0xacb7a"] >= 30 and jp["a_r4_sets"]["0xacb7a"] == [0]
              and jp["a_steps_max"]["0xacb7a"] is not None and jp["a_steps_max"]["0xacb7a"] > int(0.9 * jp["a_tick_max_step"])
              and jp["a_counts"]["0xacb8a"] == 0 and jp["a_counts"]["0xacb9e"] == 0,
              {"acb7a_n": jp["a_counts"]["0xacb7a"], "acb7a_r4_hist": jp["a_r4_hist"]["0xacb7a"],
               "acb8a_n": jp["a_counts"]["0xacb8a"], "acb9e_n": jp["a_counts"]["0xacb9e"]})

    # D7: byte [0x06] is static plain RAM never set with bit3=1 (stw overlap-correct) yet read continuously to end (port06_stw)
    ps = runs["port06_stw"]
    rep.check("动态 D7（`[0x06]` 的 bit3 从启动早期至窗口结束一直是 0，无任何写者写过 bit3=1，而固件读取器持续读到末尾）："
              "`port06_stw` 中 `stw` 未触发条数上限截断；重叠覆盖字节 `0x06` 的全部 CPU 写操作（按 `size` 与 big-endian 偏移 "
              "精确折算到 `0x06` 字节）总笔数在 1..20 之间，最后一次写入发生在 A 时钟步比 **<0.05** 的早期；这些写入写入 "
              "`0x06` 的值**无一含 bit3（`0x08`）**（`bit3=1` 写入次数为 **0**），末值字节为 `0x00`；同运行 `dmovb` 读 `0x06` "
              "指令 `0xAD584` 执行 >=100 次且最晚执行步比 >0.90（读端一直在活跃轮询这个卡 0 的位）",
              not ps["stw_truncated"] and 1 <= ps["p06_overlap_events_n"] <= 20
              and ps["p06_last_write_ratio"] is not None and ps["p06_last_write_ratio"] < 0.05
              and ps["p06_bit3_set_write_count"] == 0 and ps["p06_final_byte"] == 0
              and ps["a_counts"]["0xad584"] >= 100 and ps["a_steps_max"]["0xad584"] is not None
              and ps["a_steps_max"]["0xad584"] > int(0.9 * ps["a_tick_max_step"]),
              {"p06_overlap_events_n": ps["p06_overlap_events_n"], "p06_events_tail": ps["p06_overlap_events"],
               "p06_last_write_ratio": ps["p06_last_write_ratio"], "p06_final_byte": ps["p06_final_byte"],
               "ad584_reads_n": ps["a_counts"]["0xad584"],
               "ad584_last_ratio": ps["a_steps_max"]["0xad584"] / ps["a_tick_max_step"] if ps["a_steps_max"]["0xad584"] else None})

    npass = sum(1 for c in rep.checks if c["ok"])
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"round": 249, "pass": npass, "total": len(rep.checks),
                                    "checks": rep.checks, "runs": list(runs.values())},
                                   ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"SUMMARY: {npass}/{len(rep.checks)} PASS -> {OUT_JSON}", flush=True)
    return 0 if npass == len(rep.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
