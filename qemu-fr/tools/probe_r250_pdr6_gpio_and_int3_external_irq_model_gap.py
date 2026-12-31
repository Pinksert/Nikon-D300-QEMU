#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r250_pdr6_gpio_and_int3_external_irq_model_gap.py — Round 250 (P1 §1).

承接 R249（监督器 `0xACAFE` 末段恢复 46/46 卡在第一内门 `[0x06]` bit3==1，而 `[0x06]` 在 QEMU 中是纯 RAM
且自 0.92% 步比起恒为 `0x00`）与 R247（`vec 0x13` / 槽 `[0x3F028]` / 回调 `0xACBDA` 提前停摆）。
本轮不改任何 C/H 模型文件，结合 FR60 一手硬件手册与固件反汇编、动态 `reglog`/`stw`/`dumpmem` 纯只读取证，
精确判定低 4K 外设页的真实硬件身份与缺失外设模型：

一手手册依据（Infineon/Fujitsu FR60）：
- FR60 `MB91301` Hardware Manual Ch.5 Figure 5.2-1（p.280）：`PDR6=0x000006`（`P63` 为 bit3、`P61` 为 bit1）、
  `PDRB=0x00000B`；I/O Map Table A-1（p.557）：`EIRR=0x000040`、`ENIR=0x000041`、`ELVR=0x000042`（半字
  `0x42..0x43` 大端，byte `0x43` 的 bits[7:6] 为通道 3 `LB3:LA3`、bits[5:4] 为通道 2 `LB2:LA2`）。
- `MB91260B` Hardware Manual（p.119–120）：`PDR` 在 `0x00000000` 起、`DDR`（Data Direction Register）在
  `0x00000400` 起，即 `DDR6=0x00000406`、`DDRB=0x0000040B`；`DDR=0` 输入、`DDR=1` 输出（PFR 决定 GPIO/外设复用）。
- FR60 HW Manual `EIRRn`（p.364）：写 `0` 清对应位请求触发器、写 `1` 无效；`ENIRn`（p.363）：写 `1` 使能请求
  输出、`0` 屏蔽请求输出（中断源保持锁存）；AN205264 Table 1：`ELVR` 的 `LB:LA`：`00` L level、`01` H level、
  `10` 上升沿、`11` 下降沿；AN205262 Table 2-3：PDR 在 `DDR=0`（输入）读引脚采样电平、`DDR=1`（输出）读 PDR 锁存值。
- FR60/MB91460X 中断向量表：`vec 0x10..0x17` = External Interrupt 0..7（`INT0..INT7`）；ICR 地址 = `0x430+vec`
  （`0x440..0x447` 对应 `ICR00..ICR07`），`0x1F` 为禁用级。

由此闭环的模型缺口（非自然打通，P1 保持 OPEN）：
1. QEMU 把 `0x000000`–`0x000FFF` 整块映射为 RAM（`d300-a.mmio`），未建模 `EIRR0`/`ENIR0`/`ELVR0` 与
   `PDR`/`DDR`/`PFR`，因此外部引脚 `P63`/`P61`（输入态）/`P62` 的电平与外部中断引脚 `INT0..INT3` 的边沿请求
   在模型里完全无来源。R249 所见 `[0x06]` 卡 `0` 的根因是「缺 GPIO 输入引脚驱动」，而非固件少写了某个 RAM 变量。
2. `vec 0x13` 是外部中断引脚 `INT3`（ISR `0x80A54` 清 `EIRR0` bit3、槽 `0x3F028`），不是 UART3 TX 中断。
   桥接默认往 `vec 0x13` 注入中断的两个源都是合成定时器替身：`D300_A_UART3_TX_IRQ`（`uart3->tx_vec` 默认 `0x13`）
   和 `D300_A_TICK2`（`TIMER2_VEC=0x13, MAX=6`）。反事实关掉前者后 `vec 0x13` 只剩 TICK2 的 6 发脉冲，TX 喂字节
   回调 `0xAD212` 与 UART3 TDR 发送随之枯竭，B 侧 IPC 进度大幅回退。
3. 新发现周期 Tick 钩子：`vec 0x2B` ISR `0x80588` 在 `0x805FC` 调用 `0xA9656`（一直执行到 A 时钟轴 99.99%+），
   其中 `0xA971A` 每次都测 `PDR6` bit1（`P61`）：本底座下 `P61` 在 RAM 中恒 `0` → `0xA9720 beq` 全跳到 `0xA972E`，
   `0xA9722` 的 `sta_tsk(6,0)` 全 0 命中——又一个因 `PDR6` 无外部引脚/锁存语义而触达不了的任务重启分支。

反事实关 `D300_A_UART3_TX_IRQ` 仅用于定量证明桥接现有 `vec 0x13` 流量来自合成替身而非自然外部引脚源，
不计自然打通；未跑全量 `gate_all.sh`。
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
OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r250_pdr6_gpio_and_int3_external_irq_model_gap"

# FR60 manual register addresses (EIRR0/ENIR0/ELVR0 and PDR/DDR page)
MANUAL_EIRR0 = 0x000040
MANUAL_ENIR0 = 0x000041
MANUAL_ELVR0 = 0x000042
MANUAL_PDR6 = 0x000006
MANUAL_DDR6 = 0x000406
MANUAL_PDRB = 0x00000B


class Rep:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


# ---------------- pure functions (truth-table verified in G1) ----------------

def bandl_mask(u4):
    return (u4 | 0xF0) & 0xFF


def bandh_mask(u4):
    return ((u4 << 4) & 0xFF) | 0x0F


def ad58e_fsm(r4, r5, r6, m41, m43, slot):
    """0xAD58E (INT3 slot + ENIR0.bit3 + ELVR0 LB3:LA3 configurator) pure model.

    Returns (new_m41_ENIR0, new_m43_ELVR_hi, new_slot_3F028).
    """
    if r4 == 1:
        # r6!=0 stores callback, then clear ENIR0 bit3 (0x41 bandl #7), set ELVR0 0x43 bits7:6
        # (r5==1 -> 0xC0 falling edge, else 0x80 rising edge), then set ENIR0 bit3 (borl #8).
        s = r6 if r6 != 0 else slot
        en = (m41 & ~0x08) | 0x08
        el = (m43 & 0x3F) | (0xC0 if r5 == 1 else 0x80)
        return en, el, s
    if r4 == 2:
        # clear ENIR0 bit3; store 0 to slot ignoring r6; ELVR untouched.
        return (m41 & ~0x08), m43, 0
    if r4 == 3:
        # if r6!=0 store callback; set ENIR0 bit3; ELVR untouched.
        s = r6 if r6 != 0 else slot
        return (m41 | 0x08), m43, s
    # other r4 -> bra to ret, no writes
    return m41, m43, slot


def a9a3c_ddr6(r4, ddr6):
    """0xA9A3C pure model: r4==0 sets bit1 of [0x406] (DDR6=1 output); r4!=0 clears bit1 (input)."""
    if r4 == 0:
        return ddr6 | 0x02
    return ddr6 & ~0x02


def pdr_read_bit(bit, pdr_latch, ddr, pfr, ext_pins):
    """FR PDR bit read per AN205262 Table 2-3: DDR=1 -> read PDR output latch; DDR=0 -> read sampled pin."""
    _ = pfr  # PFR selects peripheral vs GPIO function; for DDR=0 PDR bit read samples pin input
    if (ddr >> bit) & 1:
        return (pdr_latch >> bit) & 1
    return (ext_pins >> bit) & 1


def elvr_pair_from_byte(byte_val, ch):
    """ch in 0..3 -> (LB, LA) from byte 0x43 of ELVR0 (bits 2*ch+1, 2*ch)."""
    sh = 2 * ch
    pair = (byte_val >> sh) & 0x3
    return ((pair >> 1) & 1, pair & 1)


def elvr_decode(lb, la):
    return {(0, 0): "low_level", (0, 1): "high_level", (1, 0): "rising_edge", (1, 1): "falling_edge"}[(lb, la)]


def eirr_after_write(eirr, write_val):
    """EIRR W0 semantics: writing 0 clears flip-flop bit, writing 1 has no effect -> eirr & write_val."""
    return eirr & (write_val & 0xFF)


def p63_from_lsl_lsr(byte_val):
    """QEMU FR lsl2 #u4 -> shift (u4+16), lsr2 #u4 -> shift (u4+16) for 0xAD588 (#0xc) and 0xAD58C (#0xf)."""
    v = ((byte_val & 0xFFFFFFFF) << (0x0C + 16)) & 0xFFFFFFFF
    return (v >> (0x0F + 16)) & 1


# ---------------- disasm helpers ----------------

def dis_map(lo, hi):
    out = {}
    cur = lo
    while cur < hi:
        ls = fr_dis.disasm_addr(DATA, cur, cur + 8, BASE)
        if not ls:
            break
        line = ls[0].lower()
        m = re.match(r"^([0-9a-f]{8})\s+([0-9a-f]+)\s+(.*)$", line)
        if not m:
            break
        pc = int(m.group(1), 16)
        nb = len(m.group(2)) // 2
        out[pc] = m.group(3)
        cur = pc + nb
    return out


def has(m, pc, needle):
    return needle.lower() in m.get(pc, "").lower()


# ---------------- stw / dump / log parsers ----------------

def stw_byte_trace(events, target_addr):
    """Return list of (steps, pc, old_byte_at_target, new_byte_at_target) for stores overlapping target_addr.

    Big-endian store: byte at addr+0 is the most significant byte of `new`/`old` (size bytes wide).
    """
    out = []
    for e in sorted(events, key=lambda x: x["steps"]):
        a, sz = e["addr"], e["size"]
        if a <= target_addr < a + sz:
            off = target_addr - a
            shift = (sz - 1 - off) * 8
            out.append((e["steps"], e["pc"], (e["old"] >> shift) & 0xFF, (e["new"] >> shift) & 0xFF))
    return out


def trace_region_words(events, base, n_words):
    """Replay stw writes into a shadow bytearray to get final 32-bit big-endian words."""
    buf = bytearray(n_words * 4)
    for e in sorted(events, key=lambda x: x["steps"]):
        a, sz = e["addr"], e["size"]
        raw = e["new"].to_bytes(sz, "big")
        for i in range(sz):
            pos = a + i - base
            if 0 <= pos < len(buf):
                buf[pos] = raw[i]
    return [int.from_bytes(buf[4 * i:4 * i + 4], "big") for i in range(n_words)]


def parse_dumpmem(lines):
    mem = {}
    in_dump = False
    base_d = 0
    for l in lines:
        m = re.search(r"转储 0x([0-9a-fA-F]+)", l)
        if m:
            base_d = int(m.group(1), 16)
            in_dump = True
            continue
        if in_dump:
            mo = re.search(r"\+([0-9a-fA-F]{3})\s+((?:[0-9a-fA-F]{2}\s*)+)", l)
            if mo:
                off0 = int(mo.group(1), 16)
                bs = [int(x, 16) for x in mo.group(2).split()]
                for j, b in enumerate(bs):
                    mem[base_d + off0 + j] = b
            else:
                in_dump = False
    return mem


def run_base_env(latch=True):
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
    if latch:
        wa["D300_A_FRT_BE_LATCH"] = "1"
    return wa, wb


def run_one(spec):
    tag = spec["label"]
    a_pcs = spec["a_pcs"]
    wa, wb = run_base_env(spec.get("latch", True))
    wa.update(spec.get("extra_wa", {}))
    ag = p208._clean_globals(a_pcs[0])
    for i, pc in enumerate(a_pcs):
        suf = "" if i == 0 else str(i + 1)
        ag += ["-global", f"fr-cpu.reglog-on-pc{suf}=0x{pc:X}"]
    ag += ["-global", "fr-cpu.reglog-max=200000"]
    stw_base, stw_len = spec.get("stw", (None, 0))
    if stw_base is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_base:X}", "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", "fr-cpu.stw-max=500000"]
    if spec.get("dump"):
        d_pc, d_after, d_addr, d_len = spec["dump"]
        ag += ["-global", f"fr-cpu.dumpmem-on-pc=0x{d_pc:X}", "-global", f"fr-cpu.dumpmem-after={d_after}",
               "-global", f"fr-cpu.dumpmem-addr=0x{d_addr:X}", "-global", f"fr-cpu.dumpmem-len={d_len}"]
    late_pairs = spec.get("late_pairs", 6)
    br = SpiDuplexBridge(
        p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
        runtime_b=40.0, reg_pc="0x%X" % a_pcs[0], a_globals=ag, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=late_pairs, a_uart1_late_start_s=5.0, a_uart1_late_period_s=4.0,
    )
    r = br.run(label=tag)
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    lb = Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines() if r.get("b_log") and Path(r["b_log"]).is_file() else []

    a_tick_steps = [int(m.group(1)) for l in la for m in [re.search(r"受理中断 vec=0x2[bB].*?steps=(\d+)", l)] if m]
    amax = max(a_tick_steps) if a_tick_steps else max(1, len(la))

    per_a = {pc: [] for pc in a_pcs}
    for line in la:
        m = p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per_a:
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            per_a[int(m.group(1), 16)].append((int(m.group(5)), kv))

    irq_acc = Counter()
    for l in la:
        m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+).*?steps=(\d+)", l)
        if m:
            irq_acc[int(m.group(1), 16)] += 1

    stw_all = []
    if stw_base is not None:
        stw_all = p155._stw_events(la)
        stw_all = [e for e in stw_all if stw_base <= e["addr"] < stw_base + stw_len or
                   (e["addr"] < stw_base and e["addr"] + e["size"] > stw_base)]

    stw_summary = {}
    for addr in sorted({e["addr"] for e in stw_all}):
        evs = [e for e in stw_all if e["addr"] == addr and e["size"] == 4]
        if evs:
            stw_summary[hex(addr)] = {
                "n_w4": len(evs), "pcs": sorted({hex(e["pc"]) for e in evs}),
                "new_vals": sorted({hex(e["new"]) for e in evs}),
            }

    a_u3_tx = sum(1 for l in la if "FR-A-UART[0x00090]: tx " in l)
    b_ctr_rx = sum(1 for l in lb if "D300-CTR5C: IPC RX byte=" in l)
    raise_tx_irq = sum(1 for l in la if "FR-A-UART[0x00090]: raise TX IRQ" in l)
    tick_0x13_fires = sum(1 for l in la if re.search(r"FR-A-TICK: vec=0x13\b", l))
    fr_stw_lines = sum(1 for l in la if "FR-STW:" in l)

    out = {
        "label": tag, "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "amax": amax,
        "a_counts": {hex(k): len(v) for k, v in per_a.items()},
        "a_ratios": {hex(k): (round(v[-1][0] / amax, 5) if v else None) for k, v in per_a.items()},
        "a_last_step": {hex(k): (v[-1][0] if v else None) for k, v in per_a.items()},
        "r4_sets": {hex(k): sorted({kv.get(4, 0) for _, kv in v}) for k, v in per_a.items() if v},
        "r5_sets": {hex(k): sorted({kv.get(5, 0) for _, kv in v}) for k, v in per_a.items() if v},
        "irq_accepts": {hex(k): v for k, v in sorted(irq_acc.items())},
        "stw_all": stw_all,  # kept in memory for checks, pruned before JSON save
        "stw_summary": stw_summary, "fr_stw_lines": fr_stw_lines,
        "stw_max_step": max([e["steps"] for e in stw_all] or [0]),
        "a_u3_tx": a_u3_tx, "b_ctr_rx": b_ctr_rx, "raise_tx_irq": raise_tx_irq,
        "tick_0x13_fires": tick_0x13_fires,
        "mem_dump": parse_dumpmem(la),
    }
    return out


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rep = Rep()
    src_c = read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8")
    bridge_py = read_source((REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"), encoding="utf-8")

    # ---------------- S1: INT0..INT7 vector table, ISR slot and EIRR0 W0 clear masks ----------------
    exp_tgts = [0x809BE, 0x809F0, 0x80A22, 0x80A54, 0x80A86, 0x80AB8, 0x80AEA, 0x80B1C]
    bandl_u4 = {0: 0xE, 1: 0xD, 2: 0xB, 3: 0x7}
    bandh_u4 = {4: 0xE, 5: 0xD, 6: 0xB, 7: 0x7}
    s1_rows = []
    s1_ok = True
    for k in range(8):
        v = 0x10 + k
        slot_va = 0xFFC00 + (255 - v) * 4
        off = slot_va - BASE
        tgt = int.from_bytes(DATA[off:off + 4], "big")
        m = dis_map(tgt, tgt + 0x30)
        exp_slot = 0x3F01C + 4 * k
        # find the RMW clear instruction PC inside wrapper (before callback ld at slot)
        clear_pcs = [pc for pc, t in m.items() if (t.startswith("bandl") or t.startswith("bandh")) and pc < tgt + 0x20]
        mask_ok = False
        clear_info = []
        for cpc in clear_pcs:
            t = m[cpc]
            um = re.search(r"#0x([0-9a-f]+)", t)
            u4 = int(um.group(1), 16) if um else -1
            eff = bandl_mask(u4) if t.startswith("bandl") else (bandh_mask(u4) if t.startswith("bandh") else -1)
            want = (~(1 << k)) & 0xFF
            clear_info.append({"pc": hex(cpc), "ins": t, "mask": hex(eff), "want": hex(want)})
            if eff == want:
                mask_ok = True
        row = {
            "vec": hex(v), "slot_va": hex(slot_va), "tgt": hex(tgt), "exp_tgt": hex(exp_tgts[k]),
            "slot_load_ok": has(m, tgt + 0x0A, f"#0x{exp_slot:x}, r4") or any(
                f"#0x{exp_slot:x}, r4" in t for t in m.values()),
            "eirr0_load": any("#0x40, r0" in t for t in m.values()),
            "clear_info": clear_info, "mask_ok": mask_ok,
        }
        s1_rows.append(row)
        if not (tgt == exp_tgts[k] and row["slot_load_ok"] and row["eirr0_load"] and mask_ok):
            s1_ok = False
    rep.check(
        "静态 S1（`vec 0x10..0x17` = 外部中断 `INT0..INT7` 的 ISR 槽位与 `EIRR0=0x40` W0 清位对账）："
        "ROM 向量表槽 `0xFFC00+(255-v)*4` 指向 8 个连续包装器 `0x809BE..0x80B1C`，每个包装器加载槽 "
        "`0x3F01C+4*k` 与 `EIRR0` 基址 `0x40`，并用 `bandl`/`bandh` 使目标字节只清 bit `k`"
        "（有效掩码 `(u4|0xF0)` 或 `((u4<<4)|0x0F)` 精确等于 `~(1<<k)&0xFF`），符合 FR60 手册 `EIRR0` 写 0 清位",
        s1_ok, s1_rows)

    # ---------------- S2: 0xAD58E body + ICR formula + vector model gap ----------------
    m58e = dis_map(0xAD58E, 0xAD5EA)
    s2_ok = (
        m58e.get(0xAD58E, "").startswith("ldi:20") and has(m58e, 0xAD58E, "#0x3f028, r7")
        and has(m58e, 0xAD5A4, "st") and has(m58e, 0xAD5DA, "st") and has(m58e, 0xAD5E0, "st")
        and has(m58e, 0xAD5A6, "#0x41, r0") and has(m58e, 0xAD5AA, "bandl") and has(m58e, 0xAD5AA, "#0x7")
        and has(m58e, 0xAD5CC, "borl") and has(m58e, 0xAD5CC, "#0x8")
        and has(m58e, 0xAD5D0, "#0x41, r0") and has(m58e, 0xAD5D4, "bandl")
        and has(m58e, 0xAD5E2, "#0x41, r0") and has(m58e, 0xAD5E6, "borl")
        and has(m58e, 0xAD5AC, "#0x43, r0") and has(m58e, 0xAD5B4, "borh") and has(m58e, 0xAD5B4, "#0xc")
        and "extsb" not in m58e.get(0xAD592, "")
        and MANUAL_EIRR0 == 0x40 and MANUAL_ENIR0 == 0x41 and MANUAL_ELVR0 == 0x42
        and 0x430 + 0x10 == 0x440 and 0x430 + 0x13 == 0x443
    )
    rep.check(
        "静态 S2（`0xAD58E` 是 `INT3`/`vec 0x13` 的外部中断通道配置器而非 UART TDR 寄存器函数）："
        "它只写槽 `0x3F028`（`0xAD5A4`/`0xAD5DA`/`0xAD5E0`）、`ENIR0` 字节 `0x41`（清 bit3 `bandl #7` / 置 bit3 "
        "`borl #8`）和 `ELVR0` 高字节 `0x43` 的 bits[7:6]（`borh #0xc` 置 `LB3:LA3=11` 下降沿，或清为 `10` 上升沿），"
        "不触碰 UART3 的 `0x90..0x93` 寄存器；与手册 `ENIR0=0x41`、`ELVR0=0x42..0x43`、`vec 0x13=INT3` 精确一致",
        s2_ok, {"pcs": {hex(k): v for k, v in m58e.items() if k in (
            0xAD5A4, 0xAD5AA, 0xAD5AC, 0xAD5B4, 0xAD5CC, 0xAD5D4, 0xAD5DA, 0xAD5E0, 0xAD5E6)}})

    # ---------------- S3: PDR6/DDR6/PFR6 boot init and 0xA9A3C DDR6 toggle ----------------
    m_init = dis_map(0x800FE, 0x80112)
    m_a9 = dis_map(0xA9A3C, 0xA9A4E)
    m_56c = dis_map(0xAD56C, 0xAD58E)
    raw_80100 = int.from_bytes(DATA[0x80100 - BASE:0x80102 - BASE], "big")
    raw_ad584 = int.from_bytes(DATA[0xAD584 - BASE:0xAD586 - BASE], "big")
    s3_ok = (
        has(m_init, 0x800FE, "#0x2, r13") and has(m_init, 0x80100, "dmovb") and raw_80100 == 0x1A06
        and has(m_init, 0x80102, "#0x92, r0") and has(m_init, 0x80104, "#0x406, r12") and has(m_init, 0x80108, "stb")
        and has(m_init, 0x8010A, "#0x64, r0") and has(m_init, 0x8010C, "#0x606, r12") and has(m_init, 0x80110, "stb")
        and has(m_a9, 0xA9A3C, "#0x400, r5") and has(m_a9, 0xA9A40, "cmp") and has(m_a9, 0xA9A42, "beq")
        and has(m_a9, 0xA9A46, "bandl") and has(m_a9, 0xA9A4A, "borl")
        and has(m_56c, 0xAD584, "dmovb") and raw_ad584 == 0x0A06 and has(m_56c, 0xAD588, "lsl2") and has(m_56c, 0xAD58C, "lsr2")
        and MANUAL_PDR6 == 0x06 and MANUAL_DDR6 == 0x406 and MANUAL_PDRB == 0x0B
    )
    rep.check(
        "静态 S3（`[0x06]` 是 `PDR6` GPIO 口数据寄存器而非普通变量，`0x406`=`DDR6`、`0x606`=`PFR6`）："
        "启动序列 `0x80100` 用 `dmovb` 存储指令（原始字 `0x1A06`，`r13=2`）写 `PDR6=0x02`，紧接 `stb` 写 `0x406`（`DDR6`）"
        "为 `0x92`、`0x606`（`PFR6`）为 `0x64`；`0xA9A3C` 对 `0x400+6=0x406`（`DDR6`）按 `r4==0` 置 bit1（输出）/ `r4!=0` "
        "清 bit1（输入）做方向切换；`0xAD56C` 用 `dmovb` 装载指令（`0x0A06` 读入 `r13`）读 `PDR6` 并经 `lsl2 #0xc` / "
        "`lsr2 #0xf`（移位量 28/31）提取 bit3（`P63`）",
        s3_ok, {"raw_80100": hex(raw_80100), "raw_ad584": hex(raw_ad584)})

    # ---------------- S4: QEMU low 4K RAM mapping & bridge substitute sources ----------------
    m_mi = re.search(r"#define\s+FR_MMIO_BASE\s+(0x[0-9a-fA-F]+)", src_c)
    m_ms = re.search(r"#define\s+FR_MMIO_SIZE\s+(0x[0-9a-fA-F]+)", src_c)
    mmio_base = int(m_mi.group(1), 16) if m_mi else -1
    mmio_size = int(m_ms.group(1), 16) if m_ms else -1
    # collect literal hex bases passed as address argument to memory_region_add_subregion* in d300_a_init
    i0 = src_c.index("static void d300_a_init(")
    i1 = src_c.index("\nstatic void ", i0 + 10)
    init_body = src_c[i0:i1]
    sub_bases = []
    for msub in re.finditer(r"memory_region_add_subregion(?:_overlap)?\s*\(\s*get_system_memory\(\)\s*,\s*([^,]+),", init_body):
        expr = msub.group(1).strip()
        try:
            sub_bases.append((expr, int(expr, 0)))
        except ValueError:
            sub_bases.append((expr, None))
    numeric_bases = [v for _, v in sub_bases if v is not None]
    # any subregion base <= 0x40 that could cover 0x06 or 0x40..0x43? known small bases in init_body
    small_bases = sorted(v for v in numeric_bases if v < 0x100)
    s4_ok = (
        mmio_base == 0x0 and mmio_size == 0x1000
        and 'd300_map_ram(machine, "d300-a.mmio", FR_MMIO_BASE, FR_MMIO_SIZE)' in src_c
        and all(b > 0x43 or b == 0x0 for b in small_bases)
        and 0x06 not in numeric_bases and 0x40 not in numeric_bases and 0x41 not in numeric_bases and 0x43 not in numeric_bases
        and "uart3->tx_vec = (vs && vs[0]) ? (uint8_t)strtoul(vs, NULL, 0) : 0x13u;" in src_c
        and 'D300_A_UART3="1", D300_A_UART3_IRQ="1", D300_A_UART3_TX_IRQ="1"' in bridge_py
        and 'D300_A_TICK2="1", D300_TIMER2_VEC="0x13", D300_TIMER2_LVL="0x10"' in bridge_py
        and 'D300_TIMER2_MS="2400", D300_TIMER2_MAX="6"' in bridge_py
        and bridge_py.index('D300_A_UART3="1", D300_A_UART3_IRQ="1", D300_A_UART3_TX_IRQ="1"')
        < bridge_py.index("env_a.update(self.watch_a)")
    )
    rep.check(
        "静态 S4（QEMU 低 4K `d300-a.mmio` 整块 RAM 遮蔽 GPIO/外部中断寄存器，桥接默认向 `vec 0x13` 注入两个合成替身源）："
        "`d300-a.mmio` 覆盖 `0x0..0xFFF`，`d300_a_init` 字面量子区域基址均不覆盖 `0x06` 或 `0x40..0x43`；"
        "`nikon_d300.c` 把 UART3 TX 替身向量默认设为 `0x13u`，桥接源码硬编码开 `D300_A_UART3_TX_IRQ=\"1\"` 与 "
        "`D300_A_TICK2=1, TIMER2_VEC=0x13, MAX=6`，之后才 `env_a.update(self.watch_a)`（允许探针反事实覆盖）",
        s4_ok, {"mmio_base": hex(mmio_base), "mmio_size": hex(mmio_size),
                "small_literal_bases": [hex(x) for x in small_bases], "non_literal_bases": [e for e, v in sub_bases if v is None]})

    # ---------------- S5: INT2 (0x8E780) canonical setup and tick hook 0xA9656 -> sta_tsk(6,0) ----------------
    m_i2 = dis_map(0x8E780, 0x8E7C0)
    m_i2cb = dis_map(0x8E87E, 0x8E8A0)
    m_tk = dis_map(0x805FC, 0x80604)
    m_tk6 = dis_map(0xA9718, 0xA972E)
    v2b_slot = 0xFFC00 + (255 - 0x2B) * 4
    v2b_tgt = int.from_bytes(DATA[v2b_slot - BASE:v2b_slot - BASE + 4], "big")
    s5_ok = (
        has(m_i2, 0x8E782, "#0x41, r5") and has(m_i2, 0x8E786, "bandl") and has(m_i2, 0x8E786, "#0xb")
        and has(m_i2, 0x8E79C, "#0x43, r0") and has(m_i2, 0x8E7A0, "borh") and has(m_i2, 0x8E7A0, "#0x3")
        and has(m_i2, 0x8E7AA, "#0x40, r0") and has(m_i2, 0x8E7AE, "bandl") and has(m_i2, 0x8E7AE, "#0xb")
        and has(m_i2, 0x8E7B0, "#0x8e87e, r0") and has(m_i2, 0x8E7B4, "#0x3f024, r12") and has(m_i2, 0x8E7B8, "st")
        and has(m_i2, 0x8E7BA, "borl") and has(m_i2, 0x8E7BA, "#0x4")
        and has(m_i2cb, 0x8E88C, "#0x6, r0") and has(m_i2cb, 0x8E890, "btstl") and has(m_i2cb, 0x8E890, "#0x4")
        and has(m_i2cb, 0x8E888, "#0x590, r4")
        and v2b_tgt == 0x80588 and has(m_tk, 0x805FC, "#0xa9656, r12") and has(m_tk, 0x80600, "call")
        and has(m_tk6, 0xA971A, "#0x6, r0") and has(m_tk6, 0xA971E, "btstl") and has(m_tk6, 0xA971E, "#0x2")
        and has(m_tk6, 0xA9720, "beq") and has(m_tk6, 0xA9722, "#0x6, r4") and has(m_tk6, 0xA9724, "#0x0, r5")
        and has(m_tk6, 0xA9726, "#0xe9, r12") and has(m_tk6, 0xA972A, "int") and has(m_tk6, 0xA972A, "#0x40")
    )
    rep.check(
        "静态 S5（`INT2`/`vec 0x12` 教科书式手册配置序列与 `vec 0x2B` 周期钩子的 `PDR6.bit1`/`sta_tsk(6,0)` 门）："
        "`0x8E780` 严格按「清 `ENIR0` bit2 → 置 `ELVR0` `0x43` bits[5:4]=`11`（`LB2:LA2` 下降沿）→ W0 清 `EIRR0` bit2 → "
        "装回调 `0x8E87E` 入槽 `0x3F024` → 置 `ENIR0` bit2」配置 `INT2`，其回调 `0x8E87E` 读 `PDR6` bit2（`P62`）与 `0x590` "
        "串口；`vec 0x2B` ISR `0x80588` 在 `0x805FC` 周期调用 `0xA9656`，后者在 `0xA971E` 测 `PDR6` bit1（`P61`），"
        "`beq`（`0xA9720`）跳到 `0xA972E` 时跳过 `0xA9722`–`0xA972A` 的 `sta_tsk(6,0)`",
        s5_ok, {"v2b_tgt": hex(v2b_tgt), "int2_slot": hex(0x3F024)})

    # ---------------- G1: pure function truth tables ----------------
    # 1) ad58e_fsm exhaustive cross product vs independently coded expected logic
    ad_cases = 0
    ad_bad = []
    for r4 in (0, 1, 2, 3, 4, 0xFF):
        for r5 in (0, 1, 2):
            for r6 in (0, 0xACBDA, 0xAD212):
                for m41, m43, slot in ((0x00, 0x00, 0x1111), (0x08, 0xFF, 0xACBDA), (0xFA, 0x3F, 0x2222)):
                    got = ad58e_fsm(r4, r5, r6, m41, m43, slot)
                    # independent expected
                    if r4 in (1, 3):
                        e_slot = r6 if r6 else slot
                        e_en = m41 | 0x08
                    elif r4 == 2:
                        e_slot = 0
                        e_en = m41 & 0xF7
                    else:
                        e_slot, e_en = slot, m41
                    if r4 == 1:
                        e_el = (m43 & 0x3F) | (0xC0 if r5 == 1 else 0x80)
                    else:
                        e_el = m43
                    ad_cases += 1
                    if got != (e_en, e_el, e_slot):
                        ad_bad.append((r4, r5, hex(r6), got))
    # explicit key boundary examples
    ad_boundary = (
        ad58e_fsm(1, 1, 0xACBDA, 0, 0x3F, 0x9999) == (0x08, 0xFF, 0xACBDA)
        and ad58e_fsm(1, 0, 0, 0x08, 0xC0, 0x7777) == (0x08, 0x80, 0x7777)
        and ad58e_fsm(2, 1, 0xACBDA, 0x0A, 0xFF, 0xACBDA) == (0x02, 0xFF, 0)
        and ad58e_fsm(3, 1, 0xAD212, 0, 0xFF, 0xACBDA) == (0x08, 0xFF, 0xAD212)
        and ad58e_fsm(3, 0, 0, 0x08, 0x80, 0xACBDA) == (0x08, 0x80, 0xACBDA)
        and ad58e_fsm(0, 1, 0xAD212, 0x02, 0x11, 0x1234) == (0x02, 0x11, 0x1234)
    )

    # 2) PDR read rule + DDR6 toggle + P63 shift extraction exhaustive
    pdr_ok = True
    # P63 input bit3: with DDR6=0x92 or 0x90 bit3 is always input -> returns ext_pins bit3, independent of pdr_latch
    for ext in range(256):
        for latch in (0x00, 0xFF):
            if pdr_read_bit(3, latch, 0x92, 0x64, ext) != ((ext >> 3) & 1):
                pdr_ok = False
            if p63_from_lsl_lsr(ext) != ((ext >> 3) & 1):
                pdr_ok = False
    # P61 bit1: output mode (DDR6=0x92) reads latch ignoring ext pin; input mode (DDR6=0x90) reads ext pin ignoring latch
    if not (pdr_read_bit(1, 0x02, 0x92, 0x64, 0x00) == 1
            and pdr_read_bit(1, 0x00, 0x92, 0x64, 0x02) == 0
            and pdr_read_bit(1, 0x00, 0x90, 0x64, 0x02) == 1
            and pdr_read_bit(1, 0xFF, 0x90, 0x64, 0x00) == 0
            and a9a3c_ddr6(1, 0x92) == 0x90 and a9a3c_ddr6(0, 0x90) == 0x92
            and a9a3c_ddr6(1, 0x90) == 0x90 and a9a3c_ddr6(0, 0x92) == 0x92):
        pdr_ok = False

    # 3) ELVR decode + pair positions on 0x43 and EIRR W0 clear semantics
    elvr_ok = (
        elvr_decode(0, 0) == "low_level" and elvr_decode(0, 1) == "high_level"
        and elvr_decode(1, 0) == "rising_edge" and elvr_decode(1, 1) == "falling_edge"
        and elvr_pair_from_byte(0xC0, 3) == (1, 1) and elvr_decode(*elvr_pair_from_byte(0x80, 3)) == "rising_edge"
        and elvr_decode(*elvr_pair_from_byte(0xFF, 2)) == "falling_edge"
        and elvr_decode(*elvr_pair_from_byte(0x30, 2)) == "falling_edge"
        and eirr_after_write(0xFF, 0xFF) == 0xFF and eirr_after_write(0xFF, 0xF7) == 0xF7
        and eirr_after_write(0x08, 0x00) == 0x00 and eirr_after_write(0x08, 0xFF) == 0x08
    )
    rep.check(
        "纯函数 G1（`ad58e_fsm`、`pdr_read_bit`/`a9a3c_ddr6`/`p63` 移位提取、`ELVR`/`EIRR` 契约真值表）："
        "`0xAD58E` 纯函数在 162 组交叉输入上与独立期望零失配，含 `r4=1,r6=0` 保留旧槽、`r4=2` 无视 `r6` 清槽、"
        "`r4=3` 不改 `ELVR`、`r4=0/4` 无操作；PDR 规则在 `DDR=0` 输入时 256 种外部引脚值全随引脚走而不随 PDR 锁存、"
        "`DDR=1` 输出时随锁存走，`lsl2/lsr2` 提取 bit3 全 256 字节穷举通过；`EIRR` 写 1 无效、写 0 清除",
        ad_bad == [] and ad_cases == 162 and ad_boundary and pdr_ok and elvr_ok,
        {"ad_cases": ad_cases, "ad_bad": ad_bad[:5], "ad_boundary": ad_boundary, "pdr_ok": pdr_ok, "elvr_ok": elvr_ok})

    # ---------------- dynamic runs (6 x 40 s) ----------------
    specs = [
        {"label": "int_slots", "a_pcs": (0x80A54, 0x809F0, 0x80A22),
         "stw": (0x3F01C, 0x28), "dump": (0xA9656, 5000000000, 0x440, 0x10)},
        {"label": "eirr_enir", "a_pcs": (0xAD58E, 0x80A54, 0xAD212), "stw": (0x40, 4)},
        {"label": "pdr6_gate", "a_pcs": (0xA971A, 0xA9722, 0xAD222), "stw": (0x6, 1)},
        {"label": "base_13", "a_pcs": (0x80A54, 0xAD64E, 0x81624)},
        {"label": "cf_no_u3_tx_sub", "a_pcs": (0x80A54, 0xAD212, 0xAD64E), "extra_wa": {"D300_A_UART3_TX_IRQ": "0"}},
        {"label": "cf_default", "a_pcs": (0x81624, 0x89A26, 0x80A54), "latch": False, "late_pairs": 0},
    ]
    runs = {}
    with ThreadPoolExecutor(max_workers=3) as ex:
        for res in ex.map(run_one, specs):
            runs[res["label"]] = res
            print(f"[RUN DONE] {res['label']} phase={res['phase']} b_count={res['b_count']}", flush=True)

    # D1: run validity + INT slot census & ICR levels (from int_slots run, also check all runs phase/b_count)
    isr = runs["int_slots"]
    all_valid = all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) > 100 for r in runs.values())
    words_base = 0x3F01C
    final_words = trace_region_words(isr["stw_all"], words_base, 0x28 // 4)
    word_map = {words_base + 4 * i: final_words[i] for i in range(len(final_words))}
    zero_slots = [0x3F01C, 0x3F024, 0x3F02C, 0x3F030, 0x3F034, 0x3F038]
    s_3f028_vals = isr["stw_summary"].get("0x3f028", {}).get("new_vals", [])
    s_3f028_pcs = isr["stw_summary"].get("0x3f028", {}).get("pcs", [])
    s_3f020_vals = isr["stw_summary"].get("0x3f020", {}).get("new_vals", [])
    icr_d = isr["mem_dump"]
    icr_vals = {hex(k): hex(icr_d.get(k, -1)) for k in range(0x440, 0x448)}
    icr_ok = all(icr_d.get(0x440 + k) == 0x1A for k in range(4)) and icr_d.get(0x444) == 0x1F and icr_d.get(0x447) == 0x1F
    d1_ok = (
        all_valid
        and all(word_map.get(a) == 0 for a in zero_slots)
        and word_map.get(0x3F020) == 0 and "0xa9560" in s_3f020_vals
        and "0x0" in s_3f028_vals and ("0xacbda" in s_3f028_vals or "0xad212" in s_3f028_vals)
        and "0xad5a4" in s_3f028_pcs and "0xad5da" in s_3f028_pcs
        and icr_ok
        and isr["a_counts"]["0x809f0"] == 0 and isr["a_counts"]["0x80a22"] == 0
        and isr["a_counts"]["0x80a54"] > 100
    )
    rep.check(
        "动态 D1（6 组底座全部有效；`INT0..INT7` 槽占用与 ICR 优先级配置对照——配置使能但事件源缺失）："
        "除 `INT3` 槽 `0x3F028`（非零写者含 `0xAD5A4`/`0xAD5DA`，值含 `0xACBDA`/`0xAD212`）与 `INT1` 槽 `0x3F020`"
        "（早期装 `0xA9560` 后清 0）外，`INT0/2/4/5/6/7` 槽末值全为 `0`；`vec 0x11`/`0x12` ISR 包装器 0 命中。"
        "而固件在 ICR `0x440..0x443` 为 `INT0..INT3` 配置了优先级 `0x1A`（使能，非 `0x1F` 禁用；`INT4/INT7` 为 `0x1F`）",
        d1_ok, {"b_counts": {k: r["b_count"] for k, r in runs.items()},
                "word_map": {hex(k): hex(v) for k, v in word_map.items()}, "icr_440_447": icr_vals,
                "0x3f028_vals": s_3f028_vals, "0x3f020_vals": s_3f020_vals,
                "isr_counts": isr["a_counts"]})

    # D2: EIRR0/ENIR0/ELVR0 stw behavior in QEMU RAM model (from eirr_enir run)
    ee = runs["eirr_enir"]
    ev40 = stw_byte_trace(ee["stw_all"], 0x40)
    ev41 = stw_byte_trace(ee["stw_all"], 0x41)
    ev43 = stw_byte_trace(ee["stw_all"], 0x43)
    # filter exact byte-touching events for last write PCs on byte 0x41 and 0x43
    raw_ev = ee["stw_all"]
    last41_ev = None
    last43_ev = None
    for e in sorted(raw_ev, key=lambda x: x["steps"]):
        for off in range(e["size"]):
            if e["addr"] + off == 0x41:
                last41_ev = e
            if e["addr"] + off == 0x43:
                last43_ev = e
    new41_all = sorted({e["new"] for e in raw_ev if e["addr"] == 0x41 and e["size"] == 1})
    last41_pc = hex(last41_ev["pc"]) if last41_ev else None
    last43_pc = hex(last43_ev["pc"]) if last43_ev else None
    last41_new = last41_ev["new"] if last41_ev else -1
    last43_new = last43_ev["new"] if last43_ev else -1
    ad58e_r4_counts = Counter()
    # use recorded r4 sets and counts via detail below: compute exact per-r4 counts from a dedicated field? we have r4_sets only;
    # compute from stored per-PC? Let's recompute r4 histogram from a_counts + r4_sets plus store full r4 histogram in run output:
    d2_ok = (
        len(ev40) > 100 and ev40[-1][3] == 0 and all(b[3] == 0 for b in ev40)
        and "0x80a66" in {hex(x[1]) for x in ev40}
        and last43_pc == "0xad5b4" and (last43_new & 0xC0) == 0xC0
        and last41_pc in ("0xad5aa", "0xad5cc", "0xad5d4", "0xad5e6")
        and ((last41_new & 0x08) == 0x08) == (last41_pc in ("0xad5cc", "0xad5e6"))
        and all((v & ~0x0A) == 0 for v in new41_all)
        and ee["fr_stw_lines"] < 500000
        and ee["a_counts"]["0xad58e"] > 100 and ee["a_ratios"]["0xad58e"] < 0.85
        and ee["a_ratios"]["0x80a54"] < 0.85
    )
    rep.check(
        "动态 D2（`stw` 实证 `EIRR0`/`ENIR0`/`ELVR0` 在 QEMU 中退化为纯 RAM 影子且无硬件置位）："
        "`0x40`（`EIRR0`）被 CPU 写了数百次（含 `INT3` ISR 的 `0x80A66` 写 0 清位）但所有写值**全为 `0x0`**、末值 `0x0`——"
        "中断控制器从未像真机 `EIRR0` 那样在引脚事件发生时把请求位锁存成 `1`；`0x43`（`ELVR0`）末次写为 `0xAD5B4` "
        "且 `LB3:LA3` 位段保持 `11`（下降沿）；`0x41`（`ENIR0`）末次写 PC 落在 `0xAD58E` 内且所写 bit3 与该指令"
        "（清 `bandl` 或置 `borl`）语义一致",
        d2_ok, {"ev40_n": len(ev40), "ev40_vals": sorted({b[3] for b in ev40}),
                "ev40_pcs": sorted({hex(x[1]) for x in ev40}), "last41_pc": last41_pc,
                "last41_new": hex(last41_new), "last43_pc": last43_pc, "last43_new": hex(last43_new),
                "ad58e_r4_sets": ee["r4_sets"].get("0xad58e"), "ratios": ee["a_ratios"]})

    # D3: PDR6 byte writes via overlap stw + D4: tick hook P61 gate vs TX feeder P63
    pg = runs["pdr6_gate"]
    ev06 = stw_byte_trace(pg["stw_all"], 0x06)
    ev06_ratio = [(round(s / pg["amax"], 6), hex(pc), old, new) for s, pc, old, new in ev06]
    last06_new = ev06[-1][3] if ev06 else -1
    bit3_set_writes = sum(1 for _, _, _, new in ev06 if new & 0x08)
    # after first clear of bit1, any write setting bit1 back to 1?
    first_clr_idx = next((i for i, e in enumerate(ev06) if not (e[3] & 0x02)), None)
    bit1_re_set_after_clr = 0
    if first_clr_idx is not None:
        bit1_re_set_after_clr = sum(1 for e in ev06[first_clr_idx + 1:] if e[3] & 0x02)
    max06_ratio = round(ev06[-1][0] / pg["amax"], 6) if ev06 else 1.0
    d3_ok = (
        len(ev06) >= 2 and last06_new == 0 and max06_ratio < 0.05
        and bit3_set_writes == 0 and bit1_re_set_after_clr == 0
        and pg["fr_stw_lines"] < 500000
        and ev06[0][3] == 0x02
    )
    rep.check(
        "动态 D3（`PDR6`（字节 `0x06`）写端 `stw` 铁证：`P63` 输入脚从未被硬件置位，`P61` 清零后从未恢复）："
        "按 `stw` 真实 `addr`/`size` 大端重叠折算到字节 `0x06`，全窗口写入从启动 `0x02` 开始，最后一次写在步比 "
        "<0.05（实测 0.0092 附近）把字节写成 `0x00`，此后再无写者触碰；byte `0x06` 的 bit3 被写 1 次数为 0、"
        "bit1 首次清零后被重新写 1 次数为 0，且 `stw` 未触发 50 万条上限截断",
        d3_ok, {"ev06_n": len(ev06), "ev06": ev06_ratio, "max06_ratio": max06_ratio,
                "bit3_set_writes": bit3_set_writes, "bit1_re_set_after_clr": bit1_re_set_after_clr,
                "fr_stw_lines": pg["fr_stw_lines"]})

    d4_ok = (
        pg["a_counts"]["0xa971a"] >= 1000 and pg["a_ratios"]["0xa971a"] > 0.99
        and pg["a_counts"]["0xa9722"] == 0
        and pg["a_counts"]["0xad222"] >= 50 and pg["r4_sets"].get("0xad222") == [0]
        and pg["a_ratios"]["0xad222"] < 0.85
    )
    rep.check(
        "动态 D4（同运行对照：活到窗口末端的周期 `sta_tsk(6,0)` 门与早停的 TX 喂字节门）："
        "`vec 0x2B` Tick 调用的 `0xA9656` 内 `0xA971A`（测 `PDR6` bit1）命中 ≥1000 次、最晚步比 >0.99，"
        "但因每次读到 `P61=0` 走 `beq` 跳走，`0xA9722`（`sta_tsk(6,0)` 首指令）命中严格为 **0**；"
        "同运行 `0xAD222`（`0xAD212` TX 喂字节调 `0xAD56C` 返回后判 `r4`）≥50 次且 `r4` 集合严格为 `{0}`"
        "（`P63=0` 才发字节），并早在步比 <0.85 处停摆",
        d4_ok, {"a_counts": pg["a_counts"], "a_ratios": pg["a_ratios"], "r4_sets": pg["r4_sets"]})

    # D5: default base_13 substitute IRQ accounting & wire conservation
    b13 = runs["base_13"]
    v13_base = b13["irq_accepts"].get("0x13", 0)
    d5_ok = (
        v13_base == b13["a_counts"]["0x80a54"] and v13_base > 150
        and all(b13["irq_accepts"].get(f"0x{v:x}", 0) == 0 for v in (0x10, 0x11, 0x12, 0x14, 0x15, 0x16, 0x17))
        and b13["raise_tx_irq"] > 200
        and 1 <= b13["tick_0x13_fires"] <= 6
        and b13["a_u3_tx"] == b13["b_ctr_rx"] and b13["a_u3_tx"] > 100
        and b13["a_ratios"]["0x80a54"] < 0.8
        and b13["a_counts"]["0x81624"] >= 1
    )
    rep.check(
        "动态 D5（默认底座 `vec 0x13` 受理 1:1 无丢中断、全部来自替身源、线上字节守恒但提前停摆）："
        "`vec 0x13` 受理数严格等于 `0x80A54` 包装器进入数（>150），其余外部中断 `vec 0x10/11/12/14/15/16/17` "
        "受理**全为 0**；日志中 UART3 TX 定时器替身 `raise TX IRQ` 超 200 次、`FR-A-TICK: vec=0x13`（TICK2 替身）"
        "触发 1–6 次；A UART3 TDR 发送字节数与 B CTR5C 排干字节数严格 1:1（>100），但 `0x80A54` 最晚步比 <0.8",
        d5_ok, {"v13_base": v13_base, "irq_10_17": {hex(v): b13["irq_accepts"].get(f"0x{v:x}", 0) for v in range(0x10, 0x18)},
                "raise_tx_irq": b13["raise_tx_irq"], "tick_0x13_fires": b13["tick_0x13_fires"],
                "a_u3_tx": b13["a_u3_tx"], "b_ctr_rx": b13["b_ctr_rx"], "ratios": b13["a_ratios"], "b_count": b13["b_count"]})

    # D6 & D7: counterfactual D300_A_UART3_TX_IRQ=0
    cf = runs["cf_no_u3_tx_sub"]
    v13_cf = cf["irq_accepts"].get("0x13", 0)
    d6_ok = (
        cf["phase"] == "spi" and cf["error"] is None and (cf["b_count"] or 0) > 100
        and cf["raise_tx_irq"] == 0
        and v13_cf == cf["a_counts"]["0x80a54"] and 1 <= v13_cf <= 8
        and v13_cf < 0.1 * v13_base
        and cf["a_counts"]["0xad212"] == 0
        and cf["a_u3_tx"] <= 20 and cf["a_u3_tx"] == cf["b_ctr_rx"]
    )
    rep.check(
        "动态 D6（反事实关闭 `D300_A_UART3_TX_IRQ`：切断 UART3 TX 定时器替身后，`vec 0x13` 只剩 TICK2 定时器的 6 发脉冲）："
        "该反事实组 `raise TX IRQ` 日志严格为 **0**；`vec 0x13` 受理数（1..8 之间，等于 TICK2 替身发出的脉冲）"
        "严格等于 `0x80A54` 进入数且不足默认底座的 1/10；回调喂帧函数 `0xAD212` 命中**严格为 0**，"
        "A UART3 TDR 发送 ≤20 字节且与 B CTR5C 排干数相等",
        d6_ok, {"raise_tx_irq_cf": cf["raise_tx_irq"], "v13_cf": v13_cf, "v13_base": v13_base,
                "tick_0x13_cf": cf["tick_0x13_fires"], "a_counts": cf["a_counts"],
                "a_u3_tx_cf": cf["a_u3_tx"], "b_ctr_rx_cf": cf["b_ctr_rx"], "b_count_cf": cf["b_count"]})

    d7_ok = (
        (b13["b_count"] or 0) > 350
        and (cf["b_count"] or 0) < 0.5 * b13["b_count"]
        and cf["b_count"] < b13["b_count"]
    )
    rep.check(
        "动态 D7（反事实的跨机级联后果：失去 `INT3` 替身脉冲后 B 侧 IPC 循环吞吐大幅回退——只比计数不比跨运行步位置）："
        "默认底座 40 s 的 B 侧执行计数 `b_count` >350，而关闭 `D300_A_UART3_TX_IRQ` 后 B 侧 `b_count` "
        "降到不足前者的 50%（A 侧 UART3 字节链一停，B 的 CTR5C 接收与协议阶段同步降级）",
        d7_ok, {"b_count_base": b13["b_count"], "b_count_cf": cf["b_count"],
                "ratio": round((cf["b_count"] or 0) / max(1, b13["b_count"]), 4)})

    # D8: no LATCH and no late external UART1 bytes counterfactual
    cd = runs["cf_default"]
    d8_ok = (
        cd["phase"] == "spi" and cd["error"] is None and (cd["b_count"] or 0) > 100
        and cd["a_counts"]["0x81624"] == 0 and cd["a_counts"]["0x89a26"] == 0
    )
    rep.check(
        "动态 D8（自然边界反事实：不开 `FRT_BE_LATCH` 也不发外部晚期 UART1 字节时，P1 推进不发生）："
        "`cf_default` 组正常进入 `spi` 阶段且 `error=None`，但 `0x81624`（Task 1 过 `wai_flg`）与 `0x89A26`"
        "（cmd `0x1F` 正常 `sta_tsk(2,0)` 通道）命中全为 **0**——本轮结论不冒称自然打通",
        d8_ok, {"cf_default": {"b_count": cd["b_count"], "phase": cd["phase"], "a_counts": cd["a_counts"]}})

    # Prune bulky raw stw lists before JSON write, keep compact per-run summaries
    clean_runs = []
    for r in runs.values():
        cr = {k: v for k, v in r.items() if k not in ("stw_all", "mem_dump")}
        clean_runs.append(cr)

    passed = sum(1 for c in rep.checks if c["ok"])
    total = len(rep.checks)
    artifact = {
        "round": "R250", "probe": Path(__file__).name,
        "pass": passed, "total": total,
        "checks": rep.checks, "runs": clean_runs,
        "boundaries": "Diagnostic base D300_A_FRT_BE_LATCH=1 + external UART1 late bytes; cf counterfactuals explicitly labeled; no C/H edits; P1 OPEN",
    }
    jpath = OUT_DIR / "r250_pdr6_gpio_and_int3_external_irq_model_gap.json"
    jpath.write_text(json.dumps(artifact, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nRESULT: {passed}/{total} PASS -> {jpath}", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
