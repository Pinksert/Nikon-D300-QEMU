#!/usr/bin/env python3
"""Round 243: P1 closes Task 2 normal sta_tsk(2,0) gates and SPI Task 8 quiescence root cause.

Pure read-only verification (no C model edit this round; reuses R239's already-built default-off
D300_A_FRT_BE_LATCH model plus bridge built-in external UART1 socket parameter a_uart1_late_pairs).
Internal flags, slots and task starts are all executed by guest firmware itself; only reglog-on-pc
and stw write-watch are used for observation.

Key verified facts:
1. Besides the special [0x3F0EA].bit3 branch at 0x819D2, A3000111.bin has exactly three other
   sys_sta_tsk(2,0) sites (all 4 sites total have r4=2, r5=0):
   - 0x880FA inside 0x880CA: called from 0x9EBE0 (three indirect call sites 0x9EC04/0x9EC20/0x9EC50)
     gated on [0x3F9A3] bits (and [0x3F5D5] on path 3). 0x9EBE0 is slot 8 ([0x3F17C]) of C01
     sub-handler table [0x3F15C], selected by ROM 12-byte descriptor 0xE6908 + 12*[0x41A5E] when
     SPI command byte [0x41A5E] == 0x0E (low byte of word0 = 8).
   - 0x89A5C inside 0x89A26: slot 9 ([0x3F180]) of same table, selected by cmd [0x41A5E] == 0x1F
     (word0 low byte = 9). Fires sta_tsk(2,0) only when [0x3F5D3].bit0 == 0 and receive buffer
     bytes [0x41952+2] == 'S' (0x53) and [0x41952+3] == 'S' (0x53); sets [0x3F5D3].bit0 and
     clears [0x3FE6A].bit5 (bandh #0xD -> mask 0xDF).
   - 0x89BD4 inside UART0 RX consumer 0x89B60: when byte counter [0x3F5CE] hits 0, checks
     [buf] == 'S' and [buf+1] == 'S' -> sta_tsk(2,0). 0x89B60 is installed into UART0 slot
     [0x3F048] by re-arm function 0x899A0 (also sets [0x3F5CE]=2, [0x3F5CD]=1, buffer ptr).
     Sole caller of 0x899A0 is 0x89E2E inside 0x89DC8, requiring [0x3F5CC] != 0, [0x3FE6A].bit3
     (mask 0x08) set and [0x3F5CC] == 'G' (0x47) — i.e. UART0 currently sits locked in 0x88A96
     and only a 'G' byte on [0x3F5CC] under bit3=1 switches it to the "SS" parser.
2. Under advanced base (D300_A_FRT_BE_LATCH=1 + external late UART1 pairs), B firmware drives SPI:
   UART3 RX ISR callback 0xAD28E processes hundreds of bytes and command dispatcher 0xAD126 runs,
   but indirect call 0xAD13E only ever dispatches four handlers: 0x82572 (sub 1 <- cmd 0x01),
   0x825DC (sub 2 <- cmd 0x07), 0x825FC (sub 3 <- cmd 0x05), 0x8261C (sub 4 <- cmd 0x09).
   Sub-handlers 7 (0x880AC), 8 (0x9EBE0), 9 (0x89A26) and 0x880CA never run in 40 s.
3. Root cause of SPI quiescence on A side: A's SPI TX byte [0x4184E] is filled solely at 0xACE44
   and sent by Task 8 TX loop at 0xACE7E before slp_tsk() at 0xACE80. Whole-image wup_tsk(8)
   (r12=0xD9, r4=8) census has exactly 3 sites: 0xAD39A (active), 0xAD402 (0 hits) and 0xAD4C2
   (0 hits). Once the only active source 0xAD39A stops firing, Task 8 drains pending wake credits
   (0xACE86 returns continue briefly) and then sleeps forever in slp_tsk; A subsequently emits
   only idle 0x00 fill from RX-path feeder 0xAD212 (plus occasional 0xFF).
   On B side, its IPC task 0x12DFAE loop calls 0x12E162 which sets st [0x9F58DA86]=1 and executes
   sys_twai_flg (r12=0xFFFFFF56, r5=3, r6=0x74, r7=2, timeout r13=0x64). Missing clean 0x10 return
   (need (flag3 & 0x74) == 0x10, so error bits 0x20/0x40 or timeout 0x64 fail) yields r4=0 at
   0x12DFC2, invoking 0x12E48E(0) -> st=0x14 recovery pulse sequence (0x12E53E) in a loop.
4. Counterfactual without LATCH and without late UART1 bytes: 0x081624, 0x89A26 and 0x89A5C all 0.

P1 remains OPEN: FRT latch is a virtual-clock diagnostic model and UART1 late bytes are external
socket stimuli; natural B SPI progression to cmd 0x0E/0x1F and UART0 'G'/'SS' are unproven.
"""
import json
import re
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "emu"))
sys.path.insert(0, str(REPO / "qemu-fr" / "tools"))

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
B_BASE = 0x40000
DATA = (REPO / "data" / "A3000111.bin").read_bytes()
B_DATA = (REPO / "data" / "B3000111.bin").read_bytes()
CTR5C_C = (REPO / "qemu-fr" / "hw" / "fr" / "d300_ctr5c.c").read_text(encoding="utf-8")

OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r243_task2_normal_start_gates_spi_t8_quiescence"
OUT_JSON = OUT_DIR / "r243_task2_normal_start_gates_spi_t8_quiescence.json"


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(DATA, lo, hi, BASE)]


def _b_disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(B_DATA, lo, hi, B_BASE)]


def _has(lines, pc, needle):
    pref = f"{pc:08x}"
    return any(l.startswith(pref) and needle in l for l in lines)


def _rom_w(addr):
    off = addr - BASE
    return int.from_bytes(DATA[off:off + 4], "big")


def desc_sub_index(cmd):
    """Sub-handler index at byte [0xE6908 + 12*cmd + 3] read by 0xAD126."""
    return _rom_w(0xE6908 + 12 * cmd) & 0xFF


def c01_9ebe0_calls_880ca(b_3f9a3, b_3f5d5):
    """Pure model of 0x9EBE0..0x9EC5A calls to 0x880CA.

    Masks from insns-impl.c: btstl #4 -> 0x04, btsth #4 -> 0x40, btstl #2 -> 0x02,
    btsth #8 -> 0x80, btsth #1 -> 0x10.
    """
    b = b_3f9a3
    if (b & 0x04) == 0 and (b & 0x40) != 0 and (b & 0x02) == 0:
        return True  # 0x9EC04 call 0x880CA then bra 0x9EC5A
    if (b & 0x80) != 0:
        return True  # 0x9EC20 call 0x880CA then bra 0x9EC5A
    if (b & 0x10) != 0 and b_3f5d5 == 0 and (b & 0x04) == 0 and (b & 0x02) == 0:
        return True  # 0x9EC50 call 0x880CA
    return False


def parser_89a26_starts_task2(f5d3, byte2, byte3):
    """Pure model of 0x89A38..0x89A5C SS-at-offset-2 branch."""
    return (f5d3 & 0x01) == 0 and byte2 == 0x53 and byte3 == 0x53


def uart0_rearm_gate(f5cc, fe6a):
    """Pure model of 0x89DDA..0x89E2E branch to call 0x899A0."""
    if f5cc == 0:
        return False
    if (fe6a & 0x08) == 0:  # 0x89E20 btstl #8 -> mask 0x08 (bit3)
        return False
    return f5cc == 0x47  # 'G'


def b_twai162_clean_wake(flags_after):
    """Pure model of 0x12E1FC..0x12E404: (saved_flags & 0x74) == 0x10 -> r4=1."""
    return (flags_after & 0x74) == 0x10


class Rep:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


def _run_case(spec):
    label, a_pcs, b_pcs, stw_addr, stw_len, latch_on, late_pairs = spec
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
    ag += ["-global", "fr-cpu.reglog-max=300000"]
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}", "-global", "fr-cpu.stw-max=200000"]
    bg = []
    if b_pcs:
        for i, pc in enumerate(b_pcs):
            key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
            bg += ["-global", f"{key}=0x{pc:X}"]
        bg += ["-global", "fr-cpu.reglog-max=200000"]
    kw = (dict(a_uart1_late_pairs=late_pairs, a_uart1_late_start_s=5.0, a_uart1_late_period_s=4.0)
          if late_pairs else {})
    r = None
    for _ in range(2):
        br = SpiDuplexBridge(p154.QEMU, p154.FWA, str(r225.REPO / "data" / "B3000111.bin"),
                             runtime_b=40.0, reg_pc="0x%X" % a_pcs[0], a_globals=ag, watch_a=wa,
                             watch_b=wb, b_globals=bg, **kw)
        r = br.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    lb = (Path(r["b_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
          if r.get("b_log") and Path(r["b_log"]).is_file() else [])
    per_a = {pc: [] for pc in a_pcs}
    for line in la:
        m = p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per_a:
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            per_a[int(m.group(1), 16)].append((int(m.group(5)), {hex(k): hex(v) for k, v in kv.items()}))
    per_b = {pc: [] for pc in b_pcs}
    for line in lb:
        m = p124.REG_RE.search(line)
        if m and int(m.group(1), 16) in per_b:
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            per_b[int(m.group(1), 16)].append((int(m.group(5)), {hex(k): hex(v) for k, v in kv.items()}))
    stw = []
    if stw_addr is not None:
        stw = [e for e in p155._stw_events(la) if stw_addr <= e["addr"] < stw_addr + stw_len]
    last_by_addr = {}
    for e in sorted(stw, key=lambda e: e["steps"]):
        last_by_addr[hex(e["addr"])] = hex(e["new"])
    stw_pcs_by_addr = {}
    for e in stw:
        stw_pcs_by_addr.setdefault(hex(e["addr"]), set()).add(hex(e["pc"]))
    stw_n_by_addr = defaultdict(int)
    for e in stw:
        stw_n_by_addr[hex(e["addr"])] += 1
    tick_steps = []
    for line in la:
        m = re.search(r"受理中断 vec=0x2[bB] .*?steps=(\d+)", line)
        if m:
            tick_steps.append(int(m.group(1)))
    a_tick_max_step = max(tick_steps) if tick_steps else None
    return {
        "label": label, "runtime": 40.0, "a_tick_max_step": a_tick_max_step, "latch_on": latch_on, "late_pairs": late_pairs,
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "a_counts": {hex(pc): len(per_a[pc]) for pc in a_pcs},
        "a_steps_min": {hex(pc): (min(s for s, _ in per_a[pc]) if per_a[pc] else None) for pc in a_pcs},
        "a_steps_max": {hex(pc): (max(s for s, _ in per_a[pc]) if per_a[pc] else None) for pc in a_pcs},
        "a_r0_sets": {hex(pc): sorted({int(kv.get("0x0", "0"), 16) for _, kv in per_a[pc]}) for pc in a_pcs},
        "b_counts": {hex(pc): len(per_b[pc]) for pc in b_pcs},
        "b_r0_sets": {hex(pc): sorted({int(kv.get("0x0", "0"), 16) for _, kv in per_b[pc]}) for pc in b_pcs},
        "stw_last": last_by_addr,
        "stw_pcs": {k: sorted(v) for k, v in stw_pcs_by_addr.items()},
        "stw_n": dict(stw_n_by_addr),
    }


def main():
    rep = Rep()
    idx, order = p209._decode()
    svcs = p219._svc_call_settings(idx, order)

    # S1: all 4 sta_tsk(2,0) sites and exact per-site gate instructions
    sta2_0 = sorted(pc for pc, v in svcs if v.get(12) == 0xE9 and v.get(4) == 2 and v.get(5) == 0)
    sta2_any = sorted(pc for pc, v in svcs if v.get(12) == 0xE9 and v.get(4) == 2)
    d_ca = _disasm(0x880CA, 0x880FE)
    d_26 = _disasm(0x89A26, 0x89A74)
    d_60 = _disasm(0x89BA8, 0x89BE8)
    rep.check("静态 S1（四处 `sys_sta_tsk(2,0)` 全集与三条正常路径精确门指令）：全镜像 `r12=0xE9, r4=2` "
              "调用点恰 4 处且 `r5` 全 0（`0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`）。`0x880CA` 内在设状态位后直接 "
              "`0x880FA int #0x40`（`r4=2, r5=0`）；`0x89A26` 在 `[0x3F5D3].bit0==0` 且 `[0x41952+2]`、`[0x41952+3]` "
              "均为 `'S'`（`0x53`）时置 bit0、清 `[0x3FE6A]` bit5（`bandh #0xd` 掩码 `0xDF`）后于 `0x89A5C` 调 "
              "`sta_tsk(2,0)`；`0x89B60` 在 `[0x3F5CE]` 递减到 0 且 `[buf]`/`[buf+1]` 均为 `'S'` 时于 `0x89BD4` 调 "
              "`sta_tsk(2,0)` 并写 `[0x3FE6A]` `0x20`（`borh #2`）",
              sta2_any == [0x819D2, 0x880FA, 0x89A5C, 0x89BD4] and sta2_0 == sta2_any
              and _has(d_ca, 0x880F4, "ldi:8") and _has(d_ca, 0x880F6, "#0xe9, r12")
              and _has(d_ca, 0x880FA, "int      #0x40") and _has(d_ca, 0x880FC, "ret")
              and _has(d_26, 0x89A38, "btstl    #0x1, r4") and _has(d_26, 0x89A3A, "bne")
              and _has(d_26, 0x89A44, "bne") and _has(d_26, 0x89A4E, "bne")
              and _has(d_26, 0x89A50, "borl     #0x1, r4") and _has(d_26, 0x89A52, "bandh    #0xd, r7")
              and _has(d_26, 0x89A5C, "int      #0x40") and _has(d_26, 0x89A5E, "bra")
              and _has(d_60, 0x89BB4, "bne") and _has(d_60, 0x89BBE, "bne")
              and _has(d_60, 0x89BC4, "bandl    #0xd, r0") and _has(d_60, 0x89BD4, "int      #0x40")
              and parser_89a26_starts_task2(0, 0x53, 0x53) is True
              and parser_89a26_starts_task2(1, 0x53, 0x53) is False
              and parser_89a26_starts_task2(0, 0x53, 0x45) is False,
              {"sta2_0": [hex(x) for x in sta2_0]})

    # S2: table install, dispatcher and exact ROM descriptor mapping
    d_inst = _disasm(0xAD144, 0xAD1A0)
    d_disp = _disasm(0xAD112, 0xAD142)
    sub_map = {c: desc_sub_index(c) for c in (0x01, 0x05, 0x07, 0x09, 0x0D, 0x0E, 0x1F, 0x20)}
    rep.check("静态 S2（C01 子分派表与 ROM 命令描述符精确映射）：`0xAD144` 把 `0x9EBE0` 装入偏移 `0x20`（槽 8，"
              "`[0x3F17C]`）并把 `0x89A26` 装入偏移 `0x24`（槽 9，`[0x3F180]`）；分派器 `0xAD112` 读 `[0x41A5E]` "
              "乘 12 加基址 `0xE6908` 定位 12 字节 ROM 描述符，取其第 3 字节（`w0&0xFF`）在 `0xAD130`/`0xAD13C` "
              "索引 `[0x3F15C + 4*sub]` 并经 `0xAD13E call r0` 调用。实测 ROM 映射：cmd `0x0E`→sub `8`（`0x9EBE0`）、"
              "cmd `0x1F`→sub `9`（`0x89A26`）、cmd `0x0D`→sub `7`（`0x880AC` 而非 `0x880CA`）；B 已发过的 "
              "cmd `0x01`/`0x05`/`0x07`/`0x09` 分别对应 sub `1`/`3`/`2`/`4`",
              _has(d_inst, 0xAD186, "#0x9ebe0") and _has(d_inst, 0xAD18A, "#0x20, r13")
              and _has(d_inst, 0xAD18E, "#0x89a26") and _has(d_inst, 0xAD192, "#0x24, r13")
              and _has(d_disp, 0xAD112, "#0x41a5e") and _has(d_disp, 0xAD11A, "#0xc, r1")
              and _has(d_disp, 0xAD11E, "#0xe6908") and _has(d_disp, 0xAD128, "ldub")
              and _has(d_disp, 0xAD130, "ld") and _has(d_disp, 0xAD13E, "call     r0")
              and sub_map == {0x01: 1, 0x05: 3, 0x07: 2, 0x09: 4, 0x0D: 7, 0x0E: 8, 0x1F: 9, 0x20: 10},
              {"sub_map": {hex(k): v for k, v in sub_map.items()}})

    # S3: 0x9EBE0 -> 0x880CA gate with non-vacuous truth table
    d_e0 = _disasm(0x9EBE0, 0x9EC5E)
    t_880ca = [
        (0x40, 0, True),   # path 1 (bit6 set, bit2/1 clear)
        (0x80, 0, True),   # path 2 (bit7 set)
        (0x10, 0, True),   # path 3 (bit4 set, d5=0, bit2/1 clear)
        (0x10, 1, False),  # path 3 blocked by [0x3F5D5]!=0 (calls 0x88746 instead)
        (0x44, 0, False),  # bit2 set blocks path 1; bit7/bit4 clear
        (0x00, 0, False),  # all three paths fail
    ]
    rep.check("静态 S3（`0x9EBE0` 调 `0x880CA` 的 `[0x3F9A3]` 位门真值表非恒真）：`0x9EBE0` 三处 `0x880CA` "
              "间接 `call r12` 点精确为 `0x9EC04`/`0x9EC20`/`0x9EC50` 三处并检查 "
              "`[0x3F9A3]` 位掩码 `0x04`/`0x40`/`0x02`/`0x80`/`0x10` 与 `[0x3F5D5]==0`。纯函数 `c01_9ebe0_calls_880ca` "
              "6 组正反样例结果全部与指令门一致",
              _has(d_e0, 0x9EC00, "#0x880ca, r12") and _has(d_e0, 0x9EC04, "call     r12")
              and _has(d_e0, 0x9EC20, "call     r12") and _has(d_e0, 0x9EC50, "call     r12")
              and _has(d_e0, 0x9EBE6, "btstl    #0x4") and _has(d_e0, 0x9EBEE, "btsth    #0x4")
              and all(c01_9ebe0_calls_880ca(b, d5) is exp for b, d5, exp in t_880ca),
              {"truth_table": [[b, d5, exp, c01_9ebe0_calls_880ca(b, d5)] for b, d5, exp in t_880ca]})

    # S4: UART0 'G' re-arm chain to 0x89B60 (self-lock release function)
    d_re = _disasm(0x899A0, 0x89A26)
    d_g = _disasm(0x89DC8, 0x89E3A)
    u0_truth = [(0x47, 0x08, True), (0x47, 0x00, False), (0x57, 0x08, False), (0x00, 0x08, False)]
    rep.check("静态 S4（UART0 槽自锁解铃链 `0x899A0` 与 `'G'` 触发条件）：解铃函数入口 `0x899A0` 把 UART0 槽 "
              "`[0x3F048]` 重写为 `0x89B60`（`0x89A0A`/`0x89A12`）并设 `[0x3F5CE]=2`、`[0x3F5CD]=1`；全镜像对 "
              "`0x899A0` 的唯一 `call` 引用为 `0x89E2E`（函数 `0x89DC8` 内，`r8=0x3F5CC`、`r4=0x3FE6A`），"
              "要求 `[0x3F5CC]!=0`、`[0x3FE6A].bit3`（`0x08`）置位且 `[0x3F5CC]==0x47`（`'G'`）。纯函数 "
              "`uart0_rearm_gate` 4 组真值表（含缺 bit3、非 `'G'`、零字节反例）全部吻合",
              _has(d_re, 0x89A0A, "#0x89b60") and _has(d_re, 0x89A12, "st")
              and _has(d_g, 0x89DCC, "#0x3f5cc, r8") and _has(d_g, 0x89DD4, "#0x3fe6a, r4")
              and _has(d_g, 0x89E20, "btstl    #0x8, r4") and _has(d_g, 0x89E26, "#0x47, r1")
              and _has(d_g, 0x89E2E, "call") and _has(d_g, 0x89E2E, "0x0899a0")
              and all(uart0_rearm_gate(v, m) is exp for v, m, exp in u0_truth),
              {"truth_table": [[v, m, exp, uart0_rearm_gate(v, m)] for v, m, exp in u0_truth]})

    # S5: A-side Task 8 slp_tsk loop and complete wup_tsk(8) census
    d_t8 = _disasm(0xACE4A, 0xACE8C)
    wup = [(pc, v.get(4)) for pc, v in svcs if v.get(12) == 0xD9]
    wup8 = sorted(hex(pc) for pc, r4 in wup if r4 == 8)
    rep.check("静态 S5（A 侧 SPI 发送 Task 8 的 `slp_tsk` 循环与全镜像 `wup_tsk(8)` 穷举）：函数 `0xACE4A` 先 "
              "`sys_can_wup(8)`（`0xD8`）、把 `[0x4184E]` 读入 `r4` 在 `0xACE7E` 发送，然后于 `0xACE80`–`0xACE84` "
              "执行 `sys_slp_tsk`（`r12=0xDA`），唤醒后继 PC 为 `0xACE86`。全镜像 `wup_tsk`（`0xD9`）共 46 处，"
              "其中字面量 `r4=8` 的 `wup_tsk(8)` 精确只有 **3 处**：`0xAD39A`、`0xAD402`、`0xAD4C2`",
              _has(d_t8, 0xACE6C, "#0xd8, r12") and _has(d_t8, 0xACE7E, "call")
              and _has(d_t8, 0xACE80, "#0xda, r12") and _has(d_t8, 0xACE84, "int      #0x40")
              and len(wup) == 46 and wup8 == ["0xad39a", "0xad402", "0xad4c2"],
              {"wup_total": len(wup), "wup8": wup8})

    # S6: B-side twai_flg retry loop and CTR5C model field mapping
    d_b162 = _b_disasm(0x12E18C, 0x12E1F0)
    d_bmain = _b_disasm(0x12DFB8, 0x12DFD0)
    d_brx = _b_disasm(0x12F77A, 0x12F798)
    d_b14 = _b_disasm(0x12E53C, 0x12E54C)
    t_twai = [(0x591, True), (0x91, True), (0x11, True), (0x64, False), (0x30, False), (0x91 | 0x20, False)]
    rep.check("静态 S6（B 侧 IPC 主循环 `twai_flg` 超时与 `st=0x14` 重试环源码核对）：B 模型字段日志 `st` 对应 "
              "`0x9F58DA86`（`d300_ctr5c.c` 读 `0x9F58DA86` 为 `st`）。B 主任务在 `0x12DFBE` 调 `0x12E162`：置 "
              "`st=1` 发字节后于 `0x12E1D2` 执行 `sys_twai_flg`（`r12=0xFFFFFF56`、`r5=3`、`r6=0x74`、`r7=2`、"
              "超时 `r13=0x64`），要求 `(flag3 & 0x74) == 0x10`（故错误位 `0x20`/`0x40` 或超时 `0x64` 均判失败）；"
              "返回 `r4=0` 于 `0x12DFCA` 调 `0x12E48E(0)`，在 `0x12E53E` 写 `st=0x14`。`st=1` RX 字节处理 "
              "`0x12F77A` 把收到字节 `r4` 存入 `[0x9F58DA83]`、清 `st=0` 并 `set_flg(3,0x10)`。纯函数 "
              "`b_twai162_clean_wake` 6 组真值表吻合",
              "cpu_physical_memory_read(0x9F58DA86u, &st, 1)" in CTR5C_C
              and _has(d_b162, 0x12E1A2, "stb") and _has(d_b162, 0x12E1C4, "ldi:8")
              and _has(d_b162, 0x12E1C6, "#0x74, r6") and _has(d_b162, 0x12E1CA, "#0x64, r13")
              and _has(d_b162, 0x12E1CC, "#0xffffff56, r12") and _has(d_b162, 0x12E1D2, "int      #0x40")
              and _has(d_b162, 0x12E1DC, "and") and _has(d_b162, 0x12E1E0, "cmp")
              and _has(d_bmain, 0x12DFBE, "call") and _has(d_bmain, 0x12DFCA, "call")
              and _has(d_b14, 0x12E53E, "ldi:8") and _has(d_b14, 0x12E546, "stb")
              and _has(d_brx, 0x12F780, "stb") and _has(d_brx, 0x12F78A, "stb")
              and _has(d_brx, 0x12F78E, "ldi:8") and _has(d_brx, 0x12F794, "int      #0x40")
              and all(b_twai162_clean_wake(f) is exp for f, exp in t_twai),
              {"truth_table": [[f, exp, b_twai162_clean_wake(f)] for f, exp in t_twai]})

    # Dynamic runs (9 runs x 40 s, 3 A PCs max per run + optional 3 B PCs, pure read-only)
    specs = [
        ("prog_sslot", (0x081624, 0x089A26, 0x089A5C), (), 0x3F15C, 0x40, True, 6),
        ("disp_t2", (0x0AD126, 0x0AD13E, 0x089632), (), None, 0, True, 6),
        ("g_880ca", (0x0880CA, 0x09EBE0, 0x0880AC), (), None, 0, True, 6),
        ("g_sta_u0", (0x880FA, 0x89BD4, 0x089B60), (), None, 0, True, 6),
        ("u0_rearm", (0x0899A0, 0x089E2E, 0x0819D2), (), None, 0, True, 6),
        ("wup8_3", (0x0AD39A, 0x0AD402, 0x0AD4C2), (), None, 0, True, 6),
        ("t8_loop", (0x0ACE44, 0x0ACE86, 0x0AD36C), (), 0x4184E, 2, True, 6),
        ("b_retry", (0x089A26, 0x089A5C, 0x089632), (0x12E162, 0x12E1D4, 0x12E53E), None, 0, True, 6),
        ("cf_default", (0x081624, 0x089A26, 0x089A5C), (), None, 0, False, 0),
    ]
    runs = {}
    with ThreadPoolExecutor(max_workers=5) as ex:
        for r in ex.map(_run_case, specs):
            runs[r["label"]] = r
            print(f"  [run {r['label']}] phase={r['phase']} b={r['b_count']} a={r['a_counts']} b_pc={r['b_counts']}", flush=True)

    latched = [r for k, r in runs.items() if k != "cf_default"]
    rep.check("动态 D1（9 组 40 s 运行均有效完成且 latch 组底座确已激活）：全部运行 `phase='spi'` 且 `error=None`；"
              "8 组开启 `LATCH` 的组其 Task 1 `0x81622` 返回点 `0x081624` 在 `prog_sslot` 组命中 >=1（底座推进正常），"
              "且 `[0x3F15C]` 表槽经 `stw` 证实已武装（`[0x3F17C]` 末值 `0x9ebe0`、`[0x3F180]` 末值 `0x89a26`）",
              all(r["phase"] == "spi" and r["error"] is None for r in runs.values())
              and all(r["b_count"] is not None and r["b_count"] > 100 for r in runs.values())
              and runs["prog_sslot"]["a_counts"]["0x81624"] >= 1
              and runs["prog_sslot"]["stw_last"].get("0x3f17c") == "0x9ebe0"
              and runs["prog_sslot"]["stw_last"].get("0x3f180") == "0x89a26",
              {"phase": {k: r["phase"] for k, r in runs.items()},
               "b_count": {k: r["b_count"] for k, r in runs.items()},
               "stw_last_sel": {k: runs["prog_sslot"]["stw_last"].get(k) for k in ("0x3f17c", "0x3f180")},
               "c81624": runs["prog_sslot"]["a_counts"]["0x81624"]})

    rep.check("动态 D2（B 侧 SPI 命令实际只分派 sub 1/2/3/4 四个 handler）：`disp_t2` 组命令分派函数 `0xAD126` "
              "被调用 >=10 次且间接 `call r0`（`0xAD13E`）命中 >=4 次；`0xAD13E` 处 `r0` 值集合非空且严格属于 "
              "`{0x82572, 0x825DC, 0x825FC, 0x8261C}`（对应 cmd `0x01`/`0x07`/`0x05`/`0x09`），不含 `0x89A26`/`0x9EBE0`",
              runs["disp_t2"]["a_counts"]["0xad126"] >= 10
              and runs["disp_t2"]["a_counts"]["0xad13e"] >= 4
              and len(runs["disp_t2"]["a_r0_sets"]["0xad13e"]) >= 1
              and set(runs["disp_t2"]["a_r0_sets"]["0xad13e"]).issubset({0x82572, 0x825DC, 0x825FC, 0x8261C}),
              {"counts": runs["disp_t2"]["a_counts"], "r0_set": runs["disp_t2"]["a_r0_sets"]["0xad13e"]})

    rep.check("动态 D3（cmd 0x0E/0x1F 子 handler 与 `0x880CA` 在 40 s 内全 0）：`prog_sslot` 中 `0x89A26`（槽 9）为 "
              "**0**；`g_880ca` 中 `0x880CA`、`0x9EBE0`（槽 8）与 `0x880AC`（槽 7）三者均 **0**；`b_retry` 组复测 "
              "`0x89A26` 仍 **0**（非单组偶发）",
              runs["prog_sslot"]["a_counts"]["0x89a26"] == 0
              and runs["g_880ca"]["a_counts"] == {"0x880ca": 0, "0x9ebe0": 0, "0x880ac": 0}
              and runs["b_retry"]["a_counts"]["0x89a26"] == 0,
              {"r_ss": runs["prog_sslot"]["a_counts"], "g_880ca": runs["g_880ca"]["a_counts"]})

    rep.check("动态 D4（四处 `sta_tsk(2,0)` 正常/特殊点与 Task 2 入口全 0）：`0x880FA`、`0x89A5C`、`0x89BD4` "
              "（`g_sta_u0` 与 `prog_sslot` 双组覆盖）以及 `0x819D2`（`u0_rearm`）、Task 2 入口 `0x89632` "
              "（`disp_t2` 与 `b_retry`）在 40 s 内全部为 **0**",
              runs["g_sta_u0"]["a_counts"]["0x880fa"] == 0
              and runs["g_sta_u0"]["a_counts"]["0x89bd4"] == 0
              and runs["prog_sslot"]["a_counts"]["0x89a5c"] == 0
              and runs["b_retry"]["a_counts"]["0x89a5c"] == 0
              and runs["u0_rearm"]["a_counts"]["0x819d2"] == 0
              and runs["disp_t2"]["a_counts"]["0x89632"] == 0
              and runs["b_retry"]["a_counts"]["0x89632"] == 0,
              {"g_sta_u0": runs["g_sta_u0"]["a_counts"],
               "u0_rearm": runs["u0_rearm"]["a_counts"]})

    rep.check("动态 D5（UART0 `'G'` 解铃链与 UART0 消费函数均未启动）：`u0_rearm` 组中解铃函数 `0x899A0`、"
              "其唯一调用点 `0x89E2E` 全为 **0**；`g_sta_u0` 中 UART0 RX 消费函数 `0x89B60` 为 **0**——证明 UART0 "
              "仍停留在自锁槽，'G' 字节未出现",
              runs["u0_rearm"]["a_counts"]["0x899a0"] == 0
              and runs["u0_rearm"]["a_counts"]["0x89e2e"] == 0
              and runs["g_sta_u0"]["a_counts"]["0x89b60"] == 0,
              {"u0_rearm": runs["u0_rearm"]["a_counts"]})

    w_run = runs["wup8_3"]
    ad39_last = w_run["a_steps_max"]["0xad39a"]
    tick_last = w_run["a_tick_max_step"]
    rep.check("动态 D6（同一次运行内 `wup_tsk(8)` 唯一活跃源提前停发，另两源全程 0）：`wup8_3` 组中 `0xAD39A` "
              "命中 >=10 次且其最晚执行步 **小于同一次运行内** A 侧持续 tick 中断（`vec 0x2B`）最晚执行步的 85%"
              "（A 侧同一步计数器口径、证明 `0xAD39A` 在窗口后段已彻底停止，而非跨运行比步）；同时 `0xAD402` "
              "与 `0xAD4C2` 命中均为 **0**",
              w_run["a_counts"]["0xad39a"] >= 10
              and w_run["a_counts"]["0xad402"] == 0
              and w_run["a_counts"]["0xad4c2"] == 0
              and ad39_last is not None and tick_last is not None
              and ad39_last < int(0.85 * tick_last),
              {"wup_counts": w_run["a_counts"], "max_step_ad39a": ad39_last,
               "a_tick_max_step": tick_last, "ratio": (ad39_last / tick_last if tick_last else None)})

    rep.check("动态 D7（Task 8 发送循环耗尽唤醒额度后永久停在 `slp_tsk` 且 `[0x4184E]` 写与唤醒 1:1）：`t8_loop` 组 "
              "缓冲写入 `0xACE44` 与 `slp_tsk` 返回点 `0xACE86` 命中次数相等且 >=10，而 RX 计数递减 `0xAD36C` "
              "次数远大于它（>=3 倍）；`stw` 证实 `0x4184E` 的全部写入指令 PC 集合恰为 `{'0xace44'}` 且写入次数与 "
              "`0xACE44` 执行次数完全相等（无任何旁路写者续填发送字节）",
              runs["t8_loop"]["a_counts"]["0xace44"] == runs["t8_loop"]["a_counts"]["0xace86"]
              and runs["t8_loop"]["a_counts"]["0xace44"] >= 10
              and runs["t8_loop"]["a_counts"]["0xad36c"] >= 3 * runs["t8_loop"]["a_counts"]["0xace44"]
              and runs["t8_loop"]["stw_pcs"].get("0x4184e") == ["0xace44"]
              and runs["t8_loop"]["stw_n"].get("0x4184e", 0) == runs["t8_loop"]["a_counts"]["0xace44"],
              {"counts": runs["t8_loop"]["a_counts"],
               "stw_4184e_n": runs["t8_loop"]["stw_n"].get("0x4184e"),
               "stw_pcs": runs["t8_loop"]["stw_pcs"]})

    rep.check("动态 D8（B 侧同运行 `twai_flg`→`st=0x14` 重试环实证 + 无 `LATCH` 无晚期字节反事实归零）："
              "`b_retry` 组同一次运行内 B 的 `0x12E162`（`st=1`+`twai_flg` 入口）命中 >=50 次、`0x12E53E`"
              "（写 `st=0x14` 恢复序列）命中 >=10 次且小于入口数、`0x12E1D4`（`twai_flg` 返回后）命中 >=10 次；"
              "同组 A 的 `0x89A26`/`0x89A5C`/`0x89632` 仍全 0。反事实 `cf_default`（不开 `LATCH`、不发晚期字节）"
              "下 `0x081624`、`0x89A26`、`0x89A5C` 全部为 **0**",
              runs["b_retry"]["b_counts"]["0x12e162"] >= 50
              and runs["b_retry"]["b_counts"]["0x12e53e"] >= 10
              and runs["b_retry"]["b_counts"]["0x12e53e"] < runs["b_retry"]["b_counts"]["0x12e162"]
              and runs["b_retry"]["b_counts"]["0x12e1d4"] >= 10
              and all(v == 0 for v in runs["b_retry"]["a_counts"].values())
              and runs["cf_default"]["a_counts"] == {"0x81624": 0, "0x89a26": 0, "0x89a5c": 0},
              {"b_pc_counts": runs["b_retry"]["b_counts"], "a_b_retry": runs["b_retry"]["a_counts"],
               "cf_default": runs["cf_default"]["a_counts"]})

    npass = sum(1 for c in rep.checks if c["ok"])
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"round": 243, "pass": npass, "total": len(rep.checks),
                                    "checks": rep.checks, "runs": list(runs.values())},
                                   ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"SUMMARY: {npass}/{len(rep.checks)} PASS -> {OUT_JSON}", flush=True)
    return 0 if npass == len(rep.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
