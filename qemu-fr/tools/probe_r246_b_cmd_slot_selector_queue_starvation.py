#!/usr/bin/env python3
"""Round 246: P1 pure forensics — B-side command slot selector [0x9F58DA82] and slot queue
0x9F58D500 starvation close why B never issues SPI cmd 0x0E / cmd 0x1F to A.

Pure read-only verification (no C model edit this round; reuses R239's default-off
D300_A_FRT_BE_LATCH=1 and bridge external UART1 socket parameter a_uart1_late_pairs).
Observation only via reglog-on-pc (<=3 PCs per CPU per run) and stw write-watch on A and B.
All flags, lists, slots, task states and IPC state transitions are executed by guest firmware.

Key verified facts:
1. Command ID space is shared across B and A: B's 70-entry x 16-byte command descriptor table
   0x1BC020 (only one ldi:32 reference in B ROM, at 0x12E26A in stage 2) is indexed by
   slot_idx = [0x9F58DA82] via lsl #4 (16B stride). Entry for cmd 0x0E (slot 14) is
   {w0=0x9F58D44B, w1=3, w2=0, w3=0x12EE6A}; cmd 0x1F (slot 31) is
   {w0=0x9F58D28D, w1=0xFF, w2=2, w3=0x12F276}. On A side ROM descriptor 0xE6908+12*cmd byte 3
   maps cmd 0x0E -> sub 8 (0x9EBE0 -> 0x880CA -> 0x880FA sta_tsk(2,0)) and cmd 0x1F -> sub 9
   (0x89A26 -> "SS" -> 0x89A5C sta_tsk(2,0)). Early commands B already sent (0x01/0x07/0x05/0x09)
   correspond to slots 1/7/5/9 of this very table.
2. Unique slot_idx writer: stb stores to [0x9F58DA82] are only 0x12E242 (selected store on
   success path), 0x12E228 (zero store when R=[0x9F58DA83] >= 0x46) and 0x12E23A (zero store
   when R==0 and T==0). Selection rule in stage 2 (0x12E1EC):
   R = [0x9F58DA83] is the byte B just received from A (written by st=1 RX handler 0x12F77A);
   if R != 0 and R < 0x46 then slot_idx = R; else T = [0x9F58DA84] (B's just-sent stage-1 byte);
   if T != 0 then slot_idx = T (no upper-bound check on T), else store 0 and return r4=0.
   Stage 3 (0x12E326) additionally special-cases slot_idx == 0x1F (branch target 0x12E3A6),
   0x20 and 0x0F (branch target 0x12E3C2).
3. B's stage-1 TX byte producer queue: list head 0x9F58D500 (initialized by 0x12E602 -> 0x124F46
   self-linked on both words, plus 0x46 = 70 slots of 12-byte records at pool 0x9F58D508).
   Reader 0x12E636 under semaphore 0x11 calls 0x124F4E: empty returns 1 (beq:d delay slot
   ldi #1, r4), non-empty returns 0; 0x12E656 beq on r4==0 jumps to 0x12E65C to read byte
   [node_ptr + 8], else returns 0. Enqueuer 0x12E6F8(slot_idx) inserts slot into list when
   slot[9] bit7 (0x80) is clear, sets 0x80 and executes set_flg(3, 0x08) — matching 0x12E0F8's
   wai_flg(3, 0x09, 2) mask (0x09 & 0x08 != 0). After boot enqueues the queue drains back to
   self-linked empty and never receives another runtime enqueue, while consumer 0x12E0F8
   keeps running to window end.
4. Consequence: with queue empty (T=0) and A returning 0 or non-command idle bytes (R), B's
   slot_idx never becomes 0x0E or 0x1F; special command branch 0x12E3A6 (slot 0x1F) and the
   w3 notification callbacks 0x12EE6A (cmd 0x0E) / 0x12F276 (cmd 0x1F) stay 0. P1 remains OPEN
   (diagnostic LATCH model + external late UART1 socket bytes; nothing injected).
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
B_BASE = 0x40000
DATA = (REPO / "data" / "A3000111.bin").read_bytes()
B_DATA = (REPO / "data" / "B3000111.bin").read_bytes()

OUT_DIR = REPO / "results" / "analysis" / "artifacts" / "r246_b_cmd_slot_selector_queue_starvation"
OUT_JSON = OUT_DIR / "r246_b_cmd_slot_selector_queue_starvation.json"

ALLOWED_EARLY_HANDLERS = {0x82572, 0x825DC, 0x825FC, 0x8261C}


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


def _b_rom_w(addr):
    off = addr - B_BASE
    return int.from_bytes(B_DATA[off:off + 4], "big")


def desc_sub_index(cmd):
    return _rom_w(0xE6908 + 12 * cmd) & 0xFF


def b_cmd_desc(slot):
    va = 0x1BC020 + 16 * slot
    return tuple(_b_rom_w(va + 4 * k) for k in range(4))


def b_ldi32_refs(target):
    """Exact scan of B ROM for ldi:32 #target instructions (aligned at opcode)."""
    pat = rb"\x9f[\x80-\x8f]" + re.escape(target.to_bytes(4, "big"))
    out = []
    for m in re.finditer(pat, B_DATA):
        va = B_BASE + m.start()
        ls = [l.lower() for l in fr_dis.disasm_addr(B_DATA, va, va + 6, B_BASE)]
        if ls and ls[0].startswith(f"{va:08x}") and "ldi:32" in ls[0] and f"#{target:#x}" in ls[0]:
            out.append(va)
    return out


def b_slot_idx_select(r_rx83, t_da84):
    """Pure model of B stage 2 0x12E212..0x12E242 slot_idx selection and early-fail branches."""
    if r_rx83 != 0:
        if r_rx83 < 0x46:  # 0x12E220 ldi r1,#0x46; 0x12E222 cmp; 0x12E224 blt -> 0x12E242
            return ("sel_rx", r_rx83, False)
        return ("zero_ge46", 0, True)  # 0x12E226 r0=0; 0x12E228 stb [da82]=0; returns r4=0
    if t_da84 != 0:  # 0x12E234 cmp #0; 0x12E236 bne -> 0x12E240 -> 0x12E242
        return ("sel_tx", t_da84, False)
    return ("zero_both0", 0, True)  # 0x12E23A stb [da82]=0; 0x12E23E r4=0


def b_12e636_ret(is_empty_flag, node_byte8):
    """Pure model of 0x12E654..0x12E65E: empty_flag=1 (0x124F4E empty return) -> byte 0."""
    if is_empty_flag != 0:
        return 0
    return node_byte8 & 0xFF


def b_enq_12e6f8_branch(slot_byte9):
    """Pure model of 0x12E718..0x12E740 branch in slot enqueuer 0x12E6F8."""
    if (slot_byte9 & 0x80) == 0:
        return "insert_and_sig08"
    return "mark_40_only"


class Rep:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}", flush=True)


def _run_case(spec):
    label, a_pcs, b_pcs, b_stw_addr, b_stw_len, latch_on, late_pairs = spec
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
    bg = []
    for i, pc in enumerate(b_pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        bg += ["-global", f"{key}=0x{pc:X}"]
    if b_pcs:
        bg += ["-global", "fr-cpu.reglog-max=300000"]
    if b_stw_addr is not None:
        bg += ["-global", f"fr-cpu.stw-addr=0x{b_stw_addr:X}",
               "-global", f"fr-cpu.stw-len={b_stw_len}", "-global", "fr-cpu.stw-max=200000"]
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

    def _parse_reg(lines, pcs):
        per = {pc: [] for pc in pcs}
        for line in lines:
            m = p124.REG_RE.search(line)
            if m and int(m.group(1), 16) in per:
                kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
                per[int(m.group(1), 16)].append((int(m.group(5)), kv))
        return per

    per_a = _parse_reg(la, a_pcs)
    per_b = _parse_reg(lb, b_pcs)
    b_irq_steps = defaultdict(list)
    for line in lb:
        m = re.search(r"受理中断 vec=0x([0-9A-Fa-f]+) .*?steps=(\d+)", line)
        if m:
            b_irq_steps[int(m.group(1), 16)].append(int(m.group(2)))
    b_clock_vec = max(b_irq_steps, key=lambda k: len(b_irq_steps[k])) if b_irq_steps else None
    b_clock_max = max(b_irq_steps[b_clock_vec]) if b_clock_vec is not None else None

    stw = []
    stw_max_step = 0
    if b_stw_addr is not None:
        stw = [e for e in p155._stw_events(lb) if b_stw_addr <= e["addr"] < b_stw_addr + b_stw_len]
        stw_max_step = max([e["steps"] for e in stw] or [0])
    last_by_addr = {}
    stw_pcs_by_addr = defaultdict(set)
    stw_n_by_addr = Counter()
    for e in sorted(stw, key=lambda x: x["steps"]):
        last_by_addr[hex(e["addr"])] = hex(e["new"])
        stw_pcs_by_addr[hex(e["addr"])].add(hex(e["pc"]))
        stw_n_by_addr[hex(e["addr"])] += 1

    return {
        "label": label, "runtime": 40.0, "phase": r.get("phase"), "error": r.get("error"),
        "b_count": r.get("b_count"), "latch_on": latch_on, "late_pairs": late_pairs,
        "b_clock_vec": (hex(b_clock_vec) if b_clock_vec is not None else None),
        "b_clock_max_step": b_clock_max,
        "b_counts": {hex(pc): len(per_b[pc]) for pc in b_pcs},
        "b_steps_min": {hex(pc): (min(s for s, _ in per_b[pc]) if per_b[pc] else None) for pc in b_pcs},
        "b_steps_max": {hex(pc): (max(s for s, _ in per_b[pc]) if per_b[pc] else None) for pc in b_pcs},
        "b_r0_sets": {hex(pc): sorted({kv.get(0, 0) for _, kv in per_b[pc]}) for pc in b_pcs},
        "b_r4_sets": {hex(pc): sorted({kv.get(4, 0) for _, kv in per_b[pc]}) for pc in b_pcs},
        "stw_last": last_by_addr,
        "stw_pcs": {k: sorted(v) for k, v in stw_pcs_by_addr.items()},
        "stw_n": dict(stw_n_by_addr),
        "stw_max_step": stw_max_step,
        "a_counts": {hex(pc): len(per_a[pc]) for pc in a_pcs},
        "a_r0_sets": {hex(pc): sorted({kv.get(0, 0) for _, kv in per_a[pc]}) for pc in a_pcs},
    }


def main():
    rep = Rep()

    # S1: B 0x1BC020 command table matches A SPI command numbers; unique table reference
    d_s2b = _b_disasm(0x12E268, 0x12E278)
    refs_tbl = b_ldi32_refs(0x1BC020)
    d0e, d1f = b_cmd_desc(0x0E), b_cmd_desc(0x1F)
    d01, d07, d05, d09 = b_cmd_desc(1), b_cmd_desc(7), b_cmd_desc(5), b_cmd_desc(9)
    rep.check("静态 S1（B 命令槽表 `0x1BC020` 与 A SPI 命令字节同一编号空间，表引用唯一）：B 的 70 项 × 16B 描述表 "
              "`0x1BC020` 在全镜像 `ldi:32` 代码引用恰 **1 处**（stage 2 `0x12E26A`，`0x12E270 lsl #4` 左移 4 位取 "
              "16B 步长，`0x12E274` 写入当前描述符指针 `[0x9F58D858]`）。`slot 14 (0x0E)` 表项精确为 "
              "`{0x9F58D44B, 3, 0, 0x12EE6A}`，`slot 31 (0x1F)` 为 `{0x9F58D28D, 0xFF, 2, 0x12F276}`；早期 B 已发过的 "
              "命令 `0x01`/`0x07`/`0x05`/`0x09` 对应本表 slot `1`/`7`/`5`/`9` 且 `w1` 长度非零。A 侧交叉核对：A 的 ROM "
              "描述符 `0xE6908+12*cmd` 将 `cmd=0x0E` 映到 sub `8`（表槽 `0x3F17C` 装 `0x9EBE0`）、`cmd=0x1F` 映到 sub "
              "`9`（表槽 `0x3F180` 装 `0x89A26`）——两侧 `0x0E`/`0x1F` 属同一命令编号",
              refs_tbl == [0x12E26A]
              and _has(d_s2b, 0x12E26A, "#0x1bc020") and _has(d_s2b, 0x12E270, "lsl") and _has(d_s2b, 0x12E274, "st")
              and d0e == (0x9F58D44B, 3, 0, 0x12EE6A) and d1f == (0x9F58D28D, 0xFF, 2, 0x12F276)
              and d01[1] == 3 and d07[1] == 0x12 and d05[1] == 0x21 and d09[1] == 6
              and desc_sub_index(0x0E) == 8 and desc_sub_index(0x1F) == 9,
              {"refs_1bc020": [hex(x) for x in refs_tbl], "desc_0x0e": [hex(x) for x in d0e],
               "desc_0x1f": [hex(x) for x in d1f]})

    # S2: slot_idx [0x9F58DA82] unique dual-source selector and pure truth table
    d_sel = _b_disasm(0x12E1FA, 0x12E26A)
    tsel = [
        (0x1F, 0x00, ("sel_rx", 0x1F, False)),
        (0x0E, 0x00, ("sel_rx", 0x0E, False)),
        (0x00, 0x0E, ("sel_tx", 0x0E, False)),
        (0x45, 0x00, ("sel_rx", 0x45, False)),
        (0x46, 0x0E, ("zero_ge46", 0, True)),
        (0x00, 0x00, ("zero_both0", 0, True)),
    ]
    rep.check("静态 S2（`slot_idx` `[0x9F58DA82]` 双源选择规则与非恒真纯函数模型）：stage 2 读 `[0x9F58DA83]` "
              "（记 `R`，B 刚从 A 收到的字节）——`R != 0` 且 `R < 0x46` 时选 `R` 走 `0x12E242` 写入；`R == 0` 时改看 "
              "`T = [0x9F58DA84]`（B 刚发的 stage 1 字节，`0x12E232` 读入），`T != 0` 选 `T` 走同一 `0x12E242` 写入；"
              "`R >= 0x46` 走 `0x12E228` 零写并返回 `r4=0`，`R == 0 && T == 0` 走 `0x12E23A` 零写并返回 `r4=0`。"
              "对 `[0x9F58DA82]` 的绝对地址 `stb` 存储指令仅此 `0x12E228`/`0x12E23A`/`0x12E242` 三处。纯函数 "
              "`b_slot_idx_select` 6 组真值表（含 `0x45`/`0x46` 边界与回退 `T` 分支）全部吻合",
              _has(d_sel, 0x12E20C, "#0x9f58da83") and _has(d_sel, 0x12E1FA, "#0x9f58da84")
              and _has(d_sel, 0x12E220, "#0x46, r1") and _has(d_sel, 0x12E224, "blt")
              and _has(d_sel, 0x12E228, "stb") and _has(d_sel, 0x12E23A, "stb") and _has(d_sel, 0x12E242, "stb")
              and all(b_slot_idx_select(r, t) == exp for r, t, exp in tsel),
              {"truth_table": [[r, t, list(b_slot_idx_select(r, t))] for r, t, _ in tsel]})

    # S3: st=1 RX handler writes R; stage 3 special slot branches 0x1F/0x0F and twai_flg kick
    d_rx1 = _b_disasm(0x12F77A, 0x12F798)
    d_s3 = _b_disasm(0x12E35A, 0x12E3FA)
    rep.check("静态 S3（B 的 `R` 来源 `st=1` RX 字节处理与 stage 3 特殊槽 `0x1F`/`0x0F` 分支）：`st=1` RX 字节处理 "
              "`0x12F77A` 在 `0x12F780` 把收到字节 `r4` 写入 `R=[0x9F58DA83]`、清 `st=0` 并 `set_flg(3,0x10)`。B stage 3 "
              "函数 `0x12E326` 在 `0x12E35A` 读 `slot_idx`（`[0x9F58DA82]`），依次比对 `0x1F`（相等跳 `0x12E3A6`）、"
              "`0x20` 与 `0x0F`（相等跳 `0x12E3C2`），随后统一在 `0x12E3E2` 写 `0x5C003000=0x000B` 并执行 "
              "`sys_twai_flg`（`0x12E3F6`）",
              _has(d_rx1, 0x12F780, "stb") and _has(d_rx1, 0x12F78A, "stb") and _has(d_rx1, 0x12F794, "int      #0x40")
              and _has(d_s3, 0x12E35A, "#0x9f58da82") and _has(d_s3, 0x12E38E, "#0x1f")
              and _has(d_s3, 0x12E390, "cmp") and _has(d_s3, 0x12E392, "beq")
              and _has(d_s3, 0x12E39E, "#0xf") and _has(d_s3, 0x12E3A0, "beq")
              and _has(d_s3, 0x12E3A6, "#0x8, r0") and _has(d_s3, 0x12E3C2, "#0xe, r0")
              and _has(d_s3, 0x12E3E2, "sth") and _has(d_s3, 0x12E3F6, "int      #0x40"),
              {"ok": True})

    # S4: queue list init, empty-check delay-slot semantics and 0x12E636 read model
    d_init = _b_disasm(0x12E602, 0x12E636)
    d_list = _b_disasm(0x124F46, 0x124F5A)
    d_rd = _b_disasm(0x12E636, 0x12E674)
    t636 = [(1, 0x55, 0), (1, 0x0E, 0), (0, 0x55, 0x55), (0, 0x0E, 0x0E)]
    rep.check("静态 S4（槽队列 `0x9F58D500` 结构、`0x124F4E` 空表返回值与 `0x12E636` 读字节模型）：初始化函数 "
              "`0x12E602` 调 `0x124F46` 把链表头 `[0x9F58D500]` 与 `[0x9F58D504]` 自指，并初始化 `0x46`（70）个步长 "
              "`0xC`（12B）的槽池 `0x9F58D508`。`0x124F4E` 在 `[head] == head`（空表）时经 `beq:d` 延迟槽执行 `r4=1` "
              "后直接 `ret` 返回 **1**，非空返回 **0**；故 `0x12E636` 中 `0x12E656 beq`（`r4==0` 非空）跳到 `0x12E65C` "
              "经 `[r8+4]` 取节点指针并 `ldub` 读 **`[node+8]`** 字节，而空表走 `0x12E658` `bra:d` 返回 `0`。纯函数 "
              "`b_12e636_ret` 4 组真值表吻合",
              _has(d_init, 0x12E604, "#0x9f58d500") and _has(d_init, 0x12E60A, "#0x124f46")
              and _has(d_init, 0x12E612, "#0x9f58d508") and _has(d_init, 0x12E620, "#0x46")
              and _has(d_init, 0x12E626, "#0xc")
              and _has(d_list, 0x124F46, "st") and _has(d_list, 0x124F4C, "st")
              and _has(d_list, 0x124F4E, "ld") and _has(d_list, 0x124F52, "beq:d")
              and _has(d_list, 0x124F54, "#0x1, r4") and _has(d_list, 0x124F56, "#0x0, r4")
              and _has(d_rd, 0x12E642, "#0xcb") and _has(d_rd, 0x12E64A, "#0x124f4e")
              and _has(d_rd, 0x12E656, "beq") and _has(d_rd, 0x12E65A, "#0x0, r5")
              and _has(d_rd, 0x12E65E, "ld") and _has(d_rd, 0x12E662, "ldub") and _has(d_rd, 0x12E664, "#0xc9")
              and all(b_12e636_ret(ef, b) == exp for ef, b, exp in t636),
              {"t636": [[a, b, c] for a, b, c in t636]})

    # S5: slot enqueuer 0x12E6F8 gate and set_flg(3,0x08) -> wai_flg(3,0x09,2) pairing
    d_enq = _b_disasm(0x12E6F8, 0x12E752)
    d_w9 = _b_disasm(0x12E144, 0x12E154)
    tenq = [(0x00, "insert_and_sig08"), (0x80, "mark_40_only"), (0x81, "mark_40_only")]
    rep.check("静态 S5（入队函数 `0x12E6F8` 的 `0x80` 位门与 `flag3` 唤醒位配对）：`0x12E6F8` 以 `r4` 为槽号乘 `0xC` "
              "定位槽池记录，信号量 `0x11` 保护下查 `slot[9]` 的 `0x80` 位（`btsth #8` 掩码 `0x80`）：未置位走 `0x12E71C` "
              "调 `0x124F5A` 链入 `0x9F58D500` 链表，`0x12E72E` 置 `slot[9]|=0x80` 并于 `0x12E738` 执行 "
              "`sys_set_flg(3, 8)`（`r4=3, r5=8`）；已置位则走 `0x12E73E` 仅置 `0x40` 位。而 `0x12E0F8` 在 `0x12E150` "
              "的 `wai_flg` 掩码为 `0x09`（`r6=9`、OR 模式 `r7=2`），`0x09 & 0x08 != 0`——入队正是唤醒该生产者的源。"
              "纯函数分支模型 3 组真值表吻合",
              _has(d_enq, 0x12E700, "mul") and _has(d_enq, 0x12E704, "#0x9f58d508")
              and _has(d_enq, 0x12E718, "btsth    #0x8") and _has(d_enq, 0x12E71A, "bne")
              and _has(d_enq, 0x12E71C, "#0x9f58d500") and _has(d_enq, 0x12E722, "#0x124f5a")
              and _has(d_enq, 0x12E72E, "borh") and _has(d_enq, 0x12E730, "#0x3, r4") and _has(d_enq, 0x12E732, "#0x8, r5")
              and _has(d_enq, 0x12E738, "int      #0x40") and _has(d_enq, 0x12E740, "borh")
              and _has(d_w9, 0x12E148, "#0x9, r6") and _has(d_w9, 0x12E14A, "#0x2, r7") and _has(d_w9, 0x12E150, "int      #0x40")
              and all(b_enq_12e6f8_branch(f) == exp for f, exp in tenq),
              {"tenq": [[f, exp, b_enq_12e6f8_branch(f)] for f, exp in tenq]})

    # S6: w3 completion callback dispatch site and cmd 0x0E / 0x1F callbacks + B task table entry of IPC loop
    d_cb = _b_disasm(0x12E6E4, 0x12E6F2)
    d_cb1f = _b_disasm(0x12F276, 0x12F286)
    d_cb0e = _b_disasm(0x12EE6A, 0x12EE92)
    rep.check("静态 S6（命令完成通知回调 `w3` 调用点、`cmd 0x1F`/`0x0E` 各自回调与 B 主 IPC 任务表项）：`0x12E674` 尾部 "
              "在条件满足时从 `[0x9F58D858]` 当前描述符读偏移 `+0xC`（`w3` 字段）并经 `0x12E6F0 call r0` 调用；`slot 31` "
              "的 `w3=0x12F276` 执行 `sys_set_flg(12, 0x10000000)`，`slot 14` 的 `w3=0x12EE6A` 首段执行 "
              "`sys_set_flg(3, 0x4000)`——二者属对应命令完成后通知上层等待任务的事件源。B ROM 任务表基址 `0x54C10` "
              "（步长 `0x1C`）第 `k=4` 条记录 `0x54C80` 的入口字精确为 `0x12DFAE`（B 主 IPC 三段循环所属任务）",
              _has(d_cb, 0x12E6E4, "#0x9f58d858") and _has(d_cb, 0x12E6EC, "#0xc, r13") and _has(d_cb, 0x12E6F0, "call     r0")
              and _has(d_cb1f, 0x12F276, "#0xc, r4") and _has(d_cb1f, 0x12F278, "#0x10000000") and _has(d_cb1f, 0x12F282, "int      #0x40")
              and _has(d_cb0e, 0x12EE86, "#0x3, r4") and _has(d_cb0e, 0x12EE88, "#0x4000") and _has(d_cb0e, 0x12EE90, "int      #0x40")
              and _b_rom_w(0x54C80) == 0x12DFAE and (0x54C80 - 0x54C10) // 0x1C == 4,
              {"task_rec_k4_entry": hex(_b_rom_w(0x54C80))})

    # Dynamic runs (9 runs x 40 s, <=3 reglog PCs per CPU per run, pure read-only)
    specs = [
        ("b_enq_all", (0x081624, 0x089A26, 0x09EBE0), (0x12E6F8, 0x12E71C, 0x12E73E), None, 0, True, 6),
        ("b_enq_sites5", (0x081624, 0x089A26, 0x09EBE0), (0x12E8B4, 0x12EB8E, 0x12EC34), None, 0, True, 6),
        ("b_enq_sites11", (0x081624, 0x089A26, 0x09EBE0), (0x12EDFC, 0x12EE1E, 0x12E0F8), None, 0, True, 6),
        ("b_qhead", (0x081624, 0x089A26, 0x09EBE0), (0x12E65C, 0x12E6F8, 0x12E0F8), 0x9F58D500, 8, True, 6),
        ("b_slot_sel", (0x0AD13E, 0x089A26, 0x089632), (0x12E242, 0x12E320, 0x12E3E2), None, 0, True, 6),
        ("b_slot_w", (0x081624, 0x089A26, 0x09EBE0), (0x12E228, 0x12E23A, 0x12E242), 0x9F58DA82, 1, True, 6),
        ("b_stage3_slots", (0x081624, 0x089A26, 0x09EBE0), (0x12E326, 0x12E3A6, 0x12E3C2), None, 0, True, 6),
        ("b_callback", (0x081624, 0x089A26, 0x09EBE0), (0x12F276, 0x12EE6A, 0x12DFBE), None, 0, True, 6),
        ("cf_default", (0x081624, 0x089A26, 0x09EBE0), (), None, 0, False, 0),
    ]
    runs = {}
    with ThreadPoolExecutor(max_workers=5) as ex:
        for r in ex.map(_run_case, specs):
            runs[r["label"]] = r
            print(f"  [run {r['label']}] phase={r['phase']} b={r['b_count']} b_pc={r['b_counts']} a={r['a_counts']}", flush=True)

    rep.check("动态 D1（9 组 40 s 运行均有效且未推进反事实底座归零）：全部运行 `phase='spi'`、`error=None` 且 "
              "`b_count > 100`；8 组 `LATCH` 组底座激活（`b_enq_all` 的 `0x81624`>=1）；不开 `LATCH` 不发晚期字节反事实 "
              "`cf_default` 中 `0x81624`、`0x89A26`、`0x9EBE0` 全 **0**",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) > 100 for r in runs.values())
              and runs["b_enq_all"]["a_counts"]["0x81624"] >= 1
              and runs["cf_default"]["a_counts"] == {"0x81624": 0, "0x89a26": 0, "0x9ebe0": 0},
              {"b_count": {k: r["b_count"] for k, r in runs.items()}, "cf_default": runs["cf_default"]["a_counts"]})

    ea = runs["b_enq_all"]
    bc_max = ea["b_clock_max_step"]
    enq_r4 = ea["b_r4_sets"]["0x12e6f8"]
    rep.check("动态 D2（槽入队函数 `0x12E6F8` 只在极早期启动窗口调用，其后 40 s 内零入队）：`b_enq_all` 中 `0x12E6F8` "
              "入口命中 5..20 次且 `r4` 槽号集合大小 >=5、全部为 `1..0x45` 合法槽号；`0x12E6F8` 最晚执行步小于同运行 B "
              "时钟最晚步的 **5%**，其实际链表插入分支 `0x12E71C` 最晚步同样小于 5%——入队只发生在启动最初 5% 内",
              5 <= ea["b_counts"]["0x12e6f8"] <= 20 and len(enq_r4) >= 5
              and all(1 <= x <= 0x45 for x in enq_r4)
              and ea["b_steps_max"]["0x12e6f8"] is not None and bc_max is not None
              and ea["b_steps_max"]["0x12e6f8"] < int(0.05 * bc_max)
              and ea["b_steps_max"]["0x12e71c"] is not None
              and ea["b_steps_max"]["0x12e71c"] < int(0.05 * bc_max),
              {"enq_counts": ea["b_counts"], "r4_slots": [hex(x) for x in enq_r4],
               "max_ratios": {"12e6f8": ea["b_steps_max"]["0x12e6f8"] / bc_max if bc_max and ea["b_steps_max"]["0x12e6f8"] else None}})

    s5r, s11r = runs["b_enq_sites5"], runs["b_enq_sites11"]
    rep.check("动态 D3（主 ROM 全部 5 个运行期入队调用点 40 s 全 0，而队列消费循环 `0x12E0F8` 一直活到窗口末）："
              "`0x12E8B4`/`0x12EB8E`/`0x12EC34`（在 `b_enq_sites5`）与 `0x12EDFC`/`0x12EE1E`（在 `b_enq_sites11`）五个"
              "调用点命中全部 **0**；同 `b_enq_sites11` 运行中消费者 `0x12E0F8` 被调用 >=20 次且最晚执行步超过同运行 B "
              "时钟最晚步的 **85%**——消费端空转到底，入队端彻底静默",
              all(s5r["b_counts"][k] == 0 for k in ("0x12e8b4", "0x12eb8e", "0x12ec34"))
              and s11r["b_counts"]["0x12edfc"] == 0 and s11r["b_counts"]["0x12ee1e"] == 0
              and s11r["b_counts"]["0x12e0f8"] >= 20 and s11r["b_steps_max"]["0x12e0f8"] is not None
              and s11r["b_clock_max_step"] is not None
              and s11r["b_steps_max"]["0x12e0f8"] > int(0.85 * s11r["b_clock_max_step"]),
              {"sites5": s5r["b_counts"], "sites11": s11r["b_counts"],
               "e0f8_last_ratio": s11r["b_steps_max"]["0x12e0f8"] / s11r["b_clock_max_step"] if s11r["b_clock_max_step"] else None})

    qh = runs["b_qhead"]
    rep.check("动态 D4（槽队列 `0x9F58D500` 把启动预装的槽读完后回到自指空表，此后再无表头写入）：`b_qhead` 中 "
              "非空读分支 `0x12E65C` 命中 >=5（证明启动预装槽确被消费）；`stw` 链表头两指针 `[0x9F58D500]` 与 "
              "`[0x9F58D504]` 末值均为自指 `0x9f58d500`（环形空表标志），且链表头全部写入的最晚执行步小于同运行 B "
              "时钟最晚步的 **50%**——前半程之后链表保持空态且无任何写者触碰",
              qh["b_counts"]["0x12e65c"] >= 5
              and qh["stw_last"].get("0x9f58d500") == "0x9f58d500"
              and qh["stw_last"].get("0x9f58d504") == "0x9f58d500"
              and qh["b_clock_max_step"] is not None and qh["stw_max_step"] > 0
              and qh["stw_max_step"] < int(0.5 * qh["b_clock_max_step"]),
              {"c65c": qh["b_counts"]["0x12e65c"], "stw_last": qh["stw_last"],
               "stw_max_ratio": qh["stw_max_step"] / qh["b_clock_max_step"] if qh["b_clock_max_step"] else None})

    ss = runs["b_slot_sel"]
    slot_r0 = ss["b_r0_sets"]["0x12e242"]
    rep.check("动态 D5（B `slot_idx` 写入与 stage 2 成功、stage 3 kick 1:1:1，全程不含 `0x0E`/`0x1F` 且在中途停止）："
              "`b_slot_sel` 同运行内 `0x12E242`（`slot_idx` 选定写）次数 == `0x12E320`（stage 2 成功返回）次数 == "
              "`0x12E3E2`（stage 3 kick）次数且 >=5；`0x12E242` 处 `r0`（写入的 `slot_idx`）集合非空且不含 "
              "`0x0E` 与 `0x1F`；`0x12E242` 最晚步比小于 75%。同组 A 的分派 `0xAD13E` 只调早期 4 handler，槽 9 "
              "`0x89A26` 与 Task 2 入口 `0x89632` 全 0",
              ss["b_counts"]["0x12e242"] == ss["b_counts"]["0x12e320"] == ss["b_counts"]["0x12e3e2"]
              and ss["b_counts"]["0x12e242"] >= 5 and len(slot_r0) >= 1
              and 0x0E not in slot_r0 and 0x1F not in slot_r0
              and ss["b_steps_max"]["0x12e242"] is not None and ss["b_clock_max_step"] is not None
              and ss["b_steps_max"]["0x12e242"] < int(0.75 * ss["b_clock_max_step"])
              and ss["a_counts"]["0x89a26"] == 0 and ss["a_counts"]["0x89632"] == 0
              and len(ss["a_r0_sets"]["0xad13e"]) >= 1
              and set(ss["a_r0_sets"]["0xad13e"]).issubset(ALLOWED_EARLY_HANDLERS),
              {"b_counts": ss["b_counts"], "slot_idx_values": [hex(x) for x in slot_r0],
               "sel_last_ratio": ss["b_steps_max"]["0x12e242"] / ss["b_clock_max_step"] if ss["b_clock_max_step"] else None,
               "a_r0_ad13e": [hex(x) for x in ss["a_r0_sets"]["0xad13e"]]})

    sw = runs["b_slot_w"]
    last_da82 = int(sw["stw_last"].get("0x9f58da82", "0"), 16)
    rep.check("动态 D6（`stw` 对 `[0x9F58DA82]` 三处写指令逐笔对账 1:1 且末态槽号亦非 `0x0E`/`0x1F`）：`b_slot_w` "
              "中 `stw` 抓到的 `[0x9F58DA82]` 写者 PC 集合精确为 `{0x12e23a, 0x12e242}` 的子集且包含 `0x12e242`；"
              "`stw` 写笔数严格等于三处写指令执行次数之和（`0x12E228`+`0x12E23A`+`0x12E242`）且总数 >=10；"
              "两零写失败臂 `0x12E228`+`0x12E23A` 总命中 >=1；`stw` 末值 `int(val,16)` 不等于 `0x0E` 或 `0x1F`",
              set(sw["stw_pcs"].get("0x9f58da82", [])).issubset({"0x12e228", "0x12e23a", "0x12e242"})
              and "0x12e242" in sw["stw_pcs"].get("0x9f58da82", [])
              and sw["stw_n"].get("0x9f58da82", 0) == sum(sw["b_counts"][k] for k in ("0x12e228", "0x12e23a", "0x12e242"))
              and sw["stw_n"].get("0x9f58da82", 0) >= 10
              and (sw["b_counts"]["0x12e228"] + sw["b_counts"]["0x12e23a"]) >= 1
              and last_da82 not in (0x0E, 0x1F),
              {"b_counts": sw["b_counts"], "stw_pcs": sw["stw_pcs"], "stw_n": sw["stw_n"], "stw_last": sw["stw_last"]})

    s3s = runs["b_stage3_slots"]
    rep.check("动态 D7（stage 3 的 `slot_idx==0x1F` 与 `0x0F` 专用命令分支全程 0）：`b_stage3_slots` 中 stage 3 函数 "
              "入口 `0x12E326` 命中 >=5（stage 3 确被执行过），但 `slot_idx==0x1F` 分支 `0x12E3A6` 与 `0x0F` 分支 "
              "`0x12E3C2` 命中均为 **0**——B 进入 stage 3 的少数几次也都不是命令 `0x1F`（或 `0x0F` 特殊模式）",
              s3s["b_counts"]["0x12e326"] >= 5 and s3s["b_counts"]["0x12e3a6"] == 0 and s3s["b_counts"]["0x12e3c2"] == 0,
              {"b_counts": s3s["b_counts"]})

    cb = runs["b_callback"]
    rep.check("动态 D8（`cmd 0x1F` 与 `cmd 0x0E` 的命令完成回调全程 0，而同运行 B 主 IPC 循环调用点持续活跃）："
              "`b_callback` 中 `w3` 回调 `0x12F276`（cmd `0x1F` 的 `set_flg(12,0x10000000)` 通知）与 `0x12EE6A` "
              "（cmd `0x0E` 回调）命中均为 **0**；同一次运行内 B 主循环调 `0x12E162` 的调用点 `0x12DFBE` 命中 >=20 次——"
              "主循环一直在尝试通信，唯独这两条命令对应的槽从未走完或从未被选中",
              cb["b_counts"]["0x12f276"] == 0 and cb["b_counts"]["0x12ee6a"] == 0 and cb["b_counts"]["0x12dfbe"] >= 20,
              {"b_counts": cb["b_counts"]})

    npass = sum(1 for c in rep.checks if c["ok"])
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"round": 246, "pass": npass, "total": len(rep.checks),
                                    "checks": rep.checks, "runs": list(runs.values())},
                                   ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"SUMMARY: {npass}/{len(rep.checks)} PASS -> {OUT_JSON}", flush=True)
    return 0 if npass == len(rep.checks) else 1


if __name__ == "__main__":
    sys.exit(main())
