#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r257_bitmap_bit14_bit31_producer_gate_audit.py — Round 257 (P1 §1).

承接 R255 下一步 ①：`0x9DAAA` 的 18 个生产函数与无条件 `0x9EAF2` 为何在 11 批运行中
始终不产生产生位图索引 14（cmd 0x0E）与索引 31（cmd 0x1F）？本轮不修改任何 C/H 模型，
以线性反汇编 + 真实 QEMU `reglog`/`stw` 纯只读取证回答该子缺口。

结论摘要（详见 results/analysis/r257_bitmap_bit14_bit31_producer_gate_audit.md）：
1. 位图 bit14（`0x3F8C7` bit6=`0x40`）的直接置位者只有 `0x888A2`（外部）与 `0x9EAF2`
   内 `0x9EB62`/`0x9EBD6`；`0x9EAF2` 在自然 late12 运行中执行 11 次且入口 `r4` 全 0，
   但两条置位路径均不通：Path A 需 `[0x3F9A2]` bit7/6 且 `[0x3F8ED]` bit5，Path B 需
   `[0x3F9A2]` bit4 且 `[0x3F8FA]` bit4（`r4==0`）；实测 `0x3F9A2`/`0x3F8FA` 除启动初始化
   外零写入、`0x3F8ED` bit5 全程未置。
2. `0x3F9A2` 唯一写入点 `0xA1C52` 由 `0xA1C40` 在 `[0x3F8D1]` bit5 为 1 时把 `[0x41B0E]`
   拷入并同时置 `0x3F8ED` bit5；`0x3F8D1` 的置位助手 `0xAD0B0` 以 r4 为位索引（基址
   `0x3F8D0`），bit5 需 r4==13；自然 late12 运行 `0xAD0CA` 只写入索引 8/9/11/12
   （bit0/1/3/4），从未写索引 13，`0xA1C4E` 0 次进入。
3. 位图 bit31（`0x3F8C9` bit7=`0x80`）在线性反汇编直接地址引用中无任何置位者：
   `0x3F8C9` 的 6 个 `borl/borh` 写入掩码仅 `{0x01,0x02,0x04,0x08,0x10,0x20}`
   （bit24..29），不含 `0x40`/`0x80`；动态 late12 运行对 `0x3F8C9` 的 `stw` 也 0 次写 bit7。

退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import json
import os
import re
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)

import fr_dis  # noqa: E402
import probe_r253_extint_drv_pin_edges_and_task4_bitmap_starvation as r253  # noqa: E402

fr_dis.ANNOTATE = True

p147, r243 = r253.p147, r253.r243
QEMU, FWA, FWB = r253.QEMU, r253.FWA, r253.FWB

ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r257_bitmap_bit14_bit31_producer_gate_audit"
JSON_OUT = ART / "r257_bitmap_bit14_bit31_producer_gate_audit.json"

STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)
REG_R4_RE = re.compile(r"r4=0x([0-9a-fA-F]+)")

BITMAP_BASE = 0x3F8C6
PRODUCER18 = (
    0x9DC94, 0x9DFA0, 0x9E418, 0x9E898, 0x9EC5E, 0x9EF92,
    0x9F250, 0x9F974, 0x9FB98, 0x9FCF4, 0x9FDBC, 0xA012A,
    0xA0708, 0xA0B7C, 0xA0E20, 0xA0E8E, 0xA1108, 0xA14D6,
)
UNCONDITIONAL_TAIL = 0x9EAF2


# ---------------------------------------------------------------------------
# 纯函数边界模型（与被测固件指令语义逐位对应，但独立实现）
# ---------------------------------------------------------------------------

def bitmap_byte_mask(bit_index):
    """位图基址 0x3F8C6 的位索引 -> (字节偏移, 字节掩码)。"""
    bit_index &= 0xFF
    return bit_index >> 3, 1 << (bit_index & 7)


def setbit_base_d0(bit_index):
    """0xAD0B0 置位助手语义：基址 0x3F8D0，r4 为位索引 -> (字节偏移, 掩码)。"""
    bit_index &= 0xFF
    byte_off = bit_index >> 3
    mask = 1 << (bit_index & 7)
    return byte_off, mask


def ref_bitmap_byte_mask(bit_index):
    """独立参考：按 8 位分字节直接列举。"""
    offset, bit = divmod(bit_index & 0xFF, 8)
    return offset, 1 << bit


def eval_9eaf2_gate(v9a2, v8ed, v8fa, v8c7, r4):
    """0x9EAF2 的两条 bit14 置位路径判定，返回 (路径, 是否置位)。"""
    b7 = (v9a2 & 0x80) != 0
    b6 = (v9a2 & 0x40) != 0
    b4 = (v9a2 & 0x10) != 0
    ed5 = (v8ed & 0x20) != 0
    fa4 = (v8fa & 0x10) != 0
    c14 = (v8c7 & 0x40) != 0
    if b7 or b6:
        if (not ed5) and r4 == 0:
            return "A_skip_ed5_r4_0", False
        if c14:
            return "A_already_bit14", False
        return "A_set_bit14", True
    if not b4:
        return "B_skip_9a2_bit4_0", False
    if (not fa4) and r4 == 0:
        return "B_skip_fa4_r4_0", False
    if c14:
        return "B_already_bit14", False
    return "B_set_bit14", True


def ref_eval_9eaf2_gate(v9a2, v8ed, v8fa, v8c7, r4):
    """独立参考：布尔表达式直接写两条不相交置位条件。"""
    path_a = bool(v9a2 & 0xC0)
    already = bool(v8c7 & 0x40)
    cond_a = path_a and ((v8ed & 0x20) != 0 or r4 != 0) and not already
    cond_b = (not path_a) and bool(v9a2 & 0x10) and ((v8fa & 0x10) != 0 or r4 != 0) and not already
    if cond_a:
        return "set", True
    if cond_b:
        return "set", True
    return "no_set", False


def apply_a1c40(v8d1, v41b0e, v8ed):
    """0xA1C40 门控拷贝：仅 [0x3F8D1] bit5=1 时写 [0x3F9A2]=[0x41B0E] 并置 [0x3F8ED] bit5。"""
    if (v8d1 & 0x20) == 0:
        return None, None
    return (v8ed | 0x20), v41b0e


def bitmap_byte_timeline(rows, addr):
    """从 stw 事件重建单字节随步数（步骤值）的写入时间线。"""
    out = []
    for st, pc, a, sz, old, new in sorted(rows, key=lambda x: x[0]):
        if a <= addr < a + sz:
            sh = 8 * (a + sz - 1 - addr)
            ob = (old >> sh) & 0xFF
            nb = (new >> sh) & 0xFF
            out.append((st, pc, ob, nb))
    return out


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print("[%s] %s" % ("PASS" if ok else "FAIL", name), flush=True)


rep = Rep()


# ---------------------------------------------------------------------------
# 静态解析
# ---------------------------------------------------------------------------

def _insns(rom, lo, hi, base=0x80000):
    """线性反汇编区间，返回 [(pc, mnemonic, body)]。"""
    out = []
    for line in fr_dis.disasm_addr(rom, lo, hi, base):
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pc = int(parts[0], 16)
        except ValueError:
            continue
        body = parts[2].strip()
        mnem = body.split()[0] if body else ""
        out.append((pc, mnem, body))
    return out


def _dmap(rom, lo, hi, base=0x80000):
    out = {}
    for line in fr_dis.disasm_addr(rom, lo, hi, base):
        parts = line.split(None, 2)
        if len(parts) >= 3:
            try:
                out[int(parts[0], 16)] = parts[2].strip()
            except ValueError:
                pass
    return out


def _has(d, pc, *needles):
    t = d.get(pc, "").lower()
    return all(n.lower() in t for n in needles)


def _direct_rmw_setters(ins, target_addr, lookback=8):
    """收集全部 `borl/borh` 写入者：向前回溯最近一次 `ldi ... r0` 必须加载 target_addr。"""
    setters = []
    for i, (pc, mnem, body) in enumerate(ins):
        if mnem not in ("borl", "borh"):
            continue
        found = False
        for j in range(i - 1, max(-1, i - lookback - 1), -1):
            pj, mj, bj = ins[j]
            if mj.startswith("ldi") and bj.rstrip().upper().endswith("R0"):
                if ("#0x%X" % target_addr).upper() in bj.upper():
                    found = True
                break
        if not found:
            continue
        m = re.search(r"#0x([0-9A-Fa-f]+)", body)
        if not m:
            continue
        u = int(m.group(1), 16) & 0xF
        mask = u if mnem == "borl" else (u << 4)
        setters.append((pc, mask, mnem, body))
    return setters


def static_checks():
    rom = Path(FWA).read_bytes()
    base = 0x80000
    d_batch = _dmap(rom, 0x9DAAA, 0x9DB48, base)
    d_gate = _dmap(rom, 0x9EAF2, 0x9EBE0, base)
    d_a1c40 = _dmap(rom, 0xA1C40, 0xA1C68, base)
    d_ad0b0 = _dmap(rom, 0xAD0B0, 0xAD0CC, base)

    # S1: 0x9DAAA 批调度器：0x3F8EA bit5 门 + 18 生产函数 + 尾部 0x9EAF2 + r4=0 复位
    batch_lines = list(d_batch.values())
    call_cnt = sum(1 for v in batch_lines if v.lower().startswith("call"))
    join_all = " ".join(batch_lines).upper()
    producers_present = {hex(t): ("%X" % t) in join_all for t in PRODUCER18}
    s1 = {
        "gate_3f8ea_bit5": _has(d_batch, 0x9DAAC, "#0x3F8EA", "r0")
        and _has(d_batch, 0x9DAB0, "btsth", "#0x2")
        and _has(d_batch, 0x9DAB2, "bne"),
        "branch_target_9db3c": "9DB3C" in d_batch.get(0x9DAB2, "").upper(),
        "branch_skips_r4_zero_ldi": _has(d_batch, 0x9DB3A, "#0x0, r4")
        and _has(d_batch, 0x9DB3C, "#0x9EAF2"),
        "call_count_19": call_cnt == 19,
        "producers_18_present": all(producers_present.values()) and len(producers_present) == 18,
        "tail_call_at_9db40": _has(d_batch, 0x9DB40, "call"),
    }
    rep.static["s1_batch"] = {"items": s1, "call_count": call_cnt,
                              "producers_present": producers_present}
    rep.check(
        "静态 S1：线性反汇编 `0x9DAAA` 在 `0x9DAB0` 以 `btsth #2` 测 `[0x3F8EA]` bit5，命中跳 `0x9DB3C` 会跳过 `0x9DB3A ldi #0,r4`；未跳过路径共 19 次 call，18 个条件生产函数入口全部出现，尾部 `0x9DB3C` 装载并调用 `0x9EAF2`",
        all(s1.values()),
        s1,
    )

    # S2: 0x9EAF2 两条 bit14 置位路径的精确指令序列
    s2 = {
        "entry_3f9a2_bit7_bit6": _has(d_gate, 0x9EAF2, "#0x3F9A2", "r0")
        and _has(d_gate, 0x9EAF6, "btsth", "#0x8")
        and _has(d_gate, 0x9EAF8, "bne")
        and "9EB02" in d_gate.get(0x9EAF8, "").upper()
        and _has(d_gate, 0x9EAFE, "btsth", "#0x4")
        and _has(d_gate, 0x9EB00, "beq")
        and "9EB6C" in d_gate.get(0x9EB00, "").upper(),
        "path_a_ed5_r4_gate": _has(d_gate, 0x9EB02, "#0x3F8ED", "r0")
        and _has(d_gate, 0x9EB06, "btsth", "#0x2")
        and _has(d_gate, 0x9EB08, "bne")
        and "9EB0E" in d_gate.get(0x9EB08, "").upper()
        and _has(d_gate, 0x9EB0A, "cmp", "#0x0, r4")
        and _has(d_gate, 0x9EB0C, "beq")
        and "9EBDE" in d_gate.get(0x9EB0C, "").upper(),
        "path_a_already_and_set": _has(d_gate, 0x9EB0E, "#0x3F8C7", "r0")
        and _has(d_gate, 0x9EB12, "btsth", "#0x4")
        and _has(d_gate, 0x9EB14, "bne")
        and "9EBDE" in d_gate.get(0x9EB14, "").upper()
        and _has(d_gate, 0x9EB5E, "#0x3F8C7", "r0")
        and _has(d_gate, 0x9EB62, "borh", "#0x4")
        and _has(d_gate, 0x9EB64, "#0x3F255", "r0")
        and _has(d_gate, 0x9EB68, "borh", "#0x4"),
        "path_b_3f9a2_bit4": _has(d_gate, 0x9EB6C, "#0x3F9A2", "r0")
        and _has(d_gate, 0x9EB70, "btsth", "#0x1")
        and _has(d_gate, 0x9EB72, "beq")
        and "9EBDE" in d_gate.get(0x9EB72, "").upper(),
        "path_b_3f8fa_r4_gate": _has(d_gate, 0x9EB74, "#0x3F8FA", "r0")
        and _has(d_gate, 0x9EB78, "btsth", "#0x1")
        and _has(d_gate, 0x9EB7A, "bne")
        and "9EB80" in d_gate.get(0x9EB7A, "").upper()
        and _has(d_gate, 0x9EB7C, "cmp", "#0x0, r4")
        and _has(d_gate, 0x9EB7E, "beq")
        and "9EBDE" in d_gate.get(0x9EB7E, "").upper(),
        "path_b_clear_and_set": _has(d_gate, 0x9EB80, "#0x3F8C7", "r0")
        and _has(d_gate, 0x9EB84, "btsth", "#0x4")
        and _has(d_gate, 0x9EB86, "bne")
        and "9EBDE" in d_gate.get(0x9EB86, "").upper()
        and _has(d_gate, 0x9EBC0, "#0x3F9A4", "r12")
        and _has(d_gate, 0x9EBC4, "stb")
        and _has(d_gate, 0x9EBC6, "#0x3F9A5", "r12")
        and _has(d_gate, 0x9EBCA, "stb")
        and _has(d_gate, 0x9EBCC, "#0x3F8FA", "r0")
        and _has(d_gate, 0x9EBD0, "bandh", "#0xE")
        and _has(d_gate, 0x9EBD6, "borh", "#0x4")
        and _has(d_gate, 0x9EBDC, "borh", "#0x4")
        and _has(d_gate, 0x9EBDE, "ret"),
    }
    rep.static["s2_9eaf2"] = s2
    rep.check(
        "静态 S2：`0x9EAF2` 逐指令核验两条 bit14 置位路径——Path A（`[0x3F9A2]` bit7/6）需 `[0x3F8ED]` bit5 或 r4!=0、未已置位后 `0x9EB62 borh #4` 置 `0x3F8C7` bit6；Path B（`[0x3F9A2]` bit4）需 `[0x3F8FA]` bit4 或 r4!=0、清 `0x3F9A4/5` 与 `0x3F8FA` bit4 后 `0x9EBD6 borh #4` 置位；且两条路径均先检查 bit14 已置则返回",
        all(s2.values()),
        s2,
    )

    # S3: 上游 0xA1C40 门控与 0xAD0B0 位索引助手
    s3 = {
        "a1c40_checks_3f8d1_bit5": _has(d_a1c40, 0xA1C40, "#0x3F8D1", "r0")
        and _has(d_a1c40, 0xA1C44, "btsth", "#0x2")
        and _has(d_a1c40, 0xA1C46, "beq")
        and "A1C66" in d_a1c40.get(0xA1C46, "").upper(),
        "a1c40_copies_41b0e_to_3f9a2": _has(d_a1c40, 0xA1C48, "#0x41B0E", "r12")
        and _has(d_a1c40, 0xA1C4C, "ldub")
        and _has(d_a1c40, 0xA1C4E, "#0x3F9A2", "r12")
        and _has(d_a1c40, 0xA1C52, "stb"),
        "a1c40_sets_3f8ed_bit5": _has(d_a1c40, 0xA1C54, "#0x3F24F", "r0")
        and _has(d_a1c40, 0xA1C5A, "#0x3F8ED", "r0")
        and _has(d_a1c40, 0xA1C5E, "borh", "#0x2"),
        "ad0b0_base_d0_and_index_math": _has(d_ad0b0, 0xAD0B0, "#0x3F8D0", "r5")
        and _has(d_ad0b0, 0xAD0B8, "mov", "r4, r0")
        and _has(d_ad0b0, 0xAD0BA, "asr", "#0x3")
        and _has(d_ad0b0, 0xAD0BC, "add")
        and _has(d_ad0b0, 0xAD0BE, "#0x7", "r1")
        and _has(d_ad0b0, 0xAD0C0, "and")
        and _has(d_ad0b0, 0xAD0C4, "#0x1", "r5")
        and _has(d_ad0b0, 0xAD0C6, "lsl")
        and _has(d_ad0b0, 0xAD0CA, "orb"),
    }
    rep.static["s3_upstream"] = s3
    rep.check(
        "静态 S3：`0xA1C40` 仅在 `[0x3F8D1]` bit5（`btsth #2`）为 1 时把 `[0x41B0E]` 经 `0xA1C4C/0xA1C52` 拷入 `0x3F9A2` 并置 `[0x3F8ED]` bit5（`0xA1C5E borh #2`）；`0xAD0B0` 以 `0x3F8D0` 为基址、r4 位索引经 `>>3` 选字节与 `1<<(r4&7)` 选掩码后 `orb` 写回",
        all(s3.values()),
        s3,
    )

    # S4: 线性反汇编直接地址扫描：bit14 仅 3 写者、bit31 无置位者
    ins = _insns(rom, 0x80000, 0x128000, base)
    set_3f8c9 = _direct_rmw_setters(ins, 0x3F8C9)
    set_3f8c7 = _direct_rmw_setters(ins, 0x3F8C7)
    m9 = sorted({m for _, m, _, _ in set_3f8c9})
    m7 = sorted({m for _, m, _, _ in set_3f8c7})
    pcs_3f8c9 = sorted({pc for pc, _, _, _ in set_3f8c9})
    bit14_pcs = sorted({pc for pc, m, _, _ in set_3f8c7 if m == 0x40})
    s4 = {
        "3f8c9_masks_exact_24_to_29": m9 == [0x01, 0x02, 0x04, 0x08, 0x10, 0x20],
        "3f8c9_no_bit31_0x80": (0x80 not in m9) and (0x40 not in m9),
        "3f8c9_setter_count_6": len(set_3f8c9) == 6,
        "3f8c9_pcs": pcs_3f8c9 == [0x90AF8, 0x9FCEA, 0x9FDB2, 0xA22FE, 0xA25D8, 0xA3AEC],
        "bit14_only_888a2_9eb62_9ebd6": bit14_pcs == [0x888A2, 0x9EB62, 0x9EBD6],
        "bit14_mask_0x40_present": 0x40 in m7,
    }
    rep.static["s4_direct_bitmap"] = {
        "items": s4,
        "set_3f8c9": [{"pc": hex(pc), "mask": hex(m), "mnem": mn, "body": body}
                       for pc, m, mn, body in set_3f8c9],
        "set_3f8c7_count": len(set_3f8c7),
        "bit14_pcs": [hex(p) for p in bit14_pcs],
        "masks_3f8c9": [hex(x) for x in m9],
    }
    rep.check(
        "静态 S4：线性反汇编（0x80000–0x128000）回溯 `ldi ... r0` 判定所有 `borl/borh` 直接写入者：`0x3F8C9` 仅 6 个置位掩码 `{0x01,0x02,0x04,0x08,0x10,0x20}`（bit24..29，对应 0x90AF8/0x9FCEA/0x9FDB2/0xA22FE/0xA25D8/0xA3AEC），无 bit30/bit31（0x40/0x80）置位者；`0x3F8C7` 的 bit14（0x40）置位者恰为 0x888A2/0x9EB62/0x9EBD6",
        all(s4.values()),
        s4,
    )

    # S5: 纯函数边界/真值表/反事实非恒真
    bad_bm = 0
    for i in range(256):
        if bitmap_byte_mask(i) != ref_bitmap_byte_mask(i):
            bad_bm += 1
    idx13 = setbit_base_d0(13)
    obs_idx = [8, 9, 11, 12]
    obs_masks = [setbit_base_d0(i)[1] for i in obs_idx]
    bad_gate = 0
    true_cnt = 0
    false_cnt = 0
    total_vec = 0
    for v9a2_bits in range(8):
        v9a2 = ((v9a2_bits & 1) << 7) | (((v9a2_bits >> 1) & 1) << 6) | (((v9a2_bits >> 2) & 1) << 4)
        for v8ed_bits in range(2):
            v8ed = 0x20 if v8ed_bits else 0
            for v8fa_bits in range(2):
                v8fa = 0x10 if v8fa_bits else 0
                for c14 in range(2):
                    v8c7 = 0x40 if c14 else 0
                    for r4nz in range(2):
                        r4 = 1 if r4nz else 0
                        path, wr = eval_9eaf2_gate(v9a2, v8ed, v8fa, v8c7, r4)
                        rp, rw = ref_eval_9eaf2_gate(v9a2, v8ed, v8fa, v8c7, r4)
                        total_vec += 1
                        if bool(wr) != bool(rw):
                            bad_gate += 1
                        if wr:
                            true_cnt += 1
                        else:
                            false_cnt += 1
                        if wr and path.startswith("A_"):
                            if rp != "set":
                                bad_gate += 1
                        if wr and path.startswith("B_"):
                            if rp != "set" or path != "B_set_bit14":
                                bad_gate += 1
    # 反事实链：自然态全 0 -> 不置位；仅 [0x3F8D1] bit5=1 且 [0x41B0E]=0x80 -> 置位
    nat_nd, nat_9a2 = apply_a1c40(0x00, 0x80, 0xD8)   # key 0x3F8D1=0x00 in natural run
    nat_path, nat_wr = eval_9eaf2_gate(0x00, 0xD8, 0x00, 0x00, 0)
    cf_8ed, cf_9a2 = apply_a1c40(0x20, 0x80, 0xD8)
    cf_path, cf_wr = eval_9eaf2_gate(cf_9a2, cf_8ed, 0x00, 0x00, 0)
    cf2_8ed, cf2_9a2 = apply_a1c40(0x20, 0x00, 0xD8)
    cf2_path, cf2_wr = eval_9eaf2_gate(cf2_9a2, cf2_8ed, 0x00, 0x00, 0)
    cf3_path, cf3_wr = eval_9eaf2_gate(0x00, 0x00, 0x00, 0x00, 1)
    s5 = {
        "bitmap_map_256_zero_mismatch": bad_bm == 0,
        "setbit_idx13_is_byte1_0x20": idx13 == (1, 0x20),
        "observed_idx_8_9_11_12_no_bit5": obs_masks == [0x01, 0x02, 0x08, 0x10]
        and all((m & 0x20) == 0 for m in obs_masks),
        "gate_truth_table_zero_mismatch": bad_gate == 0 and total_vec == 128,
        "truth_table_nonconstant": true_cnt > 0 and false_cnt > 0,
        "flow_natural_no_copy_false": nat_nd is None and nat_9a2 is None and not nat_wr,
        "flow_cf_bit5_and_0x80_sets_bit14": cf_8ed == 0xF8 and cf_9a2 == 0x80
        and cf_wr and cf_path == "A_set_bit14",
        "flow_cf_bit5_zero_byte_still_false": cf2_8ed == 0xF8 and cf2_9a2 == 0
        and not cf2_wr,
        "flow_cf_r4_alone_still_false": not cf3_wr,
    }
    rep.static["s5_pure"] = {
        "items": s5, "total_vectors": total_vec, "true_cases": true_cnt,
        "false_cases": false_cnt, "gate_mismatches": bad_gate,
        "idx13": list(idx13), "observed_masks": [hex(x) for x in obs_masks],
        "cf_path": cf_path, "cf2_path": cf2_path, "cf3_path": cf3_path,
    }
    rep.check(
        "静态 S5：纯函数 `bitmap_byte_mask` 256 向量 0 失配；`setbit_base_d0(13)` 得 `(1,0x20)` 而自然观测索引 8/9/11/12 掩码 `{0x01,0x02,0x08,0x10}` 均无 bit5；`eval_9eaf2_gate` 对 128 组相关位组合与独立布尔参考 0 失配且 True/False 均出现；反事实链自然态（`0x3F8D1` bit5=0）不拷贝不置位、补上 bit5=1+`0x41B0E=0x80` 才走 Path A 置位、仅 bit5=1 而 `0x41B0E=0` 仍不置位、`r4=1` 单独也不置位",
        all(s5.values()),
        s5,
    )


# ---------------------------------------------------------------------------
# 动态真实 QEMU 运行（纯只读 reglog + 宽 stw，不改模型/不注入 RAM 或 flag）
# ---------------------------------------------------------------------------

def _clean_globals(pcs, max_log=500000):
    ag = r253.p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += ["-global", "fr-cpu.reglog-max=%d" % max_log]
    return ag


def _run_bridge(runtime_b=60.0):
    label = "late12_broad"
    a_pcs = (0x9DAAA, 0x9EAF2, 0xA1C4E)
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({
        "D300_A_D582": "1", "D300_A_DMA208": "1", "D300_A_DMA208_DELAY_US": "20000",
        "D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1", "D300_A_FRT_BE_PERIOD_US": "1000",
        "D300_A_SER560": "1", "D300_A_SER560_LOG": "1", "D300_A_SER560_DELAY_US": "200",
        "D300_A_EXTINT": "1", "D300_A_EXTINT_DRV": "1", "D300_A_EXTINT_DRV_MASK": "0x08",
        "D300_A_EXTINT_DRV_HALF_US": "1000",
        "D300_A_UART3_TX_IRQ": "0", "D300_A_TICK2": "0", "D300_TIMER2_MAX": "0",
        "D300_A_FRT_BE_LATCH": "1",
    })
    ag = _clean_globals(a_pcs)
    ag += [
        "-global", "fr-cpu.stw-addr=0x%X" % BITMAP_BASE,
        "-global", "fr-cpu.stw-len=256",
        "-global", "fr-cpu.stw-max=600000",
    ]
    br = r253.SpiDuplexBridge(
        QEMU, FWA, FWB, runtime_b=runtime_b,
        reg_pc="0x%X" % a_pcs[0], a_globals=ag, watch_a=wa, watch_b=wb,
        a_uart1_late_pairs=12,
        a_uart1_late_start_s=12.0,
        a_uart1_late_period_s=2.0,
    )
    r = br.run(label=label)
    return r


def _count_reg_pcs(la, pcs):
    cnt = {pc: 0 for pc in pcs}
    for line in la:
        m = r243.p124.REG_RE.search(line)
        if m:
            pc = int(m.group(1), 16)
            if pc in cnt:
                cnt[pc] += 1
    return cnt


def dynamic_checks():
    # 宿主机上并行任务可能占满 CPU，导致 40 s 墙钟内 A 侧固件推进不足；分两次尝试加长
    # 运行窗口直到自然运行至少完成 1 批 0x9DAAA→0x9EAF2，仍不注入任何事件。
    r = None
    used_runtime = 0.0
    la = []
    for rt in (60.0, 90.0):
        r = _run_bridge(rt)
        used_runtime = rt
        la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
        cnt = _count_reg_pcs(la, (0x9DAAA, 0x9EAF2))
        if cnt[0x9DAAA] >= 1 and cnt[0x9DAAA] == cnt[0x9EAF2]:
            break

    # reglog 解析
    per = {0x9DAAA: [], 0x9EAF2: [], 0xA1C4E: []}
    for line in la:
        m = r243.p124.REG_RE.search(line)
        if not m:
            continue
        pc = int(m.group(1), 16)
        if pc not in per:
            continue
        steps = int(m.group(5))
        r4m = REG_R4_RE.search(line)
        r4 = int(r4m.group(1), 16) if r4m else -1
        per[pc].append((steps, r4))
    v23 = sum(1 for l in la if "受理中断 vec=0x23 " in l)
    raise23 = sum(1 for l in la if "FR-A-UART[0x00080]: raise RX IRQ vec=0x23" in l)
    rx80 = sum(1 for l in la if "FR-A-UART[0x00080]: rx 0x" in l)

    # stw 解析与宽字节时间线
    rows = []
    for line in la:
        m = STW_RE.search(line)
        if m:
            rows.append((
                int(m.group(6)), int(m.group(1), 16), int(m.group(2), 16),
                int(m.group(3)), int(m.group(4), 16), int(m.group(5), 16),
            ))
    targets = {
        "3F8C6": 0x3F8C6, "3F8C7": 0x3F8C7, "3F8C9": 0x3F8C9,
        "3F8D1": 0x3F8D1, "3F8EA": 0x3F8EA, "3F8ED": 0x3F8ED,
        "3F8FA": 0x3F8FA, "3F9A2": 0x3F9A2, "3F9A3": 0x3F9A3,
    }
    tls = {k: bitmap_byte_timeline(rows, a) for k, a in targets.items()}
    final_vals = {k: (v[-1][3] if v else 0) for k, v in tls.items()}
    writer_pcs = {
        k: sorted({hex(pc) for _, pc, _, _ in v if pc != 0x80518})
        for k, v in tls.items()
    }
    nonboot_writes = {
        k: sum(1 for _, pc, _, _ in v if pc != 0x80518) for k, v in tls.items()
    }
    bit14_rows = [e for e in rows if e[1] in (0x9EB62, 0x9EBD6, 0x888A2)]
    bit31_set_rows = 0
    for st, pc, a, sz, old, new in rows:
        if a <= 0x3F8C9 < a + sz:
            sh = 8 * (a + sz - 1 - 0x3F8C9)
            nb = (new >> sh) & 0xFF
            if nb & 0x80:
                bit31_set_rows += 1

    # 恢复 0x3F8D1 的 0xAD0CA 写入索引集合（由 old/new 差推导）
    idx_seen = set()
    for st, pc, old, new in tls["3F8D1"]:
        if pc != 0xAD0CA:
            continue
        # 只观测新增位（置位助手只 orb；自清由其他写者负责）
        for b in range(8):
            if (new & (1 << b)) and not (old & (1 << b)):
                idx_seen.add(8 + b)

    d9, d9e, d1c = per[0x9DAAA], per[0x9EAF2], per[0xA1C4E]
    deltas = []
    if len(d9) == len(d9e):
        for (s0, _), (s1, _) in zip(d9, d9e):
            if s1 > s0:
                deltas.append(s1 - s0)
    r4_at_tail = sorted({r4 for _, r4 in d9e})

    rep.dynamic["run"] = {
        "label": r.get("label"), "phase": r.get("phase"), "error": r.get("error"),
        "runtime_b": used_runtime, "b_count": r.get("b_count"),
        "counts": {"0x9daaa": len(d9), "0x9eaf2": len(d9e), "0xa1c4e": len(d1c)},
        "steps_9daaa": [s for s, _ in d9],
        "steps_9eaf2": [s for s, _ in d9e],
        "step_deltas": deltas,
        "r4_at_9eaf2": r4_at_tail,
        "v23": v23, "raise23": raise23, "rx80": rx80,
        "final_hex": {k: hex(v) for k, v in final_vals.items()},
        "nonboot_writes": nonboot_writes,
        "writer_pcs": writer_pcs,
        "ad0ca_idx_seen": sorted(idx_seen),
        "bit14_writer_rows": len(bit14_rows),
        "bit31_set_rows": bit31_set_rows,
        "tl_counts": {k: len(v) for k, v in tls.items()},
    }

    # D1: 批次调用链 + r4=0 + 数据面守恒
    d1 = (
        r.get("phase") == "spi" and r.get("error") is None
        and len(d9) == len(d9e) and len(d9) >= 1
        and len(d9e) == len(deltas) and all(0 < d < 20000 for d in deltas)
        and r4_at_tail == [0]
        and len(d1c) == 0
        and v23 >= 1 and v23 == raise23 and rx80 == 38
    )
    rep.check(
        "动态 D1：真实 QEMU late12 宽 stw 运行中 `0x9DAAA` 与 `0x9EAF2` 执行次数严格相等且 >=1（同批成对）、每对步数差 0<delta<20000、每次 `0x9EAF2` 入口 r4 严格为 0、`0xA1C4E` 0 次进入；UART1 rx80 严格 38 且 vec 0x23 受理==raise RX IRQ 且 >=1",
        d1,
        {
            "counts": {"0x9daaa": len(d9), "0x9eaf2": len(d9e), "0xa1c4e": len(d1c)},
            "deltas": deltas[:12], "r4_at_9eaf2": r4_at_tail,
            "v23": v23, "raise23": raise23, "rx80": rx80,
        },
    )

    # D2: 0x9EAF2 双路径门控字节在自然运行中全部卡死
    d2 = (
        nonboot_writes["3F9A2"] == 0
        and final_vals["3F9A2"] == 0
        and nonboot_writes["3F8FA"] == 0
        and final_vals["3F8FA"] == 0
        and all((nb & 0x20) == 0 for _, _, _, nb in tls["3F8D1"])
        and all((nb & 0x20) == 0 for _, _, _, nb in tls["3F8ED"])
        and all((nb & 0x20) == 0 for _, _, _, nb in tls["3F8EA"])
        and all((nb & 0x40) == 0 for _, _, _, nb in tls["3F8C7"])
    )
    rep.check(
        "动态 D2：同运行宽 stw 证明 `0x3F9A2`/`0x3F8FA` 除启动初始化外 0 次非启动写入且全程 0；`0x3F8D1`、`0x3F8ED`、`0x3F8EA` 的时间线所有写入后值 bit5（0x20）均为 0；`0x3F8C7` 的时间线所有写入后值 bit14（0x40）均为 0——`0x9EAF2` Path A（需 0x3F9A2 bit7/6）与 Path B（需 0x3F9A2 bit4）均缺必要前置位",
        d2,
        {
            "nonboot_writes": nonboot_writes,
            "final_hex": {k: hex(final_vals[k]) for k in ("3F8D1", "3F8EA", "3F8ED", "3F8FA", "3F9A2", "3F8C7")},
            "tl_3f8d1": [(hex(p), hex(ob), hex(nb)) for _, p, ob, nb in tls["3F8D1"]],
            "tl_3f8ed": [(hex(p), hex(ob), hex(nb)) for _, p, ob, nb in tls["3F8ED"]],
            "tl_3f8c7": [(hex(p), hex(ob), hex(nb)) for _, p, ob, nb in tls["3F8C7"]],
        },
    )

    # D3: bit14 写者缺席 + bit31 零写
    d3 = (
        len(bit14_rows) == 0
        and nonboot_writes["3F8C7"] >= 0
        and bit31_set_rows == 0
        and all((nb & 0x80) == 0 for _, _, _, nb in tls["3F8C9"])
        and set(writer_pcs["3F8C7"]).issubset({"0x9e88e", "0x9eae8", "0xacfe6"})
        and set(writer_pcs["3F8C9"]).issubset({"0x9fcea", "0xacfe6"})
    )
    rep.check(
        "动态 D3：同运行位图 `0x3F8C7` 的写者 PC 仅限 `0x9E88E`/`0x9EAE8`/`0xACFE6`（bit8/bit12 置位与清位），bit14 三个静态写者 `0x9EB62`/`0x9EBD6`/`0x888A2` 的行数为 0 且 bit14 恒 0；位图 `0x3F8C9` 的写者 PC 仅限 `0x9FCEA`/`0xACFE6`（bit24 置位与清位），所有写入后值 bit7（0x80，bit31）恒 0 且置 bit7 写事件为 0",
        d3,
        {
            "bit14_writer_rows": len(bit14_rows),
            "bit31_set_rows": bit31_set_rows,
            "writer_pcs_3f8c7": writer_pcs["3F8C7"],
            "writer_pcs_3f8c9": writer_pcs["3F8C9"],
        },
    )

    # D4: 0x3F8D1 bit5 缺口定位：0xAD0CA 仅写 idx 8/9/11/12 的非空子集，无 idx 13
    d4 = (
        len(tls["3F8D1"]) >= 1
        and len(idx_seen) >= 1
        and set(idx_seen).issubset({8, 9, 11, 12})
        and 13 not in idx_seen
        and set(writer_pcs["3F8D1"]).issubset({"0xad0ca", "0xa1bca", "0xa1c3c"})
        and len(d1c) == 0
    )
    rep.check(
        "动态 D4：`0x3F8D1` 写入时间线仅来自 `0xAD0CA`（置位助手）与 `0xA1BCA`/`0xA1C3C`（清位），`0xAD0CA` 通过 old→new 新增位反推的位索引集合是 `{8,9,11,12}` 的非空子集且不含 bit5 所需的索引 13；结合 `0xA1C4E` 0 次进入，证明上游 `0x3F8D1` bit5 事件源缺失是 `0x3F9A2`/`0x3F8ED` bit5 与 bit14 的死锁根因",
        d4,
        {"ad0ca_idx_seen": sorted(idx_seen), "writer_pcs_3f8d1": writer_pcs["3F8D1"],
         "a1c4e_count": len(d1c)},
    )

    # D5: 动态实测值回灌纯函数：自然态为 false，两个反事实证明判定非恒真
    # 取最终门控字节（若启动/运行后仍为 0）与实测 0x3F8ED 无 bit5 状态
    nat9a2 = final_vals["3F9A2"]
    nat8ed = final_vals["3F8ED"] & ~0x20
    nat8fa = final_vals["3F8FA"]
    nat8c7 = final_vals["3F8C7"] & ~0x40
    nat_path, nat_writes = eval_9eaf2_gate(nat9a2, nat8ed, nat8fa, nat8c7, 0)
    cf_8ed, cf_9a2 = apply_a1c40(0x20, 0x80, nat8ed)
    cf_path, cf_writes = eval_9eaf2_gate(cf_9a2, cf_8ed, nat8fa, nat8c7, 0)
    d5 = (
        (not nat_writes)
        and nat_path.startswith("B_skip_9a2_bit4")
        and cf_8ed is not None and (cf_8ed & 0x20) != 0 and cf_9a2 == 0x80
        and cf_writes and cf_path == "A_set_bit14"
    )
    rep.check(
        "动态 D5：把同运行实测终态门控字节（`0x3F9A2=0`、`0x3F8FA=0`、`0x3F8ED` 无 bit5、`0x3F8C7` 无 bit14、r4=0）回灌纯函数得 `B_skip_9a2_bit4` 不置位；同一实测状态仅补 `0x3F8D1` bit5=1 与 `0x41B0E=0x80` 经 `apply_a1c40` 后即转 `A_set_bit14`——证明判定逻辑与动态零位图结论非同义反复且锁定了缺失上游事件",
        d5,
        {"natural": [nat9a2, nat8ed, nat8fa, nat8c7, nat_path, bool(nat_writes)],
         "counterfactual": [hex(cf_8ed), hex(cf_9a2), cf_path, bool(cf_writes)]},
    )


def main():
    for p in (QEMU, FWA, FWB):
        if not os.path.exists(p):
            print("MISSING %s" % p, file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    n_pass = sum(1 for c in rep.checks if c["ok"])
    n_fail = len(rep.checks) - n_pass
    out = {
        "round": 257,
        "probe": os.path.basename(__file__),
        "pass": n_pass, "fail": n_fail, "total": len(rep.checks),
        "checks": rep.checks,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print("SUMMARY %d/%d PASS, %d FAIL" % (n_pass, len(rep.checks), n_fail), flush=True)
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
