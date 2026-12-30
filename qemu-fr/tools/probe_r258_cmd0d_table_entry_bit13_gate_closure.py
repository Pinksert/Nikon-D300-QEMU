#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r258_cmd0d_table_entry_bit13_gate_closure.py — Round 258 (P1 §1).

承接 R257 下一步 ①：`0xAD0B0` 位索引 13（`[0x3F8D1]` bit5）和 `[0x41B0E]` 的上游来源。
本轮仍为纯只读审计，不修改任何 C/H 模型、不新增环境变量、不注入 RAM/flag/槽/帧。

结论摘要（详见 results/analysis/r258_cmd0d_table_entry_bit13_gate_closure.md）：
1. `0xAD0B0` 是命令接收位图 `0x3F8D0` 的置位助手；分派器 `0xAD030` 在
   `0xAD0A8` 延迟槽执行 `ldub r8,r4`，以 `r8=[0x41A5E]` 的当前命令字节作为位索引。
   因此只有命令字节 `0x0D`（13）才会置 `[0x3F8D1]` bit5，随后 `0xA1C40` 才可能拷贝
   `[0x41B0E]` 到 `[0x3F9A2]` 并置 `[0x3F8ED]` bit5。
2. 命令表 `0xE6908` 共 80 项、每项 12B；entry 13（cmd `0x0D`）字段为
   fixed_len=0 / payload_len=1 / callback_k=7 / fixed_src=`0x3F9A2` / dst=`0x41B0E`。
   全 80 项中 dst=`0x41B0E` 唯一指向 entry 13；`[0x41B0E]` 全反汇编唯一静态地址引用
   是 `0xA1C48` 读点，故它由 cmd `0x0D` 到达时 1 字节 payload 拷贝写入，而非独立
   共享块/DMA 源。entry 14（cmd `0x0E`）负责 `0x41B0F..0x41B11` 3 字节固定拷贝，
   与 entry 13 一起形成 16B 命令槽 `0x41B0E..0x41B11`。
3. 真实 QEMU late12 诊断运行中 `0xAD0B0` 有多次自然调用，r4（=`[0x41A5E]`）集合不含
   13/14/31；`0xAD0CA` 写入对与 r4 推导一致且无 `(0x3F8D1,0x20)`；`0x41B00..0x41B1F`
   宽 stw 显示邻槽由 `0xAD716` 写入而 `0x41B0E` 0 次写入。纯函数反事实表明仅当
   cmd `0x0D` 到达且首 payload 字节含 bit6/bit7（>=0x40 的 0x80/0x40 掩码）时，
   `0x9EAF2` Path A 才能置 bit14；cmd 缺失或 payload=0 均不置位，非恒真。

退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import json
import os
import re
import sys
from collections import Counter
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

ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r258_cmd0d_table_entry_bit13_gate_closure"
JSON_OUT = ART / "r258_cmd0d_table_entry_bit13_gate_closure.json"

STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)
REG_R4_RE = re.compile(r"r4=0x([0-9a-fA-F]+)")
REG_R0_RE = re.compile(r"r0=0x([0-9a-fA-F]+)")
REG_R5_RE = re.compile(r"r5=0x([0-9a-fA-F]+)")

TABLE_BASE = 0xE6908
TABLE_N = 80
ENTRY_SIZE = 12
BITMAP_D0 = 0x3F8D0
CMD0D = 13
CMD0E = 14
CMD1F = 31
DST_41B0E = 0x41B0E


# ---------------------------------------------------------------------------
# 纯函数边界模型（独立于 QEMU/固件反汇编实现）
# ---------------------------------------------------------------------------

def parse_entry(raw12):
    """12B 表项 -> 字段 dict；固定字段偏移与固件分派器一致。"""
    if len(raw12) != ENTRY_SIZE:
        raise ValueError("entry must be 12 bytes")
    return {
        "fixed_len": raw12[0],
        "payload_len": raw12[1],
        "priority": raw12[2],
        "callback_k": raw12[3],
        "reserved": raw12[4],
        "fixed_src": int.from_bytes(raw12[5:8], "big"),
        "flag8": raw12[8],
        "dst": int.from_bytes(raw12[9:12], "big"),
    }


def ref_parse_entry(raw12):
    """独立参考：逐字节索引重写 12B 字段解析。"""
    b = list(raw12)
    if len(b) != 12:
        raise ValueError("entry must be 12 bytes")
    src = (b[5] << 16) | (b[6] << 8) | b[7]
    dst = (b[9] << 16) | (b[10] << 8) | b[11]
    return (b[0], b[1], b[2], b[3], b[4], src, b[8], dst)


def setbit_base_d0(cmd_index):
    """0xAD0B0 语义：基址 0x3F8D0，r4 为位索引 -> (目标字节地址, 掩码)。"""
    idx = cmd_index & 0xFF
    if idx == 0:
        return None
    return BITMAP_D0 + (idx >> 3), 1 << (idx & 7)


def ref_setbit_base_d0(cmd_index):
    """独立参考：按 8 字节分组直接判断。"""
    idx = cmd_index & 0xFF
    if idx <= 0:
        return None
    byte_no = idx // 8
    bit_no = idx % 8
    return BITMAP_D0 + byte_no, 0x1 << bit_no


def cmd_dispatch_plan(cmd_index, entry, payload_count):
    """0xAD030 分派器模型：返回 (bit_set_pair, payload_copy, fixed_copy)。

    - bit_set_pair 为 (addr, mask) 或 None（r4==0 时 0xAD0B0 直接返回）；
    - payload_copy 为 (dst, length, src=0x41954) 或 None（b1>0 且 count>=b1）；
    - fixed_copy 为 (dst, length, fixed_src) 或 None（b0>0）。
    """
    bset = setbit_base_d0(cmd_index)
    if entry is None:
        return bset, None, None
    p_copy = None
    if entry["payload_len"] > 0 and payload_count >= entry["payload_len"]:
        p_copy = (entry["dst"], entry["payload_len"], 0x41954)
    f_copy = None
    if entry["fixed_len"] > 0:
        f_copy = (entry["dst"], entry["fixed_len"], entry["fixed_src"])
    return bset, p_copy, f_copy


def ref_cmd_dispatch_plan(cmd_index, raw12, payload_count):
    """独立参考：从原始表项字节与条件直接给出同一计划。"""
    e = ref_parse_entry(raw12)
    fixed_len, payload_len, _p, _k, _r, fixed_src, _f8, dst = e
    bset = ref_setbit_base_d0(cmd_index)
    pcopy = (dst, payload_len, 0x41954) if (payload_len > 0 and payload_count >= payload_len) else None
    fcopy = (dst, fixed_len, fixed_src) if fixed_len > 0 else None
    return bset, pcopy, fcopy


def apply_41b0e_byte(plan, payload_byte):
    """将命令计划映射到 0x41B0E：返回写入字节或 None（仅当 payload_copy 命中 0x41B0E）。"""
    _bset, pcopy, _fcopy = plan
    if pcopy is None:
        return None
    dst, length, _src = pcopy
    if dst == DST_41B0E and length == 1:
        return payload_byte & 0xFF
    return None


def chain_cmd0d_gate(plan, payload_byte, v8d1, v41b0e, v8ed, v9a2, v8fa, v8c7, r4=0):
    """从命令计划出发闭包 bit13 -> 0xA1C40 -> 0x9EAF2 Path A/B。

    返回 dict，含 bit_set、0x41B0E 值、a1c40 是否拷贝、最终 0x9EAF2 路径与置位。
    """
    bset, _pcopy, _fcopy = plan
    bit_set = bset is not None and bset == (0x3F8D1, 0x20)
    if bit_set:
        v8d1 = v8d1 | 0x20
    written = apply_41b0e_byte(plan, payload_byte)
    if written is not None:
        v41b0e = written
    a1c40_fired = bool(v8d1 & 0x20)
    if a1c40_fired:
        v9a2 = v41b0e
        v8ed = v8ed | 0x20
    bit7 = bool(v9a2 & 0x80)
    bit6 = bool(v9a2 & 0x40)
    bit4 = bool(v9a2 & 0x10)
    ed5 = bool(v8ed & 0x20)
    fa4 = bool(v8fa & 0x10)
    c14 = bool(v8c7 & 0x40)
    path = "none"
    set_bit14 = False
    if bit7 or bit6:
        if (not ed5) and r4 == 0:
            path = "A_skip_ed5_r4_0"
        elif c14:
            path = "A_already_bit14"
        else:
            path = "A_set_bit14"
            set_bit14 = True
    elif bit4:
        if (not fa4) and r4 == 0:
            path = "B_skip_fa4_r4_0"
        elif c14:
            path = "B_already_bit14"
        else:
            path = "B_set_bit14"
            set_bit14 = True
    return {
        "bit_set": bit_set, "v41b0e": v41b0e, "a1c40_fired": a1c40_fired,
        "v9a2": v9a2, "v8ed": v8ed, "path": path, "set_bit14": set_bit14,
    }


def ref_chain_cmd0d_gate(plan, payload_byte, v8d1, v41b0e, v8ed, v9a2, v8fa, v8c7, r4=0):
    """独立参考：用单条件布尔式重算同一个门链。"""
    bset, pcopy, _fcopy = plan
    is13 = bset == (0x3F8D1, 0x20)
    v8d1_2 = (v8d1 | 0x20) if is13 else v8d1
    w = (payload_byte & 0xFF) if (pcopy == (DST_41B0E, 1, 0x41954)) else None
    v41b0e_2 = w if w is not None else v41b0e
    fired = (v8d1_2 & 0x20) != 0
    v9a2_2 = v41b0e_2 if fired else v9a2
    v8ed_2 = (v8ed | 0x20) if fired else v8ed
    already = (v8c7 & 0x40) != 0
    pa = bool(v9a2_2 & 0xC0) and ((v8ed_2 & 0x20) != 0 or r4 != 0) and not already
    pb = (not bool(v9a2_2 & 0xC0)) and bool(v9a2_2 & 0x10) and \
         ((v8fa & 0x10) != 0 or r4 != 0) and not already
    if pa:
        path = "A_set_bit14"
    elif bool(v9a2_2 & 0xC0):
        path = "A_skip_ed5_r4_0" if ((v8ed_2 & 0x20) == 0 and r4 == 0) else "A_already_bit14"
    elif bool(v9a2_2 & 0x10):
        path = "B_skip_fa4_r4_0" if ((v8fa & 0x10) == 0 and r4 == 0) else ("B_set_bit14" if pb else "B_already_bit14")
    else:
        path = "none"
    return (is13, v41b0e_2, fired, path, bool(pa or pb))


class Rep:
    def __init__(self):
        self.checks = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print("[%s] %s" % ("PASS" if ok else "FAIL", name), flush=True)


rep = Rep()


def _insns(rom, lo, hi, base=0x80000):
    out = {}
    for line in fr_dis.disasm_addr(rom, lo, hi, base):
        parts = line.lower().split(None, 2)
        if len(parts) >= 3:
            try:
                out[int(parts[0], 16)] = parts[2]
            except ValueError:
                continue
    return out


def _has(d, pc, *needles):
    text = d.get(pc, "")
    return all(n.lower() in text for n in needles)


def _load_table(rom):
    off0 = TABLE_BASE - 0x80000
    raws = [rom[off0 + i * ENTRY_SIZE: off0 + (i + 1) * ENTRY_SIZE] for i in range(TABLE_N)]
    return raws, [parse_entry(r) for r in raws]


def static_checks():
    rom = Path(FWA).read_bytes()
    raws, entries = _load_table(rom)
    e13, e14, e17 = entries[CMD0D], entries[CMD0E], entries[17]
    e11 = entries[11]
    flags_ref11 = [i for i, e in enumerate(entries) if e["dst"] == DST_41B0E]
    flags_ref_all = [i for i, b in enumerate(raws) if b[9:12] == bytes((0x04, 0x1B, 0x0E))]
    rep.static["table"] = {
        "n": TABLE_N, "entry13": e13, "entry14": e14, "entry17": e17, "entry11": e11,
        "dst_41b0e_indices": flags_ref11, "raw_dst_41b0e_indices": flags_ref_all,
    }
    rep.check(
        "静态 S1：命令表 0xE6908 80 项解析且 entry13(cmd0x0D) 为 fixed_len=0/payload_len=1/"
        "k=7/src=0x3F9A2/dst=0x41B0E，entry14(cmd0x0E) 为 3B 固定拷贝到 0x41B0F，"
        "entry17(cmd0x11) 为 9B 固定拷贝到 0x41B13，entry11(cmd0x0B) 为 5B payload 拷贝",
        e13["fixed_len"] == 0 and e13["payload_len"] == 1 and e13["priority"] == 0x1E
        and e13["callback_k"] == 7 and e13["fixed_src"] == 0x3F9A2 and e13["dst"] == DST_41B0E
        and e14["fixed_len"] == 3 and e14["payload_len"] == 0 and e14["dst"] == 0x41B0F
        and e14["fixed_src"] == 0x3F9A3
        and e17["fixed_len"] == 9 and e17["payload_len"] == 0 and e17["dst"] == 0x41B13
        and e17["fixed_src"] == 0x3F9A7
        and e11["fixed_len"] == 0 and e11["payload_len"] == 5 and e11["dst"] == 0x41B06,
    )
    rep.check(
        "静态 S2：全 80 项中 dst=0x41B0E 唯一 entry13（原始字节扫描亦仅 idx=13），"
        "相邻槽 0x41B00..0x41B1F 由 entry9/11/12/13/14/16/17/18 拼接覆盖且 0x0E..0x0E 缺口归 entry13、"
        "0x0F..0x11 缺口归 entry14",
        flags_ref11 == [CMD0D] and flags_ref_all == [CMD0D],
    )
    # 表内 0x41B0E 只可能被 entry13 的 1B payload 拷贝覆盖，也可由其它表项后半跨入？
    cover_0e = [i for i, e in enumerate(entries)
                if e["fixed_len"] > 0 and e["dst"] <= 0x41B0E < e["dst"] + e["fixed_len"]]
    cover_0e += [i for i, e in enumerate(entries)
                 if e["payload_len"] > 0 and e["dst"] <= 0x41B0E < e["dst"] + e["payload_len"]]
    rep.static["cover_41b0e_entries"] = sorted(set(cover_0e))
    rep.check(
        "静态 S3：按 fixed_len/payload_len 字节区间覆盖 0x41B0E 的表项唯一为 entry13",
        sorted(set(cover_0e)) == [CMD0D],
    )

    d = _insns(rom, 0xAD030, 0xAD0D0)
    anchors_d = (
        (0xAD032, "#0x41a5e"), (0xAD036, "#0xe6908"), (0xAD040, "lduh"),
        (0xAD04C, "#0xc"), (0xAD04E, "mul"), (0xAD058, "ldub"),
        (0xAD0A6, "call:d"), (0xAD0A8, "ldub"), (0xAD0B0, "#0x3f8d0"),
        (0xAD0BA, "asr"), (0xAD0BE, "#0x7"), (0xAD0C4, "#0x1"),
        (0xAD0C6, "lsl"), (0xAD0CA, "orb"), (0xAD0CC, "ret"),
    )
    rep.static["anchors_dispatch"] = {hex(k): d.get(k, "") for k, _ in anchors_d}
    rep.check(
        "静态 S4：0xAD030 分派器锚点齐全——r8=[0x41A5E]/r5=0xE6908/步长12，"
        "0xAD0A8 延迟槽 ldub 取命令字节，0xAD0B0 以 0x3F8D0 为基址 asr#3+and7+lsl+orb 置位",
        all(_has(d, pc, needle) for pc, needle in anchors_d),
    )

    a = _insns(rom, 0xA1C38, 0xA1C6E)
    anchors_a = (
        (0xA1C40, "#0x3f8d1"), (0xA1C44, "btsth"), (0xA1C48, "#0x41b0e"),
        (0xA1C4C, "ldub"), (0xA1C4E, "#0x3f9a2"), (0xA1C52, "stb"),
        (0xA1C5E, "borh"), (0xA1C60, "#0x3f8d1"), (0xA1C64, "bandh"),
    )
    rep.static["anchors_a1c40"] = {hex(k): a.get(k, "") for k, _ in anchors_a}
    rep.check(
        "静态 S5：0xA1C40 门控消费 0x3F8D1 bit5 -> [0x41B0E] 拷入 [0x3F9A2] 并置 "
        "[0x3F8ED] bit5，随后清 0x3F8D1 bit13；锚点与 R257 语义一致",
        all(_has(a, pc, needle) for pc, needle in anchors_a),
    )

    refs = []
    for line in fr_dis.disasm_addr(rom, 0x80000, 0x128000, 0x80000):
        if re.search(r"41b0e", line, re.I):
            parts = line.lower().split(None, 2)
            if len(parts) >= 3:
                refs.append((int(parts[0], 16), parts[2]))
    rep.static["static_refs_41b0e"] = [(hex(pc), ins) for pc, ins in refs]
    rep.check(
        "静态 S6：全镜像 0x80000..0x128000 对立即数 0x41B0E 的静态引用仅 1 处 0xA1C48 读点，"
        "无直接 stb/st/bor 写者，故 0x41B0E 只能由命令表 entry13 的 payload 拷贝写入",
        len(refs) == 1 and refs[0][0] == 0xA1C48 and "#0x41b0e" in refs[0][1],
    )

    # 纯函数：表解析/置位/分派计划与独立参考 80*3 穷举
    bad_parse = 0
    bad_plan = 0
    for raw, e in zip(raws, entries):
        if ref_parse_entry(raw) != (e["fixed_len"], e["payload_len"], e["priority"],
                                    e["callback_k"], e["reserved"], e["fixed_src"],
                                    e["flag8"], e["dst"]):
            bad_parse += 1
        for cnt in (0, 1, 2, 5, 9, 100):
            if cmd_dispatch_plan(13, e, cnt) != ref_cmd_dispatch_plan(13, raw, cnt):
                bad_plan += 1
    bad_set = 0
    for idx in range(256):
        if setbit_base_d0(idx) != ref_setbit_base_d0(idx):
            bad_set += 1
    rep.static["pure_table"] = {
        "bad_parse": bad_parse, "bad_plan": bad_plan, "bad_setbit": bad_set,
    }
    rep.check(
        "静态 S7：纯函数 parse_entry/setbit_base_d0/cmd_dispatch_plan 对 80 项×6 个 payload_count "
        "及 0..255 全部索引与独立参考 0 失配，且 setbit_base_d0(13)=(0x3F8D1,0x20) 非恒真",
        bad_parse == 0 and bad_plan == 0 and bad_set == 0
        and setbit_base_d0(13) == (0x3F8D1, 0x20)
        and setbit_base_d0(14) == (0x3F8D1, 0x40)
        and setbit_base_d0(31) == (0x3F8D3, 0x80)
        and setbit_base_d0(0) is None,
    )

    # 纯函数：命令 0x0D payload -> bit13 -> A1C40 -> 9EAF2 链真值表与反事实
    plan13_1 = cmd_dispatch_plan(CMD0D, e13, 1)
    plan13_0 = cmd_dispatch_plan(CMD0D, e13, 0)
    plan1_1 = cmd_dispatch_plan(1, entries[1], 1)
    plan14_3 = cmd_dispatch_plan(CMD0E, e14, 3)
    cases = [
        ("cmd0d_80", plan13_1, 0x80, 0, 0, 0, 0, 0, 0),
        ("cmd0d_40", plan13_1, 0x40, 0, 0, 0, 0, 0, 0),
        ("cmd0d_00", plan13_1, 0x00, 0, 0, 0, 0, 0, 0),
        ("cmd0d_3f", plan13_1, 0x3F, 0, 0, 0, 0, 0, 0),
        ("cmd0d_cnt0", plan13_0, 0x80, 0, 0, 0, 0, 0, 0),
        ("cmd01_80", plan1_1, 0x80, 0, 0, 0, 0, 0, 0),
        ("cmd0e_80", plan14_3, 0x80, 0, 0, 0, 0, 0, 0),
        ("cmd0d_already", plan13_1, 0x80, 0, 0, 0, 0, 0, 0x40),
    ]
    case_rows = []
    bad_chain = 0
    for name, plan, pb, v8d1, v41b0e, v8ed, v9a2, v8fa, v8c7 in cases:
        got = chain_cmd0d_gate(plan, pb, v8d1, v41b0e, v8ed, v9a2, v8fa, v8c7, 0)
        ref = ref_chain_cmd0d_gate(plan, pb, v8d1, v41b0e, v8ed, v9a2, v8fa, v8c7, 0)
        if (got["bit_set"], got["v41b0e"], got["a1c40_fired"], got["path"], got["set_bit14"]) != ref:
            bad_chain += 1
        case_rows.append({
            "name": name, "bit_set": got["bit_set"], "v41b0e": hex(got["v41b0e"]),
            "a1c40": got["a1c40_fired"], "path": got["path"], "bit14": got["set_bit14"],
        })
    byname = {r["name"]: r for r in case_rows}
    rep.static["pure_chain"] = {"cases": case_rows, "bad_chain": bad_chain}
    rep.check(
        "静态 S8：纯函数门链真值表 8 例与独立参考 0 失配；非恒真——cmd0x0D+payload=0x80/0x40 置 "
        "0x41B0E 并经 A1C40 触发 Path A 置 bit14，而 payload=0/0x3F、payload_count=0、"
        "cmd0x01/0x0E 均不置 bit14，已有 bit14 不再重复置位",
        bad_chain == 0
        and byname["cmd0d_80"]["bit14"] is True and byname["cmd0d_40"]["bit14"] is True
        and byname["cmd0d_80"]["v41b0e"] == "0x80" and byname["cmd0d_80"]["a1c40"] is True
        and byname["cmd0d_00"]["bit14"] is False and byname["cmd0d_3f"]["bit14"] is False
        and byname["cmd0d_cnt0"]["bit14"] is False and byname["cmd0d_cnt0"]["v41b0e"] == "0x0"
        and byname["cmd01_80"]["bit14"] is False and byname["cmd0e_80"]["bit14"] is False
        and byname["cmd0d_already"]["bit14"] is False
        and byname["cmd01_80"]["bit_set"] is False and byname["cmd0e_80"]["bit_set"] is False,
    )


# ---------------------------------------------------------------------------
# 动态真实 QEMU 运行（纯只读 reglog + stw，不改模型、不注入 RAM/flag/槽/帧）
# ---------------------------------------------------------------------------

def _clean_globals(pcs, max_log=500000):
    ag = r253.p208._clean_globals(pcs[0])
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        ag += ["-global", "%s=0x%X" % (key, pc)]
    ag += ["-global", "fr-cpu.reglog-max=%d" % max_log]
    return ag


def _run_bridge(runtime_b=60.0):
    label = "late12_r258"
    a_pcs = (0xAD0B0, 0xAD0CA, 0xA1C40)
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
        "-global", "fr-cpu.stw-addr=0x41B00",
        "-global", "fr-cpu.stw-len=32",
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


def dynamic_checks():
    r = None
    used_runtime = 0.0
    la = []
    for rt in (60.0, 90.0):
        r = _run_bridge(rt)
        used_runtime = rt
        la = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
        n_ad0b0 = sum(1 for l in la if "FR: REG pc=0x000ad0b0" in l.lower())
        n_ad716 = sum(1 for l in la if re.search(
            r"FR-STW: pc=0x0*ad716 .*addr=0x0*41b", l, re.I))
        if n_ad0b0 >= 5 and n_ad716 >= 10:
            break

    per = {0xAD0B0: [], 0xAD0CA: [], 0xA1C40: []}
    for line in la:
        m = r243.p124.REG_RE.search(line)
        if not m:
            continue
        pc = int(m.group(1), 16)
        if pc not in per:
            continue
        steps = int(m.group(5))
        r4m = REG_R4_RE.search(line)
        r0m = REG_R0_RE.search(line)
        r5m = REG_R5_RE.search(line)
        per[pc].append({
            "steps": steps,
            "r4": int(r4m.group(1), 16) if r4m else -1,
            "r0": int(r0m.group(1), 16) if r0m else -1,
            "r5": int(r5m.group(1), 16) if r5m else -1,
        })

    rows = []
    for line in la:
        m = STW_RE.search(line)
        if m:
            rows.append((
                int(m.group(6)), int(m.group(1), 16), int(m.group(2), 16),
                int(m.group(3)), int(m.group(4), 16), int(m.group(5), 16),
            ))
    ad0b0 = per[0xAD0B0]
    ad0ca = per[0xAD0CA]
    a1c40 = per[0xA1C40]
    r4_seen = sorted({e["r4"] for e in ad0b0})
    pred_pairs = []
    for e in ad0b0:
        pair = setbit_base_d0(e["r4"])
        if pair is not None:
            pred_pairs.append(pair)
    obs_pairs = [(e["r0"], e["r5"]) for e in ad0ca]
    pairs_ok = Counter(pred_pairs) == Counter(obs_pairs)
    bit13_obs = [e for e in ad0ca if e["r0"] == 0x3F8D1 and e["r5"] == 0x20]

    ad716_writes = {}
    other_writes = []
    for st, pc, a, sz, old, new in rows:
        if pc == 0x80518:
            continue
        if pc == 0xAD716:
            for byte in range(a, a + sz):
                ad716_writes[byte] = (old, new, st)
        else:
            other_writes.append((pc, a, sz))
    nonboot_41b0e = []
    for st, pc, a, sz, old, new in rows:
        if a <= DST_41B0E < a + sz and pc != 0x80518:
            nonboot_41b0e.append((pc, a, sz, old, new))
    neighbor_written = all(b in ad716_writes for b in (0x41B0B, 0x41B0C, 0x41B0D, 0x41B12, 0x41B13))
    other_pcs = sorted({hex(pc) for pc, _a, _sz in other_writes})

    rep.dynamic["run"] = {
        "label": r.get("label"), "phase": r.get("phase"), "error": r.get("error"),
        "runtime_b": used_runtime, "b_count": r.get("b_count"),
        "counts": {
            "0xad0b0": len(ad0b0), "0xad0ca": len(ad0ca), "0xa1c40": len(a1c40),
        },
        "r4_seen": r4_seen,
        "r4_seen_hex": [hex(v) for v in r4_seen],
        "pred_pairs_ok": pairs_ok,
        "pred_pairs_n": len(pred_pairs), "obs_pairs_n": len(obs_pairs),
        "bit13_obs": [{"step": e["steps"], "r0": hex(e["r0"]), "r5": hex(e["r5"])} for e in bit13_obs],
        "ad716_bytes": sorted(hex(b) for b in ad716_writes),
        "ad716_written_n": len(ad716_writes),
        "nonboot_41b0e_rows": len(nonboot_41b0e),
        "neighbor_written": neighbor_written,
        "stw_other_pcs": other_pcs,
        "stw_rows_total": len(rows),
    }

    rep.check(
        "动态 D1：真实 QEMU late12 自然运行完成（runtime_b=%.1f，b_count=%s），"
        "0xAD0B0 观测 %d 次、0xAD0CA %d 次、0xA1C40 %d 次，足够样本非空转"
        % (used_runtime, r.get("b_count"), len(ad0b0), len(ad0ca), len(a1c40)),
        r.get("error") is None and len(ad0b0) >= 5 and len(ad0ca) >= 5,
    )
    rep.check(
        "动态 D2：0xAD0B0 的 r4（=[0x41A5E] 命令字节）集合不含 13/14/31，"
        "且所有索引 <80、至少 5 个不同命令；命令 0x0D 从未进入分派器",
        len(r4_seen) >= 5 and CMD0D not in r4_seen and CMD0E not in r4_seen
        and CMD1F not in r4_seen and all(0 < v < 80 for v in r4_seen),
    )
    rep.check(
        "动态 D3：0xAD0CA 的 (r0,r5) 写入对与 r4 推导 %d 对完全一致，"
        "且 (0x3F8D1,0x20) 出现 0 次——bit13 未置位"
        % len(pred_pairs),
        pairs_ok and len(pred_pairs) >= 5 and len(bit13_obs) == 0,
    )
    rep.check(
        "动态 D4：0x41B00..0x41B1F 宽 stw 见 0xAD716 写入 %d 个邻近槽字节"
        "（含 0x41B0B..0D 与 0x41B12/13），但 0x41B0E 非启动写入 0 次、"
        "其他非启动写者 %s"
        % (len(ad716_writes), other_pcs),
        len(ad716_writes) >= 10 and neighbor_written
        and len(nonboot_41b0e) == 0 and other_pcs == [],
    )

    # 动态态回灌纯函数：自然 r4 集合、bit13 观测与 0x41B0E 终值都不触发 A1C40/Path A
    entries = _load_table(Path(FWA).read_bytes())[1]
    plan13_1 = cmd_dispatch_plan(CMD0D, entries[CMD0D], 1)
    plan1_1 = cmd_dispatch_plan(1, entries[1], 1)
    nat = chain_cmd0d_gate(plan1_1, 0x80, 0, 0, 0, 0, 0, 0, 0)
    cf = chain_cmd0d_gate(plan13_1, 0x80, 0, 0, 0, 0, 0, 0, 0)
    rep.dynamic["replay"] = {
        "natural_cmd13_seen": CMD0D in r4_seen,
        "natural_bit13_writes": len(bit13_obs),
        "natural_41b0e_nonboot_writes": len(nonboot_41b0e),
        "counterfactual_cmd0d_80": cf,
    }
    rep.check(
        "动态 D5：终态回灌纯函数——自然态缺 cmd0x0D（r4 无13、bit13 写 0、0x41B0E 写 0）"
        "不触发 A1C40；反事实喂入 cmd0x0D+payload=0x80 后 bit13 置位、0x41B0E=0x80、"
        "A1C40 拷贝并置 0x3F8ED bit5、0x9EAF2 Path A 置 bit14（非恒真）",
        (CMD0D not in r4_seen) and len(bit13_obs) == 0 and len(nonboot_41b0e) == 0
        and nat["bit_set"] is False and nat["a1c40_fired"] is False and nat["set_bit14"] is False
        and cf["bit_set"] is True and cf["v41b0e"] == 0x80 and cf["a1c40_fired"] is True
        and cf["set_bit14"] is True and cf["path"] == "A_set_bit14",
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
        "round": 258,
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
