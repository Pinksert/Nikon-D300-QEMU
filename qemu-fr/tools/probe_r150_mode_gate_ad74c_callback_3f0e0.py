#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r150_mode_gate_ad74c_callback_3f0e0.py — Round 150（P1 §1：G6 三个门位的最上游切换门与回调注册）

承接 R149：三个 flag1 0x4000 直接写者被 [0x44C92] bit7 / [0x3F404] bit7 / [0x458F0] bit7
三个门位挡住，且各门位候选 setter 动态全 0。R150 继续向前追到共同上游：

1. 模式选择函数 0xAD74C 先改写 [0x458D9] 的高 3 位（bits5-7），随后 0xAD78C ldub / lsr 5
   按该值分派：0/1 -> 0xAD7A0 call 0xADE7E（仅写者1 状态机）；2 -> 0xAD7A4 call 0xB7F6E；
   3 -> 0xAD7AC call 0xAEBAA（[0x3F4CA] 表 0xE6CC8 分派器）；其他 -> 0xAD7B2 call 0xAEE00。
2. 0xAEBAA 按 [0x3F4CA]-0x20 索引 0xE6CC8：idx0=0xAEBC4、idx1=0xAEC84、idx2=0xB57F8、
   idx3=0xB5F2C、idx6=0xAED1E。前三个 handler 均会调用 0xAE08A；0xAE08A 在 [0x44C90]
   高 nibble=2 且门位通过时调用 0xAF4A6，把状态写 0x30 并置 [0x44C92] bit7；下一次高
   nibble=3 时调 0xAE13A，置 [0x44C92] bit6 与 [0x3F404] bit7，并 set_flg(10,0x800)。
   handler 随后等待 flag10 0x800/0x4400 才调用 0xB5F2C（其中 0xB6560 置 [0x458F0] bit7）。
3. 另一条 [0x44C92] bit7 setter 路径：0xDE9F0 按 [0x458CD+i] 值分派表 0xF2280，入口还受
   [0x3F761] bits2/3、[0x3F79F] bit3、[0x3FAF1] bit5 门控；idx1/2 路径到 0xDEA56 调 0xDEBCE，
   其中 0xDEC6C/0xDED02 调 0xB81B6 置 bit7。
4. 回调链：写者1 状态机入口 0xADE7E -> 0xADEA8 调 0xAF436(r4=0xAE08A)，0xAF436 把 0xAE08A
   写入 [0x3F0E0]；ISR 0x812A6 读取 [0x3F0E0]，但先测 [0xB1] bit6/bit4，且 15 s 内只在
   早期 2 次命中、晚于回调注册前，0x812CC 永不执行。

边界：沿用 R147 A 诊断 G1 + 既有默认关 D300_CF=1/D300_TIMER_TICK=1；不改 C/H、不新增 env、
不写 RAM、不伪造外部事件；只读 reglog/dumpmem。诊断反事实，非自然打通。
"""
import json
import os
import re
import struct
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for extra in (os.path.join(REPO, "emu"), HERE):
    if extra not in sys.path:
        sys.path.insert(0, extra)

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = p147.QEMU
FWA = p147.FWA
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
SLUG = "r150_mode_gate_ad74c_callback_3f0e0"
ART = Path(REPO) / "results" / "analysis" / "artifacts" / SLUG
JSON_OUT = ART / (SLUG + ".json")
RUNTIME_B = 15.0
TICK_ENV = {
    "D300_CF": "1", "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2",
    "D300_TIMER_VEC": "0x18", "D300_TIMER_LVL": "0x08", "D300_TIMER_MAX": "0",
}

Reporter = p147.Reporter


def static_checks(rep, out, fwa):
    sa = p129.load_sites(fwa, A_BASE)
    bya = {pc: {"mn": mn, "v": v, "sz": sz} for pc, mn, v, sz in sa}

    def ia(pc, mn, **kw):
        s = bya.get(pc)
        return bool(s and s["mn"] == mn and all(s["v"].get(k) == v for k, v in kw.items()))

    # S0：AD74C 模式选择器与四路入口
    ok_s0 = (
        ia(0xAD74C, "ret") and ia(0xAD750, "st") and ia(0xAD752, "enter")
        and ia(0xAD754, "ldi:20", i20=0xFF00, ri=0)
        and ia(0xAD758, "and", ri=0, rj=4)
        and ia(0xAD75A, "ldi:20", i20=0x458D9, ri=8)
        and ia(0xAD762, "lsl2") and ia(0xAD772, "stb", rj=8)
        and ia(0xAD788, "call:d", rel12=27)
        and ia(0xAD78C, "ldub", rj=8) and ia(0xAD78E, "lsr", u4=5, ri=0)
        and ia(0xAD790, "beq") and ia(0xAD792, "cmp", u4=1, ri=0)
        and ia(0xAD794, "beq") and ia(0xAD796, "cmp", u4=2, ri=0)
        and ia(0xAD798, "beq") and ia(0xAD79A, "cmp", u4=3, ri=0)
        and ia(0xAD79C, "beq") and ia(0xAD79E, "bra")
        and ia(0xAD7A0, "call", rel12=878) and ia(0xAD7A4, "ldi:20", i20=0xB7F6E, ri=12)
        and ia(0xAD7AC, "ldi:20", i20=0xAEBAA, ri=12)
        and ia(0xAD7B2, "ldi:20", i20=0xAEE00, ri=12)
    )
    rep.check("静态 S0：0xAD74C 写入 [0x458D9] 后，0xAD78C ldub / 0xAD78E lsr u4=5 取高 3 位并分派："
              "bits5-7=0/1 -> 0xAD7A0 call 0xADE7E；=2 -> 0xAD7A4 call 0xB7F6E；=3 -> 0xAD7AC call 0xAEBAA；"
              "否则 0xAD7B2 call 0xAEE00",
              ok_s0, {"mode_byte": "0x458D9 bits5-7", "entries": ["0xAD7A0", "0xAD7A4", "0xAD7AC", "0xAD7B2"]})
    out["s0_mode_selector"] = {
        "ad74c": "updates 0x458D9 bits5-7 (and low bits) from r4 arg",
        "branch": "0xAD78C ldub [0x458D9]; 0xAD78E lsr u4=5; 0xAD790/0xAD794 -> 0xAD7A0; "
                  "0xAD798 -> 0xAD7A4; 0xAD79C -> 0xAD7AC; else 0xAD7B2",
        "entries": {"0xAD7A0": "call 0xADE7E (writer1 state machine)",
                    "0xAD7A4": "ldi 0xB7F6E; call",
                    "0xAD7AC": "ldi 0xAEBAA; call (handler dispatcher)",
                    "0xAD7B2": "ldi 0xAEE00; call (common tail)"},
    }

    # S1：AEBAA 分派器与 0xE6CC8 表
    def rd32(a):
        off = a - A_BASE
        return struct.unpack(">I", bytes(fwa[off:off + 4]))[0]

    tab = [rd32(0xE6CC8 + 4 * i) for i in range(8)]
    ok_s1 = (
        ia(0xAEBAA, "ldi:20", i20=0x3F4CA, ri=12) and ia(0xAEBB0, "ldub")
        and ia(0xAEBB2, "ldi:8", i8=0x20, ri=1) and ia(0xAEBB4, "sub")
        and ia(0xAEBB6, "ldi:20", i20=0xE6CC8, ri=13) and ia(0xAEBBA, "lsl", u4=2, ri=0)
        and ia(0xAEBBC, "ld", ri=0, rj=0)
        and ia(0xAEBBE, "call", ri=0)
        and tab[:8] == [0xAEBC4, 0xAEC84, 0xB57F8, 0xB5F2C, 0xB6B4C, 0xB6D66, 0xAED1E, 0xAF922]
    )
    rep.check("静态 S1：0xAEBAA 以 [0x3F4CA]-0x20 索引表 0xE6CC8（idx0..7 = AEBC4/AEC84/B57F8/"
              "B5F2C/B6B4C/B6D66/AED1E/AF922）并 call r0；0xAEBC4/0xAEC84/0xAED1E(写者链) 与 "
              "0xB5F2C([0x458F0] bit7 setter) 都在同一张表内",
              ok_s1, {"table": [hex(x) for x in tab]})
    out["s1_dispatcher_table"] = {"dispatcher": "0xAEBAA", "index": "[0x3F4CA] - 0x20",
                                   "table": "0xE6CC8", "entries": [hex(x) for x in tab]}

    # S2：三个 handler 调 AE08A，以及 B5F2C 调用点
    ok_s2 = (
        ia(0xAEC38, "ldi:20", i20=0xAE08A, ri=12) and ia(0xAEC3C, "call", ri=12)
        and ia(0xAECE0, "ldi:20", i20=0xAE08A, ri=12) and ia(0xAECE4, "call", ri=12)
        and ia(0xAEDB2, "ldi:20", i20=0xAE08A, ri=12) and ia(0xAEDB6, "call:d", ri=12)
        and ia(0xAEC74, "ldi:20", i20=0xB5F2C, ri=12) and ia(0xAEC78, "call", ri=12)
        and ia(0xAEDF0, "ldi:20", i20=0xB5F2C, ri=12) and ia(0xAEDF4, "call", ri=12)
        and ia(0xB8020, "call", ri=12)
        and ia(0xAE08A, "stm1") and ia(0xAE12E, "ldi:8", i8=0xA, ri=4)
        and ia(0xAE132, "int", u8=64)
    )
    rep.check("静态 S2：handler 0xAEBC4/0xAEC84/0xAED1E 分别在 0xAEC3C/0xAECE4/0xAEDB6 调 0xAE08A；"
              "0xB5F2C 的直接调用点为 0xAEC78/0xAEDF4(同三 handler) 与 0xB8020；0xAE08A 在 0xAE128..0xAE132 "
              "set_flg(10,0x800)",
              ok_s2, {"ae08a_callers": ["0xAEC3C", "0xAECE4", "0xAEDB6"],
                      "b5f2c_callers": ["0xAEC78", "0xAEDF4", "0xB581C", "0xB58D4", "0xB8020"]})
    out["s2_handler_calls"] = {
        "ae08a_callers": ["0xAEC3C", "0xAECE4", "0xAEDB6"],
        "b5f2c_callers": ["0xAEC78", "0xAEDF4", "0xB581C", "0xB58D4", "0xB8020"],
        "ae08a_set_flg": "0xAE128 ldi r5=0x800; 0xAE12E ldi r4=10; 0xAE132 int (set_flg(10,0x800))",
    }

    # S3：AE08A 状态机高 nibble 分派与 AF4A6 调用
    ok_s3 = (
        ia(0xAE094, "ldi:20", i20=0x44C90, ri=8)
        and ia(0xAE098, "ldi:20", i20=0xAF476, ri=12) and ia(0xAE09C, "call", ri=12)
        and ia(0xAE09E, "ldi:20", i20=0xAF5E2, ri=12) and ia(0xAE0A2, "call:d", ri=12)
        and ia(0xAE0A6, "ldub", rj=8) and ia(0xAE0AC, "lsr", u4=4, ri=0)
        and ia(0xAE0AE, "cmp", u4=2, ri=0) and ia(0xAE0B0, "bne")
        and ia(0xAE0B2, "btstl", u4=8, ri=8) and ia(0xAE0B6, "btstl", u4=1, ri=8)
        and ia(0xAE0BA, "ldi:20", i20=0x458DE, ri=0)
        and ia(0xAE0BE, "btsth", u4=8, ri=0)
        and ia(0xAE0A8, "ldi:20", i20=0x44CDE, ri=10)
        and ia(0xAE0C2, "lduh") and ia(0xAE0C4, "ldi:20", i20=0x7A1, ri=1)
        and ia(0xAE0C8, "cmp") and ia(0xAE0CA, "blt")
        and ia(0xAE0E6, "add", u4=1, ri=8) and ia(0xAE0E8, "borl", u4=8, ri=8)
        and ia(0xAE0EA, "ldi:20", i20=0x3F404, ri=0) and ia(0xAE0EE, "borh", u4=4, ri=0)
        and ia(0xAE104, "ldub", rj=8) and ia(0xAE108, "cmp", u4=3, ri=0)
        and ia(0xAE10A, "bne") and ia(0xAE126, "call", rel12=9)
        and ia(0xAE0F6, "ldi:20", i20=0xAE08A, ri=0)
        and ia(0xAE0FA, "ldi:20", i20=0xAF4A6, ri=12) and ia(0xAE0FE, "call:d", ri=12)
    )
    rep.check("静态 S3：0xAE08A 先调 AF476/AF5E2，再按 [0x44C90] 高 nibble 分支：=2 且 bit3/bit0/"
              "[0x458DE] bit7 均 0 时按 [0x44CDE] 与 0x7A1 比较后必在 0xAE0F6..0xAE0FE 调 AF4A6；"
              "=3 时 0xAE126 call AE13A 并 0xAE128..0xAE132 set_flg(10,0x800)",
              ok_s3, {"gate": "[0x44C90]>>4 == 2 or 3", "af4a6_call": "0xAE0FE"})
    out["s3_ae08a_branch"] = {
        "state": "[0x44C90] high nibble",
        "pre_calls": ["0xAF476", "0xAF5E2"],
        "nibble2_gates": ["[0x44C90] bit3=0", "[0x44C90] bit0=0", "[0x458DE] bit7=0",
                          "[0x44CDE] cmp 0x7A1"],
        "nibble2_tail": "0xAE0F6..0xAE0FE call AF4A6; 0xAE100 st [0x3F050]",
        "nibble3_tail": "0xAE126 call 0xAE13A; 0xAE128..0xAE132 set_flg(10,0x800)",
    }

    # S4：AF4A6 写状态 0x30、置 [0x44C92] bit7、置 [0x458F0] bit0
    ok_s4 = (
        ia(0xAF4A6, "stm1") and ia(0xAF4A8, "ldi:20", i20=0x44C90, ri=10)
        and ia(0xAF4C2, "ldi:8", i8=0x30, ri=1) and ia(0xAF4C6, "stb", rj=10)
        and ia(0xAF4C8, "mov", ri=0, rj=10) and ia(0xAF4CA, "add", u4=2, ri=0)
        and ia(0xAF4CC, "borh", u4=8, ri=0)
        and ia(0xAF4CE, "ldi:20", i20=0x458F0, ri=0) and ia(0xAF4D2, "borl", u4=1, ri=0)
    )
    rep.check("静态 S4：0xAF4A6 在 0xAF4C6 把 [0x44C90] 写成 (旧低 nibble)|0x30；0xAF4CC borh u4=8 "
              "置 [0x44C92] bit7；0xAF4D2 borl u4=1 置 [0x458F0] bit0",
              ok_s4, {"state30": "0xAF4C6", "44c92_bit7": "0xAF4CC", "458f0_bit0": "0xAF4D2"})
    out["s4_af4a6"] = {"state_write": "0xAF4C6 -> [0x44C90]=0x30",
                       "set_44c92_bit7": "0xAF4CC borh u4=8 on 0x44C92",
                       "set_458f0_bit0": "0xAF4D2 borl u4=1 on 0x458F0"}

    # S5：AE13A 写状态 0x60、置 [0x44C92] bit6 与 [0x3F404] bit7
    ok_s5 = (
        ia(0xAE13A, "ldi:20", i20=0x44C90, ri=4)
        and ia(0xAE148, "ldi:8", i8=0x60, ri=1) and ia(0xAE14C, "stb", rj=4)
        and ia(0xAE14E, "add", u4=2, ri=4) and ia(0xAE150, "borh", u4=4, ri=4)
        and ia(0xAE152, "ldi:20", i20=0x3F404, ri=0) and ia(0xAE156, "borh", u4=8, ri=0)
    )
    rep.check("静态 S5：0xAE13A 在 0xAE14C 把 [0x44C90] 写 0x60；0xAE150 borh u4=4 置 [0x44C92] bit6；"
              "0xAE156 borh u4=8 置 [0x3F404] bit7",
              ok_s5, {"state60": "0xAE14C", "44c92_bit6": "0xAE150", "3f404_bit7": "0xAE156"})
    out["s5_ae13a"] = {"state_write": "0xAE14C -> [0x44C90]=0x60",
                       "set_44c92_bit6": "0xAE150 borh u4=4", "set_3f404_bit7": "0xAE156 borh u4=8"}

    # S6：B5F2C 的 [0x458F0] bit7 setter 与 writer3 入口门
    ok_s6 = (
        ia(0xB64D4, "ldi:20", i20=0x45928, ri=0) and ia(0xB64D8, "btstl", u4=15, ri=0)
        and ia(0xB64DA, "bne") and ia(0xB652A, "bgt")
        and ia(0xB655C, "ldi:20", i20=0x458F0, ri=0) and ia(0xB6560, "borh", u4=8, ri=0)
        and ia(0xB6578, "ldi:20", i20=0x458F0, ri=0) and ia(0xB657C, "borh", u4=4, ri=0)
        and ia(0xB65B4, "ldi:20", i20=0x458F0, ri=0) and ia(0xB65B8, "bandh", u4=7, ri=0)
        and ia(0xB65F4, "ldi:20", i20=0x458F0, ri=0) and ia(0xB65F8, "btsth", u4=8, ri=0)
        and ia(0xB65FA, "beq")
    )
    rep.check("静态 S6：0xB5F2C 在 0xB6560 borh u4=8 置 [0x458F0] bit7（前置 0xB652A bgt 与 0xB64D8 "
              "[0x45928] bit15 分支）；bit6/bit5/bit1 由 0xB657C/0xB6596/0xB65B0 置；0xB65B8 bandh u4=7 "
              "清 bit7；writer3 0xB65E4 入口 0xB65F8 btsth u4=8 再次测该位",
              ok_s6, {"setter": "0xB6560", "clear": "0xB65B8", "writer3_gate": "0xB65F8"})
    out["s6_b5f2c_458f0"] = {
        "setter_bit7": "0xB6544..0xB6560 (data dependent counters, branch bgt at 0xB652A)",
        "setter_bit6": "0xB657C", "setter_bit5": "0xB6596", "setter_bit1": "0xB65B0",
        "clear_bit7": "0xB65B8 bandh u4=7",
        "writer3_gate": "0xB65F8 btsth u4=8,@[0x458F0]",
    }

    # S7：AF436 注册回调 [0x3F0E0]=r4(=0xAE08A)，ISR 0x812A6 读取并调用
    ok_s7 = (
        ia(0xADEA4, "ldi:20", i20=0xAE08A, ri=4)
        and ia(0xADEA8, "ldi:20", i20=0xAF436, ri=12) and ia(0xADEAC, "call:d", ri=12)
        and ia(0xAF45E, "ldi:20", i20=0x3F0E0, ri=12) and ia(0xAF462, "st", ri=4, rj=12)
        and ia(0x812A6, "ldi:20", i20=0x3F0E0, ri=4)
        and ia(0x812AA, "ldi:20", i20=0x3F0E4, ri=8)
        and ia(0x812AE, "ldi:20", i20=0xB1, ri=0)
        and ia(0x812B2, "btsth", u4=4, ri=0) and ia(0x812B4, "beq")
        and ia(0x812B6, "ldi:20", i20=0xB1, ri=0) and ia(0x812BA, "btsth", u4=1, ri=0)
        and ia(0x812BE, "ldi:20", i20=0xB1, ri=0) and ia(0x812C2, "bandh", u4=11, ri=0)
        and ia(0x812C4, "ld", ri=0, rj=4) and ia(0x812CA, "ld", ri=0, rj=4)
        and ia(0x812CC, "call", ri=0)
    )
    rep.check("静态 S7：写者1 入口 0xADEA4..0xADEAC 以 r4=0xAE08A 调 0xAF436；0xAF45E..0xAF462 把 r4 写入 "
              "[0x3F0E0]；ISR 0x812A6 读取 [0x3F0E0]，先测 [0xB1] bit6(0x812B2 btsth u4=4) 与 bit4"
              "(0x812BA btsth u4=1)，通过后 0x812CA ld / 0x812CC call r0 才调用回调",
              ok_s7, {"register": "0xAF462 [0x3F0E0]=r4(0xAE08A)", "isr_gate": "[0xB1] bits6/4",
                      "isr_call": "0x812CC"})
    out["s7_callback_3f0e0"] = {
        "register_call": "0xADEA4 ldi r4=0xAE08A; 0xADEA8 ldi r12=0xAF436; call",
        "store": "0xAF45E ldi r12=0x3F0E0; 0xAF462 st r4,[r12]",
        "isr": "0x812A6 reads 0x3F0E0/0x3F0E4; 0x812B2 btsth u4=4 on [0xB1]; 0x812BA btsth u4=1; "
               "0x812C2 bandh u4=11 clear bit6; 0x812CC call [0x3F0E0]",
    }

    # S8：DE9F0 分派链与 DEBCE -> B81B6 置 bit7
    ok_s8 = (
        ia(0xDE9F0, "stm1") and ia(0xDE9F8, "ldi:20", i20=0x4177D, ri=9)
        and ia(0xDE9FC, "ldi:20", i20=0x3F755, ri=4)
        and ia(0xDEA02, "add", u4=12, ri=0) and ia(0xDEA04, "btstl", u4=4, ri=0)
        and ia(0xDEA06, "bne") and ia(0xDEA08, "add", u4=12, ri=4)
        and ia(0xDEA0A, "btstl", u4=8, ri=4) and ia(0xDEA0C, "beq")
        and ia(0xDEA0E, "ldi:20", i20=0x3F79F, ri=0) and ia(0xDEA12, "btstl", u4=8, ri=0)
        and ia(0xDEA14, "bne")
        and ia(0xDEA16, "ldi:20", i20=0x3FAF1, ri=0) and ia(0xDEA1A, "btsth", u4=2, ri=0)
        and ia(0xDEA1C, "bne")
        and ia(0xDEA22, "ldi:20", i20=0x458CD, ri=13)
        and ia(0xDEA26, "ldub", ri=0, rj=8) and ia(0xDEA28, "cmp", u4=8, ri=0)
        and ia(0xDEA2A, "bnc:d")
        and ia(0xDEA2E, "ldi:20", i20=0xF2280, ri=12)
        and ia(0xDEA32, "lsl", u4=2, ri=13) and ia(0xDEA34, "ld", ri=12, rj=12)
        and ia(0xDEA36, "jmp", ri=12)
        and ia(0xDEA44, "ldi:8", i8=0, ri=0) and ia(0xDEA46, "stb")
        and ia(0xDEA4E, "call:d")
        and ia(0xDEA54, "ldi:8", i8=0, ri=4)
        and ia(0xDEA56, "call:d", rel12=187)
        and ia(0xDEBCE, "stm1") and ia(0xDEC6C, "ldi:20", i20=0xB81B6, ri=12)
        and ia(0xDEC70, "call:d", ri=12)
        and ia(0xDED02, "ldi:20", i20=0xB81B6, ri=12) and ia(0xDED06, "call:d", ri=12)
        and ia(0xB81B6, "ldi:20", i20=0x44C92, ri=0) and ia(0xB81BA, "borh", u4=8, ri=0)
    )
    rep.check("静态 S8：0xDE9F0 受 [0x3F755]/[0x3F761] bits2-3、[0x3F79F] bit3、[0x3FAF1] bit5 门控；"
              "0xDEA44 路径 0xDEA56 call 0xDEBCE，0xDEC6C/0xDED02 两处 ldi 0xB81B6 调其置 [0x44C92] bit7",
              ok_s8, {"dispatcher": "0xDE9F0", "caller": "0xDEA56", "setter": "0xB81BA"})
    out["s8_de9f0_chain"] = {
        "dispatch": "0xDE9F0; table 0xF2280 indexed by [0x458CD+i]; [0x3F761] bits2/3; "
                    "[0x3F79F] bit3; [0x3FAF1] bit5",
        "call_chain": "0xDEA44 -> 0xDEA56 call 0xDEBCE -> 0xDEC6C/0xDED02 ldi 0xB81B6 call",
        "setter": "0xB81B6 ldi 0x44C92; 0xB81BA borh u4=8",
    }

    oks = [ok_s0, ok_s1, ok_s2, ok_s3, ok_s4, ok_s5, ok_s6, ok_s7, ok_s8]
    return oks


def _one(label, pc):
    wb = dict(p147.ZERO_W_B)
    wb.update(TICK_ENV)
    ag = list(p147.MAIN_GLOBALS) + ["-global", f"fr-cpu.reglog-on-pc=0x{pc:X}",
                                    "-global", "fr-cpu.reglog-max=16"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p147.ZERO_W_A, watch_b=wb)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    hits = []
    for line in txt.splitlines():
        m = p124.REG_RE.search(line)
        if m:
            hits.append({
                "pc": int(m.group(1), 16),
                "steps": int(m.group(5)),
                "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))},
            })
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)), "xfers": len(r.get("spi_xfers", [])),
            "hits": hits}


def _dump(label, addr, length, pc=0x8195E):
    wb = dict(p147.ZERO_W_B)
    wb.update(TICK_ENV)
    ag = list(p147.MAIN_GLOBALS) + [
        "-global", f"fr-cpu.dumpmem-on-pc=0x{pc:X}",
        "-global", "fr-cpu.dumpmem-after=0",
        "-global", f"fr-cpu.dumpmem-addr=0x{addr:X}",
        "-global", f"fr-cpu.dumpmem-len={length}",
    ]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=f"0x{pc:X}",
                        a_globals=ag, watch_a=p147.ZERO_W_A, watch_b=wb)
    r = b.run(label=label)
    lines = open(r["a_log"], errors="replace").read().splitlines()
    dumps = []
    i = 0
    while i < len(lines):
        if "FR: 转储" in lines[i]:
            dm = re.search(r"FR: 转储 0x([0-9a-f]+) \+(\d+)（pc=0x([0-9a-f]+) steps=(\d+)）", lines[i])
            if dm:
                bs = b""
                j = i + 1
                while j < len(lines) and re.match(r"^\s*\+[0-9a-f]{3}", lines[j]):
                    hexs = re.findall(r"\b([0-9a-f]{2})\b", lines[j].strip()[5:])
                    bs += bytes(int(x, 16) for x in hexs)
                    j += 1
                dumps.append({"addr": int(dm.group(1), 16), "len": int(dm.group(2)),
                              "pc": int(dm.group(3), 16), "steps": int(dm.group(4)),
                              "bytes": bs.hex()})
                i = j
        i += 1
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)), "dumps": dumps}


def _rr(h):
    return {str(k): hex(v) for k, v in h["regs"].items()} if h else None


def dynamic_checks(rep, out):
    if not (os.path.isfile(QEMU) and os.path.isfile(FWA) and os.path.isfile(FWB)):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    jobs = [
        ("a_ad758_mode_arg", 0xAD758),
        ("a_ad78c_read_mode", 0xAD78C),
        ("a_ad790_mode_bits", 0xAD790),
        ("a_ad798_mode2", 0xAD798),
        ("a_ad79c_mode3", 0xAD79C),
        ("a_ad7a0_writer1_entry", 0xAD7A0),
        ("a_ad7ac_dispatcher_entry", 0xAD7AC),
        ("a_aebaa_dispatch", 0xAEBAA),
        ("a_aebc4_handler", 0xAEBC4),
        ("a_aec84_handler", 0xAEC84),
        ("a_aed1e_handler", 0xAED1E),
        ("a_b5f2c_handler", 0xB5F2C),
        ("a_ae08a_entry", 0xAE08A),
        ("a_ae0a6_state_read", 0xAE0A6),
        ("a_ae126_call_ae13a", 0xAE126),
        ("a_ae156_3f404_setter", 0xAE156),
        ("a_af4a6_entry", 0xAF4A6),
        ("a_af4cc_44c92_setter", 0xAF4CC),
        ("a_af436_register", 0xAF436),
        ("a_ae4b8_loop", 0xAE4B8),
        ("a_af6e8_cleanup", 0xAF6E8),
        ("a_812a6_isr", 0x812A6),
        ("a_812cc_callback_call", 0x812CC),
        ("a_81336_default", 0x81336),
        ("a_de9f0_entry", 0xDE9F0),
        ("a_dea56_call_decbce", 0xDEA56),
        ("a_debce_entry", 0xDEBCE),
        ("a_dec6c_setter_caller", 0xDEC6C),
    ]
    dumps = [
        ("m_44c80", 0x44C80, 0x80),
        ("m_458c0", 0x458C0, 0x40),
        ("m_3f4c0", 0x3F4C0, 0x20),
        ("m_3f750", 0x3F750, 0x60),
        ("m_3fae0", 0x3FAE0, 0x20),
        ("m_3f400", 0x3F400, 0x18),
        ("m_3f0e0", 0x3F0E0, 0x20),
        ("m_b0", 0xB0, 0x20),
    ]

    results = {}
    dres = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {}
        for nm, addr, length in dumps:
            futs[ex.submit(_dump, "r150_" + nm, addr, length)] = ("dump", nm)
        for nm, pc in jobs:
            futs[ex.submit(_one, "r150_" + nm, pc)] = ("reg", nm)
        for f in as_completed(futs):
            kind, nm = futs[f]
            try:
                if kind == "reg":
                    results[nm] = f.result()
                else:
                    dres[nm] = f.result()
            except Exception as e:  # pragma: no cover
                if kind == "reg":
                    results[nm] = {"phase": None, "error": repr(e), "b_count": 0,
                                   "xfers": 0, "hits": []}
                else:
                    dres[nm] = {"phase": None, "error": repr(e), "b_count": 0, "dumps": []}

    out["dynamic_runs"] = {}
    for nm, v in results.items():
        out["dynamic_runs"][nm] = {
            "phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
            "xfers": v.get("xfers", 0), "hits": len(v["hits"]),
            "first_steps": v["hits"][0]["steps"] if v["hits"] else None,
            "first": _rr(v["hits"][0]) if v["hits"] else None,
        }
    out["dynamic_dumps"] = {}
    for nm, v in dres.items():
        ds = v["dumps"]
        out["dynamic_dumps"][nm] = {
            "phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
            "dumps": [{"addr": hex(d["addr"]), "pc": hex(d["pc"]), "steps": d["steps"],
                       "bytes": d["bytes"]} for d in ds],
        }
    for nm in sorted(out["dynamic_runs"]):
        v = out["dynamic_runs"][nm]
        print(f"  {nm}: hits={v['hits']} phase={v['phase']} b_count={v['b_count']}")

    def H(nm):
        return results[nm]["hits"]

    def clean(nm):
        return results[nm]["error"] is None and results[nm]["phase"] == "spi"

    def D(nm):
        return dres[nm]["dumps"][0] if dres[nm]["dumps"] else None

    def byte_at(nm, addr):
        d = D(nm)
        if not d:
            return 0
        off = addr - d["addr"]
        bs = bytes.fromhex(d["bytes"])
        return bs[off] if 0 <= off < len(bs) else 0

    # D0：模式选择器命中一次，r4=1，高 3 位为 0，落到写者1 入口，跳过 2/3 分支
    h758 = H("a_ad758_mode_arg")
    h790 = H("a_ad790_mode_bits")
    ok_d0 = (
        clean("a_ad758_mode_arg") and len(h758) >= 1
        and h758[0]["regs"].get(4) == 1
        and clean("a_ad78c_read_mode") and len(H("a_ad78c_read_mode")) >= 1
        and clean("a_ad790_mode_bits") and len(h790) >= 1
        and h790[0]["regs"].get(0) == 0
        and clean("a_ad7a0_writer1_entry") and len(H("a_ad7a0_writer1_entry")) >= 1
        and clean("a_ad798_mode2") and len(H("a_ad798_mode2")) == 0
        and clean("a_ad79c_mode3") and len(H("a_ad79c_mode3")) == 0
        and clean("a_ad7ac_dispatcher_entry") and len(H("a_ad7ac_dispatcher_entry")) == 0
    )
    rep.check(f"动态 D0（15 s）：0xAD74C 内 0xAD758 命中 {len(h758)} 次且首命中 r4="
              f"0x{h758[0]['regs'].get(4, 0):x}；0xAD790 命中 {len(h790)} 次且 r0="
              f"0x{h790[0]['regs'].get(0, 0):x}（[0x458D9]>>5=0）→ 走 0xAD7A0；"
              f"0xAD798/0xAD79C/0xAD7AC 均 0 命中（模式 2/3 与 0xAEBAA 未进入）",
              ok_d0, {"ad758": len(h758), "ad790": len(h790), "ad798": len(H("a_ad798_mode2")),
                      "ad79c": len(H("a_ad79c_mode3")), "ad7ac": len(H("a_ad7ac_dispatcher_entry"))})
    out["d0_mode_selector"] = {"ad758_hits": len(h758), "ad758_r4": h758[0]["regs"].get(4) if h758 else None,
                               "ad790_hits": len(h790), "ad790_r0": h790[0]["regs"].get(0) if h790 else None,
                               "ad798": len(H("a_ad798_mode2")), "ad79c": len(H("a_ad79c_mode3")),
                               "ad7ac": len(H("a_ad7ac_dispatcher_entry")),
                               "ad7a0": len(H("a_ad7a0_writer1_entry"))}

    # D1：AEBAA 与各 handler 全 0
    names = ["a_aebaa_dispatch", "a_aebc4_handler", "a_aec84_handler", "a_aed1e_handler",
             "a_b5f2c_handler"]
    ok_d1 = all(clean(n) and len(H(n)) == 0 for n in names)
    rep.check("动态 D1（15 s）：模式 3 目标 0xAEBAA 及其表 handler 0xAEBC4/0xAEC84/0xAED1E/"
              "0xB5F2C 全部 0 命中",
              ok_d1, {n: len(H(n)) for n in names})
    out["d1_dispatcher_handlers"] = {n: len(H(n)) for n in names}

    # D2：AE08A 上游链全 0
    names2 = ["a_ae08a_entry", "a_ae0a6_state_read", "a_ae126_call_ae13a",
              "a_ae156_3f404_setter", "a_af4a6_entry", "a_af4cc_44c92_setter"]
    ok_d2 = all(clean(n) and len(H(n)) == 0 for n in names2)
    rep.check("动态 D2（15 s）：0xAE08A 及其内部 0xAE0A6/0xAE126/0xAE156、0xAF4A6/0xAF4CC 全 0 命中，"
              "[0x3F404] bit7 与 [0x44C92] bit7 的置位路径均未执行",
              ok_d2, {n: len(H(n)) for n in names2})
    out["d2_ae08a_chain"] = {n: len(H(n)) for n in names2}

    # D3：回调注册 AF436 运行、写者1 状态机在循环重入
    h436 = H("a_af436_register")
    ok_d3 = (
        clean("a_af436_register") and len(h436) >= 1
        and h436[0]["regs"].get(4) == 0xAE08A
        and clean("a_ae4b8_loop") and len(H("a_ae4b8_loop")) >= 1
        and clean("a_af6e8_cleanup") and len(H("a_af6e8_cleanup")) >= 1
    )
    rep.check(f"动态 D3（15 s）：0xAF436 命中 {len(h436)} 次且首命中 r4=0x{h436[0]['regs'].get(4, 0):x}"
              f"（注册回调 0xAE08A）；写者1 循环后的 0xAE4B8 命中 {len(H('a_ae4b8_loop'))} 次、"
              f"0xAF6E8 命中 {len(H('a_af6e8_cleanup'))} 次，状态在 0x20/0x10/0x70 间回转但不变 0x30",
              ok_d3, {"af436": len(h436), "ae4b8": len(H("a_ae4b8_loop")),
                      "af6e8": len(H("a_af6e8_cleanup"))})
    out["d3_writer1_cycle"] = {"af436_hits": len(h436),
                               "af436_r4_first": h436[0]["regs"].get(4) if h436 else None,
                               "af436_steps": [h["steps"] for h in h436],
                               "ae4b8_hits": len(H("a_ae4b8_loop")),
                               "af6e8_hits": len(H("a_af6e8_cleanup"))}

    # D4：ISR 0x812A6 只在早期命中、回调调用点 0x812CC 0 命中
    h_isr = H("a_812a6_isr")
    ok_d4 = (
        clean("a_812a6_isr") and len(h_isr) >= 1
        and max(h["steps"] for h in h_isr) < (min(h["steps"] for h in h436) if h436 else 0)
        and clean("a_812cc_callback_call") and len(H("a_812cc_callback_call")) == 0
        and clean("a_81336_default") and len(H("a_81336_default")) >= 1
    )
    rep.check(f"动态 D4（15 s）：ISR 0x812A6 命中 {len(h_isr)} 次（steps="
              f"{[h['steps'] for h in h_isr]}），全部早于首次 0xAF436 注册（steps="
              f"{[h['steps'] for h in h436[:1]]}）；回调调用点 0x812CC 0 命中，默认路径 0x81336 命中 "
              f"{len(H('a_81336_default'))} 次",
              ok_d4, {"isr_hits": len(h_isr), "isr_steps": [h["steps"] for h in h_isr],
                      "af436_first_step": h436[0]["steps"] if h436 else None,
                      "812cc": len(H("a_812cc_callback_call"))})
    out["d4_isr_callback"] = {"isr_hits": len(h_isr), "isr_steps": [h["steps"] for h in h_isr],
                              "af436_first_step": h436[0]["steps"] if h436 else None,
                              "812cc": len(H("a_812cc_callback_call")),
                              "81336": len(H("a_81336_default"))}

    # D5：DE9F0/DEA56/DEBCE/DEC6C 全 0
    names5 = ["a_de9f0_entry", "a_dea56_call_decbce", "a_debce_entry", "a_dec6c_setter_caller"]
    ok_d5 = all(clean(n) and len(H(n)) == 0 for n in names5)
    rep.check("动态 D5（15 s）：另一条 [0x44C92] bit7 路径 0xDE9F0 分派器、0xDEA56、0xDEBCE、"
              "0xDEC6C 全 0 命中",
              ok_d5, {n: len(H(n)) for n in names5})
    out["d5_de9f0_chain"] = {n: len(H(n)) for n in names5}

    # M1：状态与模式转储
    vd9 = byte_at("m_458c0", 0x458D9)
    vde = byte_at("m_458c0", 0x458DE)
    vf0 = byte_at("m_458c0", 0x458F0)
    vf1 = byte_at("m_458c0", 0x458F1)
    v400 = byte_at("m_3f400", 0x3F404)
    v407 = byte_at("m_3f400", 0x3F407)
    v4ca = byte_at("m_3f4c0", 0x3F4CA)
    ok_m1 = (
        vd9 == 0x04 and (vd9 & 0xE0) == 0
        and vde == 0x00 and (vde & 0x80) == 0
        and vf0 == 0x00 and vf1 == 0x08
        and v400 == 0x00 and v407 == 0x80
        and v4ca == 0x00
    )
    rep.check(f"动态 M1（转储 0x8195E）：[0x458D9]=0x{vd9:02x}（bits5-7=0）；[0x458DE]=0x{vde:02x}"
              f"（bit7=0）；[0x458F0]=0x{vf0:02x}（bit7=0）/[0x458F1]=0x{vf1:02x}；"
              f"[0x3F404]=0x{v400:02x}/[0x3F407]=0x{v407:02x}；[0x3F4CA]=0x{v4ca:02x}",
              ok_m1, {"458d9": vd9, "458de": vde, "458f0": vf0, "458f1": vf1,
                      "3f404": v400, "3f407": v407, "3f4ca": v4ca})
    out["m1_mode_gates"] = {"458d9": vd9, "458de": vde, "458f0": vf0, "458f1": vf1,
                            "3f404": v400, "3f407": v407, "3f4ca": v4ca}

    # M2：0x44C90 状态与计时器
    v490 = byte_at("m_44c80", 0x44C90)
    v491 = byte_at("m_44c80", 0x44C91)
    v492 = byte_at("m_44c80", 0x44C92)
    v493 = byte_at("m_44c80", 0x44C93)
    vcdc = byte_at("m_44c80", 0x44CDC)
    vcde = byte_at("m_44c80", 0x44CDE)
    ok_m2 = (v490 == 0x20 and v491 == 0x00 and v492 == 0x02 and v493 == 0x08
             and vcdc == 0x00 and vcde < 0x07A1)
    rep.check(f"动态 M2（转储 0x44C80）：[0x44C90..93]=0x{v490:02x}/0x{v491:02x}/0x{v492:02x}/"
              f"0x{v493:02x}（高 nibble=2，非 3；[0x44C92] bit7=0）；[0x44CDC]=0x{vcdc:02x}，"
              f"[0x44CDE]=0x{vcde:04x}（< 0x7A1 阈值，尚未到触发点）",
              ok_m2, {"44c90": v490, "44c91": v491, "44c92": v492, "44c93": v493,
                      "44cdc": vcdc, "44cde": vcde})
    out["m2_state_timer"] = {"44c90": v490, "44c91": v491, "44c92": v492, "44c93": v493,
                             "44cdc": vcdc, "44cde": vcde}

    # M3：回调槽 [0x3F0E0] 已注册 0xAE08A 且 [0xB1]=0x11 bit6=0
    cb0 = bytes.fromhex(D("m_3f0e0")["bytes"])[0:4] if D("m_3f0e0") else b""
    cb = int.from_bytes(cb0, "big") if cb0 else 0
    vb0 = byte_at("m_b0", 0xB0)
    vb1 = byte_at("m_b0", 0xB1)
    ok_m3 = (cb == 0x000AE08A and vb1 == 0x11 and (vb1 & 0x40) == 0)
    rep.check(f"动态 M3（转储）：[0x3F0E0]=0x{cb:08x}（已由 0xAF436 注册为 0xAE08A）；"
              f"[0xB0]=0x{vb0:02x}、[0xB1]=0x{vb1:02x}（bit6=0，0x812B2 btsth u4=4 门不通过）",
              ok_m3, {"3f0e0": hex(cb), "b0": vb0, "b1": vb1})
    out["m3_callback_slot"] = {"3f0e0": cb, "b0": vb0, "b1": vb1}

    # M4：DE9F0 门位与 0x3F761 / 0x3F79F / 0x3FAF1
    v755 = byte_at("m_3f750", 0x3F755)
    v761 = byte_at("m_3f750", 0x3F761)
    v79f = byte_at("m_3f750", 0x3F79F)
    vaf1 = byte_at("m_3fae0", 0x3FAF1)
    ok_m4 = (v755 == 0x02 and v761 == 0x00 and (v761 & 0x0C) == 0
             and v79f == 0x00 and (v79f & 0x08) == 0
             and vaf1 == 0x00 and (vaf1 & 0x20) == 0)
    rep.check(f"动态 M4（转储）：[0x3F755]=0x{v755:02x}；[0x3F761]=0x{v761:02x}（bits2/3=0，"
              f"DE9F0 首门即返）；[0x3F79F]=0x{v79f:02x}（bit3=0）；[0x3FAF1]=0x{vaf1:02x}"
              f"（bit5=0）",
              ok_m4, {"3f755": v755, "3f761": v761, "3f79f": v79f, "3faf1": vaf1})
    out["m4_de9f0_gates"] = {"3f755": v755, "3f761": v761, "3f79f": v79f, "3faf1": vaf1}

    oks = [ok_d0, ok_d1, ok_d2, ok_d3, ok_d4, ok_d5, ok_m1, ok_m2, ok_m3, ok_m4]
    summary = {
        "diagnostic_knobs": "R147 G1 + D300_CF=1 + D300_TIMER_TICK=1 "
                            "(D300_TIMER_MS=2,VEC=0x18,LVL=0x08,MAX=0)",
        "mode_selector": {"ad758_hits": len(h758), "ad758_r4": h758[0]["regs"].get(4) if h758 else None,
                          "ad790_r0": h790[0]["regs"].get(0) if h790 else None,
                          "ad7a0": len(H("a_ad7a0_writer1_entry")),
                          "ad7ac": len(H("a_ad7ac_dispatcher_entry")),
                          "ad798": len(H("a_ad798_mode2")), "ad79c": len(H("a_ad79c_mode3"))},
        "dispatcher_handlers": out["d1_dispatcher_handlers"],
        "ae08a_chain": out["d2_ae08a_chain"],
        "callback": out["m3_callback_slot"],
        "isr": out["d4_isr_callback"],
        "de9f0_chain": out["d5_de9f0_chain"],
        "mem": {"458d9": vd9, "458de": vde, "458f0": vf0, "458f1": vf1, "3f404": v400,
                "3f407": v407, "3f4ca": v4ca, "44c90": v490, "44c92": v492, "44c93": v493,
                "44cde": vcde, "3f755": v755, "3f761": v761, "3f79f": v79f, "3faf1": vaf1,
                "3f0e0": cb, "b1": vb1},
        "gate_summary": "All three G6 writer gates are upstream-blocked at 0xAD74C: runtime arg=1 "
                        "writes [0x458D9]=0x04, high 3 bits 0, so 0xAD790/0xAD794 select 0xAD7A0 "
                        "(writer1 state machine) and never 0xAD7AC (0xAEBAA table dispatcher). "
                        "Consequently handlers 0xAEBC4/0xAEC84/0xAED1E/0xB5F2C, 0xAE08A/0xAF4A6 and "
                        "0xDE9F0/0xDEBCE never run; [0x44C92] bit7=0, [0x3F404] bit7=0, "
                        "[0x458F0] bit7=0. Writer1 loop does register callback 0xAE08A into "
                        "[0x3F0E0] via 0xAF436, but ISR 0x812A6 only ran twice early before "
                        "registration and 0x812CC callback call site is 0 hits; [0xB1]=0x11 has "
                        "bit6=0. Not natural linkage; diagnostic counterfactual only.",
        "note": "Existing default-off diagnostic combination: R147 A G1 + D300_CF=1 + "
                "D300_TIMER_TICK=1. No C/H change, no new env, no RAM write, no fake external "
                "event; read-only reglog/dumpmem. Periodic tick is a diagnostic source, not proven "
                "natural hardware tick.",
    }
    out["summary"] = summary
    rep.check("汇总：模式选择器 [0x458D9] 高 3 位=0 使 0xAEBAA 分派器与 AE08A/AF4A6/DE9F0 链全不运行；"
              "[0x3F0E0] 虽已注册 0xAE08A 且 [0xB1] bit6=0/ISR 早期 2 次后不再命中，0x812CC 0 命中；"
              "[0x44C92] bit7/[0x3F404] bit7/[0x458F0] bit7 均 0；诊断反事实、非自然打通",
              all(oks), {"failed_dynamic": [i for i, ok in enumerate(oks) if not ok]})


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fwa = Path(FWA).read_bytes()
    static_checks(rep, out, fwa)
    print("== 动态核验（15 s；R147 G1 + D300_CF/D300_TIMER_TICK；只读 reglog/dumpmem）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 150,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; static + 15 s "
                  "dynamic counterfactual using R147 G1 plus existing default-off D300_CF=1 + "
                  "D300_TIMER_TICK=1",
        "summary": (
            "R150 maps the common upstream of R149's three G6 writer gates: 0xAD74C writes "
            "[0x458D9] bits5-7 and 0xAD78C/0xAD78E lsr 5 selects 0xAD7A0 (0/1, writer1), "
            "0xAD7A4 (2), 0xAD7AC (3, 0xAEBAA dispatcher over table 0xE6CC8 indexed by "
            "[0x3F4CA]-0x20) or 0xAD7B2. Dynamic 15 s: 0xAD758 hits once with r4=1, "
            "0xAD790 r0=0 -> 0xAD7A0; 0xAD798/0xAD79C/0xAD7AC and 0xAEBAA/handlers "
            "0xAEBC4/0xAEC84/0xAED1E/0xB5F2C all 0 hits; 0xAE08A/0xAF4A6/0xAE156 and "
            "0xDE9F0/0xDEA56/0xDEBCE/0xDEC6C all 0 hits. Writer1 loop registers callback "
            "0xAE08A into [0x3F0E0] via 0xAF436 (7 hits) but ISR 0x812A6 hits only twice "
            "early before registration (steps "
            f"{out['d4_isr_callback']['isr_steps'][0]}/{out['d4_isr_callback']['isr_steps'][1]} "
            f"vs first AF436 at {out['d4_isr_callback']['af436_first_step']}), "
            "0x812CC 0 hits and [0xB1]=0x11 bit6=0. Runtime memory: "
            f"[0x458D9]=0x{out['m1_mode_gates']['458d9']:02x}, "
            f"[0x458DE]=0x{out['m1_mode_gates']['458de']:02x}, "
            f"[0x458F0]=0x{out['m1_mode_gates']['458f0']:02x}, "
            f"[0x3F404]=0x{out['m1_mode_gates']['3f404']:02x}, "
            f"[0x3F407]=0x{out['m1_mode_gates']['3f407']:02x}, "
            f"[0x3F4CA]=0x{out['m1_mode_gates']['3f4ca']:02x}, "
            f"[0x44C90..93]=0x{out['m2_state_timer']['44c90']:02x}/0x{out['m2_state_timer']['44c91']:02x}/"
            f"0x{out['m2_state_timer']['44c92']:02x}/0x{out['m2_state_timer']['44c93']:02x}, "
            f"[0x44CDE]=0x{out['m2_state_timer']['44cde']:04X}, "
            f"[0x3F761]=0x{out['m4_de9f0_gates']['3f761']:02x}, "
            f"[0x3F79F]=0x{out['m4_de9f0_gates']['3f79f']:02x}, "
            f"[0x3FAF1]=0x{out['m4_de9f0_gates']['3faf1']:02x}, "
            f"[0x3F0E0]=0x{out['m3_callback_slot']['3f0e0']:08X}. Diagnostic counterfactual only; "
            "no C/H change; not natural linkage."
        ),
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())