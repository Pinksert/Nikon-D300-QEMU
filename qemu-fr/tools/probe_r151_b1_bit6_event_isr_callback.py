#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r151_b1_bit6_event_isr_callback.py — Round 151（[0xB1] bit6 事件位：无固件写者 + 诊断事件打通 ISR→0xAE08A→0xAF4A6）

承接 R150：写者1 状态机经 0xAF436 已把回调 0xAE08A 注册到 [0x3F0E0]，但 ISR 0x812A6 的
ch0 分支要求 [0xB1] bit6 & bit4 同时为 1；R150 动态只看到早期 2 次 ISR 且 [0xB1]=0x11
（bit6=0），0x812CC/0xAE08A/0xAF4A6 全 0。本轮继续追 [0xB1] bit6 的固件写者与事件因果：

1. 静态穷举 A3000111.bin 233,072 条解码指令：
   - 立即数 0xB1 的引用 35 处，其中 34 处紧跟 btsth/btstl 或 bandh/bandl/borh/borl
     RMW（0xAAA62 仅把 0xB1 当 syscall 参数常量写入缓冲，不访问 [0xB1]）。
   - 所有写 [0xB1] 的 RMW 只会：清 bit0/bit1/bit4/bit5/bit6/bit7，或置 bit0/bit1/bit4。
     **没有任何 borh u4=4 / beorh u4=4（置 bit6）指令**。
   - 以 ldi 0xB0 + mov/add u4=1 间接取得 0xB1 的函数 0xA8F5C/0xA92F0/0xA9568/0xA95F2/
     0xA9616 同样只清 bit1/bit5/bit7，不置 bit6。0xAF436/0xE1B94 注册时明确清 bit6、
     置 bit4/bit0；ISR 0x812A6 ch0 在 0x812C2 清 bit6 后调用 [0x3F0E0]。
   => [0xB1] bit6 与 ch1 的 bit7 对称，是固件不可置位的外部事件锁存位；bit4/bit5 才是
      固件可武装的通道使能位。
2. 动态诊断反事实（既有默认关 -global，15 s，A/B 零旋钮桥保持 phase=spi）：
   - 因果组 C：setflg-on-pc=0xA7FC6 flag4 0x780（只让 Task6 走过第一 wait，Task1 仍停
     G1，保证 bridge 保持 spi）+ inject-on-pc=0xADEB6 vec=0x3E level=0x1E
     inject-set-addr=0xB0 mask=0x0050（在写者1 循环入口 0xADEB6 的每条指令后合成
     ch0 事件：同时置 [0xB1] bit6 与 bit4）。观测 0xAF436→0xADEB6→0x812A6→0x812CC
     →0xAE08A→0xAE0F6→0xAF4A6→0xAF4CC/0xAF4D2 的完整链均执行 7 次；转储证明
     [0x3F0E0]=0xAE08A、回调入口状态 [0x44C90] 高 nibble=2、ISR 入口 [0xB1] bit6/bit4=1、
     回调后 [0x44C90] 高 nibble=3 且 [0x44C92] bit7=1、[0x458F0] bit0=1。
   - 基线组 B：R147 G1 原样（inject-on-pc=0xA8FC4 mask=0xA0，不触发 ch0），ISR 0x812A6
     只在早期 <1e9 命中 2 次，0x812CC/0xAE08A/0xAF4A6 全 0。
   - 诚实边界：C 组只打通 ch0 回调→AF4A6 置位，不包含 Task6 第二 wait/Task1 放行；
     G6 写者 0xADFC2/0xAF6B6/0xB6664、0x8195E、0x81624 仍 0 命中，Task1 仍在 G1。
     这是既有默认关诊断反事实，不是自然外部事件；不改 C/H、不新增 env、不写 RAM、
     不伪造 B 侧交互。15 s 窗口不能排除更长窗口内自然事件出现。
"""
import json
import os
import re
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
SLUG = "r151_b1_bit6_event_isr_callback"
ART = Path(REPO) / "results" / "analysis" / "artifacts" / SLUG
JSON_OUT = ART / (SLUG + ".json")
RUNTIME_B = 15.0
TICK_ENV = {
    "D300_CF": "1", "D300_TIMER_TICK": "1", "D300_TIMER_MS": "2",
    "D300_TIMER_VEC": "0x18", "D300_TIMER_LVL": "0x08", "D300_TIMER_MAX": "0",
}
Reporter = p147.Reporter
RMW_OPS = ("bandh", "bandl", "borh", "borl", "beorh", "beorl")
BIT_OPS = ("btsth", "btstl") + RMW_OPS


def _mask(mn, u4):
    """qemu-fr/target/fr/insns-impl.c：bandh/borh 用高 nibble，bandl/borl 用低 nibble。"""
    if mn in ("bandh", "borh", "beorh"):
        return ((u4 << 4) & 0xFF)
    if mn in ("bandl", "borl", "beorl"):
        return (u4 & 0x0F)
    return 0


def static_checks(rep, out, fwa):
    sa = p129.load_sites(fwa, A_BASE)
    bya = {pc: {"mn": mn, "v": v, "sz": sz} for pc, mn, v, sz in sa}

    def ia(pc, mn, **kw):
        s = bya.get(pc)
        return bool(s and s["mn"] == mn and all(s["v"].get(k) == v for k, v in kw.items()))

    # S0：镜像解码规模与关键入口
    ok_s0 = (
        len(sa) == 233072
        and ia(0x812A6, "ldi:20", i20=0x3F0E0, ri=4)
        and ia(0x812AE, "ldi:20", i20=0xB1, ri=0)
        and ia(0x812B2, "btsth", u4=4, ri=0)
        and ia(0x812BA, "btsth", u4=1, ri=0)
        and ia(0x812C2, "bandh", u4=11, ri=0)
        and ia(0x812CC, "call", ri=0)
        and ia(0xAF436, "ldi:20", i20=0x44C90, ri=6)
        and ia(0xAF45E, "ldi:20", i20=0x3F0E0, ri=12)
        and ia(0xAF462, "st", ri=4, rj=12)
        and ia(0xAF46A, "ldi:20", i20=0xB1, ri=0)
        and ia(0xAF46E, "bandh", u4=11, ri=0)
        and ia(0xAF470, "borh", u4=1, ri=0)
        and ia(0xAF472, "borl", u4=1, ri=0)
        and ia(0xAE08A, "stm1")
        and ia(0xAE0B2, "btstl", u4=8, ri=8)
        and ia(0xAE0B6, "btstl", u4=1, ri=8)
        and ia(0xAE0C2, "lduh")
        and ia(0xAE0F6, "ldi:20", i20=0xAE08A, ri=0)
        and ia(0xAE0FA, "ldi:20", i20=0xAF4A6, ri=12)
        and ia(0xAE0FE, "call:d", ri=12)
        and ia(0xAF4A6, "stm1")
        and ia(0xAF4CC, "borh", u4=8, ri=0)
        and ia(0xAF4CE, "ldi:20", i20=0x458F0, ri=0)
        and ia(0xAF4D2, "borl", u4=1, ri=0)
    )
    rep.check("静态 S0：A3000111.bin 解码 233,072 条指令；ISR 0x812A6 读 [0x3F0E0]，"
              "0x812B2/0x812BA 测 [0xB1] bit6/bit4，0x812C2 bandh u4=11 清 bit6，0x812CC call r0；"
              "0xAF436 注册 [0x3F0E0] 并以 0xAF46E bandh u4=11 清 bit6、0xAF470/472 置 bit4/bit0；"
              "0xAE08A 高 nibble=2 路径在 0xAE0FE 调 0xAF4A6，0xAF4CC/0xAF4D2 置位",
              ok_s0, {"insns": len(sa), "isr": "0x812A6", "reg": "0xAF436",
                      "callback": "0xAE08A", "setter": "0xAF4A6"})
    out["s0_entry_points"] = {"insns": len(sa), "isr": "0x812A6", "register": "0xAF436",
                              "callback": "0xAE08A", "setter": "0xAF4A6"}

    # S1：立即数 0xB1 引用 35 处；34 处紧跟 [0xB1] 位操作/测试；全量分类
    imm_b1 = []
    direct_ops = []
    for i, (pc, mn, v, sz) in enumerate(sa):
        if mn.startswith("ldi") and 0xB1 in (v.get("i20"), v.get("i8"), v.get("i32")):
            imm_b1.append(pc)
            dest = v.get("ri")
            j = i + 1
            while j < len(sa) and j <= i + 4:
                pc2, mn2, v2, _ = sa[j]
                if mn2 not in BIT_OPS or v2.get("ri") != dest:
                    break
                direct_ops.append((pc, pc2, mn2, v2.get("u4", 0), _mask(mn2, v2.get("u4", 0))))
                j += 1
    rmw_direct = [x for x in direct_ops if x[2] in RMW_OPS]
    set_bits = sorted({b for _, _, mn, u4, mask in rmw_direct if mn.startswith(("bor", "beor"))
                       for b in range(8) if mask & (1 << b)})
    clr_bits = sorted({b for _, _, mn, u4, mask in rmw_direct if mn.startswith("band")
                       for b in range(8) if not (mask & (1 << b))})
    set6_direct = [x for x in direct_ops if x[2] in ("borh", "beorh") and x[3] == 4]
    ok_s1 = (
        len(imm_b1) == 35
        and len(direct_ops) >= 50
        and len(rmw_direct) >= 30
        and not set6_direct
        and set(set_bits) == {0, 1, 4}
        and {1, 4, 5, 6, 7} <= set(clr_bits)
        and ia(0xAF46A, "ldi:20", i20=0xB1, ri=0)
        and ia(0xAF46E, "bandh", u4=11, ri=0)
        and ia(0xE1B94, "ldi:20", i20=0xB1, ri=0)
        and ia(0xE1B9C, "bandh", u4=11, ri=0)
        and ia(0xF37BA, "ldi:20", i20=0xB1, ri=0)
        and ia(0xF37BE, "bandh", u4=13, ri=0)
    )
    rep.check(f"静态 S1：立即数 0xB1 共 {len(imm_b1)} 处，其中 {len(direct_ops)} 处紧跟 [0xB1] "
              f"位测试/RMW（RMW {len(rmw_direct)} 条）；RMW 可置位集合={set_bits}（仅 0/1/4），"
              f"可清位集合={clr_bits}（含 6）；无 borh/beorh u4=4（置 bit6）",
              ok_s1, {"imm_b1": len(imm_b1), "direct_ops": len(direct_ops),
                      "rmw_direct": len(rmw_direct), "set_bits": set_bits,
                      "clear_bits": clr_bits, "set6": set6_direct})
    out["s1_direct_b1_ops"] = {
        "imm_b1_sites": len(imm_b1),
        "direct_ops": [{"ldi_pc": hex(a), "op_pc": hex(b), "mn": mn, "u4": u4, "mask": hex(mask)}
                       for a, b, mn, u4, mask in direct_ops],
        "rmw_count": len(rmw_direct), "set_bits": set_bits, "clear_bits": clr_bits,
        "set_bit6_count": len(set6_direct),
    }

    # S2：立即数 0xB0 中真正作为地址基址并在 +1 后对 [0xB1] 做 RMW 的路径只清位
    b0_addr_rmw = []
    for i, (pc, mn, v, sz) in enumerate(sa):
        if not (mn.startswith("ldi") and 0xB0 in (v.get("i20"), v.get("i8"), v.get("i32"))):
            continue
        base_reg = v.get("ri")
        # 形态：ldi 0xB0,rX ... mov rX,r0; add u4=1,r0; <bandh/bandl/... ri=0>
        for k in range(i + 1, min(len(sa) - 2, i + 10)):
            p1, m1, v1, _ = sa[k]
            p2, m2, v2, _ = sa[k + 1]
            p3, m3, v3, _ = sa[k + 2]
            if (m1 == "mov" and v1.get("rj") == base_reg
                    and m2 == "add" and v2.get("u4") == 1
                    and m3 in BIT_OPS and v3.get("ri") == v1.get("ri")):
                b0_addr_rmw.append((pc, p3, m3, v3.get("u4", 0), _mask(m3, v3.get("u4", 0))))
                break
    b0_set6 = [x for x in b0_addr_rmw if x[2] in ("borh", "beorh") and x[3] == 4]
    b0_bad = [x for x in b0_addr_rmw if x[2] not in ("bandh", "bandl", "btsth", "btstl")]
    ok_s2 = (
        len(b0_addr_rmw) >= 5 and not b0_set6 and not b0_bad
        and ia(0xA8F5C, "ldi:20", i20=0xB0, ri=6)
        and ia(0xA8F64, "bandh", u4=7, ri=0)
        and ia(0xA8F6A, "bandh", u4=13, ri=0)
        and ia(0xA8F70, "bandl", u4=13, ri=0)
        and ia(0xA92F0, "ldi:20", i20=0xB0, ri=9)
        and ia(0xA930C, "bandh", u4=13, ri=0)
        and ia(0xA9312, "bandl", u4=13, ri=0)
        and ia(0xA95F2, "ldi:20", i20=0xB0, ri=4)
        and ia(0xA95FA, "bandh", u4=13, ri=0)
        and ia(0xA95FE, "bandl", u4=13, ri=4)
        and ia(0xA9616, "ldi:20", i20=0xB0, ri=4)
    )
    rep.check(f"静态 S2：ldi 0xB0 + mov/add u4=1 间接 [0xB1] 访问 {len(b0_addr_rmw)} 处"
              f"（0xA8F5C/0xA92F0/0xA9568/0xA95F2/0xA9616 等），全部为 bandh/bandl 清位，"
              f"无置 bit6 指令",
              ok_s2, {"ops": [(hex(a), hex(b), m, u4) for a, b, m, u4, _ in b0_addr_rmw],
                      "set6": b0_set6, "bad": b0_bad})
    out["s2_b0_derived_b1_ops"] = {
        "ops": [{"ldi_pc": hex(a), "op_pc": hex(b), "mn": m, "u4": u4, "mask": hex(mask)}
                for a, b, m, u4, mask in b0_addr_rmw],
        "set_bit6_count": len(b0_set6), "non_clear_ops": b0_bad,
    }

    # S3：注册函数与 ISR 的 bit6 对称语义：AF436/E1B94 清 bit6 并置 bit4/bit0，ISR 清 bit6
    ok_s3 = (
        ia(0xAF46A, "ldi:20", i20=0xB1, ri=0)
        and ia(0xAF46E, "bandh", u4=11, ri=0)
        and ia(0xAF470, "borh", u4=1, ri=0)
        and ia(0xAF472, "borl", u4=1, ri=0)
        and ia(0xE1B94, "ldi:20", i20=0xB1, ri=0)
        and ia(0xE1B98, "bandh", u4=14, ri=0)
        and ia(0xE1B9A, "bandl", u4=14, ri=0)
        and ia(0xE1B9C, "bandh", u4=11, ri=0)
        and ia(0xE1BC2, "ldi:20", i20=0xB1, ri=0)
        and ia(0xE1BC6, "borl", u4=1, ri=0)
        and ia(0xE1BC8, "borh", u4=1, ri=0)
        and ia(0xAF48C, "ldi:20", i20=0xB1, ri=0)
        and ia(0xAF490, "bandl", u4=14, ri=0)
        and ia(0xAF492, "bandh", u4=14, ri=0)
        and ia(0xAF494, "bandh", u4=11, ri=0)
        and ia(0x812C2, "bandh", u4=11, ri=0)
        and ia(0x812E6, "bandh", u4=7, ri=0)
    )
    rep.check("静态 S3：0xAF436（0xAF46E 清 bit6、0xAF470/472 置 bit4/bit0）、0xE1B94"
              "（0xE1B98/9A/9C 清 bit4/bit0/bit6，0xE1BC6/BC8 置 bit0/bit4）、0xAF476 清理"
              "（0xAF490/92/94 清 bit0/4/6）均不置 bit6；ISR 0x812C2 清 ch0 bit6、0x812E6 清 ch1 bit7",
              ok_s3, {"af436": "clear6/set4+0", "e1b94": "clear4+0+6/set0+4", "isr_clear": "bit6/bit7"})
    out["s3_register_clear_semantics"] = {
        "af436": "0xAF46E bandh u4=11 clear bit6; 0xAF470 borh u4=1 set bit4; 0xAF472 borl u4=1 set bit0",
        "e1b94": "0xE1B98/9A/9C clear bit4/bit0/bit6; 0xE1BC6/BC8 set bit0/bit4",
        "af476_cleanup": "0xAF490/92/94 clear bit0/4/6",
        "isr_clear": "0x812C2 bandh u4=11 clear bit6; 0x812E6 bandh u4=7 clear bit7",
    }

    oks = [ok_s0, ok_s1, ok_s2, ok_s3]
    return oks


def _ag_causal(pc=None):
    ag = [
        "-global", "fr-cpu.setflg-on-pc=0x0A7FC6",
        "-global", "fr-cpu.setflg-id=4",
        "-global", "fr-cpu.setflg-bits=0x780",
        "-global", "fr-cpu.inject-on-pc=0x0ADEB6",
        "-global", "fr-cpu.inject-on-pc-vec=0x3E",
        "-global", "fr-cpu.inject-level=0x1E",
        "-global", "fr-cpu.inject-set-addr=0xB0",
        "-global", "fr-cpu.inject-set-mask=0x0050",
    ]
    if pc is not None:
        ag += ["-global", f"fr-cpu.reglog-on-pc=0x{pc:X}", "-global", "fr-cpu.reglog-max=16"]
    return ag


def _one(label, pc, mode):
    wb = dict(p147.ZERO_W_B)
    wb.update(TICK_ENV)
    if mode == "base":
        ag = list(p147.MAIN_GLOBALS) + [
            "-global", f"fr-cpu.reglog-on-pc=0x{pc:X}", "-global", "fr-cpu.reglog-max=16"]
    else:
        ag = _ag_causal(pc)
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


def _dump(label, pc, addr, length, mode="causal"):
    wb = dict(p147.ZERO_W_B)
    wb.update(TICK_ENV)
    ag = _ag_causal() + [
        "-global", f"fr-cpu.dumpmem-on-pc=0x{pc:X}",
        "-global", "fr-cpu.dumpmem-after=2000000000",
        "-global", f"fr-cpu.dumpmem-addr=0x{addr:X}",
        "-global", f"fr-cpu.dumpmem-len={length}",
    ]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc="0x0AD316",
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

    causal_jobs = [
        ("a_af436_register", 0xAF436),
        ("a_adeb6_inject_site", 0xADEB6),
        ("a_812a6_isr", 0x812A6),
        ("a_812b2_bit6_test", 0x812B2),
        ("a_812cc_callback_call", 0x812CC),
        ("a_ae08a_entry", 0xAE08A),
        ("a_ae0b2_nibble2", 0xAE0B2),
        ("a_ae0c2_threshold", 0xAE0C2),
        ("a_ae0f6_call_setup", 0xAE0F6),
        ("a_af4a6_entry", 0xAF4A6),
        ("a_af4cc_44c92_set", 0xAF4CC),
        ("a_af4d2_458f0_set", 0xAF4D2),
        ("a_adfc2_writer0", 0xADFC2),
        ("a_af6b6_writer1", 0xAF6B6),
        ("a_b6664_writer2", 0xB6664),
        ("a_8195e_g6_wait", 0x8195E),
        ("a_81624_g1_after_wait", 0x81624),
    ]
    base_jobs = [
        ("b_812a6_isr", 0x812A6),
        ("b_812cc_callback_call", 0x812CC),
        ("b_ae08a_entry", 0xAE08A),
        ("b_af4a6_entry", 0xAF4A6),
    ]
    dumps = [
        ("m_slot_at_ae08a", 0xAE08A, 0x3F0E0, 0x10),
        ("m_state_at_ae08a", 0xAE08A, 0x44C80, 0x90),
        ("m_b1_at_isr", 0x812B2, 0xB0, 0x10),
        ("m_after_44c80", 0xAF4D4, 0x44C80, 0x90),
        ("m_after_458c0", 0xAF4D4, 0x458C0, 0x40),
    ]
    results = {}
    bresults = {}
    dres = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {}
        for nm, pc, addr, length in dumps:
            futs[ex.submit(_dump, "r151_" + nm, pc, addr, length)] = ("dump", nm)
        for nm, pc in causal_jobs:
            futs[ex.submit(_one, "r151_" + nm, pc, "causal")] = ("reg", nm)
        for nm, pc in base_jobs:
            futs[ex.submit(_one, "r151_" + nm, pc, "base")] = ("base", nm)
        for f in as_completed(futs):
            kind, nm = futs[f]
            try:
                if kind == "reg":
                    results[nm] = f.result()
                elif kind == "base":
                    bresults[nm] = f.result()
                else:
                    dres[nm] = f.result()
            except Exception as e:  # pragma: no cover
                if kind == "dump":
                    dres[nm] = {"phase": None, "error": repr(e), "b_count": 0, "dumps": []}
                elif kind == "reg":
                    results[nm] = {"phase": None, "error": repr(e), "b_count": 0, "hits": []}
                else:
                    bresults[nm] = {"phase": None, "error": repr(e), "b_count": 0, "hits": []}

    out["causal_runs"] = {}
    for nm, v in results.items():
        out["causal_runs"][nm] = {
            "phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
            "hits": len(v["hits"]),
            "first_steps": v["hits"][0]["steps"] if v["hits"] else None,
            "first": _rr(v["hits"][0]) if v["hits"] else None,
        }
    out["baseline_runs"] = {}
    for nm, v in bresults.items():
        out["baseline_runs"][nm] = {
            "phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
            "hits": len(v["hits"]),
            "steps": [h["steps"] for h in v["hits"]],
            "first": _rr(v["hits"][0]) if v["hits"] else None,
        }
    out["dumps"] = {}
    for nm, v in dres.items():
        out["dumps"][nm] = {
            "phase": v["phase"], "error": v["error"], "b_count": v["b_count"],
            "dumps": [{"addr": hex(d["addr"]), "pc": hex(d["pc"]), "steps": d["steps"],
                       "bytes": d["bytes"]} for d in v["dumps"]],
        }
    for nm in sorted(out["causal_runs"]):
        v = out["causal_runs"][nm]
        print(f"  C {nm}: hits={v['hits']} phase={v['phase']} b_count={v['b_count']}")
    for nm in sorted(out["baseline_runs"]):
        v = out["baseline_runs"][nm]
        print(f"  B {nm}: hits={v['hits']} phase={v['phase']} b_count={v['b_count']}")

    def H(nm):
        return results[nm]["hits"]

    def clean(nm):
        return results[nm]["error"] is None and results[nm]["phase"] == "spi"

    def cleanb(nm):
        return bresults[nm]["error"] is None and bresults[nm]["phase"] == "spi"

    def D(nm):
        return dres[nm]["dumps"][0] if dres[nm]["dumps"] else None

    def byte_at(nm, addr):
        d = D(nm)
        if not d:
            return 0
        off = addr - d["addr"]
        bs = bytes.fromhex(d["bytes"])
        return bs[off] if 0 <= off < len(bs) else 0

    # C1：注册 + 注入点 + ISR 在注册后 7 次进入
    h436 = H("a_af436_register")
    h_inj = H("a_adeb6_inject_site")
    h_isr = H("a_812a6_isr")
    h_b2 = H("a_812b2_bit6_test")
    ok_c1 = (
        clean("a_af436_register") and len(h436) >= 6
        and h436[0]["regs"].get(4) == 0xAE08A
        and min(x["steps"] for x in h436) > 2000000000
        and clean("a_adeb6_inject_site") and len(h_inj) >= 6
        and clean("a_812a6_isr") and len(h_isr) >= 6
        and min(x["steps"] for x in h_isr) > 2000000000
        and clean("a_812b2_bit6_test") and len(h_b2) >= 6
    )
    rep.check(f"动态 C1（15 s）：0xAF436 命中 {len(h436)} 次（首命中 r4=0x{hex(h436[0]['regs'].get(4, 0)) if h436 else '0'}，"
              f"min steps={min((x['steps'] for x in h436), default=0)}）；注入点 0xADEB6 命中 {len(h_inj)} 次；"
              f"ISR 0x812A6 命中 {len(h_isr)} 次（min steps={min((x['steps'] for x in h_isr), default=0)} >2e9，"
              f"远离基线早期 1.38e8 窗口），0x812B2 测 bit6 命中 {len(h_b2)} 次",
              ok_c1, {"af436": len(h436), "adeb6": len(h_inj), "812a6": len(h_isr),
                      "812b2": len(h_b2)})
    out["c1_register_and_event"] = {
        "af436_hits": len(h436),
        "af436_r4_first": h436[0]["regs"].get(4) if h436 else None,
        "af436_first_step": min((x["steps"] for x in h436), default=None),
        "adeb6_hits": len(h_inj), "812a6_hits": len(h_isr),
        "812a6_first_step": min((x["steps"] for x in h_isr), default=None),
        "812b2_hits": len(h_b2),
    }

    # C2：ISR→回调→AF4A6→AF4CC/AF4D2 全链 7 次
    chain_names = ["a_812cc_callback_call", "a_ae08a_entry", "a_ae0b2_nibble2",
                   "a_ae0c2_threshold", "a_ae0f6_call_setup", "a_af4a6_entry",
                   "a_af4cc_44c92_set", "a_af4d2_458f0_set"]
    h_cc = H("a_812cc_callback_call")
    ok_c2 = (
        all(clean(n) and len(H(n)) >= 6 for n in chain_names)
        and h_cc[0]["regs"].get(0) == 0xAE08A
        and len(H("a_ae0b2_nibble2")) == len(H("a_ae08a_entry"))
    )
    rep.check(f"动态 C2（15 s）：0x812CC call r0 命中 {len(h_cc)} 次（r0=0x"
              f"{h_cc[0]['regs'].get(0, 0):x}），回调 0xAE08A 命中 {len(H('a_ae08a_entry'))} 次，"
              f"高 nibble=2 分支 0xAE0B2/0xAE0C2/0xAE0F6 命中 {len(H('a_ae0b2_nibble2'))}/"
              f"{len(H('a_ae0c2_threshold'))}/{len(H('a_ae0f6_call_setup'))} 次，0xAF4A6 命中 "
              f"{len(H('a_af4a6_entry'))} 次，0xAF4CC/0xAF4D2 命中 {len(H('a_af4cc_44c92_set'))}/"
              f"{len(H('a_af4d2_458f0_set'))} 次",
              ok_c2, {n: len(H(n)) for n in chain_names})
    out["c2_event_to_setter_chain"] = {
        "pcs": {n: len(H(n)) for n in chain_names},
        "812cc_r0_first": h_cc[0]["regs"].get(0) if h_cc else None,
    }

    # C3：下游未打通（Task1 仍 G1，G6 写者/G6 wait 0）
    names3 = ["a_adfc2_writer0", "a_af6b6_writer1", "a_b6664_writer2",
              "a_8195e_g6_wait", "a_81624_g1_after_wait"]
    ok_c3 = all(clean(n) and len(H(n)) == 0 for n in names3)
    rep.check("动态 C3（15 s）：G6 三个写者 0xADFC2/0xAF6B6/0xB6664、G6 wait 0x8195E 与 "
              "0x81624（G1 返回后）全 0 命中；本轮只打通 ch0 回调→AF4A6 置位，Task1 仍在 G1，"
              "不宣称协议第二轮已恢复",
              ok_c3, {n: len(H(n)) for n in names3})
    out["c3_downstream"] = {n: len(H(n)) for n in names3}

    # C4：基线组 R147 G1：ISR 仅早期 2 次，回调链 0
    b_isr = bresults["b_812a6_isr"]["hits"]
    ok_c4 = (
        all(cleanb(n) for n in ("b_812a6_isr", "b_812cc_callback_call", "b_ae08a_entry", "b_af4a6_entry"))
        and len(b_isr) == 2 and max(x["steps"] for x in b_isr) < 1000000000
        and len(bresults["b_812cc_callback_call"]["hits"]) == 0
        and len(bresults["b_ae08a_entry"]["hits"]) == 0
        and len(bresults["b_af4a6_entry"]["hits"]) == 0
    )
    rep.check(f"动态 C4（15 s 基线，R147 G1 原样）：ISR 0x812A6 仅命中 {len(b_isr)} 次（steps="
              f"{[x['steps'] for x in b_isr]}，均 <1e9 且早于注册），0x812CC/0xAE08A/0xAF4A6 全 0；"
              f"与 C1/C2 的注册后 7 次形成对照",
              ok_c4, {"isr": len(b_isr), "steps": [x["steps"] for x in b_isr],
                      "812cc": len(bresults["b_812cc_callback_call"]["hits"]),
                      "ae08a": len(bresults["b_ae08a_entry"]["hits"]),
                      "af4a6": len(bresults["b_af4a6_entry"]["hits"])})
    out["c4_baseline"] = {"isr": len(b_isr),
                          "isr_steps": [x["steps"] for x in b_isr],
                          "812cc": len(bresults["b_812cc_callback_call"]["hits"]),
                          "ae08a": len(bresults["b_ae08a_entry"]["hits"]),
                          "af4a6": len(bresults["b_af4a6_entry"]["hits"])}

    # M1：回调入口处回调槽与状态
    sd = D("m_slot_at_ae08a")
    slot = int.from_bytes(bytes.fromhex(sd["bytes"])[0:4], "big") if sd and len(sd["bytes"]) >= 8 else 0
    v490_pre = byte_at("m_state_at_ae08a", 0x44C90)
    v491_pre = byte_at("m_state_at_ae08a", 0x44C91)
    v492_pre = byte_at("m_state_at_ae08a", 0x44C92)
    v493_pre = byte_at("m_state_at_ae08a", 0x44C93)
    ok_m1 = (
        dres["m_slot_at_ae08a"]["phase"] == "spi" and slot == 0x000AE08A
        and dres["m_state_at_ae08a"]["phase"] == "spi"
        and (v490_pre & 0xF0) == 0x20 and (v490_pre & 0x09) == 0
        and (v492_pre & 0x80) == 0 and (v492_pre & 0x02) != 0
    )
    rep.check(f"动态 M1（回调入口转储）：[0x3F0E0]=0x{slot:08x}；回调入口 [0x44C90..93]="
              f"0x{v490_pre:02x}/0x{v491_pre:02x}/0x{v492_pre:02x}/0x{v493_pre:02x}"
              f"（高 nibble=2、bit3/bit0=0，[0x44C92] bit7=0/bit1=1，进入 AE08A nibble2 分支前）",
              ok_m1, {"slot": slot, "44c90": v490_pre, "44c92": v492_pre})
    out["m1_callback_entry"] = {"3f0e0": slot, "44c90": v490_pre, "44c91": v491_pre,
                                "44c92": v492_pre, "44c93": v493_pre}

    # M2：ISR 入口 [0xB1] bit6/4 同时为 1
    vb0 = byte_at("m_b1_at_isr", 0xB0)
    vb1 = byte_at("m_b1_at_isr", 0xB1)
    ok_m2 = (
        dres["m_b1_at_isr"]["phase"] == "spi"
        and (vb1 & 0x40) != 0 and (vb1 & 0x10) != 0
    )
    rep.check(f"动态 M2（转储 0x812B2）：[0xB0]=0x{vb0:02x}、[0xB1]=0x{vb1:02x}"
              f"（bit6=1、bit4=1，注入事件同时置位 ch0 事件/使能）",
              ok_m2, {"b0": vb0, "b1": vb1})
    out["m2_b1_at_isr"] = {"b0": vb0, "b1": vb1}

    # M3：回调后状态高 nibble=3 且 44C92 bit7=1
    v490_post = byte_at("m_after_44c80", 0x44C90)
    v491_post = byte_at("m_after_44c80", 0x44C91)
    v492_post = byte_at("m_after_44c80", 0x44C92)
    v493_post = byte_at("m_after_44c80", 0x44C93)
    ok_m3 = (
        dres["m_after_44c80"]["phase"] == "spi"
        and (v490_post & 0xF0) == 0x30
        and (v492_post & 0x80) != 0
    )
    rep.check(f"动态 M3（转储 0xAF4D4=AF4D2 之后）：[0x44C90..93]=0x{v490_post:02x}/0x{v491_post:02x}/"
              f"0x{v492_post:02x}/0x{v493_post:02x}（高 nibble=3、[0x44C92] bit7=1，"
              f"证明 0xAF4CC 已置位）",
              ok_m3, {"44c90": v490_post, "44c92": v492_post})
    out["m3_after_callback"] = {"44c90": v490_post, "44c91": v491_post,
                                "44c92": v492_post, "44c93": v493_post}

    # M4：回调后 [0x458F0] bit0=1
    v458f0 = byte_at("m_after_458c0", 0x458F0)
    v458f1 = byte_at("m_after_458c0", 0x458F1)
    ok_m4 = (
        dres["m_after_458c0"]["phase"] == "spi"
        and (v458f0 & 0x01) != 0
    )
    rep.check(f"动态 M4（转储 0xAF4D4）：[0x458F0]=0x{v458f0:02x}/[0x458F1]=0x{v458f1:02x}"
              f"（bit0=1，0xAF4D2 borl u4=1 已执行）",
              ok_m4, {"458f0": v458f0, "458f1": v458f1})
    out["m4_458f0"] = {"458f0": v458f0, "458f1": v458f1}

    oks = [ok_c1, ok_c2, ok_c3, ok_c4, ok_m1, ok_m2, ok_m3, ok_m4]
    out["summary"] = {
        "diagnostic_knobs_causal": "setflg-on-pc=0xA7FC6 id=4 bits=0x780 (Task6 first wait only) + "
                                   "inject-on-pc=0xADEB6 vec=0x3E level=0x1E set-addr=0xB0 "
                                   "set-mask=0x0050 + D300_CF=1/D300_TIMER_TICK=1 on B side",
        "diagnostic_knobs_baseline": "R147 G1 (setflg 0xA7FC6 0x100 + inject 0xA8FC4 vec0x3E mask0xA0)",
        "static": out["s1_direct_b1_ops"],
        "b0_derived": out["s2_b0_derived_b1_ops"],
        "event_chain": out["c2_event_to_setter_chain"],
        "callback_entry": out["m1_callback_entry"],
        "b1_at_isr": out["m2_b1_at_isr"],
        "after_callback": out["m3_after_callback"],
        "458f0": out["m4_458f0"],
        "downstream": out["c3_downstream"],
        "baseline": out["c4_baseline"],
        "conclusion": "Firmware has no instruction that sets [0xB1] bit6: direct 0xB1 RMWs and "
                      "0xB0+1 derived RMWs only clear bits or set bits 0/1/4; AF436/E1B94 clear "
                      "bit6 while arming bit4, and ISR clears bit6 after dispatch. Bit6 is an "
                      "external event latch symmetric to bit7. In the diagnostic causal group a "
                      "synthetic ch0 event (bit6+bit4) at 0xADEB6 after registration makes ISR "
                      "0x812A6 call 0xAE08A 7 times, reaches AF4A6 7 times and sets [0x44C92] "
                      "bit7 and [0x458F0] bit0; baseline G1 has 0 callback chain hits. Task1 "
                      "still blocked at G1 (0x81624=0) and G6 writers 0: not natural linkage.",
    }
    rep.check("汇总：静态证明 [0xB1] bit6 无固件置位写者（仅清位），为外部事件位；诊断反事实中"
              "注册后合成 ch0 事件使 ISR→0xAE08A→0xAF4A6 链执行 7 次并置 [0x44C92] bit7/"
              "[0x458F0] bit0，基线组 0 次；Task1/G6 写者仍未推进，非自然打通",
              all(oks), {"failed": [i for i, ok in enumerate(oks) if not ok]})


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fwa = Path(FWA).read_bytes()
    static_checks(rep, out, fwa)
    print("== 动态核验（15 s；默认关诊断反事实；只读 reglog/dumpmem）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 151,
        "source": "user continuation '继续推进双固件联动' on KNOWN_ISSUES.md §1 P1; static "
                  "exhaustive [0xB1] bit6 writer audit + 15 s diagnostic counterfactual",
        "summary": (
            "R151 proves [0xB1] bit6 has no firmware setter via 233,072 decoded instructions: "
            "35 immediate 0xB1 refs, 34 direct bit/RMW ops, 0 borh/beorh u4=4; RMWs only clear "
            "bits or set bits 0/1/4 (AF436/E1B94 clear bit6 and arm bit4; ISR 0x812C2 clears "
            "bit6). 0xB0+1 derived RMWs (0xA8F5C/0xA92F0/0xA9568/0xA95F2/0xA9616) also only "
            "clear bits. So bit6 is an external event latch symmetric to bit7. Diagnostic "
            "counterfactual: synthetic vec0x3E event with set-mask 0x0050 at 0xADEB6 after "
            "AF436 registration makes ISR 0x812A6 hit "
            f"{out['c1_register_and_event']['812a6_hits']} times (first step "
            f"{out['c1_register_and_event']['812a6_first_step']} vs AF436 first step "
            f"{out['c1_register_and_event']['af436_first_step']}), 0x812CC->0xAE08A->0xAE0F6"
            "->0xAF4A6->0xAF4CC/0xAF4D2 hit "
            f"{out['c2_event_to_setter_chain']['pcs']['a_812cc_callback_call']}/"
            f"{out['c2_event_to_setter_chain']['pcs']['a_ae08a_entry']}/"
            f"{out['c2_event_to_setter_chain']['pcs']['a_ae0f6_call_setup']}/"
            f"{out['c2_event_to_setter_chain']['pcs']['a_af4a6_entry']}/"
            f"{out['c2_event_to_setter_chain']['pcs']['a_af4cc_44c92_set']}/"
            f"{out['c2_event_to_setter_chain']['pcs']['a_af4d2_458f0_set']} times; dumps "
            f"[0x3F0E0]=0x{out['m1_callback_entry']['3f0e0']:08X}, "
            f"[0x44C90]=0x{out['m1_callback_entry']['44c90']:02x} before / "
            f"0x{out['m3_after_callback']['44c90']:02x} after, "
            f"[0x44C92]=0x{out['m3_after_callback']['44c92']:02x}, "
            f"[0x458F0]=0x{out['m4_458f0']['458f0']:02x}, "
            f"[0xB1]=0x{out['m2_b1_at_isr']['b1']:02x} at ISR entry. Baseline G1 has ISR "
            f"{out['c4_baseline']['isr']} early hits and 0 callback hits. Task1 still G1 "
            "(0x81624=0) and G6 writers 0: diagnostic counterfactual only, not natural linkage; "
            "no C/H change, no new env, no RAM write."
        ),
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
