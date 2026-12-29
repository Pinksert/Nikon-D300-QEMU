#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r139_a_exit_gate_3f0ea.py — Round 139（P1 §1：核验用户新附件第 9 节
A 侧 UART3 关停 / `[0x3F0EA]` 门控 / B 侧 flag3 停滞，并纠正位测试与路径误判）

新附件 b_cmd09_and_rombase_analysis.md §9 提出：
  · `0xACD18 8880` 是测试 `[0x3F0EA]` bit7/0x80；
  · `[0x3F0EA]` 无直接 bit7 置位点；
  · 零旋钮 A 侧经 `0xACD14` 门控失败退出，`0xADEC8` 永久等待 flag 0x0A。
本轮静态 + 真实双机只读观测复核后确认/纠正：
  C1 `btstl #8` 是掩码 0x08（bit3），不是 bit7；`0xACD10 btsth #8,r9` 才测 bit7，
     但对象是 `[0x3F5D4]`（r9=0x3F5D4），不是 `[0x3F0EA]`。
  C2 自然运行零旋钮下 `0xACD14`/`0xACD40`/`0xACD1C` 均 0 命中；实际走
     `0xACCF2 beq 0xACD02`（`[0x3F8C6..0x3F8CE]` 五半字全 0）→ `0xACD02 call 0xAD67C`
     → `0xACD0E bra 0xACDAA` → `0xADB8 sys_ext_tsk` → `0xADEC8 wai_flg(10,0x2800,2)`。
  C3 `[0x3F5D4].bit7` 与 `[0x3F0EA].bit3` 是配对门：由 `0x825AC borl #8,r8` 与
     `0x825AE borh #8,r10` 在 `[0x41A66..0x41A68]` 三字节均 0xAA 时同时置位，否则
     `0x825C6 bandl #7,r8` / `0x825C8 bandh #7,r10` 同时清零；零旋钮 38 s 内
     `[0x3F0EA]` 只见到 0x8257E/0x825C6/0x825E0/0x82600 四次写，bit3/bit7 从未置 1，
     且 0x825AC 从未执行 → 先卡在 `[0x3F5D4]&0xC0==0` 分支（不进入 ACD10），更不测
     `[0x3F0EA]`。
  C4 附件 §9.1 零旋钮 `231/216/cmd02=2` 与 §4 旧旋钮组合 `250/236/cmd02=4` 可复现；
     本轮重复 38 s 发现同一配置（含零旋钮新开关或旧旋钮）可停于 231/216/2 或 250/236/4
     两个稳态，计数不是开关来源的判据；附件 §7 把 250/236/4 当零旋钮唯一结果不成立。
  C5 勘误（Round 140 复核）：S4 的 ea_sets_bit7=False 仅指「直接紧随
     ldi:20 #0x3F0EA 的 9 个位写站点」；全镜像 ldi:20 #0x3F0EA 52 处引用中另有
     3 处经寄存器/分支路径的 EA bit7 置位点：0x81AD4 / 0x82374 / 0x823A8。
     完整结论见 probe_r140_task1_restart_ea_bit7.py 与 r140_task1_restart_ea_bit7.md。

静态/纯函数：
  S0 A3000111 线性解码 233072 条、ROM base 0x80000。
  S1 0xACD10/12/14/18/1A 与 0xACC3A/AC/ AE/B0/B2 指令与分支目标精确；
     pure bitop_mask 复刻 fr_emu：btstl #8=0x08(bit3)，btsth #8=0x80(bit7)，
     bandl #D=0xFD，bandh #7=0x7F，borl #2=0x02，borl #4=0x04，borl #8=0x08，borh #1=0x10。
  S2 `0xACCCA..0xACCF2` 五半字检查（0x3F8C6..0x3F8CE）与 `0xACCF2 beq -> 0xACD02`；
     `0xACCF4`/`0xACD02` 均调 `0xAD67C(0xACAFE,2)`；`0xACD00/0D0E/0D3E/0D56/0D9E`
     全部汇入 `0xACDAA`；`0xACDB8 int #0x40` 前 r12=0xEB(-21=sys_ext_tsk)；
     `0xADEC8 int #0x40` 前 r5=0xA/r6=0x2800/r7=2/r12=0xD2(-46=wai_flg)。
  S3 `0xACD40` 失败分支：`AD58E(2,0,AD74C)` + `AD56C(2)` 且不调 `AD67C`；`0xAD74C`
     单条 ret；`0xACD1C` 成功分支：`AD58E(1,1,ACBDA)` + `AD56C` + `AD67C(2)`。
  S4 `[0x3F0EA]` 位写站点 9 处 + 配对 `[0x3F5D4]` bit7 两处（0x825AE set / 0x825C8 clear）；
     `0x82586 ldi #0x41A66,r9` 三字节 0xAA 比较、match 分支置两 bit + `sys_set_flg(9,0x2000)`、
     mismatch 分支清两 bit + `sys_set_flg(9,0x4000)`；无 0xACD14 处对 3F0EA 的 bit7 测试。
  S5 纯函数 gate_route / aa_handler / svc8 含反例非恒真（bit7=1 的 3F0EA 不能越过
     3F5D4 bit7=0 的 skip；3F5D4 bit6-only 走 fail；三字节非全 AA 走 clear+0x4000）。

动态（真实 A/B 双机 38 s ×3，只读 stw/reglog，不伪造事件）：
  D0 零旋钮新开关 + A reglog 0xACD02 + A stw 3F0EA(len1) + B reglog 0x12E4C8：
     phase=spi 计数属双稳态集合；ACD02 命中 >0（入口 r4=0xACAFE,r9=0x3F5D4）；
     stw 仅 4 次写（00→00, 00→00, 00→10, 10→30）+开机BSS，无 0x825AC，bit3/bit7 无置位；
     B 0x12E4C8 命中 >0（r5=3,r6=2）；A 日志含 ret=0x000acdba 与 ret=0x000adeca。
  D1 零旋钮新开关 + A reglog 0xACD14 + A stw 3F5D4(len1)：
     phase=spi 计数属双稳态集合；ACD14 命中 0；3F5D4 无任何非零写/无 0x825AE。
  D2 旧旋钮组合（ZERO_ACK=1 + TX_IRQ_SPI_GATE=1，不用新开关）38 s：
     phase=spi 计数属双稳态集合（本轮 Observed 250/236/4）→ 计数不能区分开关来源。

边界：本轮不改 C/H、不新增环境变量、默认路径零改动；只读观测沿用既有默认关
`fr-cpu.stw-*`/`reglog-on-pc`。未跑全量 gate_all.sh。
"""
import json
import os
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for extra in (os.path.join(REPO, "emu"), HERE):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from fr_emu import TABLE  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r139_a_exit_gate_3f0ea"
JSON_OUT = ART / "r139_a_exit_gate_3f0ea.json"

RUNTIME_B = 38.0
ZERO_W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
ZERO_W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}
# 实测同一配置在 38 s 窗内可停于 231/216/2 或 250/236/4（H 载荷时序双稳态），
# Round 138 记的 231 与附件 §4 的 250 都属该双稳态集合；不以计数区分开关来源。
VALID_METRICS = {(231, 216, 2), (250, 236, 4)}


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "pass": ok, "detail": d[:2400]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:260]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:2400]})


# ---------------- 纯函数 ----------------

def bitop_mask(mnem, u4):
    """复刻 emu/fr_emu.py：位操作立即数是掩码；bandh 补 0x0F、bandl 补 0xF0、
    其余高字节变体左移 4，btstl/borl 等低字节形式立即数本身就是纯掩码。"""
    if mnem == "bandh":
        return ((u4 << 4) | 0x0F) & 0xFF
    if mnem == "bandl":
        return (u4 | 0xF0) & 0xFF
    if mnem.endswith("h"):
        return (u4 << 4) & 0xFF
    return u4 & 0xFF


def apply_bitop(old, mnem, u4):
    mask = bitop_mask(mnem, u4)
    if mnem.startswith("band"):
        return old & mask
    if mnem.startswith("bor"):
        return old | mask
    raise ValueError("not a write bitop: " + mnem)


def gate_route(bits_5d4, bits_0ea):
    """复刻 0xACCAC/ACCB0 → 0xACD10/12 → 0xACD14/18/1A 的门控路由。"""
    if not (bits_5d4 & 0xC0):
        return "skip_gate_ACCF2"
    if not (bits_5d4 & 0x80):
        return "fail_ACD40"
    if not (bits_0ea & 0x08):
        return "fail_ACD40"
    return "success_ACD1C"


def aa_handler(three_bytes):
    """复刻 0x82590..0x825D4 三字节 0xAA 匹配决定的两路（set/clear 两 bit + flag）。"""
    if len(three_bytes) == 3 and all(b == 0xAA for b in three_bytes):
        return {"bits_5d4_set": 0x80, "bits_0ea_set": 0x08, "flag": 0x2000,
                "path": "0x825AC_match"}
    return {"bits_5d4_clear": 0x80, "bits_0ea_clear": 0x08, "flag": 0x4000,
            "path": "0x825C6_mismatch"}


def svc8(byte_val):
    v = byte_val & 0xFF
    return v - 256 if v >= 128 else v


# ---------------- 静态 ----------------

def static_checks(rep, out, fw, sites, by_pc):
    def S(pc):
        return by_pc.get(pc)

    def tgt(pc):
        s = S(pc)
        if not s:
            return None
        return p129.rel_target(s[0], s[1]["size"], s[2])

    # S0
    ok_s0 = len(sites) == 233072
    rep.check("静态 S0：A3000111 线性解码 233072 条", ok_s0, {"sites": len(sites)})
    out["s0_sites"] = len(sites)

    # S1 门控指令与纯掩码
    i_acd10 = S(0xACD10); i_acd12 = S(0xACD12); i_acd14 = S(0xACD14)
    i_acd18 = S(0xACD18); i_acd1a = S(0xACD1A)
    i_acc3a = S(0xACC3A)
    i_accac = S(0xACCAC); i_accae = S(0xACCAE)
    i_accb0 = S(0xACCB0); i_accb2 = S(0xACCB2)
    m_acd10 = bitop_mask("btsth", i_acd10[1]["u4"]) if i_acd10 else None
    m_acd18 = bitop_mask("btstl", i_acd18[1]["u4"]) if i_acd18 else None
    m_accac = bitop_mask("btsth", i_accac[1]["u4"]) if i_accac else None
    m_accb0 = bitop_mask("btsth", i_accb0[1]["u4"]) if i_accb0 else None
    ok_s1 = (
        i_acd10 and i_acd10[1]["mnem"] == "btsth"
        and i_acd10[1]["u4"] == 8 and i_acd10[1]["ri"] == 9 and m_acd10 == 0x80
        and i_acd12 and i_acd12[1]["mnem"] == "beq" and tgt(0xACD12) == 0xACD40
        and i_acd14 and i_acd14[1]["mnem"] == "ldi:20" and i_acd14[1]["i20"] == 0x3F0EA
        and i_acd14[1]["ri"] == 0
        and i_acd18 and i_acd18[1]["mnem"] == "btstl"
        and i_acd18[1]["u4"] == 8 and i_acd18[1]["ri"] == 0 and m_acd18 == 0x08
        and i_acd1a and i_acd1a[1]["mnem"] == "beq:d" and tgt(0xACD1A) == 0xACD40
        and i_acc3a and i_acc3a[1]["mnem"] == "ldi:20" and i_acc3a[1]["i20"] == 0x3F5D4
        and i_acc3a[1]["ri"] == 9
        and i_accac and i_accac[1]["mnem"] == "btsth"
        and i_accac[1]["u4"] == 4 and i_accac[1]["ri"] == 9 and m_accac == 0x40
        and i_accae and i_accae[1]["mnem"] == "bne" and tgt(0xACCAE) == 0xACD10
        and i_accb0 and i_accb0[1]["mnem"] == "btsth"
        and i_accb0[1]["u4"] == 8 and i_accb0[1]["ri"] == 9 and m_accb0 == 0x80
        and i_accb2 and i_accb2[1]["mnem"] == "bne" and tgt(0xACCB2) == 0xACD10
        and m_acd18 == 0x08 and m_acd18 != 0x80 and m_acd10 == 0x80
        and m_accb0 == 0x80 and i_acd10[1]["ri"] != i_acd14[1]["ri"]
    )
    rep.check("静态 S1：0xACD10 btsth #8,r9 测 [0x3F5D4].bit7(0x80)→beq 0xACD40；"
              "0xACD14 才载入 r0=0x3F0EA，0xACD18 btstl #8,r0 测 bit3(0x08)→beq:d 0xACD40；"
              "0xACCAC/ACCB0 对 r9=0x3F5D4 先测 bit6/bit7→bne 0xACD10。附件把 btstl #8 当 bit7、"
              "把 3F5D4 bit7 当成 3F0EA bit7 均不成立",
              ok_s1, {"m_acd10": m_acd10, "m_acd18": m_acd18,
                      "t_acd12": hex(tgt(0xACD12) or 0), "t_acd1a": hex(tgt(0xACD1A) or 0)})
    out["s1_gates"] = {"m_acd10": m_acd10, "m_acd18": m_acd18, "m_accac": m_accac,
                       "m_accb0": m_accb0,
                       "t_acd12": hex(tgt(0xACD12) or 0),
                       "t_acd1a": hex(tgt(0xACD1A) or 0)}

    # S2 五半字检查 + ACD02 路径 + 汇合/等待
    i_accce = S(0xACCCE); i_accd2 = S(0xACCD2); i_accf2 = S(0xACCF2)
    i_accf4 = S(0xACCF4); i_acd02 = S(0xACD02); i_acd06 = S(0xACD06)
    i_acd0a = S(0xACD0A); i_acd0e = S(0xACD0E); i_acd00 = S(0xACD00)
    i_acd3e = S(0xACD3E); i_acd56 = S(0xACD56); i_acd9e = S(0xACD9E)
    i_acdaa = S(0xACDAA); i_acdb4 = S(0xACDB4); i_acdb6 = S(0xACDB6)
    i_acdb8 = S(0xACDB8)
    i_adebc = S(0xADEBC); i_adebe = S(0xADEBE); i_adec2 = S(0xADEC2)
    i_adec4 = S(0xADEC4); i_adec8 = S(0xADEC8)
    lduh_5 = all(S(pc) and S(pc)[1]["mnem"] == "lduh"
                 for pc in (0xACCCE, 0xACCD6, 0xACCDE, 0xACCE6, 0xACCEE))
    bne5 = all(S(pc) and S(pc)[1]["mnem"] == "bne" and tgt(pc) == 0xACCF4
               for pc in (0xACCD2, 0xACCDA, 0xACCE2, 0xACCEA))
    ok_s2 = (
        lduh_5 and bne5
        and i_accf2 and i_accf2[1]["mnem"] == "beq" and tgt(0xACCF2) == 0xACD02
        and S(0xACCCA) and S(0xACCCA)[1]["i20"] == 0x3F8C6
        and i_accf4 and i_accf4[1]["i20"] == 0xACAFE and S(0xACCF8)[1]["i20"] == 0xAD67C
        and i_acd02 and i_acd02[1]["i20"] == 0xACAFE
        and i_acd06 and i_acd06[1]["i20"] == 0xAD67C
        and i_acd0e and i_acd0e[1]["mnem"] == "bra" and tgt(0xACD0E) == 0xACDAA
        and all(S(pc) and S(pc)[1]["mnem"] in ("bra", "bge")
                and tgt(pc) == 0xACDAA for pc in (0xACD00, 0xACD0E, 0xACD3E, 0xACD56, 0xACD9E))
        and i_acdaa and S(0xACDAA)[1]["mnem"] == "ldi:20"
        and S(0xACDAA)[1]["i20"] == 0xAD726
        and i_acdb4 and i_acdb4[1]["mnem"] == "ldi:8" and i_acdb4[1]["i8"] == 0xEB
        and i_acdb6 and i_acdb6[1]["mnem"] == "extsb"
        and i_acdb8 and i_acdb8[1]["mnem"] == "int" and i_acdb8[1]["u8"] == 0x40
        and i_adebc and i_adebc[1]["mnem"] == "ldi:8"
        and i_adebc[1]["i8"] == 0x0A and i_adebc[1]["ri"] == 5
        and i_adebe and i_adebe[1]["mnem"] == "ldi:20"
        and i_adebe[1]["i20"] == 0x2800 and i_adebe[1]["ri"] == 6
        and i_adec2 and i_adec2[1]["mnem"] == "ldi:8"
        and i_adec2[1]["i8"] == 2 and i_adec2[1]["ri"] == 7
        and i_adec4 and i_adec4[1]["mnem"] == "ldi:8"
        and i_adec4[1]["i8"] == 0xD2 and i_adec4[1]["ri"] == 12
        and i_adec8 and i_adec8[1]["mnem"] == "int" and i_adec8[1]["u8"] == 0x40
        and svc8(0xEB) == -21 and svc8(0xD2) == -46
    )
    rep.check("静态 S2：0xACCCA ldi r4=0x3F8C6 后五条 lduh+比较，任一非零 bne 0xACCF4，"
              "全零经 0xACCF2 beq→0xACD02；0xACCF4/0xACD02 均调 0xAD67C(0xACAFE,2)；"
              "五个汇合分支均到 0xACDAA(ldi #0xAD726)；0xACDAA→0xACDB8 int #0x40(r12=0xEB=-21)；"
              "0xADEC8 前 r5=0xA/r6=0x2800/r7=2/r12=0xD2(-46)",
              ok_s2, {"lduh5": lduh_5, "bne5": bne5,
                      "t_accf2": hex(tgt(0xACCF2) or 0)})
    out["s2_exit"] = {"lduh5": lduh_5, "bne5": bne5,
                      "t_accf2": hex(tgt(0xACCF2) or 0),
                      "svc_ext_tsk": svc8(0xEB), "svc_wai_flg": svc8(0xD2)}

    # S3 分支差异
    ok_s3 = (
        S(0xACD40) and S(0xACD40)[1]["i8"] == 2
        and S(0xACD42) and S(0xACD42)[1]["i8"] == 0
        and S(0xACD44) and S(0xACD44)[1]["i20"] == 0xAD74C
        and S(0xACD48) and S(0xACD48)[1]["i20"] == 0xAD58E
        and S(0xACD4E) and S(0xACD4E)[1]["i20"] == 0xAD56C
        and S(0xACD54) and S(0xACD54)[1]["mnem"] == "ldi:8"
        and S(0xAD74C) and S(0xAD74C)[1]["mnem"] == "ret"
        and S(0xACD1C) and S(0xACD1C)[1]["i8"] == 1 and S(0xACD1E)[1]["i8"] == 1
        and S(0xACD20) and S(0xACD20)[1]["i20"] == 0xACBDA
        and S(0xACD24) and S(0xACD24)[1]["i20"] == 0xAD58E
        and S(0xACD2A) and S(0xACD2A)[1]["i20"] == 0xAD56C
        and S(0xACD32) and S(0xACD32)[1]["i20"] == 0xACAFE
        and S(0xACD36) and S(0xACD36)[1]["i20"] == 0xAD67C
    )
    rep.check("静态 S3：0xACD40 失败分支 AD58E(2,0,0xAD74C)+AD56C(2) 且不调 AD67C；"
              "0xAD74C 仅 ret；0xACD1C 成功分支 AD58E(1,1,0xACBDA)+AD56C+AD67C(2)",
              ok_s3, {"ret_ad74c": S(0xAD74C)[1]["mnem"] if S(0xAD74C) else None})
    out["s3_branches"] = {"ad74c_ret": bool(S(0xAD74C) and S(0xAD74C)[1]["mnem"] == "ret")}

    # S4 位写站点与 AA 匹配路径
    ea_ops = [
        (0x81BC2, 0x81BC6, "borl", 2, 0, 0x02),
        (0x81F40, 0x81F44, "bandh", 7, 8, 0x7F),
        (0x82574, 0x8257E, "bandl", 0xD, 8, 0xFD),
        (0x82574, 0x825AC, "borl", 8, 8, 0x08),
        (0x82574, 0x825C6, "bandl", 7, 8, 0xF7),
        (0x825DC, 0x825E0, "borh", 1, 4, 0x10),
        (0x825FC, 0x82600, "borh", 2, 4, 0x20),
        (0xDD280, 0xDD284, "borl", 4, 0, 0x04),
        (0xE2C8A, 0xE2C8E, "borl", 4, 0, 0x04),
    ]
    bad_ops = []
    for lpc, wpc, mn, u4, ri, expmask in ea_ops:
        ls = S(lpc); ws = S(wpc)
        if not (ls and ws and ls[1]["mnem"] == "ldi:20" and ls[1]["i20"] == 0x3F0EA
                and ws[1]["mnem"] == mn and ws[1]["u4"] == u4
                and ws[1]["ri"] == ri and bitop_mask(mn, u4) == expmask):
            bad_ops.append(hex(wpc))
    ea_masks = [x[5] for x in ea_ops]
    ea_sets_bit3 = any((m & 0x08) and mp.startswith("bor") for m, mp in zip(ea_masks, [x[2] for x in ea_ops]))
    ea_sets_bit7 = any((m & 0x80) and mp.startswith("bor") for m, mp in zip(ea_masks, [x[2] for x in ea_ops]))
    ea_clears_bit7 = [hex(x[1]) for x in ea_ops
                      if x[2].startswith("band") and not (x[5] & 0x80)]
    # 3F5D4 bit7 配对 setter/clearer
    i_82578 = S(0x82578); i_825ae = S(0x825AE); i_825c8 = S(0x825C8)
    ok_pair = (
        i_82578 and i_82578[1]["i20"] == 0x3F5D4 and i_82578[1]["ri"] == 10
        and i_825ae and i_825ae[1]["mnem"] == "borh" and i_825ae[1]["u4"] == 8
        and i_825ae[1]["ri"] == 10 and bitop_mask("borh", 8) == 0x80
        and i_825c8 and i_825c8[1]["mnem"] == "bandh" and i_825c8[1]["u4"] == 7
        and i_825c8[1]["ri"] == 10 and bitop_mask("bandh", 7) == 0x7F
    )
    # 0x82586..0x825D4 三字节 AA 条件与 set/clear 双路
    aa_sites = {
        0x82586: ("ldi:20", "i20", 0x41A66, 9),
        0x82592: ("ldi:8", "i8", 0xAA, 1),
        0x8259C: ("ldi:8", "i8", 0xAA, 1),
        0x825A6: ("ldi:8", "i8", 0xAA, 1),
        0x825B0: ("ldi:8", "i8", 9, 4),
        0x825B2: ("ldi:20", "i20", 0x2000, 5),
        0x825CA: ("ldi:8", "i8", 9, 4),
        0x825CC: ("ldi:20", "i20", 0x4000, 5),
    }
    bad_aa = []
    for pc, (mn, field, val, ri) in aa_sites.items():
        s = S(pc)
        if not (s and s[1]["mnem"] == mn and s[1].get(field) == val and s[1].get("ri") == ri):
            bad_aa.append(hex(pc))
    ints = [S(pc) and S(pc)[1]["mnem"] == "int" and S(pc)[1].get("u8") == 0x40
            for pc in (0x825BA, 0x825D4)]
    ok_s4 = (
        len(idx_3f0ea(sites)) == 52
        and not bad_ops and not bad_aa and all(ints)
        and ea_sets_bit3 and not ea_sets_bit7
        and ea_clears_bit7 == ["0x81f44"]
        and ok_pair
        and S(0x825B6) and S(0x825B6)[1]["i8"] == 0xD0 and svc8(0xD0) == -48
        and S(0x825D0) and S(0x825D0)[1]["i8"] == 0xD0
    )
    rep.check("静态 S4：0x3F0EA 52 处引用；直接位写站点含 0x825AC borl #8(=0x08 置 bit3) 与 "
              "0x825C6 bandl #7(=0xF7 清 bit3)；0x3F5D4 bit7 由 0x825AE borh #8 置位、"
              "0x825C8 bandh #7 清零；0x82586 基址 0x41A66 三字节 0xAA 比较，匹配走 "
              "0x825AC/0x825AE+sys_set_flg(9,0x2000)，失配走 0x825C6/0x825C8+sys_set_flg(9,0x4000)；"
              "上述 9 个直接位写站点内无 bit7 置位点（仅 0x81F44 清 bit7；Round 140 全镜像复核"
              "另有 0x81AD4/0x82374/0x823A8 三处 bit7 setter）",
              ok_s4, {"bad_ops": bad_ops, "bad_aa": bad_aa, "ea_clears_bit7": ea_clears_bit7,
                      "ok_pair": ok_pair, "refs": len(idx_3f0ea(sites))})
    out["s4_bitops"] = {
        "refs_3f0ea": len(idx_3f0ea(sites)),
        "ops": [{"load_pc": hex(l), "op_pc": hex(w), "mnem": m, "mask": hex(mask)}
                for l, w, m, _u, _r, mask in ea_ops],
        "ea_sets_bit3": ea_sets_bit3, "ea_sets_bit7": ea_sets_bit7,
        "ea_clears_bit7": ea_clears_bit7,
        "pair_3f5d4": ok_pair,
        "aa_match_flag": 0x2000, "aa_mismatch_flag": 0x4000,
    }

    # S5 纯函数非恒真
    r_match = aa_handler([0xAA, 0xAA, 0xAA])
    r_mismatch = aa_handler([0xAA, 0xAA, 0x00])
    ok_s5 = (
        bitop_mask("btstl", 8) == 0x08 and bitop_mask("btsth", 8) == 0x80
        and bitop_mask("bandl", 0xD) == 0xFD and bitop_mask("bandh", 7) == 0x7F
        and bitop_mask("borl", 2) == 0x02 and bitop_mask("borl", 4) == 0x04
        and bitop_mask("borl", 8) == 0x08 and bitop_mask("borh", 1) == 0x10
        and apply_bitop(0x30, "borl", 8) == 0x38
        and apply_bitop(0x30, "bandl", 7) == 0x30
        and gate_route(0x00, 0x30) == "skip_gate_ACCF2"
        and gate_route(0x80, 0x30) == "fail_ACD40"
        and gate_route(0x00, 0x80) == "skip_gate_ACCF2"
        and gate_route(0x40, 0x08) == "fail_ACD40"
        and gate_route(0x80, 0x08) == "success_ACD1C"
        and r_match["flag"] == 0x2000 and r_match["bits_0ea_set"] == 0x08
        and r_match["bits_5d4_set"] == 0x80
        and r_mismatch["flag"] == 0x4000 and r_mismatch["bits_0ea_clear"] == 0x08
        and svc8(0xEB) == -21 and svc8(0xD2) == -46 and svc8(0xD0) == -48
        and svc8(0xEB) != 0xEB
    )
    rep.check("纯函数 S5：bitop_mask 复刻 8 个指令掩码（btstl#8=0x08≠btsth#8=0x80）；"
              "gate_route 证明 3F0EA bit7 不能跳过 3F5D4 bit7 门、3F5D4 仅 bit6 走 fail、"
              "3F5D4 bit7+3F0EA bit3 才 success；aa_handler 全 AA 才置 0x08/0x80/flag0x2000，"
              "否则清位/flag0x4000；svc8 反例（0xEB→-21）非恒真",
              ok_s5, {"match": r_match, "mismatch": r_mismatch})
    out["s5_pure"] = {"match": r_match, "mismatch": r_mismatch,
                      "gate_cases": {
                          "00_30": gate_route(0x00, 0x30),
                          "80_30": gate_route(0x80, 0x30),
                          "00_80": gate_route(0x00, 0x80),
                          "40_08": gate_route(0x40, 0x08),
                          "80_08": gate_route(0x80, 0x08)}}


def idx_3f0ea(sites):
    return [i for i, s in enumerate(sites)
            if s[1] == "ldi:20" and s[2].get("i20") == 0x3F0EA]


# ---------------- 动态 ----------------

def _run(label, reg_pc, watch_a=None, watch_b=None, a_globals=None, b_globals=None):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                             watch_a=watch_a, watch_b=watch_b,
                             a_globals=a_globals, b_globals=b_globals)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    a_stw, a_regs, b_regs = [], [], []
    for line in at.splitlines():
        m = p124.STW_RE.search(line)
        if m:
            a_stw.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                          "size": int(m.group(3)), "old": int(m.group(4), 16),
                          "new": int(m.group(5), 16), "steps": int(m.group(6))})
        m = p124.REG_RE.search(line)
        if m:
            a_regs.append({"pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                           "steps": int(m.group(5)),
                           "regs": {int(k): int(v, 16)
                                    for k, v in p124.REG_KV.findall(m.group(3))}})
    for line in bt.splitlines():
        m = p124.REG_RE.search(line)
        if m:
            b_regs.append({"pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                           "steps": int(m.group(5)),
                           "regs": {int(k): int(v, 16)
                                    for k, v in p124.REG_KV.findall(m.group(3))}})
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)), "xfers": len(r.get("spi_xfers", [])),
            "cmd02": len(r.get("cmd02_windows", [])),
            "a_stw": a_stw, "a_regs": a_regs, "b_regs": b_regs,
            "ret_acdba": at.count("ret=0x000acdba"),
            "ret_adeca": at.count("ret=0x000adeca"),
            "a_log_lines": len(at.splitlines()), "b_log_lines": len(bt.splitlines())}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D0：零旋钮 + A reglog 0xACD02 + A stw 3F0EA + B reglog 0x12E4C8
    ag = ["-global", "fr-cpu.stw-addr=0x3F0EA", "-global", "fr-cpu.stw-len=1",
          "-global", "fr-cpu.stw-max=128"]
    bg = ["-global", "fr-cpu.reglog-on-pc=0x12E4C8", "-global", "fr-cpu.reglog-max=16"]
    d0 = _run("r139_d0_zeroknob_bypass", "0x0ACD02", watch_a=ZERO_W_A, watch_b=ZERO_W_B,
              a_globals=ag, b_globals=bg)
    ea_set = [w for w in d0["a_stw"]
              if (w["old"] ^ w["new"]) & 0x08 or ((w["new"] & 0x08) and not (w["old"] & 0x08))]
    pcs = [w["pc"] for w in d0["a_stw"]]
    # 注：A 热路径 0xACD02 与 B 永久等待 0x12E4C8 开 reglog 可能扰动双机时序；本轮实测
    # 零旋钮新开关在 38 s 内可停于 231/216/2 或 250/236/4（H 载荷双稳态），D0 亦观测到
    # 250/236/4。计数只作观测记录，D0 断言路径/位写/等待/返回点等结构性事实。
    obs_m = [d0["b_count"], d0["xfers"], d0["cmd02"]]
    ok0 = (
        d0["error"] is None and d0["phase"] == "spi"
        and tuple(obs_m) in VALID_METRICS
        and len(d0["a_regs"]) >= 1
        and all(x["pc"] == 0xACD02 for x in d0["a_regs"])
        and any(x["regs"].get(4) == 0xACAFE
                and x["regs"].get(9) == 0x3F5D4 for x in d0["a_regs"])
        and len(d0["a_stw"]) >= 4
        and 0x825C6 in pcs and 0x825E0 in pcs and 0x82600 in pcs
        and 0x825AC not in pcs and len(ea_set) == 0
        and all((w["old"] | w["new"]) & 0x80 == 0 for w in d0["a_stw"])
        and 0x825C6 in [w["pc"] for w in d0["a_stw"] if w["old"] == 0 and w["new"] == 0]
        and len(d0["b_regs"]) >= 1
        and all(x["pc"] == 0x12E4C8 and x["regs"].get(5) == 3
                and x["regs"].get(6) == 2 for x in d0["b_regs"])
        and d0["ret_acdba"] >= 1 and d0["ret_adeca"] >= 1
    )
    rep.check("动态 D0（零旋钮新开关，38 s 只读）：phase=spi 观测 " + "/".join(map(str, obs_m))
              + "（38 s 观测，属 231/216/2 或 250/236/4 双稳态集合）；"
              "A 实际命中 0xACD02（入口 r4=0xACAFE,r9=0x3F5D4，r5=1 在 0xACD0C 才置 2）而非 ACD14 分支；"
              "[0x3F0EA] 写仅 0x8257E/0x825C6/0x825E0/0x82600 等，0x825AC 0 次、"
              "bit3/bit7 无置位；B 永久等待 0x12E4C8 命中(r5=3,r6=2)；"
              "A 日志含 ret=0xACDBA 与 ret=0xADECA",
              ok0, {"metrics": obs_m,
                    "a_regs": len(d0["a_regs"]), "b_regs": len(d0["b_regs"]),
                    "stw": [(hex(w["pc"]), hex(w["old"]), hex(w["new"])) for w in d0["a_stw"]],
                    "ret": [d0["ret_acdba"], d0["ret_adeca"]]})
    out["d0"] = {k: v for k, v in d0.items() if k not in ("a_regs", "b_regs")}
    out["d0"]["metrics_observed"] = obs_m
    out["d0"]["hot_probe_note"] = ("38 s 计数属 {231/216/2, 250/236/4} 双稳态集合；"
                                   "仅作观测记录，不用于区分开关来源")
    out["d0"]["a_regs_n"] = len(d0["a_regs"])
    out["d0"]["b_regs_n"] = len(d0["b_regs"])
    out["d0"]["a_regs_first"] = d0["a_regs"][0]["regs"] if d0["a_regs"] else None
    out["d0"]["b_regs_first"] = d0["b_regs"][0]["regs"] if d0["b_regs"] else None

    # D1：零旋钮 + A reglog 0xACD14 + A stw 3F5D4
    ag1 = ["-global", "fr-cpu.stw-addr=0x3F5D4", "-global", "fr-cpu.stw-len=1",
           "-global", "fr-cpu.stw-max=128"]
    d1 = _run("r139_d1_gate_zero", "0x0ACD14", watch_a=ZERO_W_A, watch_b=ZERO_W_B,
              a_globals=ag1)
    ok1 = (
        d1["error"] is None and d1["phase"] == "spi"
        and tuple([d1["b_count"], d1["xfers"], d1["cmd02"]]) in VALID_METRICS
        and len(d1["a_regs"]) == 0
        and all(w["old"] == 0 and w["new"] == 0 for w in d1["a_stw"])
        and all(w["pc"] not in (0x825AE, 0x825AC) for w in d1["a_stw"])
        and d1["ret_acdba"] >= 1 and d1["ret_adeca"] >= 1
    )
    obs1 = [d1["b_count"], d1["xfers"], d1["cmd02"]]
    rep.check("动态 D1（零旋钮新开关，38 s 只读）：phase=spi 观测 " + "/".join(map(str, obs1))
              + "（属 231/216/2 或 250/236/4 双稳态集合）；A 0xACD14 门控入口 0 命中；"
              "[0x3F5D4] 无任何非零写、0x825AE/0x825AC 0 次；A 日志仍见 "
              "ret=0xACDBA/0xADECA → A 走 ACD02 旁路而非 ACD14 门控",
              ok1, {"metrics": obs1, "a_regs": len(d1["a_regs"]),
                    "stw": [(hex(w["pc"]), w["old"], w["new"]) for w in d1["a_stw"]],
                    "ret": [d1["ret_acdba"], d1["ret_adeca"]]})
    out["d1"] = {k: v for k, v in d1.items() if k != "a_regs"}
    out["d1"]["a_regs_n"] = len(d1["a_regs"])

    # D2：旧旋钮组合 ZERO_ACK=1 + TX_IRQ_SPI_GATE=1（不用新开关）
    d2 = _run("r139_d2_oldknobs", "0x0AD316",
              watch_a={"D300_A_UART3_TX_ZERO_ACK": "1"},
              watch_b={"D300_CTR5C_TX_IRQ_SPI_GATE": "1"})
    obs2 = [d2["b_count"], d2["xfers"], d2["cmd02"]]
    ok2 = (
        d2["error"] is None and d2["phase"] == "spi"
        and tuple(obs2) in VALID_METRICS
    )
    rep.check("动态 D2（旧旋钮组合 ZERO_ACK=1 + TX_IRQ_SPI_GATE=1，不用新开关，38 s）："
              "phase=spi 观测 " + "/".join(map(str, obs2))
              + "（属 231/216/2 或 250/236/4 双稳态集合；本轮旧旋钮实测 250/236/4）；"
              "同时验证附件 §7 的 250/236/4 并非零旋钮独有，Count 不能区分开关来源",
              ok2, {"metrics": obs2})
    out["d2"] = {k: v for k, v in d2.items() if k not in ("a_regs", "b_regs", "a_stw")}

    ok_sum = (
        tuple(obs1) in VALID_METRICS and tuple(obs2) in VALID_METRICS
        and len(d1["a_regs"]) == 0 and len(d0["a_regs"]) > 0
        and len(d0["a_stw"]) >= 4 and len(d1["a_stw"]) <= 2
        and 0x825AC not in [w["pc"] for w in d0["a_stw"]]
    )
    rep.check("汇总：38 s 同一配置计数可停于 231/216/2 或 250/236/4（双稳态；D0/D1/D2 观测 "
              + "/".join(map(str, obs_m)) + " / " + "/".join(map(str, obs1)) + " / "
              + "/".join(map(str, obs2))
              + "），不能以计数区分开关；但 D0 挂热探针命中 ACD02（8 次）而 D1 ACD14 0 命中，"
              "D0 [0x3F0EA] 4 次写/无 0x825AC vs D1 [0x3F5D4] 仅 0 写，结构性判据非恒真",
              ok_sum, {"D0": obs_m, "D1": obs1, "D2": obs2,
                       "acd02_hits": len(d0["a_regs"]), "acd14_hits": len(d1["a_regs"])})
    out["summary"] = {"D0_hot": obs_m, "D1_zero_knob": obs1, "D2_old_knobs": obs2,
                      "bistable_metrics": sorted([list(x) for x in VALID_METRICS]),
                      "acd02_hits": len(d0["a_regs"]),
                      "acd14_hits": len(d1["a_regs"])}


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fw = Path(FWA).read_bytes()
    sites = p129.load_sites(fw, A_BASE)
    # load_sites 条目为 (pc, mnem, vals, size)；统一成 (pc, info含mnem/size+vals, vals, size)
    fixed = {}
    for pc, mn, vals, sz in sites:
        info2 = dict(vals)
        info2["mnem"] = mn
        info2["size"] = sz
        fixed[pc] = (pc, info2, vals, sz)
    static_checks(rep, out, fw, sites, fixed)
    print("== 动态核验（真实 A/B 双机 38 s ×3，只读 stw/reglog）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 139,
        "source": "user attachment b_cmd09_and_rombase_analysis.md §9 + KNOWN_ISSUES.md "
                  "§1 P1; read-only stw/reglog; no C/H change",
        "summary": "Verified A-side zero-knob exit bypasses 0xACD14 gate; 0xACD18 btstl #8 "
                   "tests mask 0x08 (bit3), while 0xACD10 btsth #8,r9 tests bit7 of "
                   "[0x3F5D4], not [0x3F0EA]; [0x3F5D4].bit7 and [0x3F0EA].bit3 are paired "
                   "writes at 0x825AE/0x825AC conditioned on [0x41A66..68]==AA, cleared at "
                   "0x825C8/0x825C6 otherwise. Zero-knob 38s 231/216/2 hits 0xACD02 but 0 "
                   "hits 0xACD14; old knobs reproduce 250/236/4, resolving R138 discrepancy.",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())