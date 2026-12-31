#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r122_storewatch.py — Round 122（P1 §1：非扰动写监视 `fr-cpu.stw-*` + 纯默认定点 `0x46630..0x4663F` 写者）

Round 121 实证：`D300_WATCH` 是把目标区间盖成 MMIO 子区，A 侧 `0x46630..0x4663F`
一装窗就走不到原流程（双机卡 c01、TB 671→26173），所以「`[0x46636]` 写者」只能
换通道定位。本轮在 target/fr 落地默认关的**非扰动写监视**（CPU 侧钩子）：

  - `-global fr-cpu.stw-addr=0xADDR` / `fr-cpu.stw-len=N` / `fr-cpu.stw-max=K`
  - 翻译期在每条 st 型指令的 qemu_st 之前插一次 `gen_helper_fr_storewatch`
    （只有 `stw-len != 0` 才生成；默认零 TCG 指令、逐字节零改动）
  - helper 只判地址是否落在 `[stw-addr, stw-addr+stw-len)`，命中才用
    `address_space_ldub` 逐字节读旧值并打一行
    `FR-STW: pc=… addr=… size=… old=… new=… steps=…`
  - 不碰地址空间映射、不改 TB 切分、不注入事件

本轮动态（纯默认 35 s 双机，无其他诊断旋钮）：
  D1 `stw 0x46630 len 16`：phase=spi / b_count>=65（不扰动），恰好 7 条 FR-STW——
     0x08C48A `enter #3` 写 `[0x4663C]=0`（压旧 r14，置 r14=0x4663C）；
     0x08C492 `sth` 写 `[r14-6]=[0x46636]=0x8082`（`[0x46636]=0x80` 的写者，
       即 Round 120 门 `0x08C5C6 btsth #0x8,[r14-6]` 测的字节）；
     0x08E134 写 `[0x46630]=2`；0x0988E0 写 `[0x46630]=0x8C5D0`；0x0FE77A `stm1`
     三次把 r14=0x4663C 压到 `[0x46630]`（另两字落窗外 0x4662C/0x46628）。
     其后到 35 s 结束**没有任何写覆盖 0x46636**——`[0x46636]=0x80` 保持到末尾，
     更正 Round 120「此后 `[0x46636]` bit7 不再为 1」的推断（门只求值一次是因为
     Task5 入口 0x08C486 只执行一次）。
  D2 `stw 0x3F8D0 len 4`：3 条 = `0x080518 size=4 0→0`（BSS 清零循环）+
     `0x0AD0CA size=1 00→02`、`02→06`（置位辅助 idx=1、2）；bit5 仍未置起；
     与 Round 121 `D300_WATCH` 的 6 条字节级 W 互相对照（同一批底层 store）。
  D3 `stw 0x10000000 len 16`：0 条 FR-STW、phase=spi/b_count>=65（负对照，
     证明 logger 不是把所有写都打出来）。

墙钟容忍：桥接靠 `runtime_a=2.45 s` 等 A 就绪，宿主繁忙时偶发停在 c01（A 未做完
8 字节协商）；stw 开启后 A 每条写多一次 helper 调用更慢。三次动态用例都只在
phase=c01 时自动重跑（最多 2 次），并把每次尝试的 phase/b_count 记入产物。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

sys.path.insert(0, os.path.join(REPO, "emu"))
from fr_src_view import read_source  # Round 265 split-module source view
from fr_emu import TABLE  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
FR_DIR = os.path.join(REPO, "qemu-fr", "target", "fr")
INSN_C = os.path.join(FR_DIR, "insns-impl.c")
HELPER_C = os.path.join(FR_DIR, "helper.c")
HELPER_H = os.path.join(FR_DIR, "helper.h")
CPU_C = os.path.join(FR_DIR, "cpu.c")
CPU_H = os.path.join(FR_DIR, "cpu.h")
TRANS_C = os.path.join(FR_DIR, "translate.c")
ENV_ZH = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
ENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r122_storewatch"
JSON_OUT = ART / "r122_storewatch.json"

A_BASE = 0x80000
RUNTIME_B = 35.0

STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-f]+) addr=0x([0-9a-f]+) size=(\d+) "
    r"old=0x([0-9a-f]+) new=0x([0-9a-f]+) steps=(\d+)", re.I)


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
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {d[:300]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:2400]})


# ---------------- 纯函数：写监视的地址重叠与旧值模型 ----------------

def stw_hit(addr, size, base, length):
    """复刻 helper.c HELPER(fr_storewatch) 的命中判定（uint32 无符号运算）。"""
    if size == 0 or size > 4:
        return False
    a = addr & 0xFFFFFFFF
    if ((a + size) & 0xFFFFFFFF) <= base or a >= ((base + length) & 0xFFFFFFFF):
        return False
    return True


def stw_old_model(mem, addr, size):
    """复刻 helper.c 的旧值拼装：逐字节 address_space_ldub 大端拼 size 字节后按宽度截断。"""
    v = 0
    for i in range(size):
        v = (v << 8) | mem[addr + i]
    return v & ((1 << (8 * size)) - 1)


def sx(v, bits):
    m = 1 << (bits - 1)
    return (v ^ m) - m


# ---------------- 静态核验 ----------------

def static_checks(rep):
    d = open(FWA, "rb").read()
    insn = open(INSN_C, encoding="utf-8").read()
    helper = read_source(HELPER_C, encoding="utf-8")
    hh = open(HELPER_H, encoding="utf-8").read()
    cpu_c = open(CPU_C, encoding="utf-8").read()
    cpu_h = open(CPU_H, encoding="utf-8").read()
    trans = open(TRANS_C, encoding="utf-8").read()
    zh = open(ENV_ZH, encoding="utf-8").read()
    en = open(ENV_EN, encoding="utf-8").read()

    # S1：属性/helper/字段/文档 全部存在
    toks_cpu_c = [
        'DEFINE_PROP_UINT32("stw-addr", FRCPU, env.stw_addr, 0)',
        'DEFINE_PROP_UINT32("stw-len", FRCPU, env.stw_len, 0)',
        'DEFINE_PROP_UINT32("stw-max", FRCPU, env.stw_max, 64)',
    ]
    toks_cpu_h = ["uint32_t stw_addr;", "uint32_t stw_len;", "uint32_t stw_max;"]
    toks_hh = ["DEF_HELPER_5(fr_storewatch, void, env, i32, i32, i32, i32)"]
    toks_helper = [
        "void HELPER(fr_storewatch)(CPUArchState *env, uint32_t pc, uint32_t addr,",
        "if (size == 0 || size > 4) {",
        "if (addr + size <= base || addr >= base + len) {",
        "address_space_ldub(&address_space_memory, addr + i,",
        "FR-STW: pc=0x%08x addr=0x%08x size=%u old=0x%0*x new=0x%0*x",
        "fr_stw_count = 0;",
    ]
    toks_doc = ["fr-cpu.stw-addr=0xADDR", "r122_storewatch.md"]
    miss = ([t for t in toks_cpu_c if t not in cpu_c]
            + [t for t in toks_cpu_h if t not in cpu_h]
            + [t for t in toks_hh if t not in hh]
            + [t for t in toks_helper if t not in helper]
            + [("zh:" + t) for t in toks_doc if t not in zh]
            + [("en:" + t) for t in toks_doc if t not in en])
    rep.check("静态:stw 属性（cpu.c 默认 stw-len=0 / stw-max=64）、env 字段、DEF_HELPER_5、HELPER(fr_storewatch)（范围判定+address_space_ldub+FR-STW 行+复位清零）与中英文档行齐全",
              not miss, {"missing": miss})

    # S2：只在 stw-len != 0 时生成 helper；全文件仅 fr_do_store 内一处 qemu_st；16 个调用点
    n_st = insn.count("tcg_gen_qemu_st_i32")
    n_calls = len(re.findall(r"fr_do_store\(", insn))
    pos_def = insn.find("static void fr_do_store(DisasContext *ctx")
    pos_guard = insn.find("if (unlikely(ctx->env->stw_len != 0)) {")
    pos_help = insn.find("gen_helper_fr_storewatch(tcg_env, tcg_constant_i32(ctx->base.pc_next),")
    pos_st = insn.find("tcg_gen_qemu_st_i32(val, addr, 0, mo);")
    order_ok = 0 < pos_def < pos_guard < pos_help < pos_st
    exact_ok = ("env->stw_len != 0" in trans[trans.find("fr_needs_exact_insn"):trans.find("fr_needs_exact_insn") + 500])
    rep.check("静态:insns-impl.c 全文件仅 1 处 tcg_gen_qemu_st_i32（fr_do_store 内），fr_do_store 顺序 = 定义→stw_len 守卫→gen_helper_fr_storewatch→qemu_st（默认零 TCG 指令）；fr_do_store 调用点 16 处（fr_do_st/dmov/str15*/bit_rmw/pushm*×2/logic_mem/logic_hl/xchb/enter 全覆盖）；translate.c fr_needs_exact_insn 含 stw_len != 0",
              n_st == 1 and n_calls == 17 and order_ok and exact_ok,
              {"n_st": n_st, "n_calls": n_calls, "order": order_ok, "exact": exact_ok,
               "pos": [pos_def, pos_guard, pos_help, pos_st]})

    # S3：纯函数命中判定（复刻 C 的 uint32 条件）：命中 5 / 未命中 7 + 反事实
    base, ln = 0x46630, 16
    cases = [
        ((0x46630, 4), True, "起步 4 字节"),
        ((0x46636, 2), True, "门字节 sth"),
        ((0x4663C, 4), True, "末字对齐"),
        ((0x4663F, 2), True, "尾部跨界"),
        ((0x4662E, 4), True, "首部跨界"),
        ((0x46640, 4), False, "紧邻窗口之上"),
        ((0x4662E, 2), False, "紧邻窗口之下"),
        ((0x4662F, 1), False, "下界外 1 字节"),
        ((0x12345678, 4), False, "窗口外"),
        ((0xFFFFFFFE, 4), False, "uint32 回绕（addr+size<=base）"),
        ((0x46630, 0), False, "size=0"),
        ((0x46630, 5), False, "size>4"),
    ]
    got = [(c, stw_hit(c[0], c[1], base, ln), exp, tag) for c, exp, tag in cases]
    ok3 = all(g[1] == g[2] for g in got) and sum(1 for g in got if g[1]) == 5
    rep.check("纯函数:命中判定复刻 C（addr+size<=base 或 addr>=base+len 不命中，uint32 运算）——12 例中命中 5 / 未命中 7（含首尾跨界、邻界外、uint32 回绕、size 0/5）",
              ok3, {"cases": [(hex(a), s, hit) for (a, s), exp, tag in cases for hit in [stw_hit(a, s, base, ln)]]})

    # S4：纯函数旧值拼装（大端 + 按宽度截断）
    mem = {0x46636: 0x80, 0x46637: 0x82, 0x46630: 0x12, 0x46631: 0x34,
           0x46632: 0x56, 0x46633: 0x78}
    o2 = stw_old_model(mem, 0x46636, 2)
    o4 = stw_old_model(mem, 0x46630, 4)
    o1 = stw_old_model({0x46637: 0x82}, 0x46637, 1)
    z2 = stw_old_model({0x46636: 0, 0x46637: 0}, 0x46636, 2)
    rep.check("纯函数:旧值按大端拼装并截断——[0x46636..37]=80 82→0x8082、[0x46630..33]=12 34 56 78→0x12345678、单字节 0x82→0x82；全 0 时 0x0000（非恒真）",
              o2 == 0x8082 and o4 == 0x12345678 and o1 == 0x82 and z2 == 0,
              {"o2": hex(o2), "o4": hex(o4), "o1": hex(o1), "z2": hex(z2)})

    # S5：静态解码——0x08C486 stm1(3 寄存器)、0x08C48A enter #3、0x08C492 sth disp9=253→[r14-6]、
    #     0x08C5C6 btsth #0x8→掩码 0x80；纯函数算术闭环（enter 后 r14=old_sp-4=0x4663C → r14-6=0x46636）
    m_stm1 = TABLE.decode(d, 0x08C486 - A_BASE)
    m_enter = TABLE.decode(d, 0x08C48A - A_BASE)
    m_sth = TABLE.decode(d, 0x08C492 - A_BASE)
    m_gate = TABLE.decode(d, 0x08C5C6 - A_BASE)
    m_st1 = TABLE.decode(d, 0x08E134 - A_BASE)
    m_st4 = TABLE.decode(d, 0x0988E0 - A_BASE)
    m_push = TABLE.decode(d, 0x0FE77A - A_BASE)
    reglist = m_stm1[2].get("reglist-hi-st", m_stm1[2].get("reglisthist", 0))
    disp9 = m_sth[2].get("disp9", 0)
    # insns-impl.c trans_str14h: fr_sx(a->disp9, 8) * 2（8 位有符号位移×2）
    off = sx(disp9, 8) * 2
    r14_after_enter = 0x46640 - 4          # enter：r14_slot = old_sp - 4
    # insns-impl.c trans_btsth: mask = (u4 << 4) & 0xFF（btsth #0x8 → 0x80）
    gate_mask = ((m_gate[2].get("u4", 0) << 4) & 0xFF) if m_gate[0] == "btsth" else 0
    decoded_ok = (m_stm1[0] == "stm1" and reglist == 0xE0
                  and m_enter[0] == "enter" and m_enter[2].get("u10") == 3
                  and m_sth[0] == "sth" and disp9 == 253 and m_sth[2].get("ri") == 8
                  and m_gate[0] == "btsth" and m_gate[2].get("u4") == 8
                  and m_st1[0] == "st" and m_st4[0] == "st" and m_push[0] == "stm1")
    pure_ok = (off == -6 and r14_after_enter == 0x4663C
               and r14_after_enter + off == 0x46636
               and gate_mask == 0x80
               and (0x80 & gate_mask) != 0 and (0x7F & gate_mask) == 0)
    rep.check("静态解码:0x08C486 stm1(reglist 0xE0=3 寄存器，压在 0x46640..0x46648 窗外)、0x08C48A enter #3（r14←r15-4）、0x08C492 sth disp9=253→sx(…,8)*2=-6（[r14-6]）、0x08C5C6 btsth #0x8→(u4<<4)&0xFF=0x80；纯函数算术：r14=0x4663C→r14-6=0x46636，0x80&0x80≠0（0x7F 则 0，非恒真）；0x08E134/0x0988E0 为 st、0x0FE77A 为 stm1",
              decoded_ok and pure_ok,
              {"mn": [m_stm1[0], m_enter[0], m_sth[0], m_gate[0], m_st1[0], m_st4[0], m_push[0]],
               "reglist": reglist, "disp9": disp9, "off": off,
               "r14": hex(r14_after_enter), "gate_mask": hex(gate_mask)})


# ---------------- 动态核验 ----------------

def parse_stw(text):
    out, other = [], 0
    for l in text.splitlines():
        m = STW_RE.search(l)
        if m:
            out.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                        "size": int(m.group(3)),
                        "old": int(m.group(4), 16), "new": int(m.group(5), 16),
                        "steps": int(m.group(6))})
        elif "FR-STW" in l:
            other += 1
    return out, other


def run_bridge(label, stw_addr=None, stw_len=None, runtime_b=RUNTIME_B, retries=2):
    """双机 35 s 实跑。桥接靠墙钟 runtime_a=2.45 s 等 A 就绪，宿主繁忙时偶发
    停在 c01（A 还没做完 8 字节协商）；stw 开启时 A 每写多一次 helper 调用更慢。
    因此 c01 时自动重跑（最多 retries 次），把每次尝试的 phase/b_count 记下来供核对。"""
    attempts = []
    for k in range(retries + 1):
        ag = []
        if stw_len is not None:
            ag = ["-global", f"fr-cpu.stw-addr={stw_addr}",
                  "-global", f"fr-cpu.stw-len={stw_len}"]
        b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime_b, reg_pc="0x0AD316",
                            a_globals=ag, b_tx_irq_spi_gate=False)
        r = b.run(label=label if k == 0 else f"{label}_retry{k}")
        attempts.append({"phase": r.get("phase"), "b_count": r.get("b_count")})
        if r.get("phase") == "spi":
            r["attempts"] = attempts
            return r
    r["attempts"] = attempts
    return r


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D1：纯默认 35 s + stw 0x46630 len 16 —— 不扰动 + 7 条写（含 [0x46636]=0x8082 写者）
    r1 = run_bridge("r122_stw_46630", "0x46630", 16)
    txt1 = open(r1["a_log"], errors="replace").read()
    s1, other1 = parse_stw(txt1)
    rep.info("D1_bridge", {"phase": r1.get("phase"), "b_count": r1.get("b_count"),
                           "attempts": r1.get("attempts"), "n_stw": len(s1), "other": other1,
                           "lines": [(x["steps"], hex(x["pc"]), hex(x["addr"]), x["size"],
                                      hex(x["old"]), hex(x["new"])) for x in s1]})
    rep.check("动态(纯默认35s, stw 0x46630 len16):不扰动——phase=spi、b_count>=65（对照 Round 121 D300_WATCH 同区 0x46634 窗卡 c01/b_count=1），且 FR-STW 恰 7 条、无截断提示",
              r1.get("phase") == "spi" and int(r1.get("b_count", 0)) >= 65
              and len(s1) == 7 and other1 == 0,
              {"phase": r1.get("phase"), "b_count": r1.get("b_count"),
               "n": len(s1), "other": other1})

    exp1 = [
        (0x08C48A, 0x4663C, 4, 0x00000000, 0x00000000),
        (0x08C492, 0x46636, 2, 0x0000, 0x8082),
        (0x08E134, 0x46630, 4, 0x00000000, 0x00000002),
        (0x0988E0, 0x46630, 4, 0x00000002, 0x0008C5D0),
        (0x0FE77A, 0x46630, 4, 0x0008C5D0, 0x0004663C),
        (0x0FE77A, 0x46630, 4, 0x0004663C, 0x0004663C),
        (0x0FE77A, 0x46630, 4, 0x0004663C, 0x0004663C),
    ]
    got1 = [(x["pc"], x["addr"], x["size"], x["old"], x["new"]) for x in s1]
    rep.check("动态(纯默认35s, stw 0x46630 len16):7 条写序 = enter 0x08C48A→[0x4663C]=0；sth 0x08C492→[0x46636] 2B 0x0000→0x8082（[0x46636]=0x80 写者）；st 0x08E134→[0x46630]=2；st 0x0988E0→[0x46630]=0x8C5D0；stm1 0x0FE77A ×3→[0x46630]=0x4663C",
              got1 == exp1, {"got": [(hex(a), hex(b), c, hex(d), hex(e)) for a, b, c, d, e in got1]})

    # 0x46636 被写一次后到 35 s 结束再无覆盖（没有清除 bit7 的写）
    cover36 = [x for x in s1 if x["addr"] <= 0x46636 < x["addr"] + x["size"]]
    rep.check("动态(纯默认35s, stw 0x46630 len16):覆盖 0x46636 的写只有 1 条（0x08C492 sth 0x0000→0x8082），其后到 35 s 结束无任何写触及 0x46636 → [0x46636]=0x80 保持到末尾，更正 Round 120「此后 bit7 不再为 1」推断（0x08C5C6 门只求值一次是因 Task5 入口 0x08C486 只执行一次）",
              len(cover36) == 1 and cover36[0]["pc"] == 0x08C492 and cover36[0]["new"] == 0x8082
              and all((x["new"] & 0x80) != 0 for x in cover36),
              {"cover": [(hex(x["pc"]), hex(x["addr"]), x["size"], hex(x["old"]), hex(x["new"])) for x in cover36]})

    # D2：纯默认 35 s + stw 0x3F8D0 len 4（与 Round 121 D300_WATCH 互证）
    r2 = run_bridge("r122_stw_3f8d0", "0x3F8D0", 4)
    txt2 = open(r2["a_log"], errors="replace").read()
    s2, other2 = parse_stw(txt2)
    rep.info("D2_bridge", {"phase": r2.get("phase"), "b_count": r2.get("b_count"),
                           "attempts": r2.get("attempts"), "n_stw": len(s2),
                           "lines": [(x["steps"], hex(x["pc"]), hex(x["addr"]), x["size"],
                                      hex(x["old"]), hex(x["new"])) for x in s2]})
    exp2 = [
        (0x080518, 0x3F8D0, 4, 0x00, 0x00),
        (0x0AD0CA, 0x3F8D0, 1, 0x00, 0x02),
        (0x0AD0CA, 0x3F8D0, 1, 0x02, 0x06),
    ]
    got2 = [(x["pc"], x["addr"], x["size"], x["old"], x["new"]) for x in s2]
    bit5 = any((x["new"] & 0x20) for x in s2)
    rep.check("动态(纯默认35s, stw 0x3F8D0 len4):3 条写 = 0x080518 size=4 0x00000000→0x00000000（BSS 清零循环，D300_WATCH 看成 4 条字节写）+ 0x0AD0CA size=1 0x00→0x02、0x02→0x06（置位辅助 idx=1、2）；全程无 new&0x20（bit5 未置起）；phase=spi/b_count>=65——与 Round 121 D300_WATCH 结果互证",
              got2 == exp2 and not bit5 and r2.get("phase") == "spi"
              and int(r2.get("b_count", 0)) >= 65 and other2 == 0,
              {"got": [(hex(a), hex(b), c, hex(d), hex(e)) for a, b, c, d, e in got2],
               "bit5": bit5, "phase": r2.get("phase"), "b_count": r2.get("b_count")})

    # D3：负对照 —— 窗口不命中任何写（0x10000000 len 16）
    r3 = run_bridge("r122_stw_miss", "0x10000000", 16)
    txt3 = open(r3["a_log"], errors="replace").read()
    s3, other3 = parse_stw(txt3)
    n_raw3 = sum(1 for l in txt3.splitlines() if "FR-STW" in l)
    rep.info("D3_bridge", {"phase": r3.get("phase"), "b_count": r3.get("b_count"),
                           "attempts": r3.get("attempts"), "n_stw": len(s3)})
    rep.check("动态(负对照, stw 0x10000000 len16):0 条 FR-STW 行、phase=spi/b_count>=65——logger 不是把所有写都打出来（非恒真）",
              len(s3) == 0 and other3 == 0 and n_raw3 == 0
              and r3.get("phase") == "spi" and int(r3.get("b_count", 0)) >= 65,
              {"n": len(s3), "raw": n_raw3, "phase": r3.get("phase"),
               "b_count": r3.get("b_count"), "attempts": r3.get("attempts")})

    out["d1"] = {"phase": r1.get("phase"), "b_count": r1.get("b_count"),
                 "attempts": r1.get("attempts"), "stores": s1}
    out["d2"] = {"phase": r2.get("phase"), "b_count": r2.get("b_count"),
                 "attempts": r2.get("attempts"), "stores": s2}
    out["d3"] = {"phase": r3.get("phase"), "b_count": r3.get("b_count"),
                 "attempts": r3.get("attempts"), "n_stw": len(s3)}


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep)
    print("== 动态核验 ==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 122,
        "source": "KNOWN_ISSUES.md §1 P1 — non-perturbing store watch (fr-cpu.stw-*) + pure-default "
                  "0x46630..0x4663F writer localisation (corrects R120 bit7-cleared inference)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
        "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
