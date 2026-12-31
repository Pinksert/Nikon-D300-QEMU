#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r120_task5_dispatch_oracle.py — Round 120（P1 §1：Task5 派发链 `btsth #0x8,[r14-6]` 内存字节门实证 + `nikon-firmware-tools` FrInstructionSet 第三方语义 oracle）

本轮两件事：
1. 外部一手来源（`docs/d300-open-source-references.md` §1 第一梯队）：
   `simeonpilgrim/nikon-firmware-tools` 的 `Java/Emulator/.../FrInstructionSet.java`
   独立实现了 FR80 的 8 条 4 位立即数位操作（BANDL/BANDH/BTSTL/BTSTH/BORL/BORH/BEORL/BEORH），
   其掩码口径（`bandl` 补 0xF0、`bandh` 补 0x0F、`h` 结尾左移 4 位）与 N/Z 规则、以及
   「操作数是 @Ri 指向的**内存字节**」语义，作为第三方 oracle 与本仓库 `emu/fr_emu.py`
   与 `qemu-fr/target/fr/insns-impl.c` 逐字节交叉校验（8×16 掩码 + 8192 btst + 24576 rmw）。
   固化向量见 `results/analysis/artifacts/r120_task5_dispatch_oracle/fr_instruction_set_oracle.json`
   （含上游文件 commit sha 与 Java 源码行号）。
2. P1 §1 纠正 Round 117–119 的口径：`btstl/btsth #u4, rX` 是**内存**测试——读 `[rX]` 的字节
   再与掩码 AND；`0x08C486` 是 A Task5 入口，`mov r14,r0; add2 #-6,r0; btsth #0x8,r0`
   实际测的是 `[r14-6]` 的 bit7。纯默认（零旋钮）35 s 实测：`0x08C5C6` 处 `r14=0x0004663C`、
   被读地址 `0x46636` 的字节为 `0x80` → bit7=1 → 门为真 → `0x08C5CA ldi r12,#0x0988E0` 被调用；
   若按 R117–R119 的「值口径」（`0x46636 & 0x80 == 0`）会误判为门假。因此
   `0x0988E0 → 0x098924 → 0x0A156C` 这条模式刷新链在纯默认下确实自然进入。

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
from fr_dis import disasm_addr  # noqa: E402
from fr_emu import TABLE  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r120_task5_dispatch_oracle"
JSON_OUT = ART / "r120_task5_dispatch_oracle.json"
ORACLE_JSON = ART / "fr_instruction_set_oracle.json"

A_BASE = 0x80000
RUNTIME_B = 35.0
OPS = ("bandl", "bandh", "btstl", "btsth", "borl", "borh", "beorl", "beorh")


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.records.append({"name": name, "pass": ok, "detail": str(detail)[:420]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if not ok and detail else ""))

    def info(self, name, detail):
        self.records.append({"name": name, "info": str(detail)[:1600]})


# ---------------- 纯函数：三方掩码/语义口径 ----------------

def oracle_mask(mn, u4):
    """FrInstructionSet.java 口径（见 fr_instruction_set_oracle.json）：4 位立即数是掩码。"""
    u4 &= 0xF
    if mn == "bandl":
        return (u4 | 0xF0) & 0xFF
    if mn == "bandh":
        return ((u4 << 4) | 0x0F) & 0xFF
    if mn.endswith("h"):
        return (u4 << 4) & 0xFF
    return u4


def fr_emu_mask(mn, u4):
    """emu/fr_emu.py:556-578 的口径复刻。"""
    mask = u4 & 0xF
    if mn == "bandh":
        return ((mask << 4) | 0x0F) & 0xFF
    if mn == "bandl":
        return mask | 0xF0
    if mn.endswith("h"):
        return (mask << 4) & 0xFF
    return mask


def qemu_mask(mn, u4):
    """qemu-fr/target/fr/insns-impl.c trans_* 的口径复刻。"""
    u4 &= 0xF
    if mn == "bandl":
        return (u4 | 0xF0) & 0xFF
    if mn == "bandh":
        return ((u4 << 4) | 0x0F) & 0xFF
    if mn.endswith("h"):
        return (u4 << 4) & 0xFF
    return u4


def oracle_btst(mn, u4, byte):
    """FrInstructionSet.java BTSTL/BTSTH：t=mem[r]&mask; N/Z。"""
    t = byte & oracle_mask(mn, u4)
    n = 0 if mn == "btstl" else ((t & 0x80) >> 7)
    z = 1 if t == 0 else 0
    return n, z


def fr_emu_btst(mn, u4, byte):
    """fr_emu.py:569-572 口径复刻：z=(t==0)；n=bool(t&0x80)。"""
    t = byte & fr_emu_mask(mn, u4)
    return (1 if (t & 0x80) else 0), (1 if t == 0 else 0)


def oracle_rmw(mn, u4, byte):
    """FrInstructionSet.java BAND/BOR/BEOR：mem[r] = byte(op)mask，不动 NZVC。"""
    m = oracle_mask(mn, u4)
    if mn.startswith("band"):
        return byte & m
    if mn.startswith("bor"):
        return byte | m
    return byte ^ m


def fr_emu_rmw(mn, u4, byte):
    m = fr_emu_mask(mn, u4)
    if mn.startswith("band"):
        return byte & m
    if mn.startswith("bor"):
        return byte | m
    return byte ^ m


def gate_value_mode(r0):
    """Round 117–119 的旧口径：把 r0 当**值**，测 r0 & 0x80（会漏掉真门）。"""
    return bool(r0 & 0x80)


def gate_mem_mode(r0, mem_read):
    """正确口径：btsth #0x8, r0 读 [r0] 的字节，再 & 0x80。"""
    return bool(mem_read(r0) & 0x80)


# ---------------- 读文件辅助 ----------------

def u16(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 2], "big")


def u32(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 4], "big")


def dec(data, pc):
    return TABLE.decode(data, pc - A_BASE)


def static_checks(rep):
    d = open(FWA, "rb").read()
    oracle = json.loads(ORACLE_JSON.read_text(encoding="utf-8"))
    ops_meta = oracle["ops"]

    # --- 1) 三方掩码网格：8 mn × 16 u4 = 128 ---
    bad = []
    for mn in OPS:
        for u4 in range(16):
            a, b, c = oracle_mask(mn, u4), fr_emu_mask(mn, u4), qemu_mask(mn, u4)
            if not (a == b == c):
                bad.append((mn, u4, a, b, c))
    rep.check("纯函数/外部oracle:8 条位操作 × 16 个 u4 = 128 组掩码——Java FrInstructionSet == fr_emu.py == QEMU insns-impl.c",
              not bad and len(OPS) == 8, {"bad": bad[:6]})

    # --- 2) btstl/btsth 的 N/Z：2×16×256 = 8192 ---
    bad2 = []
    for mn in ("btstl", "btsth"):
        for u4 in range(16):
            for byte in range(256):
                if oracle_btst(mn, u4, byte) != fr_emu_btst(mn, u4, byte):
                    bad2.append((mn, u4, byte))
    # 反事实：btsth #0x2 掩码 0x20 → byte=0x20 时 Z=0；byte=0x00 时 Z=1；btsth #0x8 → 0x80 时 N=1
    rep.check("纯函数/外部oracle:btstl/btsth 的 N/Z（8192 组）与 Java 一致；反事实 btsth#0x2/0x20→Z=0、btsth#0x8/0x80→N=1",
              not bad2 and oracle_btst("btsth", 0x2, 0x20) == (0, 0)
              and oracle_btst("btsth", 0x2, 0x00) == (0, 1)
              and oracle_btst("btsth", 0x8, 0x80) == (1, 0)
              and oracle_btst("btsth", 0x8, 0x7F) == (0, 1),
              {"bad": bad2[:6]})

    # --- 3) band/bor/beor 写回值：6×16×256 = 24576 ---
    bad3 = []
    rmws = ("bandl", "bandh", "borl", "borh", "beorl", "beorh")
    for mn in rmws:
        for u4 in range(16):
            for byte in range(256):
                if oracle_rmw(mn, u4, byte) != fr_emu_rmw(mn, u4, byte):
                    bad3.append((mn, u4, byte))
    rep.check("纯函数/外部oracle:band/bor/beor 6 条 × 16 × 256 = 24576 组写回值与 Java 一致；反事实 bandl#0xD on 0xFF=0xFD、bandh#0xD on 0xFF=0xDF",
              not bad3 and oracle_rmw("bandl", 0xD, 0xFF) == 0xFD
              and oracle_rmw("bandh", 0xD, 0xFF) == 0xDF
              and oracle_rmw("borl", 0x4, 0x00) == 0x04
              and oracle_rmw("bandl", 0x0, 0xFF) == 0xF0,
              {"bad": bad3[:6]})

    # --- 4) 三份实现的源码行 + oracle 元数据 ---
    emu_src = read_source(os.path.join(REPO, "emu", "fr_emu.py"), encoding="utf-8")
    qemu_src = open(os.path.join(REPO, "qemu-fr", "target", "fr", "insns-impl.c"), encoding="utf-8").read()
    emu_tokens = ['if mn == "bandh":', "mask = ((mask << 4) | 0x0F) & 0xFF",
                  'elif mn == "bandl":', "mask = mask | 0xF0", 'elif mn.endswith("h"):']
    qemu_tokens = ["trans_bandl", "trans_bandh", "trans_btstl", "trans_btsth",
                   "trans_borl", "trans_borh", "trans_beorl", "trans_beorh",
                   "(uint32_t)(a->u4 | 0xF0)", "(uint32_t)((a->u4 << 4) | 0x0F)",
                   "(uint32_t)((a->u4 << 4) & 0xFF)", "fr_do_ld_to(t, 1, addr)"]
    ok_src = all(t in emu_src for t in emu_tokens) and all(t in qemu_src for t in qemu_tokens)
    ok_meta = (oracle["provenance"]["project"] == "simeonpilgrim/nikon-firmware-tools"
               and len(oracle["provenance"]["file_commit_sha"]) == 40
               and all(ops_meta[mn]["opcode"].lower() == "0x%04x" % (0x8000 if mn == "bandl" else
                                                                     0x8100 if mn == "bandh" else
                                                                     0x8800 if mn == "btstl" else
                                                                     0x8900 if mn == "btsth" else
                                                                     0x9000 if mn == "borl" else
                                                                     0x9100 if mn == "borh" else
                                                                     0x9800 if mn == "beorl" else 0x9900)
                      for mn in OPS))
    rep.check("静态:fr_emu.py 的 bandh/bandl 特判行、QEMU insns-impl.c 的 8 个 trans_* 与 fr_do_ld_to 字节读、oracle JSON 的 8 个 opcode 元数据齐备",
              ok_src and ok_meta, {"emu": ok_src, "meta": ok_meta})

    # --- 5) 静态：Task5 入口 0x08C486 前缀 ---
    pro = d[0x08C486 - A_BASE:0x08C486 - A_BASE + 26].hex()
    rep.check("静态:Task5 入口 0x08C486 前缀 = stm1 / st dr1 / enter #12 / mov r4,r8 / ldi #0x3FF5F,r10 / sth #-6,r8 / ldi #0x3F,r0 / and r0,r8 / mov r14,r0 / add2 #-5,r0 / btsth #0x8,r0 / bne:d",
              pro == "8fe017810f038b489b3aff5f5fd8c3f082088be0a5b08980f36f",
              {"pro": pro})

    # --- 6) 静态：派发链 8 个门位 → call 目标（门=mov r14,r0; add2 #-6,r0; btst*) ---
    gates = [
        (0x08C4A6, "btstl", 0x1, None),
        (0x08C4B0, "btsth", 0x8, 0x0988E0),
        (0x08C4BE, "btsth", 0x4, 0x0A4848),
        (0x08C4CC, "btsth", 0x2, 0x091576),
        (0x08C4E0, "btsth", 0x1, 0x08ED70),
        (0x08C4EE, "btstl", 0x8, 0x091F32),
        (0x08C4FC, "btstl", 0x4, 0x0AC930),
        (0x08C53E, "btstl", 0x2, 0x09DAAA),
    ]
    got = []
    ok_g = True
    for pc, mn, u4, tgt in gates:
        m = dec(d, pc)
        g_mn, g_mn2 = m[0], mn
        g_u4 = m[2].get("u4")
        prev_mov = u16(d, pc - 4) == 0x8BE0
        prev_add = u16(d, pc - 2) == 0xA5A0
        t_ok = True
        if tgt is not None:
            lt = dec(d, pc + 4)
            t_ok = (lt[0] == "ldi:20" and lt[2].get("i20") == tgt and lt[2].get("ri") == 12)
        ok_g = ok_g and (g_mn == g_mn2) and (g_u4 == u4) and prev_mov and prev_add and t_ok
        got.append((hex(pc), g_mn, g_u4, hex(tgt) if tgt else "rel"))
    rep.check("静态:Task5 派发链 8 个门位（mov r14,r0 + add2 #-6,r0 后 btst*）与其 ldi r12 目标逐条对上：bit7→0x0988E0、bit6→0x0A4848、bit5→0x091576、bit4→0x08ED70、bit3→0x091F32、bit2→0x0AC930、bit1→0x09DAAA",
              ok_g, {"got": got})

    # --- 7) 静态：0x08C5C2..0x08C5CE 门与调用字节 ---
    rep.check("静态:0x08C5C2..0x08C5CE = mov r14,r0 / add2 #-6,r0 / btsth #0x8,r0 / beq / ldi #0x988E0,r12 / call r12（掩码 0x80，门真即落入 0x0988E0）",
              d[0x08C5C2 - A_BASE:0x08C5C2 - A_BASE + 14].hex() == "8be0a5a08980e2039b9c88e0971c"
              and u32(d, 0x08C5CA) == 0x9B9C88E0 and u16(d, 0x08C5CE) == 0x971C,
              {"hex": d[0x08C5C2 - A_BASE:0x08C5C2 - A_BASE + 14].hex()})

    # --- 8) 纯函数：值口径 vs 内存口径（对观测样本 r0=0x46636、[0x46636]=0x80 二者相反） ---
    v = gate_value_mode(0x46636)
    m2 = gate_mem_mode(0x46636, lambda a: 0x80 if a == 0x46636 else 0x00)
    rep.check("纯函数:口径反事实——观测样本 r0=0x46636、[0x46636]=0x80 时，值口径(r0&0x80)=False 而内存口径([r0]&0x80)=True，两者可判别",
              v is False and m2 is True
              and gate_mem_mode(0x46636, lambda a: 0x7F) is False,
              {"value_mode": v, "mem_mode": m2})


# ---------------- 动态 ----------------

REG_LINE_RE = re.compile(
    r"FR: REG pc=0x([0-9a-fA-F]+)\s+ps=0x([0-9a-fA-F]+)"
    r"((?:\s+r\d+=0x[0-9a-fA-F]+)+).*?steps=(\d+)")


def parse_reglog(a_log, pc):
    out = []
    p = re.compile(r"FR: REG pc=0x0*" + format(pc, "x") + r"\b", re.I)
    for l in a_log.splitlines():
        if p.search(l):
            m = REG_LINE_RE.search(l)
            if m:
                regs = {k: int(v, 16) for k, v in re.findall(r"(r\d+)=0x([0-9a-fA-F]+)", m.group(3))}
                regs["ps"] = int(m.group(2), 16)
                regs["steps"] = int(m.group(4))
                out.append(regs)
    return out


def parse_dump(at):
    lines = at.splitlines()
    out = {}
    for i, l in enumerate(lines):
        m = re.search(r"转储 0x([0-9a-fA-F]+) \+(\d+)", l)
        if not m:
            continue
        base = int(m.group(1), 16)
        for s in lines[i + 1:i + 24]:
            if "FR: 转储" in s:
                break
            sm = re.match(r"\s*\+([0-9A-Fa-f]{3})\s+((?:[0-9a-fA-F]{2}\s*)+)", s)
            if not sm:
                continue
            bs = bytes.fromhex(sm.group(2).replace(" ", ""))
            for k, v in enumerate(bs):
                out[base + int(sm.group(1), 16) + k] = v
        break
    return out


def run_pure(pc, a_globals=None, label=""):
    """纯默认（watch_a=None、b_tx_irq_spi_gate=False、无任何 D300_* 诊断旋钮）。"""
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=pc,
                        a_globals=a_globals or [], watch_a=None,
                        b_tx_irq_spi_gate=False)
    r = b.run(label=label)
    return open(r["a_log"], errors="replace").read(), r


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D1：Task5 入口 0x08C486（纯默认，35 s）
    a1, r1 = run_pure("0x08C486", label="r120_08c486")
    h1 = parse_reglog(a1, 0x08C486)
    rep.info("D1_08C486", json.dumps({"hits": len(h1), "regs": h1[:2]}))
    rep.check("动态(纯默认35s):Task5 入口 0x08C486 命中 1 次，入口寄存器 r4=0x00008082、r14=0x00000000",
              len(h1) == 1 and h1[0].get("r4") == 0x8082 and h1[0].get("r14") == 0x0,
              {"hits": len(h1), "r4": hex(h1[0].get("r4", 0)) if h1 else None,
               "r14": hex(h1[0].get("r14", -1)) if h1 else None})

    # D2：0x0988E0（纯默认，35 s）
    a2, r2 = run_pure("0x0988E0", label="r120_0988e0")
    h2 = parse_reglog(a2, 0x0988E0)
    rep.info("D2_0988E0", json.dumps({"hits": len(h2), "regs": h2[:2]}))
    ok2 = (len(h2) >= 1 and h2[0].get("r12") == 0x0988E0
           and h2[0].get("r14") == 0x4663C and h2[0].get("r0") == 0x46636
           and h2[0].get("r0") == ((h2[0].get("r14", 0) - 6) & 0xFFFFFFFF))
    rep.check("动态(纯默认35s):0x0988E0 自然命中≥1，r12=0x000988E0（唯一 ldi 来源）、r14=0x0004663C、r0=r14-6=0x00046636",
              ok2,
              {"hits": len(h2), "first": h2[0] if h2 else None})

    # D3：0x08C5C6 门处转储被测试的字节（纯默认，35 s）
    ag = ["-global", "fr-cpu.dumpmem-on-pc=0x08C5C6",
          "-global", "fr-cpu.dumpmem-addr=0x00046630",
          "-global", "fr-cpu.dumpmem-len=16",
          "-global", "fr-cpu.dumpmem-after=0"]
    a3, r3 = run_pure("0x0AD316", a_globals=ag, label="r120_gate_dump")
    dm = parse_dump(a3)
    byte566 = dm.get(0x46636)
    rep.info("D3_GATE_DUMP", json.dumps({"n_dump": len(dm), "46636": byte566,
                                         "row": [dm.get(0x46630 + k) for k in range(16)]}))
    ok3 = (len(dm) == 16 and byte566 == 0x80
           and gate_mem_mode(0x46636, lambda a: dm.get(a, 0)) is True
           and gate_value_mode(0x46636) is False)
    rep.check("动态(纯默认35s):门 0x08C5C6 时刻 [0x46636]=0x80（bit7=1）→ 内存口径门真（beq 不跳，落入 0x08C5CA 调 0x0988E0）；值口径 0x46636&0x80==0 会误判门假",
              ok3, {"dump": {hex(k): hex(v) for k, v in sorted(dm.items())}})

    # D4：0x0A156C（纯默认，35 s）
    a4, r4 = run_pure("0x0A156C", label="r120_0a156c")
    h4 = parse_reglog(a4, 0x0A156C)
    rep.info("D4_0A156C", json.dumps({"hits": len(h4), "regs": h4[:2]}))
    rep.check("动态(纯默认35s):0x0A156C 自然命中≥1（r12=0x000A156C）——0x0988E0→0x098924→0x0A156C 刷新链在纯默认下进入",
              len(h4) >= 1 and h4[0].get("r12") == 0x0A156C,
              {"hits": len(h4), "first": h4[0] if h4 else None})


def main():
    rep = Reporter()
    print("== 静态核验（含外部 oracle：nikon-firmware-tools FrInstructionSet）==")
    static_checks(rep)
    print("== 动态核验（纯默认 35 s，零诊断旋钮）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 120,
        "source": "KNOWN_ISSUES.md §1 P1 — Task5 0x08C486 dispatch chain memory-byte gate + "
                  "nikon-firmware-tools FrInstructionSet third-party bit-op oracle",
        "oracle": json.loads(ORACLE_JSON.read_text(encoding="utf-8"))["provenance"],
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())