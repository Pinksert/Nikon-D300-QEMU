#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r131_82e2a_branch_path.py — Round 131（P1 §1：0x82E2A 条件分支静态结构 + G3 门后运行期路径与
调用者 0x816A4..0x816E2 判定：plan B+G3 下 0x82E2A 恰 1 次、走 0x82F14 出口、[0x3F0EA,0x3F0EB]=[00,68] →
0x816A8 走 0x816BC 错误分支并仍经 0x816E2 调 0x9DC94）

Round 66/67/123/130 留下「`0x82E2A` 条件分支」为开放项：0x8169E/0x816A2 是全镜像唯一调用点，但受限门 G3
（flag9 0x100）未自然打开时 0x82E2A 从未进入，其运行期出口与返回后的分支一直未知。本轮回答：

  - 唯一调用点（静态）：全镜像 `ldi:20 #0x82E2A` 恰 1 处 0x8169E（紧接 0x816A2 call r12）；全镜像 rel12 call
    目标为 0x82E2A 的站点 0 处 → 唯一静态调用点。
  - 函数边界与结构（静态）：体 [0x82E2A, 0x82F2C] 110 条、首尾 stm1/ldm1 保存恢复 r8..r11，唯一 ret 0x82F2C，
    下一函数 0x82F2E（恰由 0x82E5A rel12 调用）；6 个 call 目标（rel12 4 处：0x82F2E/0x831F8/0x83522/0x82B98；
    ldi:20 3 处：0x8467E/0x83800/0x85324）；3 处 int #0x40 全部 sys_set_flg(9,0x100)（r4=9,r5=0x100,r12=0xD0）；
    指针常量集 {0x40042,0x3F411,0x3F412,0x3F413,0x3F7B5,0x40008,0x4557F,0x45575,0x455EE}。
  - 调用者分支模型（静态 + 纯函数）：0x816A4 mov r0<-r8（r8 由 0x82F2A ldm1 恢复为调用者保存的 0x3F0EA），
    0x816A6 add #1,r0 -> 0x3F0EB；0x816A8 btstl #4 读 [0x3F0EB]&0x04，为 0 -> 0x816BC 错误分支；
    else 0x816B0 btsth #1 读 [0x3F411]&0x10，非 0 -> 0x816BC；否则 [0x45571]&=0x7F -> 0x816DA；
    0x816BC：clr_flg(4,~0x800)+sta_tsk(6,2)+[0x45571]|=0x80 后汇合 0x816DA；0x816DA/0x816DE btstl #2/#8 读
    [0x3F0EA]&0x02/&0x08，任一非 0 跳 0x81704 跳过 bit3 置位，否则 0x816E2 call 0x9DC94（bit3 置位入口）。
    纯函数 caller_route(ea,eb,b411) 给出 (pre_path, call_bit3)。
  - 动态（真实双机，只读 reglog/dumpmem，默认关诊断旋钮；方案 B（既有 G1+G2）与方案 B+G3（同一 evtat 机制
    追加第 3 条 set_flg(9,0x100) 注入，如实披露）两组实测对照）：
      plan B（G1+G2，46 s，b_count>=300）：C1 0x81680 恰 1 次且 r5=9/r6=0x100/r7=2/r12=0xFFFFFFD2（G3 wai_flg
        调用点）；C2 0x82E2A 恰 1 次（入口 r12=0x82E2A、r8=0x3F0EA）→ plan B 下 G3 已被满足、0x82E2A 已进入；
        C3 0x816A4 恰 1 次且 r8=0x3F0EA、转储 [0x3F0EA..0x3F0ED]=00 68 00 00；C4 0x82F14 恰 1 次；
        C5 0x816BC 恰 1 次、C6 0x816E2 恰 1 次且 r12=0x9DC94。
      plan B+G3（46 s，b_count>=300，G3 注入复现）：D1 0x8169E 恰 1 次；D2 0x82E2A 恰 1 次；D3 0x816A4 恰 1 次
        且 r8=0x3F0EA、转储 [0x3F0EA..0x3F0ED]=00 68 00 00；D4 0x82F14 恰 1 次（内部 r8..r11=
        0x40042/0x3F411/0x3F413/0x3F7B5）；D5 0x82F04 0 次、D6 0x82F1C 0 次；D7 0x816BC 恰 1 次、
        D8 0x816E2 恰 1 次且 r12=0x9DC94。两组结果一致 → 追加的 G3 set_flg(9,0x100) 不是必要条件（非阻塞门）。
      → 运行期唯一分支路径：0x40008 bit3=0 进 0x82E54；[0x3F413]=0 且 [0x40042] bit1=0 走 0x82F06..0x82F14
        出口（sys_set_flg(9,0x100) 后 [0x455EE]&=0xEF 返回）；回到调用者后 [0x3F0EB]&0x04=0 走 0x816BC 错误
        分支，[0x3F0EA]&0x02/&0x08=0 仍经 0x816E2 调 0x9DC94（bit3 置位）。与纯函数 caller_route(0x00,0x68,0x00)
        预测 ("err", True) 一致。同时修正 Round 66/67/130 对「plan B 停在 G3」的推断：只要 G1+G2 满足，
        0x81680 wai_flg(9,0x100,2) 在 46 s SPI 窗口内即返回并走完整条链。

诚实边界：G3 flag9 0x100 注入仅作对照复现（不伪造外设事件）；[0x3F0EA]/[0x3F0EB] 的自然写者仍未建模；
  [0x45571] 的消费者未展开；未改 C/H、未新增环境变量、默认路径逐字节零改动、不引入新的外部开源项目。

退出码：0 全部 PASS；1 有 FAIL。
"""
import json
import os
import re
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    QEMU = str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r131_82e2a_branch_path"
JSON_OUT = ART / "r131_82e2a_branch_path.json"

A_BASE = 0x80000
FUNC = 0x82E2A
CALLSITE = 0x8169E
NEXT_FUNC = 0x82F2E
RUNTIME = 46.0
EVTAT_G3 = "50000000:4:2000,50000000:9:1000,50000000:9:100"

EXPECTED_REL_CALLS = {0x82E5A: 0x82F2E, 0x82E84: 0x831F8, 0x82E86: 0x83522, 0x82EFC: 0x82B98}
EXPECTED_LDI_CODE = {0x82E7E: 0x8467E, 0x82EDC: 0x83800, 0x82EFE: 0x85324}
EXPECTED_SVC = [0x82E50, 0x82F12, 0x82F26]
EXPECTED_RAM = [0x3F411, 0x3F412, 0x3F413, 0x3F7B5, 0x40008, 0x40042, 0x45575, 0x4557F, 0x455EE]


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


def caller_route(ea, eb, b411):
    """由 0x816A4..0x816E0 静态链派生的纯函数：
    - 0x816A8 btstl #4,[r0=0x3F0EB] 为 0 -> beq 0x816BC；否则 0x816B0 btsth #1,[0x3F411] 非 0 -> 0x816BC；
      否则 [0x45571]&=0x7F 落 0x816DA。-> pre 路径 "err" 表示经 0x816BC，否则 "ok"。
    - 0x816DA btstl #2,[r8=0x3F0EA] 非 0 -> 0x81704；0x816DE btstl #8,[0x3F0EA] 非 0 -> 0x81704；
      两者皆 0 才经 0x816E2 调 0x9DC94。-> call_bit3 True 表示调用 0x9DC94。
    """
    err = ((eb & 0x04) == 0) or ((b411 & 0x10) != 0)
    call_bit3 = ((ea & 0x02) == 0) and ((ea & 0x08) == 0)
    return ("err" if err else "ok", call_bit3)


def static_checks(rep, st):
    fw = p129._fw(FWA)
    sites = p129.load_sites(fw, A_BASE)
    idx = {s[0]: i for i, s in enumerate(sites)}
    rep.check("静态 S0：A 镜像线性解码 233072 条", len(sites) == 233072, {"n": len(sites)})

    # S1 唯一调用点
    ldi_sites = [s[0] for s in sites if s[1] == "ldi:20" and s[2].get("i20") == FUNC]
    rel_callers = [s[0] for s in sites if s[1] in ("call", "call:d") and "rel12" in s[2]
                   and p129.rel_target(s[0], s[3], s[2]) == FUNC]
    nxt = sites[idx[CALLSITE] + 1]
    ok_s1 = (ldi_sites == [CALLSITE] and rel_callers == []
             and nxt[0] == 0x816A2 and nxt[1] == "call" and nxt[2].get("ri") == 12)
    rep.check("静态 S1：全镜像 ldi:20 #0x82E2A 恰 1 处 0x8169E（紧接 0x816A2 call r12）；rel12 call 目标为 "
              "0x82E2A 的站点 0 处 → 唯一静态调用点", ok_s1,
              {"ldi": [hex(x) for x in ldi_sites], "rel12": [hex(x) for x in rel_callers]})
    st["callsite"] = {"ldi": [hex(x) for x in ldi_sites], "rel12_callers": len(rel_callers)}

    # S2 函数边界与序言/尾声
    i = idx[FUNC]
    body = []
    while True:
        s = sites[i]
        body.append(s)
        if s[1] in ("ret", "ret:d"):
            break
        i += 1
    first, last = body[0], body[-1]
    nxtf = sites[idx[last[0]] + 1]
    ok_s2 = (len(body) == 110 and last[0] == 0x82F2C and last[1] == "ret"
             and first[1] == "stm1" and first[2].get("reglist-hi-st") == 240
             and sites[idx[0x82F2A]][1] == "ldm1" and sites[idx[0x82F2A]][2].get("reglist-hi-ld") == 15
             and nxtf[0] == NEXT_FUNC)
    rep.check("静态 S2：0x82E2A 函数体 [0x82E2A,0x82F2C] 110 条、唯一 ret 0x82F2C、下一函数 0x82F2E；"
              "首 0x82E2A stm1(reglist 0xF0) / 尾前 0x82F2A ldm1(reglist 0x0F) 保存恢复 r8..r11 → 0x816A4 的 "
              "r8 仍是调用者保存的指针（不是函数返回值）", ok_s2,
              {"len": len(body), "last": hex(last[0]), "first": first[1], "ldm": sites[idx[0x82F2A]][1]})
    st["func"] = {"start": hex(FUNC), "end": hex(last[0]), "n": len(body), "next": hex(nxtf[0])}

    # S3 调用目标与 svc
    rel_calls, ldi_code = {}, {}
    for pc, mn, v, sz in body:
        if mn in ("call", "call:d") and "rel12" in v:
            rel_calls[pc] = p129.rel_target(pc, sz, v)
        if mn == "ldi:20" and 0x80000 <= v.get("i20", 0) < 0x110000:
            ldi_code[pc] = v["i20"]
    svc_sites = []
    svc_ops = []
    for pc, mn, v, sz in body:
        if mn == "int":
            pre = p129.ldi_pre(sites, idx[pc], 10)
            svc_sites.append(pc)
            svc_ops.append((pc, p129.svc_of_int(sites, idx[pc]), pre.get(4), pre.get(5), pre.get(12) & 0xFF))
    ok_s3 = (rel_calls == EXPECTED_REL_CALLS and ldi_code == EXPECTED_LDI_CODE
             and svc_sites == EXPECTED_SVC
             and all(sv == -48 and a == 9 and b == 0x100 and r == 0xD0 for _, sv, a, b, r in svc_ops))
    rep.check("静态 S3：0x82E2A 体内 6 个 call 目标 == 登记表（rel12 4 处 →0x82F2E/0x831F8/0x83522/0x82B98；"
              "ldi:20 3 处 →0x8467E/0x83800/0x85324）；3 处 int #0x40 全为 sys_set_flg(9,0x100)（svc -48，"
              "r4=9,r5=0x100,r12=0xD0）", ok_s3,
              {"rel": {hex(k): hex(v) for k, v in rel_calls.items()},
               "ldi": {hex(k): hex(v) for k, v in ldi_code.items()},
               "svc": [[hex(p), s_, a, hex(b or 0), hex(r or 0)] for p, s_, a, b, r in svc_ops]})
    st["rel_calls"] = {hex(k): hex(v) for k, v in rel_calls.items()}
    st["ldi_code"] = {hex(k): hex(v) for k, v in ldi_code.items()}
    st["svc_ops"] = [[hex(p), s_, a, hex(b), hex(r)] for p, s_, a, b, r in svc_ops]

    # S4 RAM 指针常量
    rams = sorted({v["i20"] for _, mn, v, _ in body
                   if mn == "ldi:20" and 0x1000 <= v.get("i20", 0) < 0x80000})
    ok_s4 = rams == EXPECTED_RAM
    rep.check("静态 S4：0x82E2A 体内 RAM 常量/指针集恰为 [0x3F411,0x3F412,0x3F413,0x3F7B5,0x40008,0x40042,"
              "0x45575,0x4557F,0x455EE]（9 个，与调用者测试的 0x3F411/0x3F0EA 相邻族一致）", ok_s4,
              {"rams": [hex(x) for x in rams]})
    st["rams"] = [hex(x) for x in rams]

    # S5 调用者 0x816A4..0x816E6 指令链
    def ins(a):
        return sites[idx[a]]

    def tgt(a):
        s = ins(a)
        return p129.rel_target(a, s[3], s[2])

    a4, a6, a8, aa = ins(0x816A4), ins(0x816A6), ins(0x816A8), ins(0x816AA)
    ac, b0, b2, b4 = ins(0x816AC), ins(0x816B0), ins(0x816B2), ins(0x816B4)
    b8, ba, bc = ins(0x816B8), ins(0x816BA), ins(0x816BC)
    ca, cc, ce, d2 = ins(0x816CA), ins(0x816CC), ins(0x816CE), ins(0x816D2)
    d4, d8, da, dc = ins(0x816D4), ins(0x816D8), ins(0x816DA), ins(0x816DC)
    de, e0, e2, e6 = ins(0x816DE), ins(0x816E0), ins(0x816E2), ins(0x816E6)
    pre_c8 = p129.ldi_pre(sites, idx[0x816C8], 8)
    pre_d2 = p129.ldi_pre(sites, idx[0x816D2], 8)
    ok_s5 = (
        a4[1] == "mov" and a4[2].get("rj") == 8 and a4[2].get("ri") == 0
        and a6[1] == "add" and a6[2].get("u4") == 1 and a6[2].get("ri") == 0
        and a8[1] == "btstl" and a8[2].get("u4") == 4 and a8[2].get("ri") == 0
        and aa[1] == "beq" and tgt(0x816AA) == 0x816BC
        and ac[1] == "ldi:20" and ac[2].get("i20") == 0x3F411
        and b0[1] == "btsth" and b0[2].get("u4") == 1 and b0[2].get("ri") == 0
        and b2[1] == "bne" and tgt(0x816B2) == 0x816BC
        and b4[1] == "ldi:20" and b4[2].get("i20") == 0x45571
        and b8[1] == "bandh" and b8[2].get("u4") == 7 and b8[2].get("ri") == 0
        and ba[1] == "bra" and tgt(0x816BA) == 0x816DA
        and bc[1] == "ldi:8" and bc[2].get("i8") == 4 and bc[2].get("ri") == 4
        and sites[idx[0x816BE]][1] == "ldi:32" and sites[idx[0x816BE]][2].get("i32") == 0xFFFFF7FF
        and ins(0x816C4)[1] == "ldi:8" and ins(0x816C4)[2].get("i8") == 0xD1
        and sites[idx[0x816C8]][1] == "int" and p129.svc_of_int(sites, idx[0x816C8]) == -47
        and pre_c8.get(4) == 4 and pre_c8.get(5) == 0xFFFFF7FF
        and ca[1] == "ldi:8" and ca[2].get("i8") == 6 and ca[2].get("ri") == 4
        and cc[1] == "ldi:8" and cc[2].get("i8") == 2 and cc[2].get("ri") == 5
        and ce[1] == "ldi:8" and ce[2].get("i8") == 0xE9 and ce[2].get("ri") == 12
        and d2[1] == "int" and p129.svc_of_int(sites, idx[0x816D2]) == -23
        and pre_d2.get(4) == 6 and pre_d2.get(5) == 2
        and d4[1] == "ldi:20" and d4[2].get("i20") == 0x45571
        and d8[1] == "borh" and d8[2].get("u4") == 8 and d8[2].get("ri") == 0
        and da[1] == "btstl" and da[2].get("u4") == 2 and da[2].get("ri") == 8
        and dc[1] == "bne" and tgt(0x816DC) == 0x81704
        and de[1] == "btstl" and de[2].get("u4") == 8 and de[2].get("ri") == 8
        and e0[1] == "bne" and tgt(0x816E0) == 0x81704
        and e2[1] == "ldi:20" and e2[2].get("i20") == 0x9DC94 and e2[2].get("ri") == 12
        and e6[1] == "call:d" and e6[2].get("ri") == 12
    )
    rep.check("静态 S5：调用者分支链 —— 0x816A4 mov r0<-r8；0x816A6 add #1,r0；0x816A8 btstl #4,[r0]->0x816BC；"
              "0x816B0 btsth #1,[0x3F411]->0x816BC；0x816B8 bandh #7,[0x45571]->0x816DA；0x816BC "
              "clr_flg(4,~0x800)+sta_tsk(6,2)+0x816D8 borh #8,[0x45571]；0x816DA/0x816DE btstl #2/#8,[r8]->"
              "0x81704 跳过；否则 0x816E2 call 0x9DC94", ok_s5,
              {"a4": [a4[1], a4[2].get("rj"), a4[2].get("ri")], "aa": hex(tgt(0x816AA) or 0),
               "b2": hex(tgt(0x816B2) or 0), "ba": hex(tgt(0x816BA) or 0),
               "dc": hex(tgt(0x816DC) or 0), "e0": hex(tgt(0x816E0) or 0)})
    st["caller"] = {"beq": 0x816BC, "bne411": 0x816BC, "bra": 0x816DA, "skip": 0x81704, "setter": 0x9DC94}

    # S6 纯函数模型（正例 + 反例；非恒真）
    tt = [
        ((0x00, 0x68, 0x00), ("err", True)),
        ((0x00, 0x04, 0x00), ("ok", True)),
        ((0x00, 0x04, 0x10), ("err", True)),
        ((0x02, 0x04, 0x00), ("ok", False)),
        ((0x08, 0x04, 0x00), ("ok", False)),
        ((0x0A, 0x04, 0x00), ("ok", False)),
        ((0xFF, 0x00, 0x10), ("err", False)),
    ]
    ok_s6 = all(caller_route(*inp) == exp for inp, exp in tt)
    rep.check("静态 S6：纯函数 caller_route(ea,eb,b411)=(pre_path,call_bit3) 7 组真值一致（含真机 [00,68,00]→"
              "(\"err\",True)；反例 eb=0x04/b411=0→\"ok\"、ea=0x02/0x08→call_bit3=False、eb=0x00→\"err\"）", ok_s6,
              {"tt": [[list(map(hex, list(i))), list(r)] for i, r in tt]})
    st["route_tt"] = [[list(map(hex, list(i))), list(r)] for i, r in tt]


def _run(tag, pc, evtat3, dump=None, runtime=RUNTIME):
    ag = list(p124.GL_G1G2)
    if evtat3:
        ag = p124.GL_G1G2[:2] + ["-global", "fr-cpu.evtat-set=" + EVTAT_G3]
    ag = ag + ["-global", "fr-cpu.reglog-on-pc=0x%x" % pc, "-global", "fr-cpu.reglog-max=16"]
    if dump is not None:
        ag += ["-global", "fr-cpu.dumpmem-on-pc=0x%x" % pc,
               "-global", "fr-cpu.dumpmem-after=0",
               "-global", "fr-cpu.dumpmem-addr=0x%x" % dump[0],
               "-global", "fr-cpu.dumpmem-len=%d" % dump[1]]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p124.W_DIAG, b_tx_irq_spi_gate=True)
    r = b.run(label=tag)
    at = open(r["a_log"], errors="replace").read()
    lines = at.splitlines()
    regs, dumps = [], []
    for i, line in enumerate(lines):
        m = p124.REG_RE.search(line)
        if m:
            regs.append({"pc": int(m.group(1), 16), "ps": int(m.group(2), 16), "n": int(m.group(4)),
                         "steps": int(m.group(5)),
                         "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}})
        if "FR: 转储" in line and i + 1 < len(lines):
            dm = re.search(r"FR: 转储 0x([0-9a-f]+) \+(\d+)（pc=0x([0-9a-f]+) steps=(\d+)）", line)
            if dm:
                hexs = re.findall(r"\b([0-9a-f]{2})\b", lines[i + 1].split("+000")[-1])
                dumps.append({"addr": int(dm.group(1), 16), "pc": int(dm.group(3), 16),
                              "steps": int(dm.group(4)), "bytes": [int(x, 16) for x in hexs]})
    hits = [g for g in regs if g["pc"] == pc]
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)), "hits": hits, "dumps": dumps}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # C1 plan B 对照：G3 wai_flg 阻塞点
    r = _run("r131_c1", 0x81680, evtat3=False)
    h = r["hits"]
    ok = (r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
          and h[0]["regs"].get(5) == 9 and h[0]["regs"].get(6) == 0x100
          and h[0]["regs"].get(7) == 2 and h[0]["regs"].get(12) == 0xFFFFFFD2)
    rep.check("动态对照 C1（plan B G1+G2 无 G3，46 s）：reglog 0x081680 恰 1 次且 r5=9,r6=0x100,r7=2,"
              "r12=0xFFFFFFD2（sys_wai_flg 阻塞点）", ok,
              {"n": len(h), "regs": {k: hex(v) for k, v in h[0]["regs"].items()} if h else None,
               "phase": r["phase"], "b_count": r["b_count"]})
    out["ctl_C1"] = {"pc": 0x81680, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                     "r5": [x["regs"].get(5) for x in h], "r6": [x["regs"].get(6) for x in h],
                     "r7": [x["regs"].get(7) for x in h], "r12": [x["regs"].get(12) for x in h]}

    # C2 plan B：0x82E2A 1 次（G3 已被满足，0x82E2A 已进入）
    r = _run("r131_c2", FUNC, evtat3=False)
    h = r["hits"]
    ok = (r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
          and h[0]["regs"].get(12) == FUNC and h[0]["regs"].get(8) == 0x3F0EA)
    rep.check("动态对照 C2（plan B G1+G2 无 G3，46 s）：reglog 0x082E2A 恰 1 次且入口 r12=0x82E2A、"
              "r8=0x3F0EA → plan B 下 G3 已被满足（追加 G3 注入非必要条件）", ok,
              {"n": len(h), "r12": [x["regs"].get(12) for x in h], "r8": [x["regs"].get(8) for x in h],
               "phase": r["phase"], "b_count": r["b_count"]})
    out["ctl_C2"] = {"pc": FUNC, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                     "r12": [x["regs"].get(12) for x in h], "r8": [x["regs"].get(8) for x in h]}

    # C3 plan B：0x816A4 + dump 0x3F0EA×4
    r = _run("r131_c3", 0x816A4, evtat3=False, dump=(0x3F0EA, 4))
    h = r["hits"]
    dump_b = r["dumps"][0]["bytes"] if r["dumps"] else []
    ok = (r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
          and h[0]["regs"].get(8) == 0x3F0EA and dump_b == [0x00, 0x68, 0x00, 0x00])
    rep.check("动态对照 C3（plan B）：reglog 0x0816A4 恰 1 次且 r8=0x3F0EA；dumpmem 0x3F0EA×4 == [00 68 00 00]",
              ok, {"n": len(h), "r8": [x["regs"].get(8) for x in h], "dump": [hex(x) for x in dump_b],
                   "phase": r["phase"], "b_count": r["b_count"]})
    out["ctl_C3"] = {"pc": 0x816A4, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                     "r8": [x["regs"].get(8) for x in h], "dump": dump_b}

    # C4 plan B：0x82F14 1 次（0x455EE 出口）
    r = _run("r131_c4", 0x82F14, evtat3=False)
    h = r["hits"]
    ok = (r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
          and h[0]["regs"].get(8) == 0x40042 and h[0]["regs"].get(9) == 0x3F411
          and h[0]["regs"].get(10) == 0x3F413 and h[0]["regs"].get(11) == 0x3F7B5)
    rep.check("动态对照 C4（plan B）：reglog 0x082F14 恰 1 次（0x455EE 出口）；体内 "
              "r8..r11=0x40042/0x3F411/0x3F413/0x3F7B5", ok,
              {"n": len(h), "r8": [x["regs"].get(8) for x in h], "phase": r["phase"], "b_count": r["b_count"]})
    out["ctl_C4"] = {"pc": 0x82F14, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                     "r8": [x["regs"].get(8) for x in h], "r9": [x["regs"].get(9) for x in h],
                     "r10": [x["regs"].get(10) for x in h], "r11": [x["regs"].get(11) for x in h]}

    # C5 plan B：0x816BC 1 次
    r = _run("r131_c5", 0x816BC, evtat3=False)
    h = r["hits"]
    ok = r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
    rep.check("动态对照 C5（plan B）：reglog 0x0816BC 恰 1 次（错误分支）", ok,
              {"n": len(h), "phase": r["phase"], "b_count": r["b_count"]})
    out["ctl_C5"] = {"pc": 0x816BC, "n": len(h), "phase": r["phase"], "b_count": r["b_count"]}

    # C6 plan B：0x816E2 1 次 r12=0x9DC94
    r = _run("r131_c6", 0x816E2, evtat3=False)
    h = r["hits"]
    ok = (r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
          and h[0]["regs"].get(12) == 0x9DC94)
    rep.check("动态对照 C6（plan B）：reglog 0x0816E2 恰 1 次且 r12=0x9DC94（仍进入 bit3 置位调用）", ok,
              {"n": len(h), "r12": [x["regs"].get(12) for x in h], "phase": r["phase"], "b_count": r["b_count"]})
    out["ctl_C6"] = {"pc": 0x816E2, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                     "r12": [x["regs"].get(12) for x in h]}

    # D1 0x8169E 1 次
    r = _run("r131_d1", CALLSITE, evtat3=True)
    h = r["hits"]
    ok = r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
    rep.check("动态方案 B+G3 D1：reglog 0x08169E（唯一调用点）恰 1 次", ok,
              {"n": len(h), "phase": r["phase"], "b_count": r["b_count"]})
    out["gate_D1"] = {"pc": CALLSITE, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                      "steps": [x["steps"] for x in h]}

    # D2 0x82E2A 1 次
    r = _run("r131_d2", FUNC, evtat3=True)
    h = r["hits"]
    ok = (r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
          and h[0]["regs"].get(12) == FUNC and h[0]["regs"].get(8) == 0x3F0EA)
    rep.check("动态方案 B+G3 D2：reglog 0x082E2A 恰 1 次（入口 r12=0x82E2A、r8=调用者保存指针 0x3F0EA）", ok,
              {"n": len(h), "r12": [x["regs"].get(12) for x in h], "r8": [x["regs"].get(8) for x in h],
               "phase": r["phase"], "b_count": r["b_count"]})
    out["gate_D2"] = {"pc": FUNC, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                      "r12": [x["regs"].get(12) for x in h], "r8": [x["regs"].get(8) for x in h]}

    # D3 0x816A4 + dump 0x3F0EA×4
    r = _run("r131_d3", 0x816A4, evtat3=True, dump=(0x3F0EA, 4))
    h = r["hits"]
    dump_bytes = r["dumps"][0]["bytes"] if r["dumps"] else []
    ok = (r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
          and h[0]["regs"].get(8) == 0x3F0EA and dump_bytes == [0x00, 0x68, 0x00, 0x00])
    rep.check("动态方案 B+G3 D3：reglog 0x0816A4 恰 1 次且 r8=0x3F0EA；dumpmem 0x3F0EA×4 == [00 68 00 00] → "
              "[0x3F0EA]=0x00、[0x3F0EB]=0x68（&0x04=0）", ok,
              {"n": len(h), "r8": [x["regs"].get(8) for x in h], "dump": [hex(x) for x in dump_bytes],
               "phase": r["phase"], "b_count": r["b_count"]})
    out["gate_D3"] = {"pc": 0x816A4, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                      "r8": [x["regs"].get(8) for x in h], "dump": dump_bytes}

    # D4 0x82F14 1 次（0x455EE 出口）
    r = _run("r131_d4", 0x82F14, evtat3=True)
    h = r["hits"]
    ok = (r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
          and h[0]["regs"].get(8) == 0x40042 and h[0]["regs"].get(9) == 0x3F411
          and h[0]["regs"].get(10) == 0x3F413 and h[0]["regs"].get(11) == 0x3F7B5)
    rep.check("动态方案 B+G3 D4：reglog 0x082F14 恰 1 次（0x455EE 出口，已过 0x82F12 sys_set_flg(9,0x100)）；"
              "体内 r8..r11=0x40042/0x3F411/0x3F413/0x3F7B5", ok,
              {"n": len(h), "regs": {k: hex(v) for k, v in h[0]["regs"].items()} if h else None,
               "phase": r["phase"], "b_count": r["b_count"]})
    out["gate_D4"] = {"pc": 0x82F14, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                      "r8": [x["regs"].get(8) for x in h], "r9": [x["regs"].get(9) for x in h],
                      "r10": [x["regs"].get(10) for x in h], "r11": [x["regs"].get(11) for x in h],
                      "r12": [x["regs"].get(12) for x in h]}

    # D5 0x82F04 0 次
    r = _run("r131_d5", 0x82F04, evtat3=True)
    h = r["hits"]
    ok = r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 0
    rep.check("动态方案 B+G3 D5：reglog 0x082F04 0 次（未走 0x82B98/0x85324 出口，即 [0x40042] bit1=0 且 "
              "[0x3F413]=0）", ok, {"n": len(h), "phase": r["phase"], "b_count": r["b_count"]})
    out["gate_D5"] = {"pc": 0x82F04, "n": len(h), "phase": r["phase"], "b_count": r["b_count"]}

    # D6 0x82F1C 0 次
    r = _run("r131_d6", 0x82F1C, evtat3=True)
    h = r["hits"]
    ok = r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 0
    rep.check("动态方案 B+G3 D6：reglog 0x082F1C 0 次（未走 [0x3F413]!=0 出口）", ok,
              {"n": len(h), "phase": r["phase"], "b_count": r["b_count"]})
    out["gate_D6"] = {"pc": 0x82F1C, "n": len(h), "phase": r["phase"], "b_count": r["b_count"]}

    # D7 0x816BC 1 次
    r = _run("r131_d7", 0x816BC, evtat3=True)
    h = r["hits"]
    ok = r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
    rep.check("动态方案 B+G3 D7：reglog 0x0816BC 恰 1 次 → [0x3F0EB]&0x04=0 使 0x816AA beq 走错误分支"
              "（clr_flg(4,~0x800)+sta_tsk(6,2)+[0x45571]|=0x80）", ok,
              {"n": len(h), "phase": r["phase"], "b_count": r["b_count"]})
    out["gate_D7"] = {"pc": 0x816BC, "n": len(h), "phase": r["phase"], "b_count": r["b_count"]}

    # D8 0x816E2 1 次 r12=0x9DC94
    r = _run("r131_d8", 0x816E2, evtat3=True)
    h = r["hits"]
    ok = (r["phase"] == "spi" and r["b_count"] >= 300 and len(h) == 1
          and h[0]["regs"].get(12) == 0x9DC94)
    rep.check("动态方案 B+G3 D8：reglog 0x0816E2 恰 1 次且 r12=0x9DC94 → [0x3F0EA]&0x02/&0x08=0，仍进入 "
              "bit3 置位调用 0x9DC94", ok,
              {"n": len(h), "r12": [x["regs"].get(12) for x in h], "phase": r["phase"], "b_count": r["b_count"]})
    out["gate_D8"] = {"pc": 0x816E2, "n": len(h), "phase": r["phase"], "b_count": r["b_count"],
                      "r12": [x["regs"].get(12) for x in h], "r4": [x["regs"].get(4) for x in h],
                      "r5": [x["regs"].get(5) for x in h]}

    # 汇总纯函数：dump [ea=0x00, eb=0x68] + 假设 b411=0x00 → caller_route = ("err", True)，与 D7=1/D8=1 相符
    ea = out["gate_D3"]["dump"][0] if len(out["gate_D3"]["dump"]) >= 2 else None
    eb = out["gate_D3"]["dump"][1] if len(out["gate_D3"]["dump"]) >= 2 else None
    pred = caller_route(ea, eb, 0x00) if (ea is not None) else None
    ok_sum = (ea == 0x00 and eb == 0x68 and pred == ("err", True)
              and out["gate_D7"]["n"] == 1 and out["gate_D8"]["n"] == 1
              and out["gate_D4"]["n"] == 1 and out["gate_D5"]["n"] == 0 and out["gate_D6"]["n"] == 0
              and out["ctl_C1"]["n"] == 1 and out["ctl_C2"]["n"] == 1 and out["ctl_C3"]["n"] == 1
              and out["ctl_C3"]["dump"] == [0x00, 0x68, 0x00, 0x00]
              and out["ctl_C4"]["n"] == 1 and out["ctl_C5"]["n"] == 1 and out["ctl_C6"]["n"] == 1)
    rep.check("纯函数 D：实测 (ea,eb)=(0x00,0x68) 经 caller_route(·,·,0x00) 预测 (\"err\",True) == 动态 D7=1/D8=1；"
              "D4=1 且 D5/D6=0（唯一 0x82F14 出口）；plan B 对照 C1..C6 全 1 且 dump [00,68,00,00]（G3 已被满足）",
              ok_sum,
              {"ea": ea, "eb": eb, "pred": list(pred) if pred else None,
               "c1": out["ctl_C1"]["n"], "c2": out["ctl_C2"]["n"], "c3": out["ctl_C3"]["n"],
               "c4": out["ctl_C4"]["n"], "c5": out["ctl_C5"]["n"], "c6": out["ctl_C6"]["n"],
               "d4": out["gate_D4"]["n"], "d5": out["gate_D5"]["n"], "d6": out["gate_D6"]["n"],
               "d7": out["gate_D7"]["n"], "d8": out["gate_D8"]["n"]})


def main():
    rep = Reporter()
    st, out = {}, {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st)
    print("== 动态核验（对照 plan B 46 s 6 组 + 方案 B+G3 46 s 8 组）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 131,
        "source": "KNOWN_ISSUES.md §1 P1 — 0x82E2A conditional-branch static structure and runtime path after "
                  "the G3 gate: unique call site 0x8169E/0x816A2; 110-insn void-ish callee; caller chain "
                  "0x816A4..0x816E2 reads [0x3F0EB]&0x04 -> 0x816BC error branch and [0x3F0EA]&0x02/0x08 -> "
                  "0x9DC94 bit3 setter; plan B (G1+G2 only) already satisfies 0x81680 wai_flg(9,0x100) and runs "
                  "the whole chain once (0x82E2A -> 0x82F14 exit, dump [00,68], 0x816BC, 0x816E2); adding a third "
                  "evtat set_flg(9,0x100) yields identical outcomes (not a required gate)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())