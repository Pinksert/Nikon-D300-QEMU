#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r128_task5_lifecycle.py — Round 128（P1 §1：Task5 0x08C486 的重启式一次性生命周期、
参数双字节门模型与 0x0A156C 仅随激活次数进入；动态证真）

Round 125–127 把 0x0A1798/0x098924/0x0A156C 这条刷新链定死到「调度器 0x0A156C 只被调用 2 次且两次
都早于位图 bit5/bit7 置起与载荷到达」，遗留「调度器第三次自然进入缺位」。本轮从调用者侧收口：把
0x08C486（任务表记录 k=4，旧称 Task5）整块拆开，还原它每次激活的生命周期：

  - 任务表记录：ROM 中 32 位字 0x08C486 全镜像仅 1 处 → 0xFE074（13 条 × 0x1C 记录表 k=4，基准
    0xFE004）；记录字段 {entry=0x08C486, stack=0x46600, 0x45aac(TCB), 0x00050002}。
  - 函数体 0x08C486..0x08C614（179 条）：唯一 `ret` 在 0x08C612；入口 `mov r4,r8` 后 `sth r8` 写入
    [r14-6]（disp9=253 → -6），再 `ldi #0x3F,r0; and r0,r8`。存储字 w 的高字节 hi=w>>8 在 [r14-6]、
    低字节 lo=w&0xFF 在 [r14-5]：
      * 入口分支 `0x08C49C btsth #0x8,[r14-5]`（掩码 0x80）+ `0x08C49E bne:d → 0x08C57E`：lo.bit7=1
        走 B 路（0x08C57E..），否则落 A 路（0x08C4A0 起）。
      * A 路主循环 0x08C4A2：`0x08C4B0 btsth #0x8,[r14-6]` 门控 `0x08C4B4 ldi #0x0988E0,r12` +
        `0x08C4B8 call r12`；循环条件 `0x08C578 btstl #0x1,[r14-6]`（hi.bit0）+ `0x08C57A bne → 0x08C4A2`；
        退出 `0x08C57C bra → 0x08C5EC`。
      * B 路：`0x08C5C6 btsth #0x8,[r14-6]` 门控 `0x08C5CA ldi #0x0988E0,r12` + `0x08C5CE call r12`；
        无循环，随后汇入 0x08C5EC。
    `ldi:20 #0x0988E0` 全镜像恰 2 处（0x08C4B4、0x08C5CA）。
  - 尾段 0x08C5EC..0x08C60A 三条 svc（服务号取自 data/realos-systemcalls.properties，58 条）：
      * 0x08C5F4 int #0x40，r12=0xE5(-27) sys_chg_pri(R4=4, R5=1)
      * 0x08C600 int #0x40，r12=0xD0(-48) sys_set_flg(R4=1, R5=0x8000)   ← 完成信号 flag1 0x8000
      * 0x08C60A int #0x40，r12=0xEB(-21) sys_ext_tsk                        ← 自终止
        前置 0x08C602 `ldi #0,r0` + 0x08C606 `stb r0,[r10]`（r10=0x3FF5F，步骤状态字清 0）。
    0x08C60A 之后仅 `leave; ld dr1; ldm1; ret` —— 只有 ext_tsk 未生效才回得到 ret。
  - 步骤处理器：0x08C7BE..（`cmp #0,r4` 分支）r4==0 时写 [0x3FF5F]=3（0x08C7CC stb）→ clr_flg →
    `0x08C7F4 int #0x40` sys_sta_tsk(R4=4, R5=0x8082)；0x08C818.. 同样写 [0x3FF5F]=9（0x08C826）→
    `0x08C842 int #0x40` sys_sta_tsk(R4=4, R5=0x8085)。r4!=0 分支是 `wai_flg(R5=1, R6=0x8000, R7=2)`
    ——在等 Task5 尾段的 flag1 0x8000 完成信号。
    全镜像 108 处 sys_sta_tsk 站点：R4 立即数集合 {1,2,3,4,6,7,8,9,0xA,0xB,0xC}（无 5）；其中 R4=4
    共 24 处（0x08C788..0x08D068），即 A 固件里启动 0x08C486 任务的唯一站点群。

  - 参数路径纯函数 `param_path_model(w)`：hi/lo → 路径/门/循环/calls（单次激活的 0x0988E0 调用数）。
    w=0x8082 → lo=0x82（bit7=1）→ B 路；hi=0x80（bit7=1）→ 门开 → calls=1。w=0x8085 同 → calls=1。
    负例 w=0x0082、w=0x7F82（均 B 路但 hi.bit7=0 → 0 次）、w=0x0801/0x0832（A 路且 hi.bit7=0 → 0 次）。

  - 动态（真实双机；沿用 r124–r127 的方案 B = SPI_GATE+TX_ZERO_ACK+FRAME+RXGATE + evtat G1+G2；
    只读观测 fr-cpu.reglog-* / fr-cpu.stw-*，默认关）：
      纯默认（无 SPI_GATE，35 s）：
        D1 reglog 0x08C486 → 1 次，r4=0x8082
        D2 reglog 0x08C4B4 → 0 次（A 路调用点不走）
        D3 reglog 0x08C5CA → 1 次，r0=0x46636、r12=0x0988E0、r10=0x3FF5F、r14=0x4663C
        D4 reglog 0x08C60A → 1 次，r12=0xFFFFFFEB、r0=0、r4=1、r5=0x8000
        D5 reglog 0x0A156C → 1 次（与 1 次激活 1:1）
        D6 stw 0x3FF5F len1 → [0x080518 BSS 4B 0→0, 0x08C7CC 0→3, 0x08C606 3→0]
      方案 B + G1+G2（46 s）：
        D7 reglog 0x08C486 → 2 次，r4 序列 [0x8082, 0x8085]
        D8 reglog 0x08C5CA → 2 次（每次激活 B 路恰 1 次 call 0x0988E0）
        D9 reglog 0x08C60A → 2 次（每次激活都走 sys_ext_tsk 自终止）
        D10 reglog 0x08C4B4 → 0 次（反事实：A 路调用点两次激活均不走）
        D11 stw 0x3FF5F → [BSS, 0x08C7CC 0→3, 0x08C606 3→0, 0x08C826 0→9, 0x08C606 9→0]
            —— 每个激活都以 Task5 尾段把步骤字清 0 收尾。

  结论：0x0A156C 的进入次数 = Task5 激活次数（每次 1 次，因两自然参数都满足 lo.bit7=1 且 hi.bit7=1）；
  纯默认 1 次激活 → 1 次；方案 B 2 次激活（步 3/参数 0x8082、步 9/参数 0x8085）→ 2 次；第三次自然
  进入缺位不是「调度器门关」而是「步骤处理器第三次 sta_tsk(4,param) 未发生」。不伪造上游事件。

注：reglog 的 steps 字段在未开精确步进模式（stw 等）时按 TB 批累加，不同 reg_pc 运行之间的 steps
不可直接比大小；本探针只比较同一运行的计数/寄存器与 stw（精确模式）写序，不做跨运行 steps 排序。

诚实边界：SPI_GATE / TX_ZERO_ACK / FRAME / RXGATE 仍为默认关诊断旋钮；G1 flag4 0x2000 / G2 flag9
0x1000 仍由 evtat 注入。本轮未改 C/H、未新增环境变量、默认路径逐字节零改动。未引入新的外部开源项目
（realos-systemcalls.properties 为仓库既有第一梯队来源 nikon-firmware-tools 的产物，R96 已标注）。

退出码：0 全部 PASS；1 有 FAIL。
"""
import json
import os
import re
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))

from fr_emu import TABLE, sx  # noqa: E402
import probe_r120_task5_dispatch_oracle as p120  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r126_mode2_state_machine as p126  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    QEMU = str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
PROPS = os.path.join(REPO, "data", "realos-systemcalls.properties")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r128_task5_lifecycle"
JSON_OUT = ART / "r128_task5_lifecycle.json"

A_BASE = 0x80000
T5_ENTRY = 0x08C486
T5_END = 0x08C614          # 函数体 [0x08C486, 0x08C614)
T5_RET = 0x08C612
TBL_REC0 = 0x0FE004
TBL_STRIDE = 0x1C
TBL_K = 4                  # 0xFE074 = 0xFE004 + 4*0x1C
TBL_REC = TBL_REC0 + TBL_K * TBL_STRIDE   # 0xFE074
GATE_A_CALLSITE = 0x08C4B4
GATE_B_CALLSITE = 0x08C5CA
TAIL_CONVERGE = 0x08C5EC
INT_CHGPRI = 0x08C5F4
INT_SETFLG = 0x08C600
STB_STEP = 0x08C606
INT_EXTTSK = 0x08C60A
STEP_VAR = 0x03FF5F
STA_A = 0x08C7F4           # sta_tsk(R4=4, R5=0x8082)
STA_B = 0x08C842           # sta_tsk(R4=4, R5=0x8085)
CHAIN_0988E0 = 0x0988E0
DISPATCH = 0x0A156C

PURE_RUNTIME = 35.0
GATE_RUNTIME = 46.0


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


# ---------------- 静态/纯函数辅助 ----------------

def _fw(path):
    with open(path, "rb") as f:
        return f.read()


def load_sites(fw, base):
    """整镜像线性解码：返回 [(addr, mnem, vals, size)]。"""
    sites = []
    p = 0
    n = len(fw)
    while p < n:
        r = TABLE.decode(fw, p)
        if not r:
            p += 2
            continue
        mnem, _b, vals, size, _w = r
        sites.append((base + p, mnem, vals, size))
        p += size
    return sites


def svc_map(props_text):
    """解析 realos-systemcalls.properties：0xXXXXXXXX=sys_name(...) → {有符号服务号: 名字}。"""
    out = {}
    for m in re.finditer(r"0x([0-9a-fA-F]{8})=(sys_\w+)\(", props_text):
        x = int(m.group(1), 16)
        if x >= 0x80000000:
            x -= 1 << 32
        out[x] = m.group(2)
    return out


def ldi_pre(sites, i, span=12):
    """取 int 指令 sites[i] 之前最近 span 条里 ldi:8 / ldi:20 / ldi:32 写入各寄存器的值（后者覆盖前者）。"""
    pre = {}
    for j in range(max(0, i - span), i):
        m, v = sites[j][1], sites[j][2]
        if m == "ldi:8" and "ri" in v and "i8" in v:
            pre[v["ri"]] = v["i8"]
        elif m == "ldi:20" and "ri" in v and "i20" in v:
            pre[v["ri"]] = v["i20"]
        elif m == "ldi:32" and "ri" in v and "i32" in v:
            pre[v["ri"]] = v["i32"]
    return pre


def svc_of_int(sites, i):
    """int #0x40 站点之前 ldi:8 → r12 的服务号（8 位有符号）。"""
    if sites[i][1] != "int" or sites[i][2].get("u8") != 64:
        return None
    for j in range(i - 1, max(-1, i - 9), -1):
        m, v = sites[j][1], sites[j][2]
        if m == "ldi:8" and v.get("ri") == 12:
            x = v.get("i8")
            return x - 256 if x >= 128 else x
    return None


def rel9_target(pc, size, v):
    """rel9 为 8 位有符号且已 ×2（fr_dis.target_of 口径）；call rel12 为 11 位有符号 ×2。"""
    if "rel9" in v:
        return pc + size + sx(v["rel9"], 8) * 2
    if "rel12" in v:
        return pc + size + sx(v["rel12"], 11) * 2
    return None


def m4_disp(m4):
    """add2 的 4 位负位移字段：m4=16-|d|（观测 11→-5、10→-6、12→-4）。"""
    return -(16 - m4)


def param_path_model(w):
    """入口 r4 参数 w 的路径/门模型（由 0x08C486 块静态还原）。

    [r14-6]=hi=w>>8，[r14-5]=lo=w&0xFF：
      0x08C49C btsth #0x8,[r14-5] → lo.bit7=1 走 B 路（0x08C57E），否则 A 路；
      A 路：0x08C4B0 btsth #0x8,[r14-6] 门开(hi.bit7=1) 才 call 0x0988E0，循环条件 hi.bit0=1 回 0x08C4A2；
      B 路：0x08C5C6 btsth #0x8,[r14-6] 门开(hi.bit7=1) 才 call 0x0988E0，无循环。
    返回单次激活（单遍）的 calls 预测；A 路 loop=True 时实际次数取决于被调函数是否改写 [r14-6]（静态未知）。
    """
    hi = (w >> 8) & 0xFF
    lo = w & 0xFF
    if lo & 0x80:
        gate = bool(hi & 0x80)
        return {"w": w, "hi": hi, "lo": lo, "path": "B", "gate": gate, "loop": False,
                "calls": 1 if gate else 0}
    gate = bool(hi & 0x80)
    return {"w": w, "hi": hi, "lo": lo, "path": "A", "gate": gate, "loop": bool(hi & 0x01),
            "calls": 1 if gate else 0}


def step_write_cycles(writes):
    """从 stw 记录里筛出 [0x3FF5F] 的写，返回 (pc, old, new) 列表（跳过 BSS 4B 归零）。"""
    seq = []
    for w in writes:
        if w["addr"] == STEP_VAR and w["size"] == 1:
            seq.append((w["pc"], w["old"], w["new"]))
    return seq


# ---------------- 动态辅助 ----------------

STW_RE = p124.STW_RE
REG_KV = p124.REG_KV


def parse_stw(a_log):
    out = []
    for line in a_log.splitlines():
        m = STW_RE.search(line)
        if m:
            out.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                        "size": int(m.group(3)), "old": int(m.group(4), 16),
                        "new": int(m.group(5), 16), "steps": int(m.group(6))})
    return out


def run_pure(label, reg_pc=None, a_globals=None):
    """纯默认（无 SPI_GATE、watch_a=None、无 D300_* 诊断旋钮）；reglog 仍走 fr-cpu.reglog-on-pc。"""
    b = p120.SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=PURE_RUNTIME, reg_pc=reg_pc,
                             a_globals=a_globals or [], watch_a=None,
                             b_tx_irq_spi_gate=False)
    r = b.run(label=label)
    return open(r["a_log"], errors="replace").read(), r


def pure_reg(pc, label):
    a_log, r = run_pure(label, reg_pc="0x%08X" % pc)
    hits = p120.parse_reglog(a_log, pc)
    return hits, r


def gate_reg(pc, label, reg_max=16):
    r = p126._run(label, gate=True, reg_pc="0x%x" % pc, reg_max=reg_max, runtime=GATE_RUNTIME)
    hits = [g for g in r["regs"] if g["pc"] == pc]
    return hits, r


# ---------------- 静态/纯函数核验 ----------------

def static_checks(rep, st):
    fw = _fw(FWA)
    sites = load_sites(fw, A_BASE)
    idx = {s[0]: i for i, s in enumerate(sites)}
    props = open(PROPS, encoding="utf-8", errors="replace").read()
    names = svc_map(props)
    rep.check("静态 S0：A 镜像整镜像线性解码 233072 条；realos-systemcalls.properties 解析出 58 个 sys_* 服务名，"
              "-27=sys_chg_pri / -48=sys_set_flg / -21=sys_ext_tsk / -46=sys_wai_flg / -23=sys_sta_tsk",
              len(sites) == 233072 and len(names) == 58
              and names.get(-27) == "sys_chg_pri" and names.get(-48) == "sys_set_flg"
              and names.get(-21) == "sys_ext_tsk" and names.get(-46) == "sys_wai_flg"
              and names.get(-23) == "sys_sta_tsk",
              {"sites": len(sites), "names": len(names)})
    st["sites"] = len(sites)

    # S1 任务表记录
    pat = struct.pack(">I", T5_ENTRY)
    words = []
    i = 0
    while True:
        j = fw.find(pat, i)
        if j < 0:
            break
        words.append(A_BASE + j)
        i = j + 1

    def u32(a):
        o = a - A_BASE
        return struct.unpack(">I", fw[o:o + 4])[0]

    rec = [u32(TBL_REC + 4 * t) for t in range(7)]
    entries = [u32(TBL_REC0 + TBL_STRIDE * k) for k in range(1, 13)]
    ok_s1 = (words == [TBL_REC] and (TBL_REC - TBL_REC0) == TBL_K * TBL_STRIDE
             and rec[0] == T5_ENTRY and rec[1] == 0x46600 and rec[3] == 0x45AAC
             and rec[4] == 0x00050002
             and all(A_BASE <= e < 0x100000 for e in entries)
             and len([h for h in sites if h[1] == "ldi:20" and h[2].get("i20") == T5_ENTRY]) == 0)
    rep.check("静态 S1：ROM 中 32 位字 0x08C486 全镜像仅 1 处 → 0xFE074（0xFE004 + 4*0x1C 记录表 k=4）；"
              "记录字段 entry=0x08C486, stack=0x46600, +0x0C=0x45AAC, +0x10=0x00050002；全镜像无 ldi:20 0x08C486 引用",
              ok_s1, {"words": [hex(w) for w in words], "rec": [hex(x) for x in rec]})
    st["s1"] = {"words": words, "rec": [hex(x) for x in rec], "entries_k1_12": [hex(e) for e in entries]}

    # S2 函数体边界
    a = T5_ENTRY
    n_instr = 0
    rets = []
    while a < T5_END:
        i = idx[a]
        pc, m, v, size = sites[i]
        n_instr += 1
        if m == "ret":
            rets.append(pc)
        a += size
    next_dec = TABLE.decode(fw, T5_END - A_BASE)
    ref_0988 = [s[0] for s in sites if s[1] == "ldi:20" and s[2].get("i20") == CHAIN_0988E0]
    ref_disp = [s[0] for s in sites if s[1] == "ldi:20" and s[2].get("i20") == DISPATCH]
    nxt_4b4 = sites[idx[GATE_A_CALLSITE] + 1]
    nxt_5ca = sites[idx[GATE_B_CALLSITE] + 1]
    ok_s2 = (a == T5_END and n_instr == 179 and rets == [T5_RET] and next_dec is not None
             and ref_0988 == [GATE_A_CALLSITE, GATE_B_CALLSITE]
             and ref_disp == [0x09898C]
             and nxt_4b4[0] == 0x08C4B8 and nxt_4b4[1] == "call" and nxt_4b4[2].get("ri") == 12
             and nxt_5ca[0] == 0x08C5CE and nxt_5ca[1] == "call" and nxt_5ca[2].get("ri") == 12)
    rep.check("静态 S2：函数体 [0x08C486,0x08C614) 线性 179 条、唯一 ret 在 0x08C612（0x08C614 为相邻 helper 入口）；"
              "ldi:20 #0x0988E0 全镜像恰 2 处 0x08C4B4/0x08C5CA，各自下一条为 `call r12`（0x08C4B8/0x08C5CE）；"
              "ldi:20 #0x0A156C 全镜像仅 0x09898C",
              ok_s2, {"n": n_instr, "rets": [hex(x) for x in rets], "ref": [hex(x) for x in ref_0988]})
    st["s2"] = {"n_instr": n_instr, "rets": rets, "ref_0988e0": ref_0988, "ref_dispatcher": ref_disp}

    # S3 分支图
    a = T5_ENTRY
    brs = []
    calls = []
    while a < T5_END:
        i = idx[a]
        pc, m, v, size = sites[i]
        if m.startswith(("b", "j")) and "rel9" in v:
            brs.append((pc, m, rel9_target(pc, size, v)))
        if m in ("call", "call:d") and "rel12" in v:
            calls.append((pc, rel9_target(pc, size, v)))
        a += size
    bmap = {pc: (m, t) for pc, m, t in brs}
    all_in = all(T5_ENTRY <= t < T5_END for _, _, t in brs)
    direct_calls = [(pc, t) for pc, t in calls]
    ok_s3 = (len(brs) == 26 and all_in
             and bmap[0x08C49E] == ("bne:d", 0x08C57E)
             and bmap[0x08C57A] == ("bne", 0x08C4A2)
             and bmap[0x08C57C] == ("bra", 0x08C5EC)
             and bmap[0x08C4B2] == ("beq", 0x08C4BA)
             and bmap[0x08C5C8] == ("beq", 0x08C5D0)
             and direct_calls == [(0x08C4AA, 0x08C614)])
    rep.check("静态 S3：26 条 rel9 分支目标全在函数体内；入口分支 0x08C49E bne:d→0x08C57E、A 路循环回边 "
              "0x08C57A bne→0x08C4A2、A 路退出 0x08C57C bra→0x08C5EC、门跳过 0x08C4B2 beq→0x08C4BA 与 "
              "0x08C5C8 beq→0x08C5D0；函数内唯一直接 call 为 0x08C4AA→0x08C614（bit0 辅助）",
              ok_s3, {"n_br": len(brs), "calls": [(hex(p), hex(t)) for p, t in direct_calls]})
    st["s3"] = {"n_branches": len(brs), "branch_targets": [[hex(p), m, hex(t)] for p, m, t in brs],
                "direct_calls": [[hex(p), hex(t)] for p, t in direct_calls]}

    # S4 参数双字节门
    def g(addr):
        return sites[idx[addr]]

    g486 = g(0x08C48C); g48e = g(0x08C48E); g492 = g(0x08C492); g49a = g(0x08C49A); g49c = g(0x08C49C)
    g4a4 = g(0x08C4A4); g4b0 = g(0x08C4B0)
    g576 = g(0x08C576); g578 = g(0x08C578)
    g5c4 = g(0x08C5C4); g5c6 = g(0x08C5C6)
    sth_disp = sx(g492[2]["disp9"], 8) * 2
    ok_s4 = (g486[1] == "mov" and g486[2].get("rj") == 4 and g486[2].get("ri") == 8
             and g48e[1] == "ldi:20" and g48e[2].get("i20") == STEP_VAR and g48e[2].get("ri") == 10
             and g492[1] == "sth" and sth_disp == -6 and g492[2].get("ri") == 8
             and g49a[1] == "add2" and m4_disp(g49a[2]["m4"]) == -5
             and g49c[1] == "btsth" and g49c[2].get("u4") == 8 and g49c[2].get("ri") == 0
             and g4a4[1] == "add2" and m4_disp(g4a4[2]["m4"]) == -6
             and g4b0[1] == "btsth" and g4b0[2].get("u4") == 8 and g4b0[2].get("ri") == 0
             and g576[1] == "add2" and m4_disp(g576[2]["m4"]) == -6
             and g578[1] == "btstl" and g578[2].get("u4") == 1 and g578[2].get("ri") == 0
             and g5c4[1] == "add2" and m4_disp(g5c4[2]["m4"]) == -6
             and g5c6[1] == "btsth" and g5c6[2].get("u4") == 8 and g5c6[2].get("ri") == 0)
    rep.check("静态 S4：入口 `mov r4,r8`+`ldi #0x3FF5F,r10`+`sth r8,[r14-6]`（disp9=253→-6，先于 `and r0,r8`）；"
              "入口分支 btsth #8,[r14-5]；A/B 路 call 门 0x08C4B0/0x08C5C6 均 btsth #8,[r14-6]（掩码 0x80）；"
              "A 路循环条件 0x08C578 btstl #1,[r14-6]（hi.bit0）",
              ok_s4, {"sth_disp": sth_disp})

    # S5 尾段三条 svc
    i_f4 = idx[INT_CHGPRI]; i_00 = idx[INT_SETFLG]; i_0a = idx[INT_EXTTSK]
    p_f4 = ldi_pre(sites, i_f4, 6); p_00 = ldi_pre(sites, i_00, 6); p_0a = ldi_pre(sites, i_0a, 6)
    svc_f4 = svc_of_int(sites, i_f4); svc_00 = svc_of_int(sites, i_00); svc_0a = svc_of_int(sites, i_0a)
    g602 = g(0x08C602); g606 = g(STB_STEP)
    tail_m = [sites[idx[x]][1] for x in (0x08C60C, 0x08C60E, 0x08C610, T5_RET)]
    ok_s5 = (svc_f4 == -27 and names[svc_f4] == "sys_chg_pri" and p_f4.get(4) == 4 and p_f4.get(5) == 1
             and svc_00 == -48 and names[svc_00] == "sys_set_flg" and p_00.get(4) == 1 and p_00.get(5) == 0x8000
             and svc_0a == -21 and names[svc_0a] == "sys_ext_tsk"
             and g602[1] == "ldi:8" and g602[2].get("i8") == 0 and g602[2].get("ri") == 0
             and g606[1] == "stb" and g606[2].get("ri") == 0
             and tail_m == ["leave", "ld", "ldm1", "ret"])
    rep.check("静态 S5：尾段 0x08C5F4 sys_chg_pri(4,1)（r12 0xE5=-27）、0x08C600 sys_set_flg(1,0x8000)"
              "（r12 0xD0=-48）、0x08C602/0x08C606 `ldi #0,r0; stb r0,[r10]`（r10=0x3FF5F）清步骤字、"
              "0x08C60A sys_ext_tsk（r12 0xEB=-21）；其后仅 leave/ld/ldm1/ret（ext_tsk 未生效才可达）",
              ok_s5, {"svc": [svc_f4, svc_00, svc_0a], "p_f4": p_f4, "p_00": p_00, "tail": tail_m})
    st["s5"] = {"svc": {"0x08C5F4": svc_f4, "0x08C600": svc_00, "0x08C60A": svc_0a},
                "p_f4": {str(k): hex(v) for k, v in p_f4.items()},
                "p_00": {str(k): hex(v) for k, v in p_00.items()},
                "tail": tail_m}

    # S6 全镜像 svc 普查 + sta_tsk(R4=4) 站点群
    hist = {}
    sta_all = []
    for i, s in enumerate(sites):
        if s[1] == "int" and s[2].get("u8") == 64:
            svc = svc_of_int(sites, i)
            if svc == -23:
                pre = ldi_pre(sites, i, 14)
                r4 = pre.get(4)
                r5 = pre.get(5)
                hist[r4] = hist.get(r4, 0) + 1
                sta_all.append((s[0], r4, r5))
    n_sta = len(sta_all)
    r4_set = sorted([k for k in hist if isinstance(k, int)])
    r4_4 = [(pc, p) for pc, r4, p in sta_all if r4 == 4]
    has_none = None in hist
    ok_s6 = (n_sta == 108 and not has_none and 5 not in hist
             and r4_set == [1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12]
             and len(r4_4) == 24
             and all(0x08C780 <= pc <= 0x08D070 for pc, _ in r4_4)
             and (STA_A, 0x8082) in r4_4 and (STA_B, 0x8085) in r4_4)
    rep.check("静态 S6：全镜像 int #0x40 中 svc=-23 sys_sta_tsk 恰 108 处，R4 立即数集合 {1,2,3,4,6,7,8,9,0xA,0xB,0xC}"
              "（无 5、无缺省）；R4=4 共 24 处全部落在 0x08C788..0x08D068，含 0x08C7F4(R5=0x8082) 与 0x08C842(R5=0x8085)",
              ok_s6, {"n": n_sta, "hist": {str(k): v for k, v in hist.items()}, "r4_4": len(r4_4)})
    st["s6"] = {"n_sta_tsk": n_sta, "r4_hist": {str(k): v for k, v in hist.items()},
                "r4_4_sites": [[hex(p), hex(x)] for p, x in r4_4]}

    # S6b 步骤处理器 r4!=0 分支的 wai_flg(1,0x8000,2) 与 sta_tsk 前的步骤字写
    wai1 = []
    for i, s in enumerate(sites):
        if s[1] == "int" and s[2].get("u8") == 64 and svc_of_int(sites, i) == -46:
            pre = ldi_pre(sites, i, 10)
            if pre.get(5) == 1 and pre.get(6) == 0x8000 and pre.get(7) == 2:
                wai1.append(s[0])
    g_step3 = sites[idx[0x08C7C6]]; g_step9 = sites[idx[0x08C820]]
    w7cc = sites[idx[0x08C7CC]]; w826 = sites[idx[0x08C826]]
    ok_s6b = (len([p for p in wai1 if 0x08C780 <= p <= 0x08D090]) >= 3
              and g_step3[1] == "ldi:8" and g_step3[2].get("i8") == 3 and g_step3[2].get("ri") == 0
              and g_step9[1] == "ldi:8" and g_step9[2].get("i8") == 9 and g_step9[2].get("ri") == 0
              and w7cc[1] == "stb" and w826[1] == "stb"
              and 0x08C7C6 < 0x08C7CC < STA_A and 0x08C820 < 0x08C826 < STA_B)
    rep.check("静态 S6b：步骤处理器 r4!=0 分支存在 ≥3 处 `wai_flg(R5=1,R6=0x8000,R7=2)`（等 Task5 尾段 flag1 0x8000）；"
              "0x08C7C6/0x08C7CC 先写 [0x3FF5F]=3 再 0x08C7F4 sta_tsk(4,0x8082)，0x08C820/0x08C826 写 =9 再 "
              "0x08C842 sta_tsk(4,0x8085)",
              ok_s6b, {"wai1": len(wai1)})
    st["s6b"] = {"wai_flg_1_8000_sites": [hex(p) for p in wai1]}

    # S7 纯函数模型
    cases = [
        (0x8082, "B", True, 1), (0x8085, "B", True, 1), (0x8881, "B", True, 1), (0x8C81, "B", True, 1),
        (0x0082, "B", False, 0), (0x7F82, "B", False, 0), (0xFE01, "A", True, 1), (0x0801, "A", False, 0),
        (0x0832, "A", False, 0), (0xA000, "A", True, 1), (0x8800, "A", True, 1), (0x8901, "A", True, 1),
    ]
    ok_s7 = all((lambda m: m["path"] == p and m["gate"] == gg and m["calls"] == c)(param_path_model(w))
                for w, p, gg, c in cases)
    ok_s7 = ok_s7 and param_path_model(0x8901)["loop"] is True and param_path_model(0x8082)["loop"] is False
    # 24 个 R4=4 站点参数的模型分类
    cls = {"B_call": 0, "B_nocall": 0, "A_call": 0, "A_nocall": 0, "A_loop": 0}
    for _, prm in r4_4:
        if prm is None:
            continue
        m = param_path_model(prm)
        key = ("B_" if m["path"] == "B" else "A_") + ("call" if m["calls"] else "nocall")
        cls[key] += 1
        if m["path"] == "A" and m["loop"]:
            cls["A_loop"] += 1
    pred_call = sorted([hex(prm) for _, prm in r4_4 if prm is not None and param_path_model(prm)["calls"]])
    ok_s7 = ok_s7 and cls["B_call"] >= 2 and param_path_model(0x8082)["calls"] == 1 \
        and param_path_model(0x8085)["calls"] == 1 and 0x8082 in [p for _, p in r4_4] and 0x8085 in [p for _, p in r4_4]
    rep.check("纯函数 S7：param_path_model 12 组真值（路径/门/calls）== 静态表；0x8082 与 0x8085 均 B 路且门开 → "
              "单次激活 calls=1；负例 0x0082/0x7F82 → 0 次；24 个 sta_tsk(4,param) 参数中模型预测可触发 0x0988E0 的有 "
              f"{len(pred_call)} 个",
              ok_s7, {"cls": cls, "pred": pred_call})
    st["s7"] = {"cls": cls, "predicted_call_params": pred_call,
                "model_8082": param_path_model(0x8082), "model_8085": param_path_model(0x8085)}

    # S8 步骤字引用计数
    s5f = [s[0] for s in sites if s[1] == "ldi:20" and s[2].get("i20") == STEP_VAR]
    ok_s8 = len(s5f) == 36 and 0x08C48E in s5f and 0x08C822 in s5f and 0x08C7C8 in s5f
    rep.check("静态 S8：ldi:20 #0x3FF5F 全镜像 36 处，含 Task5 入口 0x08C48E（载入 r10 供尾段清 0）与步骤处理器 "
              "0x08C7C8/0x08C822（写 3/写 9）", ok_s8, {"n": len(s5f)})
    st["s8"] = {"n_refs": len(s5f)}


# ---------------- 动态核验 ----------------

def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # ---- 纯默认（35 s）----
    h1, r1 = pure_reg(T5_ENTRY, "r128_d1")
    ok1 = (r1.get("phase") == "spi" and r1.get("b_count") == 65 and len(h1) == 1
           and h1[0].get("r4") == 0x8082 and h1[0].get("r14") == 0)
    rep.check("动态纯默认 D1：reglog 0x08C486 恰 1 次（phase=spi、b_count=65），r4=0x8082、r14=0 → 本窗口 Task5 只激活 1 次、"
              "启动参数为 0x8082", ok1, {"n": len(h1), "r4": hex(h1[0].get("r4", 0)) if h1 else None})
    out["d1"] = {"n": len(h1), "regs": [{str(k): hex(v) for k, v in x.items()} for x in h1[:2]],
                 "phase": r1.get("phase"), "b_count": r1.get("b_count")}

    h2, r2 = pure_reg(GATE_A_CALLSITE, "r128_d2")
    rep.check("动态纯默认 D2（反事实）：reglog 0x08C4B4（A 路 ldi #0x0988E0 调用点）0 次命中 → 本窗口从未走 A 路",
              len(h2) == 0, {"n": len(h2)})
    out["d2"] = {"n": len(h2)}

    h3, r3 = pure_reg(GATE_B_CALLSITE, "r128_d3")
    ok3 = (len(h3) == 1 and h3[0].get("r0") == 0x46636 and h3[0].get("r12") == CHAIN_0988E0
           and h3[0].get("r10") == STEP_VAR and h3[0].get("r14") == 0x4663C)
    rep.check("动态纯默认 D3：reglog 0x08C5CA（B 路调用点）恰 1 次，r0=0x46636（=[r14-6]）、r12=0x000988E0、"
              "r10=0x3FF5F、r14=0x4663C → 门 0x08C5C6 真、B 路单次 call", ok3,
              {"n": len(h3), "regs": {k: hex(v) for k, v in h3[0].items()} if h3 else None})
    out["d3"] = {"n": len(h3), "regs": {k: hex(v) for k, v in h3[0].items()} if h3 else None}

    h4, r4d = pure_reg(INT_EXTTSK, "r128_d4")
    ok4 = (len(h4) == 1 and h4[0].get("r12") == 0xFFFFFFEB and h4[0].get("r0") == 0
           and h4[0].get("r4") == 1 and h4[0].get("r5") == 0x8000 and h4[0].get("r10") == STEP_VAR)
    rep.check("动态纯默认 D4：reglog 0x08C60A（sys_ext_tsk 的 int #0x40）恰 1 次，r12=0xFFFFFFEB、r0=0（步骤字已清 0）、"
              "r4=1/r5=0x8000（前一条 sys_set_flg 余留）、r10=0x3FF5F → 激活以自终止收尾", ok4,
              {"n": len(h4), "regs": {k: hex(v) for k, v in h4[0].items()} if h4 else None})
    out["d4"] = {"n": len(h4), "regs": {k: hex(v) for k, v in h4[0].items()} if h4 else None}

    h5, r5d = pure_reg(DISPATCH, "r128_d5")
    ok5 = (len(h5) == 1 and h5[0].get("r12") == DISPATCH)
    rep.check("动态纯默认 D5：reglog 0x0A156C 恰 1 次（r12=0x000A156C）→ 纯默认 1 次激活 : 1 次调度器进入（1:1）",
              ok5, {"n": len(h5)})
    out["d5"] = {"n": len(h5)}

    ag = ["-global", f"fr-cpu.stw-addr=0x{STEP_VAR:X}", "-global", "fr-cpu.stw-len=1",
          "-global", "fr-cpu.stw-max=64"]
    a6, r6 = run_pure("r128_d6", reg_pc="0x0AD316", a_globals=ag)
    stw6 = parse_stw(a6)
    seq6 = step_write_cycles(stw6)
    bss6 = [w for w in stw6 if w["pc"] == 0x080518]
    ok6 = (r6.get("phase") == "spi" and r6.get("b_count") == 65
           and seq6 == [(0x08C7CC, 0x0, 0x03), (STB_STEP, 0x03, 0x0)]
           and len(bss6) == 1 and bss6[0]["addr"] == 0x03FF5C and bss6[0]["old"] == 0 and bss6[0]["new"] == 0)
    rep.check("动态纯默认 D6：stw 0x3FF5F len1（精确步进）仅 3 条写——0x080518 BSS 4B 0→0（覆盖 0x3FF5C..F）、"
              "0x08C7CC stb [0x3FF5F] 0→3（步骤处理器）、0x08C606 stb [0x3FF5F] 3→0（Task5 尾段清 0）→ 单次"
              "「置步→sta_tsk→激活→清步」闭环",
              ok6, {"seq": [(hex(p), o, n) for p, o, n in seq6]})
    out["d6"] = {"seq": [[hex(p), o, n] for p, o, n in seq6],
                 "bss": [hex(w["pc"]) for w in bss6], "phase": r6.get("phase"), "b_count": r6.get("b_count")}

    # ---- 方案 B + G1+G2（46 s）----
    g7, rg7 = gate_reg(T5_ENTRY, "r128_d7", reg_max=8)
    ok7 = (rg7.get("phase") == "spi" and rg7.get("b_count") == 375 and len(g7) == 2
           and [x["regs"].get(4) for x in g7] == [0x8082, 0x8085])
    rep.check("动态方案 B D7：reglog 0x08C486 恰 2 次（phase=spi、b_count=375），入口 r4 序列 [0x8082, 0x8085] → "
              "方案 B 下 Task5 激活 2 次、两次参数不同（与 sta_tsk 0x08C7F4/0x08C842 的 R5 一一对应）",
              ok7, {"n": len(g7), "r4": [hex(x["regs"].get(4, 0)) for x in g7]})
    out["d7"] = {"n": len(g7), "r4": [hex(x["regs"].get(4, 0)) for x in g7], "steps": [x["steps"] for x in g7],
                 "phase": rg7.get("phase"), "b_count": rg7.get("b_count")}

    g8, rg8 = gate_reg(GATE_B_CALLSITE, "r128_d8", reg_max=8)
    ok8 = (len(g8) == 2 and all(x["regs"].get(12) == CHAIN_0988E0 for x in g8)
           and all(x["regs"].get(0) == 0x46636 for x in g8) and all(x["regs"].get(10) == STEP_VAR for x in g8))
    rep.check("动态方案 B D8：reglog 0x08C5CA 恰 2 次（每次 r0=0x46636、r12=0x000988E0、r10=0x3FF5F）→ 每次激活 B 路恰 "
              "1 次 call 0x0988E0：2 次激活 = 2 次 0x0988E0 = 2 次 0x0A156C（与 R125–R127 的调度器 2 次互证）",
              ok8, {"n": len(g8), "r12": [hex(x["regs"].get(12, 0)) for x in g8]})
    out["d8"] = {"n": len(g8), "r0": [hex(x["regs"].get(0, 0)) for x in g8],
                 "r12": [hex(x["regs"].get(12, 0)) for x in g8]}

    g9, rg9 = gate_reg(INT_EXTTSK, "r128_d9", reg_max=8)
    ok9 = (len(g9) == 2 and all(x["regs"].get(12) == 0xFFFFFFEB for x in g9)
           and all(x["regs"].get(0) == 0 for x in g9))
    rep.check("动态方案 B D9：reglog 0x08C60A 恰 2 次（每次 r12=0xFFFFFFEB、r0=0）→ 两次激活的尾段都走到 sys_ext_tsk "
              "自终止", ok9, {"n": len(g9), "r12": [hex(x["regs"].get(12, 0)) for x in g9]})
    out["d9"] = {"n": len(g9), "r0": [hex(x["regs"].get(0, 0)) for x in g9]}

    g10, rg10 = gate_reg(GATE_A_CALLSITE, "r128_d10", reg_max=8)
    rep.check("动态方案 B D10（反事实）：reglog 0x08C4B4 在方案 B 下仍 0 次命中 → 2 次激活都不走 A 路，"
              "0x0A156C 的 2 次全部来自 B 路 0x08C5CA", len(g10) == 0, {"n": len(g10)})
    out["d10"] = {"n": len(g10)}

    r11 = p126._run("r128_d11", gate=True, stw_addr=STEP_VAR, stw_len=1, stw_max=64, runtime=GATE_RUNTIME)
    stw11 = r11["stw"]
    seq11 = step_write_cycles(stw11)
    ok11 = (r11.get("phase") == "spi" and 300 <= r11.get("b_count", 0) <= 410
            and seq11 == [(0x08C7CC, 0x0, 0x03), (STB_STEP, 0x03, 0x0),
                          (0x08C826, 0x0, 0x09), (STB_STEP, 0x09, 0x0)])
    rep.check("动态方案 B D11：stw 0x3FF5F len1 写序 = 0x08C7CC 0→3、0x08C606 3→0、0x08C826 0→9、0x08C606 9→0 → "
              "两次激活各自由步骤处理器置步数、Task5 尾段清 0 收尾（步 3→参数 0x8082；步 9→参数 0x8085）；"
              "精确步进模式下 b_count 与 reglog 方案 B 的 375 可不同（仅要求 spi 且 300..410 证方案 B 特征）",
              ok11, {"seq": [(hex(p), o, n) for p, o, n in seq11],
                     "phase": r11.get("phase"), "b_count": r11.get("b_count")})
    out["d11"] = {"seq": [[hex(p), o, n] for p, o, n in seq11],
                  "phase": r11.get("phase"), "b_count": r11.get("b_count")}

    # 纯函数：把 D11 写序配对成闭环
    pairs_ok = (len(seq11) == 4 and seq11[0][2] == 3 and seq11[1][0] == STB_STEP and seq11[1][1] == 3
                and seq11[1][2] == 0 and seq11[2][2] == 9 and seq11[3][0] == STB_STEP
                and seq11[3][1] == 9 and seq11[3][2] == 0)
    rep.check("纯函数 D11：step_write_cycles 结果按「置步→clear」配对恰好 2 组闭环且旧值/新值首尾相接"
              "（0→3→0, 0→9→0，非恒真：要求 old 等于上一笔 new）", pairs_ok,
              {"seq": [(hex(p), o, n) for p, o, n in seq11]})


def main():
    rep = Reporter()
    st, out = {}, {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st)
    print("== 动态核验（纯默认 35 s / 方案 B + G1+G2 46 s）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 128,
        "source": "KNOWN_ISSUES.md §1 P1 — Task5 0x08C486 restartable one-shot lifecycle: task-table record "
                  "k=4 at 0xFE074, param hi/lo byte gate model (lo.bit7 -> path B/A; hi.bit7 -> gate; hi.bit0 -> "
                  "A-loop), tail sys_chg_pri(4,1)+sys_set_flg(1,0x8000)+[0x3FF5F]=0+sys_ext_tsk, handlers "
                  "sta_tsk(R4=4,R5=0x8082/0x8085) at 0x08C7F4/0x08C842, dispatcher 0x0A156C entries == Task5 "
                  "activations (pure 1, plan-B 2)",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())