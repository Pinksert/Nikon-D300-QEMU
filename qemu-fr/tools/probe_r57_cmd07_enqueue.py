#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r57_cmd07_enqueue.py — Round 57: 闭环 R52 遗留 2
「cmd 0x07 的队列项索引 r4=7 入队来源（R52 静态扫 317 个调用点前方 16 字节
未发现 ldi:8 #7,r4，判为运行期计算、需动态取证）」。

本轮修正了 R52 的回溯口径：按 QEMU 翻译层实际语义
（trans_callrd: RP=pc+4；fr_jump_to(delay=true) 用 pending_pc 先执行延迟槽
再跳转），FR-V `call:d` 的延迟槽（call_addr+2）在跳转到目标前执行，因此
`call:d 0x12E6F8` 传入的 r4 由**延迟槽指令**决定，而非调用点前序指令。

据此对 0x12E6F8 全部 317 个 call 点（307 个 call:d / 10 个非延迟）重做
指令级回溯，得到有效 r4 立即数分布 {0xB:109, 0x5:83, 0x7:43, 0x13:23, ...}，
其中 `ldi:8 #0x7, r4` 共 **45 处**（43 处 call:d 延迟槽 + 2 处非延迟前置），
精确解释 R52 为何漏检：43/45 处的 r4=7 装载位于调用点**后方 +2 的延迟槽**，
前向 16 字节扫描必然漏掉；另 2 处装载距 call >16 字节。

代表性 3 处（artifact 记录全部 43 处）：
  S1  0x120642 call:d r12 + 延迟槽 0x120644 ldi:8 #0x7, r4  ← 动态实测命中
      （记录/设置状态块 0x9F58D475 + 记录表 0x9F596DEC 变更通知路径）
  S2  0x12654C ldi:8 #0x7, r4 -> 0x12655A call r12
      （状态块 0x9F58D47F = 0x9F58D475+10 半字节计数 + 0x9F69CEC0）
  S3  0x126590 ldi:8 #0x7, r4 -> 0x12659E call r12（同 S2 另一分支）

动态（真实 QEMU 单机 d300-b，reglog-on-pc=0x12E6F8 无侵入采样，零内存覆盖）：
在 0x12E6F8 入口（r4 尚未被 0x12E700 `mul r0,r4` 覆盖，即真实入队索引）
观测入队 r4 ∈ {1,5,7,0xB,0x29,0x45}，全部落在静态有效立即数装载集合内；
r4=7 命中样本 r8=0x9F58D475 / r9=0x9F596DEC / r0=0x9F58D486(=r8+0x11)
与 S1 静态路径逐项吻合。另在 0x12064C 采样命中时 r4=0x11（0x12E6F8 内部
0x12E70C 改写后的返回值），交叉印证 0x120644 属于前一条 call:d 的延迟槽。

结论：cmd 0x07（B→A、18B、缓冲 0x9F58D475、处理函数 0x12E8E2）的入队源
是「记录/设置状态块 0x9F58D475..0x9F58D47F × 记录表 0x9F596DEC」变更通知；
r4=7 由 `ldi:8 #0x7, r4` 装载（43 处经 call:d 延迟槽、2 处前置），并非
R52 推测的「纯运行期计算、无法静态归属」。R52 遗留 2 闭环。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import collections
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EMU_DIR = os.path.join(REPO, "emu")
for p in (HERE, EMU_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import fr_dis  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r57_cmd07_enqueue"
JSON_OUT = ART / "r57_cmd07_enqueue.json"

B_BASE = 0x40000
ENQ_FN = 0x12E6F8         # 全局通用入队原语
CMD07_BUF = 0x9F58D475    # cmd 0x07 命令/状态缓冲
CMD07_BUF10 = 0x9F58D47F  # 缓冲 +10，S2/S3 半字节计数字节
CMD07_FN = 0x12E8E2       # cmd 0x07 处理函数
REC_TABLE = 0x9F596DEC    # 记录表基址
CNT_ADDR = 0x9F69CEC0     # S2/S3 递增计数器
Q_BASE = 0x9F58D508       # 队列项数组基址（项地址 = Q_BASE + r4*12）

SITES = [
    {"id": "S1", "load": 0x120644, "call": 0x120642, "delay": True},
    {"id": "S2", "load": 0x12654C, "call": 0x12655A, "delay": False},
    {"id": "S3", "load": 0x126590, "call": 0x12659E, "delay": False},
]
CALL_D_OP = 0x9F1C        # call:d r12
CALL_OP = 0x971C          # call r12
LDI7_R4 = 0xC074          # ldi:8 #0x7, r4

WRITE_R4_MN = {
    "ldi:8", "ldi:20", "ldi:32", "mov", "add", "addc", "sub", "mul",
    "ld", "ldub", "lduh", "mova", "and", "or", "borl", "borh",
    "bandl", "bandh", "lsl", "lsr", "lsl2", "lsr2", "extsb", "extub",
    "not", "xor", "btsth",
}
LINE_RE = re.compile(r"^[0-9A-Fa-f]{8}\s+[0-9A-Fa-f]+\s+(\S+)\s+(.*)$")


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    def info(self, topic, msg):
        self.infos.append((topic, str(msg)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def u16(data, addr):
    return struct.unpack_from(">H", data, addr - B_BASE)[0]


def decode_window(data, start_addr, end_addr):
    """按虚拟地址区间解码，返回 [(addr, text, size)]。"""
    out = []
    off = start_addr - B_BASE
    end = end_addr - B_BASE
    while off < end:
        t, sz = fr_dis.line(data, off, B_BASE)
        out.append((B_BASE + off, t.strip(), sz))
        off += sz
    return out


def find_call_sites(data):
    """返回 [(call_insn_addr, is_delay)]，is_delay 依 QEMU trans_callrd/fr_jump_to。"""
    sites = []
    for off in range(0, len(data) - 8, 2):
        w1 = struct.unpack_from(">H", data, off)[0]
        if (w1 & 0xFFF0) == 0x9F80:
            reg = w1 & 0xF
            imm = struct.unpack_from(">I", data, off + 2)[0]
            nxt = struct.unpack_from(">H", data, off + 6)[0]
            if imm == ENQ_FN and nxt == (0x9F10 | reg):
                sites.append((B_BASE + off + 6, True))
            elif imm == ENQ_FN and nxt == (0x9710 | reg):
                sites.append((B_BASE + off + 6, False))
        if (w1 & 0xF000) == 0xD000:
            dd = w1 & 0x0FFF
            if dd & 0x800:
                dd -= 0x1000
            if (B_BASE + off + 2 + dd * 2) & 0xFFFFFFFF == ENQ_FN:
                # 0xD800..0xDFFF = calld(延迟)，0xD000..0xD7FF = call(非延迟)
                sites.append((B_BASE + off, bool(w1 & 0x0800)))
    return sites


def effective_r4_writer(data, call_addr, is_delay):
    """返回实际传入 0x12E6F8 的 r4 写指令 (addr, mn, ops)；call:d 取延迟槽。"""
    if is_delay:
        t, _ = fr_dis.line(data, call_addr + 2 - B_BASE, B_BASE)
        m = LINE_RE.match(t.strip())
        if m and m.group(1) in WRITE_R4_MN and re.search(r",\s*r4\s*$", m.group(2)):
            return (call_addr + 2, m.group(1), m.group(2))
        return None
    best = None
    for back in (0, 2, 4):
        seq = decode_window(data, call_addr - 96 - back, call_addr)
        if any(a + sz == call_addr for a, _, sz in seq):
            best = seq
            break
    if best is None:
        best = decode_window(data, call_addr - 96, call_addr)
    last = None
    for addr, text, _ in best:
        m = LINE_RE.match(text)
        if not m:
            continue
        mn, ops = m.group(1), m.group(2)
        if mn in WRITE_R4_MN and re.search(r",\s*r4\s*$", ops):
            last = (addr, mn, ops)
    return last


def static_checks():
    data = open(FWB, "rb").read()

    # --- 1. 指令字与延迟槽语义 ---
    rep.check("静态:0x120642 为 call:d r12，0x12655A/0x12659E 为 call r12",
              u16(data, 0x120642) == CALL_D_OP
              and u16(data, 0x12655A) == CALL_OP
              and u16(data, 0x12659E) == CALL_OP)
    rep.check("静态:3 处代表样本 r4=7 装载均为 ldi:8 #0x7, r4 (0xC074)",
              all(u16(data, s["load"]) == LDI7_R4 for s in SITES))
    rep.static["sites"] = [
        {"id": s["id"], "load": hex(s["load"]), "call": hex(s["call"]),
         "delay_slot": s["delay"], "call_op": hex(u16(data, s["call"]))}
        for s in SITES
    ]

    # --- 2. 全量 317 调用点回溯（正确延迟槽语义） ---
    sites = find_call_sites(data)
    n_delay = sum(1 for _, d in sites if d)
    rep.check("静态:0x12E6F8 直接 call 边 = 317", len(sites) == 317, len(sites))
    rep.check("静态:307 个 call:d + 10 个非延迟 call", n_delay == 307 and len(sites) - n_delay == 10,
              (n_delay, len(sites) - n_delay))

    imm_dist = collections.Counter()
    kind_dist = collections.Counter()
    ldi7 = []
    for caddr, is_delay in sites:
        w = effective_r4_writer(data, caddr, is_delay)
        if w is None:
            kind_dist["none"] += 1
            continue
        addr, mn, ops = w
        imm = re.match(r"#(0x[0-9a-fA-F]+|\d+),\s*r4$", ops)
        if imm:
            val = int(imm.group(1), 0)
            imm_dist[val] += 1
            if mn == "ldi:8" and val == 7:
                ldi7.append((caddr, addr, is_delay))
        else:
            kind_dist["dyn:" + mn] += 1
    rep.check("静态:有效 r4 立即数装载共 45 处 ldi:8 #7,r4（43 延迟槽 + 2 前置）",
              len(ldi7) == 45
              and sum(1 for _, _, d in ldi7 if d) == 43
              and sum(1 for _, _, d in ldi7 if not d) == 2,
              (len(ldi7), sum(1 for _, _, d in ldi7 if d)))
    rep.check("静态:3 处代表样本均在 45 处 ldi:8 #7,r4 集合中",
              set((s["call"], s["load"], s["delay"]) for s in SITES).issubset(set(ldi7)))
    rep.check("静态:S1 的 r4=7 装载位于 call:d 延迟槽 (0x120642+2)",
              (0x120642, 0x120644, True) in ldi7)
    rep.static["r4_imm_dist"] = {str(k): v for k, v in imm_dist.most_common(25)}
    rep.static["r4_kind_dist"] = dict(kind_dist)
    rep.static["ldi7_count"] = len(ldi7)
    rep.static["ldi7_call_sites"] = [
        {"call": hex(c), "load": hex(l), "delay_slot": d} for c, l, d in ldi7
    ]

    # --- 3. 业务锚点逐条核验（ldi:32 仅核对 2 字节操作码） ---
    anchors = {
        0x120620: 0x9F89,  # ldi:32 #0x9F596DEC, r9
        0x120644: 0xC074,  # ldi:8 #0x7, r4 (S1 延迟槽)
        0x12654C: 0xC074,  # ldi:8 #0x7, r4 (S2)
        0x126590: 0xC074,  # ldi:8 #0x7, r4 (S3)
        0x12654E: 0x9F8A,  # ldi:32 #0x9F69CEC0, r10 (S2)
        0x126592: 0x9F8A,  # ldi:32 #0x9F69CEC0, r10 (S3)
        0x126508: 0x9F8C,  # ldi:32 #0x9F58D47F, r12
        0x12E8E4: 0x9F84,  # ldi:32 #0x9F58D873, r4
        0x12E8EA: 0x9F85,  # ldi:32 #0x9F58D475, r5
        0x12E6FE: 0xC0C0,  # ldi:8 #0xC, r0
        0x12E700: 0xAF04,  # mul r0, r4
        0x12E704: 0x9F88,  # ldi:32 #0x9F58D508, r8
    }
    bad = [(hex(a), hex(u16(data, a)), hex(v)) for a, v in anchors.items() if u16(data, a) != v]
    rep.check("静态:12 条业务锚点操作码逐条匹配", not bad, bad)
    rep.check("静态:cmd 0x07 队列项地址 Q_BASE+7*12 = 0x9F58D55C",
              Q_BASE + 7 * 12 == 0x9F58D55C)
    rep.check("静态:状态块 0x9F58D47F = cmd 0x07 缓冲 0x9F58D475 + 10",
              CMD07_BUF10 - CMD07_BUF == 10)
    rep.static["anchors"] = {hex(a): hex(v) for a, v in anchors.items()}
    rep.static["cmd07"] = {
        "buf": hex(CMD07_BUF), "buf10": hex(CMD07_BUF10),
        "handler": hex(CMD07_FN), "record_table": hex(REC_TABLE),
        "counter": hex(CNT_ADDR), "queue_item": hex(Q_BASE + 7 * 12),
    }
    rep.static["_imm_set"] = sorted(imm_dist.keys())  # 供动态交叉核对
    return set(imm_dist.keys())


def run_reglog(pc, secs=10.0, maxlog=800):
    """单机 d300-b 在 pc 处无侵入采样 r0..r15。返回 (lines, regs列表)。"""
    with tempfile.TemporaryDirectory() as td:
        log = os.path.join(td, "b.log")
        env = os.environ.copy()
        env.update(dict(D300_DISPATCH="1", D300_EVT="1", D300_DONE="1", D300_FW_DEV="1"))
        cmd = [QEMU, "-M", "d300-b", "-bios", FWB,
               "-display", "none", "-serial", "none",
               "-d", "unimp", "-D", log,
               "-global", f"fr-cpu.reglog-on-pc={pc}",
               "-global", f"fr-cpu.reglog-max={maxlog}"]
        p = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(secs)
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
        txt = open(log, errors="replace").read()
    lines = [l for l in txt.splitlines() if "FR: REG" in l]
    pat = re.compile(r"r0=0x([0-9a-f]+).*?r4=0x([0-9a-f]+).*?r8=0x([0-9a-f]+).*?"
                     r"r9=0x([0-9a-f]+).*?r10=0x([0-9a-f]+).*?r13=0x([0-9a-f]+)")
    regs = []
    for l in lines:
        m = pat.search(l)
        if m:
            regs.append([int(x, 16) for x in m.groups()])
    return lines, regs


def dynamic_checks(imm_set):
    if not os.path.exists(QEMU):
        rep.info("dynamic", "no qemu-system-fr at %s, dynamic cases SKIP" % QEMU)
        rep.dynamic = {"skipped": True}
        return
    lines, regs = run_reglog("0x12E6F8", secs=10.0)
    cnt = collections.Counter(r[1] for r in regs)  # r4
    r4_7 = [r for r in regs if r[1] == 7]
    rep.check("动态:0x12E6F8 入口成功无侵入采样 >= 3 次", len(regs) >= 3, len(regs))
    rep.check("动态:真实入队索引 r4 出现 7", 7 in cnt, dict(cnt))
    rep.check("动态:观测 r4 值全部落在静态有效立即数装载集合",
              len(cnt) >= 4 and set(cnt).issubset(imm_set),
              {"observed": sorted(cnt), "static": sorted(imm_set)})
    rep.check("动态:r4=7 样本的 r8=0x9F58D475（cmd 0x07 状态块）",
              len(r4_7) >= 1 and any(r[2] == CMD07_BUF for r in r4_7),
              [[hex(x) for x in r] for r in r4_7])
    rep.check("动态:r4=7 样本的 r9=0x9F596DEC（记录表，锁定 S1）",
              len(r4_7) >= 1 and any(r[3] == REC_TABLE for r in r4_7),
              [[hex(x) for x in r] for r in r4_7])
    rep.check("动态:r4=7 样本的 r0=r8+0x11（S1 段 0x12060A add r8,r0）",
              len(r4_7) >= 1 and any(r[0] == r[2] + 0x11 for r in r4_7),
              [[hex(x) for x in r] for r in r4_7])

    # 交叉印证：0x12064C 为 S1 之后的下一条 call:d，其入口 r4 为前次 0x12E6F8 返回值
    _, regs2 = run_reglog("0x12064C", secs=10.0)
    rep.check("动态:0x12064C 命中且入口 r4 != 7（印证 0x120644 属前一条 call:d 延迟槽）",
              len(regs2) >= 1 and all(r[1] != 7 for r in regs2),
              [hex(r[1]) for r in regs2])
    rep.dynamic = {
        "enqueue": {"r4_hist": {hex(k): v for k, v in cnt.items()},
                    "r4_7_regs": [[hex(x) for x in r] for r in r4_7],
                    "hits": len(regs)},
        "call_d_crosscheck": {"pc": "0x12064C", "r4": [hex(r[1]) for r in regs2],
                              "hits": len(regs2)},
    }


def main():
    imm_set = static_checks()
    dynamic_checks(imm_set)
    rep.static.pop("_imm_set", None)
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 57,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R57 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
