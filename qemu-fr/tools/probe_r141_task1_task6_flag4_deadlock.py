#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r141_task1_task6_flag4_deadlock.py — Round 141（P1 §1：沿 0x8133A 追查零旋钮下
A 侧 Task1/Task6 flag4 双端死锁；复核用户新增结论并校正任务表记录偏移）

用户新增分析提出：
  · A3000111.bin 任务表中 0x8133A 是 task 1（称表项 0xFE014..0xFE024、prio=4、
    attr=0x80000000、stack=0x462EC）；task 1 已运行到 0x81624 并永久阻塞在
    0x81622 wai_flg(4,0x2000,2)；
  · 唯一唤醒方 task 6（0xA6A30，称表项 0xFE0A0）也阻塞在 0xA7FC6 wai_flg(4,0x780,2)；
  · 全镜像 sys_set_flg(4,0x2000) 仅 7 处，全部位于 task 6。

本轮独立反汇编 + 真实 A/B 双机零旋钮 10 s 只读观测确认/校正：
  C1 任务表记录布局：表基 0xFE004，13 条记录、步距 0x1C（7×u32）：
     - 记录 k=1 基址 0xFE020（不是 0xFE014）：entry=0x08133A、stack=0x000462EC、
       TCB=0x00045A28、f4=0x00020004、f6=0x00000000；0xFE01C 的 0x80000000
       属于前一记录 k=0（entry=0x0004616C）的 f6，不属于 0x8133A 记录；
     - 记录 k=6 基址 0xFE0AC（不是 0xFE0A0）：entry=0x000A6A30、stack=0x000467D0、
       TCB=0x00045B04、f4=0x00070004；0xFE0A0 是记录 k=5 的 f4=0x00060004。
     实质结论 0x8133A=Task1 入口、0xA6A30=Task6 入口成立，仅偏移/字段归属需更正。
  C2 Task1 路径：0x8133A 入口 mov r4→r8，0x81360 call 0x81400；状态 0 宿主中
     0x81490 wai_flg(3,0x2000,2) 返回后 0x81492；0x81544 步 3 handler 调用；
     0x8157C wai_flg(9,0x400,2) 的下一 PC 0x8157E 在零旋钮下命中 1 次，证明该 wait
     会返回（更正 R140「停在 0x8157C」的过早结论）；随后 0x81590、0x815C6 wait 返回点
     0x815C8 均命中 1 次；0x81622 wai_flg(4,0x2000,2) 命中 1 次而 0x81624 命中 0 次
     → Task1 真正永久阻塞点是 0x81622（flag4 0x2000）。
  C3 Task6 路径：0xA6A30 入口命中 1 次；0xA7FC6 wai_flg(4,0x780,2) 命中 1 次
     （r5=4/r6=0x780/r7=2/r12=0xFFFFFFD2=-46），0xA7FC8 命中 0 次 → Task6 阻塞在
     flag4 0x780 等 bit7|bit8|bit9|bit10。
  C4 静态普查（全镜像立即数形态：r12=0xD0=-48, r4=flag_id=4, r5=pattern）：
     - sys_set_flg(4,0x2000) 恰 7 处 call PC：0xA6AFC/0xA6BBE/0xA6CAA/0xA6CDC/
       0xA7400/0xA8EB8/0xA9170（对应 ldi r5 PC = call-8，即用户列的 0xA6AF4 等）；
       全部落在 Task6 记录入口 0xA6A30 与下一任务入口 0xA9A4E 之间；
     - 任意含 0x2000 位的 flag4 立即数 set_flg 也只有这 7 处；
     - flag4 立即数写者中含 0x780 任一位的 9 处全部也位于 Task6 区段；区段外唯一
       flag4 立即数写者是 0xD9810，pattern=0x8000（与 0x780 不相交）→ 静态上 Task1 与
       Task6 的唤醒位都只能由 Task6 自己越过后置位，Task6 先卡住形成双端死锁。
       （R142 勘误：此处仅证明地址区间；7 处 0x2000 写者中 5 处数值上在 0xA7FC6 之前，
       9 处 0x780 写者中 8 处位于回调槽函数可被 ISR/共享回调独立调用，见
       probe_r142_flag4_writer_callback_semantics.py。）
  C5 动态抽样 0xA6AFC（7 处 set_flg(4,0x2000) 首站）命中 0 次，与静态/阻塞结论一致；
     所有动态用例均用零旋钮新开关（D300_A_UART3_MODE2_TX_ACK=1 +
     D300_CTR5C_SPI_GATE_NATURAL=1）、纯只读 reglog，不改 C/H、不新增环境变量、
     不伪造事件；未跑全量 gate_all.sh。
"""
import json
import os
import shutil
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for extra in (os.path.join(REPO, "emu"), HERE):
    if extra not in sys.path:
        sys.path.insert(0, extra)

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
A_BASE = 0x80000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r141_task1_task6_flag4_deadlock"
JSON_OUT = ART / "r141_task1_task6_flag4_deadlock.json"

RUNTIME_B = 10.0
ZERO_W_A = {"D300_A_UART3_MODE2_TX_ACK": "1"}
ZERO_W_B = {"D300_CTR5C_SPI_GATE_NATURAL": "1"}

TBL_BASE = 0xFE004
TBL_STRIDE = 0x1C
TBL_N = 13
TASK6_START = 0x0A6A30
TASK6_NEXT = 0x0A9A4E
SETFLG_4_2000_CALLS = [0x0A6AFC, 0x0A6BBE, 0x0A6CAA, 0x0A6CDC,
                       0x0A7400, 0x0A8EB8, 0x0A9170]
SETFLG_4_2000_LDI_R5 = [0x0A6AF4, 0x0A6BB6, 0x0A6CA2, 0x0A6CD4,
                        0x0A73F8, 0x0A8EB0, 0x0A9168]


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
        self.records.append({"name": name, "pass": ok, "detail": d[:3000]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}"
              + (f" :: {d[:300]}" if not ok else ""))

    def info(self, name, detail):
        d = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        self.records.append({"name": name, "info": d[:3000]})


# ---------------- 纯函数 ----------------

def record_base(k):
    return TBL_BASE + k * TBL_STRIDE


def parse_record(fw, k):
    off = record_base(k) - A_BASE
    f = struct.unpack_from(">7I", fw, off)
    return {"k": k, "base": record_base(k), "entry": f[0], "stack": f[1],
            "f2": f[2], "tcb": f[3], "f4": f[4], "f5": f[5], "f6": f[6]}


def task_records(fw):
    return [parse_record(fw, k) for k in range(TBL_N)]


def wake_mode2(wait_pat, set_pat):
    """OR 等待（mode=2）抽象：set_flg 的任一等待位命中即可唤醒。"""
    return bool((wait_pat & 0xFFFFFFFF) & (set_pat & 0xFFFFFFFF))


def in_task6_range(pc):
    return TASK6_START <= pc < TASK6_NEXT


def svc8(byte_val):
    v = byte_val & 0xFF
    return v - 256 if v >= 128 else v


def ldi_pre(sites, i, span=14):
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


# ---------------- 静态 ----------------

def static_checks(rep, out, sites, by_pc, fw):
    def S(pc):
        return by_pc.get(pc)

    def tgt(pc):
        s = S(pc)
        if not s:
            return None
        return p129.rel_target(s[0], s[1]["size"], s[2])

    # S0 任务表布局与偏移校正
    recs = task_records(fw)
    r1, r6 = recs[1], recs[6]
    raw_01c = struct.unpack_from(">I", fw, 0xFE01C - A_BASE)[0]
    raw_0a0 = struct.unpack_from(">I", fw, 0xFE0A0 - A_BASE)[0]
    ok_s0 = (
        len(sites) == 233072
        and record_base(0) == 0xFE004
        and record_base(1) == 0xFE020
        and record_base(6) == 0xFE0AC
        and record_base(1) != 0xFE014
        and record_base(6) != 0xFE0A0
        and r1["entry"] == 0x08133A
        and r1["stack"] == 0x000462EC
        and r1["tcb"] == 0x00045A28
        and r1["f4"] == 0x00020004
        and r1["f6"] == 0
        and raw_01c == 0x80000000
        and recs[0]["entry"] == 0x0004616C
        and recs[0]["f6"] == 0x80000000
        and r6["entry"] == 0x0A6A30
        and r6["stack"] == 0x000467D0
        and r6["tcb"] == 0x00045B04
        and r6["f4"] == 0x00070004
        and r6["f6"] == 0
        and raw_0a0 == 0x00060004
        and recs[5]["f4"] == 0x00060004
    )
    rep.check("静态 S0：任务表 13×0x1C @0xFE004；Task1 记录 0xFE020={entry=0x8133A,"
              "stack=0x462EC,TCB=0x45A28,f4=0x00020004,f6=0}（不是 0xFE014..）；"
              "0xFE01C 的 0x80000000 属前一记录 k=0(entry=0x4616C)；Task6 记录 0xFE0AC="
              "{entry=0xA6A30,stack=0x467D0,TCB=0x45B04,f4=0x00070004}（不是 0xFE0A0，"
              "该地址是 k=5 的 f4=0x00060004）",
              ok_s0, {"r1": {k: hex(v) if isinstance(v, int) else v for k, v in r1.items()},
                      "r6": {k: hex(v) if isinstance(v, int) else v for k, v in r6.items()},
                      "raw_01c": hex(raw_01c), "raw_0a0": hex(raw_0a0)})
    out["s0_task_table"] = {"record1": {k: hex(v) if isinstance(v, int) else v
                                        for k, v in r1.items()},
                            "record6": {k: hex(v) if isinstance(v, int) else v
                                        for k, v in r6.items()},
                            "raw_fe01c": hex(raw_01c), "raw_fe0a0": hex(raw_0a0)}

    # S1 Task1 分发与 0x81622 阻塞门
    ok_s1 = (
        S(0x81340) and S(0x81340)[1]["mnem"] == "mov"
        and S(0x81340)[1]["rj"] == 4 and S(0x81340)[1]["ri"] == 8
        and S(0x81360) and S(0x81360)[1]["mnem"] == "call" and tgt(0x81360) == 0x81400
        and S(0x81484) and S(0x81484)[1]["i8"] == 3 and S(0x81484)[1]["ri"] == 5
        and S(0x81486) and S(0x81486)[1]["i20"] == 0x2000 and S(0x81486)[1]["ri"] == 6
        and S(0x8148A) and S(0x8148A)[1]["i8"] == 2 and S(0x8148A)[1]["ri"] == 7
        and S(0x8148C) and S(0x8148C)[1]["i8"] == 0xD2 and svc8(0xD2) == -46
        and S(0x81490) and S(0x81490)[1]["mnem"] == "int" and S(0x81490)[1]["u8"] == 0x40
        and S(0x81544) and S(0x81544)[1]["mnem"] == "ldi:20"
        and S(0x8156E) and S(0x8156E)[1]["i8"] == 9 and S(0x8156E)[1]["ri"] == 5
        and S(0x81572) and S(0x81572)[1]["i20"] == 0x400 and S(0x81572)[1]["ri"] == 6
        and S(0x81576) and S(0x81576)[1]["i8"] == 2 and S(0x81576)[1]["ri"] == 7
        and S(0x8157C) and S(0x8157C)[1]["mnem"] == "int" and S(0x8157C)[1]["u8"] == 0x40
        and S(0x8157E) and S(0x8157E)[1]["mnem"] == "ldi:20"
        and S(0x81590) and S(0x81590)[1]["mnem"] == "mov"
        and S(0x815C6) and S(0x815C6)[1]["mnem"] == "int"
        and S(0x815C8) and S(0x815C8)[1]["mnem"] == "st"
        and S(0x825D6) and S(0x825D6)[1]["mnem"] == "ld"
        and S(0x81616) and S(0x81616)[1]["i8"] == 4 and S(0x81616)[1]["ri"] == 5
        and S(0x81618) and S(0x81618)[1]["i20"] == 0x2000 and S(0x81618)[1]["ri"] == 6
        and S(0x8161C) and S(0x8161C)[1]["i8"] == 2 and S(0x8161C)[1]["ri"] == 7
        and S(0x8161E) and S(0x8161E)[1]["i8"] == 0xD2 and S(0x8161E)[1]["ri"] == 12
        and S(0x81622) and S(0x81622)[1]["mnem"] == "int" and S(0x81622)[1]["u8"] == 0x40
        and S(0x81624) and S(0x81624)[1]["mnem"] == "st"
    )
    rep.check("静态 S1：0x8133A mov r4→r8 并于 0x81360 call 0x81400；0x81484/86/8A/8C→"
              "0x81490 int(wai_flg(3,0x2000,2))；0x81544 步3 handler；0x8156E/72/76→0x8157C "
              "wai_flg(9,0x400,2) 后下一 PC 0x8157E；0x81590/0x815C8/0x825D6 均为有效返回/回调点；"
              "0x81616/18/1C/1E→0x81622 int(wai_flg(4,0x2000,2))，下一 PC 0x81624 st",
              ok_s1, {"tgt_81360": hex(tgt(0x81360)) if tgt(0x81360) else None})
    out["s1_task1"] = {"call_81360": hex(tgt(0x81360)) if tgt(0x81360) else None,
                       "wait_81622": {"flgid": 4, "waiptn": "0x2000", "mode": 2}}

    # S2 Task6 0xA7FC6 阻塞门
    ok_s2 = (
        S(0xA6A30) and S(0xA6A30)[1]["mnem"] == "stm1"
        and S(0xA7FB8) and S(0xA7FB8)[1]["i20"] == 0x780 and S(0xA7FB8)[1]["ri"] == 6
        and S(0xA7FBC) and S(0xA7FBC)[1]["i8"] == 0xD2
        and S(0xA7FC0) and S(0xA7FC0)[1]["i8"] == 4 and S(0xA7FC0)[1]["ri"] == 5
        and S(0xA7FC2) and S(0xA7FC2)[1]["i8"] == 2 and S(0xA7FC2)[1]["ri"] == 7
        and S(0xA7FC4) and S(0xA7FC4)[1]["mnem"] == "extsb"
        and S(0xA7FC6) and S(0xA7FC6)[1]["mnem"] == "int" and S(0xA7FC6)[1]["u8"] == 0x40
        and S(0xA7FC8) and S(0xA7FC8)[1]["mnem"] == "st"
    )
    rep.check("静态 S2：Task6 入口 0xA6A30；0xA7FB8 ldi #0x780,r6、0xA7FC0 ldi #4,r5、"
              "0xA7FC2 ldi #2,r7、0xA7FBC ldi #0xD2,r12 → 0xA7FC6 int(wai_flg(4,0x780,2))，"
              "下一 PC 0xA7FC8 st", ok_s2, {})
    out["s2_task6"] = {"entry": "0xA6A30", "wait_a7fc6": {"flgid": 4,
                                                           "waiptn": "0x780", "mode": 2}}

    # S3 全镜像 flag4 立即数 set_flg 普查
    flag4_writers = []
    for i, (pc, mn, v, sz) in enumerate(sites):
        if mn == "int" and v.get("u8") == 0x40:
            pre = ldi_pre(sites, i)
            if pre.get(12) is not None and svc8(pre[12]) == -48 and pre.get(4) == 4:
                flag4_writers.append((pc, pre.get(5, 0)))
    calls_2000 = [pc for pc, pat in flag4_writers if pat == 0x2000]
    any_2000 = [pc for pc, pat in flag4_writers if pat & 0x2000]
    ldi_2000 = []
    for pc in calls_2000:
        # ldi:20 #0x2000,r5 位于 int 前 8 字节（2+4+2 指令序列）
        p5 = pc - 8
        s5 = S(p5)
        if s5 and s5[1]["mnem"] == "ldi:20" and s5[1]["i20"] == 0x2000 \
                and s5[1]["ri"] == 5:
            ldi_2000.append(p5)
    writes_780 = [(pc, pat) for pc, pat in flag4_writers if pat & 0x780]
    outside_780 = [(pc, pat) for pc, pat in writes_780 if not in_task6_range(pc)]
    outside_any = [(pc, pat) for pc, pat in flag4_writers if not in_task6_range(pc)]
    ok_s3 = (
        calls_2000 == SETFLG_4_2000_CALLS
        and any_2000 == SETFLG_4_2000_CALLS
        and ldi_2000 == SETFLG_4_2000_LDI_R5
        and all(in_task6_range(pc) for pc in calls_2000)
        and len(writes_780) == 9
        and not outside_780
        and outside_any == [(0x0D9810, 0x8000)]
    )
    rep.check("静态 S3：全镜像立即数 sys_set_flg(flag=4,pattern) 中 pattern=0x2000 恰 7 处 "
              "[0xA6AFC,0xA6BBE,0xA6CAA,0xA6CDC,0xA7400,0xA8EB8,0xA9170]（ldi r5=call-8 "
              "即 0xA6AF4 等，与用户 7 处一一对应），全部位于 Task6 区段 [0xA6A30,0xA9A4E)；"
              "任何含 0x2000 位的 flag4 立即数写者也仅这 7 处；含 0x780 任一位的 9 处"
              "全部在 Task6 区段；区段外唯一 flag4 立即数写者 0xD9810 pattern=0x8000 与 "
              "0x780 不相交 → 静态地址区间事实（R142 勘误：地址区间不等于 Task6 顺序执行；"
              "8/9 写者在 ISR/共享回调槽函数内，不能据此推出由 Task6 自身置位锁死）",
              ok_s3, {"calls_2000": [hex(x) for x in calls_2000],
                      "ldi_2000": [hex(x) for x in ldi_2000],
                      "writes_780": [[hex(p), hex(q)] for p, q in writes_780],
                      "outside_any": [[hex(p), hex(q)] for p, q in outside_any]})
    out["s3_flag4_writers"] = {
        "calls_4_2000": [hex(x) for x in calls_2000],
        "ldi_r5_4_2000": [hex(x) for x in ldi_2000],
        "any_4_with_bit_2000": [hex(x) for x in any_2000],
        "writes_4_780_or": [[hex(p), hex(q)] for p, q in writes_780],
        "outside_task6": [[hex(p), hex(q)] for p, q in outside_any],
        "n_flag4_writers_total": len(flag4_writers),
    }

    # S4 纯函数 / 语义核验（含反例，非恒真）
    r_a = wake_mode2(0x2000, 0x2000)
    r_b = wake_mode2(0x2000, 0x200)
    r_c = wake_mode2(0x780, 0x80)
    r_d = wake_mode2(0x780, 0x1000)
    r_e = wake_mode2(0x780, 0x2000)
    r_f = wake_mode2(0, 0xFFFF)
    ok_s4 = (
        r_a and not r_b and r_c and not r_d and not r_e and not r_f
        and record_base(1) == 0xFE020 and record_base(6) == 0xFE0AC
        and not any(record_base(k) == 0xFE014 for k in range(TBL_N))
        and not any(record_base(k) == 0xFE0A0 for k in range(TBL_N))
        and in_task6_range(0xA6AFC) and in_task6_range(0xA7FC6)
        and not in_task6_range(0xA9A4E) and not in_task6_range(0xD9810)
        and svc8(0xD0) == -48 and svc8(0xD2) == -46 and svc8(0xD0) != 0xD0
    )
    rep.check("纯函数 S4：wake_mode2 OR 语义真值（0x2000 需 0x2000 位；0x780 可被 0x80 唤醒，"
              "但 0x8000/0x2000 不行），反例证明非恒真；record_base(1)=0xFE020、"
              "record_base(6)=0xFE0AC 均不命中 0xFE014/0xFE0A0；Task6 区间判定正确；"
              "svc8(0xD0)=-48/svc8(0xD2)=-46 非恒真",
              ok_s4, {"wake": [r_a, r_b, r_c, r_d, r_e, r_f]})
    out["s4_pure"] = {"wake_cases": {"2000x2000": r_a, "2000x200": r_b,
                                      "780x80": r_c, "780x1000": r_d,
                                      "780x2000": r_e, "0xffff": r_f},
                      "bases": {"k1": hex(record_base(1)), "k6": hex(record_base(6))}}


# ---------------- 动态 ----------------

def _run(label, pc, runtime_b=RUNTIME_B):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime_b, reg_pc=pc,
                        watch_a=ZERO_W_A, watch_b=ZERO_W_B)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    regs = []
    for line in at.splitlines():
        m = p124.REG_RE.search(line)
        if m:
            regs.append({"pc": int(m.group(1), 16),
                         "regs": {int(k): int(v, 16)
                                  for k, v in p124.REG_KV.findall(m.group(3))},
                         "steps": int(m.group(5))})
    return {"phase": r.get("phase"), "error": r.get("error"),
            "b_count": int(r.get("b_count", 0)),
            "xfers": len(r.get("spi_xfers", [])),
            "cmd02": len(r.get("cmd02_windows", [])),
            "a_regs": regs, "a_log_lines": len(at.splitlines())}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    def run_and_check(name, pc, expect_hit=1, assert_fn=None):
        d = _run(f"r141_{pc:06x}", pc)
        ok = (d["error"] is None and d["phase"] == "spi"
              and d["b_count"] >= 100 and d["xfers"] >= 100
              and len(d["a_regs"]) == expect_hit)
        detail = {"metrics": [d["b_count"], d["xfers"], d["cmd02"]],
                  "n": len(d["a_regs"])}
        if assert_fn is not None:
            extra, ed = assert_fn(d)
            ok = ok and extra
            detail.update(ed)
        rep.check(name, ok, detail)
        rec = {"pc": pc, "metrics": [d["b_count"], d["xfers"], d["cmd02"]],
               "n": len(d["a_regs"]), "first_regs":
               {str(k): hex(v) for k, v in d["a_regs"][0]["regs"].items()}
               if d["a_regs"] else None,
               "first_steps": d["a_regs"][0]["steps"] if d["a_regs"] else None}
        out[pc] = rec
        return d

    # Task1 已通过路径的只读核验
    run_and_check("动态 D1：A reglog 0x81492（0x81490 wai_flg(3,0x2000,2) 返回点）命中 1 次，"
                  "r5=3/r6=0x2000/r7=2 → Task1 通过首个 flag3 wait；零旋钮 10 s",
                  0x081492, 1,
                  lambda d: (bool(d["a_regs"])
                             and d["a_regs"][0]["regs"].get(5) == 3
                             and d["a_regs"][0]["regs"].get(6) == 0x2000
                             and d["a_regs"][0]["regs"].get(7) == 2,
                             {"r5": hex(d["a_regs"][0]["regs"].get(5, 0))}
                             if d["a_regs"] else {}))
    run_and_check("动态 D2：A reglog 0x81544（步 3 handler 首调）命中 1 次 → Task1 已运行至 0x81544",
                  0x081544, 1)
    run_and_check("动态 D3：A reglog 0x81590 命中 1 次 → Task1 越过 0x8157C wait 后的 0x8158E 返回点",
                  0x081590, 1)
    run_and_check("动态 D4：A reglog 0x815C8（0x815C6 wai_flg(9,0xE000,2) 返回点）命中 1 次",
                  0x0815C8, 1)
    run_and_check("动态 D5：A reglog 0x825D6 命中 1 次 → 与用户 a.log 的已通过点一致",
                  0x0825D6, 1)
    run_and_check("动态 D6：A reglog 0x8157E（0x8157C wai_flg(9,0x400,2) 下一 PC）命中 1 次 "
                  "→ 纠正 R140「停在该点」：该 wait 已返回", 0x08157E, 1)
    run_and_check("动态 D7：A reglog 0x81622 命中 1 次，r5=4/r6=0x2000/r7=2/r12=0xFFFFFFD2(-46) "
                  "→ Task1 阻塞在 wai_flg(4,0x2000,2)", 0x081622, 1,
                  lambda d: (bool(d["a_regs"])
                             and d["a_regs"][0]["regs"].get(5) == 4
                             and d["a_regs"][0]["regs"].get(6) == 0x2000
                             and d["a_regs"][0]["regs"].get(7) == 2
                             and d["a_regs"][0]["regs"].get(12) == 0xFFFFFFD2,
                             {"r5": hex(d["a_regs"][0]["regs"].get(5, 0)),
                              "r6": hex(d["a_regs"][0]["regs"].get(6, 0))}
                             if d["a_regs"] else {}))
    run_and_check("动态 D8：A reglog 0x81624（0x81622 下一 PC）命中 0 次 → 0x81622 为 Task1 "
                  "永久阻塞点（紧邻 0x81622 已命中作阳性对照）", 0x081624, 0)

    # Task6 自身阻塞
    run_and_check("动态 D9：A reglog 0xA6A30（Task6 记录入口）命中 1 次 → Task6 已启动",
                  0x0A6A30, 1)
    run_and_check("动态 D10：A reglog 0xA7FC6 命中 1 次，r5=4/r6=0x780/r7=2/r12=-46 "
                  "→ Task6 阻塞在 wai_flg(4,0x780,2)", 0x0A7FC6, 1,
                  lambda d: (bool(d["a_regs"])
                             and d["a_regs"][0]["regs"].get(5) == 4
                             and d["a_regs"][0]["regs"].get(6) == 0x780
                             and d["a_regs"][0]["regs"].get(7) == 2
                             and d["a_regs"][0]["regs"].get(12) == 0xFFFFFFD2,
                             {"r5": hex(d["a_regs"][0]["regs"].get(5, 0)),
                              "r6": hex(d["a_regs"][0]["regs"].get(6, 0))}
                             if d["a_regs"] else {}))
    run_and_check("动态 D11：A reglog 0xA7FC8（0xA7FC6 下一 PC）命中 0 次 → 0xA7FC6 为 Task6 "
                  "永久阻塞点", 0x0A7FC8, 0)
    run_and_check("动态 D12：A reglog 0xA6AFC（7 处 set_flg(4,0x2000) 首站 int）命中 0 次 "
                  "→ Task6 未越阻塞点，未投递任何 flag4 0x2000 唤醒", 0x0A6AFC, 0)

    ok_sum = (
        all(out[pc]["n"] == 1 for pc in
            (0x081492, 0x081544, 0x081590, 0x0815C8, 0x0825D6,
             0x08157E, 0x081622, 0x0A6A30, 0x0A7FC6))
        and all(out[pc]["n"] == 0 for pc in
                (0x081624, 0x0A7FC8, 0x0A6AFC))
        and out[0x08157E]["n"] == 1 and out[0x081622]["n"] == 1
        and out[0x081624]["n"] == 0
        and out[0x0A7FC6]["n"] == 1 and out[0x0A7FC8]["n"] == 0
        and out[0x0A6AFC]["n"] == 0
    )
    hit_map = {hex(pc): out[pc]["n"] for pc in out if isinstance(pc, int)}
    rep.check("汇总：零旋钮 10 s 下 Task1 通过 0x81492/0x81544/0x81590/0x815C8/0x825D6/"
              "0x8157E 各 1 次，停在 0x81622（0x81624 0 次）；Task6 入口 0xA6A30 1 次，"
              "停在 0xA7FC6（0xA7FC8 0 次）；7 处 set_flg(4,0x2000) 首站 0xA6AFC 0 次 → "
              "Task1/Task6 分别阻塞于 0x81622/0xA7FC6（R142 勘误：非 Task6 顺序自锁；"
              "正/负对照非恒真）", ok_sum,
              {"hits": hit_map})
    out["summary"] = {"hits": hit_map}


def main():
    rep = Reporter()
    out = {}
    print("== 静态/纯函数核验 ==")
    fw = Path(FWA).read_bytes()
    sites = p129.load_sites(fw, A_BASE)
    fixed = {}
    for pc, mn, vals, sz in sites:
        info2 = dict(vals)
        info2["mnem"] = mn
        info2["size"] = sz
        fixed[pc] = (pc, info2, vals, sz)
    static_checks(rep, out, sites, fixed, fw)
    print("== 动态核验（真实 A/B 双机零旋钮 10 s ×12，只读 reglog）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 141,
        "source": "user continuation on 0x8133A task1/task6 flag4 deadlock + KNOWN_ISSUES.md "
                  "§1 P1; read-only reglog; no C/H change",
        "summary": "Task table records corrected: actual 13x0x1C table @0xFE004; k=1 record "
                   "0xFE020 entry=0x8133A stack=0x462EC TCB=0x45A28; 0x80000000 @0xFE01C "
                   "belongs to record k=0; k=6 record 0xFE0AC entry=0xA6A30 (0xFE0A0 is "
                   "k=5 f4). Zero-knob 10s: Task1 passes 0x81492/0x81544/0x81590/0x815C8/"
                   "0x825D6/0x8157E, blocks permanently at 0x81622 wai_flg(4,0x2000,2) "
                   "(0x81624 0 hits; corrects R140 0x8157C premature claim). Task6 runs "
                   "0xA6A30 once and blocks at 0xA7FC6 wai_flg(4,0x780,2) (0xA7FC8 0 hits). "
                   "All 7 immediate set_flg(4,0x2000) calls (0xA6AFC,0xA6BBE,0xA6CAA,"
                   "0xA6CDC,0xA7400,0xA8EB8,0xA9170) lie in Task6 segment, and all 9 flag4 "
                   "immediate writers touching 0x780 also lie there; outside writer 0xD9810 "
                   "only sets 0x8000; 0xA6AFC 0 hits in 10s. R142 erratum: segment membership "
                   "does not prove Task6 sequential self-lock (5 pre-wait 0x2000 sites; 8/9 "
                   "0x780 writers in callback-slot functions).",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "data": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())