#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r270_task7_twai12_loop_landmarks.py —— Round 270 (P1 §1)。

交接文档 §5.2「阶段 1」：零注入定位 B 侧 Task 7 循环的真实路标。
只读 ROM 解码 + 只读 reglog/stw 采样 + 10M 步内核 RAM 快照；不改 C/H、不写 RAM/flag、
不注入 IRQ/帧，不改默认路径行为。

本轮回答：
1) 自然基线（tick-every=10000，6 s）下 T7 入口 0x175192 恰 1 次、主等待点 0x175270
   （twai_flg(12,0xA2A05E1C,OR,TMO_FEVR=0xFFFFFFFF)）恰 2 次：第一次被 flag12 bit31 立即
   唤醒（0x41A60 写 0x68000970 0->0x80000000，紧接着 0x41AFE 清回 0），走 0x175284 的
   「bit23 未置」分支 0x17536A；之后绕回 0x17525A 第二次进入 0x175270，此后再无唤醒
   （6 s 内 0x41A60/0x41AFE 对 flag12 字再无写），T7 永久阻塞。
2) 0x1756xx 链（600-tick 的 0x1756D8、0x1756FE pol_flg）与启动器 0x1961E0 / starter
   0x19636A / sta_tsk(19) 0x1963AE / T19 入口 0x1963EC / sta_tsk(22) 0x242B92 /
   T22 入口 0x242DA0 在 6 s 自然基线中全部 0 命中。
3) 10M 步内核快照：T7 TCB state=0x100004（WAITING）、wfmode=2(OR)、waiptn=0xA2A05E1C、
   flag12 位字=0x00000001（bit0，不在 T7 掩码内）、flag12 哨兵头=T7 TCB；T19/T22 仍
   dormant(0x10)。

用法：QEMU=<QEMU_BUILD>/qemu-system-fr python3 qemu-fr/tools/probe_r270_task7_twai12_loop_landmarks.py
退出码：0 全 PASS；1 有 FAIL；2 环境缺失。
"""
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = Path(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(REPO, "emu"))
sys.path.insert(0, HERE)

import fr_dis  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWB = str(REPO / "data" / "B3000111.bin")
ART = REPO / "results" / "analysis" / "artifacts" / "r270_task7_twai12_loop_landmarks"
JSON_OUT = ART / "r270_task7_twai12_loop_landmarks.json"

B_BASE = 0x40000
TASK_BASE = 0x54C00
TASK_STRIDE = 0x1C

T7_ENTRY = 0x175192
T7_TCB = 0x68000244
T19_TCB = 0x68000454
T22_TCB = 0x680004D8
FLAG12_OBJ = 0x68000968
FLAG12_WORD = 0x68000970

LOOP_HEAD = 0x17525A
TWAI12 = 0x175270
AFTER_TWAI = 0x175284
BRANCH_ALT = 0x17536A
TWAI14_600 = 0x1756D8
POLBIT5 = 0x1756FE
CALL_222 = 0x175710
CALL_1E0 = 0x17571A
LAUNCHER = 0x1961E0
STARTER = 0x19636A
STA19 = 0x1963AE
T19_ENTRY = 0x1963EC
STA22 = 0x242B92
T22_ENTRY = 0x242DA0
POLBIT4 = 0x17566E
AUX222 = 0x196222
AUX236 = 0x196236
KSTORE_SET = 0x41A60
KSTORE_CLR = 0x41AFE
BOOT_PC = 0x40384
KERN_BASE = 0x68000000
KERN_LEN = 0xC00B
SNAP_STEP = 10_000_000

NATURAL_ENV = {
    "D300_DISPATCH": "1",
    "D300_EXPEED_PORTS": "1",
    "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1",
    "D300_DUAL60_STATUS": "0x8C",
}

REG_RE = re.compile(r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)第\s*(\d+)\s*次\s*steps=(\d+)")
REG_ITEM_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")
STW_RE = re.compile(
    r"FR-STW: pc=0x([0-9a-fA-F]+) addr=0x([0-9a-fA-F]+) size=(\d+) "
    r"old=0x([0-9a-fA-F]+) new=0x([0-9a-fA-F]+) steps=(\d+)"
)


class Rep:
    def __init__(self):
        self.checks = []
        self.dynamic = {}
        self.static = {}

    def check(self, name, ok, detail=None):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print("%s  %s%s" % ("PASS" if ok else "FAIL", name,
                            ("  " + str(detail)) if detail is not None else ""), flush=True)


def decode(data, addr):
    txt = fr_dis.disasm_addr(data, addr, addr + 8, B_BASE)
    line = txt[0] if txt else ""
    parts = line.split(None, 2)
    insn = " ".join(parts[2].split()) if len(parts) == 3 else ""
    return insn, line


def task_table(data):
    count, stride = struct.unpack_from(">HH", data, TASK_BASE - 4 - B_BASE)
    tasks = []
    for i in range(count + 4):
        off = TASK_BASE - B_BASE + i * stride
        if off + stride > len(data):
            break
        w = [struct.unpack_from(">I", data, off + j * 4)[0] for j in range(7)]
        if w[4] == 0 or not (B_BASE <= w[4] < B_BASE + len(data)):
            break
        tasks.append({"idx": i, "tid": i + 1, "tcb": w[0], "entry": w[4]})
    return tasks


def static_checks(rep, data):
    tasks = {t["tid"]: t for t in task_table(data)}
    s = rep.static
    s["task_table"] = {k: {"tcb": hex(v["tcb"]), "entry": hex(v["entry"])}
                       for k, v in tasks.items() if k in (7, 19, 22)}
    rep.check("S1 task table: T7 tcb=0x68000244 entry=0x175192; T19 entry=0x1963EC; T22 entry=0x242DA0",
              tasks.get(7, {}).get("tcb") == T7_TCB and tasks.get(7, {}).get("entry") == T7_ENTRY
              and tasks.get(19, {}).get("entry") == T19_ENTRY
              and tasks.get(22, {}).get("entry") == T22_ENTRY,
              s["task_table"])

    seq = [
        (LOOP_HEAD, "mov r14, r4"), (0x17525C, "add2 #-12, r4"),
        (0x17525E, "ldi:8 #0xC, r5"), (0x175260, "ldi:32 #0xA2A05E1C, r6"),
        (0x175266, "ldi:8 #0x2, r7"), (0x175268, "mov r8, r13"),
        (0x17526A, "ldi:32 #0xFFFFFF56, r12"), (TWAI12, "int #0x40"),
    ]
    got = [(pc, decode(data, pc)[0]) for pc, _ in seq]
    s["loop_head_seq"] = [{"pc": hex(pc), "insn": g} for pc, g in got]
    rep.check("S2 0x17525A..0x175270: twai_flg(12,0xA2A05E1C,OR,timeout=r13) (svc 0xFFFFFF56)",
              all(decode(data, pc)[0] == exp for pc, exp in seq), s["loop_head_seq"])

    s["after_twai"] = {
        hex(0x175284): decode(data, 0x175284)[0],
        hex(0x175286): decode(data, 0x175286)[0],
        hex(0x17528C): decode(data, 0x17528C)[0],
        hex(0x17528E): decode(data, 0x17528E)[0],
        hex(BRANCH_ALT): decode(data, BRANCH_ALT)[0],
    }
    ok3 = (decode(data, 0x175284)[0] == "ld #-12, r0"
           and decode(data, 0x175286)[0] == "ldi:32 #0x800000, r1"
           and decode(data, 0x17528C)[0] == "and r1, r0"
           and decode(data, 0x17528E)[0].startswith("beq")
           and "*218" in decode(data, 0x17528E)[0]
           and 0x175290 + 218 == BRANCH_ALT
           and decode(data, BRANCH_ALT)[0] == "ld #-12, r0")
    rep.check("S3 0x175284 test bit23; not set -> beq target 0x175290+218=0x17536A (ld #-12,r0)", ok3,
              s["after_twai"])

    seq4 = [(0x1756C6, "ldi:32 #0x80800000, r6"), (0x1756CE, "ldi:20 #0x258, r13"),
            (TWAI14_600, "int #0x40"), (0x1756DC, "ldi:32 #0x196236, r12"),
            (0x1756E2, "call:d r12")]
    s["twai14_600"] = [{"pc": hex(pc), "insn": decode(data, pc)[0]} for pc, _ in seq4]
    rep.check("S4 0x1756CE..#0x1756D8 twai_flg(12,0x80800000,timeout=0x258=600) then call 0x196236",
              all(decode(data, pc)[0] == exp for pc, exp in seq4), s["twai14_600"])

    seq5 = [(0x17570A, "ldi:32 #0x196222, r12"), (CALL_222, "call r12"),
            (0x175714, "ldi:32 #0x1961E0, r12"), (CALL_1E0, "call r12")]
    s["launcher_callsites"] = [{"pc": hex(pc), "insn": decode(data, pc)[0]} for pc, _ in seq5]
    rep.check("S5 0x17570A/0x175710 -> 0x196222; 0x175714/0x17571A -> 0x1961E0",
              all(decode(data, pc)[0] == exp for pc, exp in seq5), s["launcher_callsites"])

    seq6 = [(LAUNCHER, "ldi:32 #0x9F5A0284, r4"), (0x1961F6, "cmp #0x2, r0"),
            (0x19620A, "call r12"), (STARTER, "st r8"),
            (0x1963A6, "ldi:8 #0xE9, r12"), (0x1963A8, "ldi:8 #0x13, r4"), (STA19, "int #0x40"),
            (T19_ENTRY, "stm1 {r14,r15}"),
            (0x242B8C, "ldi:8 #0x16, r4"), (STA22, "int #0x40"), (T22_ENTRY, "st r4")]
    s["launcher_sites"] = [{"pc": hex(pc), "insn": decode(data, pc)[0]} for pc, _ in seq6]
    rep.check("S6 0x1961E0 launcher / 0x19636A starter / 0x1963AE sta_tsk(19) / 0x242B92 sta_tsk(22) decode",
              all(decode(data, pc)[0] == exp for pc, exp in seq6), s["launcher_sites"])

    s["kernel_store"] = {"set": decode(data, KSTORE_SET)[0], "clr": decode(data, KSTORE_CLR)[0]}
    rep.check("S7 kernel flag-word stores 0x41A60 (st #8,r5) and 0x41AFE (st #8,r5) decode",
              decode(data, KSTORE_SET)[0] == "st #8, r5" and decode(data, KSTORE_CLR)[0] == "st #8, r5",
              s["kernel_store"])


def parse_log(lines):
    regs, stws = [], []
    for line in lines:
        m = REG_RE.search(line)
        if m:
            regs.append({
                "pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                "regs": {int(k): int(v, 16) for k, v in REG_ITEM_RE.findall(m.group(3))},
                "nth": int(m.group(4)), "steps": int(m.group(5)),
            })
            continue
        m = STW_RE.search(line)
        if m:
            stws.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                         "size": int(m.group(3)), "old": int(m.group(4), 16),
                         "new": int(m.group(5), 16), "steps": int(m.group(6))})
    return regs, stws


def run_reglog(pcs, runtime=6.0, stw=None):
    td = tempfile.mkdtemp(prefix="r270_")
    log = os.path.join(td, "q.log")
    env = dict(os.environ)
    env.update(NATURAL_ENV)
    args = [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
            "-D", log, "-d", "unimp", "-global", "fr-cpu.tick-every=10000"]
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        args += ["-global", "%s=0x%X" % (key, pc)]
    args += ["-global", "fr-cpu.reglog-max=64"]
    if stw is not None:
        args += ["-global", "fr-cpu.stw-addr=0x%X" % stw[0],
                 "-global", "fr-cpu.stw-len=%d" % stw[1],
                 "-global", "fr-cpu.stw-max=400000"]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env=env, cwd=td)
    try:
        time.sleep(runtime)
    finally:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=8)
    lines = []
    if os.path.exists(log):
        with open(log, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    try:
        shutil.rmtree(td, ignore_errors=True)
    except OSError:
        pass
    return parse_log(lines)


def run_snapshot():
    td = tempfile.mkdtemp(prefix="r270s_")
    kern = os.path.join(td, "kern.bin")
    log = os.path.join(td, "q.log")
    env = dict(os.environ)
    env.update(NATURAL_ENV)
    args = [QEMU, "-M", "d300-b", "-bios", FWB, "-display", "none", "-serial", "none",
            "-D", log, "-d", "unimp", "-global", "fr-cpu.tick-every=10000",
            "-global", "fr-cpu.dump-at-step=%d" % SNAP_STEP,
            "-global", "fr-cpu.memdump-addr=0x%X" % KERN_BASE,
            "-global", "fr-cpu.memdump-len=0x%X" % KERN_LEN,
            "-global", "fr-cpu.memdump-file=%s" % kern]
    try:
        subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    finally:
        pass
    kb = Path(kern).read_bytes() if os.path.exists(kern) else b""
    shutil.rmtree(td, ignore_errors=True)
    return kb


def k32(kb, addr):
    o = addr - KERN_BASE
    return int.from_bytes(kb[o:o + 4], "big") if 0 <= o + 4 <= len(kb) else None


def k16(kb, addr):
    o = addr - KERN_BASE
    return int.from_bytes(kb[o:o + 2], "big") if 0 <= o + 2 <= len(kb) else None


def dynamic_checks(rep):
    if not os.path.exists(QEMU) or not os.path.exists(FWB):
        print("SKIP/ENV-MISSING qemu or firmware not found", flush=True)
        sys.exit(2)
    d = rep.dynamic

    def by_pc(regs, pc):
        return [r for r in regs if r["pc"] == pc]

    # D1: T7 entry + twai_flg twice
    regs, _ = run_reglog([BOOT_PC, T7_ENTRY, TWAI12])
    boot = by_pc(regs, BOOT_PC)
    entry = by_pc(regs, T7_ENTRY)
    twai = by_pc(regs, TWAI12)
    d["D1"] = {"boot": len(boot), "t7_entry": len(entry), "twai12": [
        {k: hex(v) if isinstance(v, int) else v for k, v in r.items() if k != "regs"}
        | {"r5": hex(r["regs"].get(5, 0)), "r6": hex(r["regs"].get(6, 0)),
           "r7": hex(r["regs"].get(7, 0)), "r13": hex(r["regs"].get(13, 0))}
        for r in twai]}
    ok1 = (len(boot) == 1 and len(entry) == 1 and len(twai) == 2
           and all(r["regs"].get(5) == 0xC and r["regs"].get(6) == 0xA2A05E1C
                   and r["regs"].get(7) == 2 and r["regs"].get(13) == 0xFFFFFFFF for r in twai)
           and twai[0]["steps"] < twai[1]["steps"])
    rep.check("D1 natural B 6s: boot=1, T7 entry=1, twai_flg@0x175270=2 (r5=12,r6=0xA2A05E1C,r7=2,r13=0xFFFFFFFF)",
              ok1, d["D1"])

    # D2: loop head twice, after-twai once, ordered
    regs, _ = run_reglog([BOOT_PC, LOOP_HEAD, AFTER_TWAI])
    head = by_pc(regs, LOOP_HEAD)
    aft = by_pc(regs, AFTER_TWAI)
    d["D2"] = {"boot": len(by_pc(regs, BOOT_PC)), "loop_head_steps": [r["steps"] for r in head],
               "after_twai_steps": [r["steps"] for r in aft]}
    ok2 = (len(by_pc(regs, BOOT_PC)) == 1 and len(head) == 2 and len(aft) == 1
           and head[0]["steps"] < aft[0]["steps"] < head[1]["steps"])
    rep.check("D2 natural B 6s: 0x17525A x2, 0x175284 x1 with steps(25A#1)<steps(284)<steps(25A#2)",
              ok2, d["D2"])

    # D3..D6: downstream landmarks never reached
    zero_sets = [
        ("D3", [0x1756D8, POLBIT5], "0x1756D8/0x1756FE"),
        ("D4", [POLBIT4, LAUNCHER], "0x17566E/0x1961E0"),
        ("D5", [STARTER, T19_ENTRY], "0x19636A/0x1963EC"),
        ("D6", [STA22, T22_ENTRY], "0x242B92/0x242DA0"),
    ]
    for key, pcs, label in zero_sets:
        regs, _ = run_reglog([BOOT_PC] + pcs)
        hits = {hex(pc): len(by_pc(regs, pc)) for pc in pcs}
        d[key] = {"boot": len(by_pc(regs, BOOT_PC)), "hits": hits}
        rep.check("D%s natural B 6s: %s hits=0 (boot control=1)" % (key[1], label),
                  len(by_pc(regs, BOOT_PC)) == 1 and all(v == 0 for v in hits.values()), d[key])

    # D7: stw watch flag12 word 0x68000970 (4 bytes) + twai hits in the same run
    regs, stw = run_reglog([BOOT_PC, TWAI12], stw=(FLAG12_WORD, 4))
    rows = [r for r in stw if r["addr"] == FLAG12_WORD]
    eff = [r for r in rows if r["old"] != r["new"]]
    twai = by_pc(regs, TWAI12)
    d["D7"] = {"stw_rows_total": len(rows),
               "stw_rows_effective": [{"pc": hex(r["pc"]), "old": hex(r["old"]), "new": hex(r["new"]),
                                       "size": r["size"], "steps": r["steps"]} for r in eff],
               "twai_steps": [r["steps"] for r in twai]}
    rows = eff
    ok7 = (len(rows) == 3 and len(twai) == 2
           and rows[0]["pc"] == KSTORE_SET and rows[0]["old"] == 0 and rows[0]["new"] == 0x80000000
           and rows[1]["pc"] == KSTORE_CLR and rows[1]["old"] == 0x80000000 and rows[1]["new"] == 0
           and rows[2]["pc"] == KSTORE_SET and rows[2]["old"] == 0 and rows[2]["new"] == 0x1
           and rows[0]["steps"] < twai[0]["steps"] < rows[1]["steps"]
           and rows[2]["steps"] < twai[1]["steps"]
           and all(r["size"] == 4 for r in rows))
    rep.check("D7 stw@0x68000970: exactly 3 effective writes 0->0x80000000 / 0x80000000->0 / 0->0x1, before twai hits",
              ok7, d["D7"])

    # D8: kernel snapshot at 10M steps
    kb = run_snapshot()
    t7_state, t7_mode, t7_ptn = k32(kb, T7_TCB + 8), k16(kb, T7_TCB + 0x0E), k32(kb, T7_TCB + 0x14)
    t19_state, t22_state = k32(kb, T19_TCB + 8), k32(kb, T22_TCB + 8)
    f12_word, f12_head = k32(kb, FLAG12_WORD), k32(kb, FLAG12_OBJ)
    d["D8"] = {"kern_len": len(kb), "t7_state": None if t7_state is None else hex(t7_state),
               "t7_wfmode": t7_mode, "t7_waiptn": None if t7_ptn is None else hex(t7_ptn),
               "t19_state": None if t19_state is None else hex(t19_state),
               "t22_state": None if t22_state is None else hex(t22_state),
               "flag12_word": None if f12_word is None else hex(f12_word),
               "flag12_head": None if f12_head is None else hex(f12_head)}
    ok8 = (len(kb) == KERN_LEN and t7_state == 0x100004 and t7_mode == 2
           and t7_ptn == 0xA2A05E1C and t19_state == 0x10 and t22_state == 0x10
           and f12_word == 0x1 and f12_head == T7_TCB)
    rep.check("D8 snapshot 10M steps: T7 WAITING waiptn=0xA2A05E1C OR; flag12 word=0x1 head=T7; T19/T22 dormant",
              ok8, d["D8"])


def main():
    data = Path(FWB).read_bytes() if os.path.exists(FWB) else b""
    if not data:
        print("SKIP/ENV-MISSING firmware not found", flush=True)
        return 2
    rep = Rep()
    static_checks(rep, data)
    dynamic_checks(rep)
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 270,
        "known_issues": "§一.1 P1 (handoff §5.2 phase 1: zero-injection Task 7 twai_flg loop landmark localization)",
        "p1_status": "OPEN",
        "scope": "read-only ROM decode + reglog/stw sampling + kernel snapshot; no C/H change; no RAM/flag/IRQ injection",
        "static": rep.static,
        "dynamic": rep.dynamic,
        "checks": rep.checks,
        "summary": {"pass": sum(1 for c in rep.checks if c["ok"]),
                    "fail": sum(1 for c in rep.checks if not c["ok"]),
                    "total": len(rep.checks)},
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY pass=%d fail=%d total=%d" % (out["summary"]["pass"], out["summary"]["fail"],
                                                out["summary"]["total"]), flush=True)
    return 0 if out["summary"]["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
