#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 325（P1 §一.2，承接 R322–R324）：`u16[0x9F5B4A98]` 写者闭包与
唯一非零输入 `u16[0x9F59EECA]` 的静态/动态取证（只读）。

核心结论（B3000112.bin，B_BASE=0x40000，大端，文件偏移 = VA - 0x40000）：
  1. `u16[0x9F5B4A98]` 全镜像仅 2 处直接 `ldi:32` 引用：
       * 0x16446A（函数 0x164468）；
       * 0x16C2A0（函数 0x16C28E，清零）。
     函数 0x164468 唯一调用点为 0x16436E（位于 0x1641C4 状态机循环）。
     其语义：若 `u8[0x9F59EE68+0xCC]` 非 0 直接返回；否则读
     `u16[0x9F59EE68+0x62]=u16[0x9F59EECA]`：
       * 值 != 0x1002：执行 0x1644E0 `sth r9,r4`，把该值原样复制到
         `u16[0x9F5B4A98]` 后返回（这是唯一非零写入路径）；
       * 值 == 0x1002：读 `u16[0x9F5B4A98]`，若 ==0x90F0 调 0x199426 并
         令 r0=2，否则走 int #0x40 后令 r0=1；随后 0x1644CA 写
         `D00+0x36B=0x9F5A106B` 为 2/1，0x1644D8 写
         `u8[0x9F59EE68+0xCC]=1`，0x1644DE 清零 `u16[0x9F5B4A98]`。
     函数 0x16C28E 清 `[0x9F59EE68+0x9C]=0`、`[+0xBA]=0`、
     `u16[0x9F5B4A98]=0` 后调 0x199478；6 个调用点均在 0x1641B0 状态机
     分支或 0x1709xx 流程（0x164210/0x164226/0x1643FE/0x16441A/
     0x1647DA/0x17094C）。
  2. `u16[0x9F59EECA]` 全镜像 4 处直接 `ldi:32` 引用全部为读：
     0x16F560/0x16F8D2/0x16FA80（后接 `lduh r12,r0`）与 0x1792B0
     （后接 `lduh r12,r5`）。以 0x9F59EE68 为基址访问 +0x62 的 9 处
     已识别点（0x164288/0x1642B8/0x164486/0x16BDB2/0x16BDC4/
     0x16BE44/0x16BEA8/0x16BF0C/0x17D076）全部是 `lduh r8,...` 读，
     未发现写入 `+0x62` 的 store。因此当前静态证据下 `u16[0x9F5B4A98]`
     的非零值只能来自 `u16[0x9F59EECA]`，而后者未发现静态写者。
  3. 常量 0x90F0 在全镜像仅 3 处 `ldi:20`：0x1644A2（本轮比较）、
     0x17D0A0/0x17D0C8（表 0x1CADB0 查表结果比较）；0x1CADB0 表项
     `0x90F0 → 0x17C9C0`。常量 0x1002 仅 5 处：0x4013E（boot 写
     0x5000000A）、0x16428C/0x16448A/0x16BDD0/0x1E6E72（比较或算术），
     无直接写入上述两个 u16 的立即数路径。
  4. 自然 B 6 s × 4 路（既有自然组合，只读 reglog+watch，无 C/H/新增
     env/注入）：正控 0x198038/0x170A52>=1；handler 0x164468、分支写者
     0x1644CA/0x1644E0、清除函数 0x16C28E 及调用点 0x16436E/0x1643FE/
     0x1647DA、比较点 0x1644A2 全 0；watch 仅见开机 0x40384/0x403E4
     对 0x9F59EF34/0x9F59EECA/0x9F5B4A98 的同值清零，D00+0x36B 全 0，
     无 0x90F0/0x1002/2 写入。P1 §一.2 仍 `[OPEN]`，不宣称自然启动
     Task 22 或 A↔B 打通。

运行：
    python3 -u qemu-fr/tools/probe_r325_u16_4a98_producer_closure.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402

FW = REPO / "data" / "B3000112.bin"
BASE = 0x40000
QEMU = os.environ.get("D300_QEMU",
                      str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
ART = (REPO / "results" / "analysis" / "artifacts" /
       "r325_u16_4a98_producer_closure")
OUT = ART / "r325_u16_4a98_producer_closure.json"
RUNTIME = 6.0
NATURAL_ENV = {
    "D300_DISPATCH": "1", "D300_EXPEED_PORTS": "1", "D300_SER50_IRQ": "1",
    "D300_DUAL60_DEV": "1", "D300_DUAL60_STATUS": "0x8C",
}
TARGET = 0x9F5B4A98
BASE_EE68 = 0x9F59EE68
SRC = 0x9F59EECA          # BASE_EE68 + 0x62
FLAG_CC = 0x9F59EF34      # BASE_EE68 + 0xCC
D00 = 0x9F5A0D00
D36B = D00 + 0x36B        # 0x9F5A106B
FUNC_4A98 = 0x164468
FUNC_CLEAR = 0x16C28E
CMP_SITE = 0x1644A2
WATCH_ADDRS = ((SRC, 2), (TARGET, 2), (FLAG_CC, 1), (D36B, 1))

REG_RE = re.compile(
    r"FR: REG pc=0x([0-9a-fA-F]+) ps=0x([0-9a-fA-F]+)(.*?)第\s*(\d+)\s*次\s*steps=(\d+)")
REG_ITEM_RE = re.compile(r"r(\d+)=0x([0-9a-fA-F]+)")
WATCH_RE = re.compile(
    r"^W step=(\d+) addr=0x([0-9a-fA-F]+) size=(\d+) old=([0-9a-fA-F]+) "
    r"new=([0-9a-fA-F]+)(?: \(同值\))? pc=0x([0-9a-fA-F]+)")


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:8000]})
        print("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                            (" :: " + str(detail)[:500]) if not ok else ""),
              flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:4000]})


def _lines(lo, hi):
    fr_dis.ANNOTATE = True
    return [" ".join(x.lower().split())
            for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, sub):
    pre = "%08x" % pc
    sub = " ".join(sub.lower().split())
    return any(x.startswith(pre) and sub in x for x in lines)


def _raw_hits_ldi32(fw, target):
    pat = target.to_bytes(4, "big")
    out, i = [], 0
    while True:
        j = fw.find(pat, i)
        if j < 0:
            break
        if j >= 2 and fw[j - 2] == 0x9F and (fw[j - 1] & 0xF0) == 0x80:
            out.append(BASE + j - 2)
        i = j + 1
    return out


def _raw_count(fw, target):
    pat = target.to_bytes(4, "big")
    n, i = 0, 0
    while True:
        j = fw.find(pat, i)
        if j < 0:
            break
        n += 1
        i = j + 1
    return n


def _raw_hits_ldi20(fw, value):
    """ldi:20 编码 9b <reg> <imm_hi> <imm_lo>，返回指令地址列表。"""
    pat = value.to_bytes(2, "big")
    out, i = [], 0
    while True:
        j = fw.find(pat, i)
        if j < 0:
            break
        if j >= 2 and fw[j - 2] == 0x9B:
            out.append(BASE + j - 2)
        i = j + 1
    return out


def step_4a98(cc, mode_u16, buf_u16):
    """0x164468 的纯函数语义模型（cc=[BASE_EE68+0xCC] 初值，
    mode_u16=u16[SRC]，buf_u16=u16[TARGET] 初值）。"""
    if cc != 0:
        return {"buf": buf_u16, "d36b": None, "cc": cc, "call_199426": False}
    if mode_u16 != 0x1002:
        return {"buf": mode_u16, "d36b": None, "cc": 0, "call_199426": False}
    hit = (buf_u16 == 0x90F0)
    return {"buf": 0, "d36b": 2 if hit else 1, "cc": 1,
            "call_199426": hit}


def static_checks(rep, out):
    print("== 静态：B3000112.bin 指令锚点/引用普查 ==", flush=True)
    fw = FW.read_bytes()
    refs_t = _raw_hits_ldi32(fw, TARGET)
    raw_t = _raw_count(fw, TARGET)
    f164 = _lines(0x164360, 0x1644E4)
    s1 = (
        raw_t == 2
        and refs_t == [0x16446A, 0x16C2A0]
        and _has(f164, 0x16436E, "call op5=0, *248 ; -> 0x164468")
        and _has(f164, 0x16436E, "-> 0x164468")
    )
    rep.check("静态 S1：u16[0x9F5B4A98] 原始 4 字节出现仅 2 处且均为 ldi32："
              "0x16446A（0x164468）与 0x16C2A0（0x16C28E 清零）；"
              "0x164468 由 0x16436E 相对 call 调用",
              s1, {"raw": raw_t, "refs": [hex(x) for x in refs_t]})

    refs_s = _raw_hits_ldi32(fw, SRC)
    reads_s = [
        (0x16F560, 0x16F56A, "lduh r12, r0"),
        (0x16F8D2, 0x16F8DC, "lduh r12, r0"),
        (0x16FA80, 0x16FA8A, "lduh r12, r0"),
        (0x1792B0, 0x1792BA, "lduh r12, r5"),
    ]
    s2 = refs_s == [x[0] for x in reads_s]
    for ldi, ldu, ins in reads_s:
        ls = _lines(ldi - 2, ldu + 4)
        s2 = s2 and _has(ls, ldi, "ldi:32 #0x9f59eeca, r12")
        s2 = s2 and _has(ls, ldu, ins)
    rep.check("静态 S2：u16[0x9F59EECA] 原始 4 处直接 ldi32 全为读"
              "（0x16F560/0x16F8D2/0x16FA80 后接 lduh r12,r0；"
              "0x1792B0 后接 lduh r12,r5）",
              s2, {"refs": [hex(x) for x in refs_s]})

    anchors_4a98 = [
        (0x16446A, "ldi:32 #0x9f5b4a98, r9"),
        (0x164470, "ldi:32 #0x9f59ee68, r8"),
        (0x164478, "ldi:8 #0xcc, r13"),
        (0x16447A, "ld r8, r0"),
        (0x164484, "bne cc=3, *92 ; -> 0x1644e2"),
        (0x164486, "ldi:8 #0x62, r13"),
        (0x164488, "lduh r8, r4"),
        (0x16448A, "ldi:20 #0x1002, r0"),
        (0x164490, "bne cc=3, *78 ; -> 0x1644e0"),
        (0x1644A0, "lduh r9, r0"),
        (0x1644A2, "ldi:20 #0x90f0, r1"),
        (0x1644A6, "cmp r1, r0"),
        (0x1644A8, "bne cc=3, *12 ; -> 0x1644b6"),
        (0x1644AA, "ldi:32 #0x199426, r12"),
        (0x1644B4, "ldi:8 #0x2, r0"),
        (0x1644C4, "ldi:8 #0x1, r0"),
        (0x1644CA, "stb r10, r0"),
        (0x1644D8, "st r8, r0"),
        (0x1644DC, "bra:d cc=0, *4 ; -> 0x1644e2"),
        (0x1644DE, "sth r9, r0"),
        (0x1644E0, "sth r9, r4"),
    ]
    s3 = all(_has(f164, pc, ins) for pc, ins in anchors_4a98)
    rep.check("静态 S3：0x164468 指令锚点完整：CC 门→源 u16!=0x1002 走 "
              "0x1644E0 原值拷贝；==0x1002 比较 0x90F0→D00+0x36B=2/1、"
              "置 CC=1、0x1644DE 清零",
              s3, {"missing": [[hex(pc), ins] for pc, ins in anchors_4a98
                               if not _has(f164, pc, ins)]})

    fclear = _lines(0x16C28E, 0x16C2B4)
    anchors_clear = [
        (0x16C28E, "ldi:32 #0x9f59ee68, r4"),
        (0x16C298, "ldi:8 #0x9c, r13"),
        (0x16C29A, "st r4, r0"),
        (0x16C29C, "ldi:8 #0xba, r13"),
        (0x16C29E, "stb r4, r0"),
        (0x16C2A0, "ldi:32 #0x9f5b4a98, r12"),
        (0x16C2A6, "sth r12, r0"),
        (0x16C2A8, "ldi:32 #0x199478, r12"),
        (0x16C2AE, "call r12"),
        (0x16C2B2, "ret"),
    ]
    refs_clear = _raw_hits_ldi32(fw, FUNC_CLEAR)
    s4 = (
        all(_has(fclear, pc, ins) for pc, ins in anchors_clear)
        and refs_clear == [0x164210, 0x164226, 0x1643FE, 0x16441A,
                           0x1647DA, 0x17094C]
    )
    rep.check("静态 S4：0x16C28E 清 [+0x9C]=0、[+0xBA]=0、u16[0x9F5B4A98]=0 "
              "后调 0x199478；6 个直接调用点与预期一致",
              s4, {"callers": [hex(x) for x in refs_clear]})

    pure_cases = [
        ((0, 0x1002, 0x90F0),
         {"buf": 0, "d36b": 2, "cc": 1, "call_199426": True}),
        ((0, 0x1002, 0x0000),
         {"buf": 0, "d36b": 1, "cc": 1, "call_199426": False}),
        ((0, 0x1002, 0x1001),
         {"buf": 0, "d36b": 1, "cc": 1, "call_199426": False}),
        ((0, 0x1234, 0x90F0),
         {"buf": 0x1234, "d36b": None, "cc": 0, "call_199426": False}),
        ((0, 0x0000, 0x90F0),
         {"buf": 0, "d36b": None, "cc": 0, "call_199426": False}),
        ((1, 0x1002, 0x90F0),
         {"buf": 0x90F0, "d36b": None, "cc": 1, "call_199426": False}),
    ]
    pure_ok = all(step_4a98(*inp) == want for inp, want in pure_cases)
    rep.check("静态 S5：0x164468 纯函数语义模型 6 例覆盖全分支（CC 门、"
              "原值拷贝、0x1002+0x90F0→2、0x1002+非0x90F0→1、0 值拷贝、"
              "CC 非 0 早退）",
              pure_ok, {"cases": [{"in": inp, "got": step_4a98(*inp),
                                  "want": want}
                                 for inp, want in pure_cases]})

    hits90 = _raw_hits_ldi20(fw, 0x90F0)
    hits1002 = _raw_hits_ldi20(fw, 0x1002)
    tbl_ok = (fw[0x1CADF0 - BASE:0x1CADF8 - BASE] ==
              bytes.fromhex("90f000000017c9c0"))
    fcmp = []
    for pc in (0x1644A2, 0x17D0A0, 0x17D0C8):
        fcmp.extend(_lines(pc - 4, pc + 8))
    s6 = (
        hits90 == [0x1644A2, 0x17D0A0, 0x17D0C8]
        and _has(fcmp, 0x1644A2, "ldi:20 #0x90f0, r1")
        and _has(fcmp, 0x17D0A0, "ldi:20 #0x90f0, r1")
        and _has(fcmp, 0x17D0C8, "ldi:20 #0x90f0, r1")
        and hits1002 == [0x4013E, 0x16428C, 0x16448A, 0x16BDD0, 0x1E6E72]
        and tbl_ok
    )
    rep.check("静态 S6：imm20 #0x90F0 全镜像 3 处均比较上下文"
              "（0x1644A2/0x17D0A0/0x17D0C8），表 0x1CADF0 项 "
              "0x90F0→0x17C9C0；imm20 #0x1002 5 处均无直接写两 u16",
              s6, {"hits90": [hex(x) for x in hits90],
                   "hits1002": [hex(x) for x in hits1002],
                   "tbl_ok": tbl_ok})

    plus62 = [0x164288, 0x1642B8, 0x164486, 0x16BDB2, 0x16BDC4,
              0x16BE44, 0x16BEA8, 0x16BF0C, 0x17D076]
    p62 = []
    ok62 = True
    for pc in plus62:
        ls = _lines(pc, pc + 6)
        good = (_has(ls, pc, "ldi:8 #0x62, r13")
                and any(x.startswith("%08x" % (pc + 2)) and "lduh r8" in x
                        for x in ls))
        ok62 = ok62 and good
        p62.append({"pc": hex(pc), "read": good})
    rep.check("静态 S7：以 0x9F59EE68 为基址访问 +0x62 的 9 个已识别点"
              "全为 lduh 读，未发现 store 写者",
              ok62, {"sites": p62})

    mut1 = bytearray(fw)
    off1 = 0x16446A - BASE + 2
    mut1[off1:off1 + 4] = (0x9F5B4A9C).to_bytes(4, "big")
    mut2 = bytearray(fw)
    off2 = 0x1644A2 - BASE + 2
    mut2[off2:off2 + 2] = (0x90F1).to_bytes(2, "big")
    cf_ok = (_raw_hits_ldi32(fw, TARGET) == [0x16446A, 0x16C2A0]
             and _raw_hits_ldi32(mut1, TARGET) == [0x16C2A0]
             and _raw_hits_ldi20(fw, 0x90F0) == [0x1644A2, 0x17D0A0, 0x17D0C8]
             and _raw_hits_ldi20(mut2, 0x90F0) == [0x17D0A0, 0x17D0C8]
             and step_4a98(0, 0x1002, 0x90F0)["d36b"] == 2
             and step_4a98(0, 0x1002, 0x90F1)["d36b"] == 1)
    rep.check("静态 S8（反事实）：篡改 0x16446A 立即数后目标命中降为 1 处；"
              "篡改 0x1644A2 立即数后 0x90F0 命中降为 2 处；纯函数 0x90F0→2 "
              "与 0x90F1→1 对照，证明断言非恒真",
              cf_ok, {"mut_refs": [hex(x) for x in _raw_hits_ldi32(mut1, TARGET)],
                      "mut90": [hex(x) for x in _raw_hits_ldi20(mut2, 0x90F0)]})

    out["static_summary"] = {
        "target_refs": [hex(x) for x in refs_t],
        "source_refs": [hex(x) for x in refs_s],
        "clear_callers": [hex(x) for x in refs_clear],
        "imm90f0_sites": [hex(x) for x in hits90],
        "imm1002_sites": [hex(x) for x in hits1002],
        "plus62_read_sites": [hex(x) for x in plus62],
        "table_0x1cadf0_90f0": hex(0x17C9C0),
    }


def parse_reg_log(path, pcs):
    counts = {p: 0 for p in pcs}
    samples = {p: [] for p in pcs}
    if not os.path.exists(path):
        return counts, samples
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = REG_RE.search(line)
            if not m:
                continue
            pc = int(m.group(1), 16)
            if pc not in counts:
                continue
            counts[pc] += 1
            if len(samples[pc]) < 3:
                samples[pc].append({
                    "steps": int(m.group(5)),
                    "regs": {int(k): int(v, 16)
                             for k, v in REG_ITEM_RE.findall(m.group(3))},
                })
    return counts, samples


def parse_watch(path):
    rows = []
    if not os.path.exists(path):
        return rows
    for ln in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        m = WATCH_RE.match(ln.strip())
        if m:
            rows.append({"step": int(m.group(1)), "addr": int(m.group(2), 16),
                         "size": int(m.group(3)), "old": int(m.group(4), 16),
                         "new": int(m.group(5), 16), "pc": int(m.group(6), 16)})
    return rows


def _run_one(label, pcs):
    td = tempfile.mkdtemp(prefix="r325_%s_" % label)
    log = os.path.join(td, "q.log")
    wlog = os.path.join(td, "w.log")
    env = {k: v for k, v in os.environ.items() if not k.startswith("D300_")}
    env.update(NATURAL_ENV)
    env.update({
        "D300_WATCH": ",".join("0x%X" % a for a, _ in WATCH_ADDRS),
        "D300_WATCH_LEN": ",".join(str(n) for _, n in WATCH_ADDRS),
        "D300_WATCH_LOG": wlog,
    })
    args = [QEMU, "-M", "d300-b", "-bios", str(FW),
            "-display", "none", "-serial", "none", "-D", log, "-d", "unimp",
            "-global", "fr-cpu.tick-every=10000"]
    for i, pc in enumerate(pcs):
        key = "fr-cpu.reglog-on-pc" + ("" if i == 0 else str(i + 1))
        args += ["-global", "%s=0x%X" % (key, pc)]
    args += ["-global", "fr-cpu.reglog-max=64"]
    p = None
    err = None
    try:
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env=env, cwd=td)
        time.sleep(RUNTIME)
    except OSError as exc:
        err = str(exc)
    finally:
        if p:
            p.terminate()
            try:
                p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=8)
    counts, samples = parse_reg_log(log, pcs)
    watch = parse_watch(wlog)
    ev_keep = [{"step": e["step"], "addr": hex(e["addr"]),
                "old": e["old"], "new": e["new"], "pc": hex(e["pc"])}
               for e in watch]
    shutil.rmtree(td, ignore_errors=True)
    return {"label": label, "error": err,
            "runtime_s": RUNTIME,
            "pcs": [hex(x) for x in pcs],
            "pc_counts": {hex(k): v for k, v in counts.items()},
            "pc_samples": {hex(k): v for k, v in samples.items()},
            "watch_events": ev_keep,
            "watch_total": len(watch)}


def dynamic_checks(rep, out):
    print("== 动态：B 自然 6 s × 4 路（只读 reglog + watch） ==", flush=True)
    env_ok = os.path.exists(QEMU) and FW.exists()
    if not env_ok:
        rep.check("动态环境：qemu-system-fr 与 data/B3000112.bin 存在", env_ok,
                  {"qemu": QEMU, "fw": str(FW)})
        return
    cases = [
        ("D1_4a98_handler", [0x198038, 0x164468, 0x1644CA]),
        ("D2_clear_and_copy", [0x170A52, 0x16C28E, 0x1644E0]),
        ("D3_call_and_compare", [0x198038, 0x16436E, 0x1644A2]),
        ("D4_clear_callers", [0x170A52, 0x1643FE, 0x1647DA]),
    ]
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {name: ex.submit(_run_one, name, pcs) for name, pcs in cases}
        for name, fut in futs.items():
            results[name] = fut.result()
    out["dynamic"] = results
    for name, r in results.items():
        rep.note(name, {"pc_counts": r["pc_counts"],
                        "watch_total": r["watch_total"],
                        "watch_events": r["watch_events"][:12]})

    d1, d2, d3, d4 = (results["D1_4a98_handler"],
                      results["D2_clear_and_copy"],
                      results["D3_call_and_compare"],
                      results["D4_clear_callers"])
    d1_ok = (d1["error"] is None and d1["pc_counts"].get("0x198038", 0) >= 1
             and d1["pc_counts"].get("0x164468", 0) == 0
             and d1["pc_counts"].get("0x1644ca", 0) == 0)
    rep.check("动态 D1（自然 6 s）：正控 0x198038>=1，handler 0x164468=0、"
              "D00+0x36B 写者 0x1644CA=0",
              d1_ok, {"pc_counts": d1["pc_counts"]})
    d2_ok = (d2["error"] is None and d2["pc_counts"].get("0x170a52", 0) >= 1
             and d2["pc_counts"].get("0x16c28e", 0) == 0
             and d2["pc_counts"].get("0x1644e0", 0) == 0)
    rep.check("动态 D2（自然 6 s）：正控 0x170A52>=1，清零函数 0x16C28E=0、"
              "原值拷贝 0x1644E0=0",
              d2_ok, {"pc_counts": d2["pc_counts"]})
    d3_ok = (d3["error"] is None and d3["pc_counts"].get("0x198038", 0) >= 1
             and d3["pc_counts"].get("0x16436e", 0) == 0
             and d3["pc_counts"].get("0x1644a2", 0) == 0)
    rep.check("动态 D3（自然 6 s）：正控 0x198038>=1，唯一 call 点 0x16436E=0、"
              "0x90F0 比较点 0x1644A2=0",
              d3_ok, {"pc_counts": d3["pc_counts"]})
    d4_ok = (d4["error"] is None and d4["pc_counts"].get("0x170a52", 0) >= 1
             and d4["pc_counts"].get("0x1643fe", 0) == 0
             and d4["pc_counts"].get("0x1647da", 0) == 0)
    rep.check("动态 D4（自然 6 s）：正控 0x170A52>=1，清零调用点 "
              "0x1643FE=0、0x1647DA=0",
              d4_ok, {"pc_counts": d4["pc_counts"]})

    all_rows = []
    for r in results.values():
        all_rows.extend(r["watch_events"])

    def rows_at(base, size):
        return [e for e in all_rows
                if base <= int(e["addr"], 16) < base + size]
    esrc = rows_at(SRC, 2)
    ebuf = rows_at(TARGET, 2)
    ecc = rows_at(FLAG_CC, 1)
    e36b = rows_at(D36B, 1)
    d5_ok = (
        len(esrc) > 0 and len(ebuf) > 0 and len(ecc) > 0
        and all(e["old"] == 0 and e["new"] == 0 for e in esrc)
        and set(e["pc"] for e in esrc) <= {"0x40384"}
        and all(e["old"] == 0 and e["new"] == 0 for e in ebuf)
        and set(e["pc"] for e in ebuf) <= {"0x403e4"}
        and all(e["old"] == 0 and e["new"] == 0 for e in ecc)
        and set(e["pc"] for e in ecc) <= {"0x40384"}
        and all(e["new"] == 0 for e in e36b)
        and all(e["new"] not in (1, 2) for e in e36b)
        and all(e["new"] not in (0x90F0, 0x1002)
                for e in esrc + ebuf)
    )
    rep.check("动态 D5（watch 聚合）：0x9F59EECA 仅开机 0x40384 同值清 0、"
              "0x9F5B4A98 仅开机 0x403E4 同值清 0、CC 字节 0x9F59EF34 仅 "
              "0x40384 同值清 0、D00+0x36B 全 0，无 0x90F0/0x1002/2 写入；"
              "watch 有开机事件证明采集有效",
              d5_ok, {"src": [{"pc": e["pc"], "old": e["old"], "new": e["new"]}
                              for e in esrc[:8]],
                      "src_n": len(esrc), "buf_n": len(ebuf),
                      "buf": [{"pc": e["pc"], "old": e["old"], "new": e["new"]}
                              for e in ebuf[:8]],
                      "cc": [{"pc": e["pc"], "old": e["old"], "new": e["new"]}
                             for e in ecc[:8]],
                      "d36b": [{"pc": e["pc"], "old": e["old"], "new": e["new"]}
                               for e in e36b[:8]]})


def main():
    rep = Reporter()
    out = {"round": 325,
           "scope": "u16[0x9F5B4A98] writer closure and sole nonzero source "
                    "u16[0x9F59EECA] static/dynamic evidence (read-only)"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["info"] = rep.info
    out["summary"] = {
        "total": len(rep.checks),
        "passed": sum(1 for c in rep.checks if c["ok"]),
        "failed": sum(1 for c in rep.checks if not c["ok"]),
    }
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SUMMARY: %d PASS / %d FAIL -> %s" %
          (out["summary"]["passed"], out["summary"]["failed"], OUT), flush=True)
    return 0 if out["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
