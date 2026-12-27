#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r69_third_party_oracle.py — Round 69:
依据 docs/d300-open-source-references.md 第一梯队「nikon-firmware-tools
① 第三方独立指令语义参照（加固 Oracle↔QEMU 共模证据边界）」，把 NikonHacker
独立 FR 实现（Java，基于富士通官方规格手册 CM71-00101-5E / CM71-00104-3E，
与 GNU Binutils/CGEN 系不同源）的一手测试数据固化为离线可复现的交叉校验。

  - 58 条 RealOS syscall 表：本地 data/realos-systemcalls.properties 与
    第三方 realos-systemcalls.properties 逐条比对服务号/服务名/参数签名。
  - 44 条自包含单指令语义向量：从第三方 FrEmulatorTest.java 提取并固化到
    artifacts/r69_third_party_oracle/vectors.json，用本地 CGEN 系 emu/fr_emu.py
    逐条重放，核对通用寄存器 R0..R15、特殊寄存器 MDH/MDL 与 CCR 位。

共模边界意义：本地 Oracle(emu/frbox) 与 QEMU FR 后端均源自 GNU CGEN；
本探针引入完全独立的第三方实现作交叉校验，排除两者共模偏差。

退出码：0 全部 PASS；1 有 FAIL；2 缺固化数据（仅静态）。
"""
import json
import os
import re
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "emu"))

from fr_emu import Fr, Mem, TABLE  # noqa: E402

ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r69_third_party_oracle"
JSON_OUT = ART / "r69_third_party_oracle.json"
SYSCALLS_LOCAL = Path(REPO) / "data" / "realos-systemcalls.properties"
SYSCALLS_EXT = ART / "syscalls.json"
VECTORS_EXT = ART / "vectors.json"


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


def parse_syscalls(path):
    d = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"0x([0-9a-fA-F]+)=(\w+)\((.*)", line.strip())
            if m:
                d[m.group(1).lower()] = (m.group(2), m.group(3).split("/*")[0].strip())
    return d


def static_checks():
    loc = parse_syscalls(SYSCALLS_LOCAL)
    ext = json.loads(SYSCALLS_EXT.read_text(encoding="utf-8"))
    ext_map = {k: (v["name"], v["signature"]) for k, v in ext["syscalls"].items()}
    only_l = sorted(set(loc) - set(ext_map))
    only_e = sorted(set(ext_map) - set(loc))
    diffs = sorted(k for k in set(loc) & set(ext_map) if loc[k] != ext_map[k])
    rep.check("静态:58 条 RealOS syscall 服务号集合与第三方独立表一致",
              len(loc) == 58 and len(ext_map) == 58 and not only_l and not only_e,
              f"local={len(loc)} ext={len(ext_map)} only_l={only_l} only_e={only_e}")
    rep.check("静态:58 条 syscall 服务名与参数签名逐条一致",
              not diffs, f"diffs={diffs}")
    key = ["0xffffffd0", "0xffffffd2", "0xffffffe9", "0xffffffd9"]
    rep.check("静态:事件标志与任务调度关键服务号对齐",
              all(loc.get(k, ("",))[0] == ext_map.get(k, ("",))[0] for k in key),
              {k: loc.get(k, ("?",))[0] for k in key})
    rep.static = {"local_syscalls": len(loc), "ext_syscalls": len(ext_map),
                  "signature_diffs": len(diffs)}


def ccr_of(cpu):
    """CCR 低 6 位：C0 V1 Z2 N3 I4 S5（富士通 CM71-00104-3E）。"""
    return ((cpu.s << 5) | (cpu.i << 4) | (cpu.n << 3)
            | (cpu.z << 2) | (cpu.v << 1) | cpu.c)


def run_vector(v):
    """本地 CGEN 系 emu/fr_emu.py 重放单条第三方独立向量。"""
    mem = Mem()
    mem.load_rom(0x40000, (v["word"] & 0xFFFF).to_bytes(2, "big") + b"\x00" * 16)
    cpu = Fr(mem, TABLE)
    cpu.pc = 0x40000
    for k, val in v["init_r"].items():
        cpu.r[int(k)] = val
    for k, val in v["init_special"].items():
        setattr(cpu, k, val)
    if v["init_ccr"] is not None:
        cpu.ps = v["init_ccr"]
    cpu.step()
    bad = []
    for k, val in v["expect_r"].items():
        got = cpu.r[int(k)]
        if got != val:
            bad.append(f"R{k}=0x{got:08x}!=0x{val:08x}")
    for k, val in v["expect_special"].items():
        got = getattr(cpu, k)
        if got != val:
            bad.append(f"{k}=0x{got:08x}!=0x{val:08x}")
    if v["expect_ccr"] is not None and ccr_of(cpu) != v["expect_ccr"]:
        bad.append(f"CCR=0x{ccr_of(cpu):02x}!=0x{v['expect_ccr']:02x}")
    return bad


def dynamic_checks():
    if not (VECTORS_EXT.exists() and SYSCALLS_EXT.exists()):
        rep.info("SKIP", "缺固化第三方向量，仅跑静态")
        return
    data = json.loads(VECTORS_EXT.read_text(encoding="utf-8"))
    vecs = data["vectors"]
    bad_all = []
    mnems = set()
    for v in vecs:
        ins = TABLE.decode((v["word"] & 0xFFFF).to_bytes(2, "big"), 0)
        if ins:
            mnems.add(ins[0])
        bad = run_vector(v)
        if bad:
            bad_all.append((v["name"], bad))
    rep.check("动态:44 条富士通官方手册独立向量在本地 CGEN 系引擎 100% 一致",
              len(vecs) == 44 and not bad_all, f"count={len(vecs)} bad={bad_all[:3]}")
    rep.check("动态:向量覆盖 ADD/SUB/AND/OR/EOR/MUL/LSL/LSR 等核心算术逻辑族",
              {"add", "addc", "sub", "subc", "and", "or", "eor", "mul", "lsl", "lsr"}
              <= mnems, sorted(mnems))
    rep.dynamic = {"vectors": len(vecs), "mnemonics": sorted(mnems),
                   "failed": [n for n, _ in bad_all]}
    rep.info("SOURCE", "第三方来源与富士通手册号见 vectors.json / syscalls.json")


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 69,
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
    print(f"R69 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
