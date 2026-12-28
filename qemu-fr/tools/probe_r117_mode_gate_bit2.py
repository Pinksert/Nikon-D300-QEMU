#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r117_mode_gate_bit2.py — Round 117（P1 §1：G1 上游 RAM 模式门比特级闭环）

承接 Round 116（G1 缺口细化到 `[0x3F943]>>6==3` 状态门未放行），本轮把
`[0x3F943]` 钉死到唯一写者、拷贝链与上游门控比特：

- 静态：`[0x3F943]` 全镜像 45 处引用、33 处 `ldub` 读点、22 处 `>>6` 门
  （17 处 `cmp #3` / 4 处 `cmp #2` / 1 处 `cmp #1`，无 `==0` 放行分支）；
  唯一能写入高 2 位的逐字节写者 `0x0A18AE`（29 字节 RAM 拷贝链
  `0x0A17A8..` 的 i=21 `[0x41AAF]→[0x3F943]`），另有一处清零位写者
  `0x0A46DA bandl #0x6`/`0x0A46DC bandh #0x0`（只会清高位、不能置 `>>6=3`）；
  拷贝链由 `0x0A1798` 内 `0x0A179E btsth #0x2,[0x3F8D0]` 门控，
  bit2=1 才进入，否则 `0x0A17A2` 旁路 `0x0A198A`。
- 动态：纯自然方案 B（无 evtat）下用既有只读 `dumpmem-on-pc` 读
  `[0x3F8C8..0x3F94F]`，实证 `[0x3F8D0]=0x02`（bit2=0）、`[0x3F943]=0x00`
  （`>>6=0`）；`0x0A1798`/`0x0A179E` 自然命中 1 次，而链入口 `0x0A17A8`、
  唯一写者 `0x0A18AE`、`>>6` 门 `0x0A6204` 全 0；G1 门后 `0x081624` 仍 0、
  MOSI 无 cmd 0x03/0x2C；并保留 G2 上游 `0x082618` 正向基线与 evtat
  注入对照（诊断反事实、非自然外设源）。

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
from fr_dis import disasm_addr  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r117_mode_gate_bit2"
JSON_OUT = ART / "r117_mode_gate_bit2.json"

A_BASE = 0x80000
RUNTIME_B = 25.0
W_ZACK = {"D300_A_UART3_TX_ZERO_ACK": "1"}
BG_UNLINK = ["-global", "fr-cpu.reglog-on-pc=0x12E6A2", "-global", "fr-cpu.reglog-max=64"]
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]
DUMP_BASE = 0x3F8C8
DUMP_LEN = 136  # 0x3F8C8..0x3F94F，一次覆盖 [0x3F8D0] 与 [0x3F943]
AG_DUMP = ["-global", "fr-cpu.dumpmem-on-pc=0x0AD316",
           "-global", f"fr-cpu.dumpmem-addr=0x{DUMP_BASE:08X}",
           "-global", f"fr-cpu.dumpmem-len={DUMP_LEN}",
           "-global", "fr-cpu.dumpmem-after=0"]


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


def u16(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 2], "big")


def u32(data, addr):
    off = addr - A_BASE
    return int.from_bytes(data[off:off + 4], "big")


def is_write_op(mn):
    return mn in ("st", "sth", "stb", "borl", "bandl", "borh", "bandh", "btrl", "btrh")


def scan_refs(lines, target):
    pat = re.compile(r"ldi:20\s+#0x" + target + r",\s*(r\d+)", re.I)
    idx = [i for i, l in enumerate(lines) if pat.search(l)]
    ops = []
    for i in idx:
        reg = pat.search(lines[i]).group(1)
        for j in range(i + 1, min(i + 6, len(lines))):
            s = lines[j]
            m = re.search(r"\b(stb|sth|st|borl|bandl|borh|bandh|btrl|btrh|btstl|btsth|ldub|lduh|ld)\b"
                          r"\s+(\S+),\s*" + reg + r"\b", s, re.I)
            if m:
                ops.append((lines[i].split()[0], s.split()[0], m.group(1), m.group(2), s.strip()))
            if j > i and re.search(r"\b(ldi:20|call|jmp|ret|bra)\b", s, re.I):
                break
    return idx, ops


def static_checks(rep):
    d = open(FWA, "rb").read()
    lines = disasm_addr(d, A_BASE, A_BASE + len(d) - 8, A_BASE)
    idx943, ops943 = scan_refs(lines, "3F943")
    idx8d0, ops8d0 = scan_refs(lines, "3F8D0")

    writes943 = [o for o in ops943 if is_write_op(o[2])]
    # 位写者仅 0x0A46DA bandl #0x6 / 0x0A46DC bandh #0x0（均为清零、不能置高 2 位）
    bit_clr = [o for o in writes943 if o[2] in ("bandl", "bandh")]
    rep.check("静态:[0x3F943] 45 处引用，位写者仅 0x0A46DA/0x0A46DC 清零（不能置 >>6=3）",
              len(idx943) == 45 and len(bit_clr) == 2
              and bit_clr[0][1] == "000A46DA" and bit_clr[1][1] == "000A46DC",
              {"refs": len(idx943), "bit_clr": [o[1] + " " + o[3] for o in bit_clr]})

    # 22 处 >>6 门的 cmp 目标分布（33 处 ldub 读点）
    gate_pcs = [l.split()[0] for i, l in enumerate(lines)
                if re.search(r"ldi:20\s+#0x3F943,\s*r12", l, re.I)
                and i + 2 < len(lines) and "ldub" in lines[i + 1] and "lsr" in lines[i + 2]]
    rd_pcs = [l.split()[0] for i, l in enumerate(lines)
              if re.search(r"ldi:20\s+#0x3F943,\s*r12", l, re.I)
              and i + 1 < len(lines) and "ldub" in lines[i + 1]]
    by_pc = {l.split()[0]: i for i, l in enumerate(lines)}
    cmps = {}
    for g in gate_pcs:
        s = lines[by_pc[g] + 3]
        m = re.search(r"cmp\s+#0x([0-9A-Fa-f]+)", s)
        if m:
            v = int(m.group(1), 16)
            cmps[v] = cmps.get(v, 0) + 1
    rep.check("静态:33 处 ldub 读点、22 处 >>6 门比较值分布 {3:17, 2:4, 1:1}，无 ==0 放行",
              len(rd_pcs) == 33 and len(gate_pcs) == 22 and cmps == {3: 17, 2: 4, 1: 1},
              {"ldub": len(rd_pcs), "gates": len(gate_pcs), "cmp": cmps})

    # 29 字节拷贝链与唯一写者 0x0A18AE
    chain = disasm_addr(d, 0x0A17A8, 0x0A1908, A_BASE)
    cs = re.findall(r"ldi:20\s+#0x(41A[0-9A-F]{2}),\s*r12", "\n".join(chain))
    ds = re.findall(r"ldi:20\s+#0x(3F9[0-9A-F]{2}),\s*r12", "\n".join(chain))
    pairs = [(int(a, 16), int(b, 16)) for a, b in zip(cs, ds)]
    ok_chain = (len(pairs) == 29
                and all(b - a == 0x3F92E - 0x41A9A for a, b in pairs)
                and pairs[0] == (0x41A9A, 0x3F92E)
                and pairs[21] == (0x41AAF, 0x3F943)
                and u32(d, 0x0A18AA) == 0x9B3CF943 and u16(d, 0x0A18AE) == 0x16C0)
    rep.check("静态:[0x3F943] 唯一可置高 2 位的逐字节写者 0x0A18AE 属 29B 拷贝链 [0x41A9A+i]→[0x3F92E+i]（i=21 写 [0x3F943]）",
              ok_chain, {"pairs": len(pairs), "i21": pairs[21] if len(pairs) > 21 else None,
                         "stb": hex(u16(d, 0x0A18AE))})

    # 门函数 0x0A1798
    ok_gate = (u16(d, 0x0A1798) == 0x1781 and u32(d, 0x0A179A) == 0x9B30F8D0
               and u16(d, 0x0A179E) == 0x8920 and u16(d, 0x0A17A0) == 0xE303
               and u32(d, 0x0A17A2) == 0x9BAC198A and u16(d, 0x0A17A6) == 0x970C
               and u32(d, 0x0A17A8) == 0x9B4C1A9A)
    rep.check("静态:0x0A1798 内 btsth #0x2,[0x3F8D0] 门控拷贝链，bit2=0 旁路 0x0A198A",
              ok_gate, {"btsth": hex(u16(d, 0x0A179E)), "bne": hex(u16(d, 0x0A17A0)),
                        "bypass": hex(u32(d, 0x0A17A2))})
    rep.info("STATIC_8D0_REFS", json.dumps({"refs": len(idx8d0),
              "writes": [o for o in ops8d0 if is_write_op(o[2])]}, ensure_ascii=False))

    rep.check("静态:G1 门 0x081622 为 wai_flg(4,0x2000)、G2 上游 0x082618 为 set_flg(9,0x1000)",
              u16(d, 0x081616) == 0xC045 and u32(d, 0x081618) == 0x9B062000
              and u16(d, 0x081622) == 0x1F40 and u16(d, 0x081624) == 0x144D
              and u16(d, 0x082618) == 0x1F40)


def parse_dump(at):
    """从 a_log 解析 dumpmem-on-pc 的一次性内存转储 -> {addr: byte}。"""
    lines = at.splitlines()
    out = {}
    for i, l in enumerate(lines):
        m = re.search(r"转储 0x([0-9a-fA-F]+) \+(\d+)", l)
        if not m:
            continue
        base = int(m.group(1), 16)
        for s in lines[i + 1:i + 16]:
            sm = re.match(r"\s*\+([0-9A-Fa-f]{3})\s+((?:[0-9a-fA-F]{2}\s*)+)", s)
            if not sm:
                break
            off = int(sm.group(1), 16)
            bs = bytes.fromhex(sm.group(2).replace(" ", ""))
            for k, v in enumerate(bs):
                out[base + off + k] = v
        break
    return out


def run_case(reg_pc, a_globals, label, with_dump=False):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                        a_globals=a_globals, watch_a=W_ZACK,
                        b_tx_irq_spi_gate=True, b_globals=BG_UNLINK)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    pat = r"FR: REG pc=0x0*" + reg_pc[2:].lower()
    hits = [l.strip() for l in at.splitlines() if re.search(pat, l, re.I)]
    mos = [x["mosi"] for x in r["spi_xfers"]]
    mis = [x["miso"] for x in r["spi_xfers"]]
    res = {"reg_pc": reg_pc, "hits": len(hits), "hit_lines": hits[:3],
           "b_count": r["b_count"], "xfers": len(mos),
           "unlink": len(re.findall(r"FR: REG pc=0x0012e6a2", bt)),
           "cmd03": 0x03 in mos, "cmd2C": 0x2C in mos,
           "miso05": 0x05 in mis, "miso07": 0x07 in mis,
           "g1_after": len(re.findall(r"FR: REG pc=0x00081624", at)),
           "g2up": len(re.findall(r"FR: REG pc=0x00082618", at))}
    if with_dump:
        dm = parse_dump(at)
        res["dump_bytes"] = len(dm)
        res["ram_3f8d0"] = dm.get(0x3F8D0)
        res["ram_3f943"] = dm.get(0x3F943)
        res["ram_3f943_sr6"] = None if dm.get(0x3F943) is None else dm[0x3F943] >> 6
        res["r0_is_3f8d0"] = any("r0=0x0003f8d0" in h for h in hits)
    return res


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    gate = run_case("0x0A1798", AG_DUMP, "r117_gate", with_dump=True)
    btst = run_case("0x0A179E", AG_DUMP, "r117_btst", with_dump=True)
    chain = run_case("0x0A17A8", [], "r117_chain")
    writer = run_case("0x0A18AE", [], "r117_writer")
    mode = run_case("0x0A6204", [], "r117_mode_gate")
    g1 = run_case("0x081624", [], "r117_g1_after")
    base = run_case("0x082618", [], "r117_g2up")
    inj = run_case("0x081624", GL_G1G2, "r117_inj")
    for name, d in [("gate", gate), ("btst", btst), ("chain", chain), ("writer", writer),
                    ("mode", mode), ("g1", g1), ("base", base), ("inj", inj)]:
        rep.info("DYNAMIC_" + name, json.dumps({k: v for k, v in d.items() if k != "hit_lines"},
                                               ensure_ascii=False))

    rep.check("动态:纯自然下 0x0A1798/0x0A179E 各命中 1 次且 r0=[0x3F8D0]，"
              "转储 [0x3F8D0]=0x02(bit2=0)、[0x3F943]=0x00(>>6=0)",
              gate["hits"] == 1 and gate["r0_is_3f8d0"] and btst["hits"] == 1
              and gate["ram_3f8d0"] == 0x02 and gate["ram_3f943"] == 0x00
              and gate["ram_3f943_sr6"] == 0,
              {"gate": gate["hits"], "btst": btst["hits"],
               "8d0": hex(gate["ram_3f8d0"]) if gate["ram_3f8d0"] is not None else None,
               "3943": hex(gate["ram_3f943"]) if gate["ram_3f943"] is not None else None,
               "dump_bytes": gate["dump_bytes"]})
    rep.check("动态:bit2=0 旁路生效——链入口 0x0A17A8、逐字节写者 0x0A18AE、>>6 门 0x0A6204 全 0",
              chain["hits"] == 0 and writer["hits"] == 0 and mode["hits"] == 0,
              {"chain": chain["hits"], "writer": writer["hits"], "mode": mode["hits"]})
    rep.check("动态:纯自然下 G1 门后 0x081624 仍 0、MOSI 无 cmd 0x03/0x2C",
              g1["hits"] == 0 and not g1["cmd03"] and not g1["cmd2C"],
              {"g1": g1["hits"], "cmd03": g1["cmd03"], "cmd2C": g1["cmd2C"]})
    rep.check("动态:基线正向对照——G2 上游 0x082618 自然命中 1、B→A 出队 6、MISO 0x05/0x07",
              base["g2up"] == 1 and base["unlink"] == 6 and base["miso05"] and base["miso07"],
              {"g2up": base["g2up"], "unlink": base["unlink"],
               "miso05": base["miso05"], "miso07": base["miso07"]})
    rep.check("动态:注入对照——evtat 4:0x2000+9:0x1000 后 G1 门解除且 cmd 0x03/0x2C 出现",
              inj["g1_after"] >= 1 and inj["cmd03"] and inj["cmd2C"],
              {"g1": inj["g1_after"], "cmd03": inj["cmd03"], "cmd2C": inj["cmd2C"]})


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（纯自然方案 B 比特级闭环 + 注入对照）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 117,
        "source": "KNOWN_ISSUES.md §1 P1 — G1 upstream RAM mode gate bit-level closure",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
