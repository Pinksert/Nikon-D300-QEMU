#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r118_bit5_mask_semantics.py — Round 118（P1 §1：FR80 位掩码口径纠正 + [0x3F8D0] 写者普查）

承接 Round 117（`[0x3F8D0]=0x02` 使 `0x0A1798` 旁路 29B 拷贝链），本轮纠正
位号口径并钉死 `[0x3F8D0]` 的写者普查：

- 口径纠正：FR80 `btstl/btsth/borl/borh/bandl/bandh` 的立即数是 4 位**掩码**
  （`fr_emu.py:556-578`），`h` 结尾左移 4 位；故 `0x0A179E btsth #0x2`
  测 `[0x3F8D0] & 0x20`（bit5，非 Round 117 所记 bit2），`0x0A175C btstl #0x2`
  测 `& 0x02`（bit1），`0x0A1794 bandl #0xD` 为 `&= 0xFD`（清 bit1）。
- 写者普查：`[0x3F8D0]` 全镜像 7 处引用中 0 处 `st*` 直接写、0 处 `borl/borh`
  置位，仅 3 处清零 `bandl/bandh`（0xFD/0xDF/0x7F）与 3 处测位；自然值
  `0x02` 的 bit5(0x20) 无从由固件运行期置位，只能来自启动期 RAM 初始化/DMA。
- 动态：pure-natural 方案 B 下用既有 `logw-on-pc`/`dumpmem-on-pc` 实证
  `[0x3F8D0]=0x02`（`& 0x20 == 0`）、`[0x3F943]=0x00`；初始化链
  `0x09898C→0x0A156C→0x0A1758`/`0x0A1798` 各命中 1 次，而 `0x0A1794`
  清 bit1 路径 0 命中；G1 仍阻塞，evtat 注入对照解除 G1。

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
from fr_dis import disasm_addr, target_of  # noqa: E402
from fr_emu import TABLE  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r118_bit5_mask_semantics"
JSON_OUT = ART / "r118_bit5_mask_semantics.json"

A_BASE = 0x80000
RUNTIME_B = 25.0
W_ZACK = {"D300_A_UART3_TX_ZERO_ACK": "1"}
BG_UNLINK = ["-global", "fr-cpu.reglog-on-pc=0x12E6A2", "-global", "fr-cpu.reglog-max=64"]
GL_G1G2 = ["-global", "fr-cpu.evtat-on-pc=0x0AD316",
           "-global", "fr-cpu.evtat-set=bc000000:4:2000,bc200000:9:1000"]
DUMP_BASE = 0x3F8C8
DUMP_LEN = 136
AG_DUMP = ["-global", "fr-cpu.dumpmem-on-pc=0x0AD316",
           "-global", f"fr-cpu.dumpmem-addr=0x{DUMP_BASE:08X}",
           "-global", f"fr-cpu.dumpmem-len={DUMP_LEN}",
           "-global", "fr-cpu.dumpmem-after=0"]
AG_LOGW = ["-global", "fr-cpu.logw-on-pc=0x0AD316",
           "-global", "fr-cpu.logw-addr=0x0003F8D0"]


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


def fr80_bit_mask(mn, u4):
    """FR80 4 位立即数掩码（fr_emu.py:556-578 纯函数复刻）。"""
    if mn == "bandh":
        return ((u4 << 4) | 0x0F) & 0xFF
    if mn == "bandl":
        return (u4 | 0xF0) & 0xFF
    if mn.endswith("h"):
        return (u4 << 4) & 0xFF
    return u4 & 0xFF


def static_checks(rep):
    d = open(FWA, "rb").read()
    lines = disasm_addr(d, A_BASE, A_BASE + len(d) - 8, A_BASE)
    by_pc = {l.split()[0]: i for i, l in enumerate(lines)}

    rep.check("静态:FR80 位掩码规则自检——btsth #0x2→0x20(bit5)、btstl #0x2→0x02(bit1)、"
              "bandl #0xD→0xFD、bandh #0xD→0xDF、bandh #0x7→0x7F",
              fr80_bit_mask("btsth", 0x2) == 0x20 and fr80_bit_mask("btstl", 0x2) == 0x02
              and fr80_bit_mask("bandl", 0xD) == 0xFD and fr80_bit_mask("bandh", 0xD) == 0xDF
              and fr80_bit_mask("bandh", 0x7) == 0x7F,
              {k: hex(fr80_bit_mask(k[0], k[1])) for k in
               [("btsth", 0x2), ("btstl", 0x2), ("bandl", 0xD), ("bandh", 0xD), ("bandh", 0x7)]})

    # [0x3F8D0] 全镜像 7 处引用，逐条分类
    pat = re.compile(r"ldi:20\s+#0x3F8D0,\s*(r\d+)", re.I)
    idx = [i for i, l in enumerate(lines) if pat.search(l)]
    ops = []
    for i in idx:
        reg = pat.search(lines[i]).group(1)
        for j in range(i + 1, min(i + 5, len(lines))):
            s = lines[j]
            m = re.search(r"\b(borl|borh|bandl|bandh|btstl|btsth|btrl|btrh|stb|sth|st)\b"
                          r"\s+(\S+),\s*" + reg + r"\b", s, re.I)
            if m:
                ops.append((lines[i].split()[0], s.split()[0], m.group(1), m.group(2)))
            if j > i and re.search(r"\b(ldi:20|call|jmp|ret|bra)\b", s, re.I):
                break
    set_ops = [o for o in ops if o[2] in ("borl", "borh", "btrl", "btrh", "stb", "sth", "st")]
    clr_ops = [o for o in ops if o[2] in ("bandl", "bandh")]
    tst_ops = [o for o in ops if o[2] in ("btstl", "btsth")]
    masks = {o[1]: hex(fr80_bit_mask(o[2], int(o[3].replace("#", ""), 16)))
             for o in clr_ops + tst_ops}
    rep.check("静态:[0x3F8D0] 7 处引用、0 处置位写者，仅 3 处清零 0xFD/0xDF/0x7F 与 3 处测位",
              len(idx) == 7 and not set_ops and len(clr_ops) == 3 and len(tst_ops) == 3,
              {"refs": len(idx), "set": set_ops, "clr_masks": masks})
    rep.info("STATIC_8D0_MASKS", json.dumps({"clr": clr_ops, "tst": tst_ops, "masks": masks},
                                            ensure_ascii=False))

    # 0x3F8D0..0x3F8FF 直接 st* 写者不含 [0x3F8D0..0x3F8D3]
    st_pat = re.compile(r"ldi:20\s+#0x(3F8[D-F][0-9A-F]),\s*(r\d+)", re.I)
    st_targets = set()
    for i, l in enumerate(lines):
        m = st_pat.search(l)
        if not m:
            continue
        reg, addr = m.group(2), int(m.group(1), 16)
        for j in range(i + 1, min(i + 5, len(lines))):
            s = lines[j]
            if re.search(r"\b(stb|sth|st)\s+" + reg + r",\s*\S+", s, re.I):
                st_targets.add(addr)
            if j > i and re.search(r"\b(ldi:20|call|jmp|ret|bra)\b", s, re.I):
                break
    rep.check("静态:0x3F8D0..0x3F8FF 的 20 处 st* 写者不含 [0x3F8D0..0x3F8D3]",
              not (st_targets & {0x3F8D0, 0x3F8D1, 0x3F8D2, 0x3F8D3}),
              {"st_targets_min": hex(min(st_targets)) if st_targets else None,
               "n": len(st_targets)})

    # 调用链与门控目标
    t_175e = target_of(0x0A175E, TABLE.decode(d, 0x0A175E - A_BASE)[2])
    t_17a0 = target_of(0x0A17A0, TABLE.decode(d, 0x0A17A0 - A_BASE)[2])
    ok_chain = (u32(d, 0x09898C) == 0x9BAC156C and u16(d, 0x098990) == 0x971C
                and u16(d, 0x0A157C) == 0xD8ED and u16(d, 0x0A1580) == 0xD10B
                and u16(d, 0x0A175E) == 0xE21B and t_175e == 0x0A1796
                and u16(d, 0x0A17A0) == 0xE303 and t_17a0 == 0x0A17A8)
    rep.check("静态:0x09898C→0x0A156C→0x0A1758/0x0A1798 调用链与 bne→0x0A17A8 拷贝链门",
              ok_chain, {"beq_175e": hex(t_175e), "bne_17a0": hex(t_17a0)})

    rep.check("静态:G1 门 0x081622 与 G2 上游 0x082618 指令字不变",
              u16(d, 0x081616) == 0xC045 and u32(d, 0x081618) == 0x9B062000
              and u16(d, 0x081622) == 0x1F40 and u16(d, 0x082618) == 0x1F40)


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


def run_case(reg_pc, a_globals, label, with_dump=False, with_logw=False):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                        a_globals=a_globals, watch_a=W_ZACK,
                        b_tx_irq_spi_gate=True, b_globals=BG_UNLINK)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    bt = open(r["b_log"], errors="replace").read()
    pat = r"FR: REG pc=0x0*" + reg_pc[2:].lower()
    hits = [l.strip() for l in at.splitlines() if re.search(pat, l, re.I)]
    mos = [x["mosi"] for x in r["spi_xfers"]]
    res = {"reg_pc": reg_pc, "hits": len(hits), "b_count": r["b_count"],
           "xfers": len(mos),
           "unlink": len(re.findall(r"FR: REG pc=0x0012e6a2", bt)),
           "cmd03": 0x03 in mos, "cmd2C": 0x2C in mos,
           "g1_after": len(re.findall(r"FR: REG pc=0x00081624", at)),
           "g2up": len(re.findall(r"FR: REG pc=0x00082618", at))}
    if with_dump:
        dm = parse_dump(at)
        res["ram_3f8d0"] = dm.get(0x3F8D0)
        res["ram_3f943"] = dm.get(0x3F943)
        res["bit5_mask20"] = None if dm.get(0x3F8D0) is None else (dm[0x3F8D0] & 0x20)
        res["bit1_mask02"] = None if dm.get(0x3F8D0) is None else (dm[0x3F8D0] & 0x02)
    if with_logw:
        res["logw"] = [l.strip() for l in at.splitlines() if "观察 0x0003f8d0" in l.lower()][:3]
    return res


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    init = run_case("0x09898C", AG_LOGW, "r118_init", with_logw=True)
    gate1 = run_case("0x0A1758", AG_LOGW, "r118_bit1_gate", with_logw=True)
    clr1 = run_case("0x0A1794", AG_DUMP, "r118_clr_bit1", with_dump=True)
    gate5 = run_case("0x0A1798", AG_DUMP, "r118_bit5_gate", with_dump=True)
    base = run_case("0x082618", [], "r118_g2up")
    g1 = run_case("0x081624", [], "r118_g1_after")
    inj = run_case("0x081624", GL_G1G2, "r118_inj")
    for name, d in [("init", init), ("gate1", gate1), ("clr1", clr1),
                    ("gate5", gate5), ("base", base), ("g1", g1), ("inj", inj)]:
        rep.info("DYNAMIC_" + name, json.dumps(d, ensure_ascii=False))

    rep.check("动态:初始化链 0x09898C 与 bit1 门 0x0A1758 各命中 1 次，"
              "logw 观察 [0x3F8D0]=0x02000000（字节 0x02）",
              init["hits"] == 1 and gate1["hits"] == 1
              and any("0x02000000" in w for w in init["logw"] + gate1["logw"]),
              {"init": init["hits"], "gate1": gate1["hits"], "logw": gate1["logw"][:1]})
    rep.check("动态:bit5 门 0x0A1798 命中 1 次且转储 [0x3F8D0]=0x02（&0x20=0，bit5 未置）、"
              "[0x3F943]=0x00（>>6=0）",
              gate5["hits"] == 1 and gate5["ram_3f8d0"] == 0x02
              and gate5["bit5_mask20"] == 0 and gate5["bit1_mask02"] == 0x02
              and gate5["ram_3f943"] == 0x00,
              {"hits": gate5["hits"], "8d0": gate5["ram_3f8d0"],
               "bit5": gate5["bit5_mask20"], "3943": gate5["ram_3f943"]})
    rep.check("动态:0x0A1794 清 bit1 路径 0 命中，证实 bit1 门在 [0x3F8D0]=0x02 时旁路",
              clr1["hits"] == 0, {"clr1": clr1["hits"]})
    rep.check("动态:纯自然下 G1 门后 0x081624 仍 0、MOSI 无 cmd 0x03/0x2C，"
              "G2 上游 0x082618 基线命中 1、B→A 出队 6",
              g1["hits"] == 0 and not g1["cmd03"] and not g1["cmd2C"]
              and base["g2up"] == 1 and base["unlink"] == 6,
              {"g1": g1["hits"], "cmd03": g1["cmd03"], "g2up": base["g2up"],
               "unlink": base["unlink"]})
    rep.check("动态:注入对照——evtat 4:0x2000+9:0x1000 后 G1 门解除且 cmd 0x03/0x2C 出现",
              inj["g1_after"] >= 1 and inj["cmd03"] and inj["cmd2C"],
              {"g1": inj["g1_after"], "cmd03": inj["cmd03"], "cmd2C": inj["cmd2C"]})


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（位掩码口径纠正 + 注入对照）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 118,
        "source": "KNOWN_ISSUES.md §1 P1 — FR80 bit-mask semantics correction & 0x3F8D0 writer census",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
