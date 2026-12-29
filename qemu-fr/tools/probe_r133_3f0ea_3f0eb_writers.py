#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r133_3f0ea_3f0eb_writers.py — Round 133（P1 §1：`[0x3F0EA]`/`[0x3F0EB]`
自然写者序列与 bit2 门控链闭环）

Round 132 留下「`[0x3F0EA]`/`[0x3F0EB]` 自然写者」为开放项（方案 B 中 0x0816A4 转储为
`00 68 00 00`，0x0816A8 `btstl #4` 测 `[0x3F0EB]` bit2=0 走错误分支 0x0816BC）。本轮回答：

  - 静态全引用：全镜像立即数等于 0x3F0EA 恰 52 处、等于 0x3F0EB 恰 44 处（全为 ldi:20）。
  - `[0x3F0EB]` 自然写段 6 站点（偏移 0x3F0EA+1）：
      0x08134A borl #8（掩码 0x08，置 bit3）-> 0x00→0x08；
      0x0817B0 bandh #0xD（掩码 0xDF，清 bit5）与 0x0817B6 bandh #0xE（掩码 0xEF，清 bit4）；
      0x0817E4 borh #2（掩码 0x20，置 bit5）-> 0x08→0x28；
      0x0814BA borh #4（掩码 0x40，置 bit6）-> 0x28→0x68；
      0x081566 bandl #0xB（掩码 0xFB，清 bit2）-> 0x68→0x68。
    六掩码复合变换 = (v & 0x83) | 0x68，对 256 值验证 v=0→0x68、v=0x04→0x68。
  - `[0x3F0EA]` 自然写段 4 站点：0x08257E bandl #0xD（0xFD 清 bit1）、0x0825C6 bandl #7
    （0xF7 清 bit3）、0x0825E0 borh #1（0x10 置 bit4，cmd7 回调）、0x082600 borh #2（0x20 置
    bit5，cmd5 回调），方案 B 下 0x00→0x10→0x30 完成双边握手；纯默认只执行前两处清零（0x00）。
  - bit2 门控链：0x08155A `ldi #0x3F7B5,r0` + 0x08155E `btstl #8,r0`（掩码 0x08，bit3）+ 0x081560
    `bne:d -> 0x08156A`，延迟槽 0x081562 `mov r8,r0`（r8=0x3F0EA）；bit3=1 走 0x08156A add #1 +
    0x08156C `borl #4`（置 bit2）；bit3=0 顺序 0x081564 add #1 + 0x081566 `bandl #0xB`（清 bit2）。
    随后 0x0816A8 `btstl #4` 测 bit2=0 → 0x0816AA beq -> 0x0816BC 错误分支；bit2=1 -> 0x0816AC
    继续测 `[0x3F411]` bit0（0x0816B0 btsth #1）。
  - `[0x3F7B5]` 的自然来源：0x0816A4 转储确认其运行期值 0；动态 `stw 0x3F7B5 len1` 命中
    0x099702 与 0x099782 均为 `[0x3FDF6+1] -> [0x3F7B5]` 拷贝（0x0996F6/0x099776 ldi #0x3FDF6,r5 +
    ldi #1,r13 + ldub r5 + ldi #0x3F7B5,r4 + stb r4）。方案 B 46 s 与纯默认 35 s 均 old=0/new=0
    （bit3=0）；`stw 0x3FDF6 len8` 仅 BSS 清零 0→0，无运行期写者，源块保持全 0。
  - 动态（真实双机，只读既有默认关 `fr-cpu.stw-*`，不注入事件）：方案 B 46 s `stw 0x3F0EA len2`
    命中 EB 六写（0x00→0x08→0x28→0x68→0x68）与 EA 四写（0x00→0x10→0x30）；纯默认 35 s 仅 EB
    六写与 EA 两清零（无 0x0825E0/0x082600 握手写）；方案 B `stw 0x3F7B5 len1` 非 BSS 两写
    0x099702/0x099782（0→0），纯默认仅 0x099702；方案 B `stw 0x3FDF6 len8` 仅 BSS。
  - 结论：0x0816A4 的 `[0x3F0EB]=0x68`（bit2=0）不是随机值，而是 6 站点确定掩码序列结果；bit2
    是否置起因 `[0x3F7B5]` bit3 门控，运行期 0x08155A 读到的门字节来自 0x3FDF7，而源块在窗口内
    无运行期写者恒 0，故自然走 0x081566 清 bit2 -> 0x68 -> 0x0816BC；剩余开放收敛为「`[0x3FDF6]`
    源块 / `[0x3F7B5]` bit3 的上游自然写者」。

诚实边界：0x0816B8/0x0816D8 之后的错误分支链已由 R132 闭环；本轮只用既有只读 stw 观测，未改
C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件、不引入新的外部开源项目。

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
A_BASE = 0x80000
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r133_3f0ea_3f0eb_writers"
JSON_OUT = ART / "r133_3f0ea_3f0eb_writers.json"
RUNTIME = 46.0
EA = 0x3F0EA
EB = 0x3F0EB
GATE = 0x3F7B5
SRC = 0x3FDF6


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


# ---------------- 纯函数 ----------------

def op_mask(mnem, u4):
    """由 fr_dis 文本派生的 4 位立即数位操作掩码（高半字节 = (u4<<4)，低半字节 = u4）。"""
    if mnem in ("btsth", "borh", "beorh"):
        return (u4 & 0xF) << 4
    if mnem == "bandh":
        return ((u4 & 0xF) << 4) | 0x0F
    if mnem in ("btstl", "borl"):
        return u4 & 0xF
    if mnem == "bandl":
        return (u4 & 0xF) | 0xF0
    if mnem == "beorl":
        return u4 & 0xF
    return None


def bit_write(val, mnem, u4):
    mask = op_mask(mnem, u4)
    if mnem in ("borl", "borh"):
        return (val | mask) & 0xFF
    if mnem in ("bandl", "bandh"):
        return val & mask
    return val


def eb_natural_seq(v):
    seq = [("borl", 8), ("bandh", 13), ("bandh", 14), ("borh", 2), ("borh", 4), ("bandl", 11)]
    for m, u in seq:
        v = bit_write(v, m, u)
    return v


def gate_eb(eb_pre, gate_byte):
    """0x08155E btstl #8,[0x3F7B5] -> bit3 门控 0x081566 清 bit2 / 0x08156C 置 bit2。"""
    if gate_byte & 0x08:
        return eb_pre | 0x04
    return eb_pre & 0xFB


def caller_eb_route(eb):
    """0x0816A8 btstl #4,[0x3F0EB] / 0x0816AA beq -> 0x0816BC 错误分支。"""
    if eb & 0x04:
        return "check_3f411"
    return "err_816bc"


# ---------------- 静态 ----------------

def static_checks(rep, st):
    fw = p129._fw(FWA)
    sites = p129.load_sites(fw, A_BASE)
    idx = {s[0]: i for i, s in enumerate(sites)}

    def g(pc):
        return sites[idx[pc]]

    rep.check("静态 S0：A 镜像线性解码 233072 条", len(sites) == 233072, {"n": len(sites)})

    hits_ea = [s for s in sites if any(s[2].get(k) == EA for k in ("i20", "i32", "i8"))]
    hits_eb = [s for s in sites if any(s[2].get(k) == EB for k in ("i20", "i32", "i8"))]
    ok1 = (len(hits_ea) == 52 and len(hits_eb) == 44
           and all(s[1] == "ldi:20" for s in hits_ea)
           and all(s[1] == "ldi:20" for s in hits_eb))
    rep.check("静态 S1：全镜像立即数等于 0x3F0EA 恰 52 处、等于 0x3F0EB 恰 44 处，全为 ldi:20",
              ok1, {"ea": len(hits_ea), "eb": len(hits_eb),
                    "ea_non_ldi": [(hex(s[0]), s[1]) for s in hits_ea if s[1] != "ldi:20"][:5],
                    "eb_non_ldi": [(hex(s[0]), s[1]) for s in hits_eb if s[1] != "ldi:20"][:5]})
    st["ref_counts"] = {"ea": len(hits_ea), "eb": len(hits_eb)}

    # S2：[0x3F0EA] 自然写段 4 站点掩码
    ea_expect = [
        (0x8257E, "bandl", 13, 0xFD),
        (0x825C6, "bandl", 7, 0xF7),
        (0x825E0, "borh", 1, 0x10),
        (0x82600, "borh", 2, 0x20),
    ]
    ea_obs = []
    for pc, m, u, mask in ea_expect:
        s = g(pc)
        ea_obs.append((s[1], s[2].get("u4"), op_mask(s[1], s[2].get("u4", 0))))
    s_574 = g(0x82574)
    ok2 = (s_574[1] == "ldi:20" and s_574[2].get("i20") == EA and s_574[2].get("ri") == 8
           and ea_obs == [(m, u, mask) for _, m, u, mask in ea_expect])
    rep.check("静态 S2：0x3F0EA 写段四站点 0x8257E bandl#D(0xFD 清 bit1) / 0x825C6 bandl#7(0xF7 清 bit3) / "
              "0x825E0 borh#1(0x10 置 bit4) / 0x82600 borh#2(0x20 置 bit5)，前导 0x82574 ldi #0x3F0EA,r8",
              ok2, {"obs": ea_obs})

    # S3：[0x3F0EB] 自然写段 6 站点掩码 + 复合变换 0x68
    eb_expect = [
        (0x8134A, "borl", 8, 0x08),
        (0x817B0, "bandh", 13, 0xDF),
        (0x817B6, "bandh", 14, 0xEF),
        (0x817E4, "borh", 2, 0x20),
        (0x814BA, "borh", 4, 0x40),
        (0x81566, "bandl", 11, 0xFB),
    ]
    eb_obs = []
    for pc, m, u, mask in eb_expect:
        s = g(pc)
        eb_obs.append((s[1], s[2].get("u4"), op_mask(s[1], s[2].get("u4", 0))))
    s_342, s_346, s_348 = g(0x81342), g(0x81346), g(0x81348)
    ok3 = (s_342[1] == "ldi:20" and s_342[2].get("i20") == EA and s_342[2].get("ri") == 9
           and s_346[1] == "mov" and s_346[2].get("rj") == 9 and s_346[2].get("ri") == 0
           and s_348[1] == "add" and s_348[2].get("u4") == 1 and s_348[2].get("ri") == 0
           and eb_obs == [(m, u, mask) for _, m, u, mask in eb_expect])
    rep.check("静态 S3：0x3F0EB 写段六站点 = 0x8134A borl#8(0x08 置 bit3) / 0x817B0 bandh#D(0xDF 清 bit5) / "
              "0x817B6 bandh#E(0xEF 清 bit4) / 0x817E4 borh#2(0x20 置 bit5) / 0x814BA borh#4(0x40 置 bit6) / "
              "0x81566 bandl#B(0xFB 清 bit2)；入口 0x81342 ldi #0x3F0EA,r9 + mov r9,r0 + add #1,r0",
              ok3, {"obs": eb_obs})

    # S4：0x08155A..0x08156C bit3 门控与延迟槽
    s_55a, s_55e, s_560, s_562, s_564, s_566 = (
        g(0x8155A), g(0x8155E), g(0x81560), g(0x81562), g(0x81564), g(0x81566))
    s_568, s_56a, s_56c = g(0x81568), g(0x8156A), g(0x8156C)
    t_560 = p129.rel_target(s_560[0], s_560[3], s_560[2])
    t_568 = p129.rel_target(s_568[0], s_568[3], s_568[2])
    ok4 = (s_55a[1] == "ldi:20" and s_55a[2].get("i20") == GATE and s_55a[2].get("ri") == 0
           and s_55e[1] == "btstl" and s_55e[2].get("ri") == 0
           and op_mask("btstl", s_55e[2].get("u4", 0)) == 0x08
           and s_560[1] == "bne:d" and t_560 == 0x8156A
           and s_562[1] == "mov" and s_562[2].get("rj") == 8 and s_562[2].get("ri") == 0
           and s_564[1] == "add" and s_564[2].get("u4") == 1
           and s_566[1] == "bandl" and op_mask("bandl", s_566[2].get("u4", 0)) == 0xFB
           and s_568[1] == "bra" and t_568 == 0x8156E
           and s_56a[1] == "add" and s_56c[1] == "borl"
           and op_mask("borl", s_56c[2].get("u4", 0)) == 0x04)
    rep.check("静态 S4：0x8155A ldi #0x3F7B5,r0 + 0x8155E btstl #8(掩码 0x08) + 0x81560 bne:d->0x8156A；"
              "延迟槽 0x81562 mov r8,r0；bit3=0 路径 0x81564 add#1 + 0x81566 bandl#B(0xFB 清 bit2) + bra->0x8156E；"
              "bit3=1 路径 0x8156A add#1 + 0x8156C borl#4(0x04 置 bit2)",
              ok4, {"bne_target": hex(t_560) if t_560 is not None else None,
                    "bra_target": hex(t_568) if t_568 is not None else None})

    # S5：0x0816A8 消费 bit2 -> 0x0816BC / 0x0816AC
    s_6a4, s_6a6, s_6a8, s_6aa, s_6ac, s_6b0 = (
        g(0x816A4), g(0x816A6), g(0x816A8), g(0x816AA), g(0x816AC), g(0x816B0))
    t_6aa = p129.rel_target(s_6aa[0], s_6aa[3], s_6aa[2])
    ok5 = (s_6a4[1] == "mov" and s_6a4[2].get("rj") == 8 and s_6a4[2].get("ri") == 0
           and s_6a6[1] == "add" and s_6a6[2].get("u4") == 1
           and s_6a8[1] == "btstl" and op_mask("btstl", s_6a8[2].get("u4", 0)) == 0x04
           and s_6aa[1] == "beq" and t_6aa == 0x816BC
           and s_6ac[1] == "ldi:20" and s_6ac[2].get("i20") == 0x3F411
           and s_6b0[1] == "btsth" and op_mask("btsth", s_6b0[2].get("u4", 0)) == 0x10)
    rep.check("静态 S5：0x816A4 mov r8,r0（r8=0x3F0EA）+ 0x816A6 add#1 + 0x816A8 btstl#4(掩码 0x04) + "
              "0x816AA beq->0x816BC；bit2=1 走 0x816AC ldi #0x3F411 + 0x816B0 btsth#1(0x10)",
              ok5, {"beq_target": hex(t_6aa) if t_6aa is not None else None})

    # S6：0x3F7B5 自然拷贝链 [0x3FDF6+1] -> [0x3F7B5]
    chain = [(0x996F6, 0x996FA, 0x996FC, 0x996FE, 0x99702),
             (0x99776, 0x9977A, 0x9977C, 0x9977E, 0x99782)]
    chain_ok, chain_obs = True, []
    for p_ld, p_one, p_rd, p_dst, p_st in chain:
        a, b, c, d, e = g(p_ld), g(p_one), g(p_rd), g(p_dst), g(p_st)
        ok = (a[1] == "ldi:20" and a[2].get("i20") == SRC and a[2].get("ri") == 5
              and b[1] == "ldi:8" and b[2].get("i8") == 1 and b[2].get("ri") == 13
              and c[1] == "ldub" and c[2].get("rj") == 5 and c[2].get("ri") == 0
              and d[1] == "ldi:20" and d[2].get("i20") == GATE and d[2].get("ri") == 4
              and e[1] == "stb" and e[2].get("rj") == 4 and e[2].get("ri") == 0)
        chain_ok = chain_ok and ok
        chain_obs.append(ok)
    ok6 = chain_ok and len({x[4] for x in chain}) == 2
    rep.check("静态 S6：0x3F7B5 两处自然拷贝链（0x0996F6..0x099702、0x099776..0x099782）均 "
              "ldi #0x3FDF6,r5 + ldi #1,r13 + ldub [r13+r5] -> ldi #0x3F7B5,r4 + stb [r4]（源=[0x3FDF7]）",
              ok6, {"obs": chain_obs})

    # S7：纯函数 EB 六掩码复合变换
    mism = [v for v in range(256) if eb_natural_seq(v) != ((v & 0x83) | 0x68)]
    ok7 = (not mism and eb_natural_seq(0) == 0x68 and eb_natural_seq(0x04) == 0x68
           and eb_natural_seq(0x68) == 0x68 and eb_natural_seq(0xFF) == 0xEB
           and len({eb_natural_seq(v) for v in range(256)}) == 8)
    rep.check("纯函数 S7：六掩码复合变换 == (v & 0x83) | 0x68（256 值全一致，像集 8）；"
              "v=0 -> 0x68、v=0x04（bit2 被清）-> 0x68、v=0x68 -> 0x68、v=0xFF -> 0xEB -> 非恒真",
              ok7, {"mism": len(mism), "v0": hex(eb_natural_seq(0)),
                    "v4": hex(eb_natural_seq(4)), "vff": hex(eb_natural_seq(0xFF))})

    # S8：纯函数 bit3 门控真值与 caller 路由
    gate_sets = [b for b in range(256) if gate_eb(0x68, b) == 0x6C]
    gate_clrs = [b for b in range(256) if gate_eb(0x68, b) == 0x68]
    route_err = [v for v in range(256) if caller_eb_route(v) == "err_816bc"]
    route_ok = [v for v in range(256) if caller_eb_route(v) == "check_3f411"]
    ok8 = (len(gate_sets) == 128 and len(gate_clrs) == 128
           and gate_eb(0x68, 0x08) == 0x6C and gate_eb(0x68, 0x00) == 0x68
           and all(gate_eb(0x68, b) == gate_eb(0x68, b & 0x08) for b in range(256))
           and caller_eb_route(0x68) == "err_816bc" and caller_eb_route(0x6C) == "check_3f411"
           and len(route_err) == 128 and len(route_ok) == 128)
    rep.check("纯函数 S8：gate_eb(0x68,b) 按 b&0x08 分半（128 置 bit2 -> 0x6C / 128 清 bit2 -> 0x68）；"
              "caller_eb_route(0x68)=err_816bc、caller_eb_route(0x6C)=check_3f411，256 值各 128/128",
              ok8, {"sets": len(gate_sets), "clrs": len(gate_clrs),
                    "route_err": len(route_err), "route_ok": len(route_ok)})
    st.update({"eb_v0": hex(eb_natural_seq(0)), "eb_v4": hex(eb_natural_seq(4)),
               "gate_sets": len(gate_sets), "route_err": len(route_err)})


# ---------------- 动态 ----------------

def _run(label, planb=True, stw_addr=None, stw_len=0, stw_max=64, runtime=RUNTIME):
    ag = list(p124.GL_G1G2) if planb else []
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", f"fr-cpu.stw-max={stw_max}"]
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                        a_globals=ag, watch_a=p124.W_DIAG, b_tx_irq_spi_gate=planb)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    stw, regs, dumps = [], [], []
    lines = at.splitlines()
    for i, line in enumerate(lines):
        m = p124.STW_RE.search(line)
        if m:
            stw.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                        "size": int(m.group(3)), "old": int(m.group(4), 16),
                        "new": int(m.group(5), 16), "steps": int(m.group(6))})
        m = p124.REG_RE.search(line)
        if m:
            regs.append((int(m.group(1), 16), int(m.group(5))))
        if "FR: 转储" in line and i + 1 < len(lines):
            dumps.append((line, lines[i + 1]))
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)),
            "stw": stw, "regs": regs, "dumps": dumps}


def _narrow(stw, addr):
    return [x for x in stw if x["size"] == 1 and x["addr"] == addr]


def _bss_ok(stw):
    return all(x["pc"] == 0x080518 and x["size"] == 4 and x["old"] == 0 and x["new"] == 0
               for x in stw if x["size"] != 1)


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D1 方案 B 46 s：stw 0x3F0EA len2
    r = _run("r133_d1", True, stw_addr=EA, stw_len=2, stw_max=64)
    ebw, eaw = _narrow(r["stw"], EB), _narrow(r["stw"], EA)
    eb_pcs = [0x08134A, 0x0817B0, 0x0817B6, 0x0817E4, 0x0814BA, 0x081566]
    eb_seq = [(0x00, 0x08), (0x08, 0x08), (0x08, 0x08), (0x08, 0x28), (0x28, 0x68), (0x68, 0x68)]
    ea_pcs = [0x08257E, 0x0825C6, 0x0825E0, 0x082600]
    ea_seq = [(0x00, 0x00), (0x00, 0x00), (0x00, 0x10), (0x10, 0x30)]
    ok1 = (r["phase"] == "spi" and r["b_count"] >= 60 and _bss_ok(r["stw"])
           and [x["pc"] for x in ebw] == eb_pcs
           and [(x["old"], x["new"]) for x in ebw] == eb_seq
           and [x["pc"] for x in eaw] == ea_pcs
           and [(x["old"], x["new"]) for x in eaw] == ea_seq)
    rep.check("动态 D1（方案 B G1+G2，46 s，b_count>=60）：stw 0x3F0EA len2 恰 EB 六写 "
              "[0x8134A/0x817B0/0x817B6/0x817E4/0x814BA/0x81566] 0x00->0x08->0x28->0x68->0x68 与 "
              "EA 四写 [0x8257E/0x825C6/0x825E0/0x82600] 0x00->0x10->0x30（仅 BSS 4B 0->0）",
              ok1, {"phase": r["phase"], "b_count": r["b_count"],
                    "eb": [(hex(x["pc"]), hex(x["old"]), hex(x["new"])) for x in ebw],
                    "ea": [(hex(x["pc"]), hex(x["old"]), hex(x["new"])) for x in eaw]})
    out["d1"] = {"phase": r["phase"], "b_count": r["b_count"],
                 "eb": [(hex(x["pc"]), x["old"], x["new"]) for x in ebw],
                 "ea": [(hex(x["pc"]), x["old"], x["new"]) for x in eaw]}

    # D2 纯默认 35 s：stw 0x3F0EA len2
    r = _run("r133_d2", False, stw_addr=EA, stw_len=2, stw_max=64, runtime=35.0)
    ebw, eaw = _narrow(r["stw"], EB), _narrow(r["stw"], EA)
    ok2 = (r["phase"] == "spi" and r["b_count"] >= 60 and _bss_ok(r["stw"])
           and [x["pc"] for x in ebw] == eb_pcs
           and [(x["old"], x["new"]) for x in ebw] == eb_seq
           and [x["pc"] for x in eaw] == [0x08257E, 0x0825C6]
           and [(x["old"], x["new"]) for x in eaw] == [(0x00, 0x00), (0x00, 0x00)])
    rep.check("动态 D2（纯默认 35 s，b_count>=60）：stw 0x3F0EA len2 仍 EB 六写 0x68，但 EA 仅两清零 "
              "0x8257E/0x825C6（0->0），无 0x825E0/0x82600 握手写 → 方案 B 差异非恒真",
              ok2, {"phase": r["phase"], "b_count": r["b_count"],
                    "eb_n": len(ebw), "ea": [(hex(x["pc"]), hex(x["old"]), hex(x["new"])) for x in eaw]})
    out["d2"] = {"phase": r["phase"], "b_count": r["b_count"],
                 "eb": [(hex(x["pc"]), x["old"], x["new"]) for x in ebw],
                 "ea": [(hex(x["pc"]), x["old"], x["new"]) for x in eaw]}

    # D3 方案 B 46 s：stw 0x3F7B5 len1
    r = _run("r133_d3", True, stw_addr=GATE, stw_len=1, stw_max=32)
    gw = _narrow(r["stw"], GATE)
    ok3 = (r["phase"] == "spi" and r["b_count"] >= 60 and _bss_ok(r["stw"])
           and [x["pc"] for x in gw] == [0x099702, 0x099782]
           and [(x["old"], x["new"]) for x in gw] == [(0x00, 0x00), (0x00, 0x00)])
    rep.check("动态 D3（方案 B 46 s）：stw 0x3F7B5 len1 非 BSS 写恰两处 0x099702/0x099782，均 "
              "old=0x00/new=0x00 -> bit3 保持 0（取自 [0x3FDF7]=0）",
              ok3, {"phase": r["phase"], "b_count": r["b_count"],
                    "gw": [(hex(x["pc"]), x["old"], x["new"]) for x in gw]})
    out["d3"] = {"phase": r["phase"], "b_count": r["b_count"],
                 "gw": [(hex(x["pc"]), x["old"], x["new"]) for x in gw]}

    # D4 纯默认 35 s：stw 0x3F7B5 len1
    r = _run("r133_d4", False, stw_addr=GATE, stw_len=1, stw_max=32, runtime=35.0)
    gw = _narrow(r["stw"], GATE)
    ok4 = (r["phase"] == "spi" and r["b_count"] >= 60 and _bss_ok(r["stw"])
           and [x["pc"] for x in gw] == [0x099702]
           and [(x["old"], x["new"]) for x in gw] == [(0x00, 0x00)])
    rep.check("动态 D4（纯默认 35 s）：stw 0x3F7B5 len1 非 BSS 仅 0x099702 一条 0->0，无 0x099782 "
              "-> 两个拷贝点均写 0，门字节无自然非零来源",
              ok4, {"phase": r["phase"], "b_count": r["b_count"],
                    "gw": [(hex(x["pc"]), x["old"], x["new"]) for x in gw]})
    out["d4"] = {"phase": r["phase"], "b_count": r["b_count"],
                 "gw": [(hex(x["pc"]), x["old"], x["new"]) for x in gw]}

    # D5 方案 B 46 s：stw 0x3FDF6 len8
    r = _run("r133_d5", True, stw_addr=SRC, stw_len=8, stw_max=32)
    nonbss = [x for x in r["stw"] if x["pc"] != 0x080518]
    ok5 = (r["phase"] == "spi" and r["b_count"] >= 60 and len(r["stw"]) >= 1
           and nonbss == []
           and all(x["size"] == 4 and x["old"] == 0 and x["new"] == 0 for x in r["stw"])
           and any(x["addr"] <= SRC + 1 < x["addr"] + 4 for x in r["stw"]))
    rep.check("动态 D5（方案 B 46 s）：stw 0x3FDF6 len8 仅 0x080518 BSS 4B 清零（覆盖 0x3FDF6..FD），"
              "无任何运行期写者 -> 源块保持全 0，[0x3FDF7]=0",
              ok5, {"phase": r["phase"], "b_count": r["b_count"],
                    "stw": [(hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"])
                            for x in r["stw"][:8]]})
    out["d5"] = {"phase": r["phase"], "b_count": r["b_count"],
                 "n_stw": len(r["stw"]),
                 "pcs": sorted({hex(x["pc"]) for x in r["stw"]})}

    # 汇总纯函数：动态末态与静态模型一致
    eb1 = 0x00
    for _, _, new in out["d1"]["eb"]:
        eb1 = new
    eb2 = 0x00
    for _, _, new in out["d2"]["eb"]:
        eb2 = new
    gate_b = out["d3"]["gw"][-1][2] if out["d3"]["gw"] else None
    has_handshake = 0x0825E0 in [int(x, 16) for x, _, _ in out["d1"]["ea"]] and \
        0x082600 in [int(x, 16) for x, _, _ in out["d1"]["ea"]]
    no_default_handshake = all(int(x, 16) not in (0x0825E0, 0x082600) for x, _, _ in out["d2"]["ea"])
    ok_sum = (eb1 == 0x68 and eb2 == 0x68 and gate_b == 0x00
              and gate_eb(eb1, gate_b) == 0x68
              and caller_eb_route(gate_eb(eb1, gate_b)) == "err_816bc"
              and gate_eb(eb1, 0x08) == 0x6C
              and caller_eb_route(gate_eb(eb1, 0x08)) == "check_3f411"
              and has_handshake and no_default_handshake
              and out["d5"]["n_stw"] > 0
              and all(p == "0x80518" or p == "0x080518" for p in out["d5"]["pcs"]))
    rep.check("纯函数汇总：D1/D2 末态 EB=0x68、D3 门字节 bit3=0、D5 源块无运行期写者 → 模型 "
              "gate_eb(0x68,0)=0x68 -> caller_eb_route=err_816bc；反事实 gate_byte=0x08 则 "
              "gate_eb(0x68,0x08)=0x6C -> check_3f411；D1 含 G2 握手写而 D2 不含",
              ok_sum, {"eb1": hex(eb1), "eb2": hex(eb2), "gate_b": gate_b,
                       "d5_pcs": out["d5"]["pcs"]})


def main():
    rep = Reporter()
    st, out = {}, {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st)
    print("== 动态核验（方案 B 46 s ×3 + 纯默认 35 s ×2，只读 stw）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 133,
        "source": "KNOWN_ISSUES.md §1 P1 — [0x3F0EA]/[0x3F0EB] natural writers and bit2 gate chain: "
                  "52/44 ldi:20 refs; EB six-site mask sequence borl#8/bandh#D/bandh#E/borh#2/borh#4/bandl#B "
                  "=> (v&0x83)|0x68 (0x00->0x08->0x28->0x68->0x68); EA four writes 0x8257E/0x825C6/0x825E0/"
                  "0x82600 (plan B handshake 0x00->0x10->0x30, pure default only two clears); gate 0x8155A "
                  "btstl#8 [0x3F7B5].bit3 chooses 0x81566 clear bit2 vs 0x8156C set bit2; 0x816A8 btstl#4 "
                  "routes 0x68 -> 0x816BC error; [0x3F7B5] copied from [0x3FDF6+1]=0 by 0x99702/0x99782; "
                  "0x3FDF6 block only BSS-cleared and never written at runtime",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
