#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r134_3fdf6_stream_source.py — Round 134（P1 §1：`[0x3FDF6]` 流缓冲
唯一间接写者 0x08E83C 与 `[0x3F7C9].bit7` 自然门控闭环）

承接 Round 133 遗留「`[0x3FDF6]` 源块 / `[0x3F7B5].bit3` 上游自然写者」。本轮回答：

  - 全镜像立即数等于 0x3FDF6 恰 6 处（全 ldi:20：0x08E1AC/0x08E56A/0x08E5A2/0x08E5D8/
    0x0996F6/0x099776）；指向其缓冲的指针变量 [0x3FF94] 仅 2 处引用：
      0x08E1B0 ldi #0x3FF94,r12 + 0x08E1B4 st r12,r0（r0=0x3FDF6，初始化）
      0x08E83C ldi #0x3FF94,r6（拷贝函数每次读指针并自增）
  - 0x08E16E 初始化流上下文：0x08E1AA st r11,r8（[0x3FF90]=0x3FD60）、0x08E1AC ldi #0x3FDF6,r0、
    0x08E1B0 ldi #0x3FF94,r12、0x08E1B4 st r12,r0（[0x3FF94]=0x3FDF6）、0x08E1B6 mov r9,r0 +
    0x08E1B8 add #1,r0（r0=0x3FD21）、0x08E1BA st r10,r0（[0x3FF8C]=0x3FD21）。
  - 唯一间接写者 0x08E83C：循环 0x08E862 ld r6,r1 / 0x08E864 ld r6,r0 / 0x08E866 add #1,r1 /
    0x08E868 st r6,r1（推进 [0x3FF94]）/ 0x08E86A mov r4,r1 / 0x08E86C ldub r1,r1 /
    0x08E86E add #1,r4 / 0x08E870 stb r0,r1（写到旧指针）；循环次数 = [0x3F7C8] - 1。
  - 调用点 0x08E60A：0x08E698 ldi #0x3F7C8,r8、0x08E69C ld r10,r6（[0x3FF90]）、
    0x08E69E ldub r8,r0（count）、0x08E6A0 ldi #1,r4、0x08E6A2 sub r0,r6
    （源地址 = 0x3FD60 - count）、0x08E6A4 st r10,r6、0x08E6AA call:d -> 0x08E83C
    （延迟槽 0x08E6AC ld r10,r4 = 源指针）。
  - 门控 0x08E642..0x08E696：0x08E642 ldi #6,r0（20 位立即数，占 4 字节）+ 0x08E646 btstl #4,r0
    （读地址 0x6 的字节，掩码 0x04）+ 0x08E648 beq -> 0x08E692。
    QEMU 当前地址 0x6 字节读回 0，bit2=0 → 0x08E692 borh #8,r9 置 [0x3F7C9] bit7(0x80) →
    0x08E694 btsth #8,r9（掩码 0x80）+ 0x08E696 bne -> 0x08E6AE 跳过拷贝块 0x08E698..0x08E6AC。
    完整路径 0x08E64A..0x08E688 仅当 mem[0x6]&4 != 0 且 syscall 返回 r4==0 时才不置 bit7
    （0x08E68A cmp #0,r4 + 0x08E68C beq -> 0x08E694）；否则 0x08E68E 置 bit7 仍跳过。
  - 动态（真实双机，只读既有默认关 `fr-cpu.stw-*`/`reglog`，不注入事件）：
      方案 B 46 s `stw 0x3F7C6 len4` + reglog 0x08E134：0x08E134 恰 2 次（r4=2 / r4=5），
        [0x3F7C8]=0xE/[0x3F7C6]=0xD → 二次 0xC/0xB，两次 0x08E692 置 [0x3F7C9]=0x80、
        0x08E6BA 保持 0x80；0x08E6BA 之后无清除。
      方案 B 46 s `stw 0x3FF8C len16` + reglog 0x08E648：0x08E1AA/0x08E1B4/0x08E1BA 写入
        0x3FD60 / 0x3FDF6 / 0x3FD21；cursor 0x08E458/466/474 -> 0x3FD24 后 0x08E258 -> 0x3FD20；
        二次 0x08E2D2/0x08E414 -> 0x3FD23 后 0x08E258 -> 0x3FD20；0x08E648 两次 r0=6、r9=0x3F7C9、
        PS.bit2(Z)=1（走 0x08E692）。
      方案 B 46 s `stw 0x3FD50 len16`：仅 BSS 0x080518 4B 0→0（4 条）与 0x08E19C 1B 0→0（32 条，
        两次 0x08E16E 各 16 字节）→ 源区 0x3FD50..0x3FD5F 全零。
      方案 B 46 s `stw 0x3FDF6 len12` + reglog 0x08E83C：仅 BSS 0x080518 4B 覆盖写 0→0，
        0x08E83C 0 次命中 → 流缓冲无任何运行期写者。
  - 结论：`[0x3FDF6]` 并非无静态写者，而是唯一写者 0x08E83C 被同函数 0x08E60A 的
    `[0x3F7C9].bit7` 门自然关闭（mem[0x6].bit2=0 → 0x08E692 置 bit7 → 0x08E696 BNE 跳过）；
    即使放行，源地址 0x3FD60-count（count∈{0xA,0xC,0xE} → 0x3FD56/0x3FD54/0x3FD52）也落在
    全零源区，拷贝结果仍全 0。剩余开放细化为：自然事件源使 mem[0x6].bit2=1 且 syscall 返回 0
    （另需 0x3FD50.. 源区非零填充），或其它上游写者。

诚实边界：纯取证（未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件）；
不引入新的外部开源项目。QEMU 当前地址 0x6 读回 0 仅记录为现场边界，不擅自改模型。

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
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r134_3fdf6_stream_source"
JSON_OUT = ART / "r134_3fdf6_stream_source.json"
RUNTIME = 46.0

SEED = 0x3FDF6
PTR = 0x3FF94
CUR = 0x3FF8C
SRC_BASE = 0x3FF90
COUNT = 0x3F7C8
HDR = 0x3F7C6
FLAGS = 0x3F7C9
MEM6 = 0x6
BUF = 0x3FD50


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
    """btstl 掩码 = u4；borh/btsth 掩码 = (u4<<4)。"""
    if mnem in ("btsth", "borh"):
        return (u4 & 0xF) << 4
    if mnem == "btstl":
        return u4 & 0xF
    return None


def gate_route(mem6, syscall_ret):
    """0x08E646 btstl #4 -> 0x08E648 beq；0x08E68A cmp/beq；0x08E68E/0x08E692 置 bit7。"""
    if (mem6 & 0x04) == 0:
        return ("skip_692_set_bit7", False)
    if syscall_ret != 0:
        return ("skip_68e_set_bit7", False)
    return ("copy_698", True)


def copy_src(init_src, count):
    return (init_src - count) & 0xFFFFFFFF


def copy_iters(count):
    return max(0, count - 1)


def status_frame(status):
    """0x08E16E 状态分支对 ([0x3F7C8] count, [0x3F7C6] hdr, 游标写字节数)。"""
    return {2: (0x0E, 0x0D, 3), 5: (0x0C, 0x0B, 2)}.get(status)


# ---------------- 静态 ----------------

def static_checks(rep, st):
    fw = p129._fw(FWA)
    sites = p129.load_sites(fw, A_BASE)
    idx = {s[0]: i for i, s in enumerate(sites)}

    def g(pc):
        return sites[idx[pc]]

    rep.check("静态 S0：A 镜像线性解码 233072 条", len(sites) == 233072, {"n": len(sites)})

    hits_seed = [s for s in sites if any(s[2].get(k) == SEED for k in ("i20", "i32", "i8"))]
    hits_ptr = [s for s in sites if any(s[2].get(k) == PTR for k in ("i20", "i32", "i8"))]
    seed_addrs = sorted(s[0] for s in hits_seed)
    ptr_addrs = sorted(s[0] for s in hits_ptr)
    ok1 = (len(hits_seed) == 6
           and all(s[1] == "ldi:20" for s in hits_seed)
           and seed_addrs == [0x8E1AC, 0x8E56A, 0x8E5A2, 0x8E5D8, 0x996F6, 0x99776]
           and len(hits_ptr) == 2
           and all(s[1] == "ldi:20" for s in hits_ptr)
           and ptr_addrs == [0x8E1B0, 0x8E83C])
    rep.check("静态 S1：立即数 0x3FDF6 恰 6 处且全 ldi:20；指针变量 0x3FF94 恰 2 处引用 "
              "(0x8E1B0 初始化 / 0x8E83C 消费)",
              ok1, {"seed": seed_addrs, "ptr": ptr_addrs})
    st["refs"] = {"seed": seed_addrs, "ptr": ptr_addrs}

    # S2 初始化序列
    exp_ldi = {0x8E17C: (0x3FD60, 8), 0x8E180: (0x3FD20, 9),
               0x8E184: (0x3FF8C, 10), 0x8E18C: (0x3FF90, 11),
               0x8E1AC: (SEED, 0)}
    obs = []
    for pc, (imm, reg) in exp_ldi.items():
        s = g(pc)
        obs.append((s[1], s[2].get("i20"), s[2].get("ri"), imm, reg))
    g1aa, g1b0, g1b4, g1b6, g1b8, g1ba = (g(0x8E1AA), g(0x8E1B0), g(0x8E1B4),
                                         g(0x8E1B6), g(0x8E1B8), g(0x8E1BA))
    ok2 = (all(o[0] == "ldi:20" and o[1] == o[3] and o[2] == o[4] for o in obs)
           and g1aa[1] == "st" and g1aa[2].get("rj") == 11 and g1aa[2].get("ri") == 8
           and g1b0[1] == "ldi:20" and g1b0[2].get("i20") == PTR and g1b0[2].get("ri") == 12
           and g1b4[1] == "st" and g1b4[2].get("rj") == 12 and g1b4[2].get("ri") == 0
           and g1b6[1] == "mov" and g1b6[2].get("rj") == 9 and g1b6[2].get("ri") == 0
           and g1b8[1] == "add" and g1b8[2].get("u4") == 1 and g1b8[2].get("ri") == 0
           and g1ba[1] == "st" and g1ba[2].get("rj") == 10 and g1ba[2].get("ri") == 0)
    rep.check("静态 S2：0x8E16E 流上下文初始化：0x8E1AA [0x3FF90]=0x3FD60；0x8E1B4 [0x3FF94]=0x3FDF6；"
              "0x8E1B6 mov r9,r0 + add #1 + 0x8E1BA [0x3FF8C]=0x3FD21",
              ok2, {"obs": obs})

    # S3 唯一写者 0x8E83C 循环体
    seq = [(0x8E862, "ld", 6, 1), (0x8E864, "ld", 6, 0), (0x8E866, "add", None, 1),
           (0x8E868, "st", 6, 1), (0x8E86A, "mov", 4, 1), (0x8E86C, "ldub", 1, 1),
           (0x8E86E, "add", None, 4), (0x8E870, "stb", 0, 1)]
    ok3 = True
    for pc, mn, rj, ri in seq:
        s = g(pc)
        if s[1] != mn or s[2].get("ri") != ri:
            ok3 = False
        if rj is not None and s[2].get("rj") != rj:
            ok3 = False
    s858, s85c, s85e, s860 = g(0x8E858), g(0x8E85C), g(0x8E85E), g(0x8E860)
    s862, s866, s868 = g(0x8E862), g(0x8E866), g(0x8E868)
    ok3 = (ok3 and s858[1] == "ldub" and s858[2].get("rj") == 7 and s858[2].get("ri") == 0
           and s85c[1] == "add2" and s85c[2].get("m4") == 15 and s85c[2].get("ri") == 0
           and s85e[1] == "cmp" and s85e[2].get("u4") == 0 and s85e[2].get("ri") == 0
           and s860[1] == "ble"
           and s862[2].get("rj") == 6 and s866[2].get("u4") == 1
           and s868[2].get("rj") == 6)
    rep.check("静态 S3：唯一写者 0x8E83C 循环 0x8E858..0x8E87A：每轮读 [0x3FF94] 旧指针、"
              "加 1 写回 0x8E868、源字节自增 r4、0x8E870 stb 写旧指针；次数=count-1",
              ok3, {})

    # S4 调用点与源地址公式
    s698, s69c, s69e, s6a0, s6a2, s6a4, s6a6, s6aa, s6ac = (
        g(0x8E698), g(0x8E69C), g(0x8E69E), g(0x8E6A0), g(0x8E6A2),
        g(0x8E6A4), g(0x8E6A6), g(0x8E6AA), g(0x8E6AC))
    tgt = p129.rel_target(0x8E6AA, s6aa[3], s6aa[2])
    ok4 = (s698[1] == "ldi:20" and s698[2].get("i20") == COUNT and s698[2].get("ri") == 8
           and s69c[1] == "ld" and s69c[2].get("rj") == 10 and s69c[2].get("ri") == 6
           and s69e[1] == "ldub" and s69e[2].get("rj") == 8 and s69e[2].get("ri") == 0
           and s6a0[1] == "ldi:8" and s6a0[2].get("i8") == 1 and s6a0[2].get("ri") == 4
           and s6a2[1] == "sub" and s6a2[2].get("rj") == 0 and s6a2[2].get("ri") == 6
           and s6a4[1] == "st" and s6a4[2].get("rj") == 10 and s6a4[2].get("ri") == 6
           and s6aa[1] == "call:d" and tgt == 0x8E83C
           and s6ac[1] == "ld" and s6ac[2].get("rj") == 10 and s6ac[2].get("ri") == 4)
    rep.check("静态 S4：0x8E60A 调用点：0x8E698 ldi #0x3F7C8,r8 + count + 0x8E6A2 sub -> "
              "源=0x3FD60-count + 0x8E6AA call:d 0x8E83C（延迟槽 0x8E6AC ld r10,r4）",
              ok4, {"target": tgt and hex(tgt)})

    # S5 门控与分支目标
    s642, s646, s648, s68a, s68c = (g(0x8E642), g(0x8E646), g(0x8E648),
                                    g(0x8E68A), g(0x8E68C))
    s68e, s690, s692, s694, s696 = (g(0x8E68E), g(0x8E690), g(0x8E692),
                                    g(0x8E694), g(0x8E696))
    t648 = p129.rel_target(0x8E648, s648[3], s648[2])
    t68c = p129.rel_target(0x8E68C, s68c[3], s68c[2])
    t696 = p129.rel_target(0x8E696, s696[3], s696[2])
    ok5 = (s642[1] == "ldi:20" and s642[2].get("i20") == MEM6 and s642[2].get("ri") == 0
           and s642[3] == 4
           and s646[1] == "btstl" and op_mask("btstl", s646[2].get("u4")) == 0x04
           and s646[2].get("ri") == 0 and t648 == 0x8E692
           and s68a[1] == "cmp" and s68a[2].get("u4") == 0 and s68a[2].get("ri") == 4
           and t68c == 0x8E694
           and s68e[1] == "borh" and op_mask("borh", s68e[2].get("u4")) == 0x80
           and s692[1] == "borh" and op_mask("borh", s692[2].get("u4")) == 0x80
           and s694[1] == "btsth" and op_mask("btsth", s694[2].get("u4")) == 0x80
           and t696 == 0x8E6AE)
    rep.check("静态 S5：门控 0x8E642 ldi:20 #6,r0(4B) + 0x8E646 btstl #4,[0x6](掩码 0x04) + "
              "0x8E648 beq->0x8E692(borh #8 掩码 0x80) + 0x8E694 btsth #8 + 0x8E696 bne->0x8E6AE；"
              "完整路径仅 r4==0 经 0x8E68C beq->0x8E694 不置 bit7",
              ok5, {"t648": t648 and hex(t648), "t68c": t68c and hex(t68c),
                    "t696": t696 and hex(t696)})

    # S6 纯函数门控真值
    cnt = {"skip_692": 0, "skip_68e": 0, "copy": 0}
    for mem6 in range(256):
        for ret in (0, 1):
            tag, cp = gate_route(mem6, ret)
            cnt["skip_692" if tag == "skip_692_set_bit7" else
                ("skip_68e" if tag == "skip_68e_set_bit7" else "copy")] += 1
    ok6 = (cnt == {"skip_692": 256, "skip_68e": 128, "copy": 128}
           and gate_route(0, 0) == ("skip_692_set_bit7", False)
           and gate_route(0, 1) == ("skip_692_set_bit7", False)
           and gate_route(4, 0) == ("copy_698", True)
           and gate_route(4, 1) == ("skip_68e_set_bit7", False))
    rep.check("纯函数 S6：gate_route(mem6,ret) 256×2：bit2=0 两类 ret 均 skip_692(256)、"
              "bit2=1/ret=0 copy_698(128)、bit2=1/ret!=0 skip_68e(128)；mem6=0→skip、"
              "mem6=4/ret=0→copy、mem6=4/ret=1→skip（反事实非恒真）",
              ok6, cnt)

    # S7 纯函数源地址与拷贝次数
    srcs = {c: copy_src(0x3FD60, c) for c in (0x0A, 0x0E, 0x0C)}
    iters = {c: copy_iters(c) for c in (0x0E, 0x0C, 0x0A)}
    ok7 = (srcs == {0x0E: 0x3FD52, 0x0C: 0x3FD54, 0x0A: 0x3FD56}
           and all(BUF <= v <= 0x3FD5F for v in srcs.values())
           and iters == {0x0E: 13, 0x0C: 11, 0x0A: 9}
           and copy_src(0x3FD60, 1) == 0x3FD5F and copy_iters(1) == 0)
    rep.check("纯函数 S7：source=0x3FD60-count；count 0xE/0xC/0xA -> 0x3FD52/0x3FD54/0x3FD56 "
              "全在源区 0x3FD50..0x3FD5F；copies=count-1 -> 13/11/9",
              ok7, {"srcs": {hex(k): hex(v) for k, v in srcs.items()}, "iters": iters})

    # S8 纯函数状态帧参数 + 反事实
    sf = {s: status_frame(s) for s in (2, 5)}
    ok8 = (sf == {2: (0x0E, 0x0D, 3), 5: (0x0C, 0x0B, 2)}
           and status_frame(0) is None and status_frame(0x0E) is None)
    rep.check("纯函数 S8：status_frame(2)=(0xE,0xD,3)、status_frame(5)=(0xC,0xB,2)，"
              "其余状态无帧参数（启动初始化 0xA 不在分支表）",
              ok8, sf)
    st["static_pure"] = {"gate_counts": cnt, "sources": srcs, "iters": iters}


# ---------------- 动态 ----------------

def _ps_at(text, pc):
    pat = re.compile(r"FR: REG pc=0x([0-9a-f]+) ps=0x([0-9a-f]+)", re.I)
    return [int(m.group(2), 16) for m in pat.finditer(text) if int(m.group(1), 16) == pc]


def dynamic_checks(rep, st):
    # D1 协议状态字与 0x08E134 两次自然调用
    r1 = p124.run_case("r134_d1", gate=True, stw_addr=HDR, stw_len=4, stw_max=128,
                       reg_pc="0x8E134", reg_max=4096, runtime=RUNTIME)
    nb1 = [x for x in r1["stw"] if x["pc"] != 0x80518]
    bss1 = [x for x in r1["stw"] if x["pc"] == 0x80518]
    exp1 = [
        (0x8E1DC, COUNT, 1, 0x0, 0xE),
        (0x8E1E2, HDR, 1, 0x0, 0xD),
        (0x8E692, FLAGS, 1, 0x0, 0x80),
        (0x8E6BA, FLAGS, 1, 0x80, 0x80),
        (0x8E218, COUNT, 1, 0xE, 0xC),
        (0x8E21E, HDR, 1, 0xD, 0xB),
        (0x8E692, FLAGS, 1, 0x80, 0x80),
        (0x8E6BA, FLAGS, 1, 0x80, 0x80),
    ]
    got1 = [(x["pc"], x["addr"], x["size"], x["old"], x["new"]) for x in nb1]
    ok1 = (r1["phase"] == "spi" and len(r1["regs"]) == 2
           and [x["regs"].get(4) for x in r1["regs"]] == [2, 5]
           and all(x["pc"] == 0x80518 and x["old"] == 0 and x["new"] == 0 for x in bss1)
           and got1 == exp1)
    rep.check("动态 D1：方案 B 46 s stw 0x3F7C6 len4 + reglog 0x8E134：0x8E134 恰 2 次 r4=2/5；"
              "0x8E1DC/0x8E1E2 与 0x8E218/0x8E21E 更新 len/hdr；两次 0x8E692 置 bit7=0x80、"
              "0x8E6BA 保持 0x80；无清除写",
              ok1, {"phase": r1["phase"], "nreg": len(r1["regs"]),
                    "regs4": [x["regs"].get(4) for x in r1["regs"]], "got": got1})
    st["d1"] = {"regs4": [x["regs"].get(4) for x in r1["regs"]], "non_bss": got1}

    # D2 流上下文指针初始化 + cursor + 0x08E648 Z 标志
    r2 = p124.run_case("r134_d2", gate=True, stw_addr=CUR, stw_len=16, stw_max=128,
                       reg_pc="0x8E648", reg_max=4096, runtime=RUNTIME)
    key_pcs = {0x8E1AA, 0x8E1B4, 0x8E1BA, 0x8E458, 0x8E466, 0x8E474,
               0x8E258, 0x8E2D2, 0x8E414}
    seq2 = [(x["pc"], x["addr"], x["old"], x["new"])
            for x in r2["stw"] if x["pc"] in key_pcs]
    exp2 = [
        (0x8E1AA, SRC_BASE, 0, 0x3FD60),
        (0x8E1B4, PTR, 0, SEED),
        (0x8E1BA, CUR, 0, 0x3FD21),
        (0x8E458, CUR, 0x3FD21, 0x3FD22),
        (0x8E466, CUR, 0x3FD22, 0x3FD23),
        (0x8E474, CUR, 0x3FD23, 0x3FD24),
        (0x8E258, CUR, 0x3FD24, 0x3FD20),
        (0x8E1AA, SRC_BASE, 0x3FD60, 0x3FD60),
        (0x8E1B4, PTR, SEED, SEED),
        (0x8E1BA, CUR, 0x3FD20, 0x3FD21),
        (0x8E2D2, CUR, 0x3FD21, 0x3FD22),
        (0x8E414, CUR, 0x3FD22, 0x3FD23),
        (0x8E258, CUR, 0x3FD23, 0x3FD20),
    ]
    ps2 = _ps_at(r2["text"], 0x8E648)
    regs2 = r2["regs"]
    ok2 = (r2["phase"] == "spi" and seq2 == exp2 and len(regs2) == 2
           and all(x["regs"].get(0) == MEM6 and x["regs"].get(9) == FLAGS for x in regs2)
           and len(ps2) == 2 and all((p & 0x04) != 0 for p in ps2))
    rep.check("动态 D2：方案 B 46 s stw 0x3FF8C len16 + reglog 0x8E648：0x8E1AA/0x8E1B4/0x8E1BA "
              "写 0x3FD60/0x3FDF6/0x3FD21；status2 游标 0x3FD21→24→0x3FD20，status5 0x3FD21→23→0x3FD20；"
              "0x8E648 两次 r0=6、r9=0x3F7C9、PS.Z=1",
              ok2, {"ps": [hex(p) for p in ps2], "nreg": len(regs2),
                    "seq_n": len(seq2)})
    st["d2"] = {"ps": ps2, "seq": [(hex(a), hex(b), hex(c), hex(d))
                                   for a, b, c, d in seq2]}

    # D3 源区 0x3FD50..0x3FD5F 全零
    r3 = p124.run_case("r134_d3", gate=True, stw_addr=BUF, stw_len=16, stw_max=128,
                       runtime=RUNTIME)
    other3 = [x for x in r3["stw"] if x["pc"] not in (0x80518, 0x8E19C)]
    zero3 = [x for x in r3["stw"] if x["old"] == 0 and x["new"] == 0]
    n19c = [x for x in r3["stw"] if x["pc"] == 0x8E19C]
    ok3 = (r3["phase"] == "spi" and len(other3) == 0
           and len(zero3) == len(r3["stw"])
           and len(n19c) == 32)
    rep.check("动态 D3：方案 B 46 s stw 0x3FD50 len16：仅 BSS 0x80518（4 条）与 0x8E19C（32 条，"
              "两次 0x8E16E 各清零 16B），全部 old=0/new=0，无任何非零写者",
              ok3, {"n": len(r3["stw"]), "n19c": len(n19c),
                    "other": [(hex(x["pc"]), hex(x["addr"])) for x in other3[:5]]})
    st["d3"] = {"total": len(r3["stw"]), "n19c": len(n19c)}

    # D4 0x3FDF6 无运行期写者、0x8E83C 0 命中
    r4 = p124.run_case("r134_d4", gate=True, stw_addr=SEED, stw_len=12, stw_max=128,
                       reg_pc="0x8E83C", reg_max=4096, runtime=RUNTIME)
    other4 = [x for x in r4["stw"] if x["pc"] != 0x80518
              or x["old"] != 0 or x["new"] != 0]
    ok4 = (r4["phase"] == "spi" and len(r4["stw"]) >= 2
           and len(other4) == 0 and len(r4["regs"]) == 0)
    rep.check("动态 D4：方案 B 46 s stw 0x3FDF6 len12 + reglog 0x8E83C：仅 0x80518 BSS 4B 0→0，"
              "无任何非 BSS/非零写者；0x8E83C 0 次命中",
              ok4, {"n_stw": len(r4["stw"]), "n_reg": len(r4["regs"])})
    st["d4"] = {"n_stw": len(r4["stw"]), "n_reg": len(r4["regs"])}


def summary_pure(rep, st):
    # D1 末态 [0x3F7C9]=0x80；D4 无写者 -> 门必跳过且缓冲仍 0；
    # 反事实：mem6=0（实测路径）skip_692；若 mem6=4 且 ret=0 才 copy_698。
    d1_flags = st["d1"]["non_bss"][-1][4]
    tag_obs, copy_obs = gate_route(0x0, 0)
    tag_alt, copy_alt = gate_route(0x04, 0)
    ok = (d1_flags == 0x80 and st["d4"]["n_reg"] == 0 and st["d4"]["n_stw"] >= 2
          and tag_obs == "skip_692_set_bit7" and copy_obs is False
          and tag_alt == "copy_698" and copy_alt is True
          and copy_src(0x3FD60, 0x0E) == 0x3FD52
          and copy_iters(0x0E) == 13)
    rep.check("动态汇总纯函数 D5：D1 末态 [0x3F7C9]=0x80 且 D4 缓冲 0 命中 → 实测走 skip_692、拷贝关闭；"
              "反事实 mem6=4/ret=0 → copy_698 放行（13 字节取自 0x3FD52 全零源区）",
              ok, {"d1_flags": hex(d1_flags), "obs": tag_obs, "alt": tag_alt})


def main():
    rep = Reporter()
    st = {}
    print("== 静态 ==")
    static_checks(rep, st)
    print("== 动态 ==")
    dynamic_checks(rep, st)
    print("== 汇总 ==")
    summary_pure(rep, st)
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 134,
        "title": "3FDF6 stream source writer and 3F7C9.bit7 gate",
        "passed": rep.passed,
        "failed": rep.failed,
        "state": st,
        "records": rep.records,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\nTOTAL: {rep.passed} PASS / {rep.failed} FAIL")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
