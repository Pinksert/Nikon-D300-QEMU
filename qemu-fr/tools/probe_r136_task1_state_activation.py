#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r136_task1_state_activation.py — Round 136（P1 §1：Task1 状态 1/0x10 六处 sta_tsk(1,·)
激活站点归入五宿主函数，运行期被状态 0 宿主 0x081400 未返回阻塞）

Round 130 遗留：「Task1 状态 1（入口 0x8137C，宿主 0x081B76/0x081BF4 → 步 7）与状态 0x10
（0x083A72）的自然激活源（静态 sta_tsk(1,1) 2 处、sta_tsk(1,0x10) 4 处站点何时执行）」。
本轮静态+动态回答：

  - 六处 sta_tsk(1,·) 站点静态唯一映射到 **5 个宿主函数**：
      0x82384 / 0x823B8（状态 1）  → 宿主 0x82334..0x823C0（68 条，唯一 ret 0x823C0）
      0x84EB6（状态 0x10）         → 宿主 0x84900..0x84F38（661 条，唯一 ret 0x84F38）
      0x85998（状态 0x10）         → 宿主 0x85958..0x8599E（33 条，唯一 ret 0x8599E）
      0x86CF6（状态 0x10）         → 宿主 0x86CAA..0x86CFC（37 条，唯一 ret 0x86CFC）
      0x86D4A（状态 0x10）         → 宿主 0x86CFE..0x86D50（37 条，唯一 ret 0x86D50）
    0x84BCC 不是独立入口，而是宿主 0x84900 内 0x84A56 ldi + 0x84A5A jmp r12 的尾跳目标；
    它在 0x84EBA/0x84EC4/0x84ECE 按 r8 位调用 0x86CAA/0x86CFE/0x85958。
  - 唯一调用入口（静态 refs 普查，无其它 ldi:20/rel12/branch 引用）：
      0x82334 ← 0x8083A ldi + 0x8083E call（周期派发器 0x80522 的 0x80824 槽，外层
      ((r8+31)&63)==0，内层 [0x3F40C]&0x02（bit1）门）
      0x84900 ← 0x80864 ldi + 0x80868 call（同槽内层 [0x3F40C]&0x20（bit5）门）
      0x85958 ← 0x84EE2 + 0x84EE6；0x86CAA ← 0x84EBE + 0x84EC2；0x86CFE ← 0x84EC8 + 0x84ECC
  - Task1 状态 0 宿主 0x081400 体内含 11 处 wai_flg(svc -46)：0x81490(3,0x2000,2)、
    0x8157C(9,0x400,2)、0x8159E(9,0x40100,0)、0x815C6(9,0xE000,2)、0x81622(4,0x2000,2)、
    0x81654(9,0x1000,2)、0x81680(9,0x100,2)、0x81700(9,0x800,2)、0x81720(4,0x800,2)、
    0x81732(9,0x200,2)、0x818B8(9,0x60,2)。分发器 0x81360 call 0x81400 后返回点 0x81362：
    0x81362 mov r9,r0 + 0x81364 add #1,r0 + 0x81366 btstl #4,r0 + 0x81368 bne→0x81374；
    取真分支 0x81374 call 0x81A2C + 置 r8=1 后落入 0x8137C（状态 1 分支），取假分支调用
    0x818C4、0x8199A、0x819EA；0x8199A 内 0x819DE/0x819E2 对 [0x3F40C] 执行 borl #2（置 bit1），
    正是周期派发器 0x80836 调用宿主 0x82334 的门。故无论哪条分支，状态 1/0x10 激活站点都要求
    0x81400 先返回。
  - 纯函数：FR80 位掩码、周期派发器 0x80824 门、Task1 状态 0 调用后分支、0x84900 尾跳三元
    门、三个 0x10 宿主内部位门；全部非恒真。
  - 动态（真实双机，只读既有默认关 fr-cpu.stw-* / reglog）：
      纯默认 30 s：reglog 0x81362（call 0x81400 返回点）0 次；stw 0x3F40C len4 无任何对
        0x3F40C 的非零写（仅 BSS 0x80518 0→0 等）→ [0x3F40C] bit1/bit5 保持 0；
        reglog 0x8157C 恰 1 次且 r5=9/r6=0x400/r7=2/r12=0xFFFFFFD2 → 状态 0 宿主停在首个
        wait 门 wai_flg(9,0x400,2)（0x815C6 之后的 G1/G2/G3/0x81700 未到）。
      方案 B 42 s（A 侧 G1+G2 evtat + B 侧 SPI gate）：reglog 0x81362 仍 0 次（与 Round 135
        0x81700 阻塞相容）；reglog 0x82384（状态 1 站点）0 次；reglog 0x84EB6（状态 0x10 站点）0 次。
    → 状态 1/0x10 的 6 个 sta_tsk 站点并非缺自然事件源；根因是状态 0 宿主 0x81400 尚未返回。

诚实边界：SPI_GATE/G1/G2 为既有默认关诊断旋钮；本轮纯取证未改 C/H、未新增环境变量、默认路径
逐字节零改动、不伪造上游事件；状态 0 宿主内部各 wait 门的自然事件源仍是后续 Round 对象。

退出码：0 全部 PASS；1 有 FAIL。
"""
import json
import os
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))

import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    QEMU = str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r136_task1_state_activation"
JSON_OUT = ART / "r136_task1_state_activation.json"

A_BASE = 0x80000
RUNTIME_DEFAULT = 30.0
RUNTIME_PLANB = 42.0

STA1 = [(0x82384, 1), (0x823B8, 1), (0x84EB6, 0x10), (0x85998, 0x10),
        (0x86CF6, 0x10), (0x86D4A, 0x10)]
HOSTS = {
    0x82334: (0x823C0, 68, [0x82384, 0x823B8]),
    0x84900: (0x84F38, 661, [0x84EB6]),
    0x85958: (0x8599E, 33, [0x85998]),
    0x86CAA: (0x86CFC, 37, [0x86CF6]),
    0x86CFE: (0x86D50, 37, [0x86D4A]),
}
HOST_REFS = {
    0x82334: [(0x8083A, 0x8083E, "call")],
    0x84900: [(0x80864, 0x80868, "call")],
    0x85958: [(0x84EE2, 0x84EE6, "call")],
    0x86CAA: [(0x84EBE, 0x84EC2, "call")],
    0x86CFE: [(0x84EC8, 0x84ECC, "call")],
}
EXPECTED_WAITS = {
    0x81490: (3, 0x2000, 2),
    0x8157C: (9, 0x400, 2),
    0x8159E: (9, 0x40100, 0),
    0x815C6: (9, 0xE000, 2),
    0x81622: (4, 0x2000, 2),
    0x81654: (9, 0x1000, 2),
    0x81680: (9, 0x100, 2),
    0x81700: (9, 0x800, 2),
    0x81720: (4, 0x800, 2),
    0x81732: (9, 0x200, 2),
    0x818B8: (9, 0x60, 2),
}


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


def fr80_mask(mn, u4):
    if mn == "bandh":
        return ((u4 << 4) | 0x0F) & 0xFF
    if mn == "bandl":
        return (u4 | 0xF0) & 0xFF
    if mn.endswith("h"):
        return (u4 << 4) & 0xFF
    return u4 & 0xFF


def periodic_dispatch(r8, f40c):
    """0x80522 周期槽 0x80824..0x80878 的五路 [0x3F40C] 位门。"""
    if ((r8 + 31) & 0x3F) != 0:
        return []
    out = []
    if f40c & fr80_mask("btstl", 2):
        out.append(0x82334)
    if f40c & fr80_mask("btstl", 4):
        out.append(0x9771A)
    if f40c & fr80_mask("btstl", 8):
        out.append(0x87736)
    if f40c & fr80_mask("btsth", 2):
        out.append(0x84900)
    if f40c & fr80_mask("btsth", 4):
        out.append(0xAC9E2)
    return out


def state0_post_call(ret9):
    """0x81362..0x81376：call 0x81400 返回后按 r9 第 2 位分支。"""
    if ((ret9 + 1) & 0x04) != 0:
        return {"state": 1, "calls": [0x81A2C], "sets_f40c_bit1": False}
    return {"state": 0, "calls": [0x818C4, 0x8199A, 0x819EA], "sets_f40c_bit1": True}


def host84900_callees(r8, v45575):
    """0x84BCC 尾跳路径 0x84EBA/0x84EC4/0x84ECE/0x84ED6/0x84EDE 对三个 0x10 宿主的选择。"""
    out = []
    if r8 & 0x02:
        out.append(0x86CAA)
    if r8 & 0x04:
        out.append(0x86CFE)
    if (r8 & 0x08) or (v45575 & 0x40) or (v45575 & 0x20):
        out.append(0x85958)
    return out


def gate_85958(v73, val, v82):
    return (v73 & 0x20) == 0 and val == 0x10 and (v82 & 0x01) != 0


def gate_86caa(v73, val, v83, v7e):
    return (v73 & 0x80) == 0 and val == 0x10 and (v83 & 0x40) != 0 and (v7e & 0x40) != 0


def gate_86cfe(v73, val, v84, v7e):
    return (v73 & 0x40) == 0 and val == 0x10 and (v84 & 0x40) != 0 and (v7e & 0x40) != 0


def _fw(path):
    return bytearray(open(path, "rb").read())


def _rel(sites, idx, pc):
    return p129.rel_target(pc, sites[idx[pc]][3], sites[idx[pc]][2])


def static_checks(rep, st, fw, sites, idx):
    rep.check("静态 S0：A 镜像线性解码 233072 条", len(sites) == 233072, {"n": len(sites)})

    sta1 = []
    for i, s in enumerate(sites):
        if p129.svc_of_int(sites, i) == -23:
            pre = p129.ldi_pre(sites, i, 14)
            if pre.get(4) == 1:
                sta1.append((s[0], pre.get(5)))
    rep.check("静态 S1：全镜像 sys_sta_tsk(R4=1,R5=imm) 恰 6 处 == [0x82384,0x823B8 传 1；"
              "0x84EB6,0x85998,0x86CF6,0x86D4A 传 0x10]，无传 0 站点", sta1 == STA1,
              {"sta1": [[hex(a), hex(b)] for a, b in sta1]})
    st["sta1"] = [[hex(a), hex(b)] for a, b in sta1]

    mapping = {}
    host_ok = True
    host_info = {}
    for start, (ret_pc, body_len, want_sites) in HOSTS.items():
        body = sites[idx[start]:idx[ret_pc] + 1]
        rets = [s[0] for s in body if s[1] in ("ret", "ret:d")]
        got_sites = [pc for pc, _ in STA1 if start <= pc <= ret_pc]
        ok = (len(body) == body_len and rets == [ret_pc] and got_sites == want_sites)
        host_ok = host_ok and ok
        host_info[hex(start)] = {"ret": hex(ret_pc), "len": len(body),
                                 "sites": [hex(x) for x in got_sites], "rets": [hex(x) for x in rets]}
        for pc in got_sites:
            mapping[pc] = start
    rep.check("静态 S2：6 站点 → 5 宿主（0x82334[2]、0x84900[1]、0x85958[1]、0x86CAA[1]、"
              "0x86CFE[1]）；各宿主体长 68/661/33/37/37 且唯一 ret 分别 0x823C0/0x84F38/0x8599E/"
              "0x86CFC/0x86D50", host_ok and len(mapping) == 6 and
              sorted(set(mapping.values())) == sorted([0x82334, 0x84900, 0x85958, 0x86CAA, 0x86CFE]),
              {"hosts": host_info, "mapping": {hex(k): hex(v) for k, v in mapping.items()}})
    st["hosts"] = host_info

    # 调用者引用普查 + 0x84BCC 尾跳
    refs_ok = True
    refs_out = {}
    for target, expected in HOST_REFS.items():
        got = []
        for i, s in enumerate(sites):
            if s[1] == "ldi:20" and s[2].get("i20") == target:
                nx = sites[idx[s[0]] + 1] if idx[s[0]] + 1 < len(sites) else None
                got.append((s[0], nx[0] if nx else 0, nx[1].split(":")[0] if nx else ""))
            if s[1] in ("call", "call:d", "jmp") and "rel12" in s[2]:
                if p129.rel_target(s[0], s[3], s[2]) == target:
                    got.append((s[0], 0, "rel12"))
            if s[1].startswith(("b", "bra")) and "rel9" in s[2]:
                if p129.rel_target(s[0], s[3], s[2]) == target:
                    got.append((s[0], 0, "branch"))
        refs_out[hex(target)] = [[hex(a), hex(b), c] for a, b, c in got]
        refs_ok = refs_ok and got == expected
    tail_ok = (sites[idx[0x84A56]][1] == "ldi:20" and sites[idx[0x84A56]][2].get("i20") == 0x84BCC
               and sites[idx[0x84A5A]][1] == "jmp" and sites[idx[0x84A5A]][2].get("ri") == 12
               and 0x84900 < 0x84BCC < 0x84F38)
    rep.check("静态 S2b：五宿主唯一调用点 == 0x8083A/0x8083E、0x80864/0x80868、0x84EE2/0x84EE6、"
              "0x84EBE/0x84EC2、0x84EC8/0x84ECC；0x84BCC 为宿主 0x84900 内 0x84A56 ldi + "
              "0x84A5A jmp r12 尾跳目标（非独立入口）", refs_ok and tail_ok,
              {"refs": refs_out, "tail": tail_ok})
    st["refs"] = refs_out

    # 周期派发器 0x80824 门
    ins = lambda a: sites[idx[a]]
    i24, i26, i28, i2a, i2c, i2e, i30 = (ins(a) for a in
        (0x80824, 0x80826, 0x80828, 0x8082A, 0x8082C, 0x8082E, 0x80830))
    i32, i36, i38, i3a, i3e = (ins(a) for a in (0x80832, 0x80836, 0x80838, 0x8083A, 0x8083E))
    i5c, i60, i62, i64, i68 = (ins(a) for a in (0x8085C, 0x80860, 0x80862, 0x80864, 0x80868))
    per_ok = (
        i24[1] == "ldi:8" and i24[2].get("i8") == 31 and i24[2].get("ri") == 0
        and i26[1] == "add" and i26[2].get("rj") == 8 and i26[2].get("ri") == 0
        and i28[1] == "ldi:8" and i28[2].get("i8") == 63 and i28[2].get("ri") == 1
        and i2a[1] == "and" and i2a[2].get("rj") == 1 and i2a[2].get("ri") == 0
        and i2e[1] == "cmp" and i2e[2].get("u4") == 0 and i2e[2].get("ri") == 0
        and i30[1] == "bne" and _rel(sites, idx, 0x80830) == 0x8087A
        and i32[1] == "ldi:20" and i32[2].get("i20") == 0x3F40C and i32[2].get("ri") == 0
        and i36[1] == "btstl" and i36[2].get("u4") == 2 and i36[2].get("ri") == 0
        and i38[1] == "beq" and _rel(sites, idx, 0x80838) == 0x80840
        and i3a[1] == "ldi:20" and i3a[2].get("i20") == 0x82334 and i3a[2].get("ri") == 12
        and i3e[1] == "call" and i3e[2].get("ri") == 12
        and i5c[1] == "ldi:20" and i5c[2].get("i20") == 0x3F40C and i5c[2].get("ri") == 0
        and i60[1] == "btsth" and i60[2].get("u4") == 2 and i60[2].get("ri") == 0
        and i62[1] == "beq" and _rel(sites, idx, 0x80862) == 0x8086A
        and i64[1] == "ldi:20" and i64[2].get("i20") == 0x84900 and i64[2].get("ri") == 12
        and i68[1] == "call" and i68[2].get("ri") == 12
    )
    rep.check("静态 S3：周期派发器 0x80824 外层 ((r8+31)&63)==0（0x8082E cmp #0 + 0x80830 bne→0x8087A）+ "
              "五路 [0x3F40C] 门；bit1（0x80836 btstl #2）→0x8083A/0x8083E call 0x82334；bit5（0x80860 "
              "btsth #2）→0x80864/0x80868 call 0x84900", per_ok,
              {"per": per_ok, "t30": hex(_rel(sites, idx, 0x80830) or 0),
               "t62": hex(_rel(sites, idx, 0x80862) or 0)})

    # Task1 状态0 call 返回点分支 + 0x8199A 写 [0x3F40C] bit1
    c60, m62, a64, b66, b68 = (ins(a) for a in (0x81360, 0x81362, 0x81364, 0x81366, 0x81368))
    c6a, c6c, c6e, c74, l76, c78, c7c = (ins(a) for a in
        (0x8136A, 0x8136C, 0x8136E, 0x81374, 0x81376, 0x81378, 0x8137C))
    dde, de2 = ins(0x819DE), ins(0x819E2)
    disp_ok = (
        c60[1] == "call" and p129.rel_target(c60[0], c60[3], c60[2]) == 0x81400
        and m62[1] == "mov" and m62[2].get("rj") == 9 and m62[2].get("ri") == 0
        and a64[1] == "add" and a64[2].get("u4") == 1 and a64[2].get("ri") == 0
        and b66[1] == "btstl" and b66[2].get("u4") == 4 and b66[2].get("ri") == 0
        and b68[1] == "bne" and _rel(sites, idx, 0x81368) == 0x81374
        and p129.rel_target(c6a[0], c6a[3], c6a[2]) == 0x818C4
        and p129.rel_target(c6c[0], c6c[3], c6c[2]) == 0x8199A
        and p129.rel_target(c6e[0], c6e[3], c6e[2]) == 0x819EA
        and p129.rel_target(c74[0], c74[3], c74[2]) == 0x81A2C
        and l76[1] == "ldi:8" and l76[2].get("i8") == 1 and l76[2].get("ri") == 8
        and c78[1] == "cmp" and c78[2].get("u4") == 1 and c78[2].get("ri") == 8
        and p129.rel_target(c7c[0], c7c[3], c7c[2]) == 0x81AE2
        and dde[1] == "ldi:20" and dde[2].get("i20") == 0x3F40C and dde[2].get("ri") == 0
        and de2[1] == "borl" and de2[2].get("u4") == 2 and de2[2].get("ri") == 0
        and 0x8199A <= 0x819DE <= 0x819E6
    )
    rep.check("静态 S4：Task1 状态0 分发器 0x81360 call 0x81400 → 返回点 0x81362 mov r9,r0 + add #1 + "
              "btstl #4（(r9+1)&4）：真→0x81374 call 0x81A2C + ldi 1,r8 落入 0x8137C call 0x81AE2（状态1）；"
              "假→call 0x818C4 + 0x8199A + 0x819EA，其中 0x8199A 的 0x819DE/0x819E2 borl #2 置 "
              "[0x3F40C].bit1（周期派发器调 0x82334 的门）", disp_ok,
              {"disp": disp_ok, "t68": hex(_rel(sites, idx, 0x81368) or 0)})

    # 状态0 宿主 0x81400 wait 门普查
    waits = {}
    for i in range(idx[0x81400], idx[0x818C4]):
        s = sites[i]
        if s[1] == "int" and p129.svc_of_int(sites, i) == -46:
            pre = p129.ldi_pre(sites, i, 16)
            waits[s[0]] = (pre.get(5), pre.get(6), pre.get(7))
    rep.check("静态 S5：状态0 宿主 0x81400 体内恰 11 处 wai_flg(svc -46) == 期望表（0x8157C 首 wait "
              "为 wai_flg(9,0x400,2)，另含 G1 0x81622(4,0x2000,2)/G2 0x81654(9,0x1000,2)/G3 "
              "0x81680(9,0x100,2)/0x81700(9,0x800,2)/0x818B8(9,0x60,2)）", waits == EXPECTED_WAITS,
              {"n": len(waits), "diff": {hex(k): v for k, v in waits.items() if EXPECTED_WAITS.get(k) != v}})
    st["waits"] = {hex(k): list(v) for k, v in waits.items()}

    # 三个 0x10 宿主内部位门指令核验
    g_ok = (
        ins(0x8596E)[1] == "btsth" and ins(0x8596E)[2].get("u4") == 2
        and ins(0x8597E)[1] == "btstl" and ins(0x8597E)[2].get("u4") == 1
        and ins(0x86CD0)[1] == "btsth" and ins(0x86CD0)[2].get("u4") == 4
        and ins(0x86CD8)[1] == "btsth" and ins(0x86CD8)[2].get("u4") == 4
        and ins(0x86D24)[1] == "btsth" and ins(0x86D24)[2].get("u4") == 4
        and ins(0x86D2C)[1] == "btsth" and ins(0x86D2C)[2].get("u4") == 4
    )
    rep.check("静态 S6：三个 0x10 宿主内部位门指令 == 0x8596E btsth #2(0x20)/0x8597E btstl #1(0x01)、"
              "0x86CD0+0x86CD8 btsth #4(0x40)、0x86D24+0x86D2C btsth #4(0x40)", g_ok, {"g": g_ok})

    # 纯函数真值
    slot_zero = sum(1 for r8 in range(256) if ((r8 + 31) & 0x3F) == 0)
    pd_ok = (
        slot_zero == 4
        and periodic_dispatch(0x01, 0xFF) == []
        and periodic_dispatch(0x21, 0x00) == []
        and periodic_dispatch(0x21, 0x02) == [0x82334]
        and periodic_dispatch(0x21, 0x20) == [0x84900]
        and periodic_dispatch(0x21, 0x22) == [0x82334, 0x84900]
        and periodic_dispatch(0x61, 0x62) == [0x82334, 0x84900, 0xAC9E2]
    )
    rep.check("纯函数 S7：fr80_mask + periodic_dispatch —— 256 个 r8 中恰 4 个满足槽条件；"
              "0x21/0x61 配 f40c=0 无调用；f40c=0x02→[0x82334]、0x20→[0x84900]、0x22→两宿主；"
              "0x62 另含 bit6→[0x82334,0x84900,0xAC9E2]；槽外 r8=0x01 即使 f40c=0xFF 也无调用（非恒真）",
              pd_ok, {"slot": slot_zero})

    post = [state0_post_call(v) for v in range(256)]
    n_true = sum(1 for x in post if x["state"] == 1)
    p_ok = (n_true == 128 and post[0]["state"] == 0 and post[0]["sets_f40c_bit1"] is True
            and post[0]["calls"] == [0x818C4, 0x8199A, 0x819EA]
            and post[3]["state"] == 1 and post[3]["calls"] == [0x81A2C]
            and post[3]["sets_f40c_bit1"] is False and post[7]["state"] == 0)
    rep.check("纯函数 S8：state0_post_call —— 256 个 r9 中恰 128 真/128 假；r9=0→假分支 "
              "[0x818C4,0x8199A,0x819EA] 并置 [0x3F40C].bit1；r9=3→真分支 [0x81A2C] 且 r8=1", p_ok,
              {"true": n_true, "p0": post[0], "p3": post[3]})

    tail = [host84900_callees(r8, v) for r8 in (0x00, 0x02, 0x04, 0x08)
            for v in (0x00, 0x20, 0x40)]
    t_ok = (tail[0] == [] and host84900_callees(0x02, 0) == [0x86CAA]
            and host84900_callees(0x04, 0) == [0x86CFE]
            and host84900_callees(0x08, 0) == [0x85958]
            and host84900_callees(0x00, 0x20) == [0x85958]
            and host84900_callees(0x00, 0x40) == [0x85958]
            and host84900_callees(0x06, 0) == [0x86CAA, 0x86CFE])
    rep.check("纯函数 S9：host84900_callees —— 0x84BCC 尾路径按 r8 bit1/bit2/bit3 或 [0x45575] bit5/bit6 "
              "选 0x86CAA/0x86CFE/0x85958（3 路可组合，非恒真）", t_ok, {"samples": tail[:4]})

    c859 = sum(1 for v73 in (0, 0x20) for val in (0x10, 0x0F, 0x11)
               for v82 in (0, 1) if gate_85958(v73, val, v82))
    ccaa = sum(1 for v73 in (0, 0x80) for val in (0x10, 0)
               for v83 in (0, 0x40) for v7e in (0, 0x40) if gate_86caa(v73, val, v83, v7e))
    cfe = sum(1 for v73 in (0, 0x40) for val in (0x10, 0)
              for v84 in (0, 0x40) for v7e in (0, 0x40) if gate_86cfe(v73, val, v84, v7e))
    g_tt = (c859 == 1 and ccaa == 1 and cfe == 1
            and gate_85958(0, 0x10, 1) and not gate_85958(0x20, 0x10, 1)
            and gate_86caa(0, 0x10, 0x40, 0x40) and not gate_86caa(0, 0x10, 0, 0x40)
            and gate_86cfe(0, 0x10, 0x40, 0x40) and not gate_86cfe(0x40, 0x10, 0x40, 0x40))
    rep.check("纯函数 S10：三个 0x10 宿主内部门真值表非恒真 —— gate_85958 12 例 1 真、"
              "gate_86caa 16 例 1 真、gate_86cfe 16 例 1 真", g_tt,
              {"c859": c859, "ccaa": ccaa, "cfe": cfe})


# ---------------- 动态 ----------------

def _run(label, planb=False, stw_addr=None, stw_len=0, stw_max=64,
         reg_pc=None, reg_max=8, runtime=RUNTIME_DEFAULT):
    ag = list(p124.GL_G1G2) if planb else []
    if stw_addr is not None:
        ag += ["-global", f"fr-cpu.stw-addr=0x{stw_addr:X}",
               "-global", f"fr-cpu.stw-len={stw_len}",
               "-global", f"fr-cpu.stw-max={stw_max}"]
    if reg_pc is not None:
        ag += ["-global", f"fr-cpu.reglog-on-pc=0x{reg_pc:X}",
               "-global", f"fr-cpu.reglog-max={reg_max}"]
    b = p124.SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=runtime, reg_pc="0x0AD316",
                             a_globals=ag, watch_a=p124.W_DIAG,
                             b_tx_irq_spi_gate=planb)
    r = b.run(label=label)
    at = open(r["a_log"], errors="replace").read()
    stw, regs = [], []
    for line in at.splitlines():
        m = p124.STW_RE.search(line)
        if m:
            stw.append({"pc": int(m.group(1), 16), "addr": int(m.group(2), 16),
                        "size": int(m.group(3)), "old": int(m.group(4), 16),
                        "new": int(m.group(5), 16), "steps": int(m.group(6))})
        m = p124.REG_RE.search(line)
        if m:
            regs.append({"pc": int(m.group(1), 16), "ps": int(m.group(2), 16),
                         "n": int(m.group(4)), "steps": int(m.group(5)),
                         "regs": {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}})
    return {"phase": r.get("phase"), "b_count": int(r.get("b_count", 0)),
            "stw": stw, "regs": regs}


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # D1 纯默认：状态0 宿主返回点 0x81362 0 次 + [0x3F40C] 无非零写
    r = _run("r136_d1", planb=False, stw_addr=0x3F40C, stw_len=4, stw_max=64,
             reg_pc=0x81362, reg_max=8, runtime=RUNTIME_DEFAULT)
    stw = r["stw"]
    nonzero_f40c = [x for x in stw if x["addr"] == 0x3F40C and x["new"] != 0]
    bss = [x for x in stw if x["pc"] == 0x080518 and x["addr"] == 0x3F40C
           and x["size"] == 4 and x["old"] == 0 and x["new"] == 0]
    ok1 = (r["phase"] == "spi" and r["b_count"] >= 60 and len(r["regs"]) == 0
           and len(bss) >= 1 and len(nonzero_f40c) == 0)
    rep.check("动态 D1（纯默认 30 s）：reglog 0x81362 0 次（0x81360 call 0x81400 从未返回）；"
              "stw 0x3F40C len4 仅 BSS 0x80518 4B 0→0 等，无任何 addr=0x3F40C 非零写 → "
              "[0x3F40C] bit1/bit5 保持 0", ok1,
              {"phase": r["phase"], "b_count": r["b_count"], "nreg": len(r["regs"]),
               "nstw": len(stw), "nonzero": [(hex(x["pc"]), hex(x["new"])) for x in nonzero_f40c],
               "stw_pcs": [hex(x["pc"]) for x in stw]})
    out["d1"] = {"phase": r["phase"], "b_count": r["b_count"], "nreg": len(r["regs"]),
                 "stw": [[hex(x["pc"]), hex(x["addr"]), x["size"], x["old"], x["new"]]
                         for x in stw]}

    # D2 纯默认：状态0 首个阻塞 wait 0x8157C
    r = _run("r136_d2", planb=False, reg_pc=0x8157C, reg_max=8, runtime=RUNTIME_DEFAULT)
    g = r["regs"][0]["regs"] if r["regs"] else {}
    ok2 = (r["phase"] == "spi" and r["b_count"] >= 60 and len(r["regs"]) == 1
           and g.get(5) == 9 and g.get(6) == 0x400 and g.get(7) == 2
           and g.get(12) == 0xFFFFFFD2)
    rep.check("动态 D2（纯默认 30 s）：reglog 0x8157C 恰 1 次，r5=9/r6=0x400/r7=2/r12=0xFFFFFFD2 "
              "= wai_flg(9,0x400,2) —— 状态0 宿主首个 wait 门", ok2,
              {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"]),
               "r5": g.get(5), "r6": g.get(6), "r7": g.get(7), "r12": g.get(12)})
    out["d2"] = {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"]),
                 "r5": g.get(5), "r6": g.get(6), "r7": g.get(7), "r12": g.get(12)}

    # D3 方案 B：状态0 宿主返回点仍 0 次
    r = _run("r136_d3", planb=True, reg_pc=0x81362, reg_max=8, runtime=RUNTIME_PLANB)
    ok3 = r["phase"] == "spi" and r["b_count"] >= 300 and len(r["regs"]) == 0
    rep.check("动态 D3（方案 B 42 s）：reglog 0x81362 仍 0 次 → 即使 A 侧 G1+G2 注入与 B 侧 SPI gate，"
              "状态0 宿主 0x81400 仍未返回（与 Round 135 的 0x81700 阻塞相容）", ok3,
              {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"])})
    out["d3"] = {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"])}

    # D4 方案 B：状态 1 激活站点 0x82384 0 次
    r = _run("r136_d4", planb=True, reg_pc=0x82384, reg_max=8, runtime=RUNTIME_PLANB)
    ok4 = r["phase"] == "spi" and r["b_count"] >= 300 and len(r["regs"]) == 0
    rep.check("动态 D4（方案 B 42 s）：reglog 0x82384（宿主 0x82334 状态 1 sta_tsk(1,1) 站点）0 次 → "
              "周期派发器未因 [0x3F40C].bit1=0 调用 0x82334", ok4,
              {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"])})
    out["d4"] = {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"])}

    # D5 方案 B：状态 0x10 站点 0x84EB6 0 次
    r = _run("r136_d5", planb=True, reg_pc=0x84EB6, reg_max=8, runtime=RUNTIME_PLANB)
    ok5 = r["phase"] == "spi" and r["b_count"] >= 300 and len(r["regs"]) == 0
    rep.check("动态 D5（方案 B 42 s）：reglog 0x84EB6（宿主 0x84900 状态 0x10 sta_tsk(1,0x10) 站点）0 次 → "
              "周期派发器未因 [0x3F40C].bit5=0 调用 0x84900，其尾路径 0x84BCC/0x86CAA/0x86CFE/0x85958 亦不可达",
              ok5, {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"])})
    out["d5"] = {"phase": r["phase"], "b_count": r["b_count"], "n": len(r["regs"])}

    ok_sum = (out["d1"]["nreg"] == 0 and len(out["d1"]["stw"]) >= 1
              and all(x[4] == 0 for x in out["d1"]["stw"] if x[1] == 0x3F40C)
              and out["d2"]["n"] == 1 and out["d2"]["r6"] == 0x400
              and out["d3"]["n"] == 0 and out["d4"]["n"] == 0 and out["d5"]["n"] == 0)
    rep.check("纯函数汇总：D1 返回点 0 命中且 [0x3F40C] 无非零写 + D2 首个 wait 0x8157C 恰 1 次 + "
              "D3 方案 B 返回点仍 0 + D4 状态 1 站点 0 + D5 状态 0x10 站点 0 → 根因 = 状态0 宿主未返回",
              ok_sum, {"d1_n": out["d1"]["nreg"], "d2_n": out["d2"]["n"], "d3_n": out["d3"]["n"],
                       "d4_n": out["d4"]["n"], "d5_n": out["d5"]["n"]})


def main():
    rep = Reporter()
    st, out = {}, {}
    fw = _fw(FWA)
    sites = p129.load_sites(fw, A_BASE)
    idx = {s[0]: i for i, s in enumerate(sites)}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st, fw, sites, idx)
    print("== 动态核验（纯默认 30 s ×2 + 方案 B 42 s ×3，只读 stw/reglog）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 136,
        "source": "KNOWN_ISSUES.md §1 P1 — Task1 state 1/0x10 activation sites: 6 sys_sta_tsk(1,·) "
                  "sites [0x82384,0x823B8 -> state1; 0x84EB6,0x85998,0x86CF6,0x86D4A -> state0x10] "
                  "map to 5 host functions (0x82334, 0x84900, 0x85958, 0x86CAA, 0x86CFE); unique callers "
                  "are periodic dispatcher 0x80824 gates ([0x3F40C]&0x02 -> 0x82334; &0x20 -> 0x84900) "
                  "and 0x84900 tail path 0x84BCC -> 0x86CAA/0x86CFE/0x85958; Task1 dispatcher 0x81360 "
                  "call 0x81400 returns at 0x81362, false branch calls 0x8199A whose 0x819DE/0x819E2 "
                  "borl #2 sets [0x3F40C].bit1; state0 host contains 11 wai_flg sites incl first wait "
                  "0x8157C(9,0x400,2); runtime pure default 30 s: 0x81362 0 hits, [0x3F40C] never "
                  "written nonzero, 0x8157C 1 hit wai_flg(9,0x400,2); plan B 42 s: 0x81362 0 hits, "
                  "0x82384 0 hits, 0x84EB6 0 hits -> root cause is state0 host not returning",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())