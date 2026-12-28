#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r130_task1_dispatch_hosts.py — Round 130（P1 §1：39 个步骤 handler 调用点的宿主归属与 Task1
状态分发器 0x08133A 路由：18 宿主分属 Task1×7 / Task2×4 / Task11×6 / Task12×1；Task1 仅以 r8=0 激活一次）

Round 129 把 21 个步骤 handler（24 个 sta_tsk(4,param) 站点）与 39 个 ldi:20 调用点登记完毕，遗留问题：
「39 个调用点落在哪些函数里、这些函数属于哪个任务、为什么本窗口只有步 3/步 9 被调用」。本轮回答：

  - 宿主归属（静态）：以全镜像 rel12 call 目标 + 任务表 13 条记录入口为已知函数起点，39 个调用点归入
    **18 个宿主函数**（计数 6,2,1,1,1,1,8 | 3,2,2,3 | 1,1,1,1,1,1 | 3）：
      Task1（k=1 记录 0xFE020 入口 0x08133A，7 个宿主）：0x081400(6) 0x0818C4(2) 0x08199A(1) 0x081A2C(1)
             0x081B76(1) 0x081BF4(1) 0x081EE6(8)
      Task2（k=2 记录入口 0x089632，4 个宿主）：0x08AE2C(3) 0x08AEB0(2) 0x08AF40(2) 0x08AFC8(3)
      Task11（k=11 记录入口 0x0DB386，6 个宿主）：0x0DB6A0(1) 0x0DB8EC(1) 0x0DC37E(1) 0x0DC994(1)
             0x0DCAB0(1) 0x0DD068(1)
      Task12（k=12 记录入口 0x0E3094，1 个宿主）：0x0E3094(3)
    18 个宿主覆盖 18 个互异 handler 函数（步 0x01,0x02,0x03,0x07,0x08,0x09,0x0A,0x0C,0x0D,0x32,0x33,0x34,
    0x35,0x64,0x97,0x98,0x99,0x9A），未覆盖的 3 个 handler **恰为** Round 129 的零调用点函数
    0x08C8A0(步5) / 0x08CEA0(步0x96) / 0x08D050(步0x0E)。
  - Task1 入口与分发器（静态）：0x08133A 即任务表 k=1 记录入口（32 位字全镜像仅 0xFE020 一处）；函数体
    `[0x08133A, 0x0813FE]` 90 条、唯一 ret 0x0813FE；19 处调用/装载：rel12 直接 call 11 处
    （0x81360→0x081400、0x8136A→0x0818C4、0x8136C/0x813B4→0x08199A、0x8136E/0x813B6→0x0819EA、
    0x81374→0x081A2C、0x8137C→0x081AE2、0x81384/0x81390→0x081B0C、0x81388→0x081B2A）+ ldi:20 8 处
    （0x81354/0x813D8→0x081302、0x8137E→0x081D30、0x813A0→0x081F3A、0x813A6→0x087FE8、
    0x813AE→0x081FE2、0x813BC→0x0820DE、0x813E8→0x083A72）。
    首层状态路由（纯函数 `state_route(r8)`，由 0x8134C/0x8134E/0x81350 与 0x8135C/0x8135E 与
    0x81378/0x8137A 三条比较链派生）：r8>=0x10 → 0x813E2（==0x10 时 0x83A72，>0x10 仅尾段）；
    r8==0 → 0x81400；r8==1 → 0x81AE2；其余（0x02..0x0F）直落尾段（无直接宿主）。
  - Task1 静态激活参数（静态）：全镜像 `sys_sta_tsk(R4=1,R5=imm)` 恰 6 处，R5 立即数序列
    `[0x01,0x01,0x10,0x10,0x10,0x10]`（0x82384/0x823B8 传 1；0x84EB6/0x85998/0x86CF6/0x86D4A 传 0x10），
    **无任何静态站点传 0** → 状态 0 只能来自首次/非 sta_tsk 激活路径（任务表 k=1 记录 field[4]=0x00020004）。
  - 状态 0 宿主 0x081400 的步处理器路由（静态）：0x8153A/0x8153C/0x81542 先 `sys_sta_tsk(9,1)`
    （R4=9,R5=1），随后 0x81544/0x8154C 无条件步 3 handler（0x08C7BE）双调用；步 9 handler（0x08C818）
    有 2 对站点：① 0x815F2/0x815FA 受 0x815D2/0x815E0 的 `[r14-4]==0x4000 / ==0x8000` 判断门控（任一相等
    即跳过到 0x81604）；② 0x81662/0x8166A 前导 `0x81660 bandl #0xD,r10`，之后 0x8169E/0x816A2
    `call 0x082E2A`（KNOWN_ISSUES §1 记录的 0x82E2A 条件分支调用点即此处）。
  - 动态（真实双机，只读 `fr-cpu.reglog-*`，默认关无写入）：
      纯默认 35 s（phase=spi，b_count≤200）：P1 0x08133A 恰 1 次 r4=0；P2 宿主 0x081400 恰 1 次；
        P3 状态 1 分支 0x08137C 0 次；P4 状态 0x10 分支 0x0813E8 0 次。
      方案 B+G1+G2 46 s（phase=spi，b_count≥300）：G1 宿主 0x081400 仍恰 1 次；G2 0x81544（步 3 对#1）
        恰 1 次；G3 0x81662（步 9 对#2）恰 1 次；G4 0x815F2（步 9 对#1）0 次；G5 0x81F52（宿主 0x81EE6
        的步 9 对#1）0 次；G6 宿主 0x081EE6 0 次。
    → Task1 两次窗口都只以 r8=0 进入一次；纯默认只经 0x81544 跑步 3，方案 B 追加经 0x81662 跑步 9；
      步 9 的另一对（0x815F2）与宿主 0x81EE6（含步 9/步 2/步 8 共 8 调用点）从未进入；Task2/Task11/Task12
      的 11 个宿主因此全部 0 次。Task1 其余状态（1、0x10）与 0x82E2A 分支的运行期取值仍是后续 Round 对象。

诚实边界：SPI_GATE 等为默认关诊断旋钮、G1/G2 由 evtat 注入；状态 0 首激活来自首次启动而非静态 sta_tsk
（kernel 侧语义未在本轮展开）；未改 C/H、未新增环境变量、默认路径逐字节零改动、不伪造上游事件；
未引入新的外部开源项目。

退出码：0 全部 PASS；1 有 FAIL。
"""
import bisect
import json
import os
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "emu"))

import probe_r120_task5_dispatch_oracle as p120  # noqa: E402
import probe_r126_mode2_state_machine as p126  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    QEMU = str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r130_task1_dispatch_hosts"
JSON_OUT = ART / "r130_task1_dispatch_hosts.json"

A_BASE = 0x80000
TASK_TABLE = 0xFE004
TASK1_ENTRY = 0x08133A
TASK1_RET = 0x0813FE
PURE_RUNTIME = 35.0
GATE_RUNTIME = 46.0

EXPECTED_HOSTS = {
    0x081400: 6, 0x0818C4: 2, 0x08199A: 1, 0x081A2C: 1, 0x081B76: 1, 0x081BF4: 1, 0x081EE6: 8,
    0x08AE2C: 3, 0x08AEB0: 2, 0x08AF40: 2, 0x08AFC8: 3,
    0x0DB6A0: 1, 0x0DB8EC: 1, 0x0DC37E: 1, 0x0DC994: 1, 0x0DCAB0: 1, 0x0DD068: 1,
    0x0E3094: 3,
}

EXPECTED_HOST_HANDLERS = {
    0x081400: {0x08C7BE, 0x08C818},
    0x0818C4: {0x08C712},
    0x08199A: {0x08C7A8},
    0x081A2C: {0x08C982},
    0x081B76: {0x08C8F4},
    0x081BF4: {0x08C8F4},
    0x081EE6: {0x08C818, 0x08C712, 0x08C940},
    0x08AE2C: {0x08CEDE, 0x08CF9A},
    0x08AEB0: {0x08CF1A},
    0x08AF40: {0x08CF5A},
    0x08AFC8: {0x08D016, 0x08CFDC},
    0x0DB6A0: {0x08C998},
    0x0DB8EC: {0x08CA0E},
    0x0DC37E: {0x08CAC2},
    0x0DC994: {0x08C7A8},
    0x0DCAB0: {0x08C7A8},
    0x0DD068: {0x08CA54},
    0x0E3094: {0x08CD8A, 0x08C7A8},
}

EXPECTED_TASK_HOSTS = {
    1: [0x081400, 0x0818C4, 0x08199A, 0x081A2C, 0x081B76, 0x081BF4, 0x081EE6],
    2: [0x08AE2C, 0x08AEB0, 0x08AF40, 0x08AFC8],
    11: [0x0DB6A0, 0x0DB8EC, 0x0DC37E, 0x0DC994, 0x0DCAB0, 0x0DD068],
    12: [0x0E3094],
}

EXPECTED_DISPATCH_REL = {
    0x81360: 0x081400, 0x8136A: 0x0818C4, 0x8136C: 0x08199A, 0x8136E: 0x0819EA,
    0x81374: 0x081A2C, 0x8137C: 0x081AE2, 0x81384: 0x081B0C, 0x81390: 0x081B0C,
    0x81388: 0x081B2A, 0x813B4: 0x08199A, 0x813B6: 0x0819EA,
}
EXPECTED_DISPATCH_LDI = {
    0x81354: 0x081302, 0x813D8: 0x081302, 0x8137E: 0x081D30, 0x813A0: 0x081F3A,
    0x813A6: 0x087FE8, 0x813AE: 0x081FE2, 0x813BC: 0x0820DE, 0x813E8: 0x083A72,
}
EXPECTED_STA1 = [(0x82384, 1), (0x823B8, 1), (0x84EB6, 0x10), (0x85998, 0x10),
                 (0x86CF6, 0x10), (0x86D4A, 0x10)]
EXPECTED_MISSING_HANDLERS = [0x08C8A0, 0x08CEA0, 0x08D050]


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


def task_records(fw):
    out = []
    base = TASK_TABLE - A_BASE
    for k in range(13):
        rec = fw[base + k * 0x1C: base + k * 0x1C + 0x1C]
        f = struct.unpack(">7I", rec)
        out.append({"k": k, "entry": f[0], "stack": f[1], "f2": f[2], "f3": f[3],
                    "f4": f[4], "f5": f[5], "f6": f[6]})
    return out


def host_of(pc, starts):
    i = bisect.bisect_right(starts, pc) - 1
    return starts[i] if i >= 0 else None


def static_checks(rep, st):
    fw = p129._fw(FWA)
    sites = p129.load_sites(fw, A_BASE)
    idx = {s[0]: i for i, s in enumerate(sites)}
    rep.check("静态 S0：A 镜像线性解码 233072 条", len(sites) == 233072, {"n": len(sites)})

    h, _all4 = p129.extract_handlers(sites)
    hrefs = sorted((pc, f) for f in h for pc in h[f]["refs"])
    starts = set()
    for pc, mn, v, size in sites:
        if mn in ("call", "call:d") and "rel12" in v:
            t = p129.rel_target(pc, size, v)
            if A_BASE <= t < A_BASE + len(fw):
                starts.add(t)
    recs = task_records(fw)
    for r in recs:
        starts.add(r["entry"])
    ss = sorted(starts)

    hosts = {}
    host_handlers = {}
    for pc, f in hrefs:
        hf = host_of(pc, ss)
        hosts[hf] = hosts.get(hf, 0) + 1
        host_handlers.setdefault(hf, set()).add(f)
    ok_s1 = (len(hrefs) == 39 and hosts == EXPECTED_HOSTS and len(hosts) == 18
             and {k: set(v) for k, v in host_handlers.items()} == EXPECTED_HOST_HANDLERS)
    rep.check("静态 S1：39 个步骤 handler 调用点归入 18 个宿主函数（Task1 7 / Task2 4 / Task11 6 / Task12 1），"
              "每宿主调用点数与所调 handler 集合逐项 == 登记表（覆盖 18 个互异 handler：步 0x01,0x02,0x03,0x07,0x08,"
              "0x09,0x0A,0x0C,0x0D,0x32,0x33,0x34,0x35,0x64,0x97,0x98,0x99,0x9A；缺 0x08C8A0(5)/0x08CEA0(0x96)/"
              "0x08D050(0x0E)）", ok_s1, {"hosts": len(hosts), "total": sum(hosts.values()), "eq": hosts == EXPECTED_HOSTS})
    st["hosts"] = {hex(k): v for k, v in sorted(hosts.items())}
    st["host_handlers"] = {hex(k): sorted(hex(x) for x in v) for k, v in sorted(host_handlers.items())}

    covered = set().union(*host_handlers.values())
    step_funcs = {f for f in h if h[f]["steps"]}
    missing = sorted(step_funcs - covered)
    rep.check("静态 S1b：18 宿主覆盖 18 个写步 handler，未覆盖集合恰为 Round 129 的零调用点三函数 "
              "[0x08C8A0, 0x08CEA0, 0x08D050]", missing == EXPECTED_MISSING_HANDLERS,
              {"covered": len(covered), "missing": [hex(x) for x in missing]})

    # 任务归属
    task_entries = sorted((r["entry"], r["k"]) for r in recs)
    tes = [e for e, _ in task_entries]

    def owner_task(hf):
        i = bisect.bisect_right(tes, hf) - 1
        return task_entries[i][1]

    own = {}
    for hf in hosts:
        own.setdefault(owner_task(hf), []).append(hf)
    own = {k: sorted(v) for k, v in own.items()}
    ok_s2 = (own == EXPECTED_TASK_HOSTS and recs[1]["entry"] == TASK1_ENTRY
             and recs[1]["f4"] == 0x00020004 and recs[1]["f6"] == 0)
    rep.check("静态 S2：按任务表 13 条记录（0xFE004，13×0x1C）入口区间归属：18 宿主 → Task1 7 / Task2 4 / "
              "Task11 6 / Task12 1；Task1 记录 k=1 @0xFE020 = {entry=0x08133A, stack=0x462EC, f4=0x00020004, "
              "f6=0}", ok_s2, {"own": {k: [hex(x) for x in v] for k, v in own.items()},
                               "rec1": {k: hex(v) for k, v in recs[1].items()}})
    st["task_ownership"] = {str(k): [hex(x) for x in v] for k, v in own.items()}

    # Task1 入口/分发器
    pat = struct.pack(">I", TASK1_ENTRY)
    word_hits = []
    p = -1
    while True:
        p = fw.find(pat, p + 1)
        if p < 0:
            break
        word_hits.append(A_BASE + p)
    i0, i1 = idx[TASK1_ENTRY], idx[TASK1_RET]
    body = sites[i0:i1 + 1]
    is_ret = [k for k in range(i0, len(sites)) if sites[k][1] in ("ret", "ret:d")]
    first_ret = sites[is_ret[0]][0] if is_ret else None
    rel_calls, ldi_calls = {}, {}
    for pc, mn, v, size in body:
        if mn in ("call", "call:d") and "rel12" in v:
            rel_calls[pc] = p129.rel_target(pc, size, v)
        if mn == "ldi:20" and v.get("i20", 0) >= A_BASE:
            ldi_calls[pc] = v["i20"]
    ok_s3 = (word_hits == [0xFE020] and len(body) == 90 and first_ret == TASK1_RET
             and rel_calls == EXPECTED_DISPATCH_REL and ldi_calls == EXPECTED_DISPATCH_LDI)
    rep.check("静态 S3：Task1 入口 0x08133A 的 32 位字全镜像仅在 0xFE020；分发器体 [0x08133A,0x0813FE] 90 条、"
              "首个 ret 即 0x0813FE；体内 rel12 直接 call 11 处 == 登记表（→0x081400/0x0818C4/0x08199A×2/"
              "0x0819EA×2/0x081A2C/0x081AE2/0x081B0C×2/0x081B2A）；ldi:20 装载 8 处 == 登记表（含 0x0820DE、"
              "0x083A72）", ok_s3, {"words": [hex(x) for x in word_hits], "n": len(body), "ret": hex(first_ret or 0),
                                    "rel_diff": {hex(k): hex(v) for k, v in rel_calls.items() if EXPECTED_DISPATCH_REL.get(k) != v},
                                    "ldi_diff": {hex(k): hex(v) for k, v in ldi_calls.items() if EXPECTED_DISPATCH_LDI.get(k) != v}})
    st["dispatcher_rel"] = {hex(k): hex(v) for k, v in rel_calls.items()}
    st["dispatcher_ldi"] = {hex(k): hex(v) for k, v in ldi_calls.items()}

    # 首层状态路由（分支静态 + 纯函数）
    def ins(a):
        return sites[idx[a]]

    b50 = ins(0x81350)
    t50 = p129.rel_target(0x81350, b50[3], b50[2])
    b5e = ins(0x8135E)
    t5e = p129.rel_target(0x8135E, b5e[3], b5e[2])
    b7a = ins(0x8137A)
    t7a = p129.rel_target(0x8137A, b7a[3], b7a[2])
    c4c, c4e = ins(0x8134C), ins(0x8134E)
    c5c = ins(0x8135C)
    c78 = ins(0x81378)
    e2 = ins(0x813E2)

    static_ok = (b50[1] == "bge" and b50[2].get("cc") == 11 and t50 == 0x813E2
                 and b5e[1] == "bne" and t5e == 0x81378
                 and b7a[1] == "bne" and t7a == 0x813D6
                 and c4c[1] == "ldi:8" and c4c[2].get("ri") == 0 and c4c[2].get("i8") == 0x10
                 and c4e[1] == "cmp" and c4e[2].get("ri") == 8 and c4e[2].get("rj") == 0
                 and c5c[1] == "cmp" and c5c[2].get("ri") == 8 and c5c[2].get("u4") == 0
                 and c78[1] == "cmp" and c78[2].get("ri") == 8 and c78[2].get("u4") == 1
                 and e2[1] == "ldi:8" and e2[2].get("i8") == 0x10)

    def state_route(r8):
        if r8 >= 0x10:
            return 0x083A72 if r8 == 0x10 else None
        if r8 == 0:
            return 0x081400
        if r8 == 1:
            return 0x081AE2
        return None

    ok_s4 = (static_ok
             and state_route(0) == 0x081400 and state_route(1) == 0x081AE2
             and state_route(0x10) == 0x083A72 and state_route(0x11) is None
             and state_route(5) is None and state_route(0x0F) is None
             and state_route(0x02) is None)
    rep.check("静态 S4：分发器首层状态路由 —— 0x81350 bge(cc=11)→0x813E2（r8≥0x10，==0x10 走 0x83A72）、"
              "0x8135E bne→0x81378（r8!=0）、0x8137A bne→0x813D6（r8!=1）；纯函数 state_route：0→0x81400、"
              "1→0x81AE2、0x10→0x83A72、0x11/0x0F/0x05/0x02→None（非恒真）", ok_s4,
              {"t50": hex(t50 or 0), "t5e": hex(t5e or 0), "t7a": hex(t7a or 0), "static": static_ok})

    # Task1 静态激活参数
    sta1 = []
    for i, s in enumerate(sites):
        if p129.svc_of_int(sites, i) == -23:
            pre = p129.ldi_pre(sites, i, 14)
            if pre.get(4) == 1:
                sta1.append((s[0], pre.get(5)))
    ok_s5 = (sta1 == EXPECTED_STA1 and all(v != 0 for _, v in sta1))
    rep.check("静态 S5：全镜像 sys_sta_tsk(R4=1,R5=imm) 恰 6 处，R5 立即数序列 [0x01,0x01,0x10,0x10,0x10,0x10]"
              "（0x82384/0x823B8 传 1；0x84EB6/0x85998/0x86CF6/0x86D4A 传 0x10），无任何静态站点传 0 → 状态 0 "
              "只能来自首次/非 sta_tsk 激活", ok_s5, {"sta1": [[hex(a), hex(b)] for a, b in sta1]})
    st["sta_task1"] = [[hex(a), hex(b)] for a, b in sta1]

    # 状态 0 宿主 0x81400 静态门控
    def calls_site(site_pc, func):
        i = idx[site_pc]
        a, nx = sites[i], sites[i + 1]
        return (a[1] == "ldi:20" and a[2].get("i20") == func
                and nx[1] == "call:d" and nx[2].get("ri") == 12)

    i544 = idx[0x81544]
    p_prev = sites[i544 - 1]
    pre_542 = p129.ldi_pre(sites, idx[0x81542], 8)
    svc_542 = p129.svc_of_int(sites, idx[0x81542])
    cmp_a, cmp_b = ins(0x815D2), ins(0x815E0)

    def prev_ldi20(a, span=4):
        i = idx[a]
        for j in range(i - 1, max(-1, i - span), -1):
            if sites[j][1] == "ldi:20":
                return sites[j]
        return (0, None, {}, 0)

    ldi_4000 = prev_ldi20(0x815D2)
    ldi_8000 = prev_ldi20(0x815E0)
    band = ins(0x81660)
    ldi_e2a = ins(0x8169E)
    call_e2a = ins(0x816A2)
    ok_s7 = (calls_site(0x81544, 0x08C7BE) and calls_site(0x8154C, 0x08C7BE)
             and sites[i544 - 1][0] == 0x81542 and svc_542 == -23
             and pre_542.get(4) == 9 and pre_542.get(5) == 1
             and calls_site(0x815F2, 0x08C818) and calls_site(0x815FA, 0x08C818) and calls_site(0x81662, 0x08C818) and calls_site(0x8166A, 0x08C818)
             and cmp_a[1] == "cmp" and cmp_b[1] == "beq"
             and ldi_4000[2].get("i20") == 0x4000 and ldi_8000[2].get("i20") == 0x8000
             and ins(0x815D2)[2].get("ri") == 0
             and band[1] == "bandl" and band[2].get("u4") == 0xD and band[2].get("ri") == 10
             and ldi_e2a[1] == "ldi:20" and ldi_e2a[2].get("i20") == 0x082E2A
             and call_e2a[1] == "call" and call_e2a[2].get("ri") == 12)
    rep.check("静态 S6/S7：宿主 0x081400 内 —— 0x81542 sys_sta_tsk(R4=9,R5=1) 紧接 0x81544/0x8154C 步 3 handler "
              "(0x08C7BE) 双调用对；步 9 handler (0x08C818) 两对 0x815F2/0x815FA 与 0x81662/0x8166A；前者由 "
              "0x815D2/0x815E0 对 [r14-4] 与 0x4000/0x8000 比较门控（beq 跳过）；后者前导 0x81660 bandl #0xD,r10，"
              "其后 0x8169E/0x816A2 ldi:20 #0x082E2A + call r12", ok_s7,
              {"p3": [calls_site(0x81544, 0x08C7BE), calls_site(0x8154C, 0x08C7BE)],
               "p9a": [calls_site(0x815F2, 0x08C818), calls_site(0x815FA, 0x08C818)],
               "p9b": [calls_site(0x81662, 0x08C818), calls_site(0x8166A, 0x08C818)], "svc542": svc_542,
               "pre542": [pre_542.get(4), pre_542.get(5)], "band": band[1], "e2a": ldi_e2a[2].get("i20")})
    st["host81400"] = {"sta9_1": [0x81542, pre_542.get(4), pre_542.get(5)],
                       "step3_pair": 0x81544, "step9_pairs": [0x815F2, 0x81662],
                       "call_82e2a": 0x816A2}


def _pure_hits(pc, label):
    a_log, r = p120.run_pure("0x%08X" % pc, None, label)
    return p120.parse_reglog(a_log, pc), r


def _gate_hits(pc, label):
    r = p126._run(label, gate=True, reg_pc="0x%x" % pc, reg_max=16, runtime=GATE_RUNTIME)
    return [g for g in r["regs"] if g["pc"] == pc], r


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    pure_cases = [
        ("P1", 0x08133A, "Task1 入口恰 1 次且 r4=0（状态 0）", 1, True),
        ("P2", 0x081400, "状态 0 宿主恰 1 次", 1, False),
        ("P3", 0x08137C, "状态 1 分支入口 0 次", 0, False),
        ("P4", 0x0813E8, "状态 0x10 分支调用点 0 次", 0, False),
    ]
    for tag, pc, desc, exp_n, need_r4 in pure_cases:
        hits, r = _pure_hits(pc, "r130_%s" % tag.lower())
        ok = (r.get("phase") == "spi" and 0 < int(r.get("b_count", 0)) <= 200 and len(hits) == exp_n)
        if need_r4:
            ok = ok and hits[0].get("r4") == 0
        rep.check(f"动态纯默认 {tag}：reglog 0x{pc:06X} — {desc}", ok,
                  {"n": len(hits), "r4": [h.get("r4") for h in hits], "phase": r.get("phase"),
                   "b_count": r.get("b_count")})
        out["pure_" + tag] = {"pc": pc, "n": len(hits), "r4": [h.get("r4") for h in hits],
                              "r8": [h.get("r8") for h in hits], "steps": [h.get("steps") for h in hits],
                              "phase": r.get("phase"), "b_count": r.get("b_count")}
        del hits, r

    gate_cases = [
        ("G1", 0x081400, "状态 0 宿主仍恰 1 次（方案 B 不增加 Task1 激活次数）", 1),
        ("G2", 0x081544, "步 3 handler 对 #1 恰 1 次", 1),
        ("G3", 0x081662, "步 9 handler 对 #2 恰 1 次（方案 B 追加步骤的来源站点）", 1),
        ("G4", 0x0815F2, "步 9 handler 对 #1 0 次（[r14-4]==0x4000/0x8000 门跳过或未达）", 0),
        ("G5", 0x081F52, "宿主 0x081EE6 的步 9 对 #1 0 次", 0),
        ("G6", 0x081EE6, "宿主 0x081EE6（8 调用点：步 9/步 2/步 8）入口 0 次", 0),
    ]
    for tag, pc, desc, exp_n in gate_cases:
        hits, r = _gate_hits(pc, "r130_%s" % tag.lower())
        ok = (r.get("phase") == "spi" and int(r.get("b_count", 0)) >= 300 and len(hits) == exp_n)
        rep.check(f"动态方案 B {tag}：reglog 0x{pc:06X} — {desc}", ok,
                  {"n": len(hits), "r4": [h["regs"].get(4) for h in hits], "phase": r.get("phase"),
                   "b_count": r.get("b_count")})
        out["gate_" + tag] = {"pc": pc, "n": len(hits),
                              "r4": [h["regs"].get(4) for h in hits],
                              "r14": [h["regs"].get(14) for h in hits],
                              "steps": [h["steps"] for h in hits],
                              "phase": r.get("phase"), "b_count": r.get("b_count")}
        del hits, r

    # 汇总纯函数：10 组中非零恰 5 组（P1,P2,G1,G2,G3）且计数均为 1，其余 5 组 0
    ones = {"pure_P1", "pure_P2", "gate_G1", "gate_G2", "gate_G3"}
    zeros = {"pure_P3", "pure_P4", "gate_G4", "gate_G5", "gate_G6"}
    got_ones = {k for k, v in out.items() if v["n"] == 1}
    got_zeros = {k for k, v in out.items() if v["n"] == 0}
    rep.check("纯函数 D：10 个动态用例中非零恰 5 组且每组计数恰 1（pure_P1/P2、gate_G1/G2/G3），其余 5 组全 0"
              "（无多余命中）", got_ones == ones and got_zeros == zeros and len(out) == 10,
              {"ones": sorted(got_ones), "zeros": sorted(got_zeros)})


def main():
    rep = Reporter()
    st, out = {}, {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st)
    print("== 动态核验（纯默认 35 s 4 组 + 方案 B+G1+G2 46 s 6 组）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 130,
        "source": "KNOWN_ISSUES.md §1 P1 — host attribution of the 39 step-handler call sites and Task1 "
                  "dispatcher 0x08133A state-0 route: 18 host functions across Task1(7)/Task2(4)/"
                  "Task11(6)/Task12(1); Task1 entered once with r4=0 in both windows; pure default runs "
                  "step-3 via 0x81544 only; plan B adds step-9 via 0x81662 only; 0x815F2 and host 0x081EE6 "
                  "stay 0; static sta_tsk(1,*) passes only 0x01/0x10",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())