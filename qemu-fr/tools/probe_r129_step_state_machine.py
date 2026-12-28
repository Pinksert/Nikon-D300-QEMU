#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r129_step_state_machine.py — Round 129（P1 §1：步骤状态字 [0x3FF5F] 的 22 函数 handler 注册表
与调度入口普查：谁写步、谁重启 Task5、谁在窗口内被自然调用）

Round 128 把 Task5（0x08C486）生命周期还原为「表驱动注册的一次性 worker，由步骤处理器
`sta_tsk(4,param)` 重启」并把「调度器 0x0A156C 第三次自然进入缺位」下移为「24 个 R4=4 的 sta_tsk
站点中其余 22 个未被自然触发」。本轮把这 24 个站点所在的 handler 函数整块登记：

  - 区域 0x08C712..0x08D06C 由 22 个独立函数组成（每个以 `ret`/`ret:d` 结束，下一个函数紧随其后）：
      21 个函数各在函数体内以 `ldi:8 #imm,r0` + `stb [0x3FF5F]` 写一个步骤常量（21 个互异值：
      0x01,0x02,0x03,0x05,0x07,0x08,0x09,0x0A,0x0C,0x0D,0x0E,0x32,0x33,0x34,0x35,0x64,0x96,
      0x97,0x98,0x99,0x9A），并在同一函数内（r4==0 分支或无条件路径）调 `sys_sta_tsk(R4=4,R5=param)`
      重启 Task5，参数 24 个（含条件分支双参 / 三参）；1 个 helper 0x08C872 不写步不 sta_tsk。
      0x08C712（步 2）的写值是 `ldi #2,r0; call:d 0x974BA; stb [r9=0x3FF5F],r0`（step 取值经该调用，
      静态按 r0 立即数 2 登记）。
  - 调用矩阵：22 个函数共 39 个 `ldi:20 #func,r12` 调用点（全部下一条为 `call r12` / `call:d r12`），
    分布在 8 个 4KB 区段：0x081xxx×14、0x082xxx×6、0x08Axxx×9、0x08Bxxx×1、0x0DBxxx×2、0x0DCxxx×3、
    0x0DDxxx×1、0x0E3xxx×3；镜像中 0 处 32 位函数指针字；唯一 rel12 直接调用为 0x08C828→0x08C872
    （在 0x08C818 的 r4==0 分支内）。0x08C8A0/0x08CEA0/0x08D050 三函数无任何静态调用点（refs=0、
    direct=0、word=0）；0x08C872 仅由 0x08C828 直接调用。
  - 调用形态（`call:d` 延迟槽）：39 个调用点中 24 个（12 对）呈「同一函数连续两次 `ldi:20 #F,r12;
    call:d r12; <延迟槽> ldi:8 #0,r4` → 再 `ldi:20 #F,r12; call:d r12; <延迟槽> ldi:8 #1,r4`」，
    即先以 r4=0 进 handler 的「写步 + sta_tsk」分支，再以 r4=1 进 handler 的「`wai_flg(1,0x8000,2)`
    等 flag1 0x8000」分支——与 Round 128 静态「r4==0 写步/sta_tsk、r4!=0 wai_flg」互为表里。
  - 动态（真实双机；只读 `fr-cpu.reglog-*`，默认关）：
      纯默认（35 s、phase=spi）：
        P1 reglog 0x08C7BE（步 3）恰 2 次，r4=[0,1] → 激活 1 次的「写步调用 + 等待调用」成对
        P2 reglog 0x08C818（步 9）0 次
        P3 reglog 0x08C712（步 2）0 次
        P4 reglog 0x08C8F4（步 7）0 次
        P5 reglog 0x08C982（步 0xA）0 次
        P6 reglog 0x08CAC2（步 0x35）0 次
      方案 B + G1+G2（46 s、phase=spi、b_count≈375）：
        G1 reglog 0x08C7BE 恰 2 次 r4=[0,1]
        G2 reglog 0x08C818 恰 2 次 r4=[0,1]
        G3 reglog 0x08C712 0 次
        G4 reglog 0x08C8F4 0 次
    → 本窗口内 22 个 handler 中只有 0x08C7BE（步 3）与方案 B 追加的 0x08C818（步 9）被自然调用；
      其余 20 个 0 次。与 Round 128 的 `stw 0x3FF5F` 写序（步 3、步 9）一致。
    （b_count 对运行时序敏感：纯默认观测到 65 与 88，故仅以 phase=spi + b_count≤200 / ≥300 区分两配置。）

诚实边界：SPI_GATE 等仍为默认关诊断旋钮，G1/G2 仍由 evtat 注入；0x08C712 的步骤写值取自 r0 立即数
（call 0x974BA 是否改写 r0 未在本窗口触发，动态未命中）；未改 C/H、未新增环境变量、默认路径逐字节零改动、
不伪造上游事件；未引入新的外部开源项目。

退出码：0 全部 PASS；1 有 FAIL。
"""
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

from fr_emu import TABLE  # noqa: E402
import probe_r120_task5_dispatch_oracle as p120  # noqa: E402
import probe_r126_mode2_state_machine as p126  # noqa: E402

QEMU = os.environ.get("QEMU")
if not QEMU:
    QEMU = str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr")

FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r129_step_state_machine"
JSON_OUT = ART / "r129_step_state_machine.json"

A_BASE = 0x80000
REGION_LO = 0x08C712
REGION_HI = 0x08D06C
STEP_VAR = 0x03FF5F
PURE_RUNTIME = 35.0
GATE_RUNTIME = 46.0

# 静态期望表：func -> (step_writes[(pc, val)], sta[(pc, param)], n_wai, n_refs)
EXPECTED = {
    0x08C712: ([(0x08C72C, 0x02)], [(0x08C788, 0xFE01)], 1, 4),
    0x08C7A8: ([(0x08C7AE, 0x01)], [(0x08C7BA, 0xFF01)], 0, 4),
    0x08C7BE: ([(0x08C7CC, 0x03)], [(0x08C7F4, 0x8082)], 1, 2),
    0x08C818: ([(0x08C826, 0x09)], [(0x08C842, 0x8085)], 1, 8),
    0x08C872: ([], [], 0, 0),
    0x08C8A0: ([(0x08C8B8, 0x05)], [(0x08C8D6, 0xBF01), (0x08C8EE, 0xBB01)], 0, 0),
    0x08C8F4: ([(0x08C8FE, 0x07)], [(0x08C918, 0x8800)], 1, 2),
    0x08C940: ([(0x08C94C, 0x08)], [(0x08C966, 0x8803)], 1, 2),
    0x08C982: ([(0x08C988, 0x0A)], [(0x08C994, 0x8901)], 0, 1),
    0x08C998: ([(0x08C9A6, 0x32)], [(0x08C9EC, 0xA000)], 1, 1),
    0x08CA0E: ([(0x08CA18, 0x33)], [(0x08CA50, 0x0A01)], 0, 1),
    0x08CA54: ([(0x08CA6A, 0x34)], [(0x08CA7C, 0x8881), (0x08CA88, 0x8C81), (0x08CABE, 0xFE01)], 0, 1),
    0x08CAC2: ([(0x08CADE, 0x35)], [(0x08CD80, 0x0801)], 0, 1),
    0x08CD8A: ([(0x08CDAA, 0x64)], [(0x08CE1A, 0xE201)], 1, 2),
    0x08CEA0: ([(0x08CEAA, 0x96)], [(0x08CEC4, 0x0801)], 1, 0),
    0x08CEDE: ([(0x08CEE6, 0x97)], [(0x08CF00, 0x8081)], 1, 1),
    0x08CF1A: ([(0x08CF26, 0x98)], [(0x08CF3E, 0x0030)], 1, 2),
    0x08CF5A: ([(0x08CF66, 0x99)], [(0x08CF7E, 0x0031)], 1, 2),
    0x08CF9A: ([(0x08CFA6, 0x9A)], [(0x08CFC0, 0x0832)], 1, 2),
    0x08CFDC: ([(0x08CFE4, 0x0C)], [(0x08CFFC, 0x0006)], 1, 1),
    0x08D016: ([(0x08D01E, 0x0D)], [(0x08D036, 0x0001)], 1, 2),
    0x08D050: ([(0x08D056, 0x0E)], [(0x08D068, 0x0801)], 0, 0),
}

EXPECTED_ZONES = {0x81000: 14, 0x82000: 6, 0x8A000: 9, 0x8B000: 1,
                  0xDB000: 2, 0xDC000: 3, 0xDD000: 1, 0xE3000: 3}
EXPECTED_PAIRS = 12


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


# ---------------- 静态辅助 ----------------

def _fw(path):
    with open(path, "rb") as f:
        return f.read()


def load_sites(fw, base):
    sites = []
    p = 0
    n = len(fw)
    while p < n:
        r = TABLE.decode(fw, p)
        if not r:
            p += 2
            continue
        mnem, _b, vals, size, _w = r
        sites.append((base + p, mnem, vals, size))
        p += size
    return sites


def sxv(x, bits):
    x &= (1 << bits) - 1
    return x - (1 << bits) if x >= 1 << (bits - 1) else x


def rel_target(pc, size, v):
    if "rel9" in v:
        return pc + size + sxv(v["rel9"], 8) * 2
    if "rel12" in v:
        return pc + size + sxv(v["rel12"], 11) * 2
    return None


def ldi_pre(sites, i, span=12):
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


def svc_of_int(sites, i):
    if sites[i][1] != "int" or sites[i][2].get("u8") != 64:
        return None
    for j in range(i - 1, max(-1, i - 9), -1):
        m, v = sites[j][1], sites[j][2]
        if m == "ldi:8" and v.get("ri") == 12:
            x = v.get("i8")
            return x - 256 if x >= 128 else x
    return None


def extract_handlers(sites):
    """返回 {func_start: {"end": ret_pc, "n": instrs, "steps": [(pc,val)], "sta": [(pc,param)],
    "wai": [pc], "refs": [pc], "direct": [pc]}}。"""
    idx = {s[0]: i for i, s in enumerate(sites)}
    is_ret = lambda s: s[1] in ("ret", "ret:d")
    starts = {REGION_LO}
    for i, s in enumerate(sites):
        if is_ret(s) and 0x08C700 <= s[0] <= REGION_HI and i + 1 < len(sites):
            nxt = sites[i + 1][0]
            if REGION_LO <= nxt < REGION_HI:
                starts.add(nxt)
    # whole-image sys_sta_tsk(R4=4) set
    sta_r4_4_all = set()
    for i, s in enumerate(sites):
        if svc_of_int(sites, i) == -23 and ldi_pre(sites, i, 14).get(4) == 4:
            sta_r4_4_all.add(s[0])
    out = {}
    fset = set(starts)
    for f in sorted(starts):
        i0 = idx[f]
        j = i0
        end = None
        while j < len(sites):
            if is_ret(sites[j]):
                end = j
                break
            j += 1
        steps = []
        for k in range(i0, end + 1):
            if sites[k][1] == "ldi:20" and sites[k][2].get("i20") == STEP_VAR:
                base = sites[k][2].get("ri")
                t = k + 1
                while t <= end and t < k + 24:
                    m, v = sites[t][1], sites[t][2]
                    if m == "stb" and v.get("rj") == base:
                        src = v.get("ri")
                        val = None
                        for u in range(t - 1, max(i0, t - 16) - 1, -1):
                            if sites[u][1] == "ldi:8" and sites[u][2].get("ri") == src:
                                val = sites[u][2].get("i8")
                                break
                        steps.append((sites[t][0], val))
                        break
                    t += 1
        sta = []
        wai = []
        for k in range(i0, end + 1):
            svc = svc_of_int(sites, k)
            if svc == -23:
                pre = ldi_pre(sites, k, 14)
                if pre.get(4) == 4:
                    sta.append((sites[k][0], pre.get(5, 0)))
            elif svc == -46:
                pre = ldi_pre(sites, k, 10)
                if pre.get(5) == 1 and pre.get(6) == 0x8000 and pre.get(7) == 2:
                    wai.append(sites[k][0])
        out[f] = {"end": sites[end][0], "n": end - i0 + 1, "steps": steps, "sta": sta,
                  "wai": wai, "refs": [], "direct": []}
    for i, s in enumerate(sites):
        pc, m, v, size = s
        if m == "ldi:20" and v.get("i20") in fset:
            out[v["i20"]]["refs"].append(pc)
        if m in ("call", "call:d") and "rel12" in v:
            t = rel_target(pc, size, v)
            if t in fset:
                out[t]["direct"].append(pc)
    return out, sta_r4_4_all


# ---------------- 静态/纯函数核验 ----------------

def static_checks(rep, st):
    fw = _fw(FWA)
    sites = load_sites(fw, A_BASE)
    idx = {s[0]: i for i, s in enumerate(sites)}
    rep.check("静态 S0：A 镜像线性解码 233072 条", len(sites) == 233072, {"n": len(sites)})

    h, sta_r4_4_all = extract_handlers(sites)
    starts = sorted(h)
    ok_s1 = (len(starts) == 22 and starts[0] == REGION_LO and starts[-1] == 0x08D050
             and all(h[f]["end"] >= f and sites[idx[h[f]["end"]]][1] in ("ret", "ret:d") for f in starts))
    rep.check("静态 S1：区域 [0x08C712,0x08D06C) 由 22 个独立 handler 函数组成（首 0x08C712、末 0x08D050，"
              "每个以 ret/ret:d 结束）；0x08D06C 起为另一 364 条函数（无步骤写字）为边界",
              ok_s1, {"n": len(starts), "first": hex(starts[0]), "last": hex(starts[-1])})

    got = {f: (h[f]["steps"], h[f]["sta"], len(h[f]["wai"]), len(h[f]["refs"])) for f in starts}
    ok_s2 = (got == EXPECTED)
    diff = {hex(f): [got.get(f), EXPECTED.get(f)] for f in set(got) | set(EXPECTED) if got.get(f) != EXPECTED.get(f)}
    rep.check("静态 S2：22 个函数逐一核验 (步骤写点pc,步骤值) / (sta_tsk站点,param) / wai_flg 数 / 调用点数 "
              "== 登记表：21 个函数写步（21 个互异步值），0x08C872 为不写步 helper；24 个 sta_tsk(4,param) 站点",
              ok_s2, {"diff": diff})
    st["handlers"] = {hex(f): {"end": hex(h[f]["end"]), "n": h[f]["n"],
                               "steps": [[hex(p), v] for p, v in h[f]["steps"]],
                               "sta": [[hex(p), hex(q)] for p, q in h[f]["sta"]],
                               "wai": [hex(x) for x in h[f]["wai"]],
                               "refs": [hex(x) for x in h[f]["refs"]],
                               "direct": [hex(x) for x in h[f]["direct"]]} for f in starts}

    step_vals = sorted(v for f in starts for _, v in h[f]["steps"])
    sta_all = [p for f in starts for p, _ in h[f]["sta"]]
    params = [q for f in starts for _, q in h[f]["sta"]]
    ok_s3 = (len(step_vals) == 21 and len(set(step_vals)) == 21 and len(sta_all) == 24
             and set(sta_all) == sta_r4_4_all
             and sorted(h[0x08C8A0]["sta"]) == [(0x08C8D6, 0xBF01), (0x08C8EE, 0xBB01)]
             and len(h[0x08CA54]["sta"]) == 3)
    rep.check("静态 S3：21 个写步函数对应 21 个互异步值（0x01,0x02,0x03,0x05,0x07,0x08,0x09,0x0A,0x0C,0x0D,"
              "0x0E,0x32,0x33,0x34,0x35,0x64,0x96,0x97,0x98,0x99,0x9A）；24 个 sta_tsk(4,param) 站点集合与"
              "全镜像 sys_sta_tsk(R4=4) 集合逐点相等；含条件双参 0x08C8A0(0xBF01/0xBB01) 与三参 0x08CA54",
              ok_s3, {"n_steps": len(step_vals), "n_sta": len(sta_all), "eq_all": set(sta_all) == sta_r4_4_all})
    st["step_values"] = step_vals
    st["params_hex"] = [hex(x) for x in params]

    refs_all = sorted(pc for f in starts for pc in h[f]["refs"])
    refs_follow_ok = all(sites[idx[pc] + 1][1] in ("call", "call:d")
                         and sites[idx[pc] + 1][2].get("ri") == 12 for pc in refs_all)
    zones = {}
    for pc in refs_all:
        z = (pc >> 12) << 12
        zones[z] = zones.get(z, 0) + 1
    word_hits = sum(1 for f in starts for _ in range(1) if fw.find(struct.pack(">I", f)) >= 0)
    direct_map = {f: h[f]["direct"] for f in starts if h[f]["direct"]}
    zero_ref = sorted(f for f in starts if not h[f]["refs"] and not h[f]["direct"])
    ok_s4 = (len(refs_all) == 39 and refs_follow_ok and zones == EXPECTED_ZONES
             and word_hits == 0 and direct_map == {0x08C872: [0x08C828]}
             and zero_ref == [0x08C8A0, 0x08CEA0, 0x08D050])
    rep.check("静态 S4：22 函数共 39 个 `ldi:20 #func,r12` 调用点（全部下一条为 call/call:d r12），8 个区段"
              "计数 == {0x081xxx:14, 0x082xxx:6, 0x08Axxx:9, 0x08Bxxx:1, 0x0DBxxx:2, 0x0DCxxx:3, 0x0DDxxx:1, 0x0E3xxx:3}；"
              "镜像 0 处 32 位函数指针字；唯一 rel12 直接调用 0x08C828→0x08C872（0x08C818 的 r4==0 分支内）；"
              "无任何静态调用点的函数恰为 0x08C8A0/0x08CEA0/0x08D050",
              ok_s4, {"refs": len(refs_all), "zones": {hex(k << 12): v for k, v in zones.items()},
                      "direct": {hex(k): v for k, v in direct_map.items()}, "zero": [hex(x) for x in zero_ref]})
    st["zones"] = {hex(k << 12): v for k, v in sorted(zones.items())}

    # S5 delay-slot 0/1 双调用对
    pair_refs = []
    for pc in refs_all:
        i = idx[pc]
        nxt = sites[i + 1]
        if nxt[1] == "call:d":
            ds = sites[i + 2]
            if ds[1] == "ldi:8" and ds[2].get("ri") == 4 and ds[2].get("i8") in (0, 1):
                pair_refs.append((pc, sites[idx[pc]][2].get("i20"), ds[2].get("i8")))
    pairs = []
    for a, b in zip(pair_refs[0::2], pair_refs[1::2]):
        pairs.append((a[1], a[2], b[2], b[0], a[0]))
    ok_s5 = (len(pair_refs) == 24 and len(pairs) == EXPECTED_PAIRS
             and all(a[1] == b[1] and a[2] == 0 and b[2] == 1 and a[0] < b[0]
                     for a, b in zip(pair_refs[0::2], pair_refs[1::2])))
    rep.check("静态 S5：39 个调用点中 24 个（12 对）为 `call:d` 延迟槽 `ldi:8 #0,#1,r4` 的「handler(0) 写步 + "
              "handler(1) wai_flg」双调用形态；12 对全部为同一 handler 的相邻两个调用点（含 0x0E30BA/0x0E315C→0x08CD8A 长跨距一对）、延迟槽立即数严格 0→1",
              ok_s5, {"pair_refs": len(pair_refs), "pairs": len(pairs)})
    st["pairs"] = [{"func": hex(p[0]), "imm": [p[1], p[2]], "pcs": [hex(p[4]), hex(p[3])]} for p in pairs]

    # S6 step->(func,param) 查表纯函数
    table = {}
    for f in starts:
        for _, v in h[f]["steps"]:
            for sp, q in h[f]["sta"]:
                table.setdefault(v, []).append((f, q))
    for k in table:
        table[k] = sorted(table[k])

    def step_lookup(k):
        return table.get(k)

    ok_s6 = (step_lookup(0x03) == [(0x08C7BE, 0x8082)]
             and step_lookup(0x09) == [(0x08C818, 0x8085)]
             and step_lookup(0x35) == [(0x08CAC2, 0x0801)]
             and step_lookup(0x99) == [(0x08CF5A, 0x0031)]
             and step_lookup(0x32) == [(0x08C998, 0xA000)]
             and step_lookup(0x0E) == [(0x08D050, 0x0801)]
             and step_lookup(0x05) == [(0x08C8A0, 0xBB01), (0x08C8A0, 0xBF01)]
             and len(step_lookup(0x34)) == 3
             and all(step_lookup(k) is None for k in (0x00, 0x04, 0x06, 0x0B, 0x36, 0xFF)))
    rep.check("纯函数 S6：step→(func,param) 查表（由静态登记表派生）——步 3→(0x08C7BE,0x8082)、步 9→(0x08C818,0x8085)、"
              "步 0x35→(0x08CAC2,0x0801)、步 0x99→(0x08CF5A,0x0031)、步 0x32→(0x08C998,0xA000)、步 0x0E→(0x08D050,0x0801)；"
              "步 5 双参、步 0x34 三参；不存在的步值（0x00/0x04/0x06/0x0B/0x36/0xFF）→ None",
              ok_s6, {"n_keys": len(table)})
    st["step_table"] = {hex(k): [[hex(f), hex(q)] for f, q in v] for k, v in table.items()}


# ---------------- 动态核验 ----------------

def _pure_hits(pc, label):
    a_log, r = p120.run_pure("0x%08X" % pc, None, label)
    return p120.parse_reglog(a_log, pc), r


def _gate_hits(pc, label):
    r = p126._run(label, gate=True, reg_pc="0x%x" % pc, reg_max=16, runtime=GATE_RUNTIME)
    return [g for g in r["regs"] if g["pc"] == pc], r


def _fmt_hits(hits):
    return [{"r4": h.get("r4"), "steps": h.get("steps")} for h in hits]


def dynamic_checks(rep, out):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return
    pure_cases = [
        ("P1", 0x08C7BE, "步 3 handler 恰 2 次、r4=[0,1]（激活 1 次 = 写步调用 + 等待调用成对）", 2),
        ("P2", 0x08C818, "步 9 handler 0 次（纯默认步 9 未写，与 Round 128 D6 一致）", 0),
        ("P3", 0x08C712, "步 2 handler 0 次", 0),
        ("P4", 0x08C8F4, "步 7 handler 0 次", 0),
        ("P5", 0x08C982, "步 0xA handler 0 次", 0),
        ("P6", 0x08CAC2, "步 0x35 handler（该组最长 311 条）0 次", 0),
    ]
    for tag, pc, desc, exp_n in pure_cases:
        hits, r = _pure_hits(pc, "r129_%s" % tag.lower())
        ok = (r.get("phase") == "spi" and 0 < int(r.get("b_count", 0)) <= 200)
        if exp_n == 2:
            ok = ok and len(hits) == 2 and [h.get("r4") for h in hits] == [0, 1] \
                and hits[0].get("r14") == hits[1].get("r14") and hits[0].get("r14") not in (None, 0)
        else:
            ok = ok and len(hits) == exp_n
        rep.check(f"动态纯默认 {tag}：reglog 0x{pc:06X} — {desc}", ok,
                  {"n": len(hits), "hits": _fmt_hits(hits), "phase": r.get("phase"), "b_count": r.get("b_count")})
        out["pure_" + tag] = {"pc": pc, "n": len(hits), "hits": _fmt_hits(hits),
                              "r14": [h.get("r14") for h in hits],
                              "phase": r.get("phase"), "b_count": r.get("b_count")}
        del hits, r

    gate_cases = [
        ("G1", 0x08C7BE, "步 3 handler 恰 2 次、r4=[0,1]", 2),
        ("G2", 0x08C818, "步 9 handler 恰 2 次、r4=[0,1]（方案 B 第二次激活的步骤）", 2),
        ("G3", 0x08C712, "步 2 handler 0 次", 0),
        ("G4", 0x08C8F4, "步 7 handler 0 次", 0),
    ]
    for tag, pc, desc, exp_n in gate_cases:
        hits, r = _gate_hits(pc, "r129_%s" % tag.lower())
        ok = (r.get("phase") == "spi" and int(r.get("b_count", 0)) >= 300)
        if exp_n == 2:
            ok = ok and len(hits) == 2 and [h["regs"].get(4) for h in hits] == [0, 1] \
                and hits[0]["regs"].get(14) == hits[1]["regs"].get(14) and hits[0]["regs"].get(14) not in (None, 0)
        else:
            ok = ok and len(hits) == exp_n
        rep.check(f"动态方案 B {tag}：reglog 0x{pc:06X} — {desc}", ok,
                  {"n": len(hits), "r4": [h["regs"].get(4) for h in hits],
                   "phase": r.get("phase"), "b_count": r.get("b_count")})
        out["gate_" + tag] = {"pc": pc, "n": len(hits), "r4": [h["regs"].get(4) for h in hits],
                              "r14": [h["regs"].get(14) for h in hits],
                              "steps": [h["steps"] for h in hits],
                              "phase": r.get("phase"), "b_count": r.get("b_count")}
        del hits, r

    # 纯函数：成对调用形态汇总（来自 10 个动态结果）
    nonzero = [(k, v) for k, v in out.items() if v["n"] > 0]

    def _r4seq(v):
        if "hits" in v:
            return [x.get("r4") for x in v["hits"]]
        return list(v.get("r4", []))

    pairs_ok = all(v["n"] == 2 and _r4seq(v) == [0, 1] for _, v in nonzero)
    rep.check("纯函数 D：10 个动态用例中恰 3 个非零（pure_P1 / gate_G1 / gate_G2），且所有非零命中均为恰 2 次、"
              "r4 序列 [0,1]（handler 以 (0)→写步/sta_tsk、(1)→wai_flg 成对被调用；无单次/乱序命中）",
              len(nonzero) == 3 and sorted(k for k, _ in nonzero) == ["gate_G1", "gate_G2", "pure_P1"]
              and pairs_ok, {"nonzero": [k for k, _ in nonzero]})


def main():
    rep = Reporter()
    st, out = {}, {}
    print("== 静态/纯函数核验 ==")
    static_checks(rep, st)
    print("== 动态核验（纯默认 35 s 6 组 + 方案 B+G1+G2 46 s 4 组）==")
    dynamic_checks(rep, out)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 129,
        "source": "KNOWN_ISSUES.md §1 P1 — step state machine [0x3FF5F]: 22 handler functions in "
                  "[0x08C712,0x08D06C), 21 step-writing handlers with 21 distinct step values and 24 "
                  "sta_tsk(4,param) sites, 39 ldi:20 call sites in 8 zones, 11 call:d delay-slot (0,1) "
                  "call pairs, zero-ref handlers 0x08C8A0/0x08CEA0/0x08D050; dynamic only step-3 "
                  "(0x08C7BE) naturally called in pure default (r4 [0,1]) and step-9 (0x08C818) added "
                  "under plan B; other 20 handlers 0 hits",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records, "static": st, "dynamic": out,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())