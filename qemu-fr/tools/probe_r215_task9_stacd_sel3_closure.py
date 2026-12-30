#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 215（P1 §1，承接 R210/R213）：Task 9 `sel==3` 必要门的完整静态闭包与定向动态核验。

R213 证 `0xAEBAA` 的唯一引用位于 RealOS Task 9 入口 `0xAD74E`，其 `sel=[0x458D9]>>5`
五路分派中仅 `sel==3` 放行 `0xAEBAA`，与 `[0x3F4CA]∈[1,0x20]` 构成两道独立必要门，
但两门的固件来源未闭合。本轮只闭合 `sel==3` 这一道门：

  * `[0x458D9]` 全镜像地址寄存器前向跟踪：3 处 `stb` 写者（`0xAD772`、`0xAD78A`、
    `0xAD962` 为 `jmp:d 0xADE08` 延迟槽）、2 处 `bandl #0xC` 清零（`0xAD862`/`0xAD92A`）、
    8 处 `btsth #0xE`（掩码 `0xE0`）只读测试 sel；**唯一**能改写
    `[0x458D9].bits5..7` 的站点是 `0xAD772`，值为 `((r4>>8)&7)<<5`，而 Task 9 入口
    r4 即 `sys_sta_tsk(9, stacd)` 的 stacd。
  * 全镜像 108 处 `sys_sta_tsk`（svc -23）中 6 处 tid=9，stacd 分别为
    `0x1/0x101/0x1/0x302/0x10c/0x20b`，对应 `sel=(stacd>>8)&7` 为
    `0/1/0/3/1/2`；仅 `0x8A62E` 的 `stacd=0x302` 可武装 `sel==3`。
  * `0x8A62E` 位于函数 `0x8A5CC`（`#0x3F4C8` 字节表扫描 + `svc -40` + `sta_tsk`），
    全镜像 0 处代码引用、唯一原始 4B 字在命令描述符表 `0xE3CE4`（tag `0x45530001`）。
  * 纯底座定向动态（40 s × 2 + 5 s 默认关对照）：`0x8A62E` 0 命中，Task 9 入口
    `0xAD74E` 自然命中 1 次（r4=1），`sel` 恒 0，`0xAEBAA` 0 命中。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke、不臆断
`[0x3F4CA]` 或 `0xE3CE4` 分派器的真机源、不宣称自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r215_task9_stacd_sel3_closure.py
"""
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r173_task7_flag6_80_stacd_gate as p173  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r213_task9_458d9_gate_closure as p213  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r215_task9_stacd_sel3_closure"
OUT = ART / "r215_task9_stacd_sel3_closure.json"

ADDR_SEL = 0x458D9
ADDR_MODE = 0x3F4CA
PC_FUNC = 0xAD74E
PC_MERGE1 = 0xAD772
PC_MERGE2 = 0xAD78A
PC_MERGE3 = 0xAD962
PC_DISPATCH = 0xAEBAA
PC_STA_302 = 0x8A62E
PC_CALLEE_FUNC = 0x8A5CC
PC_DESC_TABLE = 0xE3CE4
RUNTIME = 40.0
REG_MAX = 100000
STW_MAX = 20000

# [0x458D9] 全镜像地址寄存器跟踪的精确结果（静态 S2 逐项验证）
STB_WRITERS = (0xAD772, 0xAD78A, 0xAD962)
BANDL_CLEARERS = (0xAD862, 0xAD92A)
BTSTH_E0_TESTS = (0xAD7E2, 0xADF72, 0xAE708, 0xAF67A,
                  0xB1D46, 0xB6624, 0xB6A14, 0xBAF1C)


class Reporter:
    def __init__(self):
        self.checks = []
        self.info = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:6000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:2000]})


def _merge_458d9(old, r4):
    """纯函数：按 0xAD754..0xAD786 精确位 merge 计算 [0x458D9] 新值。"""
    x = (old & 0xFFFFFF1F) | (((r4 >> 8) & 0x07) << 5)
    return (x & 0xE3) | ((r4 & 0x07) << 2)


def _sel_target(sel):
    """纯函数：按 0xAD78E..0xAD7B6 五路分派返回被调用目标地址。"""
    sel &= 0x07
    if sel in (0, 1):
        return 0xADE7E
    if sel == 2:
        return 0xB7F6E
    if sel == 3:
        return PC_DISPATCH
    return 0xAEE00


def _sta_tsk_9(sites):
    """枚举 sys_sta_tsk(9, stacd)：svc -23 + r4=9 立即数 + r5=stacd 立即数。"""
    out = []
    for i, (pc, m, v, sz) in enumerate(sites):
        if m != "int" or v.get("u8") != 64 or p129.svc_of_int(sites, i) != -23:
            continue
        pre = p129.ldi_pre(sites, i, 12)
        if pre.get(4) == 9 and pre.get(5) is not None:
            out.append((pc, pre[5], (pre[5] >> 8) & 7))
    return out


def _addr_closure(sites, addr):
    """全镜像基本块地址寄存器前向跟踪，返回 (ldi, reads, writes, bitops)。"""
    regs = {}
    ldis, reads, writes, bitops = [], [], [], []
    for pc, m, v, sz in sites:
        if m in ("ret", "ret:d", "reti"):
            regs = {}
            continue
        if m in ("call", "call:d", "int"):
            for r in range(6):
                regs.pop(r, None)
        areg = v.get("rj") if m in ("ld", "ldub", "st", "stb", "lduh", "sth") else v.get("ri")
        if areg is not None and regs.get(areg) == addr:
            if m.startswith("ld"):
                reads.append((pc, m))
            elif m in ("st", "stb", "sth"):
                writes.append((pc, m))
            elif m in ("borl", "bandl", "btstl", "borh", "bandh", "btsth",
                       "beorl", "beorh"):
                bitops.append((pc, m, v.get("u4")))
        if m == "ldi:20" and "ri" in v:
            regs[v["ri"]] = v.get("i20")
            if v.get("i20") == addr:
                ldis.append(pc)
        elif m == "ldi:32" and "ri" in v:
            regs[v["ri"]] = v.get("i32")
        elif m == "add" and "ri" in v:
            d4 = v.get("u4", 0)
            d4 = d4 if d4 < 8 else d4 - 16
            if v["ri"] in regs:
                regs[v["ri"]] += d4
            else:
                regs.pop(v["ri"], None)
        elif m == "mov" and "ri" in v:
            if v.get("rj") in regs:
                regs[v["ri"]] = regs[v["rj"]]
            else:
                regs.pop(v["ri"], None)
        elif m not in ("borl", "bandl", "btstl", "borh", "bandh", "btsth",
                       "beorl", "beorh") and "ri" in v:
            regs.pop(v["ri"], None)
    return ldis, reads, writes, bitops


def static_checks(rep, out):
    print("== 静态：Task 9 stacd 闭包 + [0x458D9] 全镜像写者/位操作闭包 ==", flush=True)
    data = FW.read_bytes()
    sites = p129.load_sites(data, BASE)
    idx = {s[0]: i for i, s in enumerate(sites)}
    out.setdefault("static", {})

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R203/R211/R213 同口径）",
              len(sites) == 233072, {"n": len(sites)})

    # 1) [0x458D9] 精确闭包
    ldis, reads, writes, bitops = _addr_closure(sites, ADDR_SEL)
    stb = [pc for pc, m in writes if m == "stb"]
    bandl = [(pc, u4) for pc, m, u4 in bitops if m == "bandl"]
    btsth = [(pc, u4) for pc, m, u4 in bitops if m == "btsth"]
    out["static"]["458d9"] = {
        "ldi": [hex(x) for x in ldis],
        "reads": len(reads),
        "stb": [hex(x) for x in stb],
        "bandl": [(hex(p), hex(u)) for p, u in bandl],
        "btsth": [(hex(p), hex(u)) for p, u in btsth],
        "bitops_all": [(hex(p), m, u) for p, m, u in bitops],
    }
    rep.check("静态 S1：`[0x458D9]` 全镜像恰 3 处 `stb` 写者（0xAD772/0xAD78A/0xAD962）、"
              "2 处 `bandl #0xC` 清零（0xAD862/0xAD92A）、8 处 `btsth #0xE`（掩码 0xE0）"
              "只读测试 sel、1 处 `btstl #0x3`；无 `bor*`/`sth`/`st` 写",
              tuple(stb) == STB_WRITERS
              and tuple(bandl) == ((0xAD862, 0xC), (0xAD92A, 0xC))
              and tuple(p for p, _ in btsth) == BTSTH_E0_TESTS
              and all(u == 0xE for _, u in btsth)
              and [(p, u) for p, m, u in bitops if m == "btstl"] == [(0xAF6FC, 0x3)]
              and not any(m.startswith("bor") or m in ("st", "sth")
                          for _, m, _ in bitops)
              and not any(m in ("st", "sth") for _, m in writes),
              out["static"]["458d9"])

    # 每位写者的精确掩码语义
    w1 = [x for x in fr_dis.disasm_addr(data, 0xAD754, 0xAD774, BASE)]
    w2 = [x for x in fr_dis.disasm_addr(data, 0xAD774, 0xAD78C, BASE)]
    w3 = [x for x in fr_dis.disasm_addr(data, 0xAD94C, 0xAD964, BASE)]
    out["static"]["writer_decls"] = {"ad772": w1, "ad78a": w2, "ad962": w3}
    rep.check("静态 S2：三处 `stb` 权限互斥——`0xAD772` 唯一改写 bits5..7←`(r4>>8)&7`；"
              "`0xAD78A` 经 `&0xE3` 保留 bits5..7；`0xAD962`（`jmp:d 0xADE08` 延迟槽）"
              "经 `(old&0xFC)|1` 仅改 bit0/清 bit1..2，保留 bits5..7；"
              "`bandl #0xC/#0xC` 只清 bits2..3",
              any("ldi:20   #0xFF00, r0" in x for x in w1)
              and any("#0xFFFFFF1F, r2" in x for x in w1)
              and any("stb      r8, r0" in x for x in w1)
              and any("ldi:8    #0xE3, r1" in x for x in w2)
              and any("stb      r8, r0" in x for x in w2)
              and any("ldi:8    #0xFC, r2" in x for x in w3)
              and any("jmp:d    *" in x or "jmp:d" in x for x in w3)
              and any("stb      r0, r1" in x for x in w3)
              and [u for _, u in bandl] == [0xC, 0xC],
              {"bandl_masks": [hex(u) for _, u in bandl],
               "w1_tail": w1[-4:], "w2_tail": w2[-4:], "w3_tail": w3[-5:]})

    # 2) sys_sta_tsk(9, stacd) 全镜像枚举
    sta9 = _sta_tsk_9(sites)
    sta_all = [i for i, (pc, m, v, sz) in enumerate(sites)
               if m == "int" and v.get("u8") == 64 and p129.svc_of_int(sites, i) == -23]
    computed_r4 = [hex(sites[i][0]) for i in sta_all
                   if p129.ldi_pre(sites, i, 12).get(4) is None]
    sel3 = [(pc, st) for pc, st, s in sta9 if s == 3]
    stacds = [(hex(pc), hex(st), s) for pc, st, s in sta9]
    out["static"]["sta_tsk_9"] = {"count": len(sta9), "sites": stacds,
                                  "total_sta_tsk": len(sta_all),
                                  "computed_tid": computed_r4,
                                  "sel3": [(hex(p), hex(st)) for p, st in sel3]}
    rep.check("静态 S3：全镜像 108 处 `sys_sta_tsk` 的 r4(tid) 全为立即数、0 处计算 tid；"
              "其中恰 6 处 `sta_tsk(9, stacd)`，stacd=0x1/0x101/0x1/0x302/0x10c/0x20b "
              "→ sel=0/1/0/3/1/2；唯一 `0x8A62E` 传 stacd=0x302 武装 sel==3",
              len(sta_all) == 108 and computed_r4 == []
              and len(sta9) == 6
              and [st for _, st, _ in sta9] == [0x1, 0x101, 0x1, 0x302, 0x10C, 0x20B]
              and [s for _, _, s in sta9] == [0, 1, 0, 3, 1, 2]
              and sel3 == [(PC_STA_302, 0x302)],
              out["static"]["sta_tsk_9"])

    # 3) 纯函数真值表（非恒真）
    truth = [(st, hex(_merge_458d9(0, st)), (_merge_458d9(0, st) >> 5) & 7,
              hex(_sel_target((_merge_458d9(0, st) >> 5) & 7)))
             for _, st, _ in sta9]
    sel_all = [(s, hex(_sel_target(s))) for s in range(8)]
    rep.check("静态 S4：纯函数真值表（非恒真）——6 组 stacd 中仅 0x302 合并得 "
              "`[0x458D9]=0x68`、`sel=3 → 0xAEBAA`；8 路 sel 仅 sel==3 放行 0xAEBAA",
              [t[2] for t in truth] == [0, 1, 0, 3, 1, 2]
              and truth[3][1] == "0x68" and truth[3][3] == hex(PC_DISPATCH)
              and [t[3] for t in truth].count(hex(PC_DISPATCH)) == 1
              and [x[1] for x in sel_all].count(hex(PC_DISPATCH)) == 1
              and sel_all[3][1] == hex(PC_DISPATCH)
              and _merge_458d9(0, 1) == 0x4
              and _sel_target(_merge_458d9(0, 1) >> 5) == 0xADE7E,
              {"stacd_truth": truth, "sel_truth": sel_all})

    # 4) 0x8A62E 上游函数与表引用
    fn = [x for x in fr_dis.disasm_addr(data, 0x8A5CC, 0x8A638, BASE)]
    refs = [(hex(pc), m) for pc, m, v, sz in sites
            if fr_dis.target_of(pc, v) == PC_CALLEE_FUNC
            or any(isinstance(x, int) and x == PC_CALLEE_FUNC for x in v.values())]
    raw = []
    pat = PC_CALLEE_FUNC.to_bytes(4, "big")
    p = data.find(pat)
    while p >= 0:
        raw.append(hex(BASE + p))
        p = data.find(pat, p + 1)
    desc = int.from_bytes(data[PC_DESC_TABLE - 4 - BASE:PC_DESC_TABLE - BASE], "big")
    entry = int.from_bytes(data[PC_DESC_TABLE - BASE:PC_DESC_TABLE + 4 - BASE], "big")
    out["static"]["callee_8a5cc"] = {
        "code_refs": refs, "raw_refs": raw,
        "descriptor_tag": hex(desc), "descriptor_handler": hex(entry),
        "sta_302_tail": [x for x in fn if x.startswith("0008a60c") or x.startswith("0008a61")
                         or x.startswith("0008a62") or x.startswith("0008a63")],
    }
    rep.check("静态 S5：`0x8A62E` 位于函数 `0x8A5CC`（`0x3F4C8` 表扫描 + `#0x3F` 门 + "
              "`svc -40` 后 `sta_tsk(9,0x302)` + `svc -38`）；0 处代码引用，唯一原始 4B 字"
              "在命令描述符表 `0xE3CE4`（tag `0x45530001`）",
              refs == [] and raw == [hex(PC_DESC_TABLE)]
              and desc == 0x45530001 and entry == PC_CALLEE_FUNC
              and any("ldi:20   #0x3F4C8, r4" in x for x in fn)
              and any("ldi:8    #0x3F, r1" in x for x in fn)
              and any("ldi:20   #0x302, r5" in x for x in fn)
              and p129.svc_of_int(sites, idx[PC_STA_302]) == -23
              and p129.svc_of_int(sites, idx[0x8A620]) == -40
              and p129.svc_of_int(sites, idx[0x8A634]) == -38,
              out["static"]["callee_8a5cc"])

    # 5) [0x3F4CA] 复核（R210/R213 口径，不声称此轮闭合该门）
    _, mode_reads, mode_writes, mode_bitops = _addr_closure(sites, ADDR_MODE)
    rep.check("静态 S6：复核 `[0x3F4CA]` 仍 0 处固件写入（10 处读、0 处位操作）；"
              "`0x8A5C0` 的 `ldi:20 #0x3F4CA, r12` 无解引用，不构成写入（第二道门仍 OPEN）",
              len(mode_reads) == 10 and len(mode_writes) == 0 and len(mode_bitops) == 0,
              {"reads": len(mode_reads), "writes": len(mode_writes),
               "bitops": len(mode_bitops)})


def _run(label, runtime, reg_pcs, stw_addr, stw_len, frt=True, ser560=True):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if frt:
        wa.update({"D300_A_FRT_BE": "1", "D300_A_FRT_BE_LOG": "1",
                   "D300_A_FRT_BE_PERIOD_US": "1000"})
    if ser560:
        wa.update({"D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
    ag = p208._clean_globals(reg_pcs[0])
    for j, pc in enumerate(reg_pcs):
        key = "reglog-on-pc" if j == 0 else "reglog-on-pc%d" % (j + 1)
        ag += ["-global", "fr-cpu.%s=0x%X" % (key, pc)]
    ag += ["-global", "fr-cpu.reglog-max=%d" % REG_MAX,
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=%d" % stw_len,
           "-global", "fr-cpu.stw-max=%d" % STW_MAX]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % reg_pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = p213._reg_events(lines)
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_pcs": [hex(p) for p in reg_pcs],
            "reg_counts": {hex(p): sum(1 for e in regs if e["pc"] == p) for p in reg_pcs},
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "regs": {hex(k): hex(v) if v is not None else None
                                     for k, v in e["regs"].items() if v is not None}}
                           for e in regs[:8]],
            "stw_addr": hex(stw_addr), "stw_len": stw_len,
            "stw_total": len(stw),
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_pcs": sorted({hex(e["pc"]) for e in stw})[:16],
            "stw_sample": [{"addr": hex(e["addr"]), "old": hex(e["old"]),
                            "new": hex(e["new"]), "pc": hex(e["pc"]),
                            "steps": e["steps"]} for e in stw[:12]],
            "sel_vals": sorted({hex((e["new"] >> 5) & 7) for e in stw
                                if e["addr"] == ADDR_SEL})}


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r215_sel", RUNTIME, (PC_FUNC, PC_STA_302, PC_DISPATCH), 0x458D8, 8, True, True),
        ("r215_mode", RUNTIME, (PC_STA_302, 0x8A620, 0x8B03E), 0x3F4C8, 8, True, True),
        ("r215_off", 5.0, (PC_FUNC, PC_STA_302, PC_DISPATCH), 0x458D8, 8, False, False),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    sel_run, mode_run, off_run = runs
    out["runs"] = runs

    rep.check("动态 D1：三组全部 phase=spi / error=None，40 s 两组自然触发 FRT_BE vec 0x3E",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all((r["b_count"] or 0) > 100 for r in runs)
              and all(len(r["frt_irq"]) >= 1 for r in (sel_run, mode_run)),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"], "frt_irq": r["frt_irq"]} for r in runs])

    rep.check("动态 D2：唯一 sel==3 武装站点 `0x8A62E` 三组全 0 命中；"
              "`0x8A620 svc -40` 与 `0x8B03E` 模式消费者 40 s 亦全 0",
              all(r["reg_counts"][hex(PC_STA_302)] == 0 for r in runs)
              and all(v == 0 for v in mode_run["reg_counts"].values()),
              {"sta302_counts": {r["label"]: r["reg_counts"][hex(PC_STA_302)] for r in runs},
               "mode_counts": mode_run["reg_counts"]})

    rep.check("动态 D3：Task 9 入口 `0xAD74E` 在 40 s 与 5 s 默认关下均自然命中 1 次（r4=1），"
              "`[0x458D9]` 的 `sel=[byte>>5]` 恒 0，`0xAEBAA` 全 0 命中",
              sel_run["reg_counts"][hex(PC_FUNC)] == 1
              and off_run["reg_counts"][hex(PC_FUNC)] == 1
              and sel_run["sel_vals"] == ["0x0"]
              and off_run["sel_vals"] == ["0x0"]
              and all(r["reg_counts"].get(hex(PC_DISPATCH), 0) == 0 for r in runs)
              and sel_run["reg_sample"][0]["regs"].get("0x4") == "0x1",
              {"sel_vals": sel_run["sel_vals"], "off_sel": off_run["sel_vals"],
               "reg_counts": sel_run["reg_counts"], "sample": sel_run["reg_sample"][:2]})

    rep.check("动态 D4：`[0x458D9]` 自然写值集合与 R213 一致（0/1/4/0x10/0x11 子集），"
              "无 0x68（stacd=0x302 的预测值）出现",
              sel_run["stw_total"] > 0
              and "0x68" not in sel_run["stw_vals"]
              and set(sel_run["stw_vals"]).issubset({"0x0", "0x1", "0x4", "0x10", "0x11"}),
              {"vals": sel_run["stw_vals"], "pcs": sel_run["stw_pcs"],
               "total": sel_run["stw_total"]})

    rep.check("动态 D5：`[0x3F4C8..0x3F4CF]` 仅开机 `0x80518` 写 0，"
              "模式字节 `[0x3F4CA]` 恒 0（第二道门仍未放行）",
              mode_run["stw_total"] > 0
              and all(v == "0x0" for v in mode_run["stw_vals"])
              and mode_run["stw_pcs"] == ["0x80518"],
              {"val": mode_run["stw_vals"], "pcs": mode_run["stw_pcs"],
               "total": mode_run["stw_total"]})

    rep.note("boundary", "完成 `sel==3` 第一道门的静态闭包（唯一武装站点 0x8A62E，stacd=0x302，"
                         "纯底座 0 命中）；`0xE3CE4` 描述符分派器的激活条件与 `[0x3F4CA]` 真机源"
                         "仍未证，P1 仍 OPEN，禁止伪造 stacd/模式字节冒充打通。")


def main():
    rep = Reporter()
    out = {"round": 215,
           "base": "clean (no g4b inject) + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48 + D300_A_FRT_BE + D300_A_SER560",
           "note": "纯只读取证；非自然打通"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["pass"] = sum(1 for c in rep.checks if c["ok"])
    out["total"] = len(rep.checks)
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT %d/%d PASS -> %s" % (out["pass"], out["total"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
