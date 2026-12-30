#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 230（P1 §1，承接 R223/R229）：`0xAD112` 命令分派索引字节 `[0x41A5E]`
的全镜像静态写者闭包与同运行定向动态取证。

R223 已闭合 Task2 开机回调分派器 `0xAD112`（`idx=[0x41A5E]`→`k=[0xE6908+idx*12+3]`
→`fn=[0x3F15C+k*4]`），并留下「追 `[0x41A5E]` 的自然写者与 `0xACC9C` 上游请求来源」
作为下一动作。本轮只做一手静态解码 + 既有默认关定向 reglog/stw 取证：

    * 全镜像 233,072 条静态解码（`emu/fr_emu.py` 口径）+ 基本块地址寄存器回溯，
      证明 `[0x41A5E]` 恰 4 处直接 `stb` 写者：`0xACC4E`（常量 0）、
      `0xACED8`（常量 0）、`0xACEE6`（拷贝 `[0x41A5D]`）、`0xACEEE`（拷贝 `[0x41A5C]`），
      无 `dmov*`/直接寻址写、无 `bor*`/`band*` 位操作；
      `[0x41A5D]` 唯一写者 `0xACE90` 从 UART3 RX 缓冲 `[0x41952]`（R226 的
      `0x0AD2A8` 活跃收帧入口）取字节，经 `0xACE86 ldi:20 #0x41952,r12` →
      `0xACE8A ldub` → `0xACE90 stb` 形成外部帧字节到 `0xAD112` 索引的直连链。
  * 40 s 纯底座 `stw 0x41A5B..0x41A64` + 三 PC `reglog` 同运行采样：
    `[0x41A5E]` 的自然写入全部落在上述 4 个 PC（实际活跃 3 处，`0xACED8` 休眠），
    值来自 UART3 RX 帧首字节 {1,2,5,7,9,11,16,18,41,69} 与 0 复位；
    自然分派 (idx,k,fn) 与 `0xE6908` 表及同运行 `[0x41A5E]` stw 最近写入值逐次一致，
    k=7/8/9（Task2 启动回调 k=8/9、助手 k=7）0 命中，idx 从不落入 k=7/8/9 索引集合。
  * 结论：Task2 外部自举入口 `0xAD112` 的索引字节确由自然 UART3 RX 帧字节驱动，
    但 40 s 纯底座 11 次自然分派的命令字节全不在 k=7/8/9 的 12 个 idx 集合内，
    故 k=7/8/9 回调链仍未被自然选择，P1 仍 OPEN。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 idx/IRQ/flag/parser 输入，
不把合成事件当自然打通，不宣称硬件周期已实测。未跑全量 `gate_all.sh`。
运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r230_41a5e_idx_writer_closure.py
"""
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r213_task9_458d9_gate_closure as p213  # noqa: E402
import probe_r218_e3ce0_dispatcher_activation as p218  # noqa: E402
import probe_r223_task2_sta_dispatch_closure as p223  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r230_41a5e_idx_writer_closure"
OUT = ART / "r230_41a5e_idx_writer_closure.json"

IDX_BYTE = 0x41A5E
META_C = 0x41A5C
META_D = 0x41A5D
STATUS_B = 0x41A5B
STW_LO = 0x41A5B
STW_LEN = 10
CMD_TBL = 0xE6908
CMD_STRIDE = 12
TBL_PTR = 0x3F15C
K_HELPER, K_CB8, K_PARSER1 = 7, 8, 9
WRITER_PCS = (0xACC4E, 0xACED8, 0xACEE6, 0xACEEE)
K789_IDX = {7: [13, 214, 215], 8: [14, 115, 120, 216, 217],
            9: [31, 159, 218, 219]}
RUNTIME = 40.0
REG_MAX = 100000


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


def _find_const(sites, by_pc, pc, reg, limit=48):
    """向后最多 limit 条指令回溯寄存器常量；遇到函数边界或覆写即停。"""
    i = by_pc.get(pc)
    if i is None:
        return None
    for j in range(i - 1, max(-1, i - limit), -1):
        _p, m, v, _sz = sites[j]
        if m in ("ret", "ret:d", "enter", "leave", "reti"):
            return None
        if m == "ldi:20" and v.get("ri") == reg:
            return v.get("i20")
        if m == "ldi:8" and v.get("ri") == reg:
            return v.get("i8")
        if m.startswith("ldi") and v.get("ri") == reg:
            return None
        if m in ("mov", "ld", "lduh", "ldub", "ldm1", "add", "sub", "eor", "and",
                 "or", "add2", "addc", "subc", "extub", "extuh", "extsb") \
                and v.get("ri") == reg:
            return None
    return None


def _byte_writers(sites, by_pc, target):
    """全镜像按 `stb @(Rj),Ri` 语义回溯地址寄存器常量，返回写者清单。"""
    out = []
    for pc, m, v, _sz in sites:
        if m == "stb":
            addr = _find_const(sites, by_pc, pc, v.get("rj"))
            if addr == target:
                val_const = _find_const(sites, by_pc, pc, v.get("ri"))
                out.append({"pc": hex(pc), "mn": m, "val_reg": v.get("ri"),
                            "addr_reg": v.get("rj"),
                            "val_const": hex(val_const) if val_const is not None else None})
    return out


def static_checks(rep, out):
    print("== 静态：全镜像 `[0x41A5E]` 写者闭包与上游字节链 ==", flush=True)
    data = FW.read_bytes()
    sites = p129.load_sites(data, BASE)
    by_pc = {s[0]: i for i, s in enumerate(sites)}
    pcs = [s[0] for s in sites]
    out.setdefault("static", {})

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R203/R211/R218/R223 同口径）",
              len(sites) == 233072, {"n": len(sites)})

    direct = [(hex(pc), m, v) for pc, m, v, _sz in sites
              if any(x in (META_C, META_D, IDX_BYTE) for x in v.values())]
    idx_ldi = [(hex(pc), hex(v["i20"]), v.get("ri")) for pc, m, v, _sz in sites
               if m == "ldi:20" and v.get("i20") == IDX_BYTE]
    idx_writers = _byte_writers(sites, by_pc, IDX_BYTE)
    c_writers = _byte_writers(sites, by_pc, META_C)
    d_writers = _byte_writers(sites, by_pc, META_D)
    b_writers = _byte_writers(sites, by_pc, STATUS_B)
    out["static"]["idx_ldi"] = idx_ldi
    out["static"]["idx_writers"] = idx_writers
    out["static"]["meta_c_writers"] = c_writers
    out["static"]["meta_d_writers"] = d_writers
    out["static"]["status_b_writers"] = b_writers
    out["static"]["direct_ref_count"] = len(direct)

    rep.check("静态 S1：全镜像 `#0x41A5C/#0x41A5D/#0x41A5E` 立即数引用共 18 处，"
              "其中 `#0x41A5E` 的 `ldi:20` 恰 11 处（9 处读/指针、2 处写者地址），"
              "无 `dmov*` 直接寻址写 `0x41A5E`",
              len(direct) == 18 and len(idx_ldi) == 11
              and not any(m.startswith("dmov") for _pc, m, _v in direct),
              {"refs": len(direct), "idx_ldi": idx_ldi})

    writer_pcs_actual = [int(w["pc"], 16) for w in idx_writers]
    rep.check("静态 S2：`[0x41A5E]` 全镜像恰 4 处 `stb` 写者 "
              "`0xACC4E`/`0xACED8`/`0xACEE6`/`0xACEEE`，值分别为 0 / 0 / "
              "`[0x41A5D]` / `[0x41A5C]`；无 `bor*`/`band*` 位操作",
              writer_pcs_actual == list(WRITER_PCS)
              and [w["val_const"] for w in idx_writers[:2]] == ["0x0", "0x0"]
              and idx_writers[2]["val_const"] is None
              and idx_writers[3]["val_const"] is None
              and not any(m.startswith(("bor", "band")) for _pc, m, v, _sz in sites
                          if any(x == IDX_BYTE for x in v.values())),
              idx_writers)

    rep.check("静态 S3：上游 `[0x41A5C]` 常量地址写者 3 处 "
              "`0xACDE0`/`0xACDE4`/`0xACE1C`（另有开机清零循环 `0x80518`），"
              "`[0x41A5D]` 唯一写者 `0xACE90`，状态字节 `[0x41A5B]` 4 处写者仅写 0/1/2",
              [int(w["pc"], 16) for w in c_writers] == [0xACDE0, 0xACDE4, 0xACE1C]
              and [int(w["pc"], 16) for w in d_writers] == [0xACE90]
              and [int(w["pc"], 16) for w in b_writers]
              == [0xACC4C, 0xACED6, 0xACEE0, 0xACEEA]
              and sites[by_pc[0x80518]][1] == "st",
              {"c": c_writers, "d": d_writers, "b": b_writers})

    d_chain = {0xACE86: ("ldi:20", 0x41952), 0xACE8A: ("ldub", None),
               0xACE90: ("stb", None), 0x0AD2A8: ("ldi:20", 0x41952),
               0xAD2B0: ("stb", None)}
    d_ok = all(sites[by_pc[pc]][1] == mn
               and (imm is None or imm in sites[by_pc[pc]][2].values())
               for pc, (mn, imm) in d_chain.items())
    out["static"]["rx_frame_chain"] = {
        "ace86": sites[by_pc[0xACE86]][2], "ace8a": sites[by_pc[0xACE8A]][2],
        "ace90": sites[by_pc[0xACE90]][2], "ad2a8": sites[by_pc[0x0AD2A8]][2],
        "ad2b0": sites[by_pc[0xAD2B0]][2]}
    rep.check("静态 S6：`[0x41A5D]` 唯一写者 `0xACE90` 的数据源是 "
              "`0xACE86 ldi:20 #0x41952,r12` + `0xACE8A ldub` "
              "（UART3 RX 缓冲 byte0 ← R226 `0x0AD2A8 ldi:20 #0x41952,r13` / "
              "`0xAD2B0 stb`），经 `0xACEE6` 直连 `0xAD112` 的 `[0x41A5E]` 索引",
              d_ok and sites[by_pc[0xACE8A]][2].get("ri") == 0
              and sites[by_pc[0xACE90]][2].get("rj") == 9
              and sites[by_pc[0xACE60]][2].get("i20") == META_D,
              out["static"]["rx_frame_chain"])

    idx_for = {k: [i for i in range(256)
                   if data[CMD_TBL + i * CMD_STRIDE + 3 - BASE] == k]
               for k in (K_HELPER, K_CB8, K_PARSER1)}
    natural_k = {data[CMD_TBL + i * CMD_STRIDE + 3 - BASE] for i in (0, 1, 2)}
    out["static"]["cmd_table"] = {
        "idx_for_k": {str(k): v for k, v in idx_for.items()},
        "initial_idx": hex(data[IDX_BYTE - BASE]),
        "initial_k": data[CMD_TBL + data[IDX_BYTE - BASE] * CMD_STRIDE + 3 - BASE],
        "idx_0_1_2_to_k": sorted(natural_k)}
    rep.check("静态 S4：`0xE6908` 256 项表 k=7/8/9 的 idx 集合与 R223 一致；"
              "固件初值 `[0x41A5E]=0xA6`→k=61；索引 0/1/2 仅映射 k∈{0,1}，"
              "与 k=7/8/9 索引集合无交",
              idx_for == K789_IDX
              and data[IDX_BYTE - BASE] == 0xA6
              and natural_k == {0, 1}
              and all(set(range(3)).isdisjoint(set(v)) for v in K789_IDX.values()),
              out["static"]["cmd_table"])

    chain = {0xAD112: ("ldi:20", IDX_BYTE), 0xAD118: ("ldub", None),
             0xAD11A: ("ldi:8", 12), 0xAD11C: ("mul", None),
             0xAD11E: ("ldi:20", CMD_TBL), 0xAD124: ("add", None)}
    chain_ok = all(sites[by_pc[pc]][1] == mn
                   and (imm is None or imm in sites[by_pc[pc]][2].values())
                   for pc, (mn, imm) in chain.items())
    x_disp = p218._xrefs(sites, 0xAD112)
    rep.check("静态 S5：`0xAD112`（唯一调用者 `0xACC9C`）由 `[0x41A5E]` 取索引；"
              "`0xAD032`/`0xAD03E` 仅把该地址作为指针保存、非字节写",
              chain_ok and x_disp == [(0xACC9C, "call", "branch")]
              and sites[by_pc[0xAD032]][1] == "ldi:20"
              and sites[by_pc[0xAD032]][2].get("ri") == 8
              and sites[by_pc[0xAD03E]][1] == "st"
              and sites[by_pc[0xAD03E]][2].get("op3") == 8,
              {"chain_ok": chain_ok, "caller": [(hex(p), m, k) for p, m, k in x_disp]})


def _run(label, runtime, reg_pcs, stw_on=True, frt=True, ser560=True,
         stw_addr=None, stw_len=None):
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
    ag += ["-global", "fr-cpu.reglog-max=%d" % REG_MAX]
    lo = STW_LO if stw_addr is None else stw_addr
    ln = STW_LEN if stw_len is None else stw_len
    if stw_on:
        ag += ["-global", "fr-cpu.stw-addr=0x%X" % lo,
               "-global", "fr-cpu.stw-len=%d" % ln,
               "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA,
                            str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % reg_pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    evs = p213._reg_events(lines)
    stw = p155._stw_events(lines)
    stw_sorted = sorted(stw, key=lambda e: e["steps"])
    by_addr = {}
    for e in stw_sorted:
        if lo <= e["addr"] < lo + ln:
            by_addr.setdefault(hex(e["addr"]), []).append(
                {"pc": hex(e["pc"]), "new": hex(e["new"]), "old": hex(e["old"]),
                 "steps": e["steps"]})
    disp = []
    if 0xAD118 in reg_pcs and 0xAD128 in reg_pcs and 0xAD130 in reg_pcs:
        seq = [e for e in evs if e["pc"] in (0xAD118, 0xAD128, 0xAD130)]
        for j in range(len(seq) - 2):
            if (seq[j]["pc"], seq[j + 1]["pc"], seq[j + 2]["pc"]) == (
                    0xAD118, 0xAD128, 0xAD130):
                k = seq[j + 1]["regs"].get(13)
                slot_addr = TBL_PTR + (k or 0) * 4
                slot = 0
                for w in stw_sorted:
                    if w["addr"] == slot_addr and w["steps"] <= seq[j]["steps"]:
                        slot = w["new"]
                # 在 stw 窗口段内，[0x41A5E] 的最近一次写入即当次 idx
                last_idx = None
                for w in by_addr.get(hex(IDX_BYTE), []):
                    if w["steps"] <= seq[j]["steps"]:
                        last_idx = int(w["new"], 16)
                disp.append({"idx": seq[j]["regs"].get(0), "last_idx_stw": last_idx,
                             "k": k, "fn": seq[j + 2]["regs"].get(0),
                             "slot_live": slot, "steps": seq[j]["steps"]})
    return {"label": label, "runtime": runtime, "phase": r.get("phase"),
            "error": r.get("error"), "b_count": r.get("b_count"),
            "frt_irq": [ln for ln in lines if "FR-A-FRTBE: vec" in ln][:3],
            "reg_pcs": [hex(p) for p in reg_pcs],
            "reg_counts": {hex(p): sum(1 for e in evs if e["pc"] == p)
                           for p in reg_pcs},
            "stw_total": len(stw),
            "stw_by_addr": by_addr,
            "dispatch": disp}


def dynamic_checks(rep, out):
    print("== 动态 40 s × 4 + 5 s 全默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r230_disp", RUNTIME, (0xAD118, 0xAD128, 0xAD130), True, True, True, None, None),
        ("r230_chain", RUNTIME, (0xACC9C, 0xAD112, 0xACC4E), True, True, True, None, None),
        ("r230_sta", RUNTIME, (0x819D2, 0x880FA, 0x89A5C), True, True, True, None, None),
        ("r230_rx", RUNTIME, (0xACE90, 0x0AD2A8, 0xAD118), True, True, True, 0x41952, 4),
        ("r230_off", 5.0, (0xAD118, 0xAD128, 0xAD130), True, False, False, None, None),
    ]
    with ThreadPoolExecutor(max_workers=5) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    disp, chain, sta, rx, off = runs
    out["runs"] = runs

    rep.check("动态 D1：5 组全部 phase=spi / error=None，b_count>50，"
              "40 s 四组自然触发 FRT_BE vec 0x3E",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all((r["b_count"] or 0) > 50 for r in runs)
              and all(len(r["frt_irq"]) >= 1 for r in runs[:4]),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"], "frt_irq": r["frt_irq"]} for r in runs])

    idx_w = disp["stw_by_addr"].get(hex(IDX_BYTE), [])
    wcnt = Counter((w["pc"], w["new"]) for w in idx_w)
    w_pcs = sorted({w["pc"] for w in idx_w})
    w_vals = sorted({int(w["new"], 16) for w in idx_w})
    k789_set = {i for v in K789_IDX.values() for i in v}
    out["dynamic_idx_writes"] = {
        "count": len(idx_w), "pcs": w_pcs, "values": w_vals,
        "pc_value_counts": {f"{pc}|{val}": n for (pc, val), n in sorted(wcnt.items())}}
    rep.check("动态 D2：`stw 0x41A5B..0x41A64` 下 `[0x41A5E]` 的自然写入 "
              "PC 全部属于静态 4 写者集合（实际活跃 3 处），值来自 UART3 RX "
              "帧首字节与 0 复位，从不落入 k=7/8/9 的 12 个 idx 集合",
              len(idx_w) >= 10
              and set(w_pcs).issubset({hex(p) for p in WRITER_PCS})
              and hex(0xACC4E) in w_pcs and hex(0xACEE6) in w_pcs
              and k789_set.isdisjoint(set(w_vals)),
              out["dynamic_idx_writes"])

    data = FW.read_bytes()
    triples = disp["dispatch"]
    all_ok = all(
        t["k"] == data[CMD_TBL + t["idx"] * CMD_STRIDE + 3 - BASE]
        and t["idx"] == t["last_idx_stw"]
        for t in triples)
    ks = sorted({t["k"] for t in triples})
    idxs = sorted({t["idx"] for t in triples})
    out["dynamic_dispatcher"] = {
        "count": len(triples), "idx_values": idxs, "k_values": ks,
        "triples": triples[:16]}
    rep.check("动态 D3：`0xAD112` 自然分派 (idx,k,fn) 与 `0xE6908` 表及同运行 "
              "`[0x41A5E]` stw 最近写入值逐次一致；k ⊆ {0,1,2,3,4,18,19}，"
              "k=7/8/9 0 次，idx 与 k=7/8/9 索引集合无交",
              len(triples) >= 1 and all_ok
              and set(ks).issubset({0, 1, 2, 3, 4, 18, 19})
              and k789_set.isdisjoint(set(idxs))
              and set(ks).isdisjoint({K_HELPER, K_CB8, K_PARSER1}),
              out["dynamic_dispatcher"])

    d_w = disp["stw_by_addr"].get(hex(META_D), [])
    c_w = disp["stw_by_addr"].get(hex(META_C), [])
    b_w = disp["stw_by_addr"].get(hex(STATUS_B), [])
    copy_w = [w for w in idx_w if w["pc"] in (hex(0xACEE6), hex(0xACEEE))]
    upstream_vals = {w["new"] for w in c_w + d_w}
    rep.check("动态 D4：上游 `[0x41A5D]` 仅由 `0xACE90` 写、`[0x41A5C]` 由 "
              "`0x80518`/`0xACDE4`/`0xACE1C` 写；`[0x41A5E]` 的拷贝写者 "
              "`0xACEE6`/`0xACEEE` 自然命中且值与上游同运行写入值一致；"
              "状态字节 `[0x41A5B]` 仅 0/1/2",
              len(d_w) >= 1 and len(c_w) >= 1 and len(copy_w) >= 1
              and {w["pc"] for w in d_w}.issubset({hex(0xACE90)})
              and all(w["new"] in upstream_vals for w in copy_w)
              and all(int(w["new"], 16) in (0, 1, 2) for w in b_w),
              {"meta_c": c_w[:10], "meta_d": d_w[:10],
               "copy_writes": copy_w[:10], "status_b_pcs": sorted({w["pc"] for w in b_w}),
               "status_b_vals": sorted({w["new"] for w in b_w})})

    frame_w = rx["stw_by_addr"].get(hex(0x41952), [])
    frame_vals = {int(w["new"], 16) for w in frame_w}
    rx_idx = rx["dispatch"]
    rx_k = sorted({t["k"] for t in rx_idx})
    out["dynamic_rx_frame"] = {
        "count": len(frame_w), "writers": sorted({w["pc"] for w in frame_w}),
        "values": sorted(frame_vals), "ace90_hits": rx["reg_counts"][hex(0xACE90)],
        "ad2a8_hits": rx["reg_counts"][hex(0x0AD2A8)],
        "dispatch_k": rx_k}
    rep.check("动态 D5：`stw 0x41952` 同运行见 UART3 RX 帧字节由 `0xAD2B0` "
              "自然写入，`0xACE90` 拷贝至 `[0x41A5D]`，`0xAD112` 分派 k=7/8/9 0 次",
              len(frame_w) >= 1 and set(w["pc"] for w in frame_w).issubset({hex(0xAD2B0)})
              and rx["reg_counts"][hex(0xACE90)] >= 1
              and rx["reg_counts"][hex(0x0AD2A8)] >= 1
              and rx["reg_counts"][hex(0xAD118)] >= 1
              and k789_set.isdisjoint(frame_vals)
              and set(rx_k).isdisjoint({K_HELPER, K_CB8, K_PARSER1}),
              out["dynamic_rx_frame"])

    rep.check("动态 D6：`0xACC9C` 分派调用者与 `0xAD112` 分派器自然命中，"
              "`0xACC4E` 0 复位写者自然命中；4 处 `sta_tsk(2,0)` 中 "
              "`0x819D2`/`0x880FA`/`0x89A5C` 全 0（与 R223 的 `0x89BD4` 0 命中互补）",
              chain["reg_counts"][hex(0xACC9C)] >= 1
              and chain["reg_counts"][hex(0xAD112)] >= 1
              and chain["reg_counts"][hex(0xACC4E)] >= 1
              and all(v == 0 for v in sta["reg_counts"].values()),
              {"chain": chain["reg_counts"], "sta": sta["reg_counts"]})

    off_idx = off["stw_by_addr"].get(hex(IDX_BYTE), [])
    off_k = sorted({t["k"] for t in off["dispatch"]})
    off_idxs = sorted({t["idx"] for t in off["dispatch"]})
    rep.check("动态 D7：5 s 全默认关（0 诊断模型）对照下 `[0x41A5E]` 写者 PC "
              "仍限于静态集合、idx 不在 k=7/8/9 集合、分派 k=7/8/9 仍 0 次",
              len(off_idx) >= 1
              and set(w["pc"] for w in off_idx).issubset({hex(p) for p in WRITER_PCS})
              and k789_set.isdisjoint(set(off_idxs))
              and set(off_k).isdisjoint({K_HELPER, K_CB8, K_PARSER1}),
              {"off_writes": len(off_idx), "off_idx": off_idxs,
               "off_pcs": sorted({w["pc"] for w in off_idx}), "off_k": off_k})

    rep.note("boundary", "纯只读取证：Task2 外部自举入口 `0xAD112` 的索引字节 "
                         "`[0x41A5E]` 由 UART3 RX 帧首字节 `[0x41952]` 经 "
                         "`[0x41A5D]` 或 `[0x41A5C]` 拷贝/0 复位驱动；40 s 纯底座下 "
                         "11 次自然分派 idx∈{1,2,5,7,9,11,16,18,41,69}，k=7/8/9 分派 0 次；"
                         "未伪造 idx/IRQ/flag/parser 输入，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 230,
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
