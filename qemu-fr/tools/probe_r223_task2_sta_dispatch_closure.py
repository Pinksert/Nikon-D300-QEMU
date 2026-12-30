#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 223（P1 §1，承接 R218）：4 处 `sys_sta_tsk(2,0)` 的启动分派闭包。

R218 已闭合 `0xE3CE0` 命令描述符分派器激活条件，并留下「4 处 `sta_tsk(2,0)`
与两解析器协议帧上游」作为下一动作。本轮仅用一手静态解码 + 纯底座定向
reglog/stw 闭合这 4 处启动点的可达分派链：

  * 全部 4 处 `sys_sta_tsk(2,0)`：`0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`。
  * `0xAD144`（由开机 `0x81516` 调用）把 20 个回调指针装入 `[0x3F15C+k*4]`：
    k=7→`0x880AC`（门控助手）、k=8→`0x9EBE0`（3 处调用 `0x880CA`→
    `0x880FA`）、k=9→`0x89A26`（解析器1→`0x89A5C`）。
  * `0xAD112`（唯一调用者 `0xACC9C`）按 `idx=[0x41A5E]`、`k=[0xE6908+idx*12+3]`、
    `fn=[0x3F15C+k*4]` 分派；纯底座 11 次自然分派中 k∈{0,1,2,3,4,18,19}、
    fn∈{0,0x82572,0x825DC,0x825FC,0x8261C}，k=7/8/9 全 0 次。
  * `0x819D2` 位于函数 `0x8199A`（`0x81998` 是 `ret:d` 延迟槽），仅由
    `0x8136C`/`0x813B4` 两处 `call` 到达，且函数内受 `[0x3F0EA].bit3`
    门控；纯底座 40 s 下 `0x8199A` 0 命中；`0x89BD4` 位于首个 vec `0x1B`
    RX ISR `0x89B60`，而并列 RX ISR `0x89BEA` 仅由 Task2 入口 `0x89632`→
    `0x8982C`（`0x89850`→`0x89858`）装入共享槽 `[0x3F048]`，属自引用、
    无法自举 Task2（与并发 R222 一手核对口径一致）。
  * 因此当前唯一外部自举入口是 `0xAD112` 分派到 k=8 或 k=9。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke/parser
输入、不宣称自然打通，P1 仍 OPEN。运行（须在支持 AF_UNIX 的 WSL/Linux 下）：
    python3 -u qemu-fr/tools/probe_r223_task2_sta_dispatch_closure.py
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "emu", REPO / "qemu-fr" / "tools"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import fr_dis  # noqa: E402
import probe_r129_step_state_machine as p129  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r213_task9_458d9_gate_closure as p213  # noqa: E402
import probe_r218_e3ce0_dispatcher_activation as p218  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r223_task2_sta_dispatch_closure"
OUT = ART / "r223_task2_sta_dispatch_closure.json"

STA2_SITES = (0x819D2, 0x880FA, 0x89A5C, 0x89BD4)
TBL_PTR = 0x3F15C            # [0x3F15C + k*4] 回调指针表
TBL_INIT = 0xAD144           # 开机回调表初始化函数
TBL_INIT_CALLER = 0x81516    # ldi:20 #0xAD144
DISPATCH = 0xAD112           # idx -> k -> fn 分派器
DISPATCH_CALLER = 0xACC9C    # call -> 0xAD112
IDX_BYTE = 0x41A5E           # [0x41A5E] 命令索引字节
CMD_TBL = 0xE6908            # [0xE6908 + idx*12 + 3] -> k
CMD_STRIDE = 12
K_HELPER = 7                 # 0x880AC
K_CB8 = 8                    # 0x9EBE0 -> 0x880CA -> 0x880FA
K_PARSER1 = 9                # 0x89A26 -> 0x89A5C
ORPHAN_FN = 0x8199A          # 0x819D2 所在函数真实入口（0x81998 是 ret:d 延迟槽）
GATE_BYTE = 0x3F0EA          # 0x8199E ldi:20 #0x3F0EA,r8
GATE_3F0EA_BIT3 = 0x08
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


def _parse_callback_table(sites):
    """解析 `0xAD144..0xAD1EC` 中 `ldi:8 #off,r13` + `ldi:20 #fn,r0` + `st r4,r0`。"""
    r13, r0, tab = None, None, {}
    for pc, m, v, sz in sites:
        if not (TBL_INIT <= pc < 0xAD1EE):
            continue
        if m == "ldi:8" and v.get("ri") == 13:
            r13 = v["i8"]
        elif m == "ldi:20" and v.get("ri") == 0:
            r0 = v["i20"]
        elif m == "st" and v.get("ri") == 0 and v.get("rj") == 4 and r13 is not None:
            tab[r13 // 4] = r0
            r13, r0 = None, None
    return tab


def _gate_819c6(byte_3f0ea):
    """纯函数：`0x819C6 btstl #0x8,r8`（掩码 0x08）为真才顺落到 `0x819D2 sta_tsk(2,0)`。"""
    return (byte_3f0ea & GATE_3F0EA_BIT3) == 0


def _build_3f5d4(byte_5d4, byte_9c3):
    """纯函数：`0x880CA..0x880F0` 以 `[0x3F9C3]` 位 4/5/6/7 组装 `[0x3F5D4]`。

    逐条掩码（emu/fr_emu.py 口径）：`bandl #0xE`→&0xFE；
    `btsth/borh #0x4/#0x8/#0x2`→0x40/0x80/0x20；
    `btsth #0x1`（测 0x10）为真时 `borl #0x4`（置 0x04）。
    """
    out = byte_5d4 & 0xFE
    for mask in (0x40, 0x80, 0x20):
        if byte_9c3 & mask:
            out |= mask
    if byte_9c3 & 0x10:
        out |= 0x04
    return out


def _helper_880ac(byte_4001e, byte_4001f):
    """纯函数：`0x880AC..0x880C8` 仅当 `[0x4001E]!=5` 且 `[0x4001F]>2` 置 `[0x3F5D5].bit2`。"""
    return byte_4001e != 5 and byte_4001f > 2


def static_checks(rep, out):
    print("== 静态：4 处 sta_tsk(2,0) / 开机回调表 / 0xAD112 分派器 ==", flush=True)
    data = FW.read_bytes()
    sites = p129.load_sites(data, BASE)
    by_pc = {s[0]: (i, s) for i, s in enumerate(sites)}
    out.setdefault("static", {})

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R203/R211/R213/R215/R218 同口径）",
              len(sites) == 233072, {"n": len(sites)})

    # S1: 4 处 sys_sta_tsk(2,0)
    sta2 = []
    for i, (pc, m, v, sz) in enumerate(sites):
        if m == "int" and v.get("u8") == 64 and p129.svc_of_int(sites, i) == -23:
            pre = p129.ldi_pre(sites, i, 12)
            if pre.get(4) == 2:
                sta2.append((pc, pre.get(5)))
    out["static"]["sta_tsk_2"] = [(hex(p), st) for p, st in sta2]
    rep.check("静态 S1：全镜像 `sys_sta_tsk(2,*)` 恰 4 处且 stacd 全 0："
              "`0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`",
              sta2 == [(p, 0) for p in STA2_SITES], out["static"]["sta_tsk_2"])

    # S2: 开机回调表 [0x3F15C + k*4]
    tab = _parse_callback_table(sites)
    want = {7: 0x880AC, 8: 0x9EBE0, 9: 0x89A26}
    x_init = p218._xrefs(sites, TBL_INIT)
    out["static"]["callback_table"] = {
        "base": hex(TBL_PTR), "installer": hex(TBL_INIT),
        "installer_xrefs": [(hex(p), m, k) for p, m, k in x_init],
        "entries": {str(k): hex(v) for k, v in sorted(tab.items())}}
    rep.check("静态 S2：`0xAD144`（唯一引用 `0x81516 ldi:20` 开机链）装 20 项回调表 "
              "`[0x3F15C+k*4]`，其中 k=7→`0x880AC`、k=8→`0x9EBE0`、k=9→`0x89A26`；"
              "k=0 清零、k=18/19 无表项",
              len(tab) == 20 and all(tab.get(k) == v for k, v in want.items())
              and 18 not in tab and 19 not in tab
              and x_init == [(TBL_INIT_CALLER, "ldi:20", "imm")],
              out["static"]["callback_table"])

    # S3: 0xAD112 分派指令链与唯一调用者
    chain = {
        0xAD112: ("ldi:20", IDX_BYTE), 0xAD118: ("ldub", None),
        0xAD11A: ("ldi:8", 12), 0xAD11C: ("mul", None),
        0xAD11E: ("ldi:20", CMD_TBL), 0xAD124: ("add", None),
        0xAD126: ("ldi:8", 3), 0xAD128: ("ldub", None),
        0xAD12A: ("ldi:20", TBL_PTR), 0xAD12E: ("lsl", 2),
        0xAD130: ("ld", None), 0xAD13E: ("call", None),
    }
    chain_ok = True
    for pc, (mn, imm) in chain.items():
        i, s = by_pc[pc]
        if s[1] != mn or (imm is not None and imm not in s[2].values()):
            chain_ok = False
    x_disp = p218._xrefs(sites, DISPATCH)
    out["static"]["dispatcher"] = {
        "entry": hex(DISPATCH), "caller_xrefs": [(hex(p), m, k) for p, m, k in x_disp],
        "chain": {hex(p): {"mn": v[0], "imm": v[1]} for p, v in sorted(chain.items())}}
    rep.check("静态 S3：`0xAD112`（唯一调用者 `0xACC9C call`）按 "
              "`idx=[0x41A5E]`→`k=[0xE6908+idx*12+3]`→`fn=[0x3F15C+k*4]`→`call r0` 分派",
              chain_ok and x_disp == [(DISPATCH_CALLER, "call", "branch")],
              {"chain_ok": chain_ok,
               "caller_xrefs": out["static"]["dispatcher"]["caller_xrefs"]})

    # S4: 命令表 0xE6908 中通向 Task2 启动的 k=7/8/9 索引全集
    idx_for = {k: [i for i in range(256)
                   if data[CMD_TBL + i * CMD_STRIDE + 3 - BASE] == k]
               for k in (K_HELPER, K_CB8, K_PARSER1)}
    init_idx = data[IDX_BYTE - BASE]
    init_k = data[CMD_TBL + init_idx * CMD_STRIDE + 3 - BASE]
    out["static"]["cmd_table"] = {
        "base": hex(CMD_TBL), "stride": CMD_STRIDE, "scanned": 256,
        "idx_for_k": {str(k): v for k, v in idx_for.items()},
        "fw_initial_idx": init_idx, "fw_initial_k": init_k}
    rep.check("静态 S4：命令表 256 项扫描，k=7/8/9 的 idx 集合精确为 "
              "7:[13,214,215]、8:[14,115,120,216,217]、9:[31,159,218,219]；"
              "固件初值 `[0x41A5E]=0xA6` 映射 k=61（不在 7/8/9）",
              idx_for == {7: [13, 214, 215], 8: [14, 115, 120, 216, 217],
                          9: [31, 159, 218, 219]}
              and init_idx == 0xA6 and init_k == 61,
              out["static"]["cmd_table"])

    # S5: 0x819D2 所在函数为 0 静态引用 + bit3 门
    x_orphan = p218._xrefs(sites, ORPHAN_FN)
    i_c6, s_c6 = by_pc[0x819C6]
    i_c8, s_c8 = by_pc[0x819C8]
    gate_ok = (s_c6[1] == "btstl" and s_c6[2].get("u4") == 8
               and fr_dis.target_of(0x819C8, s_c8[2]) == 0x819D4)
    truth = [(_gate_819c6(b), hex(b)) for b in (0x00, 0x08, 0xC6, 0xCE)]
    out["static"]["callers_8199A"] = {
        "func": hex(ORPHAN_FN), "xrefs": [(hex(p), m, k) for p, m, k in x_orphan],
        "gate_decoded": gate_ok, "gate_truth": truth}
    rep.check("静态 S5：`0x819D2` 所在函数真实入口 `0x8199A`（`0x81998` 为 `ret:d` "
              "延迟槽）仅由 `0x8136C`/`0x813B4` 两处 `call` 到达；"
              "`0x819C6 btstl #0x8,r8`（`r8=0x3F0EA`）+ `0x819C8 beq -> 0x819D4` "
              "仅 `[0x3F0EA].bit3==1` 顺落到 sta_tsk(2,0)，纯函数 4 组非恒真",
              x_orphan == [(0x8136C, "call", "branch"), (0x813B4, "call", "branch")]
              and gate_ok
              and [t[0] for t in truth] == [True, False, True, False],
              out["static"]["callers_8199A"])

    # S6: 0x880CA 组装门与 0x9EBE0 三调用点
    x_cb8 = p218._xrefs(sites, 0x9EBE0)
    calls_880ca = [(hex(pc), m, k) for pc, m, k in p218._xrefs(sites, 0x880CA)]
    gather = [(hex(pc), sites[by_pc[pc][0]][1], sites[by_pc[pc][0]][2])
              for pc in (0x880CA, 0x880CE, 0x880D2, 0x880D4, 0x880D8,
                         0x880DC, 0x880E0, 0x880E4, 0x880E8, 0x880EC, 0x880F0)]
    tv = [_build_3f5d4(a, b) for a, b in ((0x00, 0x00), (0x01, 0x00),
                                          (0x00, 0xF0), (0xFF, 0x10))]
    out["static"]["cb8_880fa"] = {
        "cb8_xrefs": [(hex(p), m, k) for p, m, k in x_cb8],
        "call_880ca": calls_880ca,
        "gather": gather, "pure_truth": [hex(x) for x in tv]}
    rep.check("静态 S6：`0x9EBE0` 仅由回调表 k=8 引用，其函数内 3 处 "
              "`ldi:20 #0x880CA`+`call`（`0x9EC00`/`0x9EC1C`/`0x9EC4C`）通向 `0x880FA`；"
              "`[0x3F5D4]` 由 `[0x3F9C3]` 位 4/5/6/7 组装且纯函数 4 组非恒真",
              x_cb8 == [(0xAD186, "ldi:20", "imm")]
              and calls_880ca == [("0x9ec00", "ldi:20", "imm"),
                                  ("0x9ec1c", "ldi:20", "imm"),
                                  ("0x9ec4c", "ldi:20", "imm")]
              and tv == [0x00, 0x00, 0xE4, 0xFE],
              out["static"]["cb8_880fa"])

    # S7: 解析器1 "SS" 门 & 解析器2 自引用
    p1 = [(hex(pc), m, v) for pc, m, v, sz in sites if 0x89A3E <= pc <= 0x89A4E]
    x_p2 = p218._xrefs(sites, 0x89BEA)
    x_pre = p218._xrefs(sites, 0x8982C)
    p1_ok = (sum(1 for _, m, v in p1 if m == "ldi:8" and v.get("i8") == 0x53) == 2
             and sum(1 for _, m, v in p1 if m == "ldub") == 2
             and sum(1 for _, m, v in p1 if m == "cmp") == 2)
    out["static"]["parsers"] = {
        "parser1_SS_gate": p1_ok,
        "parser2_xrefs": [(hex(p), m, k) for p, m, k in x_p2],
        "pre_8982c_xrefs": [(hex(p), m, k) for p, m, k in x_pre]}
    rep.check("静态 S7：解析器1 `0x89A26`（k=9）需 `0x53`('S') 双字节门后 "
              "`0x89A5C sta_tsk(2,0)`；`0x89BD4 sta_tsk(2,0)` 位于首个 vec `0x1B` "
              "RX ISR `0x89B60`，并列 RX ISR `0x89BEA` 仅由 Task2 前置函数 "
              "`0x8982C`（`0x89850`→`0x89858`）装入 vec `0x1B` 共享槽 `[0x3F048]`"
              "（调用者 Task2 入口 `0x89644`），属自引用、不能自举 Task2",
              p1_ok and x_p2 == [(0x89850, "ldi:20", "imm")]
              and x_pre == [(0x89644, "call", "branch")],
              out["static"]["parsers"])

    # S8: 0x880AC 助手门纯函数与 3 处调用
    x_helper = p218._xrefs(sites, 0x880AC)
    h_tv = [_helper_880ac(a, b) for a, b in ((5, 3), (5, 2), (4, 2), (4, 3))]
    out["static"]["helper_880ac"] = {
        "xrefs": [(hex(p), m, k) for p, m, k in x_helper],
        "pure_truth": h_tv}
    rep.check("静态 S8：`0x880AC` 仅由回调表 k=7 引用，"
              "`[0x4001E]!=5 且 [0x4001F]>2` 才置 `[0x3F5D5].bit2`，"
              "纯函数 4 组向量非恒真",
              x_helper == [(0xAD17E, "ldi:20", "imm")]
              and h_tv == [False, False, False, True],
              out["static"]["helper_880ac"])


def _run(label, runtime, reg_pcs, stw_addr=None, stw_len=0, stw_max=2000,
         frt=True, ser560=True):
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
    if stw_addr is not None:
        ag += ["-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
               "-global", "fr-cpu.stw-len=%d" % stw_len,
               "-global", "fr-cpu.stw-max=%d" % stw_max]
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
    evs = p213._reg_events(lines)
    stw = p155._stw_events(lines)
    stw_sorted = sorted(stw, key=lambda e: e["steps"])
    disp = []
    if 0xAD118 in reg_pcs and 0xAD128 in reg_pcs and 0xAD130 in reg_pcs:
        # 同一次分派的 3 个 reglog 事件共享同一 steps 计数，按日志出现顺序配对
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
                disp.append({"idx": seq[j]["regs"].get(0),
                             "k": k,
                             "fn": seq[j + 2]["regs"].get(0),
                             "slot_live": slot,
                             "steps": seq[j]["steps"]})
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [ln for ln in lines if "FR-A-FRTBE: vec" in ln][:3],
            "reg_pcs": [hex(p) for p in reg_pcs],
            "reg_counts": {hex(p): sum(1 for e in evs if e["pc"] == p) for p in reg_pcs},
            "dispatch": disp,
            "stw_clears": [{"addr": hex(e["addr"]), "new": hex(e["new"]),
                            "pc": hex(e["pc"]), "steps": e["steps"]}
                           for e in stw_sorted
                           if TBL_PTR <= e["addr"] < TBL_PTR + 100 and e["new"] == 0
                           and e["pc"] in (0x82300, 0x825C4)][:12],
            "stw_total": len(stw),
            "stw_table": {hex(e["addr"]): hex(e["new"])
                          for e in stw if e["addr"] % 4 == 0
                          and TBL_PTR <= e["addr"] < TBL_PTR + 100},
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "regs": {hex(k): hex(v) if v is not None else None
                                     for k, v in e["regs"].items() if v is not None}}
                           for e in evs[:8]]}


def dynamic_checks(rep, out):
    print("== 动态 40 s × 4 + 5 s 全默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r223_disp", RUNTIME, (0xAD118, 0xAD128, 0xAD130),
         TBL_PTR, 100, 2000, True, True),
        ("r223_chain", RUNTIME, (TBL_INIT_CALLER, DISPATCH_CALLER, ORPHAN_FN),
         TBL_PTR, 100, 2000, True, True),
        ("r223_sta", RUNTIME, (0x819D2, 0x880FA, 0x89A5C), None, 0, 2000, True, True),
        ("r223_cb", RUNTIME, (0x9EBE0, 0x880CA, 0x89BD4), None, 0, 2000, True, True),
        ("r223_off", 5.0, (0xAD118, 0xAD128, 0xAD130),
         TBL_PTR, 100, 2000, False, False),
    ]
    with ThreadPoolExecutor(max_workers=5) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    disp, chain, sta, cb, off = runs
    out["runs"] = runs

    rep.check("动态 D1：5 组全部 phase=spi / error=None，b_count>50，40 s 四组自然触发 FRT_BE vec 0x3E",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all((r["b_count"] or 0) > 50 for r in runs)
              and all(len(r["frt_irq"]) >= 1 for r in runs[:4]),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"], "frt_irq": r["frt_irq"]} for r in runs])

    data = FW.read_bytes()
    tab = _parse_callback_table(p129.load_sites(data, BASE))
    triples = disp["dispatch"]
    all_table_ok = all(
        t["k"] == data[CMD_TBL + t["idx"] * CMD_STRIDE + 3 - BASE]
        and t["fn"] == t["slot_live"]
        for t in triples)
    ks = sorted({t["k"] for t in triples})
    fns = sorted({hex(t["fn"]) for t in triples})
    out["dynamic_dispatcher"] = {"count": len(triples), "k_values": ks,
                                 "fn_values": fns, "triples": triples[:16],
                                 "stw_clears": disp["stw_clears"]}
    known_k = {0, 1, 2, 3, 4, 18, 19}
    known_fn = {"0x0", "0x82572", "0x825dc", "0x825fc", "0x8261c"}
    rep.check("动态 D2：`0xAD112` 自然分派的 (idx,k,fn) 三元组中 k 与固件 "
              "`0xE6908` 表逐次一致、fn 与当次 `[0x3F15C+k*4]` 运行期槽值逐次一致"
              "（槽为一次性消费，`0x82300`/`0x825C4` 会把 k=1 槽清 0）；"
              "k ⊆ {0,1,2,3,4,18,19}、fn ⊆ {0,0x82572,0x825DC,0x825FC,0x8261C}，"
              "k=7/8/9 与 Task2 启动回调 0 次；`0xACC9C` 调用者自然命中",
              len(triples) >= 1 and all_table_ok
              and set(ks).issubset(known_k)
              and set(fns).issubset(known_fn)
              and set(ks).isdisjoint({K_HELPER, K_CB8, K_PARSER1})
              and all(t["fn"] not in (0x880AC, 0x9EBE0, 0x89A26) for t in triples)
              and len(disp["stw_clears"]) >= 1
              and chain["reg_counts"][hex(DISPATCH_CALLER)] >= 1,
              out["dynamic_dispatcher"])

    boot_tbl = chain["stw_table"]
    rep.check("动态 D3：开机回调表 stw `[0x3F15C..+0x64]` 实测写入 "
              "k=7→`0x880AC`、k=8→`0x9EBE0`、k=9→`0x89A26`，k=0→0",
              boot_tbl.get(hex(TBL_PTR)) == "0x0"
              and boot_tbl.get(hex(TBL_PTR + 7 * 4)) == "0x880ac"
              and boot_tbl.get(hex(TBL_PTR + 8 * 4)) == "0x9ebe0"
              and boot_tbl.get(hex(TBL_PTR + 9 * 4)) == "0x89a26",
              {"stw_total": chain["stw_total"], "table": boot_tbl})

    rep.check("动态 D4：开机表初始化调用 `0x81516` 与分派器调用 `0xACC9C` 自然命中，"
              "而 `0x8136C`/`0x813B4` 两调用者所指向的函数 `0x8199A` 0 命中"
              "（`0x819D2` 运行期不可达）",
              chain["reg_counts"][hex(TBL_INIT_CALLER)] >= 1
              and chain["reg_counts"][hex(DISPATCH_CALLER)] >= 1
              and chain["reg_counts"][hex(ORPHAN_FN)] == 0,
              {"chain_counts": chain["reg_counts"]})

    rep.check("动态 D5：4 处 `sta_tsk(2,0)` 站点 `0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4` "
              "与 k=8 回调 `0x9EBE0`/`0x880CA`/vec `0x1B` RX ISR `0x89BEA` 全 0 命中",
              all(v == 0 for v in sta["reg_counts"].values())
              and all(v == 0 for v in cb["reg_counts"].values()),
              {"sta": sta["reg_counts"], "cb": cb["reg_counts"]})

    off_triples = off["dispatch"]
    off_table_ok = all(
        t["k"] == data[CMD_TBL + t["idx"] * CMD_STRIDE + 3 - BASE]
        and t["fn"] == t["slot_live"]
        and t["k"] not in (K_HELPER, K_CB8, K_PARSER1)
        for t in off_triples)
    rep.check("动态 D6：5 s 全默认关（0 诊断模型）对照下分派器仍自然运行且 "
              "(idx,k,fn) 与静态表/当次槽值一致，k=7/8/9 0 命中，排除诊断模型引入",
              len(off_triples) >= 1 and off_table_ok,
              {"off_count": len(off_triples), "off_triples": off_triples[:8]})

    rep.note("boundary", "纯只读取证：Task2 外部自举唯一静态入口 `0xAD112`→k=8/9 在纯底座 "
                         "40 s 下 0 命中，4 处 sta_tsk(2,0) 全 0；未伪造 idx/回调/parser "
                         "输入、未写自然 RAM，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 223,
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
