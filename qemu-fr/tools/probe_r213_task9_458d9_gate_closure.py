#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 213（P1 §1，承接 R210）：外部模式字节 `[0x3F4CA]` 的消费者语义与
上游分派门 `[0x458D9].bits5..7` 静态解码 + 纯底座定向取证。

R210 证明模式分派器 `0xAEBAA`（`idx=0x20-[0x3F4CA]` 查 32 项表 `0xE6CC8`）
在全镜像 0 处固件写 `[0x3F4CA]`、纯底座恒 0，故 idx32 越界。本轮追 `0xAEBAA`
的唯一立即数引用 `0xAD7AC`，定位其上游函数 `0xAD74E` 的精确门控：

  * `0xAD74E` 以参数 r4 合并 `[0x458D9]`：
      [0x458D9] = ([0x458D9] & 0xFFFFFF1F) | (((r4 >> 8) & 7) << 5)
      [0x458D9] = ([0x458D9] & 0xE3) | ((r4 & 7) << 2)
    （`lsl2 #0xD`=左移 29、`lsr2 #0x8`=右移 24；`lsl2 #0xD`=左移 29、
      `lsr2 #0xB`=右移 27，按 `insns-impl.c` 的 `u4+16` 口径）
  * 调 `0xAD7C0` 后按 `sel = [0x458D9] >> 5` 五路分派：
      {0,1} -> 0xADE7E；2 -> 0xB7F6E；**3 -> 0xAEBAA**；{4..7} -> 0xAEE00。
    故 `sel == 3` 是 `0xAEBAA` 被执行的必要条件，与 `[0x3F4CA]` 同为两道独立闸门。
  * 另 6 处 `[0x3F4CA]` 消费者（`0x8A5C0/0x8A89E/0x8AFE4/0x8B03E/0x8B0AC/0x8B1A0`）
    将其当作模式/标志字节（服务参数、bit0、0..4 开关、非零置位等）。

定向动态（无 g4b 注入纯底座，40 s × 2 + 5 s 默认关对照）：
  * `[0x3F4C8..0x3F4CF]` 仅开机 `0x80518` 写 0，`[0x3F4CA]` 恒 0；
  * `0xAD74E` 自然命中 1 次，r4=1，把 `[0x458D9]` 合并至 `0x4`（sel=0），
    走 `0xAD7A0 -> 0xADE7E`，`0xAD79E`/`0xAEBAA` 及 6 处消费者全部 0 命中。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke、
不臆断 `[0x3F4CA]` 或 `[0x458D9].bits5..7` 的真机源、不宣称自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r213_task9_458d9_gate_closure.py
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
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r213_task9_458d9_gate_closure"
OUT = ART / "r213_task9_458d9_gate_closure.json"

ADDR_MODE = 0x3F4CA
ADDR_SEL = 0x458D9
TABLE = 0xE6CC8
PC_FUNC = 0xAD74E
PC_MERGE1 = 0xAD772
PC_MERGE2 = 0xAD78A
PC_SWITCH = 0xAD78E
PC_BRANCH = 0xAD79E
PC_CALL_ADE7E = 0xAD7A0
PC_CALL_B7F6E = 0xAD7A4
PC_CALL_AEBAA = 0xAD7AC
PC_DISPATCH = 0xAEBAA
PC_CONSUMERS = (0x8A89E, 0x8B03E, 0x8AFE4)
RUNTIME = 40.0
REG_MAX = 100000
STW_MAX = 20000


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


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _reg_events(lines):
    out = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if not m:
            continue
        regs = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
        pm = re.search(r"ps=0x([0-9a-f]+)", m.group(0), re.I)
        out.append({"pc": int(m.group(1), 16),
                    "ps": int(pm.group(1), 16) if pm else None,
                    "steps": int(m.group(5)),
                    "regs": {k: regs.get(k) for k in (0, 1, 4, 5, 6, 7, 8, 12, 13, 15)}})
    return out


def _splog_events(lines):
    out = []
    for line in lines:
        m = re.search(r"FR: SP 采样 pc=0x([0-9a-f]+) sp=0x([0-9a-f]+).*?"
                      r"\[sp\]=0x([0-9a-f]+) \[sp\+4\]=0x([0-9a-f]+)", line, re.I)
        if m:
            out.append({"pc": int(m.group(1), 16), "sp": int(m.group(2), 16),
                        "w0": int(m.group(3), 16), "w1": int(m.group(4), 16),
                        "line": line.strip()})
    return out


def _merge_458d9(old, r4):
    """纯函数：按 0xAD754..0xAD786 精确位merge 计算 [0x458D9] 新值。"""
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


def static_checks(rep, out):
    print("== 静态：0x3F4CA 消费者闭包 + 0xAD74E -> [0x458D9] 五路分派 ==", flush=True)
    data = FW.read_bytes()
    sites = p129.load_sites(data, BASE)
    idx = {pc: (m, v, ln) for pc, m, v, ln in sites}

    # [0x3F4CA] 全镜像地址寄存器前向跟踪（R210 口径）
    regs = {}
    reads, writes, ldis = [], [], []
    for pc, m, v, ln in sites:
        if m in ("ret", "ret:d", "reti"):
            regs = {}
            continue
        if m in ("call", "call:d", "int"):
            for r in range(6):
                regs.pop(r, None)
        areg = v.get("rj") if m in ("ld", "ldub", "st", "stb", "lduh", "sth") else v.get("ri")
        if regs.get(areg) == ADDR_MODE:
            if m.startswith("ld"):
                reads.append(hex(pc))
            elif m in ("st", "stb", "sth"):
                writes.append(hex(pc))
        if m == "ldi:20" and "ri" in v:
            regs[v["ri"]] = v.get("i20")
            if v.get("i20") == ADDR_MODE:
                ldis.append(hex(pc))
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

    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R203/R211 同口径）",
              len(sites) == 233072, {"n": len(sites)})

    rep.check("静态 S1：`[0x3F4CA]` 全镜像 7 处 `ldi:20` 地址装载、10 处 `ldub` 读取、0 处固件写入（R210 复核）",
              len(ldis) == 7 and len(reads) == 10 and len(writes) == 0,
              {"ldi": ldis, "reads": reads, "writes": writes})

    c1 = _disasm(0x8A89C, 0x8A8B8)
    c2 = _disasm(0x8AFE4, 0x8AFEE)
    c3 = _disasm(0x8B03E, 0x8B05C)
    c4 = _disasm(0x8B0AC, 0x8B0B8)
    c5 = _disasm(0x8B1A0, 0x8B1AC)
    c6 = _disasm(PC_DISPATCH, 0xAEBD0)
    out["static"] = {"consumers": {"8a89e": c1, "8afe4": c2, "8b03e": c3,
                                   "8b0ac": c4, "8b1a0": c5, "aebaa": c6}}
    rep.check("静态 S2：6 处其它消费者语义（服务参数 `(2<<8)|mode`、bit0 测试、"
              "0..4 开关、函数参数、非零置位、`idx=0x20-mode`），`[0x3F4CA]` 是外部模式/标志字节",
              _has(c1, 0x8A89E, "#0x3f4ca, r12") and _has(c1, 0x8A8A6, "lsl      #0x8, r6")
              and _has(c1, 0x8A8B6, "int      #0x40")
              and _has(c2, 0x8AFEA, "#0x1, r1") and _has(c2, 0x8AFEC, "and      r1, r0")
              and _has(c3, 0x8B044, "#0x3fca2, r4")
              and all(_has(c3, 0x8B048 + 4 * k, "#0x%x, r0" % k) for k in range(5))
              and _has(c4, 0x8B0B6, "call:d   r12")
              and _has(c5, 0x8B1A6, "#0x0, r0") and _has(c5, 0x8B1AA, "borl     #0x8, r4")
              and _has(c6, PC_DISPATCH, "#0x3f4ca, r12") and _has(c6, 0xAEBB4, "sub      r1, r0")
              and _has(c6, 0xAEBBE, "call     r0"),
              out["static"]["consumers"])

    # 0xAEBAA / 0xAD74E 的直接引用闭包（立即数 + 相对分支 + 原始 4B 表项）
    def direct_refs(target):
        hits = []
        for pc, m, v, ln in sites:
            tg = fr_dis.target_of(pc, v)
            if tg == target:
                hits.append((hex(pc), m, "rel"))
            for k, x in v.items():
                if isinstance(x, int) and x == target:
                    hits.append((hex(pc), m, k))
        raw = []
        pat = target.to_bytes(4, "big")
        p = data.find(pat)
        while p >= 0:
            raw.append(hex(BASE + p))
            p = data.find(pat, p + 1)
        return hits, raw

    refs_disp, raw_disp = direct_refs(PC_DISPATCH)
    refs_func, raw_func = direct_refs(PC_FUNC)
    refs_ret, _ = direct_refs(0xAD74C)
    hdr = int.from_bytes(data[0xFE00C - BASE:0xFE010 - BASE], "big")
    rec = [int.from_bytes(data[0xFE0F0 + 4 * k - BASE:0xFE0F4 + 4 * k - BASE], "big")
           for k in range(7)]
    out["static"]["direct_refs"] = {
        "aebaa": [refs_disp, raw_disp],
        "ad74e": [refs_func, raw_func],
        "ad74c": [refs_ret],
        "task9_record": [hex(hdr), [hex(x) for x in rec]],
    }
    rep.check("静态 S3：`0xAEBAA` 全镜像唯一立即数引用 `0xAD7AC`；"
              "`0xAD74E` 0 处直接 call/分支引用、唯一原始 4B 字在 RealOS 任务描述表 `0xFE100`"
              "（表头 `0xFE00C=0x000C001C`、stride `0x1C`，Task 9 记录 `0xFE0F0`："
              "w1=`0x00090003` tid=9/prio=3、w4=`0xAD74E` 入口、w5=`0x46B54` 栈块）；"
              "相邻 `0xAD74C ret` 有 10 处函数指针引用（空回调桩）",
              refs_disp == [("0xad7ac", "ldi:20", "i20")]
              and raw_disp == []
              and refs_func == [] and raw_func == ["0xfe100"]
              and hdr == 0x000C001C
              and rec[1] == 0x00090003 and rec[4] == PC_FUNC and rec[5] == 0x00046B54
              and len(refs_ret) == 10,
              out["static"]["direct_refs"])

    fn = _disasm(PC_FUNC, 0xAD7BE)
    tgt = {}
    for pc in (0xAD790, 0xAD794, 0xAD798, 0xAD79C, 0xAD79E, 0xAD7A2, 0xAD7AA):
        for pc2, m, v, ln in sites:
            if pc2 == pc:
                tgt[hex(pc)] = hex(fr_dis.target_of(pc, v))
                break
    out["static"]["func_ad74e"] = fn
    out["static"]["branch_targets"] = tgt
    rep.check("静态 S4：`0xAD74E` 以精确 `lsl2/lsr2` 合并 `[0x458D9]`（bit5..7←(r4>>8)&7、"
              "bit2..4←r4&7），调 `0xAD7C0` 后按 `sel=[0x458D9]>>5` 五路分派；"
              "仅 `sel==3` 到 `0xAD7AC -> 0xAEBAA`（{0,1}→0xADE7E、2→0xB7F6E、4..7→0xAEE00）",
              _has(fn, 0xAD754, "#0xff00, r0") and _has(fn, 0xAD762, "lsl2     #0xd, r0")
              and _has(fn, 0xAD76C, "lsr2     #0x8, r0") and _has(fn, 0xAD766, "#0xffffff1f, r2")
              and _has(fn, 0xAD772, "stb      r8, r0")
              and _has(fn, 0xAD77E, "#0xe3, r1") and _has(fn, 0xAD780, "lsr2     #0xb, r4")
              and _has(fn, 0xAD788, "call:d   op5=1, *54")
              and _has(fn, PC_SWITCH, "lsr      #0x5, r0")
              and _has(fn, PC_BRANCH, "bra      cc=0, *18")
              and _has(fn, PC_CALL_AEBAA, "#0xaebaa, r12")
              and tgt.get("0xad790") == hex(PC_CALL_ADE7E)
              and tgt.get("0xad794") == hex(PC_CALL_ADE7E)
              and tgt.get("0xad798") == hex(PC_CALL_B7F6E)
              and tgt.get("0xad79c") == hex(PC_CALL_AEBAA)
              and tgt.get("0xad79e") == hex(0xAD7B2)
              and tgt.get("0xad7a2") == hex(0xAD7B2)
              and tgt.get("0xad7aa") == hex(0xAD7B2),
              {"branch_targets": tgt, "switch": [x for x in fn if x.startswith("000ad78")]})

    tbl = [int.from_bytes(data[TABLE + 4 * k - BASE:TABLE + 4 * k - BASE + 4], "big")
           for k in range(33)]
    truth = [(s, hex(_sel_target(s))) for s in range(8)]
    rep.check("静态 S5：纯函数真值表（非恒真）——仅 sel==3 → 0xAEBAA；"
              "r4=1, old=0 合并得 [0x458D9]=0x4、sel=0 → 0xADE7E；"
              "模式表 0x1E→0xB57F8（R210 复核）",
              [x[1] for x in truth].count(hex(PC_DISPATCH)) == 1
              and truth[3][1] == hex(PC_DISPATCH)
              and _merge_458d9(0, 1) == 0x4
              and _sel_target(_merge_458d9(0, 1) >> 5) == 0xADE7E
              and tbl[0x20 - 0x1E] == 0xB57F8
              and tbl[32] == 0x22A30000,
              {"sel_truth": truth, "merge_0_r4_1": hex(_merge_458d9(0, 1)),
               "table_1e": hex(tbl[2]), "table_oob": hex(tbl[32])})


def _run(label, runtime, reg_pcs, stw_addr, stw_len, frt=True, ser560=True, splog=False):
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
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reg_pcs[0],
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % reg_pcs[1],
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % reg_pcs[2],
           "-global", "fr-cpu.reglog-max=%d" % REG_MAX,
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=%d" % stw_len,
           "-global", "fr-cpu.stw-max=%d" % STW_MAX]
    if splog:
        ag += ["-global", "fr-cpu.splog-on-pc=0x%X" % PC_FUNC,
               "-global", "fr-cpu.splog-max=4"]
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
    regs = _reg_events(lines)
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_pcs": [hex(p) for p in reg_pcs],
            "reg_counts": {hex(p): sum(1 for e in regs if e["pc"] == p) for p in reg_pcs},
            "reg_sample": [{"pc": hex(e["pc"]), "steps": e["steps"],
                            "ps": hex(e["ps"]) if e.get("ps") is not None else None,
                            "regs": {hex(k): hex(v) if v is not None else None
                                     for k, v in e["regs"].items() if v is not None}}
                           for e in regs[:8]],
            "splog": _splog_events(lines),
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
        ("r212_gate", RUNTIME, (PC_FUNC, PC_BRANCH, PC_DISPATCH), 0x458D8, 8, True, True, True),
        ("r212_mode", RUNTIME, PC_CONSUMERS, 0x3F4C8, 8, True, True, False),
        ("r212_off", 5.0, (PC_FUNC, PC_DISPATCH, PC_CONSUMERS[1]), 0x458D8, 8, False, False, False),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    gate, mode, off = runs
    out["runs"] = runs

    rep.check("动态 D1：三组全部 phase=spi / error=None，40 s 两组自然触发 FRT_BE vec 0x3E",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all((r["b_count"] or 0) > 100 for r in runs)
              and all(len(r["frt_irq"]) >= 1 for r in (gate, mode)),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"], "frt_irq": r["frt_irq"]} for r in runs])

    rep.check("动态 D2：`[0x3F4C8..0x3F4CF]` 仅开机 `0x80518` 写 0，模式字节 `[0x3F4CA]` 恒 0"
              " → `idx=0x20` 指向非固件表项 `0x22A30000`",
              mode["stw_total"] > 0
              and all(v == "0x0" for v in mode["stw_vals"])
              and mode["stw_pcs"] == ["0x80518"],
              {"stw_total": mode["stw_total"], "vals": mode["stw_vals"],
               "pcs": mode["stw_pcs"], "sample": mode["stw_sample"][:3]})

    rep.check("动态 D3：`[0x458D9]` 自然写值落在 {0x0,0x1,0x4,0x10,0x11}，"
              "`sel=[0x458D9]>>5` 恒 0 → `0xAD79E`/`0xAEBAA` 0 命中，"
              "故 `sel==3` 门从未放行 `0xAEBAA`",
              gate["sel_vals"] == ["0x0"]
              and gate["reg_counts"][hex(PC_BRANCH)] == 0
              and gate["reg_counts"][hex(PC_DISPATCH)] == 0
              and gate["reg_counts"][hex(PC_FUNC)] == 1,
              {"sel_vals": gate["sel_vals"], "stw_vals": gate["stw_vals"],
               "stw_pcs": gate["stw_pcs"], "reg_counts": gate["reg_counts"]})

    e = [x for x in gate["reg_sample"] if x["pc"] == hex(PC_FUNC)]
    sp = gate["splog"]
    rep.check("动态 D4：RealOS Task 9 入口 `0xAD74E` 唯一自然命中带 r4=1（sta_tsk 启动参数）；"
              "只读 splog 证 `[SP]=0`、r15=0x46BA0 在用户栈区（非 call 返回帧）",
              len(e) == 1 and e[0]["regs"].get("0x4") == "0x1"
              and e[0]["regs"].get("0xf") == "0x46ba0"
              and len(sp) == 1 and sp[0]["w0"] == 0
              and int(e[0]["regs"]["0xf"], 16) != 0,
              {"reg_event": e, "splog": [x["line"] for x in sp]})

    merge = [(x["old"], x["new"]) for x in gate["stw_sample"]
             if x["addr"] == hex(ADDR_SEL) and x["pc"] == hex(PC_MERGE2)]
    rep.check("动态 D5：静态 merge 公式预测 `(old=0, r4=1) -> 0x4, sel=0 -> 0xADE7E`"
              " 与动态 `0xAD78A` 写 `[0x458D9] 0->4` 逐位吻合",
              merge == [("0x0", hex(_merge_458d9(0, 1)))]
              and _sel_target(0x4 >> 5) == 0xADE7E,
              {"merge_events": merge, "predicted": hex(_merge_458d9(0, 1))})

    rep.check("动态 D6：`[0x3F4CA]` 6 处其它消费者 3 PC 在 40 s 全 0；"
              "5 s 默认关对照中 Task 9 入口仍自然命中 1 次（r4=1、merge 0->4），"
              "但 `0xAEBAA` 与消费者 `0x8B03E` 全 0",
              all(v == 0 for v in mode["reg_counts"].values())
              and off["phase"] == "spi" and off["error"] is None
              and off["reg_counts"][hex(PC_FUNC)] == 1
              and off["reg_counts"][hex(PC_DISPATCH)] == 0
              and off["reg_counts"][hex(PC_CONSUMERS[1])] == 0
              and off["sel_vals"] == ["0x0"],
              {"mode": mode["reg_counts"], "off": off["reg_counts"],
               "off_sel": off["sel_vals"], "off_stw_sample": off["stw_sample"][:4]})

    rep.note("boundary", "Task 9 入口 `0xAD74E` 由 RealOS 任务表 `0xFE100` 调度（r4=1、[SP]=0），"
                         "但 `[0x3F4CA]` 与 `[0x458D9].bits5..7` 的真机写入源仍未定；"
                         " sel==3 与 [0x3F4CA]∈[1,0x20] 为两道独立必要门，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 213,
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
