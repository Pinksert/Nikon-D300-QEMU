#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 222（P1 §1，承接 R218/R221）：Task 2 四处 `sys_sta_tsk(2,0)` 的
vec `0x1B` / `[0x3F048]` 挂接链与 A UART0 (`0x60..0x67`) 建模缺口闭包。

核验并扩展用户提供的 4 处启动点/两套串口解析器反汇编结论：

  * 4 处 `sys_sta_tsk(2,0)` 全镜像精确站点 `0x819D2`/`0x880FA`/`0x89A5C`/
    `0x89BD4`；`0x89BD4` 位于首个 vec `0x1B` RX ISR `0x89B60`（不是
    `0x89BEA`），`0x89BEA` 是另一段 RX ISR，与 `0x89B60` 分别由
    `0x89850`/`0x89A0A` 装入共享槽 `[0x3F048]`（vec `0x1B` / ICR `[0x44B]`）。
  * 精确化并发口径：`0x8199A` 为真实函数入口（`0x81998` 是 `ret:d`
    延迟槽），`0x819C6 btstl #0x8,r8` 判的是 `[0x3F0EA].bit3`（非 `[0x3F40A]`）；
    `[0x3F048]` 写指令在 `0x89858`/`0x89A12`（`ldi` 在 `0x89850`/`0x89A0A`）。
  * `[0x3FE66]` 两处写者 `0x89AAA`/`0x89C6E` 均跟 `call 0x89AD2` 查
    `0xE3C5C` 表（idx11 `"ES"`=`0x45530001`/`0x8A5CC`、idx45
    `"SS"`=`0x53530000`/`0x8B036`）；R218 已闭合 reader1/index 门。
  * **动态缺口**：纯底座 40 s 下 vec `0x1B` ISR `0x080BD4` 0 命中，
    `[0x3F048]` 仅取 `{0,0x88A96}`（由 `0x88A8A` 装入），从未装
    `0x89B60`/`0x89BEA`；QEMU `nikon_d300.c:3860` 的 A UART0
    (`0x60..0x67`, `D300_A_UART_SOCK`) 由 `D300_A_UART` 门控，而
    `SpiDuplexBridge` 默认只开 `D300_A_UART1`/`D300_A_UART3`，
    unimp 日志仅见 `[0x00080]`/`[0x00090]`，无 `[0x00060]`。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/parser 输入、
不宣称自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r222_task2_sta_vec1b_uart60_closure.py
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
import probe_r124_cmd05_payload_chain as p124  # noqa: E402
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r222_task2_sta_vec1b_uart60_closure"
OUT = ART / "r222_task2_sta_vec1b_uart60_closure.json"

STA_SITES = (0x0819D2, 0x0880FA, 0x089A5C, 0x089BD4)
VEC1B_ISR = 0x080BD4
ICR1B = 0x44B
SLOT_1B = 0x3F048
FUNC_8199A = 0x08199A
CALLER_A = 0x08136C
CALLER_B = 0x0813B4
PC_819C6 = 0x0819C6
CB_89B60 = 0x089B60
CB_89BEA = 0x089BEA
TBL_BASE = 0x0E3C5C
IDX_ES = 11
IDX_SS = 45
RUNTIME = 40.0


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
    fr_dis.ANNOTATE = True
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _refs(idx, order, target):
    hits = []
    for pc in order:
        m, v = idx[pc]
        tg = fr_dis.target_of(pc, v)
        if tg == target:
            hits.append((hex(pc), m, "rel"))
        for k, x in v.items():
            if isinstance(x, int) and x == target:
                hits.append((hex(pc), m, k))
    return hits


def _svc_sta_tsk2(idx, order):
    pos = {pc: i for i, pc in enumerate(order)}
    out = []
    for pc in order:
        m, v = idx[pc]
        if m == "int" and 0x40 in v.values():
            vals = {}
            for q in order[max(0, pos[pc] - 8):pos[pc] + 1]:
                mm, vv = idx[q]
                if mm.startswith("ldi") and "ri" in vv:
                    val = vv.get("i8", vv.get("i20"))
                    if val is not None:
                        vals[vv["ri"]] = val
            if vals.get(12) == 0xE9 and vals.get(4) == 2 and vals.get(5) == 0:
                out.append(pc)
    return out


def _run(label, runtime, reg_pcs, stw_addr, stw_len, frt=True, ser560=True,
         a_debug=None):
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
           "-global", "fr-cpu.reglog-max=100000",
           "-global", "fr-cpu.stw-addr=0x%X" % stw_addr,
           "-global", "fr-cpu.stw-len=%d" % stw_len,
           "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % reg_pcs[0],
                            a_globals=ag, watch_a=wa, watch_b=wb, a_debug=a_debug)
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [int(m.group(1), 16) for line in lines
            for m in [p124.REG_RE.search(line)] if m]
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    by_addr = {}
    for e in stw:
        by_addr.setdefault(hex(e["addr"]), set()).add(hex(e["new"]))
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_counts": {hex(p): sum(1 for pc in regs if pc == p) for p in reg_pcs},
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_by_addr": {k: sorted(v) for k, v in sorted(by_addr.items())},
            "stw_sample": [{"addr": hex(e["addr"]), "new": hex(e["new"]),
                            "pc": hex(e["pc"]), "steps": e["steps"]} for e in stw[:8]],
            "uart_banners": [l for l in lines if "FR-A-UART[" in l and
                             ("connected" in l or "reset" in l)]}


def static_checks(rep, out):
    print("== 静态：4 处 sta_tsk(2,0)、vec 0x1B 槽与协议表 ==", flush=True)
    data = FW.read_bytes()
    idx, order = p209._decode()
    sites = _svc_sta_tsk2(idx, order)
    refs = {hex(t): _refs(idx, order, t) for t in
            (FUNC_8199A, 0x0880CA, 0x089A26, CB_89B60, CB_89BEA, 0x0899A0)}
    vec1b = int.from_bytes(data[0xFFF90 - BASE:0xFFF94 - BASE], "big")
    icr = _disasm(0x08024A, 0x080256) + _disasm(0x0F8260, 0x0F826C)
    slot_refs = _refs(idx, order, SLOT_1B)
    fn_tab = _disasm(0x0AD144, 0x0AD1B0)
    cb1 = _disasm(0x089B74, 0x089BD8)
    p1 = _disasm(0x089A26, 0x089AB0)
    p2 = _disasm(0x089BEA, 0x089C74)
    def word(a):
        return int.from_bytes(data[a - BASE:a + 4 - BASE], "big")
    es = [word(TBL_BASE + IDX_ES * 12 + 4 * k) for k in range(3)]
    ss = [word(TBL_BASE + IDX_SS * 12 + 4 * k) for k in range(3)]
    bridge = read_source((REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"), encoding="utf-8")
    csrc = read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8")

    out["static"] = {"sta_sites": [hex(x) for x in sites], "refs": refs,
                     "vec1b": hex(vec1b), "slot_refs": slot_refs,
                     "es": [hex(x) for x in es], "ss": [hex(x) for x in ss]}
    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R218/R220 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1：全镜像恰 4 处 `sys_sta_tsk(2,0)`（服务 `0xE9`）"
              " `0x819D2`/`0x880FA`/`0x89A5C`/`0x89BD4`；`0x89BD4` 属于"
              " 首个 vec `0x1B` RX ISR `0x89B60`（非 `0x89BEA`），"
              " `0x8199A` 为真实入口（`0x81998` 是 `ret:d` 延迟槽）",
              sites == list(STA_SITES)
              and refs[hex(FUNC_8199A)] == [("0x8136c", "call", "rel"),
                                            ("0x813b4", "call", "rel")]
              and [x[0] for x in refs[hex(0x0880CA)]] == ["0x9ec00", "0x9ec1c", "0x9ec4c"]
              and refs[hex(0x089A26)] == [("0xad18e", "ldi:20", "i20")]
              and refs[hex(CB_89B60)] == [("0x89a0a", "ldi:20", "i20")]
              and refs[hex(CB_89BEA)] == [("0x89850", "ldi:20", "i20")]
              and refs[hex(0x0899A0)] == [("0x89e2e", "call", "rel")],
              {"sites": out["static"]["sta_sites"], "refs": refs,
               "81998": _disasm(0x081996, 0x08199E)})

    rep.check("静态 S2：A 向量 `0x1B → 0x080BD4`（`ICR [0x44B]=0x1A`）；"
              " 共享槽 `[0x3F048]` 全镜像 7 处引用，安装点含"
              " `0x88A8A→0x88A96`、`0x89858→0x89BEA`、`0x89A12→0x89B60`"
              "（`ldi r0` 在 `0x89850`/`0x89A0A`）",
              vec1b == VEC1B_ISR
              and any(x.startswith("0008024c") and "#0x1a, r0" in x for x in icr)
              and _has(icr, 0x08024E, "#0x44b, r12")
              and _has(icr, 0x080252, "stb      r12, r0")
              and len(slot_refs) == 7
              and _has(_disasm(0x088A80, 0x088A8E), 0x088A82, "#0x88a96, r0")
              and _has(_disasm(0x089850, 0x08985C), 0x089850, "#0x89bea, r0")
              and _has(_disasm(0x089A0A, 0x089A16), 0x089A0A, "#0x89b60, r0")
              and _has(_disasm(0x089A0A, 0x089A16), 0x089A12, "st       r12, r0"),
              {"vec1b": hex(vec1b), "icr": icr, "slot_refs": slot_refs})

    rep.check("静态 S3：启动门与协议链精确化："
              " `0x8199E #0x3F0EA,r8` + `0x819C6 btstl #0x8,r8` 判 `[0x3F0EA].bit3`"
              "（非 `[0x3F40A]`）；`0x89B60` 与 `0x89A26` 均校验 `0x53 0x53`（\"SS\"）；"
              " `[0x3FE66]` 两处写者 `0x89AAA`/`0x89C6E` 跟 `call 0x89AD2` 查 53 项表"
              "（idx11 `0x45530001`/`0x8A5CC` \"ES\"、idx45 `0x53530000`/`0x8B036` \"SS\"）",
              _has(_disasm(0x08199A, 0x0819DC), 0x08199E, "#0x3f0ea, r8")
              and _has(_disasm(0x08199A, 0x0819DC), PC_819C6, "btstl    #0x8, r8")
              and _has(_disasm(0x08199A, 0x0819DC), 0x0819C8, "-> 0x0819d4")
              and _has(cb1, 0x089BB0, "#0x53, r1") and _has(cb1, 0x089BBA, "#0x53, r1")
              and _has(p1, 0x089A28, "#0x41952, r5")
              and _has(p1, 0x089A40, "#0x53, r1") and _has(p1, 0x089A4A, "#0x53, r1")
              and _has(p1, 0x089AA2, "-> 0x089ad2") and _has(p1, 0x089AAA, "stb      r12, r4")
              and _has(p2, 0x089C66, "-> 0x089ad2") and _has(p2, 0x089C6E, "stb      r12, r4")
              and _has(fn_tab, 0x0AD144, "#0x3f15c, r4")
              and _has(fn_tab, 0x0AD18E, "#0x89a26, r0")
              and es == [0x45530001, 0x0008A5CC, 0x0]
              and ss == [0x53530000, 0x0008B036, 0x0],
              {"es": out["static"]["es"], "ss": out["static"]["ss"],
               "8199a": [x for x in _disasm(0x08199A, 0x0819DC)
                         if x.startswith("0008199e") or x.startswith("000819c6")
                         or x.startswith("000819c8")]})

    rep.check("静态 S4（建模缺口）：QEMU A UART0 `0x60..0x67` 由 `D300_A_UART`"
              " 门控，而 `SpiDuplexBridge` 默认仅开 `D300_A_UART1`/`D300_A_UART3`，"
              " unimp 中无 `[0x00060]` 器件 → 无 vec `0x1B` 硬件源",
              'd300_a_uart_add(0x00060, 8, 7, "d300-a.uart60", "D300_A_UART_SOCK")' in csrc
              and 'if (d300_env_on("D300_A_UART")) {' in csrc
              and 'D300_A_UART1="1"' in bridge and 'D300_A_UART3="1"' in bridge
              and 'D300_A_UART="1"' not in bridge.split("if self.watch_a:")[0],
              {"bridge_env": [l.strip() for l in bridge.splitlines()
                              if "D300_A_UART" in l][:8]})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 全默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r222_vec1b", RUNTIME, (VEC1B_ISR, CB_89B60, CB_89BEA), SLOT_1B, 8,
         True, True, "unimp"),
        ("r222_sta", RUNTIME, (0x0819D2, 0x0880FA, 0x089A5C), 0x3FE64, 4,
         True, True, None),
        ("r222_idx", RUNTIME, (0x089BD4, 0x089AAA, 0x089C6E), 0x3FE64, 4,
         True, True, None),
        ("r222_gate", RUNTIME, (FUNC_8199A, CALLER_A, CALLER_B), 0x3F0EA, 4,
         True, True, None),
        ("r222_off", 5.0, (VEC1B_ISR, CB_89B60, 0x0819D2), SLOT_1B, 8,
         False, False, None),
    ]
    with ThreadPoolExecutor(max_workers=5) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    v1b, sta, idx, gate, off = runs
    out["runs"] = runs

    rep.check("动态 D1：四组全部 phase=spi / error=None，40 s 三组自然触发 FRT_BE vec 0x3E",
              all(x["phase"] == "spi" and x["error"] is None for x in runs)
              and all(len(x["frt_irq"]) >= 1 for x in (v1b, sta, idx, gate)),
              [{"label": x["label"], "phase": x["phase"], "error": x["error"],
                "b_count": x["b_count"], "frt": x["frt_irq"]} for x in runs])

    rep.check("动态 D2：vec `0x1B` ISR `0x080BD4` 与两 RX ISR `0x89B60`/`0x89BEA`"
              " 全 0 命中；槽 `[0x3F048..0x3F04F]` 仅取 `{0,0x88A96}`（由"
              " `0x88A8A` 装入），从未装 `0x89B60`/`0x89BEA`",
              all(v == 0 for v in v1b["reg_counts"].values())
              and v1b["stw_by_addr"].get("0x3f048", []) == ["0x0", "0x88a96"]
              and "0x89b60" not in v1b["stw_vals"]
              and "0x89bea" not in v1b["stw_vals"],
              {"counts": v1b["reg_counts"], "slot48": v1b["stw_by_addr"].get("0x3f048"),
               "sample": v1b["stw_sample"][:4]})

    rep.check("动态 D3：4 处 `sys_sta_tsk(2,0)` 与两 `[0x3FE66]` 索引写者全 0；"
              " 含 `[0x3FE66]` 的字 `0x3FE64` 仅见开机清零与 vec `0x23` 回调"
              " `0xA6940 sth` 写 `0x0055` 到 `0x3FE64..65`（`[0x3FE66]` 仍 0）",
              all(v == 0 for v in sta["reg_counts"].values())
              and all(v == 0 for v in idx["reg_counts"].values())
              and sta["stw_by_addr"].get("0x3fe64", []) == ["0x0", "0x55"]
              and all(x["pc"] == "0xa6940" for x in sta["stw_sample"][1:3]),
              {"sta": sta["reg_counts"], "idx": idx["reg_counts"],
               "fe64": sta["stw_by_addr"], "sample": sta["stw_sample"][:3]})

    rep.check("动态 D4：`0x8199A` 与两调用者 `0x8136C`/`0x813B4` 全 0；"
              " `[0x3F0EA]` 自然取值 `{0,0x10,0x30}` 的 bit3 恒 0"
              "（静态门本可放行，阻塞在更早的调用链）",
              all(v == 0 for v in gate["reg_counts"].values())
              and set(gate["stw_by_addr"].get("0x3f0ea", [])) <= {"0x0", "0x10", "0x30"}
              and all((int(v, 16) & 8) == 0
                      for v in gate["stw_by_addr"].get("0x3f0ea", [])),
              {"counts": gate["reg_counts"], "3f0ea": gate["stw_by_addr"].get("0x3f0ea")})

    rep.check("动态 D5：unimp 日志证实 A `[0x00080]`/`[0x00090]` UART 已建，"
              "`[0x00060]` UART 未建（无 connected/reset 行）",
              any("FR-A-UART[0x00080]" in l for l in v1b["uart_banners"])
              and any("FR-A-UART[0x00090]" in l for l in v1b["uart_banners"])
              and not any("FR-A-UART[0x00060]" in l for l in v1b["uart_banners"]),
              v1b["uart_banners"][:8])

    rep.check("动态 D6：5 s 全默认关对照 vec `0x1B`/`0x89B60`/`0x819D2`"
              " 仍全 0，`[0x3F048]` 仅 `{0,0x88A96}`",
              off["phase"] == "spi" and off["error"] is None
              and all(v == 0 for v in off["reg_counts"].values())
              and set(off["stw_by_addr"].get("0x3f048", [])) <= {"0x0", "0x88a96"},
              {"counts": off["reg_counts"], "slot48": off["stw_by_addr"].get("0x3f048")})

    rep.note("boundary", "用户提供的 4 处 sta_tsk(2,0)/两解析器/\"SS\"-\"ES\" 协议链"
                         "静态核验成立，并精确化 `0x8199A` 入口、`[0x3F0EA].bit3` 门与"
                         "`0x89BD4∈0x89B60`（非 `0x89BEA`）。当前底座 vec `0x1B` 0 命中"
                         "且 A UART0 `0x60..0x67` 未建模，无 \"SS\"/\"ES\" 真机帧源；"
                         "不外推、不伪造帧/flag/IRQ，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 222,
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
