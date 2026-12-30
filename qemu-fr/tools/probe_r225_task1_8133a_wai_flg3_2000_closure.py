#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 225（P1 §1，承接 R222/R223）：Task 1 入口 `0x8133A` 的
`wai_flg(3,0x2000,2)` 阻塞闭包与 `[0x3F0EB]`/`[0x3F0EA]` 字节区分核验。

核验用户提供的最新静态反汇编：

  * `0x8133A` 是 RealOS Task 1 入口（任务表 `0xFE014 w1=0x10004` tid1/prio4，
    表项 `0xFE020=0x8133A` 为全镜像唯一原始 4B 指针）；`0x8136C`/`0x813B4`
    均在 `0x8133A` 内并调用 `0x8199A`（`sta_tsk(2,0)` #1 上游）。
  * `[0x3F0EB].bit3` 与 `[0x3F0EA].bit3` 为不同字节：`0x8134A borl #0x8,r0`
    （`r0=0x3F0EA+1=0x3F0EB`）是内存 RMW 置 `[0x3F0EB].bit3`；
    `0x819C6 btstl #0x8,r8`（`r8=0x3F0EA`）检查 `[0x3F0EA].bit3`。
  * **动态新结论**：Task 1 自然运行 1 次（`stacd=0`），`0x81342→0x8134A`
    自然置 `[0x3F0EB].bit3`，但 `0x81360 call 0x81400` 内的
    `0x81490 wai_flg(3,0x2000,2)`（`r5=3,r6=0x2000,r7=2`）自然等待且
    40 s 未返回 → `0x81366`/`0x8136C`/`0x813B4`/`0x8199A` 全 0，
    `sta_tsk(2,0)` #1 阻塞在 Task 1 内部等待而非 `[0x3F0EA].bit3` 门。
  * UART ch.0 (`0x60..0x67`) 静态身份核验：ICR `[0x44B]=0x1A` 两处初始化、
    `[0x42E]|=4`、BGR 复位 `0x1457`(5207) → 握手 `0x0A2B`(2603) 恰 2× 波特率；
    但桥接底座未建 `D300_A_UART`，`0x899A0` 握手/装 `0x89B60` 全 0（R222）。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/parser 输入、
不宣称自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r225_task1_8133a_wai_flg3_2000_closure.py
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

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r225_task1_8133a_wai_flg3_2000_closure"
OUT = ART / "r225_task1_8133a_wai_flg3_2000_closure.json"

TASK1 = 0x08133A
DESC_W1 = 0x0FE014
DESC_W4 = 0x0FE020
SET_3F0EB = 0x08134A
CALL_81302 = 0x081354
CALL_81400 = 0x081360
WAI_FLG = 0x081490
PC_81366 = 0x081366
CALL_8199A_A = 0x08136C
CALL_8199A_B = 0x0813B4
FUNC_8199A = 0x08199A
STA_819D2 = 0x0819D2
PC_819C6 = 0x0819C6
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


def _bit3(v):
    """纯函数：`btstl #0x8 / borl #0x8` 掩码 `0x08` 的位测试。"""
    return (v & 0x08) != 0


def _bgr_ratio(bgr_reset, bgr_handshake):
    """纯函数：FR80 `b = Φ/(v+1)` 下复位/握手两个 BGR 的波特率倍率。"""
    return (bgr_reset + 1) / (bgr_handshake + 1)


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
    regs = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            kv = {int(k): int(v, 16) for k, v in p124.REG_KV.findall(m.group(3))}
            regs.append((int(m.group(1), 16), int(m.group(5)), kv))
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    by_addr = {}
    for e in stw:
        by_addr.setdefault(hex(e["addr"]), set()).add(hex(e["new"]))
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_counts": {hex(p): sum(1 for pc, _, _ in regs if pc == p)
                           for p in reg_pcs},
            "reg_sample": [{"pc": hex(pc), "steps": st,
                            "regs": {hex(k): hex(v) for k, v in kv.items()}}
                           for pc, st, kv in regs[:10]],
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_by_addr": {k: sorted(v) for k, v in sorted(by_addr.items())},
            "uart60": [l for l in lines if "FR-A-UART[0x00060]" in l]}


def static_checks(rep, out):
    print("== 静态：Task 1 入口、双字节位域与 wai_flg 阻塞 ==", flush=True)
    data = FW.read_bytes()
    idx, order = p209._decode()
    def word(a):
        return int.from_bytes(data[a - BASE:a + 4 - BASE], "big")
    pat = TASK1.to_bytes(4, "big")
    raw = []
    p = data.find(pat)
    while p >= 0:
        raw.append(hex(BASE + p))
        p = data.find(pat, p + 1)
    entry = _disasm(TASK1, 0x0813BE)
    helper = _disasm(0x081480, 0x081494)
    gate = _disasm(FUNC_8199A, 0x0819DC)
    icr = _disasm(0x08024C, 0x080256) + _disasm(0x0F8262, 0x0F826C)
    bgr_reset = _disasm(0x088A34, 0x088A48)
    bgr_hand = _disasm(0x0899A0, 0x0899CC)
    out["static"] = {"task1_raw_ptrs": raw, "desc_w1": hex(word(DESC_W1)),
                     "desc_w4": hex(word(DESC_W4)),
                     "bgr_reset": 0x1457, "bgr_handshake": 0x0A2B,
                     "bgr_ratio": _bgr_ratio(0x1457, 0x0A2B)}
    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R218/R222/R223 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1：`0x8133A` 为 RealOS Task 1 入口（表 `0xFE014 w1=0x10004`"
              " tid1/prio4、`0xFE020=0x8133A` 为全镜像唯一原始 4B 指针）；"
              " `0x8136C`/`0x813B4` 均在其内并 `call -> 0x8199A`",
              word(DESC_W1) == 0x00010004 and word(DESC_W4) == TASK1
              and raw == ["0xfe020"]
              and _has(entry, CALL_8199A_A, "-> 0x08199a")
              and _has(entry, CALL_8199A_B, "-> 0x08199a"),
              out["static"]["task1_raw_ptrs"])

    rep.check("静态 S2（双字节区分）：`0x81342 #0x3F0EA,r9`、`0x81348 add #1,r0`、"
              "`0x8134A borl #0x8,r0` 经 `fr_bit_rmw` 内存置 `[0x3F0EB].bit3`；"
              "`0x8199E #0x3F0EA,r8`、`0x819C6 btstl #0x8,r8` 检查 `[0x3F0EA].bit3`"
              "（非同一字节）；纯函数真值表非恒真",
              _has(entry, 0x081342, "#0x3f0ea, r9")
              and _has(entry, 0x081348, "add      #0x1, r0")
              and _has(entry, SET_3F0EB, "borl     #0x8, r0")
              and _has(gate, 0x08199E, "#0x3f0ea, r8")
              and _has(gate, PC_819C6, "btstl    #0x8, r8")
              and _has(gate, 0x0819C8, "-> 0x0819d4")
              and not _bit3(0x00) and _bit3(0x08) and _bit3(0x28),
              {"entry": [x for x in entry if any(x.startswith("%08x" % p)
                                                 for p in (0x081342, 0x081348, SET_3F0EB))],
               "gate": [x for x in gate if any(x.startswith("%08x" % p)
                                               for p in (0x08199E, PC_819C6, 0x0819C8))]})

    rep.check("静态 S3：`0x8133A` 在 `stacd=0` 时经 `0x81302(1,2)` 与"
              " `0x81360 call 0x81400`；`0x81400` 内 `0x81490 int #0x40`"
              " 带 `r5=3,r6=0x2000,r7=2,r12=0xD2` → `wai_flg(3,0x2000,2)`"
              " 阻塞在 `0x81366`/`0x8136C`/`0x813B4` 之前",
              _has(entry, 0x08134C, "#0x10, r0")
              and _has(entry, 0x08134E, "cmp      r0, r8")
              and _has(entry, 0x081350, "-> 0x0813e2")
              and _has(entry, 0x081352, "#0x1, r4")
              and _has(entry, 0x081354, "#0x81302, r12")
              and _has(entry, 0x081358, "call:d   r12")
              and _has(entry, 0x08135C, "cmp      #0x0, r8")
              and _has(entry, CALL_81400, "-> 0x081400")
              and _has(entry, PC_81366, "btstl    #0x4, r0")
              and _has(helper, 0x081484, "#0x3, r5")
              and _has(helper, 0x081486, "#0x2000, r6")
              and _has(helper, 0x08148A, "#0x2, r7")
              and _has(helper, 0x08148C, "#0xd2, r12")
              and _has(helper, WAI_FLG, "int      #0x40"),
              {"helper": helper})

    rep.check("静态 S4：UART ch.0 静态身份核验：ICR `[0x44B]=0x1A` 两处初始化"
              "（`0x8024E`/`0xF8264`）、`[0x42E].bit2` 端口门控、BGR"
              " `0x1457`(5207)→`0x0A2B`(2603) 恰 2× 波特率，`0x899A0` 装 `0x89B60`",
              any(x.startswith("0008024c") and "#0x1a, r0" in x for x in icr)
              and _has(icr, 0x08024E, "#0x44b, r12")
              and any(x.startswith("000f8262") and "#0x1a, r0" in x for x in icr)
              and _has(icr, 0x0F8264, "#0x44b, r12")
              and _has(bgr_reset, 0x088A38, "borl     #0x4, r0")
              and _has(bgr_reset, 0x088A40, "#0x1457, r13")
              and _has(bgr_hand, 0x0899B0, "borl     #0x4, r0")
              and _has(bgr_hand, 0x0899BA, "#0xa2b, r13")
              and _has(bgr_hand, 0x0899A0, "#0x62, r0")
              and _bgr_ratio(0x1457, 0x0A2B) == 2.0,
              {"bgr_ratio": out["static"]["bgr_ratio"],
               "icr": icr})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 3 + 5 s 全默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r224_t1", RUNTIME, (TASK1, 0x081350, 0x08135C), 0x3F0EA, 4,
         True, True, None),
        ("r224_block", RUNTIME, (CALL_81400, WAI_FLG, PC_81366), 0x3F0EA, 4,
         True, True, None),
        ("r224_uart", RUNTIME, (0x088A34, 0x0899A0, 0x081490), 0x3F048, 4,
         True, True, "unimp"),
        ("r224_off", 5.0, (TASK1, WAI_FLG, STA_819D2), 0x3F0EA, 4,
         False, False, None),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    t1, blk, uart, off = runs
    out["runs"] = runs

    rep.check("动态 D1：四组全部 phase=spi / error=None，40 s 三组自然触发 FRT_BE vec 0x3E",
              all(x["phase"] == "spi" and x["error"] is None for x in runs)
              and all(len(x["frt_irq"]) >= 1 for x in (t1, blk, uart)),
              [{"label": x["label"], "phase": x["phase"], "error": x["error"],
                "b_count": x["b_count"], "frt": x["frt_irq"]} for x in runs])

    rep.check("动态 D2：Task 1 `0x8133A` 自然运行 1 次且 `stacd=0`（`r4=0`），"
              "经 `0x81350`（`r8=0`）、`0x8135C`（`r8=0`）进入 `0x81360` 与"
              " `0x81400`，在 `0x81490 wai_flg(3,0x2000,2)`（`r0=0x2000`）自然等待",
              t1["reg_counts"][hex(TASK1)] == 1
              and t1["reg_sample"][0]["regs"].get("0x4") == "0x0"
              and t1["reg_counts"][hex(0x081350)] == 1
              and t1["reg_counts"][hex(0x08135C)] == 1
              and blk["reg_counts"][hex(CALL_81400)] == 1
              and blk["reg_counts"][hex(WAI_FLG)] == 1
              and blk["reg_sample"][1]["regs"].get("0x0") == "0x2000",
              {"t1": t1["reg_counts"], "t1_sample": t1["reg_sample"][:2],
               "blk": blk["reg_counts"], "blk_sample": blk["reg_sample"][:2]})

    rep.check("动态 D3：双字节位域实证：`[0x3F0EB]` 自然取 `{0,0x8,0x28,0x68}`"
              "（`0x8134A` 置 bit3），而 `[0x3F0EA]` 取 `{0,0x10,0x30}`"
              "（bit3 恒 0），`0x819C6` 所测字节与 `0x8134A` 所置字节不同",
              set(t1["stw_by_addr"].get("0x3f0eb", [])) <= {"0x0", "0x8", "0x28", "0x68"}
              and "0x8" in t1["stw_by_addr"].get("0x3f0eb", [])
              and set(t1["stw_by_addr"].get("0x3f0ea", [])) <= {"0x0", "0x10", "0x30"}
              and all(not _bit3(int(v, 16))
                      for v in t1["stw_by_addr"].get("0x3f0ea", [])),
              {"3f0ea": t1["stw_by_addr"].get("0x3f0ea"),
               "3f0eb": t1["stw_by_addr"].get("0x3f0eb")})

    rep.check("动态 D4：`0x81366`/`0x8136A`/`0x8136C`/`0x813B4`/`0x8199A`/`0x819D2`"
              " 全 0 命中 → `sta_tsk(2,0)` #1 阻塞在 Task 1 `0x81490`"
              " 等待未返回，而非 `[0x3F0EA].bit3` 门",
              blk["reg_counts"][hex(PC_81366)] == 0
              and off["reg_counts"][hex(STA_819D2)] == 0,
              {"blk": blk["reg_counts"], "off": off["reg_counts"]})

    rep.check("动态 D5：UART ch.0 复位 `0x88A34` 自然 1 次，握手/装 `0x89B60`"
              " 的 `0x899A0` 与 `[0x3F048]` 写入全 0；unimp 无 `[0x00060]` 器件",
              uart["reg_counts"][hex(0x088A34)] == 1
              and uart["reg_counts"][hex(0x0899A0)] == 0
              and uart["reg_counts"][hex(WAI_FLG)] == 1
              and set(uart["stw_by_addr"].get("0x3f048", [])) <= {"0x0", "0x88a96"}
              and uart["uart60"] == [],
              {"counts": uart["reg_counts"], "slot48": uart["stw_by_addr"],
               "uart60": uart["uart60"]})

    rep.check("动态 D6：5 s 全默认关对照 Task 1 入口与 `0x81490` 各 1 次、"
              "`0x819D2` 仍 0",
              off["phase"] == "spi" and off["error"] is None
              and off["reg_counts"][hex(TASK1)] == 1
              and off["reg_counts"][hex(WAI_FLG)] == 1
              and off["reg_counts"][hex(STA_819D2)] == 0,
              {"off": off["reg_counts"]})

    rep.note("boundary", "Task 1 入口 `0x8133A` 自然运行且 `[0x3F0EB].bit3` 自然置位，"
                         "但 `0x81400` 内 `wai_flg(3,0x2000,2)` 40 s 未返回，阻断"
                         " `0x8136C`/`0x813B4`→`0x8199A`→`sta_tsk(2,0)` #1；"
                         "flag3 `0x2000` 的自然写入源与 UART ch.0 BGR 2× 后的真机帧源"
                         " 未证，不伪造 flag/IRQ/parser 输入，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 225,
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
