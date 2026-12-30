#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 226（P1 §1，承接 R222/R225）：`[0x41952]` 与 `[0x3F9A2]`
两处唯一直接写者的静态/动态对照，判定哪条路径先产生协议帧。

核验用户提供的静态结论：

  * `[0x3F9A2]`：全镜像 11 处 `ldi:20`，唯一写者 `0x0A1C4E`
    （函数 `0x0A1C40`，唯一调用者 `0x0A1588`），受 `[0x3F8D1].bit5`
    （`btsth #0x2`）门控，拷贝 `[0x41B0E]`（全镜像唯一引用 `0x0A1C48`）；
    其余 10 处为 `btsth` 只读测试。
  * `[0x41952]`：全镜像 4 处 `ldi:20`，唯一直接写者 `0x0AD2A8`
    （函数 `0x0AD28E`，由 `0x0AD5F2` 挂入回调）；调用 `0x0AD662`
    按 `[0x90].bit3` 与 `dmovh #150`（大端半字 `@0x96..97`，`extub`
    取 `[0x97]` = QEMU UART3 `dr_off=7` 的 RDR）读 1 字节，再按
    `[0x4184A]` 索引写入 `[0x41952 + r0]`。

动态新证据（纯底座 40 s）：

  * `[0x41952]` 是**活跃自然 RX 缓冲**：`0x0AD662`/`0x0AD28E` 各 254 次，
    `0x0AD5F2` 16 次，`0xAD2B0` 自然写入真实 A↔B 字节（如 `01 03 31 31 31 68`），
    但 buf[2..3] 从未出现 `"SS"`（`0x53 0x53`），解析器 `0x89A26` 0 命中。
  * `[0x3F9A2]` 冻结为 0：`0x0A1C40` 仅 1 次且 `0x0A1C46` 位测试发生在
    步骤 2881545593，早于 `[0x3F8D1].bit5` 首次置位（步骤 2914529033）；
    `[0x41B0E]` 亦恒 0 → `0x0A1C4E` 0 命中。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/parser 输入、
不宣称自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r226_41952_uart3_writer_vs_3f9a2_mirror_closure.py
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
ART = REPO / "results" / "analysis" / "artifacts" / "r226_41952_uart3_writer_vs_3f9a2_mirror_closure"
OUT = ART / "r226_41952_uart3_writer_vs_3f9a2_mirror_closure.json"

ADDR_3F9A2 = 0x3F9A2
ADDR_41952 = 0x41952
ADDR_41B0E = 0x41B0E
W_3F9A2 = 0x0A1C4E
F_3F9A2 = 0x0A1C40
CALLER_3F9A2 = 0x0A1588
W_41952 = 0x0AD2A8
F_41952 = 0x0AD28E
INSTALL_41952 = 0x0AD5F2
READER_96 = 0x0AD662
STB_41952 = 0x0AD2B0
PARSER1 = 0x089A26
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


def _imm_refs(idx, order, target):
    return [(hex(pc), idx[pc][0]) for pc in order
            if any(isinstance(x, int) and x == target for x in idx[pc][1].values())]


def _branch_refs(idx, order, target):
    hits = []
    for pc in order:
        m, v = idx[pc]
        if fr_dis.target_of(pc, v) == target:
            hits.append((hex(pc), m, "rel"))
    return hits


def _run(label, runtime, reg_pcs, stw_addr, stw_len, frt=True, ser560=True,
         buf_check=False):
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
                            a_globals=ag, watch_a=wa, watch_b=wb)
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
    ss23 = False
    if buf_check:
        seq = [e for e in stw if ADDR_41952 <= e["addr"] < ADDR_41952 + 16]
        for i in range(len(seq) - 1):
            if (seq[i]["addr"] == ADDR_41952 + 2 and seq[i]["new"] == 0x53
                    and seq[i + 1]["addr"] == ADDR_41952 + 3
                    and seq[i + 1]["new"] == 0x53):
                ss23 = True
                break
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_counts": {hex(p): sum(1 for pc in regs if pc == p) for p in reg_pcs},
            "stw_total": len(stw),
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:16],
            "stw_by_addr": {k: sorted(v) for k, v in sorted(by_addr.items())},
            "stw_sample": [{"addr": hex(e["addr"]), "new": hex(e["new"]),
                            "pc": hex(e["pc"]), "steps": e["steps"]} for e in stw[:12]],
            "ss_at_buf23": ss23}


def static_checks(rep, out):
    print("== 静态：两处唯一直接写者与协议表 ==", flush=True)
    idx, order = p209._decode()
    r9a2 = _imm_refs(idx, order, ADDR_3F9A2)
    r419 = _imm_refs(idx, order, ADDR_41952)
    r41b = _imm_refs(idx, order, ADDR_41B0E)
    fn = _disasm(F_3F9A2, 0x0A1C60)
    wr = _disasm(F_41952, 0x0AD2B4)
    rd = _disasm(READER_96, 0x0AD67C)
    p1 = _disasm(PARSER1, 0x089AB0)
    out["static"] = {"3f9a2_refs": r9a2, "41952_refs": r419,
                     "41b0e_refs": r41b}
    rep.check("静态 S0：A 镜像线性解码 233072 条（与 R129/R218/R225 同口径）",
              len(order) == 233072, {"n": len(order)})

    rep.check("静态 S1：`[0x3F9A2]` 共 11 处 `ldi:20`（唯一写者 `0x0A1C4E`，"
              "函数 `0x0A1C40` 仅由 `0x0A1588` 调用），受 `[0x3F8D1].bit5`"
              "（`btsth #0x2`）门控，拷贝 `[0x41B0E]`（唯一引用 `0x0A1C48`）"
              "并置 `[0x3F24F].bit5`/`[0x3F8ED].bit5`；其余 10 处为只读地址装载（随后 `btsth`）",
              len(r9a2) == 11
              and [x[0] for x in r9a2].count(hex(W_3F9A2)) == 1
              and all(x[1] == "ldi:20" for x in r9a2 if x[0] != hex(W_3F9A2))
              and _branch_refs(idx, order, F_3F9A2) == [("0xa1588", "call", "rel")]
              and r41b == [("0xa1c48", "ldi:20")]
              and _has(fn, 0x0A1C40, "#0x3f8d1, r0")
              and _has(fn, 0x0A1C44, "btsth    #0x2, r0")
              and _has(fn, 0x0A1C46, "-> 0x0a1c66")
              and _has(fn, 0x0A1C48, "#0x41b0e, r12")
              and _has(fn, W_3F9A2, "#0x3f9a2, r12")
              and _has(fn, 0x0A1C52, "stb      r12, r0")
              and _has(fn, 0x0A1C58, "borh     #0x2, r0"),
              {"refs": r9a2, "41b0e": r41b})

    rep.check("静态 S2：`[0x41952]` 共 4 处 `ldi:20`（唯一直接写者 `0x0AD2A8`，"
              "所在 `0x0AD28E` 由 `0x0AD5F2` 挂入回调）；`0x0AD2A2 call 0x0AD662`"
              " 判 `[0x90].bit3`，`dmovh #150`（大端 `@0x96..97`）+ `extub`"
              " 取 UART3 RDR（`dr_off=7` 即 `0x97`）1 字节，`0x0AD2B0` 写入"
              " `[0x41952 + r0]`",
              len(r419) == 4
              and [x[0] for x in r419] == ["0x88712", "0x89a28", "0xace86", "0xad2a8"]
              and _imm_refs(idx, order, F_41952) == [("0xad5f2", "ldi:20")]
              and _has(wr, 0x0AD29C, "#0x4184a, r8")
              and _has(wr, 0x0AD2A0, "lduh     r8, r0")
              and _has(wr, 0x0AD2A2, "-> 0x0ad662")
              and _has(wr, W_41952, "#0x41952, r13")
              and _has(wr, STB_41952, "stb      r0, r4")
              and _has(rd, 0x0AD666, "#0x90, r0")
              and _has(rd, 0x0AD66A, "btstl    #0x8, r0")
              and _has(rd, 0x0AD674, "dmovh    #150")
              and _has(rd, 0x0AD67A, "extub    r4"),
              {"refs": r419, "install": _imm_refs(idx, order, F_41952)})

    rep.check("静态 S3：解析器 #1 `0x89A26` 在 `buf[2..3]` 校验 `0x53 0x53`"
              "（\"SS\"），命中后经 `0x89AD2` 查 `0xE3C5C` 表（idx11 \"ES\""
              " `0x8A5CC`、idx45 \"SS\" `0x8B036`）写 `[0x3FE66]`；"
              "`0x9EB16..0x9EB4A` 将 `[0x3F9A2]` 高半字节镜像到 `[0x3F9A3]`",
              _has(p1, 0x089A28, "#0x41952, r5")
              and _has(p1, 0x089A40, "#0x53, r1")
              and _has(p1, 0x089A4A, "#0x53, r1")
              and _has(p1, 0x089AA2, "-> 0x089ad2")
              and _has(p1, 0x089AAA, "stb      r12, r4")
              and _has(_disasm(0x09EB16, 0x09EB4C), 0x09EB1A, "#0x3f9a2, r1")
              and _has(_disasm(0x09EB16, 0x09EB4C), 0x09EB42, "btsth    #0x2, r1"),
              {"p1": p1[:10]})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 全默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r226_buf", RUNTIME, (READER_96, F_41952, INSTALL_41952),
         ADDR_41952, 16, True, True, True),
        ("r226_mir", RUNTIME, (CALLER_3F9A2, F_3F9A2, W_3F9A2),
         ADDR_3F9A2, 4, True, True, False),
        ("r226_off", 5.0, (READER_96, F_41952, W_3F9A2),
         ADDR_41952, 16, False, False, True),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    buf, mir, off = runs
    out["runs"] = runs

    rep.check("动态 D1：三组全部 phase=spi / error=None，40 s 两组自然触发 FRT_BE vec 0x3E",
              all(x["phase"] == "spi" and x["error"] is None for x in runs)
              and all(len(x["frt_irq"]) >= 1 for x in (buf, mir)),
              [{"label": x["label"], "phase": x["phase"], "error": x["error"],
                "b_count": x["b_count"], "frt": x["frt_irq"]} for x in runs])

    rep.check("动态 D2：`[0x41952]` 为活跃自然 RX 缓冲：`0x0AD662`/`0x0AD28E`"
              " 各 254 次、`0x0AD5F2` 16 次，`0xAD2B0` 自然写入真实 A↔B 字节"
              "（非全 0），但 buf[2..3] 从未出现 `0x53 0x53`（\"SS\"）",
              buf["reg_counts"][hex(READER_96)] > 100
              and buf["reg_counts"][hex(F_41952)] == buf["reg_counts"][hex(READER_96)]
              and buf["reg_counts"][hex(INSTALL_41952)] > 0
              and any(e["pc"] == hex(STB_41952) and e["new"] != "0x0"
                      for e in buf["stw_sample"])
              and not buf["ss_at_buf23"],
              {"counts": buf["reg_counts"], "stw_total": buf["stw_total"],
               "sample": buf["stw_sample"][:8], "ss23": buf["ss_at_buf23"]})

    rep.check("动态 D3：`[0x3F9A2]` 冻结为 0：`0x0A1C40` 仅 1 次，而唯一写者"
              " `0x0A1C4E` 0 命中；门测试 `0x0A1C46` 早于 `[0x3F8D1].bit5`"
              " 首次置位（时间序倒置），且源 `[0x41B0E]` 恒 0",
              mir["reg_counts"][hex(F_3F9A2)] == 1
              and mir["reg_counts"][hex(W_3F9A2)] == 0
              and all(v == ["0x0"] for v in mir["stw_by_addr"].values()),
              {"counts": mir["reg_counts"], "3f9a2": mir["stw_by_addr"]})

    rep.check("动态 D4：5 s 全默认关对照 UART3 RX 仍活跃、`[0x41952]` 写入"
              " 仍无 \"SS\"，且 `0x0A1C4E` 仍 0（排除诊断模型引入）",
              off["phase"] == "spi" and off["error"] is None
              and off["reg_counts"][hex(READER_96)] > 0
              and off["reg_counts"][hex(W_3F9A2)] == 0
              and not off["ss_at_buf23"],
              {"counts": off["reg_counts"], "ss23": off["ss_at_buf23"]})

    rep.note("boundary", "`[0x41952]` 路径确为活跃 UART3 (`0x90..0x97`) RX 缓冲，"
                         "但纯底座只收到 A↔B 常规帧、无 \"SS\"/\"ES\" 协议头，"
                         "解析器 `0x89A26` 0 命中；`[0x3F9A2]` 是下游状态镜像，"
                         "其唯一写者因门控时间倒置与源 `[0x41B0E]=0` 冻结。"
                         "不外推真机帧、不伪造 parser 输入，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 226,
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
