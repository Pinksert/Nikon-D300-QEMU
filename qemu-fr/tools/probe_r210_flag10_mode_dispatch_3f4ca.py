#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 210（P1 §1，承接 R183/R205/R207/R209）：flag10 `0x4400` 五竞争等待者
的模式分派表 `0x0E6CC8` 与外部模式字节 `[0x3F4CA]` 只读取证。

静态：
  * 全镜像 `wai_flg(10,0x4400,2)` 恰 5 处：`0xADEF6`/`0xAEC6A`/`0xAED10`/
    `0xAEDE6`/`0xB8010`；
  * `0xAEBAA` 模式分派器以 `idx = 0x20 - [0x3F4CA]` 跳 32 项表 `0xE6CC8`，
    表项含 3 个 flag10 等待者入口（`0xAEBC4`/`0xAEC84`/`0xAED1E`）与
    R205 间接 bit1 写者链 `0xB57F8`；
  * `[0x3F4CA]` 全镜像 7 处读取、0 处固件写入 → 外部模式字节。
动态：纯底座（无 g4b 注入）+ FRT_BE + SER560，40 s × 2 + 5 s 默认关，
以 stw/reglog 核对 `[0x3F4CA]` 恒 0、分派器与 3 个表项等待者 0 命中。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke，
不宣称自然打通。

运行：
    python3 -u qemu-fr/tools/probe_r210_flag10_mode_dispatch_3f4ca.py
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
import probe_r209_b1_bit6_external_latch_audit as p209  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r210_flag10_mode_dispatch_3f4ca"
OUT = ART / "r210_flag10_mode_dispatch_3f4ca.json"

ADDR_MODE = 0x3F4CA
TABLE = 0x0E6CC8
PC_DISPATCH = 0xAEBBE
PC_WAIT1 = 0xADEF6
PC_WAIT2 = 0xAEC6A
PC_WAIT3 = 0xAED10
PC_WAIT4 = 0xAEDE6
PC_WAIT5 = 0xB8010
RUNTIME = 40.0


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.checks = []
        self.info = []

    def check(self, name, ok, detail):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)

    def note(self, key, detail):
        self.info.append({"key": key, "detail": str(detail)[:1500]})


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def static_checks(rep, out):
    print("== 静态：5 处 flag10 等待者 + 0xE6CC8 模式分派表 + [0x3F4CA] 写者闭包 ==", flush=True)
    idx, order = p209._decode()
    data = FW.read_bytes()

    # 扫描 wai_flg(10,0x4400,2) 的 int #0x40 服务点
    pos = {pc: i for i, pc in enumerate(order)}
    waits = []
    for pc in order:
        mn, v = idx[pc]
        if mn == "int" and 0x40 in v.values():
            win = order[max(0, pos[pc] - 7):pos[pc] + 1]
            r5 = r6 = r7 = None
            for q in win:
                m, vv = idx[q]
                if m.startswith("ldi") and vv.get("ri") == 5:
                    r5 = vv.get("i8", vv.get("i20"))
                if m.startswith("ldi") and vv.get("ri") == 6:
                    r6 = vv.get("i8", vv.get("i20"))
                if m.startswith("ldi") and vv.get("ri") == 7:
                    r7 = vv.get("i8", vv.get("i20"))
            if r5 == 10 and r6 == 0x4400 and r7 == 2:
                waits.append(hex(pc))
    rep.check("静态 S1：全镜像 `wai_flg(10,0x4400,2)` 恰 5 处（R183 口径）",
              waits == ["0xadef6", "0xaec6a", "0xaed10", "0xaede6", "0xb8010"],
              {"wait_sites": waits})

    table = [int.from_bytes(data[TABLE + i * 4 - BASE:TABLE + i * 4 - BASE + 4], "big")
             for i in range(32)]
    disp = _disasm(0xAEBAA, 0xAEBCE)
    rep.check("静态 S2：`0xAEBAA` 模式分派器以 `idx=0x20-[0x3F4CA]` 查 32 项表 `0xE6CC8`；"
              "表项 0/1/2/6 分别为 `0xAEBC4`/`0xAEC84`/`0xB57F8`/`0xAED1E`"
              "（覆盖 3 个 flag10 等待者与 R205 间接 bit1 写者链）",
              _has(disp, 0xAEBB0, "ldub     r12, r0")
              and _has(disp, 0xAEBB2, "#0x20, r1")
              and _has(disp, 0xAEBB4, "sub      r1, r0")
              and _has(disp, 0xAEBB6, "#0xe6cc8, r13")
              and _has(disp, 0xAEBBE, "call     r0")
              and table[:7] == [0xAEBC4, 0xAEC84, 0xB57F8, 0xB5F2C,
                                0xB6B4C, 0xB6D66, 0xAED1E],
              {"disp": disp, "table_0_6": [hex(x) for x in table[:7]]})

    # [0x3F4CA] 全镜像读/写闭包
    regs = {}
    reads = []
    writes = []
    for pc in order:
        mn, v = idx[pc]
        if mn in ("ret", "ret:d", "reti"):
            regs = {}
            continue
        if mn in ("call", "call:d", "int"):
            for r in range(6):
                regs.pop(r, None)
        areg = v.get("rj") if mn in ("ld", "ldub", "st", "stb", "lduh", "sth") else v.get("ri")
        if regs.get(areg) == ADDR_MODE:
            if mn.startswith("ld"):
                reads.append(hex(pc))
            elif mn in ("st", "stb", "sth"):
                writes.append(hex(pc))
        if mn == "ldi:20" and "ri" in v:
            regs[v["ri"]] = v.get("i20")
        elif mn == "add" and "ri" in v:
            d4 = v.get("u4", 0)
            d4 = d4 if d4 < 8 else d4 - 16
            if v["ri"] in regs:
                regs[v["ri"]] += d4
            else:
                regs.pop(v["ri"], None)
        elif mn == "mov" and "ri" in v:
            if v.get("rj") in regs:
                regs[v["ri"]] = regs[v["rj"]]
            else:
                regs.pop(v["ri"], None)
        elif mn not in ("borl", "bandl", "btstl", "borh", "bandh", "btsth",
                        "beorl", "beorh") and "ri" in v:
            regs.pop(v["ri"], None)
    rep.check("静态 S3：模式字节 `[0x3F4CA]` 全镜像 10 处 `ldub` 读取（7 处地址装载）、0 处固件写入 → 外部模式字节",
              len(reads) == 10 and len(writes) == 0,
              {"reads": reads, "writes": writes})

    oob = int.from_bytes(data[TABLE + 32 * 4 - BASE:TABLE + 32 * 4 - BASE + 4], "big")
    rep.check("静态 S4：模式映射真值表（[0x3F4CA] -> 表项）仅 1..0x20 有效；"
              "0 → idx32 越界读到 0x22A30000（非固件区），0x20→0xAEBC4、0x1F→0xAEC84、"
              "0x1E→0xB57F8、0x1A→0xAED1E（非恒真）",
              oob == 0x22A30000
              and table[0x20 - 0x20] == 0xAEBC4
              and table[0x20 - 0x1F] == 0xAEC84
              and table[0x20 - 0x1E] == 0xB57F8
              and table[0x20 - 0x1A] == 0xAED1E,
              {"mode_0_oob": hex(oob), "mode_0x20": hex(table[0]),
               "mode_0x1f": hex(table[1]), "mode_0x1e": hex(table[2]),
               "mode_0x1a": hex(table[6])})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 2 + 5 s 默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r210_disp", (PC_DISPATCH, 0xAEBC4, 0xB57F8)),
        ("r210_waits", (PC_WAIT2, PC_WAIT3, PC_WAIT4)),
    ]
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = [(c[0], ex.submit(p209._run, c[0], RUNTIME, c[1], 0x3F4C8, 4, True, True))
                for c in cases]
        raw = {k: f.result() for k, f in futs}
    off = p209._run("r210_off", 5.0, (PC_DISPATCH, 0xAEBC4, PC_WAIT1),
                    0x3F4C8, 4, False, False)
    out["runs"] = [raw[c[0]] for c in cases]
    out["off"] = off
    a, b = raw["r210_disp"], raw["r210_waits"]

    rep.check("动态 D1：两次 40 s 全部 phase=spi/error=None，FRT_BE 比较匹配自然触发",
              all(x["phase"] == "spi" and x["error"] is None
                  and len(x["frt_irq"]) >= 1 for x in (a, b)),
              [(x["label"], x["phase"], x["b_count"], x["frt_irq"]) for x in (a, b)])

    rep.check("动态 D2：`[0x3F4C8..0x3F4CB]` 仅开机 `0x80518` 写 0，"
              "模式字节 `[0x3F4CA]` 恒 0 → `idx=0x20` 指向非固件表项 0x22A30000",
              a["stw_total"] > 0
              and all(v == "0x0" for v in a["stw_vals"])
              and all(v == "0x0" for v in b["stw_vals"]),
              {"a_vals": a["stw_vals"], "b_vals": b["stw_vals"],
               "a_sample": a["stw_sample"][:3]})

    rep.check("动态 D3：模式分派器 `0xAEBBE` 与 3 个表项等待者 `0xAEC6A`/`0xAED10`/`0xAEDE6`、"
              "间接 bit1 写者链 `0xB57F8` 全部 0 命中",
              all(v == 0 for v in a["reg_counts"].values())
              and all(v == 0 for v in b["reg_counts"].values()),
              {"disp": a["reg_counts"], "waiters": b["reg_counts"]})

    rep.check("动态 D4：5 s 默认关对照分派器、表项 0 与 writer1 `0xADEF6` 全 0",
              off["phase"] == "spi" and off["error"] is None
              and off["reg_total"] == 0,
              {"label": off["label"], "reg_counts": off["reg_counts"]})


def main():
    rep = Reporter()
    out = {"round": 210, "base": "clean (no g4b inject) + D300_A_D582 + D300_A_DMA208 + D300_B_TICK48 + D300_A_FRT_BE + D300_A_SER560",
           "note": "纯只读取证；非自然打通"}
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["pass"] = rep.passed
    out["total"] = rep.passed + rep.failed
    out["info"] = rep.info
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("RESULT %d/%d PASS -> %s" % (rep.passed, out["total"], OUT), flush=True)
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
