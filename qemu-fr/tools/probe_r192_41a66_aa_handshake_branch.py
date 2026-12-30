#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 192（P1 §1）：`[0x41A66..0x41A68]` 0xAA 握手三字节与
A slot1 回调 `0x82572` 双分支动态核验（承接 R20/R139/R147）。

命令表 `cmd1 -> slot1(0x82572)`；该回调先 `call 0x81858`，再连查三字节
`[0x41A66..0x41A68] == 0xAA`：
  * 全 `0xAA`：`0x825AC borl #0x8` 置 `[0x3F0EA].bit3`、
    `0x825AE borh #0x8` 置 `[0x3F5D4].bit7`、`set_flg(9,0x2000)`；
  * 否则：`0x825C6 bandl #0x7` 清 bit3、`0x825C8 bandh #0x7` 清 bit7、
    `set_flg(9,0x4000)`（并清 `[0x3F160]=0`）。

R20/R139 静态已证固件无该三字节直接写者（仅 `0x82586` 读取与 `0xA1760..`
读出转存 `[0x3F8FB..FD]`）。本轮在 R147/R178 含真实 `cmd07/cmd05` 的
A/B 链上做非扰动动态核验，确认自然链实际落入哪一支、三字节缓冲是否
自然出现 `AA AA AA`。未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r192_41a66_aa_handshake_branch.py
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
import probe_r184_writer1_gate_bit1_44c90_audit as p184  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r192_41a66_aa_handshake_branch"
OUT = ART / "r192_41a66_aa_handshake_branch.json"

PC_SLOT1 = 0x82572
PC_AA_BRANCH = 0x825AC
PC_ELSE_BRANCH = 0x825C6
AA_ADDR = 0x41A66
RUNTIME = 60.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _scan_aa_refs(fw):
    out, off, base = [], 0, 0x80000
    while off + 2 <= len(fw):
        ins = fr_dis.TABLE.decode(fw, off)
        if ins is None:
            off += 2
            continue
        mn, bs, v, size, w = ins
        if any(isinstance(x, int) and (AA_ADDR <= x <= AA_ADDR + 2) for x in v.values()):
            out.append((base + off, mn,
                        {k: hex(val) if isinstance(val, int) else val for k, val in v.items()}))
        off += size
    return out


def _branch(vals):
    """纯函数重放 0x82590..0x825C6 三字节 0xAA 判定。"""
    return all(x == 0xAA for x in vals)


def _run(label, runtime=RUNTIME, boot_knobs=True):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    if boot_knobs:
        wa["D300_A_D582"] = "1"
        wa["D300_A_DMA208"] = "1"
        wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(PC_SLOT1, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % PC_SLOT1,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % PC_AA_BRANCH,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % PC_ELSE_BRANCH,
           "-global", "fr-cpu.reglog-max=1000",
           "-global", "fr-cpu.stw-addr=0x%X" % AA_ADDR,
           "-global", "fr-cpu.stw-len=3", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % PC_SLOT1,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [e for e in p184._reg_events(lines)
            if e["pc"] in (PC_SLOT1, PC_AA_BRANCH, PC_ELSE_BRANCH)]
    regs.sort(key=lambda e: e["steps"])
    stw = [e for e in p155._stw_events(lines) if AA_ADDR <= e["addr"] <= AA_ADDR + 2]
    stw.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "regs": regs, "stw": stw}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    cb = [x.lower() for x in fr_dis.disasm_addr(fw, PC_SLOT1, 0x825DC, 0x80000)]
    cp = [x.lower() for x in fr_dis.disasm_addr(fw, 0xA1750, 0xA1784, 0x80000)]

    rep.check("静态 S1：slot1=0x82572 连查 [0x41A66..68]==0xAA；"
              "真支置 [0x3F0EA].bit3/[0x3F5D4].bit7 + flag9 0x2000；"
              "假支清两位 + flag9 0x4000",
              any(x.startswith("00082586") and "#0x41a66" in x for x in cb)
              and sum(1 for x in cb if "#0xaa" in x and "ldi:8" in x) == 3
              and any(x.startswith("000825ac") and "borl" in x and "#0x8" in x for x in cb)
              and any(x.startswith("000825ae") and "borh" in x and "#0x8" in x for x in cb)
              and any(x.startswith("000825b2") and "#0x2000" in x for x in cb)
              and any(x.startswith("000825c6") and "bandl" in x and "#0x7" in x for x in cb)
              and any(x.startswith("000825c8") and "bandh" in x and "#0x7" in x for x in cb)
              and any(x.startswith("000825cc") and "#0x4000" in x for x in cb),
              {"cb_len": len(cb)})

    refs = _scan_aa_refs(fw)
    rep.check("静态 S2：全镜像 #0x41A66..68 直接引用仅 4 处（0x82586 读取 + "
              "0xA1760/6C/78 读出转存），0 处直接写 0xAA",
              len(refs) == 4
              and sorted(x[0] for x in refs) == [0x82586, 0xA1760, 0xA176C, 0xA1778],
              {"refs": refs})

    rep.check("静态 S3：0xA1760..0xA1782 把 [0x41A66..68] 读出转存至 "
              "[0x3F8FB..0x3F8FD]，且前置 [0x3F8D0].bit1 门",
              any(x.startswith("000a1758") and "#0x3f8d0" in x for x in cp)
              and any(x.startswith("000a175c") and "btstl" in x for x in cp)
              and any("#0x41a66" in x for x in cp)
              and any("#0x3f8fb" in x for x in cp)
              and any("#0x41a67" in x for x in cp)
              and any("#0x3f8fc" in x for x in cp)
              and any("#0x41a68" in x for x in cp)
              and any("#0x3f8fd" in x for x in cp),
              {"copy": cp})

    rep.check("纯函数 S4：三字节判定非恒真（0,0,0 -> 假支；AA,AA,AA -> 真支；"
              "仅两字节 AA -> 假支）",
              not _branch([0, 0, 0]) and _branch([0xAA, 0xAA, 0xAA])
              and not _branch([0xAA, 0xAA, 0x00]),
              {"false": _branch([0, 0, 0]), "true": _branch([0xAA, 0xAA, 0xAA])})

    cases = [("r192_a", RUNTIME, True), ("r192_b", RUNTIME, True),
             ("r192_off", 5.0, False)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    main_runs = results[:2]

    rep.check("动态 D1：60 s × 2 纯底座（无 R159 延迟注入）全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in main_runs)
              and all((r["b_count"] or 0) > 100 for r in main_runs),
              [{"label": r["label"], "phase": r["phase"],
                "error": r["error"], "b_count": r["b_count"]} for r in main_runs])

    by_pc = [{hex(pc): sum(1 for e in r["regs"] if e["pc"] == pc)
              for pc in (PC_SLOT1, PC_AA_BRANCH, PC_ELSE_BRANCH)}
             for r in main_runs]
    rep.check("动态 D2：slot1 0x82572 至少一组自然执行且全部落入假支 0x825C6（flag9 0x4000），"
              "真支 0x825AC（flag9 0x2000）全窗 0 命中",
              any(d["0x82572"] >= 1 and d["0x825c6"] >= 1 for d in by_pc)
              and all(d["0x825ac"] == 0 for d in by_pc)
              and all(d["0x825c6"] <= d["0x82572"] for d in by_pc),
              [{"label": r["label"], "by_pc": d} for r, d in zip(main_runs, by_pc)])

    vals = [sorted({hex(e["new"]) for e in r["stw"]}) for r in main_runs]
    aa_writes = [[e for e in r["stw"] if e["new"] == 0xAA] for r in main_runs]
    rep.check("动态 D3：`[0x41A66..68]` STW 全窗 0 笔写入 0xAA（外部 0xAA 帧头未到达）",
              all(len(x) == 0 for x in aa_writes),
              [{"label": r["label"], "stw_n": len(r["stw"]),
                "aa_writes": len(x), "vals": v,
                "sample": [(hex(e["addr"]), hex(e["old"]), hex(e["new"]), e["steps"])
                           for e in r["stw"][:5]]}
               for r, v, x in zip(main_runs, vals, aa_writes)])

    rep.check("动态 D4：默认关 5 s 对照真支 0 命中且三字节缓冲 0 笔 0xAA 写",
              results[2]["phase"] == "spi" and results[2]["error"] is None
              and not any(e["pc"] == PC_AA_BRANCH for e in results[2]["regs"])
              and not any(e["new"] == 0xAA for e in results[2]["stw"]),
              {"label": results[2]["label"],
               "regs": [(hex(e["pc"]), e["steps"]) for e in results[2]["regs"]],
               "stw_vals": sorted({hex(e["new"]) for e in results[2]["stw"]})})

    out = {"round": 192, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks), "runs": results}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("RESULT: %d PASS / %d FAIL -> %s" % (out["pass"], out["total"] - out["pass"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
