#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 201（P1 §1）：R200 `[0x566]` TX 上游 vec `0x11` / `0xA9560` 状态机可达性取证。

承接 R200 实测「30 s 自然链 0 笔 `[0x566]` TX 写」：本轮只做静态解码 +
定向只读取证，确定缺口究竟在 vec `0x11` 事件、TX 缓冲计数 `[0x45625]<[0x45622]`，
还是两者兼有：

  * A vec `0x11` 向量槽 `0x0FFFB8 = 0x0809F0`，ISR 读槽 `[0x3F020]` 并 `call r0`；
  * 开机 `0xA8222/0xA8226` 装 `[0x3F020] = 0xA9560`；
  * `0xA9560` 以 `[0x45625]`(TX 索引) < `[0x45622]`(TX 长度) 为门，成立才写 `[0x566]`；
  * `0xA93AE` 在 `[0x4561D]&0x10==0` 时重装 `[0x3F020]=0xA9560`。

未改 C/H/默认 env、未写自然 RAM、未伪造 IRQ/flag，不宣称自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r201_ser560_upstream_vec11_gate.py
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
import probe_r147_flag9_1000_cmd05_g4_81700 as p147  # noqa: E402
import probe_r154_d582_vec1d_g6_writer2 as p154  # noqa: E402
import probe_r155_task4_fe01_flag7_2000_blocker as p155  # noqa: E402
import probe_r184_writer1_gate_bit1_44c90_audit as p184  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r201_ser560_upstream_vec11_gate"
OUT = ART / "r201_ser560_upstream_vec11_gate.json"

VEC11_ISR = 0x0809F0
CB_A9560 = 0x0A9560
CB_A93AE = 0x0A93AE
SLOT = 0x3F020
BUF = 0x45620
RUNTIME = 30.0


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _run(label, runtime, ser560=False, nack=False):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if ser560:
        wa.update({"D300_A_SER560": "1", "D300_A_SER560_LOG": "1",
                   "D300_A_SER560_DELAY_US": "200"})
        if nack:
            wa["D300_A_SER560_NACK"] = "1"
    raw = p154._a_globals(VEC11_ISR, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % VEC11_ISR,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % CB_A9560,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % CB_A93AE,
           "-global", "fr-cpu.reglog-max=1000",
           "-global", "fr-cpu.stw-addr=0x%X" % BUF,
           "-global", "fr-cpu.stw-len=16", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % VEC11_ISR,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [e for e in p184._reg_events(lines)
            if e["pc"] in (VEC11_ISR, CB_A9560, CB_A93AE)]
    regs.sort(key=lambda e: e["steps"])
    stw = [e for e in p155._stw_events(lines) if BUF <= e["addr"] < BUF + 16]
    stw.sort(key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"), "regs": regs, "stw": stw}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    base = 0x80000

    vec_off = 0x0FFFB8 - base
    vec_val = int.from_bytes(fw[vec_off:vec_off + 4], "big")
    isr = [x.lower() for x in fr_dis.disasm_addr(fw, VEC11_ISR, VEC11_ISR + 0x24, base)]
    rep.check("静态 S1：A vec 0x11 槽 0x0FFFB8=0x0809F0，ISR 读槽 0x3F020 并 call r0",
              vec_val == VEC11_ISR
              and any(x.startswith("000809fa") and "#0x3f020" in x for x in isr)
              and any(x.startswith("00080a0c") and "call" in x for x in isr),
              {"slot": hex(vec_val), "isr": isr[:7]})

    boot = [x.lower() for x in fr_dis.disasm_addr(fw, 0xA821C, 0xA822C, base)]
    head = [x.lower() for x in fr_dis.disasm_addr(fw, 0xA9560, 0xA9570, base)]
    sm = [x.lower() for x in fr_dis.disasm_addr(fw, 0xA9588, 0xA95B2, base)]
    rep.check("静态 S2：开机 0xA8222/0xA8226 装 [0x3F020]=0xA9560；"
              "`0xA9560` 以 r5=[0x45625] < r1=[0x45622] 为 TX 门并写 `[0x566]`",
              any(x.startswith("000a8222") and "#0xa9560" in x for x in boot)
              and any(x.startswith("000a8226") and "#0x3f020" in x for x in boot)
              and any(x.startswith("000a9564") and "#0x45625" in x for x in head)
              and any(x.startswith("000a958c") and "ldub" in x for x in sm)
              and any(x.startswith("000a958e") and "#0x45622" in x for x in sm)
              and any(x.startswith("000a9596") and "bge" in x for x in sm)
              and any(x.startswith("000a95ae") and "sth" in x for x in sm),
              {"boot": boot, "tx_gate": sm[:10]})

    tail = [x.lower() for x in fr_dis.disasm_addr(fw, 0xA9402, 0xA9418, base)]
    rep.check("静态 S3：0xA93AE bit3=0 分支在 [0x4561D]&0x10==0 时重装 [0x3F020]=0xA9560",
              any(x.startswith("000a9402") and "#0x4561d" in x for x in tail)
              and any(x.startswith("000a9408") and "#0x10" in x for x in tail)
              and any(x.startswith("000a940a") and "and" in x for x in tail)
              and any(x.startswith("000a940e") and "#0xa9560" in x for x in tail)
              and any(x.startswith("000a9412") and "#0x3f020" in x for x in tail)
              and any(x.startswith("000a9416") and "st" in x for x in tail),
              {"rearm": tail})

    def tx_gate(idx, length):
        return idx < length
    table = {(i, l): tx_gate(i, l) for i in (0, 1) for l in (0, 1)}
    rep.check("纯函数 S4：TX 门仅 (idx=0,len=1) 放行（非恒真）",
              table == {(0, 0): False, (0, 1): True, (1, 0): False, (1, 1): False},
              {"table": {"%d,%d" % k: v for k, v in table.items()}})

    cases = [("r201_echo", RUNTIME, True, False),
             ("r201_nack", RUNTIME, True, True),
             ("r201_off", 5.0, False, False)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    echo, nack, off = results

    rep.check("动态 D1：三组全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in results)
              and all((r["b_count"] or 0) > 100 for r in results),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"]} for r in results])

    rep.check("动态 D2：30 s × 2 下 vec 0x11 ISR、0xA9560 状态机与 0xA93AE 回调全 0 命中"
              "（上游整条链未激活）",
              all(len(r["regs"]) == 0 for r in (echo, nack)),
              [{"label": r["label"],
                "by_pc": {hex(pc): sum(1 for e in r["regs"] if e["pc"] == pc)
                          for pc in (VEC11_ISR, CB_A9560, CB_A93AE)}} for r in (echo, nack)])

    reprs = []
    for r in (echo, nack, off):
        by_addr = {}
        for e in r["stw"]:
            by_addr.setdefault(hex(e["addr"]), []).append(hex(e["new"]))
        reprs.append({"label": r["label"], "stw_n": len(r["stw"]),
                      "by_addr": {k: sorted(set(v))[:8] for k, v in sorted(by_addr.items())}})
    def _tx_ready(r):
        vals = {hex(e["addr"]): e["new"] for e in r["stw"]}
        return (vals.get("0x45622") == 1 and vals.get("0x45625") == 0
                and vals.get("0x45623") == 7 and vals.get("0x4562c") == 0x40)

    rep.check("动态 D3：`[0x45620..0x4562F]` 自然初始化已把 TX 缓冲填满"
              "（长度 `[0x45622]=1`、索引 `[0x45625]=0`、首字节 `[0x4562C]=0x40`、RX 长度 `[0x45623]=7`）",
              all(x["stw_n"] > 0 for x in reprs)
              and all(_tx_ready(r) for r in (echo, nack)),
              {"detail": reprs, "tx_ready": [_tx_ready(r) for r in (echo, nack)]})

    rep.check("动态 D4：默认关 5 s 对照三 PC 全 0 命中且 TX 缓冲同样就绪（非恒真）",
              off["phase"] == "spi" and off["error"] is None
              and len(off["regs"]) == 0 and _tx_ready(off),
              {"label": off["label"], "reg_n": len(off["regs"]),
               "stw_n": len(off["stw"]), "tx_ready": _tx_ready(off)})

    rep.check("动态 D5：三组 TX 门 `(idx=0,len=1)` 均自然满足而 vec 0x11 ISR / 0xA9560 / 0xA93AE 全 0 → "
              "R200 上游缺口精确收敛为 vec 0x11 事件本身，非缓冲未填充",
              all(_tx_ready(r) and len(r["regs"]) == 0 for r in (echo, nack, off)),
              [{"label": r["label"], "tx_ready": _tx_ready(r),
                "reg_n": len(r["regs"])} for r in (echo, nack, off)])

    ART.mkdir(parents=True, exist_ok=True)
    out = {"round": 201, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks), "runs": results}
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("SUMMARY %d/%d PASS -> %s" % (out["pass"], out["total"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
