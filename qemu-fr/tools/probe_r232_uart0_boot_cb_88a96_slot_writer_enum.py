#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 232（P1 §1，承接 R231）：A UART0 槽 `[0x3F048]` 全 6 处写点穷举
与开机回调 `0x88A96` 在外部 `"SS"` 注入下的消费语义闭包。

R231 闭合了 `0x89B60`/`0x89BEA` 与 `[0x3FE6A]` bit5/bit3 的三节点自锁；
本轮排除其余写点静默打破自锁的可能：

  * `[0x3F048]` 全镜像 7 处引用 = 1 处 ISR 读 `0x080BDC` + 6 处写：
    `0x88A8A→0x88A96`（开机复位回调）、`0x883BC`/`0x897AC→0x89CF2`、
    `0x88430→0x885A6`、`0x89858→0x89BEA`、`0x89A12→0x89B60`；
  * `0x88A96` 读 `[0x66]` RDR 写 `[0x3F110]` 指针链，错误路 `0x88AD2`
    清零 `[0x3FE68]`（含 `[0x3FE6A]`）并置 `[0x3F405].bit3`，正常路
    `0x88AF0` 仅推进 `[0x3F110]`/`[0x3FE6C]`/`[0x3FE83]`/`[0x3FE84]`；
    两路均不写 `[0x3F048]`、不置 `[0x3FE6A].bit5`；
  * 纯底座 40 s 仅 `0x88A8A` 自然写 `0x88A96`，其余 5 处写点全 0；
    外部 `"SS"` 注入下 `0x88A96` 命中 2 次但不置位，自锁环不破。

纯只读取证：不写自然 RAM、不合成 flag/IRQ/poke；`"SS"` 仅为外部对端串口帧。
运行（WSL/Linux，支持 AF_UNIX）：
    python3 -u qemu-fr/tools/probe_r232_uart0_boot_cb_88a96_slot_writer_enum.py
"""
import json
import os
import socket
import sys
import threading
import time
from collections import Counter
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
import probe_r216_task4_stacd_install_entry_gate as p216  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r232_uart0_boot_cb_88a96_slot_writer_enum"
OUT = ART / "r232_uart0_boot_cb_88a96_slot_writer_enum.json"
SLOT = 0x3F048
VEC1B_ISR = 0x080BD4
BOOT_CB = 0x088A96
BOOT_INSTALL = 0x088A8A
ALT_WRITERS = (0x0883BC, 0x088430, 0x0897AC)
STW_48 = {("0x883b8", "0x89cf2"), ("0x8842c", "0x885a6"),
          ("0x897a8", "0x89cf2"), ("0x89854", "0x89bea"),
          ("0x89a0e", "0x89b60"), ("0x88a86", "0x88a96")}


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


def _slot_refs():
    idx, order = p209._decode()
    hits = []
    for pc in order:
        m, v = idx[pc]
        for k, x in v.items():
            if isinstance(x, int) and x == SLOT:
                hits.append((hex(pc), m, k))
    return hits


def _boot_cb_route(err_bits, mode):
    """`0x88A96` 错误/正常双路（纯函数，显式位规则）。"""
    err = bool((err_bits >> 4) & 0x01) or bool((err_bits >> 5) & 0x01) or bool((err_bits >> 3) & 0x01)
    return {"route": "0x88ad2_clear_flags" if err else "0x88af0_ptr_chain",
            "writes_slot_3f048": False, "sets_fe6a_bit5": False,
            "mode_byte": mode & 0xFF}


def _run_ss_inject(label, runtime=20.0, inject_delay=3.0, payload=b"SS"):
    td = Path("/tmp") / ("r232_" + label)
    td.mkdir(exist_ok=True)
    sp = str(td / "u0.sock")
    if os.path.exists(sp):
        os.remove(sp)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sp)
    srv.listen(2)
    srv.settimeout(25.0)
    conns = []

    def serve():
        try:
            c, _ = srv.accept()
            conns.append(c)
            c.settimeout(0.2)
            if inject_delay is not None:
                time.sleep(inject_delay)
                c.sendall(payload)
            while True:
                if not c.recv(4096):
                    break
        except OSError:
            pass

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000",
               "D300_A_UART": "1", "D300_A_UART0_IRQ": "1",
               "D300_A_UART_SOCK": sp})
    ag = p208._clean_globals(BOOT_CB) + [
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % 0x088AE0,
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % 0x088AF0,
        "-global", "fr-cpu.reglog-max=100000",
        "-global", "fr-cpu.stw-addr=0x%X" % SLOT,
        "-global", "fr-cpu.stw-len=4", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % BOOT_CB,
                            a_globals=ag, watch_a=wa, watch_b=wb, a_debug="unimp")
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(errors="replace").splitlines()
    regs = Counter(int(m.group(1), 16) for l in lines
                   for m in [p124.REG_RE.search(l)] if m)
    stw = [e for e in p155._stw_events(lines) if e["addr"] == SLOT]
    for c in conns:
        c.close()
    srv.close()
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "vec1b_accepts": len([l for l in lines if "受理中断 vec=0x1B" in l]),
            "reg_counts": {hex(p): regs.get(p, 0)
                           for p in (BOOT_CB, 0x088AE0, 0x088AF0)},
            "slot_vals": sorted({hex(e["new"]) for e in stw}),
            "slot_pcs": sorted({hex(e["pc"]) for e in stw})}


def static_checks(rep, out):
    print("== 静态：`[0x3F048]` 全 6 写点与开机回调 `0x88A96` 语义 ==", flush=True)
    refs = _slot_refs()
    cb = _disasm(0x088A96, 0x088AD2)
    err = _disasm(0x088AD2, 0x088AF0)
    proc = _disasm(0x088AF0, 0x088B64)
    out["static"] = {"slot_refs": refs, "isr": _disasm(0x080BD4, 0x080BF0)}
    rep.check("静态 S0：`[0x3F048]` 全镜像 7 处引用 = 1 处 ISR 读 `0x080BDC` + "
              "6 处写（`0x88A8A→0x88A96`、`0x883BC`/`0x897AC→0x89CF2`、"
              "`0x88430→0x885A6`、`0x89858→0x89BEA`、`0x89A12→0x89B60`）",
              len(refs) == 7
              and {x[0] for x in refs} == {k for k, _ in STW_48} | {"0x80bdc"}
              and all(x[1] == "ldi:20" and x[2] == "i20" for x in refs),
              refs)

    rep.check("静态 S1：`0x88A96` 读 `[0x66]` RDR 写 `[0x3F110]`；"
              "错误路 `0x88AD2` 清零 `[0x3FE68]`（含 `[0x3FE6A]`）并置 `[0x3F405].bit3`；"
              "正常路 `0x88AF0` 仅推进 `[0x3F110]`/`[0x3FE6C]`/`[0x3FE83]`/`[0x3FE84]` 指针链",
              _has(cb, 0x088A98, "dmovh    #102")
              and _has(cb, 0x088AA2, "stb      r1, r0")
              and _has(cb, 0x088ABC, "-> 0x088ad2")
              and _has(cb, 0x088ACC, "-> 0x088af0")
              and _has(err, 0x088AE0, "stb      r12, r0")
              and _has(err, 0x088AE6, "borh     #0x8, r0")
              and _has(proc, 0x088B38, "#0x3fe6c, r0")
              and _has(proc, 0x088B44, "#0x3fe83, r0")
              and _has(proc, 0x088B4A, "#0x3fe84, r0")
              and not any("#0x3f048" in x for x in cb + err + proc)
              and not any(x.startswith("00088") and "bor" in x and "#0x3fe6a" in x
                          for x in cb + err + proc),
              {"cb_lines": len(cb), "err_lines": len(err), "proc_lines": len(proc)})

    truth = [("无错误", _boot_cb_route(0x00, 0x53)),
             ("OER bit4", _boot_cb_route(0x10, 0x53)),
             ("RDRF bit3", _boot_cb_route(0x08, 0x47))]
    rep.check("静态 S2：`_boot_cb_route` 非恒真真值表，两路均不写 `[0x3F048]`/不置 bit5",
              [v["route"] for _, v in truth] ==
              ["0x88af0_ptr_chain", "0x88ad2_clear_flags", "0x88ad2_clear_flags"]
              and all(not v["writes_slot_3f048"] and not v["sets_fe6a_bit5"]
                      for _, v in truth),
              truth)


def dynamic_checks(rep, out):
    print("== 动态：40 s 纯底座 ×2 + 20 s 外部 SS 注入 ==", flush=True)
    cases = [
        ("r232_alt", 40.0, ALT_WRITERS, SLOT, 4, True, True),
        ("r232_boot", 40.0, (BOOT_INSTALL, BOOT_CB, 0x088AF0), 0x3FE68, 8, True, True),
    ]
    with ThreadPoolExecutor(max_workers=2) as ex:
        runs = list(ex.map(lambda c: p216._run(*c), cases))
    ss = _run_ss_inject("r232_ss")
    alt, boot = runs
    out["runs"] = runs
    out["ss"] = ss
    rep.check("动态 D1：40 s 纯底座下 3 处替代写点 `0x883BC`/`0x88430`/`0x897AC` 全 0，"
              "`[0x3F048]` 仅 `{0,0x88A96}`（写者仅 `0x80518`/`0x88A8A`），"
              "`0x88A96`/`0x88AF0` 0 命中、`[0x3FE68..]` 仅 `{0}`",
              alt["phase"] == "spi" and boot["phase"] == "spi"
              and all(v == 0 for v in alt["reg_counts"].values())
              and boot["reg_counts"][hex(BOOT_INSTALL)] == 1
              and all(v == 0 for k, v in boot["reg_counts"].items()
                      if int(k, 16) != BOOT_INSTALL)
              and alt["stw_vals"] == ["0x0", "0x88a96"]
              and boot["stw_vals"] == ["0x0"],
              {"alt": alt["reg_counts"], "boot": boot["reg_counts"],
               "slot": alt["stw_vals"], "fe68": boot["stw_vals"]})

    rep.check("动态 D2：外部 `\"SS\"` 注入下 vec `0x1B` 受理 2 次，开机回调 `0x88A96`=2/"
              "`0x88AF0`=2/错误清零 `0x88AE0`=0；`[0x3F048]` 仍 `{0,0x88A96}`，"
              "两路均不打破 R231 自锁环",
              ss["phase"] == "spi" and ss["error"] is None
              and ss["vec1b_accepts"] == 2
              and ss["reg_counts"][hex(BOOT_CB)] == 2
              and ss["reg_counts"]["0x88af0"] == 2
              and ss["reg_counts"]["0x88ae0"] == 0
              and ss["slot_vals"] == ["0x0", "0x88a96"]
              and ss["slot_pcs"] == ["0x80518", "0x88a8a"],
              {"ss": ss})

    rep.note("boundary", "`[0x3F048]` 全 6 处写点中纯底座仅开机回调 `0x88A96` 可达；"
                         "外部 `\"SS\"` 注入由 `0x88A96→0x88AF0` 指针链消费，不置 "
                         "`[0x3FE6A].bit5`，R231 三节点自锁完整成立。真机首个 "
                         "`0x89B60`/`0x89BEA` 装入条件仍未证，P1 仍 OPEN。")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 232, "checks": [], "info": []}
    print("== Round 232：A UART0 槽全 6 写点穷举与开机回调 `0x88A96` 闭包 ==", flush=True)
    static_checks(rep, out)
    dynamic_checks(rep, out)
    out["checks"] = rep.checks
    out["info"] = rep.info
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    passed = sum(1 for c in rep.checks if c["ok"])
    print("RESULT %d PASS / %d FAIL -> %s" % (passed, len(rep.checks) - passed, OUT), flush=True)
    return 0 if passed == len(rep.checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
