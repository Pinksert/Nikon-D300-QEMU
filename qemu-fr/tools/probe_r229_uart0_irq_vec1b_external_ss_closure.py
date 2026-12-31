#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 229（P1 §1，承接 R228）：A UART0 `D300_A_UART0_IRQ=1` 默认关
RX IRQ 接线落地核验与 `"SS"` 外部串口帧注入下的 vec `0x1B` 派发缺口闭包。

核验用户提供并已应用到 `qemu-fr/hw/fr/nikon_d300.c` 的改动：

  * `D300AUart *uart0 = NULL;` 保存 `d300_a_uart_add(0x00060, 8, 7, ...)` 返回值；
  * `uart0 && d300_env_on("D300_A_UART0_IRQ")` 绑定 `env`、`rx_vec=0x1Bu`、
    `rx_lvl=1u` 与 500000 ns 虚拟时钟 `d300_a_uart_rx_cb`（默认关零影响）；
  * 16-bit `dmovh` 位宽由 `d300_a_uart_ops` `.valid={1,2}` + `DEVICE_BIG_ENDIAN`
    与 `d300_a_uart_write` BGR 合并 / `d300_a_uart_read` `dr_off` 弹出证实兼容。

定向动态取证（3 组 20 s 对照，外部 AF_UNIX socket 仅注入真实串口字节 `"SS"`）：

  * `D300_A_UART=1` 无 `D300_A_UART0_IRQ`：`BGR=0x1457` 实证，vec `0x1B` 0 命中；
  * 加 `D300_A_UART0_IRQ=1` 无注入：vec `0x1B` 0 命中（默认关/无自激）；
  * 加外部 `"SS"` 注入：`FR-A-UART[0x00060]: raise RX IRQ vec=0x1b lvl=1`
    与 `FR: 受理中断 vec=0x1B ... -> 0x00080bd4` 各 2 次，但槽 `[0x3F048]`
    始终 `{0, 0x88A96}`（开机复位回调），`0x899A0`/`0x89B60` 全 0 →
    握手 RX ISR 从未装入，`"SS"` 由 `0x88A96` 消费，P1 仍 OPEN。

纯只读取证：不写自然 RAM、不合成 flag/IRQ/poke；`"SS"` 为外部对端串口帧，
非固件内部注入。运行（WSL/Linux，支持 AF_UNIX）：
    python3 -u qemu-fr/tools/probe_r229_uart0_irq_vec1b_external_ss_closure.py
"""
import json
import os
import socket
import sys
import threading
import time
from collections import Counter, defaultdict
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

C = read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8")
FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r229_uart0_irq_vec1b_external_ss_closure"
OUT = ART / "r229_uart0_irq_vec1b_external_ss_closure.json"
RUNTIME = 20.0
VEC1B_ISR = 0x080BD4
HANDSHAKE = 0x0899A0
RX_ISR_SS = 0x089B60
BOOT_CB = 0x088A96
SLOT = 0x3F048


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


def _uart0_irq_required(regs, cnt):
    """QEMU `d300_a_uart_rx_cb` 对 `reg_size < 16` 的 IRQ 条件（纯函数）。"""
    return bool(regs.get(2, 0) & 0x02) and cnt > 0


def _run(label, uart0_irq=False, inject_delay=None, payload=b"SS"):
    td = Path("/tmp") / ("r229_" + label)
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
               "D300_A_UART": "1", "D300_A_UART_SOCK": sp})
    if uart0_irq:
        wa["D300_A_UART0_IRQ"] = "1"
    ag = p208._clean_globals(VEC1B_ISR) + [
        "-global", "fr-cpu.reglog-on-pc2=0x%X" % HANDSHAKE,
        "-global", "fr-cpu.reglog-on-pc3=0x%X" % RX_ISR_SS,
        "-global", "fr-cpu.reglog-max=100000",
        "-global", "fr-cpu.stw-addr=0x%X" % SLOT,
        "-global", "fr-cpu.stw-len=4", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _ in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=RUNTIME, reg_pc="0x%X" % VEC1B_ISR,
                            a_globals=ag, watch_a=wa, watch_b=wb, a_debug="unimp")
        r = b.run(label=label)
        if (r.get("phase") == "spi" and r.get("error") is None
                and Path(r["a_log"]).is_file()):
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = Counter(int(m.group(1), 16) for line in lines
                   for m in [p124.REG_RE.search(line)] if m)
    stw = [e for e in p155._stw_events(lines) if e["addr"] == SLOT]
    u0 = [l for l in lines if "FR-A-UART[0x00060]" in l]
    v1b = [l for l in lines if "raise rx irq vec=0x1b" in l.lower()]
    acc = [l for l in lines if "受理中断 vec=0x1B" in l]
    for c in conns:
        c.close()
    srv.close()
    return {
        "label": label, "uart0_irq": uart0_irq,
        "inject_delay": inject_delay, "payload": payload.hex() if inject_delay is not None else None,
        "phase": r.get("phase"), "error": r.get("error"), "b_count": r.get("b_count"),
        "reg_counts": {hex(p): regs.get(p, 0) for p in (VEC1B_ISR, HANDSHAKE, RX_ISR_SS)},
        "slot_writes": len(stw),
        "slot_vals": sorted({hex(e["new"]) for e in stw}),
        "slot_sample": [{"pc": hex(e["pc"]), "old": hex(e["old"]), "new": hex(e["new"])}
                        for e in stw[:8]],
        "uart60_lines": len(u0),
        "uart60_bgr": [l[:180] for l in u0 if "BGR = " in l or "0x00064" in l
                       or "0x00065" in l][:6],
        "uart60_raise": [l[:200] for l in v1b[:8]],
        "vec1b_accepts": len(acc),
        "vec1b_accept_sample": [l[:200] for l in acc[:4]],
    }


def static_checks(rep, out):
    print("== 静态：D300_A_UART0_IRQ 接线与 16-bit dmovh 位宽 ==", flush=True)
    body = (C[C.index("if (uart0 && d300_env_on(\"D300_A_UART0_IRQ\")) {"):]
            .split("if (uart3 && d300_env_on(\"D300_A_UART3_IRQ\")) {")[0])
    out["static"] = {"uart0_irq_block": body.strip()[:1500]}
    rep.check("静态 S0：`nikon_d300.c` 保存 `uart0` 指针并在默认关 "
              "`D300_A_UART0_IRQ=1` 下绑定 `env`/`rx_vec=0x1Bu`/`rx_lvl=1u`/"
              "`rx_timer`（500000LL）",
              "D300AUart *uart0 = NULL;" in C
              and 'uart0 = d300_a_uart_add(0x00060, 8, 7, "d300-a.uart60", "D300_A_UART_SOCK");' in C
              and 'if (uart0 && d300_env_on("D300_A_UART0_IRQ")) {' in C
              and "uart0->env = &cpu->env;" in body
              and "uart0->rx_vec = 0x1Bu;" in body
              and "uart0->rx_lvl = 1u;" in body
              and "timer_new_ns(QEMU_CLOCK_VIRTUAL, d300_a_uart_rx_cb, uart0)" in body
              and "timer_mod(uart0->rx_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500000LL);" in body,
              out["static"]["uart0_irq_block"])

    rep.check("静态 S1：`d300_a_uart_ops` 为 1..2 字节大端，BGR 合并与 "
              "`dr_off=7` RDR 弹出兼容 16-bit `dmovh`；`d300_a_uart_rx_cb` 对 "
              "`reg_size<16` 在 `SCR.bit1` 且 `cnt>0` 时经 `fr_request_irq` 投递",
              ".endianness = DEVICE_BIG_ENDIAN" in C
              and ".valid = { .min_access_size = 1, .max_access_size = 2 }" in C
              and "if (off <= 5 && (off + size) >= 6)" in C
              and "u->bgr" in C
              and "dr_off" in C
              and "} else if (u->env && u->reg_size < 16 && (u->regs[0x02] & 0x02u) && !u->rx_pending_irq) {" in C
              and "fr_request_irq(u->env, u->rx_vec, u->rx_lvl);" in C,
              {"ops_width": ".valid = { .min_access_size = 1, .max_access_size = 2 }" in C,
               "bgr_merge": "if (off <= 5 && (off + size) >= 6)" in C,
               "short_irq": "u->reg_size < 16 && (u->regs[0x02] & 0x02u)" in C})

    fw = FW.read_bytes()
    vec1b = int.from_bytes(fw[0x0FFF90 - BASE:0x0FFF94 - BASE], "big")
    isr = _disasm(0x080BD4, 0x080BF8)
    boot = _disasm(0x088A96, 0x088AB0)
    dmov = (_disasm(0x088A3C, 0x088A48) + _disasm(0x0899B4, 0x0899C2)
            + _disasm(0x089B70, 0x089B7C) + _disasm(0x089C00, 0x089C0C))
    icr = _disasm(0x08024C, 0x080256) + _disasm(0x0F8262, 0x0F826C)
    out["static"]["firmware"] = {
        "vec1b": hex(vec1b), "icr": icr, "isr": isr, "boot_cb": boot, "dmov": dmov}
    rep.check("静态 S2：vec `0x1B`→`0x080BD4`、ICR `[0x44B]=0x1A`；"
              "ISR 按槽 `[0x3F048]` 派发，开机回调 `0x88A96` 读 `[0x66]` 写 `[0x3F110]`；"
              "固件 `dmovh #100`(`0x64` BGR)/`#102`(`0x66..67` RDR) 均落入 16-bit 窗口",
              vec1b == VEC1B_ISR
              and _has(icr, 0x08024E, "#0x44b, r12")
              and _has(icr, 0x080252, "stb      r12, r0")
              and _has(isr, 0x080BDC, "#0x3f048, r4")
              and _has(isr, 0x080BE2, "ld       r4, r0")
              and _has(isr, 0x080BEA, "call     r0")
              and _has(boot, 0x088A98, "dmovh    #102")
              and _has(boot, 0x088AA2, "stb      r1, r0")
              and _has(dmov, 0x088A44, "dmovh    #100")
              and _has(dmov, 0x0899BE, "dmovh    #100")
              and _has(dmov, 0x089B74, "dmovh    #102")
              and _has(dmov, 0x089C04, "dmovh    #102"),
              {"vec": hex(vec1b), "icr_lines": icr[:4]})

    truth = [(hex(s), _uart0_irq_required({2: s}, cnt))
             for s, cnt in ((0x00, 2), (0x02, 2), (0x02, 0), (0x04, 1))]
    rep.check("静态 S3：`_uart0_irq_required` 非恒真真值表 "
              "`(SCR.bit1=0,cnt=2)→False`、`(0x02,2)→True`、`(0x02,0)→False`",
              truth == [("0x0", False), ("0x2", True), ("0x2", False), ("0x4", False)],
              truth)


def dynamic_checks(rep, out):
    print("== 动态：3 组 20 s 对照（默认关零影响 / IRQ 接线 / 外部 SS 注入） ==", flush=True)
    cases = [
        ("r229_uart0_only", False, None, b""),
        ("r229_irq_no_ss", True, None, b""),
        ("r229_irq_ss", True, 3.0, b"SS"),
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    off, irq, ss = runs
    out["runs"] = runs
    rep.check("动态 D1：三组均 `phase=spi`/`error=None`、B→A 流量 >100；"
              "基础 `D300_A_UART=1` 实证 `BGR=0x1457` 且 vec `0x1B` 全 0",
              all(r["phase"] == "spi" and r["error"] is None and (r["b_count"] or 0) > 100
                  for r in runs)
              and any("BGR = 0x1457" in l for l in off["uart60_bgr"])
              and off["vec1b_accepts"] == 0
              and all(v == 0 for v in off["reg_counts"].values()),
              {"off_bgr": off["uart60_bgr"], "off_vec1b": off["vec1b_accepts"],
               "off_regs": off["reg_counts"]})

    rep.check("动态 D2：新增默认关 `D300_A_UART0_IRQ=1` 无注入对照，"
              "vec `0x1B` 受理/`0x080BD4`/`0x899A0`/`0x89B60` 全 0（零影响、无自激）",
              irq["vec1b_accepts"] == 0
              and irq["uart60_raise"] == []
              and all(v == 0 for v in irq["reg_counts"].values()),
              {"irq_vec1b": irq["vec1b_accepts"], "irq_regs": irq["reg_counts"]})

    rep.check("动态 D3：外部 AF_UNIX 注入 `\"SS\"` 后 `FR-A-UART[0x00060]` "
              "`raise RX IRQ vec=0x1b lvl=1`（cnt=2/1）与 `受理中断 vec=0x1B` "
              "各 2 次，ISR `0x080BD4` 命中 2 次",
              ss["vec1b_accepts"] == 2
              and ss["reg_counts"][hex(VEC1B_ISR)] == 2
              and len(ss["uart60_raise"]) >= 2
              and any("(cnt=2)" in l for l in ss["uart60_raise"])
              and any("(cnt=1)" in l for l in ss["uart60_raise"]),
              {"accepts": ss["vec1b_accepts"], "regs": ss["reg_counts"],
               "raise": ss["uart60_raise"], "accept_sample": ss["vec1b_accept_sample"]})

    rep.check("动态 D4：`[0x3F048]` 全量写仅 `{0,0x88A96}`（开机复位回调），"
              "`0x899A0`/`0x89B60` 全 0 → 注入 `\"SS\"` 由 `0x88A96` 消费，"
              "握手 RX ISR `0x89B60`（含 `0x89BD4`）从未装入，P1 仍 OPEN",
              ss["slot_vals"] == ["0x0", hex(BOOT_CB)]
              and ss["reg_counts"][hex(HANDSHAKE)] == 0
              and ss["reg_counts"][hex(RX_ISR_SS)] == 0,
              {"slot_vals": ss["slot_vals"], "slot_sample": ss["slot_sample"],
               "regs": ss["reg_counts"]})

    rep.note("boundary", "D300_A_UART0_IRQ=1 已补齐 vec `0x1B` 硬件 IRQ 接线，"
                         "外部 `\"SS\"` 注入可触发 ISR，但 `[0x3F048]` 仍为开机回调 "
                         "`0x88A96`，`0x899A0` 握手装配链未在纯底座自然到达；"
                         "不外推 `0x899A0` 上游、不伪造槽值或 flag，P1 仍 OPEN。")


def main():
    ART.mkdir(parents=True, exist_ok=True)
    rep = Reporter()
    out = {"round": 229, "checks": [], "info": []}
    print("== Round 229：A UART0 D300_A_UART0_IRQ 与 vec 0x1B 外部 SS 注入闭包 ==", flush=True)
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
