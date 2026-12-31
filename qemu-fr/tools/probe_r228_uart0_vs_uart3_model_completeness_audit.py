#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 228（P1 §1，承接 R227）：`e2b5d5b` A 侧双串口 QEMU 建模完整度
差异核验与 `0x60..0x67` 16-bit `dmovh` 宽度兼容性审计。

核验用户提供的 QEMU 代码对比：

  * `nikon_d300.c:3861-3863`：`D300_A_UART=1` 调
    `d300_a_uart_add(0x00060, 8, 7, "d300-a.uart60", "D300_A_UART_SOCK")`
    但返回值直接丢弃，无 `uart0` 指针、无 `D300_A_UART0_IRQ` →
    即使开启 `D300_A_UART` 也无法绑定 `rx_vec=0x1B` 触发中断。
  * `nikon_d300.c:4214-4232`：`uart3` 完整接入 `D300_A_UART3_IRQ`
    (`rx_vec=0x24`/`rx_lvl=1`/`rx_timer`) 与可选 TX IRQ（默认 `0x13`）。
  * UART3 专属 3 个默认关诊断模块 + `D300_A_IPC_RESP_FIRST`；
    `D300_EVT` 在 B 侧 `d300_b_init` 内，是 `d300_evt.c` 的注入替身。
  * **宽度兼容性结论**：`d300_a_uart_ops` 允许 1..2 字节大端访问，
    `d300_a_uart_read/write` 逐字节循环；`dmovh #100`(`@0x64` BGR) 与
    `dmovh #102`(`@0x66..67`, `extub` 取 `dr_off=7` 的 RDR) 均兼容，
    缺口仅在 IRQ 接线而非 MMIO 宽度。

动态对照：`D300_A_UART=1` 时 unimp 实见
`FR-A-UART[0x00060]: wr 0x00064=0x14 / wr 0x00065=0x57 / BGR=0x1457`，
但 vec `0x1B` ISR `0x080BD4` 与握手安装 `0x899A0` 仍 0 命中。

纯只读取证：仅切换既有默认关模型开关 `D300_A_UART`，不改 C/H、
不写自然 RAM、不伪造 IRQ/flag/parser 输入，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r228_uart0_vs_uart3_model_completeness_audit.py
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
import probe_r208_frtbe_ser560_chain as p208  # noqa: E402
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

C = read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8")
FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r228_uart0_vs_uart3_model_completeness_audit"
OUT = ART / "r228_uart0_vs_uart3_model_completeness_audit.json"
VEC24_ISR = 0x080DB2
VEC1B_ISR = 0x080BD4
HANDSHAKE = 0x0899A0
UART0_RESET = 0x088A34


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


def _run(label, runtime, reg_pcs, uart0_on=False, a_debug="unimp"):
    wb = dict(p147.ZERO_W_B)
    wb.pop("D300_TIMER_TICK", None)
    wb.pop("D300_CF", None)
    wb["D300_B_TICK48"] = "1"
    wa = dict(p147.ZERO_W_A)
    wa.update({"D300_A_D582": "1", "D300_A_DMA208": "1",
               "D300_A_DMA208_DELAY_US": "20000"})
    if uart0_on:
        wa["D300_A_UART"] = "1"
    ag = p208._clean_globals(reg_pcs[0])
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % reg_pcs[0],
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % reg_pcs[1],
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % reg_pcs[2],
           "-global", "fr-cpu.reglog-max=100000"]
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
    uart60 = [l for l in lines if "FR-A-UART[0x00060]" in l]
    return {"label": label, "uart0_on": uart0_on,
            "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "vec24_accepts": len([l for l in lines if "受理中断 vec=0x24" in l]),
            "vec1b_accepts": len([l for l in lines if "受理中断 vec=0x1b" in l]),
            "reg_counts": {hex(p): sum(1 for pc in regs if pc == p) for p in reg_pcs},
            "uart60_lines": len(uart60),
            "uart60_bgr": [l for l in uart60 if "BGR = " in l or "0x00064" in l
                           or "0x00065" in l][:6],
            "uart60_sample": [l[:180] for l in uart60[:10]]}


def static_checks(rep, out):
    print("== 静态：双串口 QEMU 建模完整度与 16-bit 访问兼容性 ==", flush=True)
    out["static"] = {}
    # R228 基线记录改动前状态；R229 已补默认关 `D300_A_UART0_IRQ=1` 接线，
    # 兼容两态以保证历史探针仍可独立重跑。
    rep.check("静态 S0（R228 基线）：`D300_A_UART` 建 `d300-a.uart60` 且原版丢弃返回值；"
              "R229 起以默认关 `D300_A_UART0_IRQ=1` 补齐 `uart0` 指针与 `rx_vec=0x1B`",
              ('d300_a_uart_add(0x00060, 8, 7, "d300-a.uart60", "D300_A_UART_SOCK");' in C
               or 'uart0 = d300_a_uart_add(0x00060, 8, 7, "d300-a.uart60", "D300_A_UART_SOCK");' in C)
              and 'if (d300_env_on("D300_A_UART")) {' in C
              and ("D300AUart *uart0" not in C
                   or 'd300_env_on("D300_A_UART0_IRQ")' in C),
              {"uart0_var": "D300AUart *uart0" in C,
               "uart0_irq": "D300_A_UART0_IRQ" in C})

    rep.check("静态 S1：`D300_A_UART3_IRQ` 绑定 `rx_vec=0x24`/`rx_lvl=1`/`rx_timer`；"
              "`D300_A_UART3_TX_IRQ` 默认 `tx_vec=0x13`/`tx_lvl=1` 且可覆写；"
              "`uart3` 预置 `tdre_ready=1`/`SSR.TDRE=1`",
              'if (uart3 && d300_env_on("D300_A_UART3_IRQ")) {' in C
              and "uart3->rx_vec = 0x24u;" in C
              and "uart3->rx_lvl = 1u;" in C
              and 'if (uart3 && d300_env_on("D300_A_UART3_TX_IRQ")) {' in C
              and 'getenv("D300_A_UART3_TX_VEC")' in C
              and 'getenv("D300_A_UART3_TX_LVL")' in C
              and "uart3->tdre_ready = 1;" in C
              and "uart3->regs[0] |= 0x02u;" in C)

    diag = ["d300_uart3_ipc.c", "d300_uart3_frame.c", "d300_uart3_rxgate.c"]
    diag_ok = all((REPO / "qemu-fr" / "hw" / "fr" / n).is_file() for n in diag)
    rep.check("静态 S2：UART3 专属 3 个默认关模块 + `D300_A_IPC_RESP_FIRST` + "
              "3 套 `*_SELFTEST`，均仅 `base == 0x00090u` 生效；"
              "`D300_EVT` 在 B 侧 `d300_b_init` 内为注入替身",
              diag_ok
              and all(('d300_env_on("D300_A_UART3_%s")' % k) in C
                      for k in ("IPC", "FRAME", "RXGATE"))
              and "(base == 0x00090u)" in C
              and 'getenv("D300_A_IPC_RESP_FIRST")' in C
              and 'D300_A_UART3_IPC_SELFTEST' in C
              and 'D300_A_UART3_FRAME_SELFTEST' in C
              and 'D300_A_UART3_RXGATE_SELFTEST' in C
              and "d300_add_evt(machine, D300_EVT_BASE);" in C
              and "-global fr-cpu.inject-vec=0x1B" in C,
              {"diag_files": diag})

    rep.check("静态 S3：16-bit `dmovh` 宽度兼容：`d300_a_uart_ops` "
              "`.valid={1,2}` + `DEVICE_BIG_ENDIAN`，读写逐字节循环；"
              "固件 `dmovh #100`(`@0x64` BGR)、`dmovh #102`(`@0x66..67`,"
              "`extub` 取 `dr_off=7` RDR) 均合法",
              ".valid = { .min_access_size = 1, .max_access_size = 2 }" in C
              and ".endianness = DEVICE_BIG_ENDIAN" in C
              and "uint8_t b = (uint8_t)(val >> (8 * (size - 1 - i)));" in C
              and "v = (v << 8) | u->regs[a];" in C
              and "d300_a_uart_add(0x00060, 8, 7," in C
              and _has(_disasm(0x088A3C, 0x088A48), 0x088A44, "dmovh    #100")
              and _has(_disasm(0x0899B4, 0x0899C2), 0x0899BE, "dmovh    #100")
              and _has(_disasm(0x089B70, 0x089B7C), 0x089B74, "dmovh    #102")
              and _has(_disasm(0x089C00, 0x089C0C), 0x089C04, "dmovh    #102")
              and _has(_disasm(0x0AD662, 0x0AD67C), 0x0AD674, "dmovh    #150")
              and _has(_disasm(0x0AD662, 0x0AD67C), 0x0AD67A, "extub    r4"),
              {"ops": [l.strip() for l in C.splitlines()
                       if ".valid =" in l or ".endianness = DEVICE_BIG_ENDIAN" in l][:4]})


def dynamic_checks(rep, out):
    print("== 动态：默认底座 vs `D300_A_UART=1`（既有开关对照，无 IRQ 注入）==", flush=True)
    cases = [("r228_default", 10.0, (VEC24_ISR, VEC1B_ISR, HANDSHAKE), False),
             ("r228_uart0_on", 10.0, (VEC1B_ISR, HANDSHAKE, UART0_RESET), True)]
    with ThreadPoolExecutor(max_workers=2) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    base, u0 = runs
    out["runs"] = runs

    rep.check("动态 D1：两组 phase=spi / error=None，默认底座 vec `0x24` 自然 >100 次，"
              "无 `FR-A-UART[0x00060]` 行（UART0 未建）",
              all(x["phase"] == "spi" and x["error"] is None for x in runs)
              and base["vec24_accepts"] >= 100
              and base["reg_counts"][hex(VEC24_ISR)] == base["vec24_accepts"]
              and base["uart60_lines"] == 0,
              {"base": {k: base[k] for k in ("b_count", "vec24_accepts", "reg_counts",
                                             "uart60_lines")}})

    rep.check("动态 D2：`D300_A_UART=1` 实建 `[0x00060]` 且 16-bit `dmovh #100`"
              " 写入生效（`wr 0x00064=0x14`、`wr 0x00065=0x57`、`BGR=0x1457`）；"
              "但 `0x899A0`、vec `0x1B` ISR `0x080BD4` 与 `受理中断 vec=0x1B` 全 0 → "
              "缺的是 IRQ 接线而非 MMIO 宽度",
              u0["uart60_lines"] > 0
              and any("BGR = 0x1457" in l for l in u0["uart60_bgr"])
              and u0["reg_counts"][hex(UART0_RESET)] > 0
              and u0["reg_counts"][hex(HANDSHAKE)] == 0
              and u0["reg_counts"][hex(VEC1B_ISR)] == 0
              and u0["vec1b_accepts"] == 0,
              {"uart0_on": {k: u0[k] for k in ("b_count", "reg_counts", "uart60_lines",
                                               "uart60_bgr", "vec1b_accepts")},
               "sample": u0["uart60_sample"][:6]})

    rep.note("boundary", "`0x90..0x97`/vec `0x24` 是唯一具备真实 RX/TX IRQ 闭环的"
                         " A 侧协议入口；`0x60..0x67` 在 `D300_A_UART=1` 下 MMIO"
                         " 与 16-bit `dmovh` 宽度均正常，但缺默认关 `D300_A_UART0_IRQ`"
                         " 与 `uart0` 指针绑定 `rx_vec=0x1B`。本轮未改 C/H、未注入"
                         " vec `0x1B`、未伪造 `\"SS\"`/`\"ES\"` 帧，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 228,
           "base": "clean (no g4b inject) + D300_A_UART=1 control (existing default-off model switch)",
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
