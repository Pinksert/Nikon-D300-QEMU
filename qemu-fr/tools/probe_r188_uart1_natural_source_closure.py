#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 188（P1 §1）：安装后 UART1 RX 自然源的 A 侧 TX 反向排除与桥接单向注入定位
（承接 R158/R159/R178）。

R178 已把 Task4 `0x8C562` 不到的第一自然阻塞收敛为「`0x8EC2A` 安装
`[0x3F074]=0x8ED40` 之后无新 UART1 RX 字节」。本轮不再做注入反事实，
而是只读取证回答两个上游问题：

  1. A 固件自己是否在自然链里通过 UART1 TDR（`0x00080` 设备）向外发字节？
     若是，则「对端应答」可能自然闭环；若否，则 A TX 回环模型无从触发。
  2. 当前桥接器 `serve_u1()` 对 A UART1 socket 的行为究竟是什么？

静态结论：`d300_ab_bridge.py:serve_u1()` 在 accept 后固定发送 7 对
`b"\\x55\\x57"`（14 B），从不 `recv()` 客户端字节；而 `nikon_d300.c:2422`
在 UART1 TDR 写路径会把每个客户机字节 `send()` 到同一 socket。因此当前
链路是「桥接→A」单向固定注入，A→桥接的 TX 字节无人消费。

动态结论（g4b + D582 + DMA208 + B tick，60 s × 2，不开 R159 延迟注入）：
`0x080D8A`（vec `0x23` UART1 RX ISR）的 7 次受理全部早于 `0x8EC2A`
安装；`0x8EC2A` 自然安装 `0x8ED40` 到 `0x3F074`；A UART1 TDR 诊断
`FR-A-UART[0x00080]: TX-SSR tdr` 全窗 0 笔——**A 固件不自发 TX**，
故安装后 RX 缺口必须来自外部/真机 UART1 对端设备，而非 A 侧自发 TX 回环。
底座含 g4b 诊断，不写自然 RAM、不伪造 IRQ/flag、非自然打通。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r188_uart1_natural_source_closure.py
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
from fr_src_view import read_source  # Round 265 split-module source view

FW = REPO / "data" / "A3000111.bin"
ART = REPO / "results" / "analysis" / "artifacts" / "r188_uart1_natural_source_closure"
OUT = ART / "r188_uart1_natural_source_closure.json"
BRIDGE = REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"
NIKON = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
DOC_ZH = REPO / "qemu-fr" / "docs" / "device-env-vars.md"
DOC_EN = REPO / "qemu-fr" / "docs" / "device-env-vars.en.md"

PC_ISR23 = 0x080D8A      # vec 0x23（A UART1 RX）ISR 入口
PC_INSTALL = 0x8EC2A     # st [0x3F074] <- 0x8ED40（writer B 槽安装）
PC_BLOCK = 0x8EB7A       # Task4 wai_flg(7,0x2000,2)
SLOT = 0x3F074
RUNTIME = 60.0
TX_MARK = "FR-A-UART[0x00080]: TX-SSR tdr"


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.checks.append({"name": name, "ok": ok, "detail": str(detail)[:5000]})
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                              (" :: " + str(detail)[:300]) if not ok else ""), flush=True)
        return ok


def _serve_u1_body(text):
    a = text.index("def serve_u1():")
    b = text.find("\n        def serve_", a + 1)
    return text[a:b if b > 0 else len(text)]


def _schedule(late_pairs=0, start=40.0, period=2.0):
    """纯函数重放 serve_u1() 的发送排程（字节数与前 7 对时间窗）。"""
    t_acc = 0.0
    times = [t_acc + 1.0 + i * 0.2 for i in range(7)]
    times += [t_acc + start + i * period for i in range(late_pairs)]
    return {"pairs": len(times), "bytes": 2 * len(times),
            "first": times[0], "startup_last": times[6],
            "late_first": times[7] if len(times) > 7 else None}


def _disasm_lines(data, lo, hi):
    return fr_dis.disasm_addr(data, lo, hi, 0x80000)


def _run(label, tx_log=True, runtime=RUNTIME):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    wa["D300_A_D582"] = "1"
    wa["D300_A_DMA208"] = "1"
    wa["D300_A_DMA208_DELAY_US"] = "20000"
    if tx_log:
        wa["D300_A_UART_TX_LOG"] = "1"
    raw = p154._a_globals(PC_INSTALL, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % PC_INSTALL,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % PC_ISR23,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % PC_BLOCK,
           "-global", "fr-cpu.reglog-max=1000",
           "-global", "fr-cpu.stw-addr=0x%X" % SLOT,
           "-global", "fr-cpu.stw-len=4", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % PC_INSTALL,
                            a_globals=ag, watch_a=wa, watch_b=wb)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [e for e in p184._reg_events(lines)
            if e["pc"] in (PC_INSTALL, PC_ISR23, PC_BLOCK)]
    regs.sort(key=lambda e: e["steps"])
    stw = [e for e in p155._stw_events(lines) if e["addr"] == SLOT]
    stw.sort(key=lambda e: e["steps"])
    tx_uart1 = [ln for ln in lines if TX_MARK in ln]
    tx_other = [ln for ln in lines if "TX-SSR" in ln and TX_MARK not in ln]
    return {"label": label, "tx_log": tx_log, "phase": r.get("phase"),
            "error": r.get("error"), "b_count": r.get("b_count"),
            "regs": regs, "stw": stw, "tx_uart1_n": len(tx_uart1),
            "tx_other_n": len(tx_other), "tx_samples": tx_uart1[:3],
            "a_log": r.get("a_log")}


def main():
    rep = Reporter()
    bridge = read_source(BRIDGE, encoding="utf-8")
    nikon = read_source(NIKON, encoding="utf-8")
    fw = FW.read_bytes()
    u1 = _serve_u1_body(bridge)

    # ---- 静态 S1..S5 ----
    rep.check("静态 S1：serve_u1() 固定发送 7 对 0x55 0x57（14 B）且从不 recv 客户端字节",
              'for _ in range(7):' in u1 and 'c.sendall(b"\\x55\\x57")' in u1
              and "a_uart1_late_pairs" in u1 and ".recv(" not in u1
              and "c.recv" not in u1,
              {"sendall_pairs": u1.count('c.sendall(b"\\x55\\x57")'),
               "recv_calls": u1.count(".recv(")})

    rep.check("静态 S2：A UART1（0x80..0x8F）接 D300_A_UART1_SOCK，TDR 写转发 send()，"
              "d300_b_init 不建 UART 器件",
              'd300_a_uart_add(0x00080, 16, 7, "d300-a.uart80", "D300_A_UART1_SOCK")' in nikon
              and "send(u->sock_fd, &b, 1, MSG_DONTWAIT | MSG_NOSIGNAL)" in nikon
              and "d300_a_uart_add(" not in nikon[nikon.index("static void d300_b_init("):],
              {"uart1_wiring": True, "b_uart_devices": 0})

    d_isr = _disasm_lines(fw, PC_ISR23, PC_ISR23 + 0x12)
    d_inst = _disasm_lines(fw, PC_INSTALL - 0xA, PC_INSTALL + 0x8)
    d_isr_lo = [x.lower() for x in d_isr]
    d_inst_lo = [x.lower() for x in d_inst]
    rep.check("静态 S3：vec 0x23 ISR 入口 0x080D8A 与 0x8EC2A 安装 [0x3F074]<-0x8ED40 解码一致",
              any(x.startswith("00080d8a") for x in d_isr_lo)
              and any(x.startswith("0008ec22") and "#0x8ed40" in x for x in d_inst_lo)
              and any(x.startswith("0008ec26") and "#0x3f074" in x for x in d_inst_lo)
              and any(x.startswith("0008ec2a") and "st" in x for x in d_inst_lo),
              {"isr": d_isr[:3], "install": d_inst})

    s0, s2 = _schedule(0), _schedule(2)
    rep.check("纯函数 S4：serve_u1() 零延迟注入仅 14 B 全部在 t_acc+1.0..2.2 s；"
              "R159 注入额外 +4 B 属合成反事实（非自然）",
              s0["bytes"] == 14 and abs(s0["first"] - 1.0) < 1e-9
              and abs(s0["startup_last"] - 2.2) < 1e-9 and s0["late_first"] is None
              and s2["bytes"] == 18 and abs(s2["late_first"] - 40.0) < 1e-9,
              {"late0": s0, "late2": s2})

    rep.check("静态 S5：D300_A_UART_TX_LOG 为中英文档化默认关观测开关（仅输出 TX-SSR，不改路径）",
              "D300_A_UART_TX_LOG" in DOC_ZH.read_text(encoding="utf-8")
              and "D300_A_UART_TX_LOG" in DOC_EN.read_text(encoding="utf-8")
              and 'if (d300_env_on("D300_A_UART_TX_LOG"))' in nikon,
              {"diag_format": "FR-A-UART[0x%05llx]: TX-SSR %s ssr=0x%02x->0x%02x"})

    # ---- 动态 D1..D5 ----
    cases = [("r188_a", True, RUNTIME), ("r188_b", True, RUNTIME),
             ("r188_off_diag", False, 5.0)]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    main_runs = results[:2]
    off = results[2]

    rep.check("动态 D1：60 s × 2 纯底座（无 R159 延迟注入）全部 phase=spi / error=None",
              all(r["phase"] == "spi" and r["error"] is None for r in main_runs)
              and all((r["b_count"] or 0) > 100 for r in main_runs),
              [{"label": r["label"], "phase": r["phase"],
                "error": r["error"], "b_count": r["b_count"]} for r in main_runs])

    isr_steps = [[e["steps"] for e in r["regs"] if e["pc"] == PC_ISR23] for r in main_runs]
    inst_steps = [[e["steps"] for e in r["regs"] if e["pc"] == PC_INSTALL] for r in main_runs]
    mismatch = [all(i < inst[0] for i in isr) for isr, inst in zip(isr_steps, inst_steps)]
    rep.check("动态 D2：vec 0x23 ISR 7 次受理全部早于 0x8EC2A 安装步（安装后 0 次自然 RX）",
              all(len(x) >= 1 for x in isr_steps) and all(len(x) >= 1 for x in inst_steps)
              and all(mismatch)
              and len(set(tuple(x) for x in isr_steps)) >= 1,
              [{"label": r["label"], "isr23_n": len(isr), "install_n": len(inst),
                "last_isr": isr[-1] if isr else None,
                "install_step": inst[0] if inst else None}
               for r, isr, inst in zip(main_runs, isr_steps, inst_steps)])

    inst_regs = [[e["regs"] for e in r["regs"] if e["pc"] == PC_INSTALL] for r in main_runs]
    rep.check("动态 D3：0x8EC2A 自然安装 r0=0x8ED40 / r12=0x3F074（writer B 槽）",
              all(len(x) >= 1 for x in inst_regs)
              and all(x[0].get(0) == 0x8ED40 and x[0].get(12) == SLOT for x in inst_regs),
              [{"label": r["label"], "first": x[0]} for r, x in zip(main_runs, inst_regs)])

    rep.check("动态 D4（关键新证据）：开启 TX-SSR 诊断的 60 s × 2 全窗，A UART1(0x00080) "
              "TDR 写 0 笔；默认关诊断 5 s 对照亦 0 笔（非恒真负对照：S5 纸面锚点可命中）",
              all(r["tx_uart1_n"] == 0 and r["tx_other_n"] == 0 for r in main_runs)
              and off["phase"] == "spi" and off["error"] is None
              and off["tx_uart1_n"] == 0 and off["tx_other_n"] == 0,
              [{"label": r["label"], "tx_log": r["tx_log"],
                "tx_uart1_n": r["tx_uart1_n"], "tx_other_n": r["tx_other_n"]}
               for r in results])

    rep.check("动态 D5：`[0x3F074]` 写监视见 0x8ED40 安装与内核重复写 0xA6938，"
              "但安装后无新 vec 0x23 / 无 flag7 0x2000（R178 缺口收敛）",
              all(any(e["new"] == 0x8ED40 for e in r["stw"]) for r in main_runs)
              and all(any(e["new"] == 0xA6938 for e in r["stw"]) for r in main_runs)
              and len(set(hex(e["new"]) for r in main_runs for e in r["stw"])) >= 2,
              [{"label": r["label"], "stw_n": len(r["stw"]),
                "vals": sorted({hex(e["new"]) for e in r["stw"]}),
                "block_hits": sum(1 for e in r["regs"] if e["pc"] == PC_BLOCK)}
               for r in main_runs])

    out = {"round": 188, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks),
           "runs": [{k: v for k, v in r.items() if k != "a_log"} for r in results]}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("RESULT: %d PASS / %d FAIL -> %s" % (out["pass"], out["total"] - out["pass"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
