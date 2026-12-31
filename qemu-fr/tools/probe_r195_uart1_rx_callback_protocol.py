#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 195（P1 §1，按用户 R188 路线第 1 步）：`0x8EC2A` 安装后的
`0x8ED40` 槽回调协议定性与最小 RX 触发契约（承接 R158/R178/R188）。

R188 已排除 A 自发 TX 闭环；本轮回答「`0x55 0x57` 是不是合法协议帧」：
  * 静态反汇编 `0x8ED40` / `0x8ECCC` / `0x8ED2A` / `0x8E954`：
    `0x8ED40` 是挂入 vec `0x23`（UART1 RX）槽 `0x3F074` 的**寄存器位清理 +
    事件标志提升回调**，全部操作在 `0x80` 设备基址的 `[0x82]/[0x83]/[0x8F]`，
    不读 RX 数据寄存器 `0x86/0x87` 或 FIFO `0x8C..0x8F` 的内容，无帧头/长度/
    校验和判定；桥接器 `serve_u1()` 注释也明标 `\x55\x57` 为 R159 诊断注入。
  * C 侧 `nikon_d300.c:d300_a_uart_rx_cb`（L2102–2136）按 FIFO 字节数
    `cnt >= thresh` / `fbyte_rx_fire` 请求 vec `0x23`，同样不看字节值。
  * 动态：纯底座观察安装后 0 次回调；再以既有 R159 诊断开关
    `a_uart1_late_pairs=1` 在 40 s 追加同一对 `\x55\x57`，验证完整链
    `vec 0x23 ISR 0x080D8A -> 0x8ED40 -> 0x8ECCC/0x8ECFE -> flag7 0x2000`
    被同样 2 字节触发（证明是计数/触发驱动，非帧校验）。

未改 C/H/默认 env/桥接器默认行为；底座含 g4b 诊断，非自然打通。
运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r195_uart1_rx_callback_protocol.py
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
NIKON = REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"
BRIDGE = REPO / "qemu-fr" / "tools" / "d300_ab_bridge.py"
ART = REPO / "results" / "analysis" / "artifacts" / "r195_uart1_rx_callback_protocol"
OUT = ART / "r195_uart1_rx_callback_protocol.json"

PC_ISR23 = 0x080D8A
PC_CB = 0x8ED40
PC_SETTER = 0x8ECFE
PC_INSTALL = 0x8EC2A
FLAG7_WORD = 0x45CA0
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


def _run(label, runtime=RUNTIME, boot_knobs=True, late_pairs=0):
    wb = dict(p147.ZERO_W_B)
    wb.update(p154.TICK_ENV)
    wa = dict(p147.ZERO_W_A)
    if boot_knobs:
        wa["D300_A_D582"] = "1"
        wa["D300_A_DMA208"] = "1"
        wa["D300_A_DMA208_DELAY_US"] = "20000"
    raw = p154._a_globals(PC_ISR23, "g4b")
    pairs = list(zip(raw[0::2], raw[1::2]))
    ag = [x for pair in pairs
          if not (pair[1].startswith("fr-cpu.reglog-on-pc=")
                  or pair[1].startswith("fr-cpu.reglog-max="))
          for x in pair]
    ag += ["-global", "fr-cpu.reglog-on-pc=0x%X" % PC_ISR23,
           "-global", "fr-cpu.reglog-on-pc2=0x%X" % PC_CB,
           "-global", "fr-cpu.reglog-on-pc3=0x%X" % PC_SETTER,
           "-global", "fr-cpu.reglog-max=1000",
           "-global", "fr-cpu.stw-addr=0x%X" % FLAG7_WORD,
           "-global", "fr-cpu.stw-len=4", "-global", "fr-cpu.stw-max=20000"]
    r = None
    for _attempt in range(2):
        b = SpiDuplexBridge(p154.QEMU, p154.FWA, str(REPO / "data" / "B3000111.bin"),
                            runtime_b=runtime, reg_pc="0x%X" % PC_ISR23,
                            a_globals=ag, watch_a=wa, watch_b=wb,
                            a_uart1_late_pairs=late_pairs,
                            a_uart1_late_start_s=40.0, a_uart1_late_period_s=2.0)
        r = b.run(label=label)
        if r.get("phase") == "spi" and r.get("error") is None and Path(r["a_log"]).is_file():
            break
    lines = Path(r["a_log"]).read_text(encoding="utf-8", errors="replace").splitlines()
    regs = [e for e in p184._reg_events(lines)
            if e["pc"] in (PC_ISR23, PC_CB, PC_SETTER)]
    regs.sort(key=lambda e: e["steps"])
    stw = [e for e in p155._stw_events(lines) if e["addr"] == FLAG7_WORD]
    stw.sort(key=lambda e: e["steps"])
    return {"label": label, "late_pairs": late_pairs, "phase": r.get("phase"),
            "error": r.get("error"), "b_count": r.get("b_count"),
            "regs": regs, "stw": stw}


def main():
    rep = Reporter()
    fw = FW.read_bytes()
    nikon = read_source(NIKON, encoding="utf-8")
    bridge = read_source(BRIDGE, encoding="utf-8")
    cb = [x.lower() for x in fr_dis.disasm_addr(fw, PC_CB, 0x8ED70, 0x80000)]
    setter = [x.lower() for x in fr_dis.disasm_addr(fw, 0x8ECCC, 0x8ED02, 0x80000)]

    rep.check("静态 S1：0x8ED40 仅操作 A UART1(0x80) 状态/控制寄存器 "
              "[0x82]/[0x83]/[0x8F] 并 call 0x8ECCC，无 RX 数据读取/帧头/长度/校验和判定",
              any(x.startswith("0008ed42") and "#0x80" in x for x in cb)
              and any(x.startswith("0008ed56") and "stb" in x for x in cb)
              and any(x.startswith("0008ed62") and "stb" in x for x in cb)
              and any(x.startswith("0008ed6a") and "call" in x for x in cb)
              and not any("ldub" in x or "cmp" in x or "beq" in x or "bne" in x
                          for x in cb[:12]),
              {"cb": cb[:13]})

    rep.check("静态 S2：0x8ECCC 清槽 0x3F074/0x3F054 后置 set_flg(7,0x2000)"
              "（0x8ECFE）；0x8ED2A/0x8E954 为同族自注销写者",
              any(x.startswith("0008ece8") and "#0x3f074" in x for x in setter)
              and any(x.startswith("0008ecee") and "#0x3f054" in x for x in setter)
              and any(x.startswith("0008ecf6") and "#0x2000" in x for x in setter)
              and any(x.startswith("0008ecfe") and "int" in x for x in setter),
              {"setter": setter[-10:]})

    rep.check("静态 S3：serve_u1() 明标 \\x55\\x57 为 R159 诊断注入；"
              "C 侧 d300_a_uart_rx_cb 按 cnt>=thresh / fbyte_rx_fire 请求 vec 0x23（不看字节值）",
              "Round 159 诊断注入口" in bridge and 'c.sendall(b"\\x55\\x57")' in bridge
              and "d300_a_uart_rx_cb" in nikon
              and "int cnt = d300_a_uart_rx_count(u);" in nikon
              and "fr_request_irq(u->env, u->rx_vec, u->rx_lvl);" in nikon,
              {"bridge_diag_label": True, "c_count_gate": True})

    def _rx_fire(cnt, thresh):
        return cnt >= (thresh if thresh > 0 else 1)

    rep.check("纯函数 S4：RX 门限仅看字节数，不看字节值；(0,2)->F/(1,2)->F/"
              "(2,2)->T/(2,1)->T，诊断对 0x55 0x57 长 2 B 恰跨默认门限",
              [_rx_fire(c, t) for c, t in ((0, 2), (1, 2), (2, 2), (2, 1))]
              == [False, False, True, True]
              and len(b"\x55\x57") == 2,
              {"table": [[c, t, _rx_fire(c, t)] for c, t in
                         ((0, 2), (1, 2), (2, 2), (2, 1))],
               "stimulus": "55 57", "non_frame": True})

    cases = [("r195_a", RUNTIME, True, 0), ("r195_b", RUNTIME, True, 0),
             ("r195_late", 50.0, True, 1), ("r195_off", 5.0, False, 0)]
    with ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda c: _run(*c), cases))
    base = results[:2]
    late = results[2]
    off = results[3]

    rep.check("动态 D1：纯底座 60 s × 2 全 phase=spi，vec 0x23 ISR 仅启动期 7 次，"
              "安装后 0x8ED40/0x8ECFE 0 命中、flag7 0x2000 从未写",
              all(r["phase"] == "spi" and r["error"] is None for r in base)
              and all(sum(1 for e in r["regs"] if e["pc"] == PC_ISR23) == 7 for r in base)
              and all(not any(e["pc"] in (PC_CB, PC_SETTER) for e in r["regs"]) for r in base)
              and all(not any(e["new"] & 0x2000 for e in r["stw"]) for r in base),
              [{"label": r["label"], "isr23": sum(1 for e in r["regs"] if e["pc"] == PC_ISR23),
                "cb": sum(1 for e in r["regs"] if e["pc"] == PC_CB),
                "flag7": sum(1 for e in r["stw"] if e["new"] & 0x2000)}
               for r in base])

    rep.check("动态 D2：仅追加同一对诊断字节（R159 既有开关 a_uart1_late_pairs=1）即触发完整链 "
              "0x080D8A -> 0x8ED40 -> 0x8ECFE 并写 flag7 0x2000（非帧校验）",
              late["phase"] == "spi" and late["error"] is None
              and sum(1 for e in late["regs"] if e["pc"] == PC_ISR23) >= 8
              and any(e["pc"] == PC_CB for e in late["regs"])
              and any(e["pc"] == PC_SETTER for e in late["regs"])
              and any(e["new"] & 0x2000 for e in late["stw"]),
              {"label": late["label"], "isr23": sum(1 for e in late["regs"] if e["pc"] == PC_ISR23),
               "cb": [(hex(e["pc"]), e["steps"]) for e in late["regs"] if e["pc"] == PC_CB][:3],
               "setter": [(hex(e["pc"]), e["steps"]) for e in late["regs"] if e["pc"] == PC_SETTER][:3],
               "flag7_writes": [(e["steps"], hex(e["old"]), hex(e["new"]))
                                for e in late["stw"] if e["new"] & 0x2000][:3]})

    rep.check("动态 D3：默认关 5 s 对照 0x8ED40/0x8ECFE 0 命中且 flag7 0x2000 未写",
              off["phase"] == "spi" and off["error"] is None
              and not any(e["pc"] in (PC_CB, PC_SETTER) for e in off["regs"])
              and not any(e["new"] & 0x2000 for e in off["stw"]),
              {"label": off["label"], "reg_n": len(off["regs"]), "stw_n": len(off["stw"])})

    out = {"round": 195, "checks": rep.checks,
           "pass": sum(1 for c in rep.checks if c["ok"]),
           "total": len(rep.checks), "runs": results}
    ART.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("RESULT: %d PASS / %d FAIL -> %s" % (out["pass"], out["total"] - out["pass"], OUT), flush=True)
    return 0 if out["pass"] == out["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
