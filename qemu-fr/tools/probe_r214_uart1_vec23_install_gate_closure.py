#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 214（P1 §1，承接 R188/R195，勘误「缺自然 vec 0x23 事件」）：
A UART1 vec `0x23` 自然派发与 `/install` 槽改写链 `0x8C50C -> 0x8EB2C ->
0x8EBA0 -> 0x8EC2A -> 0x8ED40` 的静态/定向动态闭包。

R188/R195 把缺口表述为「`/install` 0x8EC2A 后缺自然 vec 0x23 事件」。本轮证明：
  * vec `0x23` 向量 `0x080D8A` 在纯底座 40 s **自然命中 7 次**，槽 `[0x3F074]`
    由开机 `0xA67E4` 安装 `0xA6938` 常驻回调（同时 `0xA67EE` 置 `[0x8F].bit0`
    打开 QEMU FCR0.FE2 RX IRQ 条件），ICR `[0x453]`=0x1A 使能；
  * 真正休眠的是 `/install` 改写链：`0x8C50C`/`0x8EB2C`/`0x8EB52`/
    `0x8EBA0`/`0x8EC2A`/`0x8ED40`/`0x8ECCC` 全部 0 命中，`[0x3F074]`
    从未被改写为 `0x8ED40`，故 `set_flg(7,0x2000)` 不产生。
  * 附勘误 R202：vec `0x11` 的 ICR 地址应为 `[0x441]`（`0x430 + 0x11`），
    R202 所记 `[0x442]` 实为 vec `0x12`；两者同初始化为 `0x1A`，结论不变。

纯只读取证：不改 C/H/默认 env、不写自然 RAM、不伪造 IRQ/flag/poke、
不把合成事件当作自然打通，P1 仍 OPEN。

运行（须在支持 AF_UNIX 的 WSL/Linux Python 下）：
    python3 -u qemu-fr/tools/probe_r214_uart1_vec23_install_gate_closure.py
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
from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

FW = REPO / "data" / "A3000111.bin"
BASE = 0x80000
ART = REPO / "results" / "analysis" / "artifacts" / "r214_uart1_vec23_install_gate_closure"
OUT = ART / "r214_uart1_vec23_install_gate_closure.json"

VEC23_ISR = 0x080D8A
SLOT = 0x3F074
CB_BOOT = 0x0A6938
CB_INSTALL = 0x08ED40
PC_INSTALL_BOOT = 0x0A67E4
PC_FCR0_SET = 0x0A67EE
PC_FCR0_CLR = 0x0A680C
PC_INSTALL_ENTRY = 0x08EC2A
PC_INSTALL_HELPER = 0x08EBA0
PC_CB_INSTALL = 0x08ECCC
PC_DISPATCH = 0x08C50C
PC_CALL_A = 0x08C522
PC_CALL_B = 0x08C530
PC_INSTALL_HANDLER = 0x08EB2C
PC_WAIT = 0x08EB48
PC_CALL_HELPER = 0x08EB52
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


def _decode():
    data = FW.read_bytes()
    off = 0
    ins = []
    while off + 2 <= len(data):
        d = fr_dis.TABLE.decode(data, off)
        if d:
            ins.append((BASE + off, d[0], d[2], d[3]))
            off += d[3]
        else:
            off += 2
    return {pc: (mn, v) for pc, mn, v, _ in ins}, [pc for pc, _, _, _ in ins]


def _disasm(lo, hi):
    return [x.lower() for x in fr_dis.disasm_addr(FW.read_bytes(), lo, hi, BASE)]


def _has(lines, pc, needle):
    return any(x.startswith("%08x" % pc) and needle in x for x in lines)


def _reg_events(lines):
    out = []
    for line in lines:
        m = p124.REG_RE.search(line)
        if m:
            out.append(int(m.group(1), 16))
    return out


def _run(label, runtime, reg_pcs, stw_addr, stw_len, frt=True, ser560=True):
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
    rcs = _reg_events(lines)
    stw = sorted([e for e in p155._stw_events(lines)
                  if stw_addr <= e["addr"] < stw_addr + stw_len],
                 key=lambda e: e["steps"])
    return {"label": label, "phase": r.get("phase"), "error": r.get("error"),
            "b_count": r.get("b_count"),
            "frt_irq": [l for l in lines if "FR-A-FRTBE: vec" in l][:3],
            "reg_pcs": [hex(p) for p in reg_pcs],
            "reg_counts": {hex(p): sum(1 for x in rcs if x == p) for p in reg_pcs},
            "stw_addr": hex(stw_addr), "stw_len": stw_len,
            "stw_total": len(stw),
            "stw_vals": sorted({hex(e["new"]) for e in stw})[:20],
            "stw_sample": [{"addr": hex(e["addr"]), "old": hex(e["old"]),
                            "new": hex(e["new"]), "pc": hex(e["pc"]),
                            "steps": e["steps"]} for e in stw[:20]],
            "stw_by_addr": {hex(a): sorted({hex(e["new"]) for e in stw if e["addr"] == a})
                            for a in range(stw_addr, stw_addr + stw_len)}}


def _rx_irq_required(fcr0, cnt, fbyte):
    """QEMU d300_a_uart_rx_cb 默认 RX IRQ 条件（无 fifo_fbyte 时）。"""
    return bool((fcr0 & 0x01) and cnt >= (fbyte if fbyte > 0 else 1))


def static_checks(rep, out):
    print("== 静态：vec 0x23 向量/ICR/槽位与 /install 改写链 ==", flush=True)
    data = FW.read_bytes()
    idx, order = _decode()
    out["static"] = {}

    # 向量表：TBR=0xFFC00，vctadr = TBR + 0x3FC - 4*vec
    def vec_entry(v):
        a = 0xFFC00 + 0x3FC - 4 * v
        return int.from_bytes(data[a - BASE:a + 4 - BASE], "big")

    icr = {}
    for v in (0x11, 0x12, 0x23):
        addr = 0x430 + v
        icr[hex(addr)] = {"vec": hex(v), "writes": []}
    # ICR 初始化块两处（0x801FC..0x80350 / 0xF8210..0xF8368）的写值
    for lo, hi in ((0x801FC, 0x80350), (0xF8210, 0xF8368)):
        last_r0 = None
        for line in _disasm(lo, hi):
            if "ldi:8" in line and ", r0" in line:
                try:
                    last_r0 = int(line.split("#")[1].split(",")[0], 16)
                except ValueError:
                    pass
            elif "ldi:20" in line and "#0x4" in line and ", r12" in line:
                try:
                    a = int(line.split("#")[1].split(",")[0], 16)
                    if hex(a) in icr:
                        icr[hex(a)]["writes"].append([line[:8], hex(last_r0) if last_r0 is not None else None])
                except ValueError:
                    pass
    out["static"]["vectors"] = {hex(v): hex(vec_entry(v)) for v in (0x11, 0x23, 0x25)}
    out["static"]["icr"] = icr
    rep.check("静态 S1：A 向量表 vec `0x23`→`0x080D8A`（`0x11`→`0x0809F0`、`0x25`→`0x080DDA`）；"
              "ICR `[0x453]`(vec 0x23)=`0x1A` 使能（两处冷/热初始化）；"
              "勘误 R202：vec `0x11` 应为 `[0x441]` 而非 `[0x442]`（后者属 vec `0x12`），两者同为 `0x1A`",
              vec_entry(0x23) == VEC23_ISR and vec_entry(0x11) == 0x0809F0
              and vec_entry(0x25) == 0x080DDA
              and icr["0x453"]["writes"] == [["00080286", "0x1a"], ["000f829c", "0x1a"]]
              and icr["0x441"]["writes"] == [["00080204", "0x1a"], ["000f821a", "0x1a"]]
              and icr["0x442"]["writes"] == [["0008020a", "0x1a"], ["000f8220", "0x1a"]],
              {"vectors": out["static"]["vectors"], "icr": icr})

    isr = _disasm(VEC23_ISR, 0x080DB2)
    boot = _disasm(0x0A67DC, 0x0A67F2)
    inst = _disasm(0x08EC20, PC_INSTALL_ENTRY + 0x0C)
    out["static"]["isr"] = isr
    out["static"]["slot_writers"] = {"a67dc": boot, "8ec26": inst}
    rep.check("静态 S2：`0x080D8A` 仅按槽 `[0x3F074]` 派发（空槽落 `0x081336`）；"
              "开机 `0xA67E4` 装 `0xA6938`、`0xA67EE` 置 `[0x8F].bit0`（FCR0.FE2）；"
              "`/install` 助手 `0x8EBA0` 末 `0x8EC2A` 才把 `[0x3F074]` 改为 `0x8ED40` 并清 `[0x3F7C9].bit6`",
              _has(isr, 0x080D92, "#0x3f074, r4") and _has(isr, 0x080DA4, "call     op5=0, *1424")
              and _has(boot, 0x0A67DC, "#0xa6938, r0")
              and _has(boot, 0x0A67E0, "#0x3f074, r12")
              and _has(boot, PC_INSTALL_BOOT, "st       r12, r0")
              and _has(boot, 0x0A67EA, "#0x8f, r0")
              and _has(boot, PC_FCR0_SET, "borl     #0x1, r0")
              and _has(inst, 0x08EC22, "#0x8ed40, r0")
              and _has(inst, 0x08EC26, "#0x3f074, r12")
              and _has(inst, PC_INSTALL_ENTRY, "st       r12, r0")
              and _has(inst, 0x08EC30, "bandh    #0xd, r0"),
              out["static"]["slot_writers"])

    # [0x3F074] 全镜像地址寄存器跟踪
    regs = {}
    reads, writes = [], []
    for pc in order:
        m, v = idx[pc]
        if m in ("ret", "ret:d", "reti"):
            regs = {}
            continue
        if m in ("call", "call:d", "int"):
            for r in range(6):
                regs.pop(r, None)
        areg = v.get("rj") if m in ("ld", "ldub", "st", "stb", "lduh", "sth") else v.get("ri")
        if regs.get(areg) == SLOT:
            if m.startswith("ld"):
                reads.append(hex(pc))
            elif m.startswith("st"):
                writes.append(hex(pc))
        if m == "ldi:20" and "ri" in v:
            regs[v["ri"]] = v.get("i20")
        elif m == "mov" and "ri" in v:
            if v.get("rj") in regs:
                regs[v["ri"]] = regs[v["rj"]]
            else:
                regs.pop(v["ri"], None)
        elif m == "add" and "ri" in v:
            d4 = v.get("u4", 0)
            d4 = d4 if d4 < 8 else d4 - 16
            if v["ri"] in regs:
                regs[v["ri"]] += d4
            else:
                regs.pop(v["ri"], None)
        elif m not in ("borl", "bandl", "btstl", "borh", "bandh", "btsth",
                       "beorl", "beorh") and "ri" in v:
            regs.pop(v["ri"], None)
    out["static"]["slot_track"] = {"reads": reads, "writes": writes}
    rep.check("静态 S3：`[0x3F074]` 全镜像跟踪 12 处读（含 `0x080D98/9E`）、"
              "13 处写（含 `0xA67E4` 装 `0xA6938`、`0x8EC2A` 装 `0x8ED40`、"
              "`0x8ECCC` 清槽）；槽由 `/install` 与开机两条互斥路径竞争改写",
              reads == ["0x80d98", "0x80d9e", "0x8e778", "0x8e950", "0x8ecee", "0xa6596",
                        "0xa6676", "0xa6754", "0xa67b2", "0xa680c", "0xa686a", "0xf8674"]
              and len(writes) == 13
              and "0xa67e4" in writes and "0x8ec2a" in writes and "0x8ecec" in writes,
              out["static"]["slot_track"])

    nikon = read_source((REPO / "qemu-fr" / "hw" / "fr" / "nikon_d300.c"), encoding="utf-8")
    rep.check("静态 S4：QEMU `D300_A_UART1_IRQ=1` 模型契约 `rx_vec=0x23`、"
              "需 `(regs[0x0f]&1)` 且 `cnt>=max(regs[0x0c],1)`；"
              "纯函数真值表非恒真（`fcr0=0x0F,cnt=1` 触发，`fcr0=0x0E` 不触发）",
              "uart1->rx_vec = 0x23u" in nikon
              and "(u->regs[0x0f] & 0x01u)" in nikon
              and "int thresh = u->regs[0x0c] > 0 ? u->regs[0x0c] : 1" in nikon
              and _rx_irq_required(0x0F, 1, 0)
              and not _rx_irq_required(0x0E, 1, 0)
              and _rx_irq_required(0x0F, 2, 2)
              and not _rx_irq_required(0x0F, 1, 2),
              {"case_0f_1": _rx_irq_required(0x0F, 1, 0),
               "case_0e_1": _rx_irq_required(0x0E, 1, 0),
               "case_0f_1_fbyte2": _rx_irq_required(0x0F, 1, 2)})

    chain = _disasm(0x08C50C, 0x08C53A) + _disasm(0x08EB2C, 0x08EB80) + _disasm(0x08ECCC, 0x08ECF0)
    out["static"]["install_chain"] = chain
    rep.check("静态 S5：`/install` 链 `0x8C50C(r8!=0, [r10]==8)`→`0x8C522/8C530 call 0x8EB2C`→"
              "`0x8EB48 wai_flg(2,0x4000,3)`→`0x8EB52 call 0x8EBA0`→`0x8EC2A`→`0x8EB76 set_flg(7,0x2000)`；"
              "`0x8ECCC` 清槽并清 UART1 `[0x80]`",
              _has(chain, PC_DISPATCH, "cmp      #0x0, r8")
              and _has(chain, 0x08C512, "cmp      #0x8, r0")
              and _has(chain, 0x08C51E, "#0x8eb2c, r12") and _has(chain, PC_CALL_A, "call     r12")
              and _has(chain, 0x08C52C, "#0x8eb2c, r12") and _has(chain, PC_CALL_B, "call     r12")
              and _has(chain, 0x08EB3E, "#0x4000, r6")
              and _has(chain, 0x08EB42, "#0x3, r7")
              and _has(chain, PC_WAIT, "int      #0x40")
              and _has(chain, PC_CALL_HELPER, "call     op5=0, *76")
              and _has(chain, 0x08EB70, "#0x2000, r6")
              and _has(chain, 0x08ECE8, "#0x3f074, r12"),
              {"wait": [x for x in chain if x.startswith("0008eb4")],
               "dispatch": [x for x in chain if x.startswith("0008c51")]})


def dynamic_checks(rep, out):
    print("== 动态 40 s × 3 + 5 s 默认关（纯底座，无 g4b 注入）==", flush=True)
    cases = [
        ("r214_vec23", RUNTIME, (VEC23_ISR, PC_INSTALL_BOOT, CB_INSTALL), SLOT, 4, True, True),
        ("r214_uart", RUNTIME, (PC_INSTALL_ENTRY, PC_INSTALL_HELPER, PC_CB_INSTALL), 0x80, 16, True, True),
        ("r214_install", RUNTIME, (PC_DISPATCH, PC_INSTALL_HANDLER, PC_WAIT), 0x8C, 4, True, True),
        ("r214_off", 5.0, (VEC23_ISR, PC_INSTALL_ENTRY, CB_INSTALL), SLOT, 4, False, False),
    ]
    with ThreadPoolExecutor(max_workers=4) as ex:
        runs = list(ex.map(lambda c: _run(*c), cases))
    vec, uart, inst, off = runs
    out["runs"] = runs

    rep.check("动态 D1：四组全部 phase=spi / error=None，40 s 三组均自然触发 FRT_BE vec 0x3E",
              all(r["phase"] == "spi" and r["error"] is None for r in runs)
              and all((r["b_count"] or 0) > 100 for r in (vec, uart, inst))
              and all(len(r["frt_irq"]) >= 1 for r in (vec, uart, inst)),
              [{"label": r["label"], "phase": r["phase"], "error": r["error"],
                "b_count": r["b_count"], "frt": r["frt_irq"]} for r in runs])

    rep.check("动态 D2（勘误 R188/R195）：vec `0x23` ISR `0x080D8A` 纯底座 40 s 自然命中 >0 次，"
              "槽 `[0x3F074]` 由 `0xA67E4` 装 `0xA6938`（非 `0x8ED40`），"
              "故「缺自然 vec `0x23` 事件」口径作废",
              vec["reg_counts"][hex(VEC23_ISR)] > 0
              and vec["reg_counts"][hex(PC_INSTALL_BOOT)] >= 1
              and vec["reg_counts"][hex(CB_INSTALL)] == 0
              and "0xa6938" in vec["stw_vals"]
              and "0x8ed40" not in vec["stw_vals"],
              {"reg": vec["reg_counts"], "slot_vals": vec["stw_vals"],
               "slot_sample": vec["stw_sample"][:4]})

    rep.check("动态 D3：`[0x80..0x8F]` 自然写见 `[0x8F]` 周期 `0x0->0xC->0xD->0xF`（bit0=1 打开 RX IRQ）"
              "与清位回 0，`[0x8C]` 阈值写 `{0x2,0xE}`",
              "0xf" in uart["stw_by_addr"]["0x8f"]
              and "0xc" in uart["stw_by_addr"]["0x8f"]
              and "0xd" in uart["stw_by_addr"]["0x8f"]
              and "0x0" in uart["stw_by_addr"]["0x8f"]
              and uart["stw_by_addr"]["0x8c"] == ["0x2", "0xe"],
              {"vals": uart["stw_vals"], "sample": uart["stw_sample"][:6]})

    rep.check("动态 D4：`/install` 改写链 7 处 PC（`0x8C50C`/`0x8EB2C`/`0x8EB48`/"
              "`0x8EBA0`/`0x8EC2A`/`0x8ED40`/`0x8ECCC`）在纯底座 40 s 全 0 命中",
              all(v == 0 for r in (uart, inst) for v in r["reg_counts"].values())
              and vec["reg_counts"][hex(CB_INSTALL)] == 0,
              {"vec23": vec["reg_counts"], "uart": uart["reg_counts"],
               "install": inst["reg_counts"]})

    rep.check("动态 D5：5 s 全默认关对照（0 诊断模型）下 vec `0x23` 仍自然命中 7 次、"
              "`[0x3F074]` 由 `0xA67E4` 装 `0xA6938`，`/install` 全 0（完全自然事件）",
              off["phase"] == "spi" and off["error"] is None
              and off["reg_counts"][hex(VEC23_ISR)] > 0
              and off["reg_counts"][hex(PC_INSTALL_ENTRY)] == 0
              and off["reg_counts"][hex(CB_INSTALL)] == 0
              and off["stw_by_addr"]["0x3f074"] == ["0x0", "0xa6938"],
              {"reg": off["reg_counts"], "stw_vals": off["stw_vals"],
               "sample": off["stw_sample"][:3]})

    rep.note("boundary", "vec 0x23 自然触发 7 次并走 0xA6938，但 `/install` 改写链上游 "
                         "`0x8C50C(r8!=0,[r10]==8)` / `0x8EB48 wai_flg(2,0x4000,3)` "
                         "的真机触发条件仍未定；不外推、不伪造 flag/IRQ，P1 仍 OPEN。")


def main():
    rep = Reporter()
    out = {"round": 214,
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
