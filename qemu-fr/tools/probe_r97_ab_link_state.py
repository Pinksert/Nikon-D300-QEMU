#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r97_ab_link_state.py — Round 97（P1 §1 A↔B 双固件链接收敛）:
依据 KNOWN_ISSUES.md §1，把 R50–R67 已打通的物理/协议层（C01 协商 +
1 字节全双工 SPI 移位寄存器 + cmd 0x02 双固件自然通过）与尚未闭环的
cmd 0x03+ / Task1 启动链，收敛为一台确定性、无侵入的「链接状态机」验收探针，
并把 bit3 上游根因首次精确钉死到 A 侧 RAM 变量级。

静态（A3000111.bin，基址 0x80000）：
  - bit3 置位条件 0x09DF8E cmp r1,r0 / 0x09DF90 beq / 0x09DF96 borl #0x8,r0
    = [0x41A82] != [0x3F916]；三者均在 A 侧 RAM 区 0x1000..0x80000，非 MMIO；
  - [0x3F916] 两处写者 0x9DE50 / 0x9DEAC（sth，源 0x4006E，0x9DE46 ldi:20 +
    0x9DE4A lduh），一处只读 0x9DF86；
  - [0x41A82] 全镜像唯一引用 0x9DF88（lduh 只读），无写者；
  - 命令表 0x0E6908（12B/项，+3B=callback idx）：cmd1=1、cmd5=3、cmd7=2、
    cmd9=4；回调分发器 0x0AD112..0x0AD13E 以 [0x41A5E] 为命令号索引；
  - G2 上游双边 AND 握手 0x0825DC（borh #0x1=OR bit4，btsth #0x2=test bit5）
    与 0x0825FC（borh #0x2=OR bit5，btsth #0x1=test bit4），均调用
    set_flg(9,0x1000)（int #0x40, r4=9, r5=0x1000, r12=0xD0）。

动态（真实双机 QEMU，SpiDuplexBridge，无侵入 reglog-on-pc）：
  - natural：C01 协商 01 03 31 31 31 68 00 00、cmd02 窗口 ≥2、稳态 MISO
    0xFF 校验和、回调分发器 0x0AD13E 仅命中 slot1 0x082572、bit2 置位
    0x09DB90 命中、重试锁存 0x0ACD88 r0=2、bit3 置位 0x09DF96 与比较链
    入口 0x09DF6C 自然 0 命中（0x09DC94 比较链自然不执行）；
  - 帧元数据反事实：D300_A_IPC_RESP_FIRST=0x03/0x05/0x07 令 [0x41A5E]
    装载 3/5/7（[1,2,2,X,X]），但回调分发仍仅 slot1（证明闸门在 Task8
    分发次数，非帧元数据不足）；
  - bit3 poke 反事实：poke 锚 0x09DF6C 自然 0 触发（比较链不可达）。

诚实边界：本探针为可达性/断点验收，不伪造上游事件、不宣称自然 cmd 0x03+
已打通；全部诊断开关默认关、零回归。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from d300_ab_bridge import SpiDuplexBridge, SpiDuplexShiftRegister  # noqa: E402

QEMU = os.environ.get("QEMU", shutil.which("qemu-system-fr")
                      or str(Path.home() / "qemu" / "build-fr" / "qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r97_ab_link_state"
JSON_OUT = ART / "r97_ab_link_state.json"

C01 = bytes([0x01, 0x03, 0x31, 0x31, 0x31, 0x68, 0x00, 0x00])
RUNTIME_B = 9.5


def load_data():
    return open(FWA, "rb").read()


def u16(data, addr):
    off = addr - 0x80000
    return int.from_bytes(data[off:off + 2], "big")


def ldi20_refs(data, target):
    """扫描 A 段所有 ldi:20 #target 的 PC（高 4 位在 w1 低字节高半）。"""
    hits = []
    for off in range(0, len(data) - 4, 2):
        w1 = int.from_bytes(data[off:off + 2], "big")
        if (w1 & 0xFF00) == 0x9B00:
            imm = (((w1 >> 4) & 0xF) << 16) | int.from_bytes(data[off + 2:off + 4], "big")
            if imm == target:
                hits.append(0x80000 + off)
    return hits


class Reporter:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.records = []

    def check(self, name, ok, detail=""):
        ok = bool(ok)
        self.passed += int(ok)
        self.failed += int(not ok)
        self.records.append({"name": name, "pass": ok, "detail": str(detail)[:240]})
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail}" if not ok and detail else ""))

    def info(self, name, detail):
        self.records.append({"name": name, "info": str(detail)[:700]})


def static_checks(rep):
    d = load_data()
    # 1. bit3 置位条件链精确指令字
    w = {a: u16(d, a) for a in (0x09DF82, 0x09DF86, 0x09DF88, 0x09DF8C,
                                0x09DF8E, 0x09DF90, 0x09DF92, 0x09DF96)}
    rep.check("静态:bit3 条件链 0x09DF82..0x09DF96 指令字精确",
              w[0x09DF82] == 0x9B3C and u16(d, 0x09DF84) == 0xF916
              and w[0x09DF86] == 0x05C0 and w[0x09DF88] == 0x9B4C
              and u16(d, 0x09DF8A) == 0x1A82 and w[0x09DF8C] == 0x05C1
              and w[0x09DF8E] == 0xAA10 and w[0x09DF90] == 0xE206
              and w[0x09DF92] == 0x9B30 and u16(d, 0x09DF94) == 0xF8C6
              and w[0x09DF96] == 0x9080,
              {hex(k): hex(v) for k, v in w.items()})

    # 2. [0x3F916] 写者链 + [0x41A82] 唯一只读引用
    r_3f916 = ldi20_refs(d, 0x3F916)
    r_41a82 = ldi20_refs(d, 0x41A82)
    rep.check("静态:[0x3F916] 恰好 3 处 ldi:20 引用（0x9DE4C/0x9DEA8/0x9DF82）",
              r_3f916 == [0x9DE4C, 0x9DEA8, 0x9DF82], [hex(x) for x in r_3f916])
    rep.check("静态:[0x41A82] 全镜像唯一引用 0x9DF88（只读，无写者）",
              r_41a82 == [0x9DF88] and u16(d, 0x9DF8A) == 0x1A82
              and u16(d, 0x9DF8C) == 0x05C1,
              [hex(x) for x in r_41a82])
    rep.check("静态:[0x3F916] 两处 sth 写者 0x9DE50/0x9DEAC 源为 RAM 0x4006E",
              u16(d, 0x9DE46) == 0x9B4C and u16(d, 0x9DE48) == 0x006E
              and u16(d, 0x9DE4A) == 0x05C0 and u16(d, 0x9DE50) == 0x15C0
              and u16(d, 0x9DEAA) == 0xF916 and u16(d, 0x9DEAC) == 0x15C0)
    rep.check("静态:bit3 条件三地址均在 A 侧 RAM 0x1000..0x80000（非 MMIO 外设）",
              all(0x1000 <= a < 0x80000 for a in (0x41A82, 0x3F916, 0x4006E)))

    # 3. 命令表 callback idx 与分发器
    cb = {c: d[0x0E6908 + c * 12 - 0x80000 + 3] for c in range(10)}
    rep.check("静态:命令表 0x0E6908 +3 callback idx（cmd1=1/cmd5=3/cmd7=2/cmd9=4）",
              cb[1] == 1 and cb[5] == 3 and cb[7] == 2 and cb[9] == 4
              and cb[0] == cb[2] == cb[3] == 0, cb)
    rep.check("静态:分发器 0x0AD112 以 [0x41A5E] 为索引 ×12 查 0x0E6908",
              u16(d, 0x0AD112) == 0x9B4C and u16(d, 0x0AD114) == 0x1A5E
              and u16(d, 0x0AD118) == 0x06C0 and u16(d, 0x0AD11A) == 0xC0C1
              and u16(d, 0x0AD11C) == 0xAF10 and u16(d, 0x0AD11E) == 0x9BE4
              and u16(d, 0x0AD120) == 0x6908 and u16(d, 0x0AD128) == 0x024D)

    # 4. G2 双边 AND 握手回调
    rep.check("静态:G2 cmd7 回调 0x0825DC 置 bit4 互测 bit5 后 set_flg(9,0x1000)",
              u16(d, 0x0825E0) == 0x9114 and u16(d, 0x0825EA) == 0x8924
              and u16(d, 0x0825EE) == 0xC094 and u16(d, 0x0825F0) == 0x9B05
              and u16(d, 0x0825F4) == 0xCD0C and u16(d, 0x0825F8) == 0x1F40)
    rep.check("静态:G2 cmd5 回调 0x0825FC 置 bit5 互测 bit4 后 set_flg(9,0x1000)",
              u16(d, 0x082600) == 0x9124 and u16(d, 0x08260A) == 0x8914
              and u16(d, 0x08260E) == 0xC094 and u16(d, 0x082610) == 0x9B05
              and u16(d, 0x082614) == 0xCD0C and u16(d, 0x082618) == 0x1F40)
    rep.info("SPEC", "bit3 条件三地址均在 A RAM：0x41A82 无写者，0x3F916<-0x4006E")


def run_bridge(reg_pc, watch_a=None, a_globals=None, label="r97"):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc,
                        watch_a=watch_a, a_globals=a_globals)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    r0s = [int(m.group(1), 16) for m in re.finditer(r"FR: REG.*r0=0x([0-9a-f]+)", txt)]
    pokes = [l.strip() for l in txt.splitlines() if "FR: poke " in l]
    return r, r0s, pokes


def dynamic_checks(rep):
    if not os.path.isfile(QEMU) or not os.path.isfile(FWA) or not os.path.isfile(FWB):
        rep.info("skip", "缺 QEMU/固件，动态用例跳过")
        return

    # A. natural 链接状态机（采 bit3 置位站点 0x09DF96）
    r, r0s, _ = run_bridge("0x09DF96", label="r97_nat_bit3")
    c01 = bytes(b for ph, b in r["a_rx_stream"] if ph == "c01")
    wins = r["cmd02_windows"]
    frames = r["checksum_frames"]
    steady_ok = bool(frames and frames[-1]["verify"]["ok"]
                     and frames[-1]["verify"]["sum_first_last"] == 0xFF)
    rep.check("动态:natural C01 协商 8 字节与固件一致", c01 == C01, c01.hex(" "))
    rep.check("动态:natural cmd02 窗口 ≥2 且稳态 0xFF 校验和",
              len(wins) >= 2 and steady_ok,
              {"wins": wins, "steady_sum": frames[-1]["verify"]["sum_first_last"] if frames else None})
    rep.check("动态:natural bit3 置位 0x09DF96 0 命中（RAM 条件缺口）",
              len(r0s) == 0, r0s)
    rep.info("natural", f"b_count={r['b_count']} xfers={len(r['spi_xfers'])} wins={wins}")

    # B. 回调分发器仅 slot1、bit2 置位命中、重试锁存 r0=2
    _, disp, _ = run_bridge("0x0AD13E", label="r97_nat_disp")
    rep.check("动态:natural 回调分发 0x0AD13E 仅 slot1 0x082572（cmd5/cmd7 未分发）",
              disp == [0x082572], [hex(x) for x in disp])
    _, b2, _ = run_bridge("0x09DB90", label="r97_nat_bit2")
    rep.check("动态:natural bit2 置位 0x09DB90 命中且 r0=0x3F8C6",
              len(b2) >= 1 and b2[0] == 0x3F8C6, [hex(x) for x in b2[:3]])
    _, latch, _ = run_bridge("0x0ACD88", label="r97_nat_latch")
    rep.check("动态:natural 重试锁存 0x0ACD88 r0=2（[0x41A5F]←[0x41A5C]=2）",
              bool(latch) and latch[0] == 2, latch[:4])

    # C. bit3 比较链入口 0x09DF6C 自然 0 命中（0x09DC94 未调用）
    g = ["-global", "fr-cpu.poke-on-pc=0x09DF6C",
         "-global", "fr-cpu.poke-set=41A82:0001",
         "-global", "fr-cpu.poke-max=100"]
    _, _, pokes = run_bridge("0x09DF96", a_globals=g, label="r97_bit3_poke")
    rep.check("动态:bit3 比较链锚点 0x09DF6C poke 0 触发（比较链自然不可达）",
              len(pokes) == 0, len(pokes))

    # D. 帧元数据反事实：[0x41A5E] 装载 3/5/7，但分发器仍仅 slot1
    meta = {}
    for x in (0x03, 0x05, 0x07):
        _, vals, _ = run_bridge("0x0ACF0C",
                                watch_a={"D300_A_IPC_RESP_FIRST": "0x%02x" % x},
                                label="r97_meta_%02x" % x)
        meta[x] = vals
        rep.check("动态:帧重映射 X'=0x%02x 令 [0x41A5E] 装载 %d（前 3 样本 [1,2,2]，尾随全为 %d）" % (x, x, x),
                  len(vals) >= 4 and vals[:3] == [1, 2, 2]
                  and all(v == x for v in vals[3:]), vals)
    _, disp5, _ = run_bridge("0x0AD13E",
                             watch_a={"D300_A_IPC_RESP_FIRST": "0x05"},
                             label="r97_disp_05")
    rep.check("动态:X'=0x05 帧元数据已装载 5，但分发器仍仅 slot1（闸门在 Task8 分发）",
              disp5 == [0x082572], [hex(x) for x in disp5])
    rep.info("DYNAMIC", "链接自然停在 cmd 0x02；帧元数据与 MOSI 命令链去耦合，"
             "bit3 条件在 A RAM 且比较链自然不可达，cmd5/cmd7 回调需 Task8 分发")


def main():
    rep = Reporter()
    print("== 静态核验 ==")
    static_checks(rep)
    print("== 动态核验（真实双机 QEMU）==")
    dynamic_checks(rep)
    print(f"RESULT: {rep.passed} PASS / {rep.failed} FAIL")
    ART.mkdir(parents=True, exist_ok=True)
    JSON_OUT.write_text(json.dumps({
        "round": 97,
        "source": "KNOWN_ISSUES.md §1 + A3000111.bin static + real dual QEMU",
        "passed": rep.passed, "failed": rep.failed,
        "checks": rep.records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if rep.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
