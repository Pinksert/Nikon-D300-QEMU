#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r62_c_frame_remap.py — Round 62:
把 R60/R61 的时机分离应答帧首末字节重映射落实到 nikon_d300.c 的 A UART3 RX
设备模型（默认关 D300_A_IPC_RESP_FIRST），并闭环 [0x41A5C]=3 的上游触发站点。

三条遗留链的本轮推进：
  1) 帧重映射落实到 nikon_d300.c：d300_a_uart_ipc_remap() 对 c01 协商 8 字节
     `01 03 31 31 31 68 00 00` 零延迟原样透传，握手完成后逐字节等价 R60 桥接：
     0x01->X'、0xFE->~X'，应答帧 `01 00×9 FE` -> `X' 00×9 (~X')`，维持
     frame[9]==0、X'+Y'==0xFF 统一约定；默认 ipc_resp_x=0 逐字节零改动。
  2) [0x41A5C]=3 上游触发站点定位：位图 0x3F8C6 bit3 置位站点 0x09DF96
     `borl #8,@r0`（条件 [0x41A82] != [0x3F916]，u4=8），对照 bit2 置位
     0x09DB90 `borl #4,@r0`；重试锁存 [0x41A5F] 站点 0x0ACD88/0x0ACDE0。
     真实 QEMU natural 动态：bit3 置位 0 命中，bit2 置位与锁存各命中，
     [0x41A5F] 锁存 r0=2 —— 解释 [0x41A5C] 恒为 2 的自然上游缺口。
  3) A Task8 / B tid8 自然外设事件源：三条链共同收敛到 A 侧镜像区
     0x41A70..0x41A82 与门控位 0x41A56 bit7、B 侧 gate5AB0 bit0 无自然硬件
     写者；C 侧帧重映射开关为推进元数据链提供默认关设备模型落点，不伪造自然事件。

退出码：0 全部 PASS；1 有 FAIL。无 QEMU 时动态用例记 INFO SKIP，仅跑静态。
"""
import json
import os
import re
import struct
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
for p in (HERE,):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import SpiDuplexBridge, verify_ipc_response_frame  # noqa: E402
from fr_src_view import read_source  # Round 265 split-module source view

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
CSRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r62_c_frame_remap"
JSON_OUT = ART / "r62_c_frame_remap.json"

A_BASE = 0x80000
RUNTIME_B = 11.0
C01_NEGOTIATION = ["01", "03", "31", "31", "31", "68", "00", "00"]
CMD02_MOSI = ["02", "06", "01", "11", "00", "00", "00", "00", "E5", "00", "00"]

# 上游触发站点关键指令字（A3000111.bin，基址 0x80000）
WORDS = {
    0x09DB90: 0x9040,      # borl #4,@r0  位图 0x3F8C6 bit2 置位（R31 已证 natural 命中）
    0x09DF96: 0x9080,      # borl #8,@r0  位图 0x3F8C6 bit3 置位（本轮定位，natural 0 命中）
    0x0ACD88: 0x16C0,      # stb [0x41A5F] <- [0x41A5C]（重试锁存）
    0x0ACDE0: 0x1630,      # stb [0x41A5C] <- [0x41A5F]（重放锁存，bra:d 延迟槽）
    0x0ACE1C: 0x1634,      # stb [0x41A5C] <- r4（位图扫描结果）
    0x0ACE44: 0x16C0,      # stb [0x4184E] <- r0（MOSI 首字节唯一写者）
    0x0ACF0C: 0x0690,      # ldub [0x41A5E],r0（帧元数据命令号）
}


class Reporter:
    def __init__(self):
        self.checks = []
        self.infos = []
        self.static = {}
        self.dynamic = {}

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    def info(self, topic, msg):
        self.infos.append((topic, str(msg)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def u16(d, addr):
    return struct.unpack_from(">H", d, addr - A_BASE)[0]


def u32(d, addr):
    return struct.unpack_from(">I", d, addr - A_BASE)[0]


def insn_val(d, a):
    return u32(d, a) if (u16(d, a) & 0xFF00) == 0x9B00 else u16(d, a)


def static_checks():
    d = open(FWA, "rb").read()
    c = read_source(CSRC, encoding="utf-8")

    # 1. 关键指令字逐条核验
    bad = [(hex(a), hex(insn_val(d, a)), hex(w)) for a, w in WORDS.items() if insn_val(d, a) != w]
    rep.check("静态:上游触发与命令链 7 条关键指令字一致", not bad, bad)
    rep.static["words"] = {hex(a): hex(w) for a, w in WORDS.items()}

    # 2. C 侧设备模型落地锚点
    anchors = [
        "D300_A_IPC_RESP_FIRST",
        "d300_a_uart_ipc_remap",
        "static const uint8_t c01[8] = {0x01, 0x03, 0x31, 0x31, 0x31, 0x68, 0x00, 0x00};",
        "out[0] = u->ipc_resp_x;",
        "out[0] = (uint8_t)(~u->ipc_resp_x & 0xFFu);",
        "if (u->ipc_resp_x == 0)",
        "if (u->ipc_c01_pos < 8)",
        "u->ipc_c01_pos = 0;",
    ]
    missing = [s for s in anchors if s not in c]
    rep.check("静态:nikon_d300.c 落地 8 处锚点齐全（默认关+c01门控+成对重映射+复位）",
              not missing, missing)
    rep.static["c_anchors"] = len(anchors) - len(missing)

    # 3. 统一校验约定：X'=0x03 -> 03 00×9 FC
    frame03 = bytes([0x03] + [0] * 9 + [0xFC])
    rep.check("静态:帧契约 03 00×9 FC 满足 frame[9]==0 且 X'+Y'==0xFF",
              verify_ipc_response_frame(frame03)
              and frame03[9] == 0 and frame03[0] + frame03[10] == 0xFF,
              frame03.hex().upper())

    # 4. borl u4 掩码解码（insns16.decode: 1 00 1 0000 u4:4 ri:4）
    b2 = (WORDS[0x09DB90] >> 4) & 0xF
    b3 = (WORDS[0x09DF96] >> 4) & 0xF
    rep.check("静态:0x09DB90 borl u4=4（bit2）、0x09DF96 borl u4=8（bit3）",
              b2 == 4 and b3 == 8, {"bit2_u4": b2, "bit3_u4": b3})
    rep.static["borl_masks"] = {"0x09DB90": b2, "0x09DF96": b3}

    # 5. 上游位图置位条件锚点（0x41A82 vs 0x3F916）
    has_cmp = (u16(d, 0x09DF8E) == 0xAA10)  # cmp r1,r0
    rep.check("静态:bit3 置位前 0x09DF8E cmp 比较镜像 [0x41A82] vs [0x3F916]",
              has_cmp, hex(u16(d, 0x09DF8E)))
    rep.static["bit3_cmp"] = hex(u16(d, 0x09DF8E))


def run_probe(reg_pc, watch_a=None, label="p"):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B, reg_pc=reg_pc, watch_a=watch_a)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    r0s = [int(m.group(1), 16) for m in re.finditer(r"FR: REG.*r0=0x([0-9a-f]+)", txt)]
    st = r["a_rx_stream"]
    c01 = ["%02X" % v for p, v in st if p == "c01"]
    mos = ["%02X" % x["mosi"] for x in r["spi_xfers"][:22]]
    return {"win": r["cmd02_windows"], "b_count": r["b_count"], "r0s": r0s,
            "c01": c01, "mosi": mos, "checksum_frames": r["checksum_frames"],
            "a_log": r["a_log"]}


def dynamic_checks():
    if not os.path.exists(QEMU):
        rep.info("skip", f"未找到 QEMU {QEMU}，动态用例跳过")
        return

    # A. natural vs C 侧 D300_A_IPC_RESP_FIRST=0x03，采 [0x41A5E] 与 [0x41A5C]
    nat = cf = None
    for t in range(3):
        cand = run_probe("0x0ACF0C", None, f"r62_nat_e_t{t}")
        if cand["win"] and cand["r0s"]:
            nat = cand
            break
    for t in range(3):
        cand = run_probe("0x0ACF0C", {"D300_A_IPC_RESP_FIRST": "0x03"}, f"r62_cre_e_t{t}")
        if cand["win"] and cand["r0s"]:
            cf = cand
            break
    rep.check("动态:C 侧 dispatch 采到 natural 与 X'=0x03 两组 cmd02 窗口",
              nat is not None and cf is not None,
              {"nat": None if nat is None else nat["win"],
               "cf": None if cf is None else cf["win"]})
    if nat and cf:
        rep.check("动态:c01 协商 8 字节 natural 与 C 侧重映射完全一致（零破坏）",
                  nat["c01"] == cf["c01"] == C01_NEGOTIATION,
                  {"nat": nat["c01"], "cf": cf["c01"]})
        rep.check("动态:C 侧 X'=0x03 保留 cmd 0x02 窗口（≥2 窗）",
                  len(cf["win"]) >= 2, cf["win"])
        rep.check("动态:C 侧 [0x41A5E] 由 natural [1,2,2,1,1] 变 [1,2,2,3,3]（装载 3）",
                  nat["r0s"] == [1, 2, 2, 1, 1] and cf["r0s"] == [1, 2, 2, 3, 3],
                  {"nat": nat["r0s"], "cf": cf["r0s"]})
        rep.check("动态:C 侧 MOSI 仍为 cmd 0x02 帧（元数据链通、命令链未变，R61 一致）",
                  cf["mosi"][:11] == CMD02_MOSI, cf["mosi"][:11])
        rep.check("动态:C 侧校验帧经统一 0xFF/0xFE 约定",
                  any(f["verify"] for f in cf["checksum_frames"]),
                  len(cf["checksum_frames"]))

        nat_c = run_probe("0x0ACE44", None, "r62_nat_c")
        cf_c = run_probe("0x0ACE44", {"D300_A_IPC_RESP_FIRST": "0x03"}, "r62_cre_c")
        rep.check("动态:[0x41A5C]→[0x4184E]（0x0ACE44 r0）在 natural 与 C 侧重映射均为 [0,2,2,0,0,0]",
                  nat_c["r0s"] == cf_c["r0s"] == [0, 2, 2, 0, 0, 0],
                  {"nat": nat_c["r0s"], "cf": cf_c["r0s"]})
        rep.dynamic["41A5E"] = {"natural": nat["r0s"], "c_remap_03": cf["r0s"]}
        rep.dynamic["41A5C"] = {"natural": nat_c["r0s"], "c_remap_03": cf_c["r0s"]}
        rep.dynamic["c01"] = cf["c01"]
        rep.dynamic["mosi"] = cf["mosi"][:11]

    # B. 上游触发站点动态命中：bit3 置位 0 命中；bit2 置位与锁存命中，锁存值=2
    b3 = run_probe("0x09DF96", None, "r62_bit3_set")
    b2 = run_probe("0x09DB90", None, "r62_bit2_set")
    latch = run_probe("0x0ACD88", None, "r62_latch")
    rep.check("动态:位图 bit3 置位站点 0x09DF96 natural 0 命中（[0x41A5C] 恒 2 的上游缺口）",
              len(b3["r0s"]) == 0, b3["r0s"])
    rep.check("动态:位图 bit2 置位站点 0x09DB90 natural 命中（r0=0x3F8C6）",
              len(b2["r0s"]) >= 1, b2["r0s"])
    rep.check("动态:重试锁存 0x0ACD88 命中且 r0=0x2（[0x41A5F]←[0x41A5C]=2）",
              latch["r0s"] and latch["r0s"][0] == 2, latch["r0s"])
    rep.dynamic["upstream"] = {
        "bit3_set_0x09DF96": b3["r0s"],
        "bit2_set_0x09DB90": b2["r0s"],
        "latch_0x0ACD88": latch["r0s"],
    }
    rep.info("upstream",
             "natural 下 0x09DF96(bit3 置位 borl #8) 0 命中，0x09DB90(bit2 置位 borl #4) "
             "与 0x0ACD88([0x41A5F] 锁存) 各命中 1 次且锁存值 r0=2；[0x41A5C]=3 的"
             "自然上游需位图 0x3F8C6 bit3 置位（条件 [0x41A82]!=[0x3F916]），"
             "而 0x41A82 在 A 固件无写者，与 A Task8/B tid8 自然外设事件源缺口同源。")


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 62,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R62 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
