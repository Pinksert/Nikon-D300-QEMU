#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r65_task1_flag4_bit3.py — Round 65:
闭环 R62/R63/R64 遗留「`[0x41A5C]=3`/位图 `0x3F8C6` bit3 的自然上游」并精确定位
A 侧 Task1 启动链上的阻塞点，同时静态闭环 bit3 → MOSI `cmd 0x03` 的完整下游链。

静态（A3000111.bin，基址 0x80000）：
  - bit3 置位 → 命令号 → MOSI 首字节：
    `0x09DF96 borl #8,[0x3F8C6]` → `0x0ACDE6..0x0ACE44` 位图扫描
    （`r4=bit index=3` → `[0x41A5C]=3` → `[0x4184E]=3` → UART3 TX DMA 首字节 0x03）；
    命令表 `0x0E6908 + 12*3 = 0x0E692C` = `14 00 1e 00 ...`（cmd 0x03 元数据）。
  - bit3 置位函数的**唯一**静态调用边：`0x0816E2 ldi:20 #0x9DC94,r12`
    + `0x0816E6 call:d r12`（延迟槽 `0x0816E8 ldi:8 #1,r4`），
    进入 `0x09DC94`（bit3 为 0 时落入 `0x09DCA2` 同步函数），
    经 `0x09DEAE cmp #0,r4` / `0x09DEB0 bne *224`（r4=1 旁路 19 字段比较链）
    直达 `0x09DF92` / `0x09DF96 borl #8`。
  - Task1 启动链 `0x081604..0x0816E6` 的第一个阻塞门：
    `0x081622 int #0x40`（`svc 0xD2` = `wai_flg(flgid=4, waiptn=0x2000, mode=2)`），
    紧随其后 `0x081624 st r4,r13`。
  - `set_flg(4,0x2000)` 全镜像静态普查恰 7 处，全部位于 `0x0A6A..0x0A91`
    （Task6/Task7 事件处理模块，与 R6/R7 的 flag4 `0x780` 等待同源）。

动态（WSL Debian 真实双机 QEMU，无侵入 `reglog-on-pc`）：
  - natural：`0x081604`/`0x08160C`/`0x081610`/`0x081614`/`0x081622` 各命中 1 次，
    `0x081624` 0 命中 —— 精确阻塞点即 `0x081622 wai_flg(4,0x2000)`；
    下游 `0x0816E2`/`0x09DC94`/`0x09DEAE`/`0x09DF96` 全 0 命中，
    `0x0ACE44` 无 r0=3，`set_flg(4,0x2000)` 站点 0 命中。
  - 反事实诊断（QEMU 自带 `setflg-on-pc=0x081622 / setflg-id=4 / setflg-bits=0x2000`，
    经真实 `sys_set_flg` 投递，不覆写 SDRAM）：`FR: 投事件 set_flg(4,0x2000)` 命中，
    `0x081624`/`0x081626`/`0x08162E`/`0x081636` 解除阻塞并推进，
    但 `0x0816E2`/`0x09DF96` 仍 0 命中、A 未发 Clock 0（`spi_xfers=[]`），
    证明单一 flag4 bit0x2000 不足以驱动整条 cmd 0x03 自然链，如实记为边界。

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
for p in (HERE, os.path.join(REPO, "emu")):
    if p not in sys.path:
        sys.path.insert(0, p)

from d300_ab_bridge import SpiDuplexBridge  # noqa: E402
from fr_dis import disasm_addr  # noqa: E402

QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
FWB = os.path.join(REPO, "data", "B3000111.bin")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r65_task1_flag4_bit3"
JSON_OUT = ART / "r65_task1_flag4_bit3.json"

A_BASE = 0x80000
RUNTIME_B = 9.5
C01 = ["01", "03", "31", "31", "31", "68", "00", "00"]

# 全链关键指令字（大端；ldi:20 为 32 位，其余 16 位）
WORDS = {
    # Task1 启动链与 wai_flg(4,0x2000) 阻塞门
    0x081604: 0x8828,      # btstl #0x2, r8
    0x081608: 0x8888,      # btstl #0x8, r8
    0x08160C: 0x9B9CDB48,  # ldi:20 #0x9DB48, r12
    0x081610: 0x9F1C,      # call:d r12
    0x081612: 0xC014,      # ldi:8 #0x1, r4 (延迟槽)
    0x081614: 0x8B94,      # mov r9, r4
    0x081618: 0x9B062000,  # ldi:20 #0x2000, r6
    0x08161C: 0xC027,      # ldi:8 #0x2, r7
    0x08161E: 0xCD2C,      # ldi:8 #0xD2, r12
    0x081620: 0x978C,      # extsb r12
    0x081622: 0x1F40,      # int #0x40
    0x081624: 0x144D,      # st r4, r13
    0x081626: 0x8828,      # btstl #0x2, r8
    0x08162E: 0x9B9CFB98,  # ldi:20 #0x9FB98, r12
    0x081636: 0x9B9CDB9A,  # ldi:20 #0x9DB9A, r12
    0x08169E: 0x9B8C2E2A,  # ldi:20 #0x82E2A, r12
    0x0816DA: 0x8828,      # btstl #0x2, r8
    0x0816DE: 0x8888,      # btstl #0x8, r8
    0x0816E0: 0xE311,      # bne cc=3, *34
    0x0816E2: 0x9B9CDC94,  # ldi:20 #0x9DC94, r12
    0x0816E6: 0x9F1C,      # call:d r12
    0x0816E8: 0xC014,      # ldi:8 #0x1, r4 (延迟槽)
    # bit3 置位守卫与同步函数
    0x09DC94: 0x9B30F8C6,  # ldi:20 #0x3F8C6, r0
    0x09DC98: 0x8880,      # btstl #0x8, r0
    0x09DC9A: 0xE203,      # beq cc=2, *6
    0x09DC9C: 0x9B9CDF9E,  # ldi:20 #0x9DF9E, r12
    0x09DCA0: 0x970C,      # jmp r12
    0x09DEAE: 0xA804,      # cmp #0x0, r4
    0x09DEB0: 0xE370,      # bne cc=3, *224 -> 0x09DF92
    0x09DF92: 0x9B30F8C6,  # ldi:20 #0x3F8C6, r0
    0x09DF96: 0x9080,      # borl #0x8, r0 (bit3 置位)
    0x09DF9E: 0x9720,      # ret
    # 位图 0x3F8C6 -> [0x41A5C] -> [0x4184E] -> MOSI 首字节
    0x0ACDE6: 0x9B32F8C6,  # ldi:20 #0x3F8C6, r2
    0x0ACDEE: 0x0600,      # ldub r0, r0
    0x0ACDF4: 0x8B74,      # mov r7, r4
    0x0ACDF6: 0xB434,      # lsl #0x3, r4
    0x0ACE00: 0x8810,      # btstl #0x1, r0
    0x0ACE06: 0xAF04,      # mul r0, r4
    0x0ACE08: 0x9BE66908,  # ldi:20 #0xE6908, r6
    0x0ACE1C: 0x1634,      # stb r3, r4  ; [0x41A5C] <- r4
    0x0ACE3E: 0x0630,      # ldub r3, r0
    0x0ACE44: 0x16C0,      # stb r12, r0 ; [0x4184E] <- r0
}

SETFLG_4_2000_SITES = [
    "0x0A6AF2", "0x0A6BB4", "0x0A6CA0", "0x0A6CD2",
    "0x0A73F6", "0x0A8EAE", "0x0A9166",
]
CF_GL = ["-global", "fr-cpu.setflg-on-pc=0x081622",
         "-global", "fr-cpu.setflg-id=4",
         "-global", "fr-cpu.setflg-bits=0x2000"]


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
    bad = [(hex(a), hex(insn_val(d, a)), hex(w))
           for a, w in WORDS.items() if insn_val(d, a) != w]
    rep.check("静态:全链 41 条关键指令字逐条一致", not bad, bad)
    rep.static["words"] = {hex(a): hex(w) for a, w in WORDS.items()}

    # 全镜像扫描 ldi:20 #0x9DC94 的唯一性
    lines = disasm_addr(d, A_BASE, A_BASE + len(d) - 8, A_BASE)
    callers = [l for l in lines if "ldi:20" in l and "#0x9DC94" in l]
    rep.check("静态:0x09DC94 全镜像唯一立即数引用 0x0816E2 + call:d r12 @0x0816E6",
              len(callers) == 1 and callers[0].startswith("000816E2")
              and WORDS[0x0816E6] == 0x9F1C and WORDS[0x0816E8] == 0xC014,
              callers)
    rep.static["unique_caller"] = callers

    # 0x09DEB0 bne *224 的绝对目标 = 0x09DEB0 + 2 + 224 = 0x09DF92
    tgt = 0x09DEB0 + 2 + 224
    rep.check("静态:r4!=0 时 0x09DEB0 bne *224 旁路比较链直达 0x09DF92（borl #8）",
              tgt == 0x09DF92 and WORDS[0x09DF96] == 0x9080,
              {"target": hex(tgt), "borl": hex(WORDS[0x09DF96])})
    beq_tgt = 0x09DC9A + 2 + 6
    rep.check("静态:0x09DC94 bit3 为 0 时落入 0x09DCA2，为 1 时 jmp 0x09DF9E(ret)",
              beq_tgt == 0x09DCA2 and WORDS[0x09DC9C] == 0x9B9CDF9E
              and WORDS[0x09DF9E] == 0x9720,
              {"beq_target": hex(beq_tgt)})

    # wai_flg(4, 0x2000, mode=2) 参数链
    rep.check("静态:0x081622 svc 0xD2 = wai_flg(flgid=4, waiptn=0x2000, mode=2)",
              WORDS[0x081618] == 0x9B062000 and WORDS[0x08161C] == 0xC027
              and WORDS[0x08161E] == 0xCD2C and WORDS[0x081620] == 0x978C
              and WORDS[0x081622] == 0x1F40 and WORDS[0x081624] == 0x144D,
              {"flgid": 4, "waiptn": hex(0x2000), "mode": 2, "svc": "0xD2"})
    rep.static["wai_flg"] = {"pc": "0x081622", "flgid": 4, "waiptn": "0x2000",
                             "mode": 2, "svc": "0xD2", "next_pc": "0x081624"}

    # set_flg(4,0x2000) 全镜像静态普查
    idx = [i for i, l in enumerate(lines) if "ldi:8    #0xD0, r12" in l]
    sites = []
    for i in idx:
        ctx = lines[max(0, i - 5):i + 3]
        txt = "\n".join(ctx)
        if "ldi:8    #0x4, r4" in txt and "ldi:20   #0x2000, r5" in txt:
            p4 = [x.split()[0] for x in ctx if "ldi:8    #0x4, r4" in x]
            sites.append("0x%06X" % int(p4[0], 16))
    rep.check("静态:set_flg(4,0x2000) 全镜像恰 7 处且全在 0x0A6A..0x0A91 模块",
              sites == SETFLG_4_2000_SITES,
              {"found": sites, "expect": SETFLG_4_2000_SITES})
    rep.static["setflg_4_2000_sites"] = sites

    # 命令表 idx=3 元数据与 [0x41A5C]/[0x4184E] 写方向
    e692c = d[0xE692C - A_BASE:0xE692C - A_BASE + 12]
    rep.check("静态:命令表 idx=3 @0x0E692C = 14 00 1e 00（cmd 0x03 元数据）",
              e692c[:4].hex() == "14001e00", e692c.hex(" "))
    rep.check("静态:0x0ACE1C 写 [0x41A5C]<-r4、0x0ACE44 写 [0x4184E]<-r0",
              WORDS[0x0ACE1C] == 0x1634 and WORDS[0x0ACE44] == 0x16C0,
              [hex(WORDS[0x0ACE1C]), hex(WORDS[0x0ACE44])])
    rep.static["cmd_table_idx3"] = e692c.hex(" ")


def run_reg(pc, label, a_globals=None):
    b = SpiDuplexBridge(QEMU, FWA, FWB, runtime_b=RUNTIME_B,
                        reg_pc=pc, a_globals=a_globals)
    r = b.run(label=label)
    txt = open(r["a_log"], errors="replace").read()
    lines = [l.strip() for l in txt.splitlines() if "FR: REG" in l]
    regs = []
    for l in lines:
        vals = dict(re.findall(r"\br(\d+)=0x([0-9a-f]+)", l))
        regs.append({int(k): int(v, 16) for k, v in vals.items()})
    injected = [l.strip() for l in txt.splitlines()
                if "FR: 投事件 set_flg(4, 0x00002000)" in l]
    c01 = ["%02X" % v for p, v in r["a_rx_stream"] if p == "c01"]
    return {"n": len(lines), "regs": regs, "lines": lines,
            "injected": injected, "win": r["cmd02_windows"],
            "b_count": r["b_count"], "xfers": len(r["spi_xfers"]),
            "mosi": ["%02X" % x["mosi"] for x in r["spi_xfers"][:22]],
            "c01": c01}


def dynamic_checks():
    if not os.path.exists(QEMU):
        rep.info("skip", f"未找到 QEMU {QEMU}，动态用例跳过")
        return

    nat = {}
    for pc in ["0x081604", "0x08160C", "0x081610", "0x081614", "0x081622",
               "0x081624", "0x0816E2", "0x09DC94", "0x09DEAE", "0x09DF96",
               "0x0ACE44", "0x0A6AF8", "0x0A73FC"]:
        for t in range(2):
            cand = run_reg(pc, f"r65_nat_{pc[2:]}_t{t}")
            if cand["win"] and cand["c01"] == C01:
                nat[pc] = cand
                break
        else:
            nat[pc] = cand
    rep.check("动态:natural 前段 0x081604/0x08160C/0x081610/0x081614 各命中 1 次",
              all(nat[p]["n"] == 1 for p in
                  ["0x081604", "0x08160C", "0x081610", "0x081614"]),
              {p: nat[p]["n"] for p in
               ["0x081604", "0x08160C", "0x081610", "0x081614"]})
    r604 = nat["0x081604"]["regs"][0] if nat["0x081604"]["regs"] else {}
    rep.check("动态:0x081604 r0=r1=0x4000, r6=0xE000, r8=0x3F0EA（前级 wai_flg(9,0xE000) 返回 0x4000）",
              r604.get(0) == 0x4000 and r604.get(1) == 0x4000
              and r604.get(6) == 0xE000 and r604.get(8) == 0x3F0EA,
              {k: hex(v) for k, v in r604.items() if k in (0, 1, 6, 8)})
    r60c = nat["0x08160C"]["regs"][0] if nat["0x08160C"]["regs"] else {}
    rep.check("动态:0x08160C r12=0x9DB48（bit2 置位 helper 调用）",
              r60c.get(12) == 0x9DB48,
              {k: hex(v) for k, v in r60c.items() if k == 12})
    r614 = nat["0x081614"]["regs"][0] if nat["0x081614"]["regs"] else {}
    rep.check("动态:0x081614 r0=0x3F255（bit2 置位 helper 已写 0x3F255）",
              r614.get(0) == 0x3F255,
              {k: hex(v) for k, v in r614.items() if k == 0})
    r622 = nat["0x081622"]["regs"][0] if nat["0x081622"]["regs"] else {}
    rep.check("动态:0x081622 r5=4,r6=0x2000,r7=2,r12=0xFFFFFFD2（wai_flg(4,0x2000)）",
              r622.get(5) == 4 and r622.get(6) == 0x2000
              and r622.get(7) == 2 and r622.get(12) == 0xFFFFFFD2,
              {k: hex(v) for k, v in r622.items() if k in (5, 6, 7, 12)})
    rep.check("动态:精确阻塞点 0x081624 命中 0 次（wai_flg 永不返回）",
              nat["0x081624"]["n"] == 0 and nat["0x081622"]["n"] == 1,
              {"0x081622": nat["0x081622"]["n"], "0x081624": nat["0x081624"]["n"]})
    rep.check("动态:bit3 置位上游 0x0816E2/0x09DC94/0x09DEAE/0x09DF96 全 0 命中",
              all(nat[p]["n"] == 0 for p in
                  ["0x0816E2", "0x09DC94", "0x09DEAE", "0x09DF96"]),
              {p: nat[p]["n"] for p in
               ["0x0816E2", "0x09DC94", "0x09DEAE", "0x09DF96"]})
    rep.check("动态:natural 0x0ACE44 无 r0=3（MOSI 命令字节非 0x03）",
              all(r.get(0) != 3 for r in nat["0x0ACE44"]["regs"]),
              [r.get(0) for r in nat["0x0ACE44"]["regs"]])
    rep.check("动态:set_flg(4,0x2000) 站点 0x0A6AF8/0x0A73FC 命中 0 次",
              nat["0x0A6AF8"]["n"] == 0 and nat["0x0A73FC"]["n"] == 0,
              {"0x0A6AF8": nat["0x0A6AF8"]["n"], "0x0A73FC": nat["0x0A73FC"]["n"]})
    rep.dynamic["natural"] = {p: nat[p]["n"] for p in nat}
    rep.dynamic["natural_wai_flg"] = {k: hex(v) for k, v in r622.items()
                                      if k in (4, 5, 6, 7, 12)}
    rep.dynamic["natural_mosi"] = nat["0x081622"]["mosi"][:11]

    # 反事实诊断：经真实 sys_set_flg 投递 flag4 bit0x2000（非自然证明）
    cf = {}
    for pc in ["0x081624", "0x081626", "0x08162E", "0x081636",
               "0x0816E2", "0x09DF96"]:
        cf[pc] = run_reg(pc, f"r65_cf_{pc[2:]}", CF_GL)
    rep.check("动态:反事实日志出现 FR: 投事件 set_flg(4, 0x00002000)",
              all(bool(cf[p]["injected"]) for p in cf),
              {p: len(cf[p]["injected"]) for p in cf})
    rep.check("动态:反事实 0x081624/0x081626/0x08162E/0x081636 解除阻塞并推进",
              all(cf[p]["n"] >= 1 for p in
                  ["0x081624", "0x081626", "0x08162E", "0x081636"]),
              {p: cf[p]["n"] for p in
               ["0x081624", "0x081626", "0x08162E", "0x081636"]})
    rep.check("动态:反事实仍不达 0x0816E2/0x09DF96 且 A 未发 Clock 0（单一事件不足）",
              cf["0x0816E2"]["n"] == 0 and cf["0x09DF96"]["n"] == 0
              and cf["0x081624"]["xfers"] == 0,
              {"0x0816E2": cf["0x0816E2"]["n"],
               "0x09DF96": cf["0x09DF96"]["n"],
               "xfers": cf["0x081624"]["xfers"]})
    rep.dynamic["counterfactual"] = {p: cf[p]["n"] for p in cf}
    rep.info("closure",
             "静态唯一闭环 bit3(0x3F8C6)→[0x41A5C]=3→[0x4184E]=3→MOSI cmd 0x03，"
             "及其唯一入口 0x0816E2 call:d 0x09DC94←Task1 启动链；"
             "真实双机动态精确定位首个阻塞点 0x081622 wai_flg(4,0x2000)，"
             "反事实经真实 sys_set_flg 证实该门可解除但仍不足以驱动整链，"
             "故自然上游缺口收敛到 A 侧 flag4 外设事件模型（R6/R7 同源）。")


def main():
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 65,
        "pass": rep.n_pass,
        "fail": rep.n_fail,
        "checks": [[n, ok, d] for n, ok, d in rep.checks],
        "infos": rep.infos,
        "static": rep.static,
        "dynamic": rep.dynamic,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'} {n}" + (f"  [{d}]" if not ok else ""))
    for t, m in rep.infos:
        print(f"INFO [{t}] {m}")
    print(f"R65 SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
