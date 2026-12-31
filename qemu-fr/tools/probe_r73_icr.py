#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r73_icr.py — Round 73:
依据 docs/d300-open-source-references.md §1 第一梯队 Infineon FR60
MB91460 Series FR60 User Manual Ch.24「Interrupt Control」§4.1 ICR、
MB91470/480 Hardware Manual Ch.6、AN205263 §2.5.3 Table 7，落地
FR60 Interrupt Control Register（ICR00..ICR63，0x440..0x47F）默认关
（D300_ICR=1）、零回归的寄存器级观测/钳位模型。

一手规格点：
  - 64 个字节寄存器 ICR00..ICR63，ICRnn 对应 vec 16+nn，故 vec v 的
    ICR 地址 = 0x430 + v（16<=v<=79）。
  - bit[4:0] ICR4..ICR0 = 中断级别；bit[7:5] 未定义、写无效、读回 0。
  - 复位值 0x1F（31 = 禁用中断）；级别 16=最高可编程级、30=最低可编程级、
    31=禁用；bit4 只读固定 1（AN205263 Table 7：写 0x0F 实际得 0x10），
    故写规则 level = max(raw & 0x1F, 16)。
  - 固件实测锚定：0x448(vec 0x18)=0x12、0x455(vec 0x25)=0x17、
    0x457(vec 0x27)=0x17、0x467/0x468(vec 0x37/0x38)=0x18、
    vec 0x3F=0x1E，与 ICRnn=vec 16+nn 映射一致。

静态核验：C 锚点、默认关接线、meson/文档同步、纯函数边界与手册反事实样例、
非恒真对照。动态核验（真实 d300-b QEMU）：
  1) D300_ICR=1 + D300_ICR_SELFTEST=1 经真实 MMIO 读写函数重放 10 条
     固件实测/手册反事实样例，逐条解析 FR-ICR-TEST 行；
  2) 仅 D300_ICR=1 时客户机自身 ICR 初始化循环写出多条 FR-ICR 行，
     校验地址/vec/级别/使能标记与映射一致且输出非恒定；
  3) 默认关组 0 条 FR-ICR 行（零回归）。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from fr_src_view import read_source  # Round 265 split-module source view

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FW = os.path.join(REPO, "data", "B3000111.bin")
ICRC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_icr.c")
ICRH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_icr.h")
NIKONC = os.path.join(REPO, "qemu-fr", "hw", "fr", "nikon_d300.c")
MESON = os.path.join(REPO, "qemu-fr", "hw", "fr", "meson.build")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r73_icr"
JSON_OUT = ART / "r73_icr.json"

TEST_RE = re.compile(
    r"FR-ICR-TEST: 0x([0-9a-fA-F]{3}) vec=0x([0-9a-fA-F]{2}) "
    r"<- 0x([0-9a-fA-F]{2}) => 0x([0-9a-fA-F]{2}) "
    r"expect=0x([0-9a-fA-F]{2}) (PASS|FAIL) (\S+)"
)
WRITE_RE = re.compile(
    r"FR-ICR: ICR(\d{2})\(0x([0-9a-fA-F]{3})\) vec=0x([0-9a-fA-F]{2}) "
    r"<- 0x([0-9a-fA-F]{2}) => 0x([0-9a-fA-F]{2}) "
    r"level=(\d+) (enabled|disabled)"
)

ICR_BASE = 0x440
ICR_SIZE = 0x40
LEVEL_MIN = 16
LEVEL_DISABLE = 31

# 期望值独立取自 FR60 手册（AN205263 Table 7 / MB91460 Ch.24 §4.1）与固件实测
# 顺序与 d300_icr.c 的 icr_selftest_vec 一致
MANUAL_VEC = [
    (0x08, 0x12, 0x12, "fw_tick_vec18"),
    (0x15, 0x17, 0x17, "fw_dispdone_vec25"),
    (0x17, 0x17, 0x17, "fw_dma_vec27"),
    (0x27, 0x18, 0x18, "fw_dev700_vec37"),
    (0x28, 0x18, 0x18, "fw_dev700_vec38"),
    (0x2F, 0x1E, 0x1E, "fw_disp_vec3F"),
    (0x00, 0x0F, 0x10, "AN205263_Table7_0x0F_to_0x10"),
    (0x01, 0x00, 0x10, "clamp_zero_to_16"),
    (0x02, 0x05, 0x10, "clamp_lt16_to_16"),
    (0x03, 0x1F, 0x1F, "disable_31"),
]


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


def icr_store(raw):
    """纯函数：FR60 ICR 写入钳位 level = max(raw & 0x1F, 16)。"""
    level = raw & 0x1F
    return LEVEL_MIN if level < LEVEL_MIN else level


def icr_level(stored):
    """纯函数：从存储值取中断级别（bit[4:0]）。"""
    return stored & 0x1F


def icr_enabled(stored):
    """纯函数：级别 31 = 禁用中断。"""
    return icr_level(stored) != LEVEL_DISABLE


def icr_addr(vec):
    """纯函数：vec v 的 ICR 地址 = 0x430 + v（16<=v<=79）。"""
    return ICR_BASE + vec - 0x10


def static_checks():
    c = open(ICRC, encoding="utf-8").read()
    h = open(ICRH, encoding="utf-8").read()
    anchors = [
        "#define ICR_LEVEL_MIN 16U",
        "#define ICR_LEVEL_DISABLE 31U",
        "static uint8_t d300_icr_store(uint8_t raw)",
        "static uint8_t d300_icr_level(uint8_t stored)",
        "static bool d300_icr_enabled(uint8_t stored)",
        "static const IcrVec icr_selftest_vec[]",
        "static void d300_icr_selftest(D300Icr *s)",
        "void d300_add_icr(MachineState *machine)",
        "FR-ICR-TEST:",
        "D300_ICR_SELFTEST",
        "AN205263 Table 7",
    ]
    miss = [s for s in anchors if s not in c]
    rep.check("静态:d300_icr.c 纯函数/自检/手册锚点齐全", not miss, miss)
    rep.check("静态:d300_icr.h 基址 0x440 与长度 0x40 正确",
              "#define D300_ICR_BASE 0x00000440" in h
              and "#define D300_ICR_SIZE 0x40" in h)
    rep.static["anchors_checked"] = len(anchors)

    n = read_source(NIKONC, encoding="utf-8")
    rep.check("静态:nikon_d300.c 默认关 D300_ICR 接线",
              'd300_env_on("D300_ICR")' in n and "d300_add_icr(machine)" in n)
    m = open(MESON, encoding="utf-8").read()
    rep.check("静态:meson.build 纳入 d300_icr.c", "'d300_icr.c'" in m)
    rep.check("静态:device-env-vars.md(.en) 同步两旋钮",
              "D300_ICR=1" in open(DEVENV, encoding="utf-8").read()
              and "D300_ICR_SELFTEST=1" in open(DEVENV, encoding="utf-8").read()
              and "D300_ICR=1" in open(DEVENV_EN, encoding="utf-8").read()
              and "D300_ICR_SELFTEST=1" in open(DEVENV_EN, encoding="utf-8").read())

    # 纯函数重放 10 条手册/固件样例
    bad = [(hex(off), hex(raw), hex(icr_store(raw)), hex(exp), tag)
           for off, raw, exp, tag in MANUAL_VEC if icr_store(raw) != exp]
    rep.check("静态:纯函数重放 10 条 FR60 手册/固件样例 0 失配", not bad, bad)
    rep.static["manual_vectors"] = len(MANUAL_VEC)

    # 地址映射逐条核验（固件实测锚点）
    vec_map = [(0x18, 0x448), (0x25, 0x455), (0x27, 0x457),
               (0x37, 0x467), (0x38, 0x468), (0x3F, 0x46F),
               (0x10, 0x440), (0x4F, 0x47F)]
    bad_map = [(hex(v), hex(icr_addr(v)), hex(a)) for v, a in vec_map
               if icr_addr(v) != a]
    rep.check("静态:ICRnn=vec16+nn 地址映射 8 条锚点一致", not bad_map, bad_map)

    # 非恒真 / 反事实对照
    rep.check("静态:store 非恒真（0x0F→0x10 与 0x17→0x17 不同）",
              icr_store(0x0F) == 0x10 and icr_store(0x17) == 0x17
              and icr_store(0x0F) != icr_store(0x17))
    rep.check("静态:bit[7:5] 忽略（0x92→0x12、0xFF→0x1F）",
              icr_store(0x92) == 0x12 and icr_store(0xFF) == 0x1F)
    rep.check("静态:<16 级别全钳到 16（0x00/0x05/0x0F 均 0x10）",
              all(icr_store(v) == 0x10 for v in (0x00, 0x05, 0x0F)))
    rep.check("静态:enabled 仅 31 禁用（0x1E=True、0x1F=False）",
              icr_enabled(0x1E) and not icr_enabled(0x1F))
    rep.check("静态:反事实——若写规则用 raw&0x1F 则 0x0F 得 0x0F≠0x10",
              (0x0F & 0x1F) == 0x0F and icr_store(0x0F) == 0x10
              and (0x0F & 0x1F) != icr_store(0x0F))


def run_case(label, env_extra, wait_s=2.5):
    tmp = tempfile.mkdtemp(prefix=f"probe_r73_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-b", "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", FW],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + wait_s
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if "FR-ICR" in txt:
                    time.sleep(0.2)
                    break
            time.sleep(0.1)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() \
        if os.path.exists(log_path) else []
    tests = [TEST_RE.match(l.strip()).groups() for l in lines if TEST_RE.match(l.strip())]
    writes = [WRITE_RE.match(l.strip()).groups() for l in lines if WRITE_RE.match(l.strip())]
    return {"lines": lines, "tests": tests, "writes": writes}


def dynamic_checks():
    r_on = run_case("on", {"D300_ICR": "1", "D300_ICR_SELFTEST": "1"})
    r_guest = run_case("guest", {"D300_ICR": "1"})
    r_off = run_case("off", {})
    rep.dynamic["on"] = {
        "test_count": len(r_on["tests"]),
        "tests": [{"addr": a, "vec": v, "raw": r, "stored": s, "expect": e,
                   "verdict": vd, "tag": tag}
                  for a, v, r, s, e, vd, tag in r_on["tests"]],
        "modeled": [l.strip() for l in r_on["lines"] if "FR-ICR:" in l
                    and "已建模" in l],
    }
    rep.dynamic["guest"] = {
        "write_count": len(r_guest["writes"]),
        "writes": [{"icr": i, "addr": a, "vec": v, "raw": r, "stored": s,
                    "level": lv, "state": st}
                   for i, a, v, r, s, lv, st in r_guest["writes"]],
    }
    rep.dynamic["off"] = {
        "icr_lines": [l.strip() for l in r_off["lines"] if "FR-ICR" in l],
    }

    rep.check("动态:开 ICR 自检重放全部 10 条手册/固件样例",
              len(r_on["tests"]) == len(MANUAL_VEC),
              f"got={len(r_on['tests'])} expect={len(MANUAL_VEC)}")
    bad = [(a, v, r, s, e, vd, tag)
           for a, v, r, s, e, vd, tag in r_on["tests"]
           if int(s, 16) != int(e, 16) or vd != "PASS"
           or int(a, 16) != ICR_BASE + int(v, 16) - 0x10]
    rep.check("动态:10 条 FR-ICR-TEST 经真实 MMIO 读写 0 失配", not bad, bad)
    exp = [(f"{ICR_BASE + off:03x}", f"{off + 0x10:02x}", f"{raw:02x}",
            f"{expect:02x}", tag) for off, raw, expect, tag in MANUAL_VEC]
    got = [(a, v, r, e, tag) for a, v, r, s, e, vd, tag in r_on["tests"]]
    rep.check("动态:每条 addr/vec/raw/expect 与手册样例表一致", got == exp)
    rep.check("动态:ICR 建模日志存在（默认关开关生效）",
              any("FR-ICR:" in l and "已建模" in l for l in r_on["lines"]))
    # 反事实：自检同时出现 0x0F→0x10 钳位与 0x1F 禁用，排除恒真/恒值实现
    tag_ok = {"AN205263_Table7_0x0F_to_0x10", "disable_31"}
    got_tags = {tag for a, v, r, s, e, vd, tag in r_on["tests"] if vd == "PASS"}
    rep.check("动态:钳位样例与禁用样例均 PASS（非恒真）", tag_ok <= got_tags,
              sorted(got_tags))

    # 客户机自身 ICR 初始化循环动态写
    gw = [{"icr": i, "addr": a, "vec": v, "raw": r, "stored": s,
           "level": lv, "state": st}
          for i, a, v, r, s, lv, st in r_guest["writes"]]
    rep.check("动态:仅开 D300_ICR=1 客户机自然写出多条 FR-ICR 行",
              len(gw) >= 8, f"got={len(gw)}")
    bad_gw = [(w["icr"], w["addr"], w["vec"], w["raw"], w["stored"],
               w["level"], w["state"])
              for w in gw
              if int(w["addr"], 16) != ICR_BASE + int(w["icr"])
              or int(w["vec"], 16) != int(w["icr"]) + 0x10
              or int(w["stored"], 16) != icr_store(int(w["raw"], 16))
              or int(w["level"]) != icr_level(int(w["stored"], 16))
              or w["state"] != ("enabled" if icr_enabled(int(w["stored"], 16))
                                else "disabled")]
    rep.check("动态:客户机所有 FR-ICR 写地址/vec/级别/使能标记一致",
              not bad_gw, bad_gw[:3])
    levels = {int(w["level"]) for w in gw}
    addrs = {int(w["addr"], 16) for w in gw}
    rep.check("动态:客户机 ICR 写输出多值非恒真（级别与地址集合均 >1）",
              len(levels) >= 3 and len(addrs) >= 8,
              f"levels={sorted(levels)} addrs={len(addrs)}")
    fw_anchor = {(0x448, 0x12), (0x455, 0x17), (0x457, 0x17),
                 (0x467, 0x18), (0x468, 0x18)}
    observed = {(int(w["addr"], 16), int(w["stored"], 16)) for w in gw}
    rep.check("动态:固件实测 ICR 锚点 0x448/0x455/0x457/0x467/0x468 全部命中",
              fw_anchor <= observed,
              f"missing={sorted(fw_anchor - observed)}")
    rep.check("动态:默认关组 0 条 FR-ICR 行（零回归）",
              len(rep.dynamic["off"]["icr_lines"]) == 0,
              rep.dynamic["off"]["icr_lines"][:5])


def main():
    for p in (QEMU, FW):
        if not os.path.exists(p):
            print(f"MISSING {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 73,
        "reference": "docs/d300-open-source-references.md §1 first tier: Infineon FR60 MB91460 User Manual Ch.24 §4.1 / MB91470/480 Hardware Manual Ch.6 / AN205263 §2.5.3 Table 7 (Interrupt Control Register ICR00-ICR63)",
        "pass": rep.n_pass, "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "static": rep.static, "dynamic": rep.dynamic,
        "infos": rep.infos,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'}  {n}" + (f"  [{d}]" if d and not ok else ""))
    print(f"RESULT: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    print(f"ARTIFACT: {JSON_OUT}")
    return 1 if rep.n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
