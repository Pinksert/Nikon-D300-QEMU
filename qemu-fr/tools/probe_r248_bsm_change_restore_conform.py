#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_r248_bsm_change_restore_conform.py — Round 248:
依据 docs/d300-open-source-references.md 第一梯队 Cypress/Infineon
AN205373（FR, MB91460, Bit Search）§2.2–§3.1 与 MB91460 Series FR60
Hardware Manual Ch.28 §5.3，在 R72 BSM 模型之上补齐：

1. BSDC 变化点检测口径确证：从 MSB 向 LSB 扫描首个相邻位变化（0→1 或
   1→0），返回变化低位自 MSB 起的位置 1..31；全 0/全 1 无变化返回 32。
   C 实现按位对逐位扫描，并用独立 Python 扫描/位式两套 oracle 交叉核验。
2. AN205373 §3.1 三模式样例与 ISR 打断后 BSD1 保存/恢复序列；另加非平凡
   保存/恢复（BSD1 0x0F000000→4 经 BSD0/BSDC 打断后写回仍→4）。
3. BSRR/BSD1 大端字节视图读回。
4. 新增默认关环境变量 D300_A_BSM_CONFORM=1（须配 D300_A_BSM=1），经真实
   MMIO 读写函数输出 11 条 FR-BSM-CONFORM 行；默认关与仅开 BSM 均不执行。

退出码：0 全部 PASS；1 有 FAIL；2 缺 QEMU/固件。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FWA = os.path.join(REPO, "data", "A3000111.bin")
DSPC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_disp.c")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
REFDOC = os.path.join(REPO, "docs", "d300-open-source-references.md")
ART = Path(REPO) / "results" / "analysis" / "artifacts" / "r248_bsm_change_restore_conform"
JSON_OUT = ART / "r248_bsm_change_restore_conform.json"

CHANGE_VEC = [
    (0x00000000, 32),
    (0xFFFFFFFF, 32),
    (0x80000000, 1),
    (0x7FFFFFFF, 1),
    (0xFFFFFFFE, 31),
    (0x00FFFFFF, 8),
    (0xFFFF0000, 16),
    (0x12340000, 3),
]

AN_EXPECT = {
    "r0": 0, "r1": 0, "r2": 12, "r3": 7, "r4": 0,
    "saved": "ffaa5500",
}
RESTORE_EXPECT = {
    "saved": "0f000000", "interrupted": 31, "restored": 4,
    "readback": "0f000000",
}

CHANGE_RE = re.compile(
    r"FR-BSM-CONFORM: kind=change data=0x([0-9a-fA-F]{8}) "
    r"bsrr=(\d+) expect=(\d+) (PASS|FAIL)"
)
AN_RE = re.compile(
    r"FR-BSM-CONFORM: kind=an_seq r0=(\d+) r1=(\d+) r2=(\d+) r3=(\d+) "
    r"r4=(\d+) saved=0x([0-9a-fA-F]{8}) (PASS|FAIL)"
)
RESTORE_RE = re.compile(
    r"FR-BSM-CONFORM: kind=restore saved=0x([0-9a-fA-F]{8}) "
    r"interrupted=(\d+) restored=(\d+) readback=0x([0-9a-fA-F]{8}) (PASS|FAIL)"
)
BYTE_RE = re.compile(
    r"FR-BSM-CONFORM: kind=byteview bsrr=([0-9a-fA-F]{8}) "
    r"bsd1=([0-9a-fA-F]{8}) (PASS|FAIL)"
)
RESULT_RE = re.compile(
    r"FR-BSM-CONFORM: RESULT (PASS|FAIL) fails=(\d+) total=(\d+)"
)
TEST_RE = re.compile(
    r"FR-BSM-TEST: (BSD[01C]) data=0x([0-9a-fA-F]{8}) "
    r"bsrr=(\d+) expect=(\d+) (PASS|FAIL)"
)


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


def clz32(x):
    x &= 0xFFFFFFFF
    if x == 0:
        return 32
    return 32 - x.bit_length()


def change_scan_spec(data):
    """独立 oracle：按手册字面从 bit31 向 bit0 扫描首个相邻变化低位位置。"""
    data &= 0xFFFFFFFF
    for i in range(31, 0, -1):
        if ((data >> i) & 1) != ((data >> (i - 1)) & 1):
            return 32 - i
    return 32


def change_diff_formula(data):
    """独立位式 oracle：(data^(data>>1)) 最高置位的 MSB 相对位置。"""
    diff = (data ^ (data >> 1)) & 0x7FFFFFFF
    if diff == 0:
        return 32
    return clz32(diff)


def detect_zero(data):
    return clz32((~data) & 0xFFFFFFFF)


def detect_one(data):
    return clz32(data)


def detect_change(data):
    return change_scan_spec(data)


def static_checks():
    c = open(DSPC, encoding="utf-8").read()
    anchors = [
        "static uint32_t d300_bsm_detect_change(uint32_t data)",
        "if (hi != lo) {",
        "return (uint32_t)(32 - i);",
        "D300_A_BSM_CONFORM",
        "FR-BSM-CONFORM: kind=change",
        "FR-BSM-CONFORM: kind=an_seq",
        "FR-BSM-CONFORM: kind=restore",
        "FR-BSM-CONFORM: kind=byteview",
        "FR-BSM-CONFORM: RESULT",
        "d300_bsm_conform(s);",
    ]
    miss = [s for s in anchors if s not in c]
    rep.check("静态:d300_disp.c R248 变化点扫描/一致性自检锚点齐全", not miss, miss)
    rep.static["anchors_checked"] = len(anchors)

    zh = open(DEVENV, encoding="utf-8").read()
    en = open(DEVENV_EN, encoding="utf-8").read()
    rep.check("静态:device-env-vars.md(.en) 同步 D300_A_BSM_CONFORM=1",
              "D300_A_BSM_CONFORM=1" in zh and "D300_A_BSM_CONFORM=1" in en)
    ref = open(REFDOC, encoding="utf-8").read()
    rep.check("静态:一手引用文档记录 AN205373", "AN205373" in ref)

    bad = [(hex(d), detect_change(d), exp) for d, exp in CHANGE_VEC
           if detect_change(d) != exp]
    rep.check("静态:8 条 BSDC 变化点向量纯函数 0 失配", not bad, bad)
    rep.static["change_vectors"] = len(CHANGE_VEC)

    # 独立两套 oracle 交叉核验：全部 16 位值在低半字/高半字两种位置
    mismatch = []
    for v in range(0x10000):
        for data in (v, ((v << 16) | 0xFFFF) & 0xFFFFFFFF):
            a = change_scan_spec(data)
            b = change_diff_formula(data)
            if a != b:
                mismatch.append((hex(data), a, b))
                if len(mismatch) >= 4:
                    break
        if len(mismatch) >= 4:
            break
    rep.check("静态:16 位穷举×高低半字 131072 向量双 oracle 0 失配",
              not mismatch, mismatch)

    # 方向对称与非恒真反事实：0→1 与 1→0 都计入；LSB 附近变化位逐一递减
    rep.check("静态:BSDC 双向变化非恒真（0x7FFFFFFF→1，0xFFFFFFFF→32）",
              detect_change(0x7FFFFFFF) == 1
              and detect_change(0xFFFFFFFF) == 32
              and detect_change(0x7FFFFFFF) != detect_change(0xFFFFFFFF))
    rep.check("静态:低 4 位边界（0xFFFFFFFE→31，0xFFFFFFFD→30，0xFFFFFFFB→29）",
              detect_change(0xFFFFFFFE) == 31
              and detect_change(0xFFFFFFFD) == 30
              and detect_change(0xFFFFFFFB) == 29)
    sym = [0x80000000, 0x7FFFFFFF, 0xFFFFFFFE, 0x12340000, 0x00FFFFFF]
    rep.check("静态:相邻变化位置对按位取反保持不变",
              all(detect_change(d) == detect_change((~d) & 0xFFFFFFFF)
                  for d in sym))

    # AN205373 §3.1 样例 + 非平凡恢复独立重算
    an = {
        "r0": detect_zero(0x12340000),
        "r1": detect_one(0xFFAA5500),
        "r2": detect_change(0xFFF3230F),
        "r3": detect_change(0xFEDCBA98),
        "r4": detect_one(0xFFAA5500),
        "saved": f"{0xFFAA5500:08x}",
    }
    rep.check("静态:AN205373 §3.1 样例独立重算匹配（0/0/12/7/0）",
              an == AN_EXPECT, an)
    restored = {
        "saved": f"{0x0F000000:08x}",
        "interrupted": detect_change(0xFFFFFFFE),
        "restored": detect_one(0x0F000000),
        "readback": f"{0x0F000000:08x}",
    }
    rep.check("静态:非平凡 BSD1 保存/恢复独立重算匹配（4 vs 打断值 31）",
              restored == RESTORE_EXPECT and restored["restored"] != restored["interrupted"],
              restored)


def run_case(label, env_extra, wait_s=3.0, want="FR-BSM-CONFORM: RESULT"):
    tmp = tempfile.mkdtemp(prefix=f"probe_r248_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", FWA],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + wait_s
        txt = ""
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if want and want in txt:
                    time.sleep(0.2)
                    break
                if not want and "FR-BSM:" in txt:
                    time.sleep(0.3)
                    break
            time.sleep(0.1)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    lines = open(log_path, "r", errors="replace").read().splitlines() if os.path.exists(log_path) else []
    shutil.rmtree(tmp, ignore_errors=True)
    return {"lines": lines}


def dynamic_checks():
    r_on = run_case("conform", {"D300_A_BSM": "1", "D300_A_BSM_CONFORM": "1"})
    r_bsm = run_case("bsm_only", {"D300_A_BSM": "1"}, wait_s=1.2, want=None)
    r_off = run_case("off", {}, wait_s=1.2, want=None)
    r_selftest = run_case("selftest", {"D300_A_BSM": "1", "D300_A_BSM_SELFTEST": "1"},
                          wait_s=1.5, want="FR-BSM-TEST")

    lines_on = [l.strip() for l in r_on["lines"] if "FR-BSM-CONFORM" in l]
    ch = [m.groups() for l in lines_on for m in [CHANGE_RE.search(l)] if m]
    an_l = [m.groups() for l in lines_on for m in [AN_RE.search(l)] if m]
    rs_l = [m.groups() for l in lines_on for m in [RESTORE_RE.search(l)] if m]
    bv_l = [m.groups() for l in lines_on for m in [BYTE_RE.search(l)] if m]
    res_l = [m.groups() for l in lines_on for m in [RESULT_RE.search(l)] if m]

    rep.dynamic["conform"] = {
        "lines": len(lines_on),
        "change": ch,
        "an_seq": an_l,
        "restore": rs_l,
        "byteview": bv_l,
        "result": res_l,
    }
    rep.dynamic["bsm_only"] = {
        "conform_lines": [l.strip() for l in r_bsm["lines"] if "FR-BSM-CONFORM" in l],
        "bsm_lines": [l.strip() for l in r_bsm["lines"] if "FR-BSM:" in l],
    }
    rep.dynamic["off"] = {
        "bsm_lines": [l.strip() for l in r_off["lines"] if "FR-BSM" in l],
    }
    rep.dynamic["selftest"] = {
        "tests": [m.groups() for l in r_selftest["lines"] for m in [TEST_RE.search(l.strip())] if m],
        "conform_lines": [l.strip() for l in r_selftest["lines"] if "FR-BSM-CONFORM" in l],
    }

    rep.check("动态:开 CONFORM 输出 8 条 kind=change", len(ch) == len(CHANGE_VEC),
              f"got={len(ch)}")
    exp_ch = [(f"{d:08x}", str(exp)) for d, exp in CHANGE_VEC]
    got_ch = [(d.lower(), exp) for d, b, exp, v in ch]
    rep.check("动态:8 条变化点 data/expect 与手册口径表一致", got_ch == exp_ch, got_ch)
    rep.check("动态:8 条变化点真实 MMIO 输出均 PASS 且 bsrr==expect",
              len(ch) == len(CHANGE_VEC)
              and all(b == exp and v == "PASS" for d, b, exp, v in ch), ch)
    rep.check("动态:AN205373 §3.1 序列 r0..r4=0/0/12/7/0 且 PASS",
              len(an_l) == 1
              and an_l[0][0:5] == ("0", "0", "12", "7", "0")
              and an_l[0][5].lower() == "ffaa5500"
              and an_l[0][6] == "PASS", an_l)
    rep.check("动态:非平凡保存/恢复 4 经 31 打断后恢复且读回 0x0f000000",
              len(rs_l) == 1
              and rs_l[0][0].lower() == "0f000000"
              and rs_l[0][1:3] == ("31", "4")
              and rs_l[0][3].lower() == "0f000000"
              and rs_l[0][4] == "PASS", rs_l)
    rep.check("动态:大端字节视图 BSRR=0000001f / BSD1=00000001 PASS",
              len(bv_l) == 1
              and bv_l[0][0].lower() == "0000001f"
              and bv_l[0][1].lower() == "00000001"
              and bv_l[0][2] == "PASS", bv_l)
    rep.check("动态:RESULT PASS fails=0 total=11",
              len(res_l) == 1 and res_l[0] == ("PASS", "0", "11"), res_l)
    rep.check("动态:CONFORM 非恒真（change 输出含 1/3/8/16/31/32 多值）",
              len({b for d, b, exp, v in ch}) >= 6,
              sorted({b for d, b, exp, v in ch}))
    rep.check("动态:仅开 BSM 未开 CONFORM 时 0 条 FR-BSM-CONFORM",
              len(rep.dynamic["bsm_only"]["conform_lines"]) == 0,
              rep.dynamic["bsm_only"]["conform_lines"])
    rep.check("动态:仅开 BSM 仍有建模日志（证明 BSM 已生效但 CONFORM 默认关）",
              any("FR-BSM:" in l for l in rep.dynamic["bsm_only"]["bsm_lines"]),
              rep.dynamic["bsm_only"]["bsm_lines"])
    rep.check("动态:默认关组 0 条 FR-BSM 行（零回归）",
              len(rep.dynamic["off"]["bsm_lines"]) == 0,
              rep.dynamic["off"]["bsm_lines"])
    st = rep.dynamic["selftest"]["tests"]
    rep.check("动态:既有 D300_A_BSM_SELFTEST 13 条仍全 PASS 且不触发 CONFORM",
              len(st) == 13 and all(v == "PASS" for *_, v in st)
              and len(rep.dynamic["selftest"]["conform_lines"]) == 0,
              f"tests={len(st)}")


def main():
    for p in (QEMU, FWA):
        if not os.path.exists(p):
            print(f"MISSING {p}", file=sys.stderr)
            return 2
    static_checks()
    dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 248,
        "reference": "docs/d300-open-source-references.md §1 first tier: Cypress/Infineon AN205373 FR MB91460 Bit Search §2.2–§3.1; MB91460 FR60 Hardware Manual Ch.28 §5.3",
        "pass": rep.n_pass, "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "static": rep.static, "dynamic": rep.dynamic,
        "infos": rep.infos,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'}  {n}" + (f"  [{d}]" if d and not ok else ""))
    print(f"RESULT: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    print(f"ARTIFACT: {JSON_OUT}")
    return 1 if rep.n_fail else 0


if __name__ == "__main__":
    sys.exit(main())
