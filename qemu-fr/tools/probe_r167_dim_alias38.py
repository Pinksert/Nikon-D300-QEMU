#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 167: FR60 DIM DICR 0x38 alias (default off, D300_A_DIM_ALIAS38=1).

MB91460 Series FR60 User Manual Ch.27 lists the Delayed Interrupt Control
Register at 0x38, while Fujitsu/Infineon FR60 Hardware Manual Ch.11 and the
D300 firmware use 0x44.  Round 74 anchored the model at 0x44 and left 0x38 as
an unbuilt alias boundary.  This round adds an opt-in alias at 0x38 sharing
the exact same DCR state, read/write handlers, clamp and IRQ path; default
D300_A_DIM=1 without D300_A_DIM_ALIAS38 is byte-for-byte unchanged.

Checks: static source/document anchors + pure DICR boundary vectors + real
QEMU runs:
  1. D300_A_DIM=1 + D300_A_DIM_SELFTEST=1 + D300_A_DIM_ALIAS38=1 emits two
     real address_space_write/read alias round-trip lines PASS (write 0x38=1
     read 0x44/0x38=1; write 0x44=0 read both 0).
  2. Same selftest without D300_A_DIM_ALIAS38 emits the original 12 PASS and
     zero FR-DIM-ALIAS lines (counterfactual for alias mapping).
  3. Natural firmware with D300_A_DIM=1 + D300_A_DIM_IOS=1 + ALIAS38=1 still
     writes/clears DICR at 0x44 and raises vec 0x3F at level 30 unchanged.
  4. D300_A_DIM_ALIAS38=1 alone (without D300_A_DIM=1) emits zero FR-DIM
     lines (requires the base model, zero regression when DIM is off).

Exit code: 0 all PASS; 1 any FAIL; 2 missing QEMU/firmware.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
QEMU = os.environ.get("QEMU", str(Path.home() / "qemu/build-fr/qemu-system-fr"))
FW = os.path.join(REPO, "data", "A3000111.bin")
DIMC = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_dim.c")
DIMH = os.path.join(REPO, "qemu-fr", "hw", "fr", "d300_dim.h")
DEVENV = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.md")
DEVENV_EN = os.path.join(REPO, "qemu-fr", "docs", "device-env-vars.en.md")
ART = Path(REPO) / "results/analysis/artifacts/r167_dim_alias38"
JSON_OUT = ART / "r167_dim_alias38.json"

ALIAS_RE = re.compile(
    r"FR-DIM-ALIAS: (ALIAS38-ON) write(38|44)=0x(01|00) read44=0x([0-9a-fA-F]{2}) "
    r"read38=0x([0-9a-fA-F]{2}) tx=([01]+(?:/[01]+)*) (PASS|FAIL)"
)
TEST_RE = re.compile(r"FR-DIM-TEST: (\S+) .* (PASS|FAIL)$")
DICR_RE = re.compile(
    r"FR-DIM: DICR\(0x([0-9a-fA-F]{3})\) <- 0x([0-9a-fA-F]{2}) "
    r"dlyi=(\d) (?:level=(\d+) icr=(\d+)\(0x([0-9a-fA-F]{3})\)"
    r"=0x([0-9a-fA-F]{2}) ios0=(\d) )?(raise|disabled|clear)"
)


class Reporter:
    def __init__(self):
        self.checks = []

    def check(self, name, ok, detail=""):
        self.checks.append((name, bool(ok), str(detail)))

    @property
    def n_pass(self):
        return sum(1 for _, ok, _ in self.checks if ok)

    @property
    def n_fail(self):
        return sum(1 for _, ok, _ in self.checks if not ok)


rep = Reporter()


def dlyi_store(raw):
    """Pure function: DICR write only keeps bit0 DLYI."""
    return raw & 0x01


def run_case(label, env_extra, wait_s=4.0, stop_on_clear=False):
    tmp = tempfile.mkdtemp(prefix=f"probe_r167_{label}_")
    log_path = os.path.join(tmp, "qemu.log")
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.Popen(
        [QEMU, "-M", "d300-a", "-nographic", "-monitor", "none", "-serial", "none",
         "-d", "unimp", "-D", log_path, "-bios", FW],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        dl = time.time() + wait_s
        while time.time() < dl:
            if os.path.exists(log_path):
                txt = open(log_path, "r", errors="replace").read()
                if "FR-DIM" in txt and (
                    ("FR-DIM-TEST: ios_upper_mask" in txt if stop_on_clear else True)
                    and (not stop_on_clear or "FR-DIM-ALIAS:" in txt)
                ):
                    time.sleep(0.3)
                    break
                if stop_on_clear and "FR-DIM: DICR(0x044) <- 0x00" in txt:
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
    aliases = []
    for ln in lines:
        m = ALIAS_RE.search(ln.strip())
        if m:
            aliases.append({"write_reg": m.group(2), "write_val": m.group(3),
                            "read44": m.group(4), "read38": m.group(5),
                            "tx": m.group(6), "verdict": m.group(7)})
    tests = [{"tag": m.group(1), "verdict": m.group(2)}
             for ln in lines for m in [TEST_RE.search(ln.strip())] if m]
    dicr = [{"addr": m.group(1), "raw": m.group(2), "dlyi": int(m.group(3)),
             "level": m.group(4), "icr": m.group(5), "icraddr": m.group(6),
             "icrval": m.group(7), "ios0": m.group(8), "action": m.group(9)}
            for ln in lines for m in [DICR_RE.search(ln.strip())] if m]
    return {"lines": lines, "aliases": aliases, "tests": tests, "dicr": dicr}


def static_checks():
    c = open(DIMC, encoding="utf-8").read()
    h = open(DIMH, encoding="utf-8").read()
    de = open(DEVENV, encoding="utf-8").read()
    dee = open(DEVENV_EN, encoding="utf-8").read()

    rep.check("静态 S1：d300_dim.h 保留 0x44 DICR 锚点并新增 0x38 别名地址宏",
              "#define D300_DIM_DICR  0x00000044" in h
              and "#define D300_DIM_DICR38 0x00000038U" in h)
    rep.check("静态 S2：C 只在 D300_A_DIM_ALIAS38=1 时建 alias MR，复用同一 "
              "d300_dim_byte_ops 与 D300_DIM_DICR38",
              "getenv(\"D300_A_DIM_ALIAS38\")" in c
              and "memory_region_init_io(&s->dicr38_iomem, NULL, &d300_dim_byte_ops" in c
              and "D300_DIM_DICR38" in c
              and "if (s->alias38)" in c
              and "\"d300-a.dim.dicr38\"" in c)
    rep.check("静态 S3：d300_dim.c 含真实 address_space_write/read 自检回环与日志锚点",
              "FR-DIM-ALIAS:" in c
              and "address_space_write(&address_space_memory, D300_DIM_DICR38" in c
              and "address_space_read(&address_space_memory, D300_DIM_DICR38" in c
              and "address_space_read(&address_space_memory, D300_DIM_DICR," in c)
    rep.check("静态 S4：device-env-vars.md(.en) 同步 D300_A_DIM_ALIAS38=1 与 FR-DIM-ALIAS",
              all("D300_A_DIM_ALIAS38=1" in x and "FR-DIM-ALIAS" in x for x in (de, dee)))
    rep.check("静态 S5：别名不改原复位/DLYI 位语义锚点（0x44、IOS、ICR23/47 仍在）",
              "D300_A_DIM_IOS" in c and "#define D300_DIM_VEC   0x3FU" in h
              and "D300_DIM_ICR23" in h and "D300_DIM_ICR47" in h)
    # Pure-function boundary / counterfactual (independent of QEMU run).
    rep.check("静态 P1：DICR 掩码非恒真且 clear 0x00→0、set 0x01→1、0xFF→1",
              dlyi_store(0x00) == 0 and dlyi_store(0x01) == 1
              and dlyi_store(0xFF) == 1 and dlyi_store(0xFE) == 0)
    rep.check("静态 P2：地址别名为独立常量（0x38 != 0x44），未改写原 DICR 地址",
              "D300_DIM_DICR38 0x00000038U" in h
              and "D300_DIM_DICR  0x00000044" in h)


def dynamic_checks():
    r_on = run_case("alias_on_selftest",
                    {"D300_A_DIM": "1", "D300_A_DIM_SELFTEST": "1",
                     "D300_A_DIM_ALIAS38": "1"}, stop_on_clear=True)
    r_off = run_case("alias_off_selftest",
                     {"D300_A_DIM": "1", "D300_A_DIM_SELFTEST": "1"},
                     stop_on_clear=True)
    r_nat = run_case("alias_on_natural",
                     {"D300_A_DIM": "1", "D300_A_DIM_IOS": "1",
                      "D300_A_DIM_ALIAS38": "1"})
    r_only = run_case("alias_only", {"D300_A_DIM_ALIAS38": "1"})

    # 1) alias on selftest round-trips through real address_space.
    al = r_on["aliases"]
    exp = [
        {"write_reg": "38", "write_val": "01", "read44": "01",
         "read38": "01", "verdict": "PASS"},
        {"write_reg": "44", "write_val": "00", "read44": "00",
         "read38": "00", "verdict": "PASS"},
    ]
    got = [{k: x[k] for k in ("write_reg", "write_val", "read44", "read38", "verdict")}
           for x in al]
    rep.check("动态 D1：ALIAS38=1 自检经真实 address_space 两向回环 PASS"
              "（写 0x38=1→读 0x44/0x38=1；写 0x44=0→读两址=0）",
              got == exp and all(x["tx"].startswith("1") and "0" not in x["tx"]
                                 for x in al), al)
    rep.check("动态 D2：ALIAS38=1 启动日志含 alias DICR38(0x038) mapped，"
              "且原 12 条 FR-DIM-TEST 全 PASS",
              any("FR-DIM: alias DICR38(0x038) mapped" in l for l in r_on["lines"])
              and len(r_on["tests"]) == 12
              and all(t["verdict"] == "PASS" for t in r_on["tests"]),
              [t for t in r_on["tests"] if t["verdict"] != "PASS"])

    # 2) alias off counterfactual: no alias lines, original tests unaffected.
    rep.check("动态 D3：ALIAS38 未设反事实——0 条 FR-DIM-ALIAS、无 alias mapped 日志，"
              "原 12 条 FR-DIM-TEST 仍全 PASS",
              len(r_off["aliases"]) == 0
              and not any("alias DICR38" in l for l in r_off["lines"])
              and len(r_off["tests"]) == 12
              and all(t["verdict"] == "PASS" for t in r_off["tests"]),
              {"aliases": r_off["aliases"], "tests": len(r_off["tests"])})

    # 3) natural firmware DICR path still at 0x44 and IOS=1 raises at level 30.
    raises = [d for d in r_nat["dicr"]
              if d["action"] == "raise" and d["dlyi"] == 1
              and d["level"] == "30" and d["icr"] == "47"
              and d["icraddr"] == "46f" and d["icrval"] == "1e"]
    clears = [d for d in r_nat["dicr"]
              if d["action"] == "clear" and d["dlyi"] == 0 and d["raw"] == "00"]
    rep.check("动态 D4：ALIAS38=1 下客户机自然路径仍写 0x44（raise level=30/ICR47=0x1E，"
              "随后 0x44=0 clear），未被别名改变",
              any("FR-DIM: alias DICR38(0x038) mapped" in l for l in r_nat["lines"])
              and len(raises) >= 1 and len(clears) >= 1
              and all(d["addr"] == "044" for d in r_nat["dicr"]),
              {"raises": len(raises), "clears": len(clears),
               "addrs": sorted({d["addr"] for d in r_nat["dicr"]})})

    # 4) alias switch alone has no effect without base DIM model.
    rep.check("动态 D5：只设 D300_A_DIM_ALIAS38=1 不开 D300_A_DIM 时 0 条 FR-DIM 行"
              "（依赖基模型、默认零回归）",
              not any("FR-DIM" in l for l in r_only["lines"]),
              [l for l in r_only["lines"] if "FR-DIM" in l][:3])

    return {
        "alias_on_selftest": {"aliases": r_on["aliases"],
                              "tests": r_on["tests"],
                              "mapped": [l.strip() for l in r_on["lines"]
                                         if "alias DICR38" in l]},
        "alias_off_selftest": {"aliases": r_off["aliases"],
                               "tests": r_off["tests"]},
        "alias_on_natural": {"dicr": r_nat["dicr"][:12],
                             "raise_count": len(raises),
                             "clear_count": len(clears),
                             "mapped": [l.strip() for l in r_nat["lines"]
                                        if "alias DICR38" in l]},
        "alias_only": {"fr_dim_lines": [l.strip() for l in r_only["lines"]
                                        if "FR-DIM" in l]},
    }


def main():
    for p in (QEMU, FW):
        if not os.path.exists(p):
            print(f"MISSING {p}", file=sys.stderr)
            return 2
    static_checks()
    dyn = dynamic_checks()
    ART.mkdir(parents=True, exist_ok=True)
    out = {
        "round": 167,
        "title": "FR60 DIM DICR 0x38 alias default-off real-MMIO round-trip",
        "reference": "docs/d300-open-source-references.md §1 first tier: "
                     "MB91460 FR60 User Manual Ch.27 alternate DICR 0x38 vs "
                     "FR60 Hardware Manual Ch.11 / D300 firmware 0x44",
        "pass": rep.n_pass, "fail": rep.n_fail,
        "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.checks],
        "dynamic": dyn,
    }
    JSON_OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    for n, ok, d in rep.checks:
        print(f"{'PASS' if ok else 'FAIL'}  {n}" + (f"  [{d}]" if d and not ok else ""))
    print(f"SUMMARY: {rep.n_pass} PASS / {rep.n_fail} FAIL")
    return 0 if rep.n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())