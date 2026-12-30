#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Round 169：SST39VF6401B 官方 Device ID 默认关模型（D300_FLASH_SST_ID_6401B=1）。

真实 `d300-b` 8MB flash 上用 FR 指令走 0x90 读 ID 与 0x98 CFI Query：
  - 默认不设开关：0x90 与 CFI 0x02..0x03 仍为模型沿用 0x00BF/0x234A；
  - 设 D300_FLASH_SST_ID_6401B=1：切到 SST39VF6401B 数据手册
    DS20005008B/C Table 3 官方 Device ID 0x236D（整字 0x00BF236D），
    厂商高 16 位不变，其它 CFI 字节不变，0xF0 恢复原数据；
  - 与 D300_FLASH_PROFILE=spansion_gl064a 同开时 Spansion profile 优先，
    不输出 SST 日志；
  - 纯函数边界核验与 0/1 反事实证明非恒真。
"""
import json
import os
import pathlib
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import probe_flash_model as pfm  # noqa: E402

PASSED = []
FAILED = []
CHECKS = []
DATA = {}
REPO = pathlib.Path(__file__).resolve().parents[2]
ART = REPO / "results" / "analysis" / "artifacts" / "r169_flash_sst_id_6401b" / "r169_flash_sst_id_6401b.json"


def check(name, cond, detail=""):
    print("%s  %-64s%s" % ("PASS" if cond else "FAIL", name,
                           ("  " + detail) if detail else ""), flush=True)
    CHECKS.append({"name": name, "ok": bool(cond), "detail": detail})
    if cond:
        PASSED.append(name)
    else:
        FAILED.append((name, detail))
    return bool(cond)


def eff_sst_cfi_byte(legacy, datasheet_dev, idx, enabled, sst_profile):
    """纯函数：SST profile + 开关时仅 idx 0x02/0x03 映射官方 ID 高低字节。"""
    if enabled and sst_profile and idx in (2, 3):
        shift = 8 * (3 - idx)
        return (datasheet_dev >> shift) & 0xFF
    return legacy[idx]


def init_flash_globals():
    for cand in pfm.FW_CANDIDATES:
        if cand and os.path.isfile(cand):
            pfm.FW = cand
            break
    if pfm.FW is None:
        return False
    pfm.FW_BYTES = open(pfm.FW, "rb").read()
    pfm.FW_IMG = pfm.FW_BYTES + b"\xFF" * (pfm.FLASH_SIZE - pfm.FW_SIZE)
    return True


def build_prog():
    a = pfm.Asm()
    # 0x90 读 ID，整字 + 逐字节
    pfm.emit_unlock(a)
    pfm.emit_store8(a, pfm.UNLOCK1, 0x90)
    pfm.emit_read_to_out(a, "w", pfm.FLASH_BASE, 0)
    for i in range(4):
        pfm.emit_read_to_out(a, "b", pfm.FLASH_BASE + i, 4 + i * 4)
    pfm.emit_store8(a, pfm.UNLOCK1, 0xF0)
    pfm.emit_read_to_out(a, "w", pfm.FLASH_BASE, 20)
    # 0x98 CFI Query：整字 + 逐字节 + 其它边界字节
    pfm.emit_unlock(a)
    pfm.emit_store8(a, pfm.UNLOCK1, 0x98)
    pfm.emit_read_to_out(a, "w", pfm.FLASH_BASE, 24)
    pfm.emit_read_to_out(a, "b", pfm.FLASH_BASE + 0x00, 28)
    pfm.emit_read_to_out(a, "b", pfm.FLASH_BASE + 0x01, 32)
    pfm.emit_read_to_out(a, "b", pfm.FLASH_BASE + 0x02, 36)
    pfm.emit_read_to_out(a, "b", pfm.FLASH_BASE + 0x03, 40)
    pfm.emit_read_to_out(a, "b", pfm.FLASH_BASE + 0x10, 44)
    pfm.emit_read_to_out(a, "b", pfm.FLASH_BASE + 0x27, 48)
    pfm.emit_read_to_out(a, "b", pfm.FLASH_BASE + 0x28, 52)
    for i in range(2):
        pfm.emit_read_to_out(a, "b", pfm.FLASH_BASE + 0x0E + i, 56 + i * 4)
    pfm.emit_store8(a, pfm.UNLOCK1, 0xF0)
    pfm.emit_read_to_out(a, "w", pfm.FLASH_BASE, 64)
    pfm.emit_marker_and_spin(a)
    return a.link()


def main():
    if not init_flash_globals():
        print("缺少 QEMU 或固件镜像")
        return 2
    legacy_tbl = [0, 0xBF, 0x23, 0x4A, 0, 0x51, 0x52, 0x59]
    ds_dev = 0x236D
    check("P1. 纯函数默认关 idx0x02/0x03 保持 legacy 0x23/0x4A",
          eff_sst_cfi_byte(legacy_tbl, ds_dev, 2, False, True) == 0x23
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 3, False, True) == 0x4A)
    check("P2. 纯函数开关开：高字节 idx2=0x23 低字节 idx3=0x6D（非恒真）",
          eff_sst_cfi_byte(legacy_tbl, ds_dev, 2, True, True) == 0x23
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 3, True, True) == 0x6D
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 3, True, True) != 0x4A)
    check("P3. 纯函数边界：idx0/1/4/5/6/7 与 Spansion/non-SST 路径不受开关影响",
          eff_sst_cfi_byte(legacy_tbl, ds_dev, 0, True, True) == 0
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 1, True, True) == 0xBF
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 4, True, True) == 0
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 5, True, True) == 0x51
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 6, True, True) == 0x52
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 7, True, True) == 0x59
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 2, True, False) == 0x23
          and eff_sst_cfi_byte(legacy_tbl, ds_dev, 3, True, False) == 0x4A)

    code = build_prog()
    r_def = pfm.run_prog("r169_default", code, dict())
    o = r_def["out"]
    DATA["default"] = {"id_word": "%08x" % pfm.u32(o, 0),
                       "cfi_word": "%08x" % pfm.u32(o, 24),
                       "id_bytes": ["%02x" % pfm.u32(o, 4 + i * 4) for i in range(4)],
                       "cfi_b2_b3": ["%02x" % pfm.u32(o, 36), "%02x" % pfm.u32(o, 40)]}
    t = r_def.get("txt", "")
    check("D1. 默认关：0x90 ID=0x00BF234A、字节 00 BF 23 4A、无 SST datasheet 日志",
          r_def.get("marker") == pfm.MARK_VAL
          and pfm.u32(o, 0) == 0x00BF234A
          and [pfm.u32(o, 4 + i * 4) for i in range(4)] == [0x00, 0xBF, 0x23, 0x4A]
          and "SST39VF6401B datasheet ID" not in t,
          "id=%08x" % pfm.u32(o, 0))
    check("D2. 默认关：CFI 0x02/0x03 镜像 23/4A，QRY=51/52/59，0x27=17，0x28=01",
          pfm.u32(o, 24) == 0x00BF234A
          and pfm.u32(o, 36) == 0x23 and pfm.u32(o, 40) == 0x4A
          and pfm.u32(o, 44) == 0x51 and pfm.u32(o, 48) == 0x17
          and pfm.u32(o, 52) == 1,
          "cfiw=%08x b2=%02x b3=%02x" % (pfm.u32(o, 24), pfm.u32(o, 36),
                                         pfm.u32(o, 40)))

    r_on = pfm.run_prog("r169_on", code, dict(D300_FLASH_SST_ID_6401B="1"))
    o = r_on["out"]
    DATA["on"] = {"id_word": "%08x" % pfm.u32(o, 0),
                  "cfi_word": "%08x" % pfm.u32(o, 24),
                  "id_bytes": ["%02x" % pfm.u32(o, 4 + i * 4) for i in range(4)],
                  "cfi_b2_b3": ["%02x" % pfm.u32(o, 36), "%02x" % pfm.u32(o, 40)],
                  "restore_word": "%08x" % pfm.u32(o, 64)}
    t = r_on.get("txt", "")
    check("D3. 开关开：0x90 ID=0x00BF236D、字节 00 BF 23 6D，厂商高 16 位不变",
          r_on.get("marker") == pfm.MARK_VAL
          and pfm.u32(o, 0) == 0x00BF236D
          and [pfm.u32(o, 4 + i * 4) for i in range(4)] == [0x00, 0xBF, 0x23, 0x6D]
          and (pfm.u32(o, 0) >> 16) == 0x00BF,
          "id=%08x" % pfm.u32(o, 0))
    check("D4. 开关开：CFI 整字 0x00BF236D、b2/b3=23/6D，其它字节 QRY/17/01 不变",
          pfm.u32(o, 24) == 0x00BF236D
          and pfm.u32(o, 28) == 0x00 and pfm.u32(o, 32) == 0xBF
          and pfm.u32(o, 36) == 0x23 and pfm.u32(o, 40) == 0x6D
          and pfm.u32(o, 44) == 0x51 and pfm.u32(o, 48) == 0x17
          and pfm.u32(o, 52) == 1,
          "cfiw=%08x b2=%02x b3=%02x" % (pfm.u32(o, 24), pfm.u32(o, 36),
                                         pfm.u32(o, 40)))
    check("D5. 开关开日志与 0xF0 恢复：含 enabled/dev=236d，退出后 base 恢复固件首字",
          "SST39VF6401B datasheet ID=00BF/236D enabled" in t
          and "dev=236d" in t
          and pfm.u32(o, 20) == pfm.u32(o, 64)
          and pfm.u32(o, 20) == int.from_bytes(pfm.FW_BYTES[0:4], "big"),
          "restore=%08x head4=%02x%02x%02x%02x" % (
              pfm.u32(o, 20), pfm.FW_BYTES[0], pfm.FW_BYTES[1],
              pfm.FW_BYTES[2], pfm.FW_BYTES[3]))

    r_sp = pfm.run_prog("r169_spansion", code,
                        dict(D300_FLASH_SST_ID_6401B="1",
                             D300_FLASH_PROFILE="spansion_gl064a"))
    o = r_sp["out"]
    DATA["spansion_with_flag"] = {"id_word": "%08x" % pfm.u32(o, 0)}
    t = r_sp.get("txt", "")
    check("D6. Spansion profile 同开优先：ID=0x0001227E，无 SST datasheet 日志",
          r_sp.get("marker") == pfm.MARK_VAL
          and pfm.u32(o, 0) == 0x0001227E
          and "SST39VF6401B datasheet ID" not in t
          and "器件 profile=spansion_gl064a" in t,
          "id=%08x" % pfm.u32(o, 0))

    r_off = pfm.run_prog("r169_off", code, dict(D300_FLASH_SST_ID_6401B="0"))
    o = r_off["out"]
    DATA["flag_zero"] = {"id_word": "%08x" % pfm.u32(o, 0),
                         "cfi_word": "%08x" % pfm.u32(o, 24)}
    t = r_off.get("txt", "")
    check("D7. 反事实 SST_ID_6401B=0：ID 回到 0x00BF234A 且无启用日志",
          r_off.get("marker") == pfm.MARK_VAL
          and pfm.u32(o, 0) == 0x00BF234A
          and pfm.u32(o, 24) == 0x00BF234A
          and "SST39VF6401B datasheet ID" not in t,
          "id=%08x" % pfm.u32(o, 0))

    ART.parent.mkdir(parents=True, exist_ok=True)
    ART.write_text(json.dumps({"round": 169, "title": "SST39VF6401B datasheet device ID default-off model", "pass": len(PASSED), "fail": len(FAILED), "checks": CHECKS, "data": DATA}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    total = len(PASSED) + len(FAILED)
    if FAILED:
        print("\nFAIL：%d 项中 %d 项失败，%d 项 PASS" %
              (total, len(FAILED), len(PASSED)), flush=True)
        for name, detail in FAILED:
            print("  - %s%s" % (name, ("  " + detail) if detail else ""),
                  flush=True)
        return 1
    print("\nPASS：R169 SST39VF6401B 官方 ID 默认关模型 %d 项全部成立" %
          len(PASSED), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())