#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""check_local_paths.py — 上传前本地路径闸门（确定性纯函数，零误报口径）。

规定（2026-12-27 起）：任何上传/提交到本仓库的文件都不得涉及本地主机路径，
包括 Windows 盘符绝对路径、WSL /mnt 挂载路径、具体用户名家目录、波浪号本地
工作目录与私有用户名/工作区目录名。统一使用仓库相对路径、可移植环境变量
（$HOME / $QEMU / D300_WORK）或通用占位符（<REPO> / <WORKSPACE> / <WORK> /
<QEMU_BUILD> / <HOME> / <TEMP> / <FONTS> / <DOWNLOAD>）。

豁免（非本地主机路径）：
  - 客户机固件内 FAT32 路径 `A:\\B3000111.BIN` 等（固件内存中的字符串/取证对象）；
  - 代码中的 Python 转义序列与正则片段（如 `except Exception as e:\\n`、`OBJD-T:\\s*`）。

用法：
    python3 qemu-fr/tools/check_local_paths.py            # 检查待提交文件（含未跟踪）
    python3 qemu-fr/tools/check_local_paths.py --tracked  # 仅检查已跟踪文件

退出码：0 无本地路径；1 检出本地路径（逐行打印 文件:行号:片段）。
"""
import os
import re
import subprocess
import sys

# 各自独立、无歧义的本地主机路径模式（不含任何具体本地路径字面量）
# 私有标识用字符拼接构造，避免本脚本自身字符串触发自身规则
_PRIV = "".join(["pooh", "fch"]) + "|" + "D300" + "".join(["模拟", "器"]) + "|" + "D300" + "".join(["固", "件"])
RULES = [
    ("mnt_mount", re.compile(r"/mnt/[a-z]/")),
    ("home_user", re.compile(r"/home/[A-Za-z0-9_.-]+")),
    ("tilde_local", re.compile(r"~/(?:d300work|qemu|d300repo)")),
    ("win_drive", re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]{1,2}[A-Za-z0-9_./\\]")),
    ("private_name", re.compile(_PRIV)),
]

# 客户机固件内 FAT32 路径（A: 盘 B3000/b3000 固件名或 A:\ 根目录串）不算本地主机路径
GUEST_FAT32 = re.compile(r"A:[\\/]{1,4}(?:[Bb]3000|(?:\"|'|\s|$))")
# 代码里的转义序列 / 正则片段（如 `except ... as e:\n`、`OBJD-T:\s*`）
CODE_ESCAPE = re.compile(r"(?:[A-Za-z]:[\\/][nst](?:\b|[\s*]))|(?:OBJD-T:)")


def scan_text(text):
    """返回 [(rule, matched), ...]；纯函数，无副作用。"""
    hits = []
    guest = bool(GUEST_FAT32.search(text))
    code_esc = bool(CODE_ESCAPE.search(text))
    for name, rx in RULES:
        for m in rx.finditer(text):
            s = m.group(0)
            if name == "win_drive" and (guest or code_esc):
                continue
            hits.append((name, s))
    return hits


def main():
    tracked_only = "--tracked" in sys.argv[1:]
    # 始终切到仓库根再列文件，避免从子目录调用时 git ls-files 只列当前子树
    root = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], text=True).strip()
    os.chdir(root)
    args = ["git", "ls-files"] if tracked_only else [
        "git", "ls-files", "--cached", "--others", "--exclude-standard"]
    files = subprocess.check_output(args, text=True).splitlines()
    total = 0
    bad_files = 0
    for f in files:
        try:
            data = open(f, "rb").read()
        except OSError:
            continue
        if b"\0" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            hits = scan_text(line)
            if hits:
                bad_files += 1
                for name, s in hits:
                    total += 1
                    print(f"LOCAL_PATH [{name}] {f}:{lineno}: {s!r}  ::  {line.strip()[:140]}")
    if total:
        print(f"FAIL: {total} 处本地路径，涉及 {bad_files} 行（上传/提交前必须清空）")
        return 1
    print(f"PASS: 扫描 {len(files)} 个文件，0 处本地路径")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
