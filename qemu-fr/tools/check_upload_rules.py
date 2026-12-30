#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""check_upload_rules.py — 上传硬性规定闸门（确定性纯函数，零误报口径）。

两条上传硬性规定（2026-12-27 起，见 docs/UPLOAD_RULES.md）：
  1. 每次向 GitHub 提交/推送都必须同步更新 README.md（当前状态段反映最新提交），
     否则视为未完成交付，不得提交。
  2. 任何上传/提交的文件都不得涉及本地主机路径（见 docs/UPLOAD_RULES.md「规定 2 完整口径」）。

用法：
    python3 qemu-fr/tools/check_upload_rules.py             # 提交前：检查待提交集合
    python3 qemu-fr/tools/check_upload_rules.py --mode head # 提交后：检查最近一次提交

退出码：0 两条都满足；1 违反任一条（逐行打印原因）。
"""
import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
from check_local_paths import scan_text  # noqa: E402

REQUIRED_DOC = "README.md"
IGNORE_PREFIX = ".workbuddy/"


def git(*args):
    return subprocess.check_output(["git", *args], text=True).splitlines()


def repo_root():
    return subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], text=True).strip()


def pending_files():
    """待提交集合：已跟踪改动 + 待新增文件（排除忽略前缀）。"""
    changed = git("diff", "--name-only", "HEAD")
    others = git("ls-files", "--others", "--exclude-standard")
    return sorted({f for f in changed + others if not f.startswith(IGNORE_PREFIX)})


def head_files():
    """最近一次提交涉及的文件。"""
    return sorted(set(git("show", "--pretty=", "--name-only", "HEAD")))


def local_path_hits(files):
    """返回 [(file, lineno, rule, matched, line), ...]。"""
    hits = []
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
            for rule, matched in scan_text(line):
                hits.append((f, lineno, rule, matched, line.strip()[:120]))
    return hits


def check_readme_rule(files, mode):
    """规定 1 判定（纯函数）：返回 (消息, 是否通过)。

    - head 模式：HEAD 提交必须包含 README.md；
    - pending 模式：无待提交变更（files 为空，不发生上传）视为通过；
      非空待提交集合仍须包含 README.md。
    """
    if mode == "pending" and not files:
        return "PASS [规定1] pending 集合为空（无待提交变更，无需同步 README）", True
    if REQUIRED_DOC not in files:
        return (f"FAIL [规定1] {mode} 集合缺少 {REQUIRED_DOC}："
                "每次上传必须同步更新 README"), False
    return f"PASS [规定1] {mode} 集合包含 {REQUIRED_DOC}", True


def main():
    parser = argparse.ArgumentParser(description="Upload rules gate")
    parser.add_argument("--mode", choices=("pending", "head"), default="pending")
    mode = parser.parse_args().mode
    os.chdir(repo_root())
    files = head_files() if mode == "head" else pending_files()
    ok = True

    # 规定 1：本次变更（或最近提交）必须包含 README.md（空 pending 无上传动作，放行）
    msg, ok_readme = check_readme_rule(files, mode)
    print(msg)
    if not ok_readme:
        ok = False

    # 规定 2：涉及文件 0 处本地路径
    hits = local_path_hits(files)
    if hits:
        for f, lineno, rule, matched, line in hits:
            print(f"LOCAL_PATH [{rule}] {f}:{lineno}: {matched!r}  ::  {line}")
        print(f"FAIL [规定2] {len(hits)} 处本地路径（上传/提交前必须清空）")
        ok = False
    else:
        print(f"PASS [规定2] 扫描 {len(files)} 个变更文件，0 处本地路径")

    print("UPLOAD-RULES: PASS" if ok else "UPLOAD-RULES: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
