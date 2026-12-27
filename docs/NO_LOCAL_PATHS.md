# 上传文件禁止本地路径（强制规定）

> 本规定是 [`UPLOAD_RULES.md`](UPLOAD_RULES.md) 两条上传硬性规定中的「规定 2」；「规定 1」要求每次上传必须同步更新 `README.md`。两条统一由 `qemu-fr/tools/check_upload_rules.py` 校验。
> 生效日期：2026-12-27
> 适用范围：本仓库所有已上传 / 已提交 / 待提交文件（代码、脚本、文档、报告、日志、JSON 工件、模板等）
> 强制校验：`python3 qemu-fr/tools/check_local_paths.py`（退出码 0 才允许上传/提交）

## 规定

**任何上传或提交到本仓库的文件都不得涉及本地主机路径。** 不得出现指向本机具体位置的绝对路径或私有环境标识，包括但不限于：

- Windows 盘符绝对路径（如 `<盘符>:\...`、`<盘符>:/...`）；
- WSL / Linux 挂载或家目录绝对路径（如 `/mnt/<盘符>/...`、`/home/<用户名>/...`）；
- 以 `~` 开头的本机具体工作目录；
- 私有用户名、本机工作区目录名、本机安装目录名等环境标识。

## 统一替代写法

| 场景 | 允许写法 |
|---|---|
| 仓库内文件 | 仓库相对路径（`qemu-fr/tools/gate_all.sh`、`data/A3000111.bin`） |
| 仓库根 / 工作区 | 通用占位符 `<REPO>`、`<WORKSPACE>` |
| 临时工作目录 | 可移植环境变量或 `<WORK>`（如 `$HOME/<WORK>`，仅用可移植变量、不写死用户名与具体目录名） |
| QEMU 二进制 | 环境变量 `$QEMU` / `QEMU=`、PATH 中的 `qemu-system-fr`、或 `<QEMU_BUILD>` |
| 其它本机位置 | `<HOME>`、`<TEMP>`、`<FONTS>`、`<DOWNLOAD>`、`<GIT_INSTALL_ROOT>` 等尖括号占位符 |

## 豁免（非本地主机路径）

- 客户机固件内的 FAT32 路径（如 `A:\B3000111.BIN`）：这是固件内存中的字符串与取证对象，不是本机文件系统路径。
- 代码中的转义序列与正则片段（如 `except Exception as e:\n`、`OBJD-T:\s*`）：非文件路径。
- 可移植环境变量拼接的项目约定工作目录（如 `$HOME/d300work/...`、`os.path.expanduser("~")`）：不含用户名、盘符或绝对磁盘位置，任何克隆者都可用 `D300_WORK` / `QEMU` / `BIOS` 等环境变量覆盖，因此不构成"本地路径"泄漏。

## 执行方式

提交/上传前运行（默认扫描已跟踪与未跟踪的待提交文件）：

```bash
python3 qemu-fr/tools/check_local_paths.py
```

- 输出 `PASS: ... 0 处本地路径` → 可提交/上传；
- 输出 `FAIL: N 处本地路径` → 逐行给出 `文件:行号:片段`，须清空后重跑至 PASS。

可选：把该检查安装为本地 pre-commit 钩子以自动拦截：

```bash
printf '#!/bin/sh\nexec python3 qemu-fr/tools/check_local_paths.py\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

## 历史文件清理记录（2026-12-27）

对当时已跟踪的 1538 个文件全量扫描，检出 374 个文件、896 处本地主机路径，全部替换为相对路径或通用占位符；复扫恢复到 0 处。规则与拦截脚本同步入库，作为后续所有上传的硬性约束。
