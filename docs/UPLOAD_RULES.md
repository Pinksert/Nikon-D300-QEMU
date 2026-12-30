# 上传硬性规定（强制，写死）

> 生效日期：2026-12-27
> 适用范围：每次向 `Pinksert/Nikon-D300-QEMU` 提交 / 推送 / 上传的任何变更（含定时任务自动提交）
> 统一校验：`python3 qemu-fr/tools/check_upload_rules.py`（退出码 0 才允许提交/上传）
> 本文合并了原 `docs/NO_LOCAL_PATHS.md` 的全部细则（2026-12-29）；规定 2 的完整口径、替代写法、豁免与清理记录统一维护于此。

## 规定 1：每次上传必须同步更新 README（写死）

**每一次向 GitHub 提交或推送，都必须同时更新 `README.md` 的「当前状态」段**，使首页反映最新提交与主线结论；未同步更新 README 的变更视为未完成交付，不得提交。

- 更新范围：`README.md`（及对应 `README.en.md`）的「当前状态 / Current status」段，写明最新轮次、核心改动与验证结论；同步维护文档索引中的报告/探针计数。
- 遵循「README 不随轮次膨胀」约定：只改当前状态段与计数，不逐轮追加长段落；逐轮进展见 [`progress-log.md`](progress-log.md)。
- 校验：`check_upload_rules.py` 检查待提交集合（或 `--mode head` 检查最近提交）是否包含 `README.md`，缺失即 `FAIL [规定1]` 并拦截（rc=1）。pending 模式下若待提交集合为空（无任何已跟踪改动或未跟踪文件，不发生上传），视为无上传动作直接放行；`--mode head` 始终严格检查最近提交。

## 规定 2：任何上传文件不得涉及本地路径（写死）

**任何上传或提交到本仓库的文件都不得涉及本地主机路径。** 不得出现指向本机具体位置的绝对路径或私有环境标识，包括但不限于：

- Windows 盘符绝对路径（如 `<盘符>:\...`、`<盘符>:/...`）；
- WSL / Linux 挂载或家目录绝对路径（如 `/mnt/<盘符>/...`、`/home/<用户名>/...`）；
- 以 `~` 开头的本机具体工作目录；
- 私有用户名、本机工作区目录名、本机安装目录名等环境标识。

### 统一替代写法

| 场景 | 允许写法 |
|---|---|
| 仓库内文件 | 仓库相对路径（`qemu-fr/tools/gate_all.sh`、`data/A3000111.bin`） |
| 仓库根 / 工作区 | 通用占位符 `<REPO>`、`<WORKSPACE>` |
| 临时工作目录 | 可移植环境变量或 `<WORK>`（如 `$HOME/<WORK>`，仅用可移植变量、不写死用户名与具体目录名） |
| QEMU 二进制 | 环境变量 `$QEMU` / `QEMU=`、PATH 中的 `qemu-system-fr`、或 `<QEMU_BUILD>` |
| 其它本机位置 | `<HOME>`、`<TEMP>`、`<FONTS>`、`<DOWNLOAD>`、`<GIT_INSTALL_ROOT>` 等尖括号占位符 |

### 豁免（非本地主机路径）

- 客户机固件内的 FAT32 路径（如 `A:\B3000111.BIN`）：这是固件内存中的字符串与取证对象，不是本机文件系统路径。
- 代码中的转义序列与正则片段（如 `except Exception as e:\n`、`OBJD-T:\s*`）：非文件路径。
- 可移植环境变量拼接的项目约定工作目录（如 `$HOME/d300work/...`、`os.path.expanduser("~")`）：不含用户名、盘符或绝对磁盘位置，任何克隆者都可用 `D300_WORK` / `QEMU` / `BIOS` 等环境变量覆盖，因此不构成「本地路径」泄漏。
- 校验：`check_upload_rules.py` 复用 `check_local_paths.py` 的确定性扫描，检出即 `FAIL [规定2]` 并拦截（rc=1）。

## 执行方式

提交前（两条一起校验）：

```bash
python3 qemu-fr/tools/check_upload_rules.py
```

提交后复核最近一次提交：

```bash
python3 qemu-fr/tools/check_upload_rules.py --mode head
```

两条均 `PASS` 才允许 `git push`。其中规定 2 也可单独运行确定性扫描脚本 `qemu-fr/tools/check_local_paths.py`（默认扫描已跟踪与未跟踪的待提交文件）：

```bash
python3 qemu-fr/tools/check_local_paths.py
```

- 输出 `PASS: ... 0 处本地路径` → 可提交/上传；
- 输出 `FAIL: N 处本地路径` → 逐行给出 `文件:行号:片段`，须清空后重跑至 PASS。

可选：把统一闸门安装为本地 pre-commit 钩子自动拦截：

```bash
printf '#!/bin/sh\nexec python3 qemu-fr/tools/check_upload_rules.py\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

## 历史文件清理记录（2026-12-27）

对当时已跟踪的 1538 个文件全量扫描，检出 374 个文件、896 处本地主机路径，全部替换为相对路径或通用占位符；复扫恢复到 0 处。规则与拦截脚本同步入库，作为后续所有上传的硬性约束。

## 来源

2026-12-27 用户明确要求：「每次更新上传到 GitHub 都是更新 README，写死在规定里面」以及「确保不上传任何本地路径」。两条均固化为强制闸门，适用于人工与每小时定时任务的所有提交。2026-12-29 将原 `docs/NO_LOCAL_PATHS.md` 合并入本文件统一维护。
