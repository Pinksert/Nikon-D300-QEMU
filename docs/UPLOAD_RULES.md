# 上传硬性规定（强制，写死）

> 生效日期：2026-12-27
> 适用范围：每次向 `Pinksert/Nikon-D300-QEMU` 提交 / 推送 / 上传的任何变更（含定时任务自动提交）
> 强制校验：`python3 qemu-fr/tools/check_upload_rules.py`（退出码 0 才允许提交/上传）

## 规定 1：每次上传必须同步更新 README（写死）

**每一次向 GitHub 提交或推送，都必须同时更新 `README.md` 的「当前状态」段**，使首页反映最新提交与主线结论；未同步更新 README 的变更视为未完成交付，不得提交。

- 更新范围：`README.md`（及对应 `README.en.md`）的「当前状态 / Current status」段，写明最新轮次、核心改动与验证结论；同步维护文档索引中的报告/探针计数。
- 遵循「README 不随轮次膨胀」约定：只改当前状态段与计数，不逐轮追加长段落；逐轮进展见 [`progress-log.md`](progress-log.md)。
- 校验：`check_upload_rules.py` 检查待提交集合（或 `--mode head` 检查最近提交）是否包含 `README.md`，缺失即 `FAIL [规定1]` 并拦截（rc=1）。

## 规定 2：任何上传文件不得涉及本地路径（写死）

**任何上传或提交到本仓库的文件都不得涉及本地主机路径。** 详见 [`NO_LOCAL_PATHS.md`](NO_LOCAL_PATHS.md) 的完整口径与替代写法。

- 禁止：Windows 盘符绝对路径、WSL `/mnt/<盘符>/` 与 `/home/<用户名>/`、`~/` 本地工作目录、私有用户名/本机工作区目录名等。
- 豁免：客户机固件内 `A:\B3000*.BIN`、可移植变量 `$HOME/d300work`、代码转义/正则片段。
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

两条均 `PASS` 才允许 `git push`。可选：安装为本地 pre-commit 钩子自动拦截：

```bash
printf '#!/bin/sh\nexec python3 qemu-fr/tools/check_upload_rules.py\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

## 来源

2026-12-27 用户明确要求：「每次更新上传到 GitHub 都是更新 README，写死在规定里面」以及「确保不上传任何本地路径」。两条均固化为强制闸门，适用于人工与每小时定时任务的所有提交。
