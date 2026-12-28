# Round 96：µITRON 3.0 / RealOS syscall ABI 与 ErrorCode 语义核对（依据 nikon-firmware-tools，默认关）

> 日期：2026-12-28
> 基线：Round 95（`2fbc3b1`）
> 性质：依据其他开源项目一手实现补全默认关模型层，默认路径逐字节零改动、不破坏既有 71 维 gate

## 1. 一手依据与选点

依据 [`docs/d300-open-source-references.md`](../../docs/d300-open-source-references.md) §1 第一梯队其他开源项目 `simeonpilgrim/nikon-firmware-tools`（`Java/Emulator`），闭环该表标注的「② uITRON/Softune 调度与 syscall 语义尚未落地」边界（① 44 向量 + 58 syscall 交叉校验已由 Round 69 落地）：

- `com/nikonhacker/itron/fr/FrSysCallEnvironment.java`：`BASE_ADDRESS_SYSCALL = 0xFFFFFF00`、`pk_robj = BASE + 0x20 = 0xFFFFFF20`；`0x1F40 INT #0x40` / `0xE0FF HALT`；`R12 = BinaryArithmetics.signExtend(8, syscallNumber)`、`R4`/`R5` 为前两参数；返回值 `ErrorCode.fromFrValue(R12)`；遵循 µITRON 3.0 规范。
- `com/nikonhacker/itron/fr/ITron3.java`：6 个 8 位服务号 `REF_TSK=0xEC`、`REF_SEM=0xCC`、`REF_FLG=0xD4`、`REF_MBX=0xC4`、`SET_FLG=0xD0`、`CLR_FLG=0xD1`（sign-extend 后与本地 `data/realos-systemcalls.properties` 服务号逐条吻合）。
- `com/nikonhacker/itron/ErrorCode.java`：23 条 FR 错误码与 Tx 码，`fromFrValue` 线性查找首个匹配；`Constants.NONE = 0x11111111` 被 8 个错误共用，故首匹配为 `E_SYS(-5)`。
- `disassembly/fr/realos-systemcalls.properties`：58 条服务号/签名，与本地 `data/realos-systemcalls.properties` 及 Round 69 oracle `syscalls.json` 逐条一致。

**关键发现（R12 数值空间重叠）**：`R12` 在调用前是 8 位有符号服务号 sign-extend，返回后是 `ErrorCode.frValue`。`0xFFFFFFEC` 既是 `sys_ref_tsk` 服务号又是 `E_RSFN(-10)` 错误码，`0xFFFFFFCC` 既是 `sys_ref_sem` 服务号又是 `E_NOEXS(-42)` 错误码；因此不能仅凭 R12 数值区分语义，须结合调用阶段与寄存器签名。

## 2. 实现（`qemu-fr/target/fr/d300_itron_abi.c/.h`）

新增默认关纯函数层 `D300_ITRON_ABI=1`（静态缓存 `getenv`，不在热路径反复查询）：
- `d300_itron_abi_svc` / `svc_low`：`signExtend(8, n)` 与低 8 位反解；
- `d300_itron_abi_svc_name`：58 条服务号 -> 服务名表（与三方 properties 逐条一致）；
- `d300_itron_abi_is_itron3_svc`：`ITron3.java` 显式声明的 6 个服务号；
- `d300_itron_abi_err_from_fr` / `err_to_fr`：23 条 `ErrorCode` 声明顺序线性首匹配与反查（未匹配返回 `-999`）；
- `d300_itron_abi_svc_err_overlap`：服务号/错误码数值空间重叠判定；
- `d300_itron_abi_pk_robj` / `int40_opcode` / `halt_opcode`；
- `d300_itron_abi_on_eit`：`fr_eit_ex` 在 `vec==0x40` 入口只读调用（`_LOG=1` 输出 `FR-ITRON-ABI` 行含 `svc/svc8/err_as_fr/overlap` 与 `r4..r7`）；
- `d300_itron_abi_selftest`：8 组自检（常量、signExtend、6 服务号、关键错误码、NONE 首匹配、重叠反事实、23 条往返、58 服务号表），输出 `FR-ITRON-ABI-TEST ... PASS|FAIL`。

接线：`target/fr/meson.build` 加入 `d300_itron_abi.c`；`target/fr/fr_ops.h` 的 `fr_eit_ex` 调用 `d300_itron_abi_on_eit(env, vec)`；`hw/fr/nikon_d300.c` 在 `d300_a_init`/`d300_b_init` 均挂接 `_SELFTEST` 触发。仅诊断输出，不改客户机内存、不接管内核等待队列/中断仲裁、不伪造 IRQ。

## 3. 验证结果

- `bash tools/wsl_build.sh`（`-Werror`）：`d300_itron_abi.c`、`nikon_d300.c`、`helper.c` 重编 + 链接全绿。
- 探针 [`probe_r96_itron_abi.py`](../../qemu-fr/tools/probe_r96_itron_abi.py) **15 PASS / 0 FAIL**，artifact `results/analysis/artifacts/r96_itron_abi/r96_itron_abi.json`：
  - 静态 8：C/H 锚点、fr_eit_ex 接线 + meson + 自检、中英 env 文档、58 服务号表与三方 properties 逐条一致、`ITron3.java` 6 服务号归属、signExtend 与 23 条 ErrorCode 独立重放、重叠反事实；
  - 动态 7：`d300-a`/`d300-b` 自检 `FR-ITRON-ABI-TEST PASS (fails=0)`；`d300-b` 自然启动（CF+DISPATCH+TIMER_TICK）产生数百条 `vec 0x40` 诊断，覆盖 ≥5 种已命名服务（实测 `sys_set_flg`/`sys_clr_flg`/`sys_wai_flg`/`sys_pol_flg`/`sys_twai_flg`/`sys_wai_sem`/`sys_sig_sem`/`sys_ref_tsk`/`sys_sta_tsk`/`sys_chg_pri`/`sys_dly_tsk`/`sys_get_tid`/`sys_tslp_tsk`/`sys_set_tim` 等 14 种），全部行按独立 Python 表逐行重放 0 失配，并存在 `overlap=1` 实证（`sys_ref_tsk`）；默认关 0 行零改动反事实。
- 按约定普通轮次不跑全量 `gate_all.sh`（96 < 123）。

## 4. 仍开放边界

- 本层仅做 syscall ABI/错误码规格核对与诊断，不接管 RealOS 等待队列/调度器、不修改 R12 返回错误码、不伪造上游外设事件；`FrSysCallEnvironment` 的 `REF_TSK`/`REF_SEM`/`REF_FLG`/`REF_MBX` 结果结构读取（`pk_robj+0/+4/+8` 三字段）尚未与真实内核对象内存动态绑定。
- `nikon-firmware-tools` ②③ 中的 USB/PTP 抓包解析与固件校验仍为待选；本轮闭环 ② 的 µITRON syscall ABI 与错误码语义部分。

## 5. 复现命令

```bash
wsl.exe bash -lc 'cd <REPO>/qemu-fr && bash tools/wsl_build.sh'
wsl.exe bash -lc 'cd <REPO> && python3 qemu-fr/tools/probe_r96_itron_abi.py'
python3 qemu-fr/tools/check_upload_rules.py
```
