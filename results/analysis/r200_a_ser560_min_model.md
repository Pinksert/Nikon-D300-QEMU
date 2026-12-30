# Round 200：A 侧 `0x560..0x567` 默认关最小串行回显模型与上游可达性核验

基线：Pinksert/Nikon-D300-QEMU `main` @ `45781f1`；输入补丁 `r200_a_ser560_min_model.patch`。
构建：`ninja -C "$HOME/qemu/build-fr" -j12 qemu-system-fr`（`-Werror`）rc=0、0 告警。
探针：`qemu-fr/tools/probe_r200_a_ser560_min_model.py` **9 PASS / 0 FAIL**，工件 `results/analysis/artifacts/r200_a_ser560_min_model/r200_a_ser560_min_model.json`。

## 1. 模型契约（默认关 `D300_A_SER560=1`）
在 `nikon_d300.c` 新增 `D300ASer560`，于 A 低页 `0x560..0x567` 注册 8 字节高优先级（prio 3）重叠窗口，大端 1/2 字节访问，自带 `qemu_register_reset`。四个环境变量：

| 变量 | 含义 |
| --- | --- |
| `D300_A_SER560` | 总开关，默认关；不建窗口，默认逐字节零改动 |
| `D300_A_SER560_DELAY_US` | 写 `[0x566]`/`[0x567]` 后到 `vec 0x25` 的延迟，默认 200 us，钳位 `1..1000000` |
| `D300_A_SER560_NACK` | 置位时 timer 回调置 `[0x560].bit3`（`0x08`）走 `0xA93AE` ERROR/NACK→`set_flg(4,0x400)`；默认清 bit3 并置 bit4（`0x10`）走正常回显路径 |
| `D300_A_SER560_LOG` | 输出有限条 `FR-A-SER560` banner/TX/vec 日志（前 32 条） |

固件契约（R182/R189）：开机 `0xA8212..0xA8242` 同装 vec `0x25` 槽 `[0x3F07C]=0xA93AE` 与 vec `0x11` 槽 `[0x3F020]=0xA9560`，写 `[0x560]=0x80`、`[0x561]=0x00`、`[0x564..565]=[0x41836]`、`[0x562]|=0x80`；`0xA93AE` 先 `&=0xEF` 清 bit4，再以 `btstl #8`（掩码 `0x08`=bit3）为门，bit3=1 才置 bit7 并 `set_flg(4,0x400)`。回调经 `fr_request_irq(env_a, 0x25, 0x17)` 投递，仅在固件写数据寄存器 `[0x566]`/`[0x567]` 后触发，不自发写客户机 RAM、不伪造 flag/IRQ。

## 2. 实测（g4b + `D300_A_D582=1` + `D300_A_DMA208=1` 底座，30 s × 3 + 5 s 对照）
| 运行 | banner | `0x080DDA` / `0xA93AE` | `[0x560..567]` STW | `[0x566]` TX 写 |
| --- | --- | --- | --- | --- |
| `r200_off`（30 s，默认关） | 0 | 0 / 0 | 20 笔（开机 `0xA81CC..0xA8242`） | 0 |
| `r200_echo`（30 s，`_SER560=1`） | `nack=0` | 0 / 0 | 20 笔（同上） | 0 |
| `r200_nack`（30 s，`_SER560=1 _NACK=1`） | `nack=1` | 0 / 0 | 20 笔（同上） | 0 |
| `r200_off5`（5 s 默认关） | 0 | 0 / 0 | 20 笔 | 0 |

四组 `phase=spi` / `error=None`，`b_count=580/580/580/189`。开机 `0xA822E` 写 `0x80` 作为非恒真正对照，排除监控通道空日志假阴性。

## 3. 结论与边界
- **模型已就位且默认关零影响**：开模型仅有 `FR-A-SER560: enabled` banner 差异，没有自发 IRQ；`_NACK` 只改变未来 TX 后的 bit3/bit4 结果。
- **P1 上游仍未闭环**：30 s 自然链内四组全窗 **0 笔 `[0x566]` 写**，固件仅执行开机初始化 `0xA81CC..0xA8242`，未到达 vec `0x11` 逐字节状态机 `0xA9560`，因此 `D300_A_SER560` 的回调条件（数据寄存器写）在自然启动链中尚未满足；**不宣称 P1 自然打通**。
- 真机对端身份与 `[0x560].bit3` 语义（完成标志 vs NACK/错误）仍未证；`D300_A_SER560` 是默认关的最小回环模型入口，不是硅级规格证明。未跑全量 `gate_all.sh`。

复现：
```bash
cd <REPO>
ninja -C "$HOME/qemu/build-fr" -j12 qemu-system-fr
python3 -u qemu-fr/tools/probe_r200_a_ser560_min_model.py
```
