# IPC 建议补丁构建与回归验证（2026-12-21）

对象：`cases/ipc_cj_array_null_validation/`（CWE-476，`CJ_WriteByteArray` 对 `data=NULL, len>0` 未校验）。
目的：把 2026-10-17 生成的建议补丁 `patch.diff` 从“仅源码审阅”推进到“已构建、已重跑、已对照”。

## 环境与边界

- 构建目录：`/home/beichen/oh/out/x86_64_virt`，`x86_64_virt` 配置，clang 15.0.4 预置工具链。
- 源码基线：`foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp`（IPC 提交 `edc6f3ab`）。
- 构建方式：仅在该工作区临时应用 `patch.diff`，用 ninja 增量目标 `communication/ipc/libcj_ipc_ffi.z.so` 重建；验证后源文件已还原，并重建基线库作为对照。
- 口径：团队内部隔离构建验证；自定义 x86_64_virt 配置，无完整产品服务；未获上游采纳或官方确认。

## 关键哈希

| 项目 | sha256 |
|---|---|
| 基线源码 `message_sequence_impl.cpp` | `f5fbd7c5…24d3e47`（完整见 `baseline.sha256`） |
| 补丁源码（构建副本） | `06099abf…5b3b40e` |
| 基线 `libcj_ipc_ffi.z.so` | `9a05f54e…0a39f82` |
| 补丁 `libcj_ipc_ffi.z.so` | `6208bdbf…3eccc4` |
| 基线 unstripped | `d9b418f7…89383c7` |
| 补丁 unstripped | `97af1d13…204019a0` |

在本次实验的构建环境与工具链配置下，还原源码后重建得到的基线产物 SHA-256 摘要与原始基线产物一致（`9a05f54e…`），表明此次基线恢复与重建结果具有字节级一致性；该结果支持当前环境下的构建一致性，尚不能直接推导为跨设备、跨环境的普遍可复现性。完整值见 `baseline.sha256` / `patched.sha256`。

## 实验结果

### 1. 四组输入矩阵（`run.sh`，同一 PoC/同一加载方式）

| 用例 | 基线库 | 补丁库 |
|---|---|---|
| case 0 `data=NULL,len=0` | `write_error=0` | `write_error=0` |
| case 1 `data=NULL,len=1` | SIGSEGV，`run_exit=139` | `write_error=1900009`，无崩溃 |
| case 2 `data=NULL,len=64` | 未执行（进程已中止） | `write_error=1900009`，无崩溃 |
| case 3 `valid,len=1` | 未执行（进程已中止） | `write_error=0` |
| 结束状态 | 矩阵中止 | `malformed_matrix=completed_no_crash`，`run_exit=0` |

`1900009` = `errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR`（`ipc_utils_ffi.h` 枚举第 10 项）。

### 2. 合法数组写入/读回回归（`valid_roundtrip.c`）

同一客户端分别在基线库与补丁库上运行，结果均 PASS：

- `valid_write len=5 write_error=0`
- `valid_readback len=5 read_error=0 content_match=1`
- `null_len0_control write_error=0`

### 3. 导出符号与 ABI

- `nm -D --defined-only` 导出符号名单：基线 114 项、补丁 114 项，名单完全一致（`exports.diff` 为空）。部分符号地址因新增分支平移 0x10；`CJByteArray` 结构不变。
- 未修改头文件、函数签名或其他函数。

## 证据文件索引

- `baseline_matrix_run.log` / `patched_matrix_run.log`：修复前后四组输入矩阵日志。
- `baseline_regression.log` / `patched_regression.log`：合法数组写入/读回回归日志。
- `baseline_exports.txt` / `patched_exports.txt` / `exports.diff`：导出符号对照。
- `baseline.sha256` / `patched.sha256`：源码与库哈希。
- `libcj_ipc_ffi.patched.z.so` / `libcj_ipc_ffi.patched.unstripped.z.so`：补丁版构建产物（用于复核；基线产物由还原源码重建，哈希与原库一致）。

## 复现命令（WSL，以仓库路径替换）

```bash
# 应用补丁并重建（构建工作区）
cd /home/beichen/oh && patch -p1 < .../cases/ipc_cj_array_null_validation/patch.diff
ninja -C out/x86_64_virt communication/ipc/libcj_ipc_ffi.z.so
# 四组输入矩阵
bash .../tools/harness/repro/ipc_cj/run.sh
# 合法数组写入/读回回归
bash .../tools/harness/repro/ipc_cj/run_valid_roundtrip.sh "$PWD/out/x86_64_virt/communication/ipc/libcj_ipc_ffi.z.so"
# 还原
cd /home/beichen/oh && patch -R -p1 < .../cases/ipc_cj_array_null_validation/patch.diff
```

> 本目录中的 `run.sh` 为原有基线脚本；补丁版矩阵复用了同一脚本（当时 `out` 中库为补丁版），未改动其内容。

## 结论边界

- ✅ 补丁在相同工具链、相同 `x86_64_virt` 配置下编译通过；四组输入不再崩溃，异常输入返回既有错误码。
- 兼容性（本次检查范围内）：补丁前后导出符号集合一致（114/114），公开接口定义与 `CJByteArray` 布局未变，已有正常功能回归用例通过；未发现所检查范围内的兼容性变化，其他运行环境及调用场景尚未全面评价。
- ⚠️ 该验证仅覆盖本构建、本隔离环境与该输入矩阵；不构成产品级可达性结论，也不等于上游采纳或漏洞奖励计划确认。
- 工单 `OHSA26-092953990` 状态未在本轮变更（报告引用口径仍为截至 2026-10-20 评审中；补丁验证结果可随后提交给工单）。
