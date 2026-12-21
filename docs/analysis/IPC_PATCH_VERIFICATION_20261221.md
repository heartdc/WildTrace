# IPC 建议补丁构建与回归验证 — 2026-12-21

对象：`cases/ipc_cj_array_null_validation/`（CWE-476；`CJ_WriteByteArray` 对 `data=NULL, len>0` 未校验）。
目标：将 2026-10-17 由原始源文件机械生成的建议补丁 `patch.diff` 从源码审阅推进到构建与回归验证。

## 结论

| 项目 | 结果 |
|---|---|
| 构建 | `out/x86_64_virt`（x86_64_virt，clang 15.0.4）增量重建 `communication/ipc/libcj_ipc_ffi.z.so` 成功 |
| 四组输入矩阵 | case0 `write_error=0`；case1/2 `write_error=1900009` 无崩溃；case3 `write_error=0`；`malformed_matrix=completed_no_crash`，`run_exit=0` |
| 合法数组回归 | 5 字节写入并读回一致（`write_error=0, read_error=0, content_match=1`）；空数组对照 0；基线与补丁库均 PASS |
| 导出符号 | `nm -D` 名单基线 114 / 补丁 114，完全一致（部分地址平移 0x10） |
| 源码还原 | 验证后 `message_sequence_impl.cpp` 还原，sha256 与基线一致；重建基线库哈希与原基线一致 |

## 哈希

| 对象 | sha256 |
|---|---|
| 基线源码 | `f5fbd7c5c8ce2c2e75389d9a5d7feb6292f8a60470da0d7a243ef6c3248d3e47` |
| 补丁源码（构建副本） | `06099abf864831010d53532699199d92278bf78ca94cc24b0a395d78d5b3b40e` |
| 基线库 | `9a05f54e00667603199e0012e877158f0c31747f481339f00094ec0bf0a39f82` |
| 补丁库 | `6208bdbf84b8ce3f147bc1b93bab3a61ed8b976926dbf53ebfea22191b3eccc4` |
| 基线 unstripped | `d9b418f7dbe0a169072fd3ed6d6f760cd64cc6e3466aed3047ff6a7d589383c7` |
| 补丁 unstripped | `97af1d1342fe0958c285aeef3173fdd88c349617846b7fbe1ea80a79204019a0` |

## 边界与后续

- 本验证为团队内部隔离构建验证（自定义 x86_64_virt 配置，无完整产品服务），不构成产品级可达性结论。
- 补丁尚未获上游采纳或官方确认；工单 `OHSA26-092953990` 状态未变更，结果可随后附到工单请求复核。
- 证据与复现命令：`tools/harness/repro/ipc_cj/patch_verification/`；案例记录字段：`cases/ipc_cj_array_null_validation/case.json` 的 `patch_verification`。
