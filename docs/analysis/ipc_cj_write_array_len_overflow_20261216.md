# IPC CJ FFI 写数组容量预检 uint32 回绕（2026-12-16）

## 缺陷

`foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp`：

- `CJ_WriteIntArray`（L411-432）容量预检：L416
  `if (CheckWriteCapacity(BYTE_SIZE_32 * (value.len + 1)))`。
  `value.len` 为 `uint32_t`，括号内 `value.len + 1` 在 32 位无符号回绕：`len=0xFFFFFFFF` 时得 0，
  `CheckWriteCapacity(0)` 直接放行；随后 `for (size_t i = 0; i < value.len; i++) nativeParcel_->WriteInt32(value.data[i])`
  从 `value.data` 读至 `i=UINT32_MAX`（越界读）。
- 同族同形：`CJ_WriteByteArray` L372（`BYTE_SIZE_8 * (value.len + 1)`）、`CJ_WriteShortArray` L394、
  `CJ_WriteBooleanArray` L504、`CJ_WriteCharArray` L526。

## 真库复现

- 真库：`out/x86_64_virt/communication/ipc/libcj_ipc_ffi.z.so`。
- 步骤：`id = FfiRpcMessageSequenceImplCreate()`；`CJIntArray arr = {data=两页 mmap 首可读写页最后 4 字节, len=0xFFFFFFFF}`；
  调用 `FfiRpcMessageSequenceImplWriteIntArray(id, arr, &err)`。
- 结果：随树库开启 `libclang_rt.ubsan_minimal`，`incl %eax` 溢出立即触发
  `__ubsan_handle_add_overflow_minimal_abort`（stderr `ubsan: add-overflow`），SIGILL run_exit=132；
  gdb rip 映射 `libclang_rt.ubsan_minimal.so` offset `0x23f8`，栈返址映射 `libcj_ipc_ffi.z.so` offset `0x21b12`；
  反汇编 `CJ_WriteIntArray`（0x21a30）确认 `21a50 incl %eax; 21a52 je 21b0d; 21b0d callq __ubsan_handle_add_overflow_minimal_abort@plt`；
  addr2line 0x21b14 → `message_sequence_impl.cpp:416`。
  无 UBSan 的生产构建中 `eax=0` → `CheckWriteCapacity(0)` 放行 → 循环读取 `data[1]` 落在 PROT_NONE 页。
- control：`len=2` 栈数组 `{0x11223344,0x55667788}` → 返回 err=0，exit=0。
- 证据：`tools/harness/repro/ipc_cj_write_array_len_overflow/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1 b680c019 / v5.0 7b0ed563：`message_sequence_impl.cpp` raw 404（CJ FFI 未引入）→ not_affected。
- v5.1 bce8901a（42841B）、v6.0 0b8767a2（43320B）、v7.0 81236e7b（43767B）、master a7ebe7f5（43754B）：
  L416 及同族 L372/394/504/526 均为 `* (value.len + 1)`，无整数提升/上限判断 → affected。

## 修复

五处预检把 `value.len + 1` 提升到 `size_t`：`* (static_cast<size_t>(value.len) + 1)`（见
`cases/ipc_cj_write_array_len_overflow/patch.diff`）。
