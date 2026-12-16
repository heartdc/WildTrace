# UDMF CJ record SetDetails 空 head 解引用（2026-12-16）

## 缺陷

`foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp`：

- L109-128 `FfiUDMFFileSetDetails`：仅校验 `record.keys.size == record.values.size`（L111），
  随后 L121-125 直接 `std::string key{record.keys.head[i]}; std::string value{record.values.head[i]};`，未检查
  `keys.head` / `values.head` 是否为空；
- L183-202 `FfiUDMFTextSetDetails` 同形。

## 真库复现

- 真库：`out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so`。
- 步骤：`FfiUDMFUnifiedRecordConstructorwithOnlyType("general.file")` → id=1；
  传 `CRecord{keys={nullptr,1}, values={nullptr,1}}` 调用 `FfiUDMFFileSetDetails`。
- 结果：trigger SIGSEGV（run_exit=139），gdb PC 映射 libcj_unified_data_channel_ffi.z.so file offset `0x1c681`，
  llvm-addr2line 符号化为 `FfiUDMFFileSetDetails.cfi` `unified_record_ffi.cpp:122`；
  control（keys={"k"}, values={"v"}）返回 0，exit=0。
- 证据：`tools/harness/repro/udmf_record_details_null_head/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1 / v5.0：`interfaces/cj/src/unified_record_ffi.cpp` 不存在（raw 404）→ not_affected。
- v5.1：同一文件 1863B，仅含 Constructor/withType/GetType/GetValue，无 SetFileDetails/SetTextDetails → not_affected。
- v6.0：8955B，L109/L183 函数与 L122/L196 head[i] 循环都在 → affected。
- v7.0（f6587826）：8955B，同形 → affected。
- master 770f3433（2026-12-16 复核 raw）：9054B，L109/L183 与 L122/L196 仍未判空 → affected，未见上游修复。

## 修复

在 size 一致性检查之后加 head 判空并返回 ERR_INIT_FAILED；循环内对 key/value 元素判空（见
`cases/udmf_record_details_null_head/patch.diff`）。
