# UDMF CJ record null type 构造后 GetType 空指针（2026-12-16）

## 缺陷

`foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp` L41-48
`FfiUDMFUnifiedRecordConstructorwithOnlyType` 与
`unified_record_impl.cpp` L161-166 / L243-254：

- `!type` 时 `CUnifiedRecord(const char*)` 仅 LOGE 后 return，`unifiedRecord_` 保持空 shared_ptr；
  但 `FFIData::Create<CUnifiedRecord>(type)` 仍成功并返回有效 id；
- `FfiUDMFUnifiedRecordGetType(id)` → `CUnifiedRecord::GetType()` L245
  `this->unifiedRecord_->GetType()` 对空指针解引用 → SIGSEGV。

## 真库复现

- 真库：`out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so`。
- 步骤：`FfiUDMFUnifiedRecordConstructorwithOnlyType(nullptr)` → id=1；调用 `FfiUDMFUnifiedRecordGetType(1)`。
- 结果：trigger SIGSEGV（run_exit=139）；gdb PC 映射 file offset `0x1b2af` → `CUnifiedRecord::GetType()`
  `unified_record_impl.cpp:245`；栈返回地址 `0x24b60` = `FfiUDMFUnifiedRecordGetType`。
  control：type="general.file" → 返回 `"general.file"`，exit=0。
- 证据：`tools/harness/repro/udmf_record_null_type/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1 / v5.0：无 unified_record_ffi.cpp（raw 404）→ not_affected。
- v5.1：文件 1863B 仅有 `FfiUDMFUnifiedRecordConstructorwithType`（两参）；其 `CUnifiedRecord(type,value)`
  未校验 type 为空，直接 `UtdUtils::IsValidUtdId(type)`（const std::string& 形参，null char* 隐式构造
  std::string(nullptr)）→ 空 type 同因崩溃（入口不同）→ affected。
- v6.0 / v7.0 / master 770f3433：withOnlyType + GetType 同形；`!type` 只 LOGE return，GetType 无判空 → affected。
- master 仍无上游修复。

## 修复

FFI 构造入口对 `type == nullptr` 返回 -1；`GetType`/`GetValue` 判 `unifiedRecord_` 为空（见
`cases/udmf_record_null_type/patch.diff`）。
