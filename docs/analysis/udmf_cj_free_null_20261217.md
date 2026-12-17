# UDMF CJ FFI 释放函数空指针解引用（2026-12-17）

## 缺陷

`foundation/distributeddatamgr/udmf/interfaces/cj/src/` 下四个 `FFI_EXPORT` 释放辅助函数直接解引用传入指针，没有判空：

- `unified_data_ffi.cpp:139-152` `FfiUDMFFreeDataProperties(CUnifiedDataProperties *properties)`：
  L141 `CParameters *p = properties->extras.head;`；`properties == NULL` 时在 L141 读地址 0；
- `unified_data_ffi.cpp:154-157` `FfiUDMFFreeCArrString(CArrString *arrStr)`：
  L156 `Utils::FreeCArrString(*arrStr);`，引用绑定到空地址后在 `utils.cpp:49` 读 `arrStr.head`；
- `unified_record_ffi.cpp:288-299` `FfiUDMFFreeCjValueType(CJValueType *val)`：
  L290 `if (val->string != nullptr)` 先解引用 `val`；
- `unified_record_ffi.cpp:301-309` `FfiUDMFFreeCRecord(CRecord *record)`：
  L303 `Utils::FreeCArrString(record->keys);` 先解引用 `record`。

同库的 `FfiUDMFFreeStringData(char*)`（L159-162，直接 `free`）与 `FfiUDMFFreeArrI64Data(CArrI64*)`
（L164-171，`if (ptr == nullptr || ptr->head == nullptr) return;`）都能安全接受 NULL，可见上述四个函数是漏检。
调用方在异常/空对象路径上按 C 习惯对空指针调用释放函数，即在导出边界崩溃。

## 真库复现

- 真库：`out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so`。
- 对照：`FfiUDMFFreeStringData(NULL)` + `FfiUDMFFreeArrI64Data(NULL)` 正常返回，`control_exit=0`。
- 触发（各模式独立进程）：
  - `FfiUDMFFreeDataProperties(NULL)` → SIGSEGV，`trigger_props_exit=139`；gdb pc 映射 file offset `0x173eb`，
    `llvm-addr2line` → `FfiUDMFFreeDataProperties.cfi unified_data_ffi.cpp:141`；
  - `FfiUDMFFreeCArrString(NULL)` → SIGSEGV，`trigger_arrstr_exit=139`；offset `0x17457` →
    `Utils::FreeCArrString utils.cpp:49`（内联调用方 `unified_data_ffi.cpp:155`）；
  - `FfiUDMFFreeCRecord(NULL)` → SIGSEGV，`trigger_record_exit=139`；offset `0x1f717` →
    `Utils::FreeCArrString utils.cpp:49`（内联调用方 `unified_record_ffi.cpp:302/303`）；
  - `FfiUDMFFreeCjValueType(NULL)` → SIGSEGV，`trigger_valtype_exit=139`；offset `0x1f6d4` →
    `FfiUDMFFreeCjValueType.cfi unified_record_ffi.cpp:290`。
- 证据：`tools/harness/repro/udmf_cj_free_null/evidence/{control,trigger_props,trigger_arrstr,trigger_record,trigger_valtype}.log`、
  `gdb_*.log`、`symbolize.txt`。

## 版本与上游

- v4.1（f70774a3）、v5.0（a676c33f）：`interfaces/cj/src/unified_data_ffi.cpp` raw 404 → not_affected。
- v5.1（f8ad95c4）：`unified_data_ffi.cpp` 2695B、`unified_record_ffi.cpp` 1863B，仅构造器入口，无 `FfiUDMFFree*`
  与属性入口 → not_affected。
- v6.0（dc6d44f9，4439B/8955B）、v7.0（f6587826，4439B/8955B）：四个函数体均无判空（漏洞形态在位）→ affected。
- master（770f3433）：`FfiUDMFFreeDataProperties` L141、`FfiUDMFFreeCArrString` L159、`FfiUDMFFreeCjValueType` L290、
  `FfiUDMFFreeCRecord` L306 均新增 `if (x == nullptr) { return; }`（`unified_data_ffi.cpp` 139-162、
  `unified_record_ffi.cpp` 288-310）→ 已修复（fixed），修复方向与本案补丁一致。

## 修复

四个释放函数首行增加 `if (x == nullptr) return;`（`cases/udmf_cj_free_null/patch.diff`）。
