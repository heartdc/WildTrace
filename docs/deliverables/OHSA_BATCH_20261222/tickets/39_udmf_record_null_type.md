# 工单 39/43：udmf_record_null_type

## 漏洞名称
foundation/distributeddatamgr/udmf udmf_record_null_type（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/distributeddatamgr/udmf
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/udmf_record_null_type/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_unified_data_channel_ffi.z.so 导出 FfiUDMFUnifiedRecordConstructorwithOnlyType：type=NULL 时 CUnifiedRecord(const char*) 仅 LOGE 并提前返回，unifiedRecord_ 保持空 shared_ptr，但 FFIData 仍创建对象并返回合法 id；随后 FfiUDMFUnifiedRecordGetType 调用 CUnifiedRecord::GetType 时对 null unifiedRecord_ 解引用（unified_record_impl.cpp:245）→ SIGSEGV（真库 run_exit=139）；影响限调用进程，按 Medium 5.5 计。



## 三、漏洞技术细节
udmf_record_null_type

调用 FfiUDMFUnifiedRecordConstructorwithOnlyType(nullptr) 得到 id=1；再调用 FfiUDMFUnifiedRecordGetType(1)。对照：type="general.file" 时 GetType 返回 "general.file"。

源码定位：foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp:41-48,59-66（withOnlyType 返回 id；GetType 直接调 instance->GetType()）；foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_impl.cpp:161-166（!type 直接 return，unifiedRecord_ 为空）；foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_impl.cpp:243-254（GetType/GetValue 对 unifiedRecord_ 未判空）；tools/harness/repro/udmf_record_null_type/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at unified_record_impl.cpp:245）

第 49 条。真库级新发现（非快照缺口）：树内 libcj_unified_data_channel_ffi.z.so 直接驱动复现；null type 构造返回合法 id 但 unifiedRecord_ 为空，GetType 解引用空指针（unified_record_impl.cpp:245）。v5.1（等价入口 withType）/v6.0/v7.0/master 受影响，v4.1/v5.0 无该文件；master 仍无修复。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/udmf_record_null_type/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/udmf_record_null_type/run_gdb.sh      # gdb：libcj_unified_data_channel_ffi 0x1b2af = unified_record_impl.cpp:245

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/udmf_record_null_type/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端，驱动随树产出 libcj_unified_data_channel_ffi.z.so（调用 FfiUDMFUnifiedRecordConstructorwithOnlyType / FfiUDMFUnifiedRecordGetType）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/udmf_record_null_type/run.sh（及 run_gdb.sh）",
 "observed": "trigger：ConstructorwithOnlyType(NULL) -> id=1；FfiUDMFUnifiedRecordGetType(id) → SIGSEGV（run_exit=139）；gdb pc 映射 libcj_unified_data_channel_ffi.z.so file offset 0x1b2af，符号化为 CUnifiedRecord::GetType() unified_record_impl.cpp:245；栈返回地址 0x24b60=FfiUDMFUnifiedRecordGetType。control：type=\"general.file\" → GetType 返回 \"general.file\"，control_exit=0。",
 "evidence": "tools/harness/repro/udmf_record_null_type/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 FfiUDMFUnifiedRecordConstructorwithOnlyType / FfiUDMFUnifiedRecordConstructorwithType 入口检查 `if (type == nullptr) return -1;`；并在 CUnifiedRecord::GetType/GetValue 中判 `if (this->unifiedRecord_ == nullptr) return nullptr / CJValueType{};`（构造失败时亦不应建立空状态对象）。补丁见 cases/udmf_record_null_type/patch.diff（镜像 patches/udmf_record_null_type.patch）。

补丁：cases/udmf_record_null_type/patch.diff（对 OpenHarmony 树 git apply --check 通过）
