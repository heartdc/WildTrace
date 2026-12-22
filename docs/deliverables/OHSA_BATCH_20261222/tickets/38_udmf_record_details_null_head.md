# 工单 38/43：udmf_record_details_null_head

## 漏洞名称
foundation/distributeddatamgr/udmf udmf_record_details_null_head（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/distributeddatamgr/udmf
影响分支：OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/udmf_record_details_null_head/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_unified_data_channel_ffi.z.so 导出 FfiUDMFFileSetDetails / FfiUDMFTextSetDetails：仅比较 record.keys.size 与 record.values.size，未校验 CArrString.head 是否为空，直接在循环内 std::string key{record.keys.head[i]} 解引用。用 FfiUDMFUnifiedRecordConstructorwithOnlyType("general.file") 取得合法 id 后传入 CRecord{keys={head=NULL,size=1}, values={head=NULL,size=1}} 即空指针解引用（真库 SIGSEGV run_exit=139，unified_record_ffi.cpp:122）；影响限调用进程，按 Medium 5.5 计。



## 三、漏洞技术细节
udmf_record_details_null_head

先用 FfiUDMFUnifiedRecordConstructorwithOnlyType("general.file") 取得合法 CUnifiedRecord id（返回 1）；再调用 FfiUDMFFileSetDetails(id, CRecord{keys={nullptr,1}, values={nullptr,1}})。对照：keys={"k"}, values={"v"} 返回 0。

源码定位：foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp:109-128（FfiUDMFFileSetDetails：L111 size 校验、L121-125 head[i] 循环未判空）；foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp:183-202（FfiUDMFTextSetDetails 同形）；foundation/distributeddatamgr/udmf/interfaces/cj/include/unified_record_impl.h:25-28（CRecord 结构）；tools/harness/repro/udmf_record_details_null_head/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at unified_record_ffi.cpp:122）

第 48 条。真库级新发现（非快照缺口）：树内 libcj_unified_data_channel_ffi.z.so 直接驱动复现；UDMF record 的 File/Text SetDetails 仅校验 keys.size==values.size，不校验 CArrString.head，合法 general.file 记录下 {NULL,1} 触发 SIGSEGV（unified_record_ffi.cpp:122）。v6.0/v7.0/master 受影响；v4.1/v5.0 无该文件、v5.1 未引入 CRecord 详情 FFI。master 仍无修复。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/udmf_record_details_null_head/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/udmf_record_details_null_head/run_gdb.sh      # gdb：libcj_unified_data_channel_ffi 0x1c681 = unified_record_ffi.cpp:122

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/udmf_record_details_null_head/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），直接驱动随树产出 libcj_unified_data_channel_ffi.z.so",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/udmf_record_details_null_head/run.sh（及 run_gdb.sh）",
 "observed": "trigger：ConstructorwithOnlyType(\"general.file\") -> id=1；FileSetDetails keys.head=0 size=1 values.head=0 size=1 → SIGSEGV（run_exit=139），gdb pc 映射 libcj_unified_data_channel_ffi.z.so file offset 0x1c681；llvm-addr2line 符号化为 FfiUDMFFileSetDetails.cfi unified_record_ffi.cpp:122。control：keys={\"k\"}, values={\"v\"} → FfiUDMFFileSetDetails returned 0，control_exit=0。",
 "evidence": "tools/harness/repro/udmf_record_details_null_head/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 FfiUDMFFileSetDetails / FfiUDMFTextSetDetails 的 size 一致性校验之后增加 `if ((record.keys.size > 0 && record.keys.head == nullptr) || (record.values.size > 0 && record.values.head == nullptr)) return ERR_INIT_FAILED;`，并在循环内对 record.keys.head[i] / record.values.head[i] 判空。补丁见 cases/udmf_record_details_null_head/patch.diff（镜像 patches/udmf_record_details_null_head.patch）。

补丁：cases/udmf_record_details_null_head/patch.diff（对 OpenHarmony 树 git apply --check 通过）
