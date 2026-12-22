# 工单 30/43：kv_ffi_array_validation

## 漏洞名称
foundation/distributeddatamgr/kv_store kv_ffi_array_validation（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/distributeddatamgr/kv_store
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/kv_ffi_array_validation/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 FFI 入口，空数组触发空指针解引用



## 三、漏洞技术细节
kv_ffi_array_validation

调用 CJ KV FFI 入口（PutBatch/DeleteBatch 等）传入 CArrEntry{head=NULL,size=1} 或 CArrStr{head=NULL,size=1}；size=0 或有效 head 为对照正常，size>0 且 head=NULL 在转换循环首次取下标即空指针解引用。

源码定位：foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp:373-383（CArrayEntryToEntries：按 size 循环取 head[i]，未判空）；foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp:423-432（CArrStrToVectorKey：同类 head[i] 解引用）；foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp:532-541（CArrStrToVectorString：同类形态）；foundation/distributeddatamgr/kv_store/frameworks/cj/include/distributed_kv_store_impl.h:73-76,107-110（CArrStr/CArrEntry 定义）；tools/harness/repro/kv_array_convert/evidence/{trigger,trigger_str,control}.log

2026-10-17：补入修复建议补丁 patch.diff（CArrStrToVectorKey 边界形态按空集返回，同型函数同补）。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

等价运行级（WSL Clang 21.1.8 ASan/UBSan，驱动 kv_null_entry.c）：两条转换路径 null head 均 zero-page SEGV，对照组正常；未做真库链接（如实区分等价级与真库级）。

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/kv_array_convert/build.sh：host c++ -g -O0 -fsanitize=address；extracted.inc 逐字包含 CArrayEntryToEntries（L373-383）、CArrStrToVectorKey（L423-432）、CArrStrToVectorString（L532-541），shim.h 复刻 distributed_kv_store_impl.h 的 CArrEntry/CArrStr/CEntry/ValueType/DistributedKv::Key",
 "command": "bash tools/harness/repro/kv_array_convert/build.sh [control]",
 "observed": "trigger：CArrEntry{head=nullptr,size=1} → ASan SEGV on unknown address 0x000000000000，栈顶 CEntryToEntry（shim.h:59）由 CArrayEntryToEntries 调用，trigger_exit=1；trigger_str：CArrStr{head=nullptr,size=1} → ASan SEGV at extracted.inc:23（CArrStrToVectorKey 内 `std::string str = cArrStr.head[i];`），trigger_str_exit=1；control：head 有效（1 个 entry / 2 个字符串）→ entries=1 keys=2 strings=2，control PASS，control_exit=0。",
 "evidence": "tools/harness/repro/kv_array_convert/evidence/{trigger,trigger_str,control}.log",
 "scope": "等价 harness：三个转换函数逐字取自本地快照；类型按原头文件最小复刻；未链接真 libcj_distributed_kv_store_ffi.z.so（CreateKVManager 需要 AbilityRuntime Context，隔离环境不可达，历史真库验证记录见 docs/analysis/IPC_KV_REAL_LIBRARY_VALIDATION_20260928.md），因此证据层级保持 reproduced_equivalent。",
 "note": "复现发生在早期会话，直接在 WSL 

对照结果：
边界声明（如实）：The harness copies the conversion function and uses local type stubs.；Windows access violation is not a platform vulnerability confirmation.；FFI caller reachability and process privilege boundary remain unverified.

## 五、修复及缓解措施建议
建议 CArrStrToVectorKey/String 族 FFI 转换（同文件 3 处）在 length>0 时校验数组指针非空并返回参数校验错误码；本案为源级归档口径（AbilityRuntime Context 隔离限制，如实记录，见 docs/status/TASK_IPC_KV_VALIDATION_20260928.md）。

补丁：cases/kv_ffi_array_validation/patch.diff（对 OpenHarmony 树 git apply --check 通过）
