# 工单 36/43：udmf_cj_free_null

## 漏洞名称
foundation/distributeddatamgr/udmf udmf_cj_free_null（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/distributeddatamgr/udmf
影响分支：OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/udmf_cj_free_null/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_unified_data_channel_ffi.z.so 导出 4 个 free 辅助函数（FfiUDMFFreeDataProperties / FfiUDMFFreeCArrString / FfiUDMFFreeCjValueType / FfiUDMFFreeCRecord）未判空即解引用参数指针；同库 FfiUDMFFreeStringData（free）与 FfiUDMFFreeArrI64Data（显式判空）均安全接受 NULL。传 NULL 分别在 unified_data_ffi.cpp:141、utils.cpp:49（经 L155/302）、unified_record_ffi.cpp:290 触发 SIGSEGV（真库 run_exit=139），影响限调用进程，按 Medium 5.5 计。



## 三、漏洞技术细节
udmf_cj_free_null

分别调用 FfiUDMFFreeDataProperties(NULL)、FfiUDMFFreeCArrString(NULL)、FfiUDMFFreeCRecord(NULL)、FfiUDMFFreeCjValueType(NULL)（各模式独立进程）。对照：FfiUDMFFreeStringData(NULL) 与 FfiUDMFFreeArrI64Data(NULL) 正常返回，control_exit=0。

源码定位：foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp:139-152（FfiUDMFFreeDataProperties：L141 解引用 properties）；foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp:154-157（FfiUDMFFreeCArrString：L156 传引用）与 utils.cpp:47-58（L49 访问 head）；foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp:288-299（FfiUDMFFreeCjValueType：L290 解引用 val）、301-309（FfiUDMFFreeCRecord：L303 解引用 record）；tools/harness/repro/udmf_cj_free_null/{client.cpp,run.sh,run_gdb.sh}；evidence/{control,trigger_props,trigger_arrstr,trigger_record,trigger_valtype}.log、gdb_*.log 与 symbolize.txt（真库 SIGSEGV）

同库 FfiUDMFFreeStringData/free 与 FfiUDMFFreeArrI64Data 均安全接受 NULL，四个漏检函数属释放辅助族一致性缺陷；上游 master 770f3433 已按同一方向补判空。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/udmf_cj_free_null/run.sh      # control exit 0; 四个 trigger 均 SIGSEGV exit 139；bash tools/harness/repro/udmf_cj_free_null/run_gdb.sh trigger_props  # gdb：libcj_unified_data_channel_ffi 0x173eb = unified_data_ffi.cpp:141

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/udmf_cj_free_null/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），驱动随树产出 libcj_unified_data_channel_ffi.z.so",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/udmf_cj_free_null/run.sh（及 run_gdb.sh trigger_props/trigger_arrstr/trigger_record/trigger_valtype）",
 "observed": "control：FfiUDMFFreeStringData(NULL)/FfiUDMFFreeArrI64Data(NULL) 正常返回，control_exit=0。四个 trigger 均 SIGSEGV 退出 139：props offset 0x173eb → FfiUDMFFreeDataProperties unified_data_ffi.cpp:141；arrstr offset 0x17457 → Utils::FreeCArrString utils.cpp:49（内联 FfiUDMFFreeCArrString unified_data_ffi.cpp:155）；record offset 0x1f717 → Utils::FreeCArrString utils.cpp:49（内联 FfiUDMFFreeCRecord unified_record_ffi.cpp:302/303）；valtype offset 0x1f6d4 → FfiUDMFFreeCjValueType unified_record_ffi.cpp:290。",
 "evidence": "tools/harness/repro/udmf_cj_free_null/evidence/{control,trigger_props,trigger_arrstr,trigger_record,trigger_valtype}.log、gdb_*.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl 

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在四个释放函数首行增加 NULL 检查并直接返回（与 FfiUDMFFreeArrI64Data 及上游 master 770f3433 修复一致）：`if (properties/arrStr/val/record == nullptr) { return; }`。补丁见 cases/udmf_cj_free_null/patch.diff（镜像 patches/udmf_cj_free_null.patch，覆盖 2 文件 4 函数）。

补丁：cases/udmf_cj_free_null/patch.diff（对 OpenHarmony 树 git apply --check 通过）
