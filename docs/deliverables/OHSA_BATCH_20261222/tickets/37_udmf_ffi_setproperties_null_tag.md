# 工单 37/43：udmf_ffi_setproperties_null_tag

## 漏洞名称
foundation/distributeddatamgr/udmf udmf_ffi_setproperties_null_tag（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/distributeddatamgr/udmf
影响分支：OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/udmf_ffi_setproperties_null_tag/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 FFI 入口，空 tag 触发空指针解引用



## 三、漏洞技术细节
udmf_ffi_setproperties_null_tag

调用 FfiUDMFSetProperties 传入 CUnifiedDataProperties.tag=NULL（extras/timestamp 等其他字段正常），Utils::MallocCString 的 const std::string& 形参由空 char* 构造 std::string 并在 strlen(NULL) 崩溃；head=NULL/size=0 及旧候选对照不崩。

源码定位：foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp:134（FfiUDMFSetProperties 对 properties.tag 未判空直传 Utils::MallocCString）；foundation/distributeddatamgr/udmf/utils.cpp:18（MallocCString 形参 const std::string&，char* NULL 隐式构造 std::string(nullptr) 触发 strlen(NULL)）；tools/harness/repro/udmf_cj/evidence/run.log（真库驱动：case=0/1/2 正常，case=3 tag=NULL SIGSEGV）

2026-10-17：补入修复建议补丁 patch.diff（SetProperties 入口对 tag 判空，空指针按空串语义）。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

真库运行级：libcj_unified_data_channel_ffi.z.so（官方完整树构建，317/317 全绿，sha256 773867c9...213ee59）dlopen 驱动 tools/validation_cases/udmf_null_tag.c：case0-2 对照/证伪 不崩（含旧候选 extras.head=NULL 证伪）；case3（tag=NULL）→ SIGSEGV（run.exit=139）；gdb add-symbol-file 符号化 #0 strlen → #3 FfiUDMFSetProperties（unified_data_ffi.cpp:134）。evidence zip sha256 a70accc9...14df（run1+run2+MANIFEST）。

运行证据：
{
 "archived": true,
 "build": "无需构建：libcj_unified_data_channel_ffi.z.so 随本树产出。仅用树内 clang + musl sysroot 编译客户端。",
 "command": "tools/harness/repro/udmf_cj/run.sh（musl libc.so 作加载器）",
 "observed": "case=0（有效参数）done；case=1（head=NULL, size=3，旧候选）done——证明该路径已判空、旧候选被证伪；case=2（head=NULL, size=0）done；case=3（tag=NULL）SIGSEGV，run_exit=139。三例对照全过、仅候选例崩。",
 "evidence": "tools/harness/repro/udmf_cj/evidence/run.log",
 "scope": "真库：直接驱动随树产出的 libcj_unified_data_channel_ffi.z.so。",
 "result": "REPRODUCED"
}

对照结果：
边界声明（如实）：验证执行件（tools/validation_cases/udmf_null_tag.c，PR #117 入库）本地构造 C 结构并 dlopen 真库，未复制目标实现；崩溃 case 置尾以保留归因标记。；单库单入口（FfiUDMFSetProperties/GetProperties 对）——udmf 其余 FFI 导出未展开，按台账另行排批。；仓颉侧调用者进程权限边界未验证（产品可达性独立问题；round-trip 论据已将其从'恶意调用者'收紧到'正常 API 使用模式'）。

## 五、修复及缓解措施建议
FfiUDMFSetProperties 对 properties.tag 判空（tag != nullptr ? Utils::MallocCString(...) : 空串语义），或 Utils::MallocCString 增加 const char* 判空重载（与 UDMF_REAL_LIBRARY_CONFIRM_20261009.md 后续节一致）；同步核查同文件其余直传点。

补丁：cases/udmf_ffi_setproperties_null_tag/patch.diff（对 OpenHarmony 树 git apply --check 通过）
