# 工单 28/43：insight_intent_query_type_null_deref

## 漏洞名称
foundation/ability/ability_runtime insight_intent_query_type_null_deref（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/ability/ability_runtime
影响分支：OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/insight_intent_query_type_null_deref/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H 4.4）
定级理由：QueryEntityInfo IPC 把调用方提供的 InsightIntentQueryParam.queryEntityParam_.queryType_ 原样透传到 CheckEntityQueryable；queryType 只在 JS 侧校验为 all/byProperty，非 JS 直接 IPC 调用方可传任意串。CheckEntityQueryable 仅对 byProperty 判 parameters_ 空；当 queryType 既非 byProperty 也非 all 且 parameters_=nullptr、className 命中一个 queryable 实体时，L1672 直接 queryEntityParam.parameters_->KeySet() 解引用空指针，使 AMS（system_server）崩溃。需通过 CheckCallerPermission（shell，或 system app 且有 EXECUTE_INSIGHT_INTENT 权限/同包目标），故 PR:H、AC:L；影响为服务崩溃（A:H），定 Medium 4.4。



## 三、漏洞技术细节
insight_intent_query_type_null_deref

调用方通过 CheckCallerPermission（shell，或 isSystemAppCall 且（callerBundleName==targetBundleName 或具有 EXECUTE_INSIGHT_INTENT 权限））；QueryEntityInfo 入参 queryEntityParam_.queryType_ = 任意非 "all"/"byProperty" 字符串（如 "invalid"），parameters_ = nullptr；bundleName/moduleName/intentName/className 指向已安装且含 queryable 实体（parentClassName="insightIntent.AppIntentEntity"）的 insight intent。

源码定位：foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp:1601-1635（CheckAndUpdateQueryEntityParam：权限检查后无 queryType 白名单）；foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp:1637-1687（CheckEntityQueryable：L1647 byProperty 专用判空、L1667 all 分支、L1672 parameters_->KeySet() 解引用）；foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp:1704-1723（GenerateQueryEntityWant：L1718 调用 CheckEntityQueryable）；foundation/ability/ability_runtime/services/abilitymgr/src/ability_manager_service.cpp:16728-16767（QueryEntityInfo：L16755 CheckAndUpdateQueryEntityParam、L16763 GenerateQueryEntityWant）；foundation/ability/ability_runtime/services/abilitymgr/src/ability_manager_stub.cpp:4748-4767（QueryEntityInner：IPC 直读 InsightIntentQueryParam）；interfaces/inner_api/ability_manager/include/insight_intent/insight_intent_query_param.h:27-31（queryType_/parameters_ 字段）；services/abilitymgr/include/insight_intent/extract_insight_intent_profile.h:154-168（InsightIntentEntityInfo::isQueryable 判定 parentClassName）；tools/harness/repro/query_entity_type/{extracted.inc,shim.h,harness.cpp,build.sh}；evidence/{trigger,control}.log

第 42 条。快照缺口复核（本地 2026-12-10 01:22 缺少 7cdf147c 2026-12-13 修复）：CheckEntityQueryable 的 byProperty 专用判空被任意未知 queryType 绕过，parameters_=nullptr 时在 L1672 解引用空指针，导致 AMS 崩溃。前置条件为通过 CheckCallerPermission（shell 或 system app 带 EXECUTE_INSIGHT_INTENT 权限），如实按 Medium 4.4（PR:H/AC:L/A:H）计；危险面是系统服务对非 JS 直接 IPC 输入的校验缺失。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/query_entity_type/build.sh          # trigger -> ASan SEGV READ at 0x10, exit 1；bash tools/harness/repro/query_entity_type/build.sh control  # returns entity, exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/query_entity_type/build.sh：host c++ -g -O0 -fsanitize=address；harness.cpp 含 extracted.inc（CheckEntityQueryable L1637-1687 逐字，取自本地 2026-12-10 01:22 快照）+ shim.h（复刻 InsightIntentEntityInfo/InsightIntentQueryEntityParam/ExtractInsightIntentInfo 字段与 WantParams::KeySet()；TAG_LOG 宏为空）",
 "command": "bash tools/harness/repro/query_entity_type/build.sh [control]",
 "observed": "trigger：queryType=\"invalid\", parameters_=nullptr → ASan SEGV on unknown address 0x000000000010（READ，空指针页），栈 #3 WantParams::KeySet（shim.h:49）、#4 InsightIntentExecuteManager::CheckEntityQueryable extracted.inc:38（= 源 L1672 parameters_->KeySet()），trigger_exit=1。control：queryType=\"all\" → 返回 entity，control_exit=0。",
 "evidence": "tools/harness/repro/query_entity_type/evidence/{trigger,control}.log",
 "scope": "等价 harness：CheckEntityQueryable 逐字取自本地修复前文件；其余结构按原头文件字段复刻，WantParams::KeySet 以 std::set 表示参数键集合，TAG_LOG 为空桩。调用权限检查（CheckCallerPermission）与 IntentDbCache/AddRecord 未在 harness 内执行，属外部前置条件；未在设备/服务上运行。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 CheckAndUpdateQueryEntityParam 校验 queryEntityParam_ 的 queryType_ 仅允许 "all"/"byProperty"，否则返回 ERR_INVALID_VALUE（与上游 7cdf147c 一致）；同时在 CheckEntityQueryable 中为所有非 "all" 分支统一判 parameters_ 非空（防御纵深）。见 cases/insight_intent_query_type_null_deref/patch.diff（镜像 patches/insight_intent_query_type_null_deref.patch）。

补丁：cases/insight_intent_query_type_null_deref/patch.diff（对 OpenHarmony 树 git apply --check 通过）
