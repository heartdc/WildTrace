# 工单 13/43：bundle_router_map_deep_copy_stack_overflow

## 漏洞名称
foundation/bundlemanager/bundle_framework bundle_router_map_deep_copy_stack_overflow（新发现）

## 漏洞类型 / 子类型
逻辑漏洞类 / 不受控递归（CWE-674）

## 一、受影响的系统版本或硬件信息
组件：foundation/bundlemanager/bundle_framework
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/bundle_router_map_deep_copy_stack_overflow/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：BundleParser::ParseRouterArray（L671）用 `nlohmann::json routerJson = jsonBuf.at(ROUTER_MAP);` 值拷贝整棵 routerMap 子树，nlohmann::json 拷贝/析构/rehash 逐层递归；在 128KB 线程栈上仅 2000 层嵌套就耗尽栈（ASan stack-overflow）使 bundlemgr 进程崩溃。routerMap profile 字符串来自 HAP 内的 module.json routerMap 资源，经 InstallRouterInfo/GetJsonProfileByExtractor 写入 RDB 后由 GetRouterInfo/RouterDataStorageRdb 读出解析，或在 GetRouterInfoForSharedBundle 直接解析 HAP profile；需能以安装器链路/共享 HSP 依赖把恶意 profile 送入解析（PR:L），影响为守护进程崩溃重启（A:H），故 Medium 5.5。



## 三、漏洞技术细节
bundle_router_map_deep_copy_stack_overflow

将含深层嵌套 routerMap 的 JSON profile 放入 HAP（routerMap 字段值写成 2000 层嵌套数组），使 BMS 在解析路由表时调用 BundleParser::ParseRouterArray；在 128KB 线程栈（上游测得该值；harness 显式 pthread_attr_setstacksize(128KB)）下 nlohmann 值拷贝逐层递归 → 栈溢出。需要安装/共享包链路把该 profile 写入路由存储或触发 GetRouterInfoForSharedBundle；未做设备端到端安装验证。

源码定位：foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp:634-652（CheckRouterData 按值传 nlohmann::json）；foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp:654-697（ParseRouterArray：L662 parse、L671 值拷贝 routerMap、L686 from_json、L687-689 customData 先 dump 后判长度）；foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp:41-43（ROUTER_MAP/DATA_MAX_LENGTH 常量）；foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_data_mgr.cpp:5030（GetRouterInfoForSharedBundle 调用 ParseRouterArray）；foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_data_mgr.cpp:5077-5092（InsertRouterInfo 把 HAP profile 原样写入 router RDB）；foundation/bundlemanager/bundle_framework/services/bundlemgr/src/navigation/router_data_storage_rdb.cpp:137,188（GetRouterInfo 从 RDB 读字符串并调用 ParseRouterArray）；foundation/bundlemanager/bundle_framework/interfaces/inner_api/appexecfwk_base/src/hap_module_info.cpp:585（RouterItem from_json）；tools/harness/repro/router_map_depth/{extracted.inc,shim.h,harness.cpp,build.sh,nlohmann/json.hpp}；evidence/{trigger,control}.log

第 43 条。性质为快照缺口复核（本地 2026-12-10 01:21 快照缺少 2026-12-14 MR !12628 / 87847710 修复）。BundleParser::ParseRouterArray L671 值拷贝深层嵌套 routerMap 子树，在 128KB 线程栈上 2000 层即栈溢出（ASan stack-overflow；等价 harness 中真实 nlohmann::json 3.12.0 解析同 payload 成功、值拷贝崩溃）。同提交另修 customData 先 dump 后检查的转义膨胀/递归问题。v5.0/5.1/6.0/7.0 affected、v4.1 未引入、master 已修。未主张普通三方应用可直接触发：需安装器/共享 HSP 链路把恶意 profile 送入 ParseRouterArray（PR:L，Medium 5.5）。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/router_map_depth/build.sh          # trigger -> ASan stack-overflow (stack exhausted), exit 1；bash tools/harness/repro/router_map_depth/build.sh control  # ERR_OK, 1 item, customData kept, exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/router_map_depth/build.sh：host c++ -g -O0 -fsanitize=address -fno-omit-frame-pointer；extracted.inc 逐字包含 BundleParser::CheckRouterData/ParseRouterArray（L634-697，取自本地 2026-12-10 01:21 快照）；真实 nlohmann::json 3.12.0 单头文件逐字取自 third_party/json/single_include/nlohmann/json.hpp；shim.h 复刻 RouterItem/from_json/错误码/日志空宏",
 "command": "bash tools/harness/repro/router_map_depth/build.sh [control]",
 "observed": "trigger：128KB 线程栈上先以同一 payload 调用 nlohmann::json::parse 成功（discarded=0），再调用 ParseRouterArray（payload=4015B，routerMap 嵌套 2000 层）→ AddressSanitizer: stack-overflow（DEADLYSIGNAL，线程 T1 栈耗尽），trigger_exit=1。control：浅层 `{\"routerMap\":[{\"name\":\"route\",\"customData\":{\"k\":\"v\"}}]}` → ParseRouterArray 返回 0，routerArray.size=1，customData={\"k\":\"v\"}，control_exit=0。",
 "evidence": "tools/harness/repro/router_map_depth/evidence/{trigger,control}.log",
 "scope": "等价 harness：ParseRouterArray/CheckRouterData 逐字取自本地修复前文件，nlohmann::json 为树内真实 3.12.0 头；RouterItem/from_json 按原头文件字段复刻并仅处理字符串字段，日志宏为空桩。线程栈显式设为 128KB（与上游说明一致）；未在设备/服务上执行安装链路。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
与上游 MR !12628 一致：把 ParseRouterArray L671 的值拷贝改为 `const nlohmann::json &routerJson = jsonBuf.at(ROUTER_MAP);`，CheckRouterData 参数改为 const 引用；并在处理 customData 前先用迭代式深度+序列化长度下界检查（BundleUtil::IsJsonNestedWithinDepth / IsJsonDumpWithinLength，深度上限 1000、长度 4096）拒绝超深/超长子树，dump 后再精确比较长度。补丁见 cases/bundle_router_map_deep_copy_stack_overflow/patch.diff（镜像 patches/bundle_router_map_deep_copy_stack_overflow.patch）。

补丁：cases/bundle_router_map_deep_copy_stack_overflow/patch.diff（对 OpenHarmony 树 git apply --check 通过）
