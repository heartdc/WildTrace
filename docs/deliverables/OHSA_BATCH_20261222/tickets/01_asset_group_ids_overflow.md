# 工单 01/43：asset_group_ids_overflow

## 漏洞名称
base/security/asset asset_group_ids_overflow（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 越界写（CWE-787）

## 一、受影响的系统版本或硬件信息
组件：base/security/asset
影响分支：OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/asset_group_ids_overflow/case.json）

## 二、漏洞影响
严重程度：High（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H 7.1）
定级理由：asset_service（系统 SA，uid asset_service）通过 FFI 接收 Rust 侧预分配的 512 项 MutAssetBlob 数组并调用 ProcessGroupIds，但 C++ 侧完全不校验容量，直接按 BMS 返回的 assetAccessGroups 个数循环索引 blob[i]。assetAccessGroups 来自应用 HAP 的 app profile，BMS 解析仅受通用 MAX_JSON_ARRAY_LENGTH=2048 限制（bundle_constants.h:187），无 512 上限。恶意应用声明 600–2048 个组即可使系统 SA 越界读写堆（gid 数组 8192B 之后），ASan 已实测 heap-buffer-overflow；跨进程可控计数/字符串进入特权服务堆操作，影响完整性与可用性（High 7.1，PR:L 需可安装/启动 HAP）。



## 三、漏洞技术细节
asset_group_ids_overflow

应用 HAP 的 app profile 声明 assetAccessGroups 数组长度 >512（如 600，最大 2048）；应用被安装后，asset_service 的 on_extension("RssSaExtension") 预加载路径以该应用 uid 触发 on_preload_extension → construct_group_calling_infos（512 项缓冲）→ GetCallingHapGroups → ProcessGroupIds 越界索引 blob[512..]。需要触发 asset 预加载扩展（应用启动/预加载链路），未做设备端到端安装+预加载验证。

源码定位：base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp:213-228（ProcessGroupIds：无容量检查，L217-220 memcpy_s、L223 写 blob[i].size）；base/security/asset/services/asset/core_service/src/lib.rs:378-407（construct_group_calling_infos：L381 `for _i in 0..512` 分配 512 个 MutAssetBlob，L388-390 size=512，L392 调 FFI）；base/security/asset/services/asset/core_service/src/lib.rs:421-447（on_preload_extension → construct_group_calling_infos）；base/security/asset/services/asset/core_service/src/lib.rs:335-345（AssetAbility::on_extension：extension==RssSaExtension 调 on_preload_extension）；base/security/asset/services/asset/os_dependency/inc/bms_wrapper.h:44-47,70（MutAssetBlobArrayChangeable 与 GetCallingHapGroups 声明）；foundation/bundlemanager/bundle_framework/interfaces/inner_api/appexecfwk_base/src/application_info.cpp:1518-1519（assetAccessGroups JSON 解析）；foundation/bundlemanager/bundle_framework/interfaces/inner_api/appexecfwk_base/include/json_util.h:65-79（CheckArrayType：MAX_JSON_ARRAY_LENGTH=2048 上限）与 bundle_constants.h:187；foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_data_mgr.cpp:4803-4824（GetAssetGroupsInfo 返回全部 assetAccessGroups）；tools/harness/repro/asset_group_ids_overflow/{extracted.inc,shim.h,harness.cpp,build.sh}；evidence/{trigger,control}.log

第 44 条。快照缺口复核（本地 2026-12-10 01:21 缺少 2026-12-12 7ca53ef3 修复）：asset_service 的 ProcessGroupIds 对 BMS 返回的 assetAccessGroups 无容量检查，而 Rust 调用方只分配 512 项；HAP profile 的 assetAccessGroups 允许最多 2048 项（MAX_JSON_ARRAY_LENGTH），恶意应用声明 600–2048 个组可在特权 asset_service 进程越界读写 8192B 堆数组。ASan 等价 harness 实测 heap-buffer-overflow READ（blob[512] 越界索引；L223 的 size 写与 memcpy_s 写入同样越界）；按 High 7.1（AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H）计。需要应用安装及 asset 预加载扩展触发，未做设备端到端验证。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/asset_group_ids_overflow/build.sh          # trigger -> ASan heap-buffer-overflow READ at blob[512], exit 1；bash tools/harness/repro/asset_group_ids_overflow/build.sh control  # ASSET_SUCCESS, groupIds.size=3, exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/asset_group_ids_overflow/build.sh：host c++ -g -O0 -fsanitize=address -fno-omit-frame-pointer；extracted.inc 含 ProcessGroupIds L213-228 逐字（本地 2026-12-10 01:21 快照）；shim.h 复刻 Asset_Blob/MutAssetBlobArrayChangeable/AssetGroupInfo 与 memcpy_s 语义（destMax<count 拒绝），harness 按 Rust 侧构造 512 项数组",
 "command": "bash tools/harness/repro/asset_group_ids_overflow/build.sh [control]",
 "observed": "trigger：assetAccessGroups=600、groupIds.capacity=512 → AddressSanitizer: heap-buffer-overflow READ of size 4 at 0 bytes after 8192-byte region，栈顶 ProcessGroupIds extracted.inc:10（= 源 L217 `groupIds->blob[i].size/data`，i=512 越界索引），trigger_exit=1。control：3 组 → ProcessGroupIds 返回 0，groupIds.size=3，各 blob size/内容一致，control PASS，control_exit=0。",
 "evidence": "tools/harness/repro/asset_group_ids_overflow/evidence/{trigger,control}.log",
 "scope": "等价 harness：ProcessGroupIds 逐字取自本地修复前文件；AssetGroupInfo/Asset_Blob 等结构按 bms_wrapper.h/bundle_info.h 复刻，512 项堆数组按 Rust 调用方实际容量构造；未运行完整 Rust asset_service 或设备端安装/预加载链路。ASan 首个故障为越界读（blob[512].size），L223 的 size 写与 memcpy_s 写入同样越过 512 容量。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
与上游 7ca53ef3 一致：ProcessGroupIds 入口取 `uint32_t capacity = groupIds->size;`，每次访问 blob[i] 前检查 `if (i >= capacity) return ASSET_OUT_OF_MEMORY;`；同时在 bms_wrapper.h / Rust 侧统一定义一组共享常量（ASSET_MAX_GROUP_ID_COUNT / MAX_GROUP_ID_COUNT = 512），并校验 GetCallingHapGroups 入参非空。补丁见 cases/asset_group_ids_overflow/patch.diff（镜像 patches/asset_group_ids_overflow.patch）。

补丁：cases/asset_group_ids_overflow/patch.diff（对 OpenHarmony 树 git apply --check 通过）
