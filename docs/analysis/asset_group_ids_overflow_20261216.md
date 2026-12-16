# 新候选：asset_service ProcessGroupIds 缺少容量检查致堆越界（CWE-787/125）

日期：2026-12-16　状态：`reproduced_equivalent`（等价 ASan harness）　严重度：High 7.1

来源：快照缺口复核——本地 2026-12-10 01:21 快照缺上游 2026-12-12 提交
`7ca53ef3`（`fix asset AI alerts`）对 `ProcessGroupIds` 的容量校验。

## 一、缺陷

`base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp` L213-228：

```cpp
int32_t ProcessGroupIds(AssetGroupInfo &assetGroupInfo, MutAssetBlobArrayChangeable *groupIds)
{
    size_t i = 0;
    for (const std::string &groupId : assetGroupInfo.assetAccessGroups) {
        if (memcpy_s(groupIds->blob[i].data, groupIds->blob[i].size,
            groupId.c_str(), groupId.size()) != EOK) { ... return ASSET_OUT_OF_MEMORY; }
        groupIds->blob[i].size = groupId.size();
        i++;
    }
    groupIds->size = i;
    return ASSET_SUCCESS;
}
```

循环按 `assetGroupInfo.assetAccessGroups` 的元素个数递增 `i` 并直接索引
`groupIds->blob[i]`，**从未检查** `i` 是否超过调用方声明的容量 `groupIds->size`。

- 调用方（Rust，`services/asset/core_service/src/lib.rs:378-407`
  `construct_group_calling_infos`）：`for _i in 0..512` 预分配 512 个 `MutAssetBlob`
  （每项 data 为 128B `Vec<u8>`），并把 `the_group_ids.size = 512` 传入 FFI
  `GetCallingHapGroups`（`lib.rs:375`），由其调用 `ProcessGroupIds`。
- `assetGroupInfo.assetAccessGroups` 来自 BMS：`BundleDataMgr::GetAssetGroupsInfo`
  （`bundle_data_mgr.cpp:4803-4824`）把 `innerBundleInfo.GetAssetAccessGroups()`
  整份返回；该字段由 HAP app profile 的 `assetAccessGroups` JSON 数组解析
  （`application_info.cpp:1518-1519`），仅受通用 `MAX_JSON_ARRAY_LENGTH = 2048`
  限制（`json_util.h:65-79`、`bundle_constants.h:187`），**没有 512 上限**。
- 因此应用 profile 声明 600–2048 个 `assetAccessGroups` 时，`i = 512` 起越界访问
  8192B 的 `blob` 数组：L217 参数求值先发生 OOB 读（`blob[512].size/data`），
  随后 `memcpy_s` 以越界读出的 data/size 为目标，L223 `blob[i].size = ...`
  形成越界写，发生在特权 `asset_service` 进程。
- 触发入口：`AssetAbility::on_extension("RssSaExtension")` → `on_preload_extension`
  （`lib.rs:421-447`，解析 uid）→ `construct_group_calling_infos` → FFI →
  `GetCallingHapGroups` → `ProcessGroupIds`。

## 二、等价 harness

`tools/harness/repro/asset_group_ids_overflow/`

- `extracted.inc`：`ProcessGroupIds` L213-228 逐字取自本地修复前文件；
- `shim.h`：按 `bms_wrapper.h` / `asset_type.h` / `bundle_info.h` 复刻
  `Asset_Blob`、`MutAssetBlobArrayChangeable`、`AssetGroupInfo` 及 `memcpy_s`
  语义（`destMax < count` 拒绝）；日志宏空桩；
- `harness.cpp`：`std::vector<Asset_Blob>` 精确 512 项（每项 128B 数据区，对应
  Rust 侧预分配），`assetAccessGroups` 分别 3 / 600 项。

```
trigger: [run] trigger assetAccessGroups=600 groupIds.capacity=512
         AddressSanitizer: ERROR: heap-buffer-overflow ... READ of size 4
         0x... is located 0 bytes after 8192-byte region [...]
         #0 ProcessGroupIds ... extracted.inc:10 (= 源 L217 blob[512].size)
         trigger_exit=1
control: [run] control assetAccessGroups=3 groupIds.capacity=512
         [run] ProcessGroupIds returned 0 groupIds.size=3
         [run] control PASS
         control_exit=0
```

证据：`tools/harness/repro/asset_group_ids_overflow/evidence/{trigger,control}.log`。

## 三、版本与修复

- v4.1 / v5.0 / v5.1 / v6.0：gitee 浅克隆全仓 grep `GetCallingHapGroups` /
  `ProcessGroupIds` / `construct_group_calling_infos` / `MutAssetBlobArrayChangeable`
  命中 0 次（旧架构）→ **not_affected**。
- v7.0-Release（d9f1df5c，2026-08-08）：`bms_wrapper.cpp` 13681B L210-225 无容量检查；
  `lib.rs` 22580B L364 `for _i in 0..512` → **affected**。
- master（993336e4，2026-12-15）：已含 `7ca53ef3`（2026-12-12 09:01）：
  `uint32_t capacity = groupIds->size; if (i >= capacity) return ASSET_OUT_OF_MEMORY;`；
  Rust 改用 `MAX_GROUP_ID_COUNT = 512`，`bms_wrapper.h` 增加
  `ASSET_MAX_GROUP_ID_COUNT 512` → **fixed**。
- 本地快照 2026-12-10 01:21 早于修复，缺陷在位。补丁：
  `cases/asset_group_ids_overflow/patch.diff`（`bms_wrapper.cpp` 容量检查最小修复）。

## 四、诚实边界

- 已证：修复前 `ProcessGroupIds` 逐字 + 512 项堆数组，600 个受控组触发
  ASan `heap-buffer-overflow`（首个故障为越界读 `blob[512].size`；L223 写
  `size` 与 `memcpy_s` 写入同样越界）；3 组对照正常。
- 前置条件：恶意 HAP 在 app profile 声明 >512 个 `assetAccessGroups`（上限 2048），
  安装后需触发 `asset_service` 的 `RssSaExtension` 预加载扩展（应用启动/预加载链路）；
  未做设备端端到端安装+预加载验证，也未把越界写进一步做成可控利用。
- 严重度按 High 7.1（`AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`）计：越界发生在
  特权 asset_service 对跨进程 HAP 数据的处理上，可造成堆破坏/服务崩溃。
