# 新候选：ability_runtime QueryEntityInfo queryType 绕过判空致 AMS 空指针崩溃（CWE-476）

日期：2026-12-16　状态：`reproduced_equivalent`（等价 ASan harness）　严重度：Medium 4.4

来源：快照缺口复核——本地检出（2026-12-10 01:22 快照）缺上游 2026-12-13 提交 `7cdf147c`
（`fix: validate query type of query entity to prevent null pointer crash`，MR !21270）。

## 一、缺陷

`foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp`

- `CheckAndUpdateQueryEntityParam`（L1601-1635）：`CheckCallerPermission()` 与判空后不做
  `queryType_` 校验，直接 `AddRecord`。
- `CheckEntityQueryable`（L1637-1687）：
  - L1647：仅当 `queryType_ == "byProperty"` 且 `parameters_ == nullptr` 时返回 nullptr；
  - L1667：`queryType_ == "all"` 直接返回实体；
  - L1672：其余任意 `queryType_` 落到 `auto queryKeys = queryEntityParam.parameters_->KeySet();`
    —— `parameters_` 为 nullptr 时空指针解引用。

调用链：`AbilityManagerStub::QueryEntityInner`（L4748-4767 直接读 Parcel 的
`InsightIntentQueryParam`）→ `AbilityManagerService::QueryEntityInfo`（L16728）→
`CheckAndUpdateQueryEntityParam`（L16755）→ `GenerateQueryEntityWant`（L16763）→
`CheckEntityQueryable`（L1718）。JS 侧只校验 `queryType` 为 `all`/`byProperty`，非 JS 直接 IPC
（shell、具备 EXECUTE_INSIGHT_INTENT 权限的系统应用或系统 SA）可传任意字符串。

触发：`queryType_="invalid"`、`parameters_=nullptr`，`className` 匹配 intentInfo 中一个
`isQueryable()` 为真的实体（`parentClassName == "insightIntent.AppIntentEntity"`）→
L1672 解引用空指针，AMS（system_server）崩溃。

## 二、等价 harness

`tools/harness/repro/query_entity_type/`：`extracted.inc` 逐字包含 `CheckEntityQueryable`
（L1637-1687）；`shim.h` 按原头文件复刻 `InsightIntentEntityInfo`（含 `isQueryable()`）、
`InsightIntentQueryEntityParam`、`ExtractInsightIntentInfo` 与 `WantParams::KeySet()`，
日志宏为空桩。

```
trigger: queryType=invalid parameters_=(nil) -> ASan SEGV on unknown address 0x000000000010
         (READ, zero page) at extracted.inc:38 (= 源 L1672 parameters_->KeySet()), trigger_exit=1
control: queryType=all parameters_=(nil) -> CheckEntityQueryable returned entity, control_exit=0
```

证据：`tools/harness/repro/query_entity_type/evidence/{trigger,control}.log`。

## 三、版本与修复

- v7.0-Release（af53a61a，2026-12-11）：L878 `CheckAndUpdateQueryEntityParam` 无白名单，
  L907 `CheckEntityQueryable` 仅 L917 对 byProperty 判空、L942 直接解引用 → **affected**。
- v4.1 / v5.0：该文件 raw 404（未引入）；v5.1 / v6.0：文件存在但无
  QueryEntity/InsightIntentQueryParam 符号（未引入）→ not_affected。
- master（9e413b4d，2026-12-16）：`7cdf147c`（2026-12-13，MR !21270）在 L1619-1623 增加
  `queryType` 仅允许 `all`/`byProperty` 的白名单 → fixed；本地 2026-12-10 01:22 快照早于修复。

## 四、诚实边界

- 已证：修复前函数逐字 + ASan 空指针读（参数_ 空指针、queryType 未知）；上游修复差异与本地缺失关系。
- 前置条件：通过 `CheckCallerPermission`（shell，或系统应用且同包目标/具 EXECUTE_INSIGHT_INTENT
  权限），以及目标 bundle 存在 queryable 实体；未做设备端到端触发，按 Medium 4.4
  （`AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H`）计。
