# 新候选：bundle_framework routerMap 深拷贝旧代码致 BMS 栈溢出（CWE-674）

日期：2026-12-16　状态：`reproduced_equivalent`（等价 ASan harness）　严重度：Medium 5.5

来源：快照缺口复核——本地检出快照（文件 mtime 2026-12-10 01:21）缺上游 2026-12-14 合并提交
`87847710`（MR !12628，分支提交 `825483a6`）对 `BundleParser::ParseRouterArray` 的加固。

## 一、缺陷

`foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp`

- `CheckRouterData`（L634-652）：参数 `nlohmann::json data` 按值传递；
- `ParseRouterArray`（L654-697）：
  - L662：`nlohmann::json::parse(jsonString, nullptr, false, true)` 解析 routerMap profile；
  - L671：`nlohmann::json routerJson = jsonBuf.at(ROUTER_MAP);` **按值拷贝**整棵 `routerMap`
    子树。`nlohmann::json` 的拷贝构造、析构、迭代均按嵌套层级递归，攻击者构造深层嵌套
    routerMap（如 2000 层数组）即可在 128KB 线程栈上耗尽栈，SIGSEGV 发生在 bundlemgr
    服务进程；
  - L687-689：`customData` 先 `dump().size()` 再做 `<= DATA_MAX_LENGTH(4096)` 检查：
    `dump()` 递归且对控制字符转义膨胀（`\u0001` 每字符 6 字节，约 20 倍内存放大），
    上游同一提交把检查前移为迭代式深度/长度下界校验（`BundleUtil::IsJsonNestedWithinDepth`
    深度上限 1000、`IsJsonDumpWithinLength` 长度 4096，dump 后再精确比较）。

**输入来源与调用链**：`routerMap` profile 字符串来自 HAP 包内 module.json / router map 资源。
`BundleDataMgr::InsertRouterInfo`（bundle_data_mgr.cpp:5077-5092）用 `GetJsonProfileByExtractor`
读取后写入路由 RDB；读取路由时 `RouterDataStorageRdb::GetRouterInfo`（router_data_storage_rdb.cpp:137,188）
取出该字符串并交给 `ParseRouterArray` 解析；另一路 `BundleDataMgr::GetRouterInfoForSharedBundle`
（bundle_data_mgr.cpp:5030）直接对共享 HSP 内 profile 调用 `ParseRouterArray`。

## 二、等价 harness

`tools/harness/repro/router_map_depth/`

- `extracted.inc`：`BundleParser::CheckRouterData` 与 `ParseRouterArray`（L634-697）逐字取自本地
  修复前文件；
- `nlohmann/json.hpp`：树内真实 `nlohmann::json 3.12.0` 单头文件逐字拷贝；
- `shim.h`：`RouterItem`（hap_module_info.h:96）、`from_json` 字符串字段、错误码、日志空宏；
- `harness.cpp`：pthread 显式 `pthread_attr_setstacksize(128*1024)`，在 128KB 栈线程先以同
  payload 调 `nlohmann::json::parse` 证明解析本身成功，再调 `ParseRouterArray`。

```
trigger: [probe] nlohmann::json::parse on 128KB stack ... ok discarded=0
         [run] trigger BundleParser::ParseRouterArray(payload=4015 bytes)
         AddressSanitizer:DEADLYSIGNAL
         ERROR: AddressSanitizer: stack-overflow on address 0x... (T1)
         SUMMARY: AddressSanitizer: stack-overflow
         trigger_exit=1
control: [run] control BundleParser::ParseRouterArray(payload=55 bytes)
         [run] ParseRouterArray returned 0 routerArray.size=1 customData={"k":"v"}
         [run] control PASS
         control_exit=0
```

证据：`tools/harness/repro/router_map_depth/evidence/{trigger,control}.log`。

## 三、版本与修复

- v4.1-Release（446a5061）：`bundle_parser.cpp` 9643B 无 `ParseRouterArray`/`routerMap` → **not_affected**。
- v5.0-Release（d88b1550）：13585B，L316 ParseRouterArray、L333 值拷贝、L395-397 customData 先 dump → **affected**。
- v5.1.0-Release（49b808e5）：15211B，L362、L379 值拷贝、L395-397 先 dump → **affected**。
- v6.0-Release（927d4969）：16377B，L362、L379 值拷贝、L395-397 先 dump → **affected**。
- v7.0-Release（5e3923a4）：16823B，L370、L387 值拷贝、L403-405 先 dump → **affected**。
- master（907747dd，2026-12-15）：已含 87847710（MR !12628，2026-12-14）：L131
  `FillRouterItemCustomData`（迭代式深度/长度校验）、L695
  `const nlohmann::json &routerJson = jsonBuf.at(ROUTER_MAP);` → **fixed**。

本地快照 2026-12-10 01:21 早于修复，缺陷在位。补丁：
`cases/bundle_router_map_deep_copy_stack_overflow/patch.diff` 仅含 `bundle_parser.cpp` 的
const 引用改造（最小复现修复）；上游完整修复另加 `bundle_util.{h,cpp}` 的迭代校验与新测试。

## 四、诚实边界

- 已证：修复前 `ParseRouterArray` 逐字 + 树内真实 nlohmann 3.12.0，在 128KB 线程栈值拷贝
  2000 层嵌套 routerMap 产生 ASan `stack-overflow`；同 payload 的 `json::parse` 不崩。
- 前置条件：需把恶意 routerMap profile 经安装/共享 HSP 链路送入解析（系统安装器、shell、
  应用市场安装链路或共享包依赖）；未做设备端到端安装触发，未主张普通三方应用可直接调用；
  按 Medium 5.5（`AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`）计。
