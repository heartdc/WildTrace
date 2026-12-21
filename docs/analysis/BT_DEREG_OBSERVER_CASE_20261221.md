# #19 bluetooth DeregisterServerObserver 成案与分支判定修正（2026-12-21）

## 一、背景

OPEN_CANDIDATES_LEDGER #19：bluetooth_service（系统进程）socket 服务端
`DeregisterServerObserver` 链路的无权限空指针解引用。2026-10-17 已有真库 PoC
（exit 139，崩溃帧 `bluetooth_socket_server.cpp:54:51`），但当时的上游核验
认为「gitee master 存在 memberFuncMap_ 键名手误 → IPC 入口被掩盖 → 待上游
修复键名后恢复可达」，加上 gitcode master raw 不可达，候选悬置。

## 二、本轮分支核验（六分支 sha256 固化）

| 分支 | bluetooth_socket_stub.cpp | map 形态 | 判定 |
|---|---|---|---|
| master（本地 @2e9e230） | c65d20d1… | STUB_FUNC 常量 map，**键名正确**（DEREGISTER_SERVER_OBSERVER→DeregisterServerObserverInner，权限 nullptr） | **affected**（真库复现） |
| v7.0（gitcode raw） | c65d20d1…（与 master 逐字节一致） | 同上 | **affected**（branch_src） |
| v4.1 / v5.0 | 01fca986…（同哈希） | 旧式构造函数赋值，**键名手误**：DEREGISTER_SERVER_OBSERVER 被二次赋值为 DeregisterClientObserverInner（空操作） | not_affected（入口被掩盖） |
| v5.1 | 9e3637d3… | 同旧式手误 | not_affected |
| v6.0 | e75fd80f… | 同旧式手误 | not_affected |

**台账判定修正**：手误不存在于 master/v7.0——它们已重构为 STUB_FUNC 写法且
键名正确。缺陷在 master/v7.0 **当前可达**（真库 PoC 与源码形态互证）；手误
仅存在于 v4.1–v6.0，且在那四支上恰好把入口换成了空操作实现（缺陷不可达）。
2026-10-17 观察到的「二次赋值」是 gitee 旧分支形态的代码，当时误记为 master
状态；「gitcode master raw 不可达」的空缺由本轮 raw.gitcode 实测补齐。

## 三、缺陷链（master/v7.0 形态）

```
stub bluetooth_socket_stub.cpp:38   STUB_FUNC(DEREGISTER_SERVER_OBSERVER,
                                     DeregisterServerObserverInner, nullptr)
                                     ↑ 权限 nullptr = 无权限要求
                                    （对照 CONNECT/LISTEN 双权限）
stub :121-127                       iface_cast(data.ReadRemoteObject()) 无判空
                                    （对照同文件 RegisterClientObserverInner:145
                                     有 CHECK_AND_RETURN_LOG_RET——修复模式对照）
server bluetooth_socket_server.cpp:54 observer->AsObject() ← SIGSEGV 点
```

攻击：任意应用 → SAMGR 取蓝牙 socket SA 代理 →
`SendRequest(DEREGISTER_SERVER_OBSERVER, 正确 token + 省略 observer)` →
无权限拦截 → ReadRemoteObject()==null → `AsObject()` 解引用 → 蓝牙系统
服务进程崩溃。DEREGISTER_CLIENT_OBSERVER 键在 master 恰好映射到空操作实现
（不读 Parcel 直接回 BT_NO_ERROR），故仅 Server 侧一条可走——与台账 10-17
分析一致。

## 四、真库复现（2026-12-21 复跑）

`tools/validation_cases/run_bt_dereg.sh`（官方树 + 官方 ninja 产物 +
官方编译参数 PoC）：

- run_exit=**139**（SIGSEGV）；
- FAULT_PC=0x…b369c 符号化：
  `OHOS::Bluetooth::BluetoothSocketServer::DeregisterServerObserver(...)`
  @ `bluetooth_socket_server.cpp:54:51`；
- 崩溃段归因 `libbluetooth_server.z.so`（mapped-segment，非 PoC 自身段）；
- 证据全 14 项归档 `tools/harness/repro/bt_service/evidence/`
  （run/gdb/build.log、attribution、client sha256、library-git-version
  2e9e230、inputs 前后 sha256 等）。

## 五、成案

`cases/bt_service_dereg_server_observer_null_deref/`：

- **new_discovery=true**（无 CVE/工单，未经外部确认——按措辞规则只称
  新识别的安全缺陷候选）；
- runtime_status=reproduced_real_library（真库级，第 22 例真库/重建库
  口径中的真库支）；
- 六分支 branch_evidence 显式 tier：master reproduced / v7.0 branch_src
  affected / v4.1–v6.0 branch_src not_affected（手误掩盖，含
  「上游修键名后即恢复可达」注记）；
- patch.diff（master 形态双守卫）对本地树 git apply --check 通过；
  v4.1–v6.0 的键名修正+守卫复合补丁（gitee 形态）对 4.1 文件 dry-run
  通过（归档 D:/cve_data）；
- 与 ipc_cj（OHSA26-092953990）、hiappevent（工单已交）同族：应用可达的
  系统服务 SIGSEGV，无权限要求。

## 六、对数字的影响（报告轨道不更新）

- 案例 65 → **66**（新发现 +1：44→45 项新识别候选）；
- 矩阵 396 格 = 291 affected + 94 not_affected + 11 fixed
  （+6 格：master affected reproduced、v7.0 affected branch_src、
  v4.1–v6.0 四格 not_affected branch_src）；
- tier：reproduced 42（+1）、source 14、branch_src 98（+5）、probe 137、
  pin 0；
- 真库级案例数 21 → 22（run_exit=139 归真库支）；
- 工单 17 张不变（本案未提交——材料齐，是否开单由所有者决定；
  TICKET_DRAFT 在 D:/cve_data/bt_server_dereg_observer/）。

## 七、交接

- vuln_report.py 的 PoC 定位已扩展（drivers 表 + poc 无扩展名兼容），
  本案 PoC 代码块由 `tools/validation_cases/bt_server_dereg_null.cpp` 注入；
- 若后续决定向 OHSA 提交工单：TICKET_DRAFT.md 与双版本补丁已备齐，
  复跑入口 `run_bt_dereg.sh`（三参数：OH 根/构建输出/证据目录）。
