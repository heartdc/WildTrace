# stub 权限 nullptr + observer 无判空模式全库清点（2026-12-21，hunt/2026-12 分支）

## 一、动机

bt 案（bt_service_dereg_server_observer_null_deref）暴露的组合模式：

```
STUB_FUNC(<CODE>, <XxxInner>, nullptr)          ← 权限项 nullptr（无权限要求）
  → Inner: iface_cast(data.ReadRemoteObject())   ← 无判空
  → Server: Register/Deregister<Observer>(...)    ← 无判空
  → observer->AsObject()                          ← SIGSEGV
```

假设：该组合可能系统性存在（下一个工单族）。本轮全库验证。

## 二、清点范围与方法

1. **bluetooth_service**（模式发源地）：15 个 stub 文件、11 个 profile 的
   server 层逐穿透（STUB_FUNC nullptr 项 × server Register/Deregister 判空）；
2. **dsoftbus**：standard 框架 softbus_server_stub 74 个入口的权限映射
   （memberPermissionMap_）与 observer 链；
3. **全 foundation 树**：`iface_cast(ReadRemoteObject())` 无判空启发式扫描
   （97 个候选点，逐个核读）。

## 三、结果（负结果，bt socket 为孤例）

### bluetooth_service：23+6+5+5+4+4+3+2×5 个 nullptr 项的穿透结论

| profile | stub nullptr 项 | server 判空 | 结论 |
|---|---|---|---|
| host（23 项） | 6 个 observer 相关 | 6/6 有 `observer == nullptr` 守卫 | 安全 |
| avrcp_tg / avrcp_ct | Register/Unregister | 有守卫 | 安全 |
| a2dp_sink / a2dp_source / hfp_ag | Register/Deregister | 有守卫 | 安全 |
| ble_central_manager / ble_advertiser | Register/Deregister | 有守卫（lambda 内+外） | 安全 |
| hid_host / pan | Register/Deregister | pan 直接 NOT_SUPPORT；hid 有守卫 | 安全 |
| **hfp_hf** | 2 项 | **Register/Deregister 均无判空** → `RemoteObserverList::Register/Deregister` 内 `observer->AsObject()` **解引用 null sptr**（sptr::operator-> 返回 refs_，null 调虚函数 SIGSEGV） | **缺陷在位但被 feature flag 关闭**：`bluetooth.gni:29 bluetooth_service_hfp_hf_feature = false`（硬编码默认，无产品覆盖；x86_64_virt 产物 `nm libbluetooth_server.z.so | grep HfpHf` = 0 证实） |

### dsoftbus：74 入口仅 1 个 nullptr

`SERVER_SESSION_SENDMSG`（nullptr）但有 `TransGetAndComparePid`（会话属主
校验）替代——安全。Reg/UnregDataLevelChangeCb 有权限+包名双重门。

### foundation 全树（97 个启发式候选）

- window_manager（scene/session/screen 三组 stub）：全判空；
- distributed_hardware_fwk（10 处）：全判空 + 权限；
- distributed_input（17+ 处）：全判空 + 权限（ENABLE_DISTRIBUTED_HARDWARE）；
- object_editor：全判空；
- bluetooth socket（3 处）：即已知 bt 案。

## 四、结论与方法学

1. **该模式族已收敛为孤例**：bt socket stub 的 DEREGISTER_SERVER_OBSERVER 是
   全树唯一产品可达的「无权限 + 无判空」observer 链（已立案 4adb3a0）。
   上游对 observer 注册/注销的判空纪律整体良好（尤其较新的 distributed_hardware
   系列全带权限+判空双守卫）。
2. **hfp_hf 缺陷记录在案但不立案**：代码在仓（master 与 v4.1-v6.0 均为无守卫
   形态，v7.0 与 master 同源），但 `bluetooth_service_hfp_hf_feature=false`
   使产品不含该 server。若上游开启该 feature 或某产品覆盖此开关，缺陷即恢复
   可达——按 lwip 案口径，此处如实记录、不开案（编译范围外）。
   `RemoteObserverList::Register`（remote_observer_list.h L88-115）与
   `Deregister`（L~130）的 `observer->AsObject()` 无参判空是**模式级弱点**，
   修复建议：在模板函数入口补 `if (observer == nullptr) return false;`
   （一处修复保护全部 11 个 profile）。
3. 启发式脚本局限（供复用）：正则把 `if (callback == nullptr)` 后的调用误判
   为「调用先于检查」——本次人工复核修正；若二次使用需改为语句级解析。

## 五、对数字的影响

无新案、无改判。本文件为模式清点负结果记录（与 DSOFTBUS_JSON_FACE 负结果
构成同一结论的两面：**系统服务的 IPC stub 层纪律良好，漏洞集中在 CJ FFI
边界层与个别历史遗漏（bt socket/hfp_hf）**）。
