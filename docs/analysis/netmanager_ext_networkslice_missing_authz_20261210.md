# netmanager_ext 网络切片 SA：七个事务无调用者鉴别（CWE-862）

- 仓库：`foundation/communication/netmanager_ext`
- 位置：`services/networkslicemanager/src/networkslice_stub.cpp`
- SA：`8301`（`libnetworkslice_manager.z.so`，进程 `netmanager`，`run-on-create: true`，`distributed: false`）
- 类型：权限提升 / 缺失授权（CWE-862 Missing Authorization）
- 证据等级：源级确认（未做运行时复现）→ **第 35 条（2026-12-16 立）**；分支实证：v5.1/v6.0/v7.0/master 在位，v4.1/v5.0 未引入

## 一、形态

`NetworkSliceStub` 把七个事务码挂在一张**只存成员函数指针**的表上，表项里没有权限位：

```cpp
NetworkSliceStub::NetworkSliceStub()
{
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::SET_NETWORKSLICE_UEPOLICY)] =
        &NetworkSliceStub::OnSetNetworkSlicePolicy;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_ALLOWEDNSSAI_RPT)] =
        &NetworkSliceStub::OnNetworkSliceAllowedNssaiRpt;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_INIT_UEPOLICY)] =
        &NetworkSliceStub::OnNetworkSliceInitUePolicy;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_EHPLMN_RPT)] =
        &NetworkSliceStub::OnNetworkSliceEhplmnRpt;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_GETRSDBYDNN)] =
        &NetworkSliceStub::OnGetRouteSelectionDescriptorByDNN;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_GETRSDBYNETCAP)] =
        &NetworkSliceStub::OnGetRSDByNetCap;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_SETSASTATE)] =
        &NetworkSliceStub::OnSetSaState;
}

int32_t NetworkSliceStub::OnRemoteRequest(uint32_t code, MessageParcel &data,
    MessageParcel &reply, MessageOption &option)
{
    std::u16string myDescripter = NetworkSliceStub::GetDescriptor();
    std::u16string remoteDescripter = data.ReadInterfaceToken();
    if (myDescripter != remoteDescripter) {
        return NETMANAGER_EXT_ERR_DESCRIPTOR_MISMATCH;
    }
    auto itFunc = memberFuncMap_.find(code);
    if (itFunc != memberFuncMap_.end()) {
        auto requestFunc = itFunc->second;
        if (requestFunc != nullptr) {
            return (this->*requestFunc)(data, reply);
        }
    }
    return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
}
```

`OnRemoteRequest` 只比对接口描述符。描述符是公开常量（`GetDescriptor()` 在头文件里，客户端按同一字符串填 `WriteInterfaceToken`），它区分的是「调的是哪个接口」，不是「谁在调」，因此不构成任何授权。

## 二、三层都没有闸门

OpenHarmony 的 SA 调用有三处可以放闸门，这一条三层全空：

**第一层，SA 获取处。** `samgr` 的 `SystemAbilityManager::GetSystemAbility` 不校验调用者。`sa_profile` 的 schema 也没有权限字段——`samgr/services/common/src/parse_util.cpp` 里定义了 30 余个字段常量（`libpath`、`run-on-create`、`distributed`、`bootphase`、`start-on-demand` 等），**没有 `permission`**；全树 146 个 `sa_profile/*.json` 里也搜不到该字段。所以「SA 级访问控制」在这个版本上并不存在，任何进程都能拿到 SA 8301 的代理。

**第二层，stub 分发表。** 上表表项是裸成员函数指针。对照 `netmanager_base` 的写法：

```cpp
memberFuncMap_[static_cast<uint32_t>(ConnInterfaceCode::CMD_NM_ADD_STATIC_ARP)] = {
    &NetConnServiceStub::OnAddStaticArp, {Permission::CONNECTIVITY_INTERNAL}};
```

带 `{Permission::…}` 的表项由框架统一校验，本仓没有采用这种写法。

**第三层，服务实现。** `services/networkslicemanager/` 整个目录（16 个 `.cpp`）里，`CheckPermission`、`VerifyAccessToken`、`VerifyNativeToken`、`IsSystemCaller`、`IsSystemApp` 的出现次数是 **0**；`networkslice_stub.cpp` 与 `networkslice_service.cpp` 各自的计数也是 0。

## 三、可做的事

预期调用方只有一个：`base/telephony/cellular_data/services/src/data_connection_manager.cpp:501`

```cpp
std::vector<uint8_t> buffer = networkSliceUrspInfo->urspInfo;
DelayedSingleton<NetManagerStandard::NetworkSliceClient>::GetInstance()->SetNetworkSliceUePolicy(buffer);
```

即：模组上报 URSP（UE Route Selection Policy，运营商下发的路由选择策略），电话数据栈转交给本 SA。这条路径没有任何调用者鉴别，于是同一条事务可以被任意进程直接发起：

```
事务 0  SET_NETWORKSLICE_UEPOLICY
  OnSetNetworkSlicePolicy(buffer)                 // 只校验 0 < size <= 65535
  → NetworkSliceService::SetNetworkSliceUePolicy  // 打包成 shared_ptr 发布
  → Publish(EVENT_HANDLE_UE_POLICY)
  → NetworkSliceManager::HandleUrspFromUnsolData
  → NrUnsolicitedMsgParser::GetUrspFromUnsolData   // 按 pti/segmentNum 分片重组
  → DecodeUrspFromUnsolData
  → UrspConfig::setUrspRules(plmn, urspRules)      // 覆盖 mUePolicyMap[plmn]
```

被覆盖的这份配置是全网唯一的策略源，所有应用查询时都读它：

```cpp
// NetworkSliceManager::GetRouteSelectionDescriptorByAppDescriptor
if (!sUrspConfig_->SliceNetworkSelection(routeRule, plmn, appDescriptor)) { … }
FillRouteSelectionDescriptor(getSlicePara->ret, routeRule);
NotifySlicePara(getSlicePara);      // 把 S-NSSAI / DNN 交回调用方（cellular_data）
```

于是影响是：**任意进程可以改写运营商路由策略，从而决定别的应用走哪个切片、哪个 DNN。** 具体可做到

- 把目标应用的流量导向攻击者指定的 DNN / S-NSSAI（流量引导，数据经攻击者可控的 APN 出口）；
- 让目标应用匹配不到规则而建链失败（拒绝服务）；
- 事务 6 `NETWORKSLICE_SETSASTATE` 直接开关整个切片能力；
- 事务 2 `NETWORKSLICE_INIT_UEPOLICY` 清空策略，重置为初始态。

## 四、影响边界（不夸大）

- 本 SA 的客户端在 `interfaces/innerkits/`，属内部接口，**第三方应用拿不到 `NetworkSliceClient` 这个类**。但缺的正是服务端校验：应用不需要这个类，只需 `GetSystemAbility(8301)` 拿到 `IRemoteObject`，自己按描述符 `OHOS.NetManagerStandard.INetworksliceService`（`i_networkslice_service.h:28` 的 `DECLARE_INTERFACE_DESCRIPTOR`，公开可见）填 token、按枚举序号 0~6 发事务即可。所以「内部接口」不是边界。
- 我没有做运行时复现，也没有验证应用侧是否受 SELinux 策略限制访问该 SA。若存在 `neverallow` 一类的域隔离，可达性会降到系统域内部。**这一点必须由平台侧确认，本文不做「任意应用可利用」的断言。**
- URSP 的二进制格式由 `NrUnsolicitedMsgParser` 解析，攻击者需要构造合法编码才能走到 `setUrspRules`；解析失败会提前返回。这降低了利用的稳定性，但不构成防护——格式是公开的 3GPP 定义。

## 五、建议的修复

在 `NetworkSliceStub::OnRemoteRequest` 的 `memberFuncMap_` 之前加统一判定，只放行电话数据栈：

```cpp
if (!NetworkSlicePermission::IsSystemCaller()) {
    return NETMANAGER_EXT_ERR_PERMISSION_DENIED;
}
```

或改用 `netmanager_base` 的带权限分发表写法，为写类事务（0/2/3/6）声明 `Permission::CONNECTIVITY_INTERNAL`，读类事务（4/5）声明 `Permission::GET_NETWORK_INFO`。

## 六、这条是怎么找出来的

按 SA 反查，不按代码形态搜。三步：

1. 解析全树 73 个 SA 模块的 `sa_profile/*.json`（146 个文件、109 个 SA 条目），确认 schema 无权限字段；
2. 枚举每个 SA 的 stub，取 `OnRemoteRequest` 与分发表，判三层闸门（分发表权限 / 体内校验 / 身份门控）；
3. 剩下「文件内零鉴权」的服务侧 stub，再逐个读实现。

脚本：`_scratch/_sa_gate_sweep.py`（分发表闸门枚举）、`_scratch/_sa_triage.py`（模块级 perm/ident 计数）、`_scratch/_sa_impl_gate.py`（按继承关系定位实现类）。

### 判据经过两次修正，数字随之变化

第一版判据给出「112 个服务侧零鉴权 stub、31 个两头皆空」，那两组数字**是错的**，错在两处：

- **权限正则漏了主写法。** 第一版只匹配 `CheckPermission`，而 OpenHarmony 最常用的是 `CheckCallingPermission`、`Permission::IsSystemCalling()`、`Permission::X`——`CheckPermission` 匹配不到它们（中间夹着 `Calling`）。窗口管理就是因此被误判为无闸门，实际 `WindowManagerService::CreateWindow` 第一件事就是 `CheckSystemWindowPermission(property)`。修正后候选从 112 降到 107。
- **模块边界取窄了。** 第一版取「最近的 BUILD.gn 目录」，于是蓝牙 stub 所在的 `services/bluetooth/ipc/` 与校验所在的 `services/bluetooth/server/` 被算成两个模块，hidumper 的 `services/zidl/` 更是全仓共享目录。改成锚定 `services/<模块>` 这一级，并把判定换成「谁继承了 `<X>Stub`」——因为真正标识模块的是继承关系（`class DumpManagerService final : public SystemAbility, public DumpBrokerStub` 一句话同时给出了 SA 与 stub），不是路径。

### 还有第三层闸门：URI 授权

修完上面两处仍有 20 个候选，逐个读完才发现漏了一类授权。OpenHarmony 的 SA 授权实际有三种形态：

| 形态 | 写法 | 例子 |
|---|---|---|
| 令牌权限 | `CheckCallingPermission` / 分发表 `{Permission::X}` | `DumpManagerService::Request` 查 `ohos.permission.DUMP` |
| 调用者身份 | `IsSystemCalling()` / `IsSystemApp()` | `CheckSystemWindowPermission` |
| **URI 授权** | `UriPermissionManagerClient::CheckUriAuthorization(uris, flags, tokenId)` | `ObjectEditorManagerSystemAbility::CheckClientFileValid` |

前两版判据只覆盖前两种，所以文件类服务（对象编辑器）被误判为「两头皆空」，实际它对调用者持有的每一个 URI 都逐个核对了读写授权。

### 逐个读的结论

20 个候选里，只有网络切片这一条三种授权全无。其余：

| 候选 | 结论 |
|---|---|
| `dump_broker_stub`（hidumper SA） | 有闸门：`VerifyAccessToken(tokenID, "ohos.permission.DUMP")` |
| `pin_auth_stub`（SA） | 有闸门：`CheckPermission(ACCESS_PIN_AUTH)` |
| `intention_stub`（msdp） | 有闸门：`intention_service.cpp` 内 33 处权限判定 |
| `object_editor_manager_stub`（SA） | 有闸门：`CheckUriAuthorization` 逐 URI 核对 |
| `aot_compiler_interface_stub`（SA 5300） | **无调用者鉴别**，但有 30 余项参数校验（路径穿越、`/data/app/el1/\d+/aot_compiler/ark_profile` 正则、fs-verity、bundle uid/gid、appIdentifier）。残余风险限于资源消耗，不构成越权 |
| `devicestatus_srv_stub`、`medical_client_stub`、`sensor_client_stub`、`distributed_extension_stub`、`form_supply_stub` | 空壳：`OnRemoteRequest` 只比对描述符，所有事务码一律转 `IPCObjectStub`，即未接线的存根 |
| `*_client_stub`、`*_callback_stub`、`*_observer_stub`、`inputer_*`、`form_host`/`form_provider` | 回调方向：服务端回调客户端，信任方向相反，本就不该有鉴权 |
| `session_manager_service_stub`（SCB，SA 4607） | 仅 2 个事务，且 SCB 为独立进程的会话板，其调用方由 `WindowManagerService` 经系统侧建立，未继续深挖 |

