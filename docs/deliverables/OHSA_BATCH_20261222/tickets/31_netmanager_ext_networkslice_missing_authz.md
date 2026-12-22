# 工单 31/43：netmanager_ext_networkslice_missing_authz

## 漏洞名称
foundation/communication/netmanager_ext netmanager_ext_networkslice_missing_authz（新发现）

## 漏洞类型 / 子类型
内存安全类 / CWE-862

## 一、受影响的系统版本或硬件信息
组件：foundation/communication/netmanager_ext
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/netmanager_ext_networkslice_missing_authz/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:L 6.6）
定级理由：SA 8301 的 NetworkSliceStub 七个事务无任何调用者鉴别（分发表无权限位、stub 与服务实现均无 token/身份判定）；任意能访问该 SA 的本地进程可改写运营商 URSP 策略。SELinux 域策略未核实，按 Medium 计。



## 三、漏洞技术细节
netmanager_ext_networkslice_missing_authz

本地进程经 GetSystemAbility(8301) 取得代理（SELinux 域策略未核实），按公开描述符 OHOS.NetManagerStandard.INetworksliceService 填 WriteInterfaceToken，直接发事务 SET_NETWORKSLICE_UEPOLICY（或 INIT_UEPOLICY / SETSASTATE 等），数据为按 3GPP 编码的 URSP 字节。无需任何权限声明或用户交互。

源码定位：foundation/communication/netmanager_ext/services/networkslicemanager/src/networkslice_stub.cpp:32-67（7 个裸函数指针表项 + OnRemoteRequest 仅比对描述符）；foundation/communication/netmanager_ext/services/networkslicemanager/src/networkslice_stub.cpp:69-179（OnSetNetworkSlicePolicy 等处理函数，只校验 buffersize 0<size<=65535）；foundation/communication/netmanager_ext/services/networkslicemanager/src/networkslice_service.cpp:188（SetNetworkSliceUePolicy 入口）；foundation/communication/netmanager_ext/sa_profile/8301.json（SA 8301，libnetworkslice_manager.z.so，run-on-create）；foundation/communication/netmanager_ext/interfaces/innerkits/networksliceclient/include/i_networkslice_service.h:28（公开描述符常量）；base/telephony/cellular_data/services/src/data_connection_manager.cpp:501（预期调用方，唯一引用）

候选文档 docs/analysis/netmanager_ext_networkslice_missing_authz_20261210.md；2026-12-16 补分支实证并立为第 35 条（源级）。发现方式为按 SA 反查（非代码形态扫描）。可达性如实标注：SELinux 域策略未核实、URSP 需合法 3GPP 编码。v7.0 取 gitcode 镜像。

## 四、PoC & Exploit
验证层级：源码级核验（缺陷形态在位，运行环境未建立）



运行证据：
{
 "archived": false,
 "result": "SOURCE_ONLY",
 "note": "系统 SA（netmanager 进程内，IPC 服务）需要完整 IPC/samgr 环境与 SELinux 域才能驱动，隔离 harness 未构造；本条为源级确认。分支结论来自 gitee/gitcode 逐分支取源核对。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 NetworkSliceStub::OnRemoteRequest 的 memberFuncMap_ 分发之前统一校验调用者身份，只放行电话数据栈（如 IsSystemCalling / 仅允许 cellular_data 的 token），或改用 netmanager_base 的带权限分发表写法：写类事务（SET_NETWORKSLICE_UEPOLICY、NETWORKSLICE_INIT_UEPOLICY、ALLOWEDNSSAI_RPT、EHPLMN_RPT、SETSASTATE）声明 Permission::CONNECTIVITY_INTERNAL，读类（GETRSDBYDNN、GETRSDBYNETCAP）声明 Permission::GET_NETWORK_INFO。本条仅给修改方向，未附可应用补丁（权限 API 接线需平台侧确认）。

补丁：cases/netmanager_ext_networkslice_missing_authz/patch.diff（对 OpenHarmony 树 git apply --check 通过）
