# 工单 40/43：usb_ddk_permission_dangling_fnptr

## 漏洞名称
drivers/peripheral/usb usb_ddk_permission_dangling_fnptr（新发现）

## 漏洞类型 / 子类型
信息泄露类 / 敏感信息泄露（CWE-672）

## 一、受影响的系统版本或硬件信息
组件：drivers/peripheral/usb
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/usb_ddk_permission_dangling_fnptr/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:H 5.3）
定级理由：InitVerifyAccessToken 在 dlsym(GetApiVersion) 失败分支里 dlclose 了库、清了 g_libHandle，却没有复位已赋值的 g_verifyAccessToken（v5.1/6.0/7.0）；VerifyPermission 的判空放行后调用悬垂指针，跳到已卸载代码段（SIGSEGV / 地址被复用则调用目标不受控）。触发需 wrapper 库与服务版本错配，故 AC:H。



## 三、漏洞技术细节
usb_ddk_permission_dangling_fnptr

libusb_ddk_dynamic_library_wrapper.z.so 导出 VerifyAccessToken 但不导出 GetApiVersion（wrapper 与服务版本错配）：InitVerifyAccessToken 赋值 g_verifyAccessToken 后 dlsym(GetApiVersion) 失败，dlclose 卸载库且只清 g_libHandle；VerifyPermission 判空为非空后调用该指针，落入已卸载的代码段。

源码定位：drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp:36-66（InitVerifyAccessToken：L56 赋值、L58-64 失败分支缺复位）；drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp:78-90（VerifyPermission：L82 判空、L87 调用）；drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp:68-76（Reset 里 L71 复位 g_verifyAccessToken，失败分支缺的正是这句）；drivers/peripheral/usb/ddk_service/usb_service/libusb_ddk_dynamic_library_wrapper.map（正常版本同时导出两符号 → 缺陷需版本错配）

候选文档 docs/analysis/drivers_peripheral_usb_ddk_permission_dangling_fnptr_20261209.md（原记 gitee master 未修，系 gitee 快照陈旧所致）；本轮查 gitcode：5.1/6.0/7.0 在位、master 已修、4.1/5.0 未引入。立为第 40 条。前置条件为 wrapper 与服务版本错配，按 Medium (5.3) 计。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/usbddk_dangling/build.sh          # trigger -> SIGSEGV, exit 139；bash tools/harness/repro/usbddk_dangling/build.sh control  # returned 1, exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/usbddk_dangling/build.sh：host c++，harness.cpp 含 extracted.inc（usb_ddk_permission.cpp L27-102 逐字，取自 gitcode OpenHarmony-7.0-Release 141a70d8）+ shim.h（HDF_* / IPCSkeleton 为桩）+ 假 wrapper 库（lib_trigger 只导出 VerifyAccessToken；lib_control 同时导出 GetApiVersion）",
 "command": "bash tools/harness/repro/usbddk_dangling/build.sh [control]",
 "observed": "trigger：dlopen 成功 → dlsym(VerifyAccessToken) 成功 → dlsym(GetApiVersion) 失败 → dlclose → VerifyPermission 中 g_verifyAccessToken 非空 → 调用 → SIGSEGV（trigger_exit=139）；gdb：#0 0x00007ffff7fb70f9 in ??（已卸载库地址），#1 VerifyPermission extracted.inc:62（= 源 L87）。control：wrapper 两符号齐全，InitVerifyAccessToken 成功，VerifyPermission 返回 true（returned 1），control_exit=0。",
 "evidence": "tools/harness/repro/usbddk_dangling/evidence/{trigger,control,gdb}.log",
 "scope": "等价 harness：四个函数逐字取自 v7.0 文件；dlopen/dlclose 为真实 glibc 调用，wrapper 为测试替身（按测例只导出/双导出符号）；HDF 日志与 IPCSkeleton 为桩。未在 OpenHarmony 设备/服务上运行。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 getApiVersionPtr == nullptr 分支补 g_verifyAccessToken = nullptr;（或把 g_verifyAccessToken 的赋值推迟到两个 dlsym 都成功之后），恢复不变量：g_libHandle == nullptr 时两个函数指针都为 nullptr。gitcode master d2c6600 已按此修复。见 cases/usb_ddk_permission_dangling_fnptr/patch.diff（镜像 patches/usb_ddk_permission_dangling_fnptr.patch，基线为 v7.0 文件）。

补丁：cases/usb_ddk_permission_dangling_fnptr/patch.diff（对 OpenHarmony 树 git apply --check 通过）
