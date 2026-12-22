# 工单 41/43：usbfn_cfgmgr_registerprop_null_deref

## 漏洞名称
drivers/peripheral/usb usbfn_cfgmgr_registerprop_null_deref（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：drivers/peripheral/usb
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, master, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/usbfn_cfgmgr_registerprop_null_deref/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：UsbFnCfgMgrRegisterProp 把 NULL 指针按值传给 UsbFnCfgMgrCheckRegist，被调方赋的是自己的副本，返回成功后调用方以 fnCfgPropMgr->isDevProp 写空指针；触发路径为 USB 串口(CDC-ACM)属性注册 ioctl，用户态可下发



## 三、漏洞技术细节
usbfn_cfgmgr_registerprop_null_deref

用户态下发 USB_SERIAL_REGIST_PROP IOCTL（cdcacm.c:918）→ UsbSerialRegistProp 从 SBuf 读 propName/propValue → UsbFnRegistInterfaceProp → UsbFnCfgMgrRegisterProp：isRegist=0（列表永远空）→ CheckRegist 走 calloc 分支并返回 HDF_SUCCESS → fnCfgPropMgr 仍为 NULL → 写 isDevProp 崩。

源码定位：drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c:1241-1262（UsbFnCfgMgrCheckRegist，形参一级指针）；drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c:1273-1281（fnCfgPropMgr=NULL → 传值 → 解引用）；drivers/peripheral/usb/ddk/device/src/usbfn_sdk_if.c:230-236（UsbFnRegistInterfaceProp → UsbFnCfgMgrRegisterProp）；drivers/peripheral/usb/gadget/function/acm/cdcacm.c:918 → 888（USB_SERIAL_REGIST_PROP → UsbFnRegistInterfaceProp）

候选文档 docs/analysis/drivers_peripheral_usbfn_cfgmgr_null_deref_20261209.md；2026-12-15 补等价 ASan 复现并立为第 30 条。v4.1/v5.0 为重构前内联写法不受影响，缺陷随 CheckRegist 拆分引入。v7.0 分支 gitee 未发布，标 unknown。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/usbfn_cfg/build.sh          # trigger -> ASan SEGV 0x88 WRITE；bash tools/harness/repro/usbfn_cfg/build.sh control  # guard path -> returned -1, exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/usbfn_cfg/build.sh：host cc + ASan，harness.c 包含 extracted.inc（5 个函数逐字取自 OH usbfn_cfg_mgr.c）+ shim.h（DList 定义取自 hdf_dlist.h；HDF_LOGE/UsbFnMemCalloc/snprintf_s 为替身）",
 "command": "bash tools/harness/repro/usbfn_cfg/build.sh [control]",
 "observed": "trigger：ASan SEGV on unknown address 0x000000000088（WRITE），栈顶 UsbFnCfgMgrRegisterProp extracted.inc:94（即 usbfn_cfg_mgr.c:1281 fnCfgPropMgr->isDevProp，0x88 为 isDevProp 在结构体内的偏移），trigger_exit=1；control：name=NULL 命中前置守卫返回 HDF_FAILURE(-1)，control_exit=0。",
 "evidence": "tools/harness/repro/usbfn_cfg/evidence/{trigger,control}.log",
 "scope": "等价 ASan 级：5 个函数逐字取自 OH 源文件，未在真机/驱动域运行。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
把 UsbFnCfgMgrCheckRegist 的出参改为二级指针（struct UsbFnCfgPropMgr **fnCfgPropMgr），函数内解引用赋值，调用处传 &fnCfgPropMgr；或改为返回值返回指针。见 cases/usbfn_cfgmgr_registerprop_null_deref/patch.diff（镜像 patches/usbfn_cfgmgr_registerprop_null_deref.patch）。

补丁：cases/usbfn_cfgmgr_registerprop_null_deref/patch.diff（对 OpenHarmony 树 git apply --check 通过）
