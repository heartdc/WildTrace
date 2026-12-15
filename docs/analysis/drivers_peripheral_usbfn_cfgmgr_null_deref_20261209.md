# Candidate: OpenHarmony USB Device DDK 属性注册接口必然空指针解引用

Status: `candidate` → **第 30 条（2026-12-15 立）**：等价 ASan 复现已归档（`tools/harness/repro/usbfn_cfg/build.sh`，trigger=ASan SEGV 0x88 WRITE / control=returned -1 exit 0）；分支核对 v4.1、v5.0 未受影响（内联写法），v5.1/v6.0/master 在位。

## 一、缺陷

`drivers_peripheral` `usb/ddk/device/src/usbfn_cfg_mgr.c`，两个函数。

**被调方（1241 行）** 最后一个形参是**一级指针**（按值传递），函数体把形参本身重新指向查找结果或新分配的对象：

```c
static int32_t UsbFnCfgMgrCheckRegist(const struct UsbFnInterface *intf, const struct UsbFnRegistInfo *registInfo,
    uint8_t isDevProp, int32_t isRegist, struct UsbFnCfgPropMgr *fnCfgPropMgr)   /* 1242：一级指针 */
{
    if (isRegist != 0) {
        if (isDevProp == 0) {
            return HDF_FAILURE;
        } else {
            fnCfgPropMgr = UsbfnCfgMgrFindPropMgr(intf, registInfo->name);   /* 1248：只改本地副本 */
            if (fnCfgPropMgr == NULL) { ... return HDF_FAILURE; }
        }
    } else {
        fnCfgPropMgr = UsbFnMemCalloc(sizeof(struct UsbFnCfgPropMgr));       /* 1255：只改本地副本 */
        if (fnCfgPropMgr == NULL) { ... return HDF_FAILURE; }
    }
    return HDF_SUCCESS;                                                      /* 1261 */
}
```

**调用方（1264 行）** 的 `fnCfgPropMgr` 声明为 `NULL`，此后**再没有任何赋值**，而 1276 行把它按值传了进去：

```c
int32_t UsbFnCfgMgrRegisterProp(const struct UsbFnInterface *intf, const struct UsbFnRegistInfo *registInfo)
{
    ...
    struct UsbFnCfgPropMgr *fnCfgPropMgr = NULL;                              /* 1273 */
    uint8_t isDevProp = (uint8_t)IsDevDescProp(registInfo->name);
    int32_t isRegist = IsPropRegisted(intf, registInfo->name);
    int32_t ret = UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist, fnCfgPropMgr);  /* 1276 */
    if (ret != HDF_SUCCESS) {
        HDF_LOGE("%{public}s: UsbFnCfgMgrCheckRegist failed", __func__);
        return HDF_FAILURE;
    }
    fnCfgPropMgr->isDevProp = isDevProp;                                      /* 1281：解引用，必然为 NULL */
    fnCfgPropMgr->intf = intf;                                                /* 1282 */
    ret = snprintf_s(fnCfgPropMgr->name, MAX_LEN, MAX_LEN - 1, "%s", registInfo->name);   /* 1283 */
    ...
}
```

C 的参数是值传递，`fnCfgPropMgr = ...` 改的是被调方栈上的副本。**只要 `UsbFnCfgMgrCheckRegist` 返回 `HDF_SUCCESS`，
1281 行就是一次必然的空指针写**——不是"可能"。

## 二、这个是必然而不是偶发

`UsbFnCfgMgrCheckRegist` 有两条返回 `HDF_SUCCESS` 的路径，两条都在返回前刚给自己那份副本赋过值：

| 分支 | 条件 | 返回前做的事 | 调用方拿到的值 |
|---|---|---|---|
| 已注册 | `isRegist != 0 && isDevProp != 0` | 1248 查找并赋给副本 | 仍是 `NULL` |
| 新注册 | `isRegist == 0` | 1255 `UsbFnMemCalloc` 并赋给副本 | 仍是 `NULL` |

其余分支一律返回 `HDF_FAILURE`，于是直接 `return HDF_FAILURE`（1279 行）不碰 1281。
**能走到 1281 的每一条路径上，指针都还是 `NULL`。**

更进一步：列表 `g_cfgEntry` 唯一的插入点是 1302 行的
`DListInsertTail(&fnCfgPropMgr->entry, &g_cfgEntry);`，而它在 1281 之后就崩了、永远执行不到。
所以 `IsPropRegisted()`（1275 行）永远返回 0，`isRegist` 恒为 0 → 每次都走 calloc 分支 →
**每次调用都必然崩，并且 1255 行分配的对象每次都泄漏**（调用方指针仍是 `NULL`，1302 行也走不到，
这块内存在进程生命周期内不可达）。

## 三、旁证：这是笔误，不是有意设计

同一个文件里，兄弟函数 `UsbFnCfgMgrSetProp`（1397 行起）明显知道"被调方的赋值不会回传"，它**自己在调用方做查找**：

```c
struct UsbFnCfgPropMgr *fnCfgPropMgr = NULL;
if (isRegist != 0) {
    fnCfgPropMgr = UsbfnCfgMgrFindPropMgr(intf, name);      /* 1399：自己查，不指望 helper */
    if (fnCfgPropMgr == NULL) {
        return HDF_FAILURE;
    }
    int32_t ret = snprintf_s(fnCfgPropMgr->value, ...);     /* 1403：拿到的是真指针 */
    ...
}
```

`UsbFnCfgMgrRegisterProp` 却没有这么做——它把查找/分配整体丢给了 helper，再指望 helper 把结果传回来。
这两处面向同一张链表、同一个结构体，写法不一致，符合"抄写/重构时把出参降级成一级指针"的特征。

## 四、可达性

`UsbFnCfgMgrRegisterProp` 是公开 DDK 接口 `UsbFnRegistInterfaceProp` 的实现体（`usbfn_sdk_if.c:230`），
声明在公开头文件 `usb/interfaces/ddk/device/usbfn_interface.h:338`。

生产代码里已有调用方，来自 CDC-ACM 串口功能，**由用户态 IOCTL 命令驱动**：

| 层级 | 位置 | 说明 |
|---|---|---|
| 触发 | `usb/gadget/function/acm/cdcacm.c:918` | `case USB_SERIAL_REGIST_PROP:` |
| → | `cdcacm.c:919` → `869` | `UsbSerialRegistProp(acm, data)` |
| → | `cdcacm.c:884`–`888` | 用 SBuf 里读出的 `propName` / `propValue` 填 `registInfo`，调 `UsbFnRegistInterfaceProp` |
| → | `usbfn_sdk_if.c:236` | `UsbFnCfgMgrRegisterProp(interface, registInfo)` |
| → | `usbfn_cfg_mgr.c:1276` | `UsbFnCfgMgrCheckRegist(..., fnCfgPropMgr)`，`fnCfgPropMgr == NULL` |
| → | `usbfn_cfg_mgr.c:1281` | `fnCfgPropMgr->isDevProp = isDevProp;` **崩溃** |

`propName` / `propValue` 来自 `HdfSbufReadString(data)`，即用户态下发，长度与内容都不受驱动控制；
1283 行的 `snprintf_s(fnCfgPropMgr->name, ...)` 在崩溃之后，暂不涉及越界问题。

两个源文件都在 `usb/ddk/BUILD.gn` 的 `sources` 里（183 行、186 行），不是条件编译的死代码。

## 五、影响

- **崩溃 / DoS**：驱动域空指针写，`fnCfgPropMgr->isDevProp` 写的是地址 `0x0 + offsetof(isDevProp)`。
  改动 `USB_SERIAL_REGIST_PROP` 命令参数（如 `propName` 取任意非空串）即可进入。
- **内存泄漏**：1255 行 `UsbFnMemCalloc` 的对象每次调用都泄漏一次，重复下发可稳定推高驱动堆占用。
- **功能不可用**：USB 设备侧属性注册通道（`UsbFnRegistInterfaceProp` 公开 API）整体不可用，
  即使不崩也拿不到注册结果——`UsbGetInterfaceProp` 永远读不到已注册属性。

**诚实评级**：CWE-476 空指针解引用 + CWE-401 内存泄漏，T1 级（确定赋值 NULL 后解引用、
无任何检查、无任何其它赋值路径）。按 OpenHarmony 安全评分属于"拒绝服务 / 稳定性"类，
不属于越权或内存破坏。触发需要能对 ACM 串口设备下发 IOCTL，属本地未特权或低权限可达
（具体 SELinux 标签未核，见第六节）。

## 六、未证明的部分

- 没有编译并运行 OpenHarmony 的 USB device DDK，未实测崩溃点。
- 未核 `USB_SERIAL_REGIST_PROP` 这个 IOCTL 在 SELinux 策略下的可达权限（是否要求
  `ohos.permission.xxx` 或特定设备标签），因此"未特权"只是从代码路径推断，未在策略层验证。
- 未确认各产品形态是否默认编入 ACM 串口功能（`cdcacm.c` 的实际编译单元由产品配置决定）。
- 单元测试 `usb/test/unittest/device_sdk/usb_device_sdk_if_test.cpp:359` 起有多处调用，
  若该单测在 CI 中被启用，应当同样崩溃——未核 CI 是否运行该用例。

## 七、建议修复

```c
/* 方案一：恢复成二级指针，与文件内其它出参风格一致 */
static int32_t UsbFnCfgMgrCheckRegist(const struct UsbFnInterface *intf,
    const struct UsbFnRegistInfo *registInfo, uint8_t isDevProp, int32_t isRegist,
    struct UsbFnCfgPropMgr **fnCfgPropMgr)
{
    ...
    *fnCfgPropMgr = UsbfnCfgMgrFindPropMgr(intf, registInfo->name);
    ...
    *fnCfgPropMgr = UsbFnMemCalloc(sizeof(struct UsbFnCfgPropMgr));
    ...
}
/* 调用处 */
int32_t ret = UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist, &fnCfgPropMgr);
if (ret != HDF_SUCCESS || fnCfgPropMgr == NULL) {
    return HDF_FAILURE;
}

/* 方案二：让 helper 返回指针（更贴合它现在的职责），失败用 NULL 表达 */
static struct UsbFnCfgPropMgr *UsbFnCfgMgrCheckRegist(...);
/* 调用处 */
fnCfgPropMgr = UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist);
if (fnCfgPropMgr == NULL) {
    return HDF_FAILURE;
}
```

两种方案都要在调用方补一次 `fnCfgPropMgr == NULL` 复检，与 1399–1402 行的兄弟实现对齐。

## 八、复算方式

```bash
python -m ohvul.autopilot <drivers_peripheral 根目录> --output <out>
# findings.json 中 pattern=P6_null_deref,
#   file=usb/ddk/device/src/usbfn_cfg_mgr.c, line=1264,
#   struct_type=fnCfgPropMgr, provability=T1
```

检出规则：`ohvul/autopilot.py` 的 `_p6_access_states`（access state=Null，reason=assigned-null）。
该规则在 `drivers_peripheral`（11,920 条候选）上报 45 条高危：P6 38 / P8 5 / P10 2，
其中绝大部分落在 `tests/`、`fuzztest/` 下。产品代码 5 条，逐条核验后：

| 位置 | 结论 |
|---|---|
| **本条 `usbfn_cfg_mgr.c:1265`** | **真实缺陷** |
| `usb/ddk/host/src/linux_adapter.c:1469` | 误报：`request = NULL` 在 `#ifdef USB_EVENT_NOTIFY_LINUX_NATIVE_MODE` 臂内，解引用在 `#else` 臂 |
| `camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp:31` | 误报：`sptr<SurfaceBuffer>` 由 `RequestBuffer(sptr<T>&, ...)` 回填，签名在另一仓库 |
| `usb/ddk_service/common/src/usb_ddk_permission.cpp:81` / `:95` | 误报：P10 按名字匹配，未识别 `VerifyPermission` 本身就是通过函数指针 `g_verifyAccessToken` 做的权限校验 |

## 九、与上一单的关系

`docs/analysis/hdf_audio_usb_mixer_null_deref_20261209.md` 是同一个缺陷族的另一实例：
被调方用一级指针形参接收调用方的对象、赋值只改了副本、调用方随后解引用自己的 `NULL`。
两单分布在两个不同仓库（`drivers_hdf_core`、`drivers_peripheral`）的不同子系统（音频、USB），
都是"同文件里有写对的兄弟实现"这一特征——说明这是该代码库里可重复出现的缺陷模式，
而不是孤立的手误。
