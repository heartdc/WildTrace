# Candidate: OpenHarmony USB DDK 权限查询在符号缺失时留下悬垂函数指针，后续调用落入已卸载代码段

Status: `candidate` → **第 40 条（2026-12-16 立）**：等价 harness 已归档（`tools/harness/repro/usbddk_dangling/build.sh`，trigger=SIGSEGV exit 139 / control=returned 1 exit 0）；上游核对（gitcode）：v5.1/v6.0/v7.0 在位，master d2c6600 已修（补 g_verifyAccessToken = nullptr），v4.1/v5.0 未引入。**前置条件为动态库与服务版本不匹配**，非任意攻击者可直接触发。
因此本单定位为稳健性 / 安全性缺陷（CWE-672 资源释放后使用），不按"必然崩溃"计。

## 一、缺陷

`drivers_peripheral` `usb/ddk_service/common/src/usb_ddk_permission.cpp`，
`InitVerifyAccessToken()`（35–66 行）。

```cpp
static void *g_libHandle = nullptr;                      /* 31 */
static VerifyAccessTokenFunc g_verifyAccessToken = nullptr;   /* 32 */

static void InitVerifyAccessToken()
{
    if (g_verifyAccessToken != nullptr) {                /* 38：已初始化就直接返回 */
        return;
    }
    g_libHandle = dlopen("libusb_ddk_dynamic_library_wrapper.z.so", RTLD_LAZY);
    if (g_libHandle == nullptr) { ... return; }

    void *funcPtr = dlsym(g_libHandle, "VerifyAccessToken");
    if (funcPtr == nullptr) {
        ...
        dlclose(g_libHandle);
        g_libHandle = nullptr;
        return;                                          /* 尚未赋值，安全 */
    }

    g_verifyAccessToken = reinterpret_cast<VerifyAccessTokenFunc>(funcPtr);   /* 56：野指针起点 */

    void *getApiVersionPtr = dlsym(g_libHandle, "GetApiVersion");
    if (getApiVersionPtr == nullptr) {
        HDF_LOGE(...);
        dlclose(g_libHandle);                            /* 61：库卸载 */
        g_libHandle = nullptr;
        return;                                          /* 63：g_verifyAccessToken 未清空 */
    }
    g_getApiVersion = reinterpret_cast<GetApiVersion>(getApiVersionPtr);
}
```

第 56 行已经把 `g_verifyAccessToken` 设成 `.so` 里的函数地址；第 61 行把同一个 `.so` `dlclose` 掉之后，
第 63 行只清了 `g_libHandle`，**没有把 `g_verifyAccessToken` 复位**。于是它变成一个指向已卸载代码段的悬垂指针，
且因为第 38 行的短路，再也不会被重新初始化。

## 二、后果：间接调用跳进已卸载代码段

```cpp
bool DdkPermissionManager::VerifyPermission(const std::string &permissionName)
{
    std::lock_guard<std::mutex> lock(g_mutex);
    InitVerifyAccessToken();                             /* 78：早退，什么也没修 */
    if (g_verifyAccessToken == nullptr) {                /* 82：非空 —— 是悬垂指针 */
        return false;
    }
    uint32_t callerToken = IPCSkeleton::GetCallingTokenID();
    int result = g_verifyAccessToken(callerToken, permissionName);   /* 87：调用已卸载代码 */
    ...
}
```

第 82 行的判空**恰好因为指针非空而放行**，第 87 行就是一次跳到已释放映射的间接调用。三种结局：

| `.so` 的引用计数 | 结果 |
|---|---|
| 仍被其他模块持有 | 映射还在，功能正常（掩盖了缺陷） |
| 归零、已 munmap | 取指即 SIGSEGV，USB DDK 服务进程崩溃 |
| 地址已被后续 `dlopen` 的库复用 | 调到不相干的函数入口，参数是两个受控值 |

第三种是唯一有安全含义的分支：**调用目标不再受程序控制**。触发它需要进程在 `dlclose` 之后、下一次权限查询之前
做过一次 `dlopen`，并恰好落在同一虚拟地址——不确定，但也不是不可能。

`GetHapApiVersion()`（93 行）走同一条 `InitVerifyAccessToken()`，但它在 95 行检查的是 `g_getApiVersion`，
该指针此时仍是 `nullptr`，所以这条路径是安全地失败（附带副作用：永远失败，不会重试）。

## 三、前置条件（这是本单的弱点，据实说明）

需要 `libusb_ddk_dynamic_library_wrapper.z.so` **导出 `VerifyAccessToken` 但不导出 `GetApiVersion`**：

- 正常同版本构建里两者同时存在，不会走到第 59 行；
- 版本错配才会命中：`GetApiVersion` 是后加的符号，若 USB DDK 服务（较新）与 wrapper 库（较旧）来自不同版本，
  或 OEM 自行替换了该 wrapper，就会命中；
- OpenHarmony 的 SA 支持独立升级，这种错配不是纯粹的理论假设。

因此本单**不主张**"任意应用可触发"，只主张"版本错配时由数据面崩溃/行为异常"，并按 CWE-672 报。

## 四、修复建议

第 59–64 行的早退分支里补一行复位，或把赋值推迟到两个 `dlsym` 都成功之后（更干净）：

```cpp
void *funcPtr = dlsym(g_libHandle, "VerifyAccessToken");
void *getApiVersionPtr = (funcPtr == nullptr) ? nullptr : dlsym(g_libHandle, "GetApiVersion");
if (funcPtr == nullptr || getApiVersionPtr == nullptr) {
    HDF_LOGE("%{public}s dlsym failed: %{public}s", __func__, dlerror());
    dlclose(g_libHandle);
    g_libHandle = nullptr;
    g_verifyAccessToken = nullptr;      /* 本次未赋值，保持不变量：句柄为空 ⇒ 两个指针都为空 */
    g_getApiVersion = nullptr;
    return;
}
g_verifyAccessToken = reinterpret_cast<VerifyAccessTokenFunc>(funcPtr);
g_getApiVersion = reinterpret_cast<GetApiVersion>(getApiVersionPtr);
```

关键是恢复这条不变量：**`g_libHandle == nullptr` 时 `g_verifyAccessToken` 与 `g_getApiVersion` 必须都为 `nullptr`**。
第 50–54 行的分支已经满足它，第 59–64 行破坏了它，`Reset()`（69–76 行）满足它。按不变量统一，缺陷就消失了。

## 五、核查记录

- 本地树：`D:/cve_data/oh_drivers_peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp`
- 上游核验：`https://gitee.com/openharmony/drivers_peripheral/raw/master/usb/ddk_service/common/src/usb_ddk_permission.cpp`
  —— 2026-12-09 拉取，与本地树逐字一致，缺陷仍在。
- 未做：构造版本错配的库做运行时复现；未向 OpenHarmony 提交 issue。
- 与另一类已记录的 P10 误报区分：本文件曾被检测器报为"`InitVerifyAccessToken()` 返回值被丢弃"，
  那是误报（该函数返回 `void`，且紧随其后就有 `== nullptr` 守卫），检测规则已修正；本单是读代码时另行发现的独立缺陷。
