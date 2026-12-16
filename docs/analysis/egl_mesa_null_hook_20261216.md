# 新候选：graphic_2d EGL wrapper mesa 分支空函数指针调用（CWE-476）

日期：2026-12-16　状态：`reproduced_equivalent`（等价 ASan harness）　严重度：Medium 4.7

来源：快照缺口复核——本地 2026-12-10 01:23 快照缺上游 2026-12-15 提交
`9c208058`（`fix(egl): guard mesa dispatch against missing driver entries`）。

## 一、缺陷

`foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp` L20-48：

```cpp
#ifdef OPENGL_WRAPPER_ENABLE_GL4
#define CALL_HOOK_API_RET(api, ...)                                     \
    do {                                                                \
        bool eglCoreInitRet = OHOS::EglCoreInit();                      \
        if (eglCoreInitRet && OHOS::gWrapperHook.useMesa) {             \
            return OHOS::gWrapperHook.egl.api(__VA_ARGS__);             \  // 未判空
        } else if (...CheckEglWrapperApi(#api)) { ... }
```

- 在 `OPENGL_WRAPPER_ENABLE_GL4` 构建（BUILD.gn:33/281）下，两个分发宏
  `CALL_HOOK_API` / `CALL_HOOK_API_RET` 的 mesa 分支直接调用
  `OHOS::gWrapperHook.egl.<api>`，**没有检查该函数指针是否为空**；而同一文件的
  `CALL_HOOK_API` 另一分支（wrapper Impl）都经 `CheckEglWrapperApi` 保护。
- `EglWrapperLoader::LoadEgl`（`egl_wrapper_loader.cpp:50-84`）加载 mesa EGL 驱动时，
  对 `gEglApiNames` 每个入口先 `dlsym` 再 `eglGetProcAddress`，两者都失败时
  `func = nullptr` 并执行 L79 `*current++ = func;`——表项为 NULL。
  `LoadVendorDriver`（L150-173）在 `useMesa` 时调用
  `LoadEgl(LIB_EGL_MESA_NAME, &table->egl)`。
- `useMesa` 由 `EglCoreInit`（`egl_core.cpp:130-140`）的
  `CheckIfEnableOpengl()` 设置：要求环境变量 `NEED_OPENGL=1` 且系统参数
  `const.graphic.gl_to_vk_support` 为真（L34-44）。
- 因此 GL-to-VK/mesa 设备上，若驱动未导出某个被调用的 EGL 入口（例如可选扩展
  `eglCreateImageKHR`，`egl_hook_entries.in:148-149` 生成），调用该入口会跳转空函数
  指针（pc=0x0）崩溃。

## 二、等价 harness

`tools/harness/repro/egl_mesa_null_hook/`

- `extracted.inc`：`egl.cpp` L20-72 两个宏（GL4 与默认分支）及 L74-80
  `HOOK_API_ENTRY` + `#include "egl_hook_entries.in"` 逐字；
- `egl_hook_entries.in`：树内全部 79 个 EGL 入口定义逐字拷贝；
- `shim.h`：按 `egl_defs.h` 复刻 `EglHookTable`/`WrapperHookTable`/
  `EglWrapperDispatchTable`（所有槽位默认 nullptr），`EglCoreInit()` 返回 true；
- `harness.cpp`：`useMesa=true`，trigger 将 `eglCreateImageKHR` 槽位置 nullptr
  （模拟 LoadEgl 未解析），control 挂桩函数。

```
trigger: [run] trigger useMesa=1 eglCreateImageKHR=(nil)
         AddressSanitizer: SEGV on unknown address 0x000000000000
         (pc 0x000000000000, READ)
         #0 0x0 (<unknown module>)
         #1 main ... harness.cpp:53（调用 eglCreateImageKHR）
         trigger_exit=1
control: [run] control useMesa=1 eglCreateImageKHR=0x...
         [run] stub mesa eglCreateImageKHR invoked
         [run] eglCreateImageKHR returned 0x1234
         [run] control PASS
         control_exit=0
```

证据：`tools/harness/repro/egl_mesa_null_hook/evidence/{trigger,control}.log`。

## 三、版本与修复

- v4.1 / v5.0 / v5.1：`egl.cpp` 4619/4719/5013B，无 `OPENGL_WRAPPER_ENABLE_GL4` /
  `useMesa` / `gWrapperHook.egl.api` 分支（仅 wrapper 路径）→ **not_affected**。
- v6.0-Release（7d7c436d，6902B）与 v7.0-Release（4694cb8d，6996B）：L20-40 同形旧宏
  → **affected**。
- master（fca40fb5）：`egl.cpp` 7588B 已含 `9c208058`（2026-12-15 16:21）：
  L26-30 与 L44-48 在 mesa 分支前置 `if (OHOS::gWrapperHook.egl.api)`，空则日志并
  返回 0 → **fixed**。
- 本地快照 2026-12-10 01:23 早于修复，缺陷在位。补丁：
  `cases/egl_mesa_null_hook/patch.diff`（两宏判空最小修复）。

## 四、诚实边界

- 已证：修复前宏/入口逐字 + 全部 79 个生成函数，在 `useMesa=true` 且
  `eglCreateImageKHR` 槽位为空时 ASan 报 pc=0x0 SEGV；control 正常返回。
- 前置条件：`OPENGL_WRAPPER_ENABLE_GL4` 构建、运行时 `NEED_OPENGL=1` 且
  `const.graphic.gl_to_vk_support=true`、mesa 驱动缺少被调入口；未在真实
  GL-to-VK 设备上端到端触发，也未证明可跨进程影响系统服务（调用进程自身崩溃）。
  按 Medium 4.7（`AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H`）计。
