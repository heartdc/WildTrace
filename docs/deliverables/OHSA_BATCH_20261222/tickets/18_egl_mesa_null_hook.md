# 工单 18/43：egl_mesa_null_hook

## 漏洞名称
foundation/graphic/graphic_2d egl_mesa_null_hook（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/graphic/graphic_2d
影响分支：OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/egl_mesa_null_hook/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H 4.7）
定级理由：OPENGL_WRAPPER_ENABLE_GL4 构建下，CALL_HOOK_API / CALL_HOOK_API_RET 在 gWrapperHook.useMesa 为真时直接调用 OHOS::gWrapperHook.egl.api(...) 而不判空；EglWrapperLoader::LoadEgl 对 mesa 驱动未导出的 EGL 入口（dlsym 与 eglGetProcAddress 都返回空）写入 nullptr，于是调用该 EGL API 会在调用进程跳转空函数指针（ASan 实测 pc=0x0 SEGV）。触发需 GL4/GL-to-VK mesa 配置（NEED_OPENGL=1 且 const.graphic.gl_to_vk_support 为真）且驱动程序缺少所调用的可选入口（AC:H）；影响为调用进程崩溃（A:H），未证明跨进程/代码执行，按 Medium 4.7 计。



## 三、漏洞技术细节
egl_mesa_null_hook

构建开启 OPENGL_WRAPPER_ENABLE_GL4，运行时 useMesa 为真（CheckIfEnableOpengl：环境变量 NEED_OPENGL=1 且系统参数 const.graphic.gl_to_vk_support=true）；mesa EGL 驱动（LIB_EGL_MESA_NAME）未导出被调用的 EGL 入口（如 eglCreateImageKHR 等可选扩展），使 gWrapperHook.egl.<api>==nullptr；随后调用该 EGL API。未在真实 GL-to-VK 设备上端到端触发。

源码定位：foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp:20-48（OPENGL_WRAPPER_ENABLE_GL4 下 CALL_HOOK_API/CALL_HOOK_API_RET 的 mesa 分支直接调用 gWrapperHook.egl.api，无判空）；foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp:74-79（HOOK_API_ENTRY 生成 79 个 EGL wrapper 入口）；foundation/graphic/graphic_2d/frameworks/opengl_wrapper/include/egl_hook_entries.in:148-149（EGLImageKHR eglCreateImageKHR 入口定义）；foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl_wrapper_loader.cpp:50-84（LoadEgl：dlsym/getProcAddr 失败时将 nullptr 存入表项，L79 `*current++ = func;`）；foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl_wrapper_loader.cpp:150-173（LoadVendorDriver：useMesa 时 LoadEgl(LIB_EGL_MESA_NAME, &table->egl)）；foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl_core.cpp:34-44,130-140（useMesa=CheckIfEnableOpengl() 条件与初始化）；foundation/graphic/graphic_2d/frameworks/opengl_wrapper/BUILD.gn:33,281（OPENGL_WRAPPER_ENABLE_GL4 构建开关）；tools/harness/repro/egl_mesa_null_hook/{extracted.inc,egl_hook_entries.in,shim.h,harness.cpp,build.sh}；evidence/{trigger,control}.log

第 45 条。快照缺口复核（本地 2026-12-10 01:23 缺少 2026-12-15 9c208058 修复）：OPENGL_WRAPPER_ENABLE_GL4 的 mesa 分支不判空直接调用 gWrapperHook.egl.api；LoadEgl 对驱动未导出的入口存 nullptr，调用对应 EGL API 跳转空函数指针崩溃（ASan 实测 pc=0x0 SEGV）。v6.0/v7.0 affected，v4.1/v5.0/v5.1 无 mesa 分支，master 已修。前置条件为 GL4/GL-to-VK mesa 配置且驱动缺该入口（AC:H），按 Medium 4.7 计；未在真实设备/服务上端到端触发。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/egl_mesa_null_hook/build.sh          # trigger -> ASan SEGV pc=0x0 via null mesa entry, exit 1；bash tools/harness/repro/egl_mesa_null_hook/build.sh control  # stub returns 0x1234, exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/egl_mesa_null_hook/build.sh：host c++ -g -O0 -fsanitize=address -fno-omit-frame-pointer -DOPENGL_WRAPPER_ENABLE_GL4；extracted.inc 逐字包含 egl.cpp L20-72 宏与 L74-80 入口生成块；egl_hook_entries.in 逐字 79 个入口；shim.h 提供 EGL 类型与 EglHookTable/WrapperHookTable/EglWrapperDispatchTable（全部槽位默认 nullptr），EglCoreInit 返回 true",
 "command": "bash tools/harness/repro/egl_mesa_null_hook/build.sh [control]",
 "observed": "trigger：useMesa=1，eglCreateImageKHR 槽位置为 nullptr（对应 LoadEgl 未解析）→ 调 eglCreateImageKHR 后 AddressSanitizer: SEGV on unknown address 0x000000000000（pc 0x000000000000，READ），栈顶 #0 0x0、#1 harness.cpp:53（调用 eglCreateImageKHR），trigger_exit=1。control：槽位挂桩函数 StubCreateImageKHR → 桩被调用并返回 0x1234，control PASS，control_exit=0。",
 "evidence": "tools/harness/repro/egl_mesa_null_hook/evidence/{trigger,control}.log",
 "scope": "等价 harness：宏与全部 79 个入口函数逐字取自本地修复前 egl.cpp + egl_hook_entries.in；EGL 类型/分发表结构与日志宏按头文件复刻，EglCoreInit 恒真、useMesa 与表项由 harness 直接设置以模拟 LoadEgl 对缺失入口写入 nullptr 的结果。未在真实 GL-to-VK 设备/mesa 驱动上运行。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
与上游 9c208058 一致：在 CALL_HOOK_API / CALL_HOOK_API_RET 的 useMesa 分支调用前检查 `if (OHOS::gWrapperHook.egl.api)`，为空时 WLOGE 并 return 0（void 分支仅记日志），与 GL stub 宏及 wrapper Impl 函数的判空保持同一语义；可进一步在 LoadEgl 记录缺失入口名单便于诊断。补丁见 cases/egl_mesa_null_hook/patch.diff（镜像 patches/egl_mesa_null_hook.patch）。

补丁：cases/egl_mesa_null_hook/patch.diff（对 OpenHarmony 树 git apply --check 通过）
