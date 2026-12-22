# 工单 19/43：hiappevent_cj_params_null_head

## 漏洞名称
base/hiviewdfx/hiappevent hiappevent_cj_params_null_head（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：base/hiviewdfx/hiappevent
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/hiappevent_cj_params_null_head/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 FFI 入口，调用方构造的数组描述符未校验，空指针解引用；影响限于调用进程



## 三、漏洞技术细节
hiappevent_cj_params_null_head

通过 CJ FFI 调用 FfiOHOSHiAppEventSetEventParam 或 FfiOHOSHiAppEventWrite，传入 size >= 1 且 head == NULL 的参数数组；或 head 非空但某项 value 为 NULL（AddParams2EventPack 内 `*(static_cast<int32_t*>(head->value))` 同样无判空）。

源码定位：frameworks/cj/ffi/src/hiappevent_ffi.cpp:136-160（AddParams2EventPack 循环体，head->valueType 与 head->value 均未判空）；frameworks/cj/ffi/src/hiappevent_ffi.cpp:205-208（FfiOHOSHiAppEventWrite 直接转交 info.cArrParamters）；frameworks/cj/ffi/src/hiappevent_ffi.cpp:414-417（FfiOHOSHiAppEventSetEventParam 直接转交 eventParams）；frameworks/cj/ffi/include/common.h:27-37（CParameters / CArrParameters 布局，均可由调用方构造）

本条与 hiappevent_ffi_watcher_null_filter 是同一组件内的两个独立缺陷：前者在 AddWatcher 的 appEventFilters 嵌套循环，本条在 AddParams2EventPack 的参数数组循环，触发入口与输入结构均不同。

## 四、PoC & Exploit
验证层级：重建库级复现（官方源码+官方编译参数重建）

（源码级）见 poc.c 中的等价调用序列；真实库复现需先为 hiappevent 打开 CJ FFI 的 ninja 目标

运行证据：
{
 "build": "tools/harness/repro/hiappevent_cj/build.sh —— 树内 clang + musl sysroot，编译 frameworks/cj/ffi/src 下全部源文件（ffi / impl / watcher_impl / packageholder_impl / error），链接 cj_bind_ffi、libhilog.so、libhiappevent_base.z.so；jsoncpp 从 third_party 的 tar 包解出使用。",
 "command": "tools/harness/repro/hiappevent_cj/run.sh trigger|control（musl libc.so 作加载器）",
 "observed": "control：CArrParameters{head=有效指针, size=1} → returned=0；trigger：CArrParameters{head=NULL, size=1} → 打印 head=0 size=1 后 SIGSEGV (core dumped)，未出现 returned 行，说明崩溃发生在 FfiOHOSHiAppEventSetEventParam 内部而非调用前。",
 "evidence": "tools/harness/repro/hiappevent_cj/evidence/{control,trigger}.log",
 "scope": "重建库（部分目标）：编译了 CJ FFI 目录下全部 5 个源文件，但不是完整 cj_hiappevent_ffi 目标（缺 napi 的 cj_bind_native 等外部依赖）。",
 "result": "REPRODUCED",
 "archived": true
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 AddParams2EventPack 入口或其两个调用点加前置校验：params.size > 0 时若 params.head == NULL 返回错误码；循环内 head->value == NULL 时跳过或返回错误。补丁见 patch.diff。

补丁：cases/hiappevent_cj_params_null_head/patch.diff（对 OpenHarmony 树 git apply --check 通过）
