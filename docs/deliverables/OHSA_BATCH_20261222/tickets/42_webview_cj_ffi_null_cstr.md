# 工单 42/43：webview_cj_ffi_null_cstr

## 漏洞名称
base/web/webview webview_cj_ffi_null_cstr（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：base/web/webview
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/webview_cj_ffi_null_cstr/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 FFI 入口，调用方可控的 char* 未判空即构造 std::string，空指针解引用；影响限于调用进程



## 三、漏洞技术细节
webview_cj_ffi_null_cstr

调用任一入口并把 char* 形参传 NULL。例：FfiOHOSGeolocationAllowGeolocation(NULL, false, &err) → std::string(nullptr) → strlen(NULL) → SIGSEGV。

源码定位：interfaces/kits/cj/src/geolocation_permission_ffi.cpp:31-46；interfaces/kits/cj/src/web_data_base_ffi.cpp:32-56；interfaces/kits/cj/src/webview_ffi.cpp:198,450,464,493,517,815,1034,1041,1303,1316,1333,1947；interfaces/kits/cj/src/webview_message_ffi.cpp:416

与 i18n_cj_ffi_null_cstr、hiappevent_cj_params_null_head 同属 P12 族，宿主组件不同，按独立案例归档。

## 四、PoC & Exploit
验证层级：重建库级复现（官方源码+官方编译参数重建）



运行证据：
{
 "build": "tools/harness/repro/webview_cj/build.sh —— 树内 clang + musl sysroot 编译 geolocation_permission_ffi.cpp 与 geolocation_permission.cpp，链接 cj_bind_ffi、libhilog.so、libutils.z.so；NWeb 引擎不在本产品构建内，两个引擎符号与 VectorToCArrString 以桩提供（stubs.c）。",
 "command": "tools/harness/repro/webview_cj/run.sh trigger|control（musl libc.so 作加载器）",
 "observed": "control：FfiOHOSGeolocationAllowGeolocation(\"https://example.com\", false, &err) → returned err=0；trigger：同一入口传 origin=NULL → 打印 origin=NULL 后 SIGSEGV (core dumped)，无 returned 行，崩溃发生在 std::string(origin) 处。",
 "evidence": "tools/harness/repro/webview_cj/evidence/{control,trigger}.log",
 "stub_disclosure": "NWebHelper::Instance() / GetDataBase() 与 VectorToCArrString 为桩。三者均不在触发路径上：缺陷在 std::string(origin) 处即发生，早于任何引擎调用；对照组证明桩路径本身不会崩（GetDataBase 返回空 shared_ptr，ProcessActionByType 第 41 行有 if (!dataBase) return; 兜底）。",
 "scope": "重建库（部分目标）：只编译地理定位相关的两个源文件，非完整 cj_webview。",
 "result": "REPRODUCED",
 "archived": true
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
13 个入口统一用宏做前置判空（示例见 patch.diff），或改用接受 nullptr 的安全构造。

补丁：cases/webview_cj_ffi_null_cstr/patch.diff（对 OpenHarmony 树 git apply --check 通过）
