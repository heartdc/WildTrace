# 工单 20/43：i18n_cj_ffi_null_cstr

## 漏洞名称
base/global/i18n i18n_cj_ffi_null_cstr（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：base/global/i18n
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/i18n_cj_ffi_null_cstr/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 FFI 入口，调用方可控的 char* 未判空即构造 std::string，空指针解引用；影响限于调用进程



## 三、漏洞技术细节
i18n_cj_ffi_null_cstr

调用任一上述导出符号，把 char* 形参传 NULL。例：FfiOHOSIsRTL(NULL) → std::string(nullptr) → strlen(NULL) → SIGSEGV。

源码定位：interfaces/cj/include/i18n_ffi.h:28（FFI_EXPORT bool FfiOHOSIsRTL(char* locale)）；interfaces/cj/src/i18n_ffi.cpp:52-56（std::string(locale) 无判空）；interfaces/cj/src/i18n_calendar_ffi.cpp:104,195；interfaces/cj/src/i18n_entity_ffi.cpp:51；interfaces/cj/src/i18n_index_util_ffi.cpp:36,56,66；interfaces/cj/src/i18n_phone_number_format_ffi.cpp:39,63,72,81；interfaces/cj/src/i18n_system_ffi.cpp（3 处）；interfaces/cj/src/i18n_timezone_ffi.cpp（2 处）；interfaces/cj/src/i18n_util_ffi.cpp（4 处）

14 个入口是同一缺陷模式的多个实例，按一处案例归档、逐点列出，不重复计数。

## 四、PoC & Exploit
验证层级：重建库级复现（官方源码+官方编译参数重建）

（源码级）见 poc.c；真实库复现需先在 BUILD.gn 中构建 cj_i18n_ffi 目标

运行证据：
{
 "build": "tools/harness/repro/i18n_cj/build.sh（树内 clang + musl sysroot，编译 interfaces/cj/src/i18n_ffi.cpp，链接已构建的 libintl_util.z.so / libutils.z.so）",
 "command": "tools/harness/repro/i18n_cj/run.sh trigger|control（musl libc.so 作加载器）",
 "observed": "control：FfiOHOSIsRTL(\"ar\") 正常返回 1（阿拉伯语为 RTL），进程退出 0；trigger：FfiOHOSIsRTL(NULL) 在 std::string(const char*) 内 strlen 解引用空指针，SIGSEGV (core dumped)，与源码推断一致",
 "evidence": "tools/harness/repro/i18n_cj/evidence/{control,trigger}.log",
 "scope": "证据层级为「重建库（部分目标）」：仅编译导出了 FfiOHOSIsRTL 等符号的 i18n_ffi.cpp，不是完整的 cj_i18n_ffi 目标（后者还含 calendar/entity/index/phone_format/normalizer/timezone 及 napi、ces、protobuf 依赖）。",
 "result": "REPRODUCED",
 "archived": true
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
14 个入口统一加空指针校验：`if (x == nullptr) return <默认值/错误码>;`，或改用接受 nullptr 的安全构造。建议在 FFI 层加统一宏 CHECK_NULL_RETURN(x, ret)，避免逐点遗漏。补丁示例见 patch.diff。

补丁：cases/i18n_cj_ffi_null_cstr/patch.diff（对 OpenHarmony 树 git apply --check 通过）
