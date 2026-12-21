# 证据质量矩阵（2026-12-21）

口径：按 VULN_REPORT 生成器 `read_case()` 的实际解析结果逐字段分级。
图例：● 实质（2 分）｜◐ 降级（1 分：指针/回退/派生/模板+补丁）｜○ 占位或缺失（0 分）｜— 不适用（如新发现无 CVE）。

注意：`版本判定` 列来自 `read_case()` 内的 `evaluate_case(strict_evidence=False)`——即非严格模式，其中"实"包含上游版本推断，与工作台出口（严格模式）判定口径不同（导师 2026-10 一致性批评所指）。统一口径后的矩阵以 learn/impact-contract 修复重生成版为准。

| 案例 | CVE | 漏洞描述 | 触发条件 | 攻击路径 | 源码片段 | PoC代码 | PoC用法 | 模块定位 | 修复建议 | 补丁 | 版本判定 | 真库复现 | 得分 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ability_cj_context_null_errptr | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| ability_cj_getwantinfo_null_handle | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| ability_cj_want_null_element | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| asset_group_ids_overflow | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| audio_usb_mixer_buildunitctl_null_deref | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| avsession_cj_array_negsize | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| bt_service_dereg_server_observer_null_deref | — | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 17/20 |
| bundle_cj_ffi_null_cstr | — | ● | ● | ○ | ○ | ● | ○ | ◐ | ● | ○ | ● | — | 11/20 |
| bundle_cj_zip_null_errptr | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| bundle_ndk_resourceinfo_int_overflow | — | ● | ● | ○ | ○ | ● | ○ | ◐ | ● | ● | ● | — | 13/20 |
| bundle_router_map_deep_copy_stack_overflow | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| calendar_cj_eventfree_invalid_free | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| camera_requestbuffer_null_deref | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| cjson_merge_alias | ● | ● | ● | ● | ◐ | ● | ● | ◐ | ● | ● | ● | — | 20/22 |
| color_cj_null_errptr | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| comevent_cj_setdataparameters_null_head | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| curl_native_ca_reuse | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| curl_psl_supercookie | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| dsoftbus_compress_flag_prefix_cmp | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| egl_mesa_null_hook | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| ffmpeg_cfhd_transform2_width_oob | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_convolution_setup_oob | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_dvbsub_parser_capacity_overflow | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_exr_dwa_dim8_oob_write | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_exr_dwa_mixed_pixel_type | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_exr_dwa_rle_raw_oob | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_floodfill_point_stack_oob | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_hqdn3d_dynamic_size_oob | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_iamf_count_label_dos | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_lcldec_zlib_tail_disclosure | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_nvdec_sep_ref_doublefree | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_quirc_resize_oob | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_rscc_short_deflate_uninit_leak | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_swaprect_temp_row_oob | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_ty_ac3_trim_underflow | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| ffmpeg_wmaenc_extradata_padding | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| hiappevent_cj_params_null_head | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| hiappevent_ffi_watcher_null_filter | — | ● | ● | ◐ | ◐ | ● | ◐ | ◐ | ● | ● | ● | ● | 18/22 |
| i18n_cj_ffi_null_cstr | — | ● | ● | ○ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 14/20 |
| image_cj_null_errptr | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| image_cj_props_null_head | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| image_convert_dest_size_mismatch_p010 | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| image_framework_p010_budget_wrap | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | ◐ | 16/22 |
| image_p010_swap_bufsize_oob | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| image_rgba1010102_budget_wrap | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| image_stride_oob_read | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| insight_intent_query_type_null_deref | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| installd_copydir_dest_symlink | — | ● | ● | ○ | ○ | ● | ○ | ◐ | ● | ● | ● | — | 13/20 |
| ipc_cj_array_null_validation | — | ● | ● | ◐ | ◐ | ● | ◐ | ◐ | ● | ● | ● | ● | 18/22 |
| ipc_cj_write_array_len_overflow | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| kv_ffi_array_validation | — | ● | ● | ◐ | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 16/20 |
| lwip_snmp_auth_param_stack_overflow | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| netmanager_ext_networkslice_missing_authz | — | ● | ● | ◐ | ○ | ● | ○ | ◐ | ● | ○ | ● | — | 12/20 |
| openssl_ocb_oneshot_iv_discard | ● | ● | ● | ● | ◐ | ● | ◐ | ◐ | ● | ● | ● | — | 19/22 |
| osaccount_cj_setdataparameters_null_head | — | ● | ● | ○ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 14/20 |
| photos_imageeditor_format_string | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| rdb_cj_blob_null_head | — | ● | ● | ○ | ○ | ● | ○ | ◐ | ● | ● | ● | — | 13/20 |
| samgr_lite_syscap_uaf | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| tee_os_kernel_procmgr_unlock_after_free | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| udmf_cj_free_null | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| udmf_ffi_setproperties_null_tag | — | ● | ● | ◐ | ● | ● | ◐ | ◐ | ● | ● | ● | ● | 19/22 |
| udmf_record_details_null_head | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| udmf_record_null_type | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| usb_ddk_permission_dangling_fnptr | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| usbfn_cfgmgr_registerprop_null_deref | — | ● | ● | ◐ | ○ | ● | ◐ | ◐ | ● | ● | ● | — | 15/20 |
| webview_cj_ffi_null_cstr | — | ● | ● | ○ | ○ | ● | ○ | ◐ | ● | ● | ● | — | 13/20 |

## 字段汇总（按占位数升序 = 最差字段在前）

| 字段 | ●实质 | ◐降级 | ○占位 | —不适用 |
|---|---|---|---|---|
| 源码片段 | 1 | 25 | 40 | 0 |
| 攻击路径 | 22 | 37 | 7 | 0 |
| PoC用法 | 1 | 59 | 6 | 0 |
| 补丁 | 64 | 0 | 2 | 0 |
| 模块定位 | 0 | 66 | 0 | 0 |
| 真库复现 | 3 | 1 | 0 | 62 |
| CVE | 21 | 0 | 0 | 45 |
| 漏洞描述 | 66 | 0 | 0 | 0 |
| 触发条件 | 66 | 0 | 0 | 0 |
| PoC代码 | 66 | 0 | 0 | 0 |
| 修复建议 | 66 | 0 | 0 | 0 |
| 版本判定 | 66 | 0 | 0 | 0 |

## 逐案降级/占位明细

### ability_cj_context_null_errptr
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ability_cj_getwantinfo_null_handle
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ability_cj_want_null_element
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### asset_group_ids_overflow
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### audio_usb_mixer_buildunitctl_null_deref
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### avsession_cj_array_negsize
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### bt_service_dereg_server_observer_null_deref
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### bundle_cj_ffi_null_cstr
- 攻击路径: 生成器占位
- 源码片段: 裸指针(未捆绑源码树)
- PoC用法: 通用模板+待补充声明
- 模块定位: 缺省回退component尾段
- 补丁: 无补丁文件
- 版本判定: 6实/0unknown

### bundle_cj_zip_null_errptr
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### bundle_ndk_resourceinfo_int_overflow
- 攻击路径: 生成器占位
- 源码片段: 裸指针(未捆绑源码树)
- PoC用法: 通用模板+待补充声明
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### bundle_router_map_deep_copy_stack_overflow
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### calendar_cj_eventfree_invalid_free
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### camera_requestbuffer_null_deref
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### cjson_merge_alias
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### color_cj_null_errptr
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### comevent_cj_setdataparameters_null_head
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### curl_native_ca_reuse
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### curl_psl_supercookie
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### dsoftbus_compress_flag_prefix_cmp
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### egl_mesa_null_hook
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_cfhd_transform2_width_oob
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_convolution_setup_oob
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_dvbsub_parser_capacity_overflow
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_exr_dwa_dim8_oob_write
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_exr_dwa_mixed_pixel_type
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_exr_dwa_rle_raw_oob
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_floodfill_point_stack_oob
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_hqdn3d_dynamic_size_oob
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_iamf_count_label_dos
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_lcldec_zlib_tail_disclosure
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_nvdec_sep_ref_doublefree
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_quirc_resize_oob
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_rscc_short_deflate_uninit_leak
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_swaprect_temp_row_oob
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_ty_ac3_trim_underflow
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ffmpeg_wmaenc_extradata_padding
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### hiappevent_cj_params_null_head
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### hiappevent_ffi_watcher_null_filter
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### i18n_cj_ffi_null_cstr
- 攻击路径: 生成器占位
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### image_cj_null_errptr
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### image_cj_props_null_head
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### image_convert_dest_size_mismatch_p010
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### image_framework_p010_budget_wrap
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown
- 真库复现: 缺evidence zip sha256

### image_p010_swap_bufsize_oob
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### image_rgba1010102_budget_wrap
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### image_stride_oob_read
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### insight_intent_query_type_null_deref
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### installd_copydir_dest_symlink
- 攻击路径: 生成器占位
- 源码片段: 裸指针(未捆绑源码树)
- PoC用法: 通用模板+待补充声明
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ipc_cj_array_null_validation
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### ipc_cj_write_array_len_overflow
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### kv_ffi_array_validation
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### lwip_snmp_auth_param_stack_overflow
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### netmanager_ext_networkslice_missing_authz
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- PoC用法: 通用模板+待补充声明
- 模块定位: 缺省回退component尾段
- 补丁: 无补丁文件
- 版本判定: 6实/0unknown

### openssl_ocb_oneshot_iv_discard
- 源码片段: 指针+证据引文,未嵌码
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### osaccount_cj_setdataparameters_null_head
- 攻击路径: 生成器占位
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### photos_imageeditor_format_string
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### rdb_cj_blob_null_head
- 攻击路径: 生成器占位
- 源码片段: 裸指针(未捆绑源码树)
- PoC用法: 通用模板+待补充声明
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### samgr_lite_syscap_uaf
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### tee_os_kernel_procmgr_unlock_after_free
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### udmf_cj_free_null
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### udmf_ffi_setproperties_null_tag
- 攻击路径: 回退到 candidate.entry_point
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### udmf_record_details_null_head
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### udmf_record_null_type
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### usb_ddk_permission_dangling_fnptr
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### usbfn_cfgmgr_registerprop_null_deref
- 攻击路径: 回退到 candidate.entry_point
- 源码片段: 裸指针(未捆绑源码树)
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

### webview_cj_ffi_null_cstr
- 攻击路径: 生成器占位
- 源码片段: 裸指针(未捆绑源码树)
- PoC用法: 通用模板+待补充声明
- 模块定位: 缺省回退component尾段
- 版本判定: 6实/0unknown

## 跨案例重复字符串（≥3 案复用，模板文案候选）

> 其中 schema 标签、状态枚举（`verified`、`case-specific-validation-0.2`）、组件名/仓 URL、基线日期属正常复用，非文案问题；真正的模板文案见 PoC 用法字段。

- [66案] affected
- [52案] reproduced
- [47案] REPRODUCED
- [44案] wildtrace-candidate-case-0.2
- [43案] not_affected
- [29案] CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H
- [26案] OpenHarmony-4.1-Release
- [26案] OpenHarmony-5.0-Release
- [26案] OpenHarmony-5.1.0-Release
- [26案] OpenHarmony-6.0-Release
- [26案] OpenHarmony-7.0-Release
- [22案] reproduced_real_library
- [22案] branch_src
- [21案] case-specific-validation-0.2
- [17案] reproduced_equivalent
- [16案] third_party/ffmpeg
- [16案] https://gitcode.com/openharmony/third_party_ffmpeg
- [15案] source_verified
- [13案] reproduced_rebuilt_library
- [12案] 0a0c4dd33c
- [9案] OpenHarmony 漏洞奖励计划 (https://bugbounty.openharmony.cn)
- [9案] OpenHarmony-v7.0-Release（2026-08-21）
- [8案] CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H
- [7案] FFmpeg 7.1.1
- [7案] 0a0c4dd33c (2026-09-10)
- [7案] foundation/multimedia/image_framework
- [7案] dffe729842d89c0e96d1e9ed779104d7f9ed97c6
- [7案] https://gitee.com/api/v5/repos/openharmony/multimedia_image_framework/git/trees/OpenHarmony-4.1-Release?recursive=1
- [7案] b7622e00e2058cb30b5be4aacde0680efd5da669
- [7案] 3d19879d2a6c5fe119a1a74837273e7a0ddcb657
- [7案] bb307c2d4d7ec9764fcd2d274b48fb916a6a7171
- [7案] a495bcfa9f04fa7aca9071f67f35c2442adc128b
- [6案] FFmpeg 7.1.1, snapshot 2026-06-01
- [6案] build_all_cases.sh 宿主原生 ASan 重建
- [6案] 缺陷形态在源码中存在，但未能取得运行级证据，证据层级下调为源码级。
- [6案] 08b939bce6fc57bc449a89f3b01ac3c5767e466f
- [5案] TRIGGERED
- [5案] foundation/bundlemanager/bundle_framework
- [5案] 446a506197945a3c574ac48557c5f03bbda835f7
- [5案] d88b1550841c6530ecb39da4a3cf327434e598ad
- [5案] 49b808e50bd4a964fe5917abc445214711433129
- [5案] 927d49696e459b42acba1e05a761d330ec2ae846
- [5案] 5e3923a48e6a781738c9f457a3f69652ba63d83b
- [5案] third_party_ffmpeg
- [5案] tools/harness/repro/ffmpeg/probe_cases.c（2026-12-10 实测，对照组 h264/matroska 均 present）
- [5案] verified
- [5案] real_library_reproduction_confirmed
- [4案] foundation/ability/ability_runtime
- [4案] 84b5ccf4558fc8c9dec3799bceb6fcb76b032b9f
- [4案] 537c7c5933ec23745ef531020cc89f3e37f58311
- [4案] ece6c4ad287d52697e626cffc88abf2337530bd4
- [4案] 67996fa597896ad6e65dfe20074ecc3588bbd4e5
- [4案] af53a61a2e440c21a9f045e824c6406e91833778
- [4案] 2026-09-21
- [4案] 2026-09-28
- [4案] 工作树检出（b30801e3，gitcode master 同源）
- [4案] CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:H
- [4案] foundation/distributeddatamgr/udmf
- [4案] 770f34338d05550e8ef7d23590c52cdbfcc506cc
- [3案] 真库：直接驱动 out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制
- [3案] https://gitee.com/api/v5/repos/openharmony/ability_ability_runtime/git/trees/OpenHarmony-4.1-Release?recursive=1
- [3案] 9e413b4d2f522d72bd45d1ce15af9972690771b2
- [3案] 本地 FFI 入口，调用方可控的 char* 未判空即构造 std::string，空指针解引用；影响限于调用进程
- [3案] 89882654172b6bfba2a4a1ebfacdd6c9296f6f21
- [3案] 0e8eb01cfd46ce0d87c112e96dda2d469c19bbda
- [3案] 2756429705921a3b989b7092ffcbd4a07991c824
- [3案] 5f3e103b24b8154957d846d3ada60fb1691d7dd4
- [3案] dfe02461b19b000c4c1f157d5adcff3cd72293ec
- [3案] 141a70d855a66586de48a980a27e3800d1e90b77
- [3案] NOT_REPRODUCED
- [3案] Google LLC
- [3案] Google Big Sleep
- [3案] 2026-07-13
- [3案] FFmpeg 7.1.1, README.OpenSource last change 2026-06-01
- [3案] CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N
- [3案] 真库：直接驱动 out/x86_64_virt/multimedia/image_framework/libimage_native.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复
- [3案] foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp
- [3案] 真库：直接驱动 out/x86_64_virt/distributeddatamgr/udmf/libcj_unified_data_channel_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysr
- [3案] f70774a349ff703a17f64265ea76560cb66e5705
- [3案] https://gitee.com/api/v5/repos/openharmony/distributeddatamgr_udmf/git/trees/OpenHarmony-4.1-Release?recursive=1
- [3案] a676c33f529b7fbc6ecfaa8a5774838967ef84f3
- [3案] https://gitee.com/api/v5/repos/openharmony/distributeddatamgr_udmf/git/trees/OpenHarmony-5.0-Release?recursive=1
- [3案] f8ad95c4e624dcfec2466f650289ee68cfd5f616
- [3案] dc6d44f91020fbdd89b099b24f35778e083f4994
- [3案] f6587826aa75134197aad2226214c7a80d7a0ae0

## case.json 原文占位模式命中

- egl_mesa_null_hook: .candidate.input_type: EGL API 调用名/参数由调用方选择；关键输入是设备 mesa 驱动未导出的入口集合与 useMesa 开关。CALL_HOOK_API_RET 在 use
- ffmpeg_ty_ac3_trim_underflow: .runtime_blocker.reason: TY 解复用器未编入本机构建的 libohosffmpeg.z.so（av_find_input_format("ty") 返回 NULL）；仓库内 poc.c

## VULN_REPORT.md 渲染占位计数（逐案）

- curl_native_ca_reuse: 无可执行触发器×1; 见 case.json×1
- ffmpeg-cfhd-transform2-width-oob: 无可执行触发器×1
- ffmpeg-iamf-count-label-dos: 无可执行触发器×1
- ffmpeg-nvdec-sep-ref-doublefree: 无可执行触发器×1
- ffmpeg-rscc-short-deflate-uninit-leak: 无可执行触发器×1
- hiappevent-ffi-watcher-null-filter: 见 case.json×1
- ipc-cj-array-null-validation: 见 case.json×1
- kv-ffi-array-validation: 见 case.json×1
- udmf-ffi-setproperties-null-tag: 见 case.json×1
