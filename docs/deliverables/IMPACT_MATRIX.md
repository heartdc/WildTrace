# 版本分支影响矩阵

生成日期：2026-12-22（工具 `ohvul.impact_matrix` 从 cases/ 自动生成）

| 案例 | CVE | 严重程度 | 组件 | 引入版本 | 上游修复 | v4.1 | v5.0 | v5.1 | v6.0 | v7.0 | master | 受影响分支数 | 运行实证 | 源码实证 | 分支源码核验 | 符号探测 | 版本推定 | 待定格数 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ability_cj_context_null_errptr | — | Medium (5.5) | oh_native | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| ability_cj_getwantinfo_null_handle | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| ability_cj_want_null_element | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| asset_group_ids_overflow | — | High (7.1) | oh_native | unknown | pending | — | — | — | — | 🔴 | ✅ | 1 | 0 | 0 | 0 | 1 | 0 | 0 |
| audio_usb_mixer_buildunitctl_null_deref | — | Medium (5.5) | other | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| avsession_cj_array_negsize | — | Medium (5.5) | oh_native | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| bt_service_dereg_server_observer_null_deref | — | High (5.5) | oh_native | unknown | pending | — | — | — | — | 🔴 | 🔴 | 2 | 1 | 0 | 1 | 0 | 0 | 0 |
| bundle_cj_ffi_null_cstr | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| bundle_cj_zip_null_errptr | — | Medium (5.5) | oh_native | unknown | pending | — | — | — | 🔴 | 🔴 | 🔴 | 3 | 1 | 0 | 0 | 2 | 0 | 0 |
| bundle_ndk_resourceinfo_int_overflow | — | Medium (5.5) | oh_native | unknown | pending | — | — | — | — | 🔴 | 🔴 | 2 | 1 | 0 | 0 | 1 | 0 | 0 |
| bundle_router_map_deep_copy_stack_overflow | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | ✅ | 4 | 0 | 0 | 0 | 4 | 0 | 0 |
| calendar_cj_eventfree_invalid_free | — | Medium (5.1) | other | unknown | pending | — | — | — | 🔴 | 🔴 | 🔴 | 3 | 1 | 0 | 0 | 2 | 0 | 0 |
| camera_requestbuffer_null_deref | — | Medium (5.5) | other | unknown | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 0 | 5 | 0 | 0 |
| cjson_merge_alias | CVE-2026-87933 | High (8.1) | cjson | 1.7.0 | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 5 | 0 | 0 | 0 |
| color_cj_null_errptr | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| comevent_cj_setdataparameters_null_head | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| curl_native_ca_reuse | CVE-2026-80231 | Medium (4.8) | curl | 7.71.0 | 8.22.0 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| curl_psl_supercookie | CVE-2026-82209 | Low (3.7) | curl | 7.46.0 | 8.22.0 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| dsoftbus_compress_flag_prefix_cmp | — | Low (3.5) | oh_native | unknown | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 0 | 5 | 0 | 0 |
| egl_mesa_null_hook | — | Medium (4.7) | oh_native | unknown | pending | — | — | — | 🔴 | 🔴 | ✅ | 2 | 0 | 0 | 0 | 2 | 0 | 0 |
| ffmpeg_cfhd_transform2_width_oob | CVE-2026-70632 | High (8.8) | ffmpeg | 4.4 | 9.0 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| ffmpeg_convolution_setup_oob | CVE-2026-90815 | Low (5.3) | ffmpeg | 4.4.0 | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| ffmpeg_dvbsub_parser_capacity_overflow | CVE-2026-70628 | High (8.8) | ffmpeg | 0.5 | 9.0 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| ffmpeg_exr_dwa_dim8_oob_write | CVE-2025-59732 | High (8.0) | ffmpeg | 7.1.1 | 8.0 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 5 | 0 | 0 | 0 |
| ffmpeg_exr_dwa_mixed_pixel_type | CVE-2025-59733 | High (8.0) | ffmpeg | 7.1.1 | 8.0 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 5 | 0 | 0 | 0 |
| ffmpeg_exr_dwa_rle_raw_oob | CVE-2025-59731 | Medium (6.9) | ffmpeg | 7.1.1 | 8.0 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 5 | 0 | 0 | 0 |
| ffmpeg_floodfill_point_stack_oob | CVE-2026-65705 | High (8.8) | ffmpeg | 3.4 | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| ffmpeg_hqdn3d_dynamic_size_oob | CVE-2026-66036 | High (8.8) | ffmpeg | 0 | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| ffmpeg_iamf_count_label_dos | CVE-2026-66037 | Medium (6.5) | ffmpeg | 0 | pending | — | — | — | — | 🔴 | 🔴 | 2 | 1 | 0 | 1 | 0 | 0 | 0 |
| ffmpeg_lcldec_zlib_tail_disclosure | CVE-2026-66038 | Medium (6.5) | ffmpeg | 0 | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| ffmpeg_nvdec_sep_ref_doublefree | CVE-2026-64832 | High (8.8) | ffmpeg | 4.4 | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| ffmpeg_quirc_resize_oob | CVE-2026-66041 | High (8.8) | ffmpeg | 7.0 | pending | — | — | — | — | 🔴 | 🔴 | 2 | 0 | 1 | 1 | 0 | 0 | 0 |
| ffmpeg_rscc_short_deflate_uninit_leak | CVE-2026-70629 | Medium (6.5) | ffmpeg | 3.0 | 9.0 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 5 | 0 | 0 | 0 |
| ffmpeg_swaprect_temp_row_oob | CVE-2026-65706 | High (8.8) | ffmpeg | 3.0 | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| ffmpeg_ty_ac3_trim_underflow | CVE-2026-65704 | High (8.8) | ffmpeg | 0 | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 5 | 0 | 0 | 0 |
| ffmpeg_wmaenc_extradata_padding | CVE-2026-52296 | Medium (6.5) | ffmpeg | 0 | 9.0 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 5 | 0 | 0 | 0 |
| hiappevent_cj_params_null_head | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| hiappevent_ffi_watcher_null_filter | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| i18n_cj_ffi_null_cstr | — | Medium (5.5) | oh_native | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| image_cj_null_errptr | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| image_cj_props_null_head | — | Medium (5.5) | oh_native | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| image_convert_dest_size_mismatch_p010 | — | Medium (5.3) | oh_native | unknown | pending | — | — | — | 🔴 | 🔴 | 🔴 | 3 | 1 | 0 | 0 | 2 | 0 | 0 |
| image_framework_p010_budget_wrap | — | Medium (5.3) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | ✅ | 4 | 0 | 0 | 0 | 4 | 0 | 0 |
| image_p010_swap_bufsize_oob | — | Medium (6.1) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | ✅ | 4 | 0 | 0 | 0 | 4 | 0 | 0 |
| image_rgba1010102_budget_wrap | — | Medium (5.3) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | ✅ | 4 | 0 | 0 | 0 | 4 | 0 | 0 |
| image_stride_oob_read | — | Medium (6.1) | oh_native | unknown | pending | — | — | — | — | 🔴 | 🔴 | 2 | 1 | 0 | 0 | 1 | 0 | 0 |
| insight_intent_query_type_null_deref | — | Medium (4.4) | oh_native | unknown | pending | — | — | — | — | 🔴 | ✅ | 1 | 0 | 0 | 0 | 1 | 0 | 0 |
| installd_copydir_dest_symlink | — | High (7.0) | oh_native | unknown | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 0 | 1 | 0 | 5 | 0 | 0 |
| ipc_cj_array_null_validation | — | Medium (5.5) | oh_native | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| ipc_cj_write_array_len_overflow | — | Medium (5.5) | oh_native | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| kv_ffi_array_validation | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |
| lwip_snmp_auth_param_stack_overflow | CVE-2026-8836 | Critical (9.8) | other | 2.1.0 | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 5 | 0 | 0 | 0 |
| netmanager_ext_networkslice_missing_authz | — | Medium (6.6) | oh_native | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 0 | 1 | 0 | 3 | 0 | 0 |
| openssl_ocb_oneshot_iv_discard | CVE-2026-45445 | High (7.4) | openssl | 3.0.0 | 4.0.1 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 5 | 0 | 0 | 0 |
| osaccount_cj_setdataparameters_null_head | — | Medium (5.5) | oh_native | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| photos_imageeditor_format_string | — | Medium (4.4) | other | unknown | pending | — | — | — | — | 🔴 | 🔴 | 2 | 1 | 0 | 0 | 1 | 0 | 0 |
| rdb_cj_blob_null_head | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | ✅ | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| samgr_lite_syscap_uaf | — | Medium (5.1) | oh_native | unknown | pending | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 6 | 1 | 0 | 0 | 5 | 0 | 0 |
| tee_os_kernel_procmgr_unlock_after_free | — | High (7.1) | oh_native | unknown | pending | — | — | — | 🔴 | 🔴 | 🔴 | 3 | 1 | 0 | 0 | 2 | 0 | 0 |
| udmf_cj_free_null | — | Medium (5.5) | oh_native | unknown | pending | — | — | — | 🔴 | 🔴 | ✅ | 2 | 0 | 0 | 0 | 2 | 0 | 0 |
| udmf_ffi_setproperties_null_tag | — | Medium (5.5) | oh_native | unknown | pending | — | — | — | 🔴 | 🔴 | ✅ | 2 | 0 | 0 | 0 | 2 | 0 | 0 |
| udmf_record_details_null_head | — | Medium (5.5) | oh_native | unknown | pending | — | — | — | 🔴 | 🔴 | 🔴 | 3 | 1 | 0 | 0 | 2 | 0 | 0 |
| udmf_record_null_type | — | Medium (5.5) | oh_native | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| usb_ddk_permission_dangling_fnptr | — | Medium (5.3) | other | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | ✅ | 3 | 0 | 0 | 0 | 3 | 0 | 0 |
| usbfn_cfgmgr_registerprop_null_deref | — | Medium (5.5) | other | unknown | pending | — | — | 🔴 | 🔴 | 🔴 | 🔴 | 4 | 1 | 0 | 0 | 3 | 0 | 0 |
| webview_cj_ffi_null_cstr | — | Medium (5.5) | oh_native | unknown | pending | — | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 5 | 1 | 0 | 0 | 4 | 0 | 0 |

**总计**：66 案 × 6 分支 = **396 格**（291 + 94 + 11 + 0）；🔴 判定 affected 291 格（运行实证 42 / 源码实证 14 / 分支源码核验 98 / 符号探测 137 / 版本推定 0）；— 判定不受影响 94 格；✅ 判定已修复 11 格；？待定 0 格。本表只声明有证据的格子，？不是安全结论。

> 🔴 affected = 该格有源码级或运行级证据；上游版本推测不计为分支证据。  
> 五列是 🔴 的证据强度，不可互换：**运行实证**＝master 树运行复现（真库/重建库/等价库）；**源码实证**＝master 树三侧源码对照（无运行）；**分支源码核验**＝第三方组件逐分支取 raw 源码，整文件 sha256 固化 + 漏洞形态检查；**符号探测**＝原生组件取分支 raw 源码核对漏洞函数/形态在位（有字节数与行号，未固化整文件 sha256）；**版本推定**＝仅 manifest 钉版→README 版本→kb 区间，因回移不改版本号，不作为受影响终判。前两类为实证级（50 格），后两类为分支级（209 格）。  
> 2026-12-17 复核：原 72 格钉版 affected 与 8 格钉版 not_affected 已逐格取分支源码核验（raw 文件 sha256 + 形态检查，见 docs/analysis/BRANCH_SOURCE_VERIFY_20261217.json），全部升为分支源码核验（原 137 格原生符号探测保持独立口径），版本推定计 0 格。  
> ✅ fixed = 已含修复（master 10 格为运行实证；1 格为原生分支符号探测）  
> — not_affected = 分支源码核验/符号探测未见缺陷形态（分支树清单无该文件或符号未引入；大树清单复核见 docs/analysis/BRANCH_ABSENCE_TREE_CHECK_20261217.json）  
> ？ unknown = 现有材料不足以给出该分支的判定——既非安全结论，也非扫描失败

## 上游版本预测（风险线索，非分支实证）

| 案例 | v4.1 | v5.0 | v5.1 | v6.0 | v7.0 | master |
|---|---|---|---|---|---|---|
| ability_cj_context_null_errptr | ？ | ？ | ？ | ？ | ？ | ？ |
| ability_cj_getwantinfo_null_handle | ？ | ？ | ？ | ？ | ？ | ？ |
| ability_cj_want_null_element | ？ | ？ | ？ | ？ | ？ | ？ |
| asset_group_ids_overflow | ？ | ？ | ？ | ？ | ？ | ？ |
| audio_usb_mixer_buildunitctl_null_deref | ？ | ？ | ？ | ？ | ？ | ？ |
| avsession_cj_array_negsize | ？ | ？ | ？ | ？ | ？ | ？ |
| bt_service_dereg_server_observer_null_deref | ？ | ？ | ？ | ？ | ？ | ？ |
| bundle_cj_ffi_null_cstr | ？ | ？ | ？ | ？ | ？ | ？ |
| bundle_cj_zip_null_errptr | ？ | ？ | ？ | ？ | ？ | ？ |
| bundle_ndk_resourceinfo_int_overflow | ？ | ？ | ？ | ？ | ？ | ？ |
| bundle_router_map_deep_copy_stack_overflow | ？ | ？ | ？ | ？ | ？ | ？ |
| calendar_cj_eventfree_invalid_free | ？ | ？ | ？ | ？ | ？ | ？ |
| camera_requestbuffer_null_deref | ？ | ？ | ？ | ？ | ？ | ？ |
| cjson_merge_alias | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| color_cj_null_errptr | ？ | ？ | ？ | ？ | ？ | ？ |
| comevent_cj_setdataparameters_null_head | ？ | ？ | ？ | ？ | ？ | ？ |
| curl_native_ca_reuse | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| curl_psl_supercookie | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| dsoftbus_compress_flag_prefix_cmp | ？ | ？ | ？ | ？ | ？ | ？ |
| egl_mesa_null_hook | ？ | ？ | ？ | ？ | ？ | ？ |
| ffmpeg_cfhd_transform2_width_oob | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_convolution_setup_oob | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_dvbsub_parser_capacity_overflow | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_exr_dwa_dim8_oob_write | — | — | — | — | 🔴 | 🔴 |
| ffmpeg_exr_dwa_mixed_pixel_type | — | — | — | — | 🔴 | 🔴 |
| ffmpeg_exr_dwa_rle_raw_oob | — | — | — | — | 🔴 | 🔴 |
| ffmpeg_floodfill_point_stack_oob | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_hqdn3d_dynamic_size_oob | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_iamf_count_label_dos | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_lcldec_zlib_tail_disclosure | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_nvdec_sep_ref_doublefree | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_quirc_resize_oob | — | — | — | — | 🔴 | 🔴 |
| ffmpeg_rscc_short_deflate_uninit_leak | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_swaprect_temp_row_oob | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_ty_ac3_trim_underflow | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| ffmpeg_wmaenc_extradata_padding | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| hiappevent_cj_params_null_head | ？ | ？ | ？ | ？ | ？ | ？ |
| hiappevent_ffi_watcher_null_filter | ？ | ？ | ？ | ？ | ？ | ？ |
| i18n_cj_ffi_null_cstr | ？ | ？ | ？ | ？ | ？ | ？ |
| image_cj_null_errptr | ？ | ？ | ？ | ？ | ？ | ？ |
| image_cj_props_null_head | ？ | ？ | ？ | ？ | ？ | ？ |
| image_convert_dest_size_mismatch_p010 | ？ | ？ | ？ | ？ | ？ | ？ |
| image_framework_p010_budget_wrap | ？ | ？ | ？ | ？ | ？ | ？ |
| image_p010_swap_bufsize_oob | ？ | ？ | ？ | ？ | ？ | ？ |
| image_rgba1010102_budget_wrap | ？ | ？ | ？ | ？ | ？ | ？ |
| image_stride_oob_read | ？ | ？ | ？ | ？ | ？ | ？ |
| insight_intent_query_type_null_deref | ？ | ？ | ？ | ？ | ？ | ？ |
| installd_copydir_dest_symlink | ？ | ？ | ？ | ？ | ？ | ？ |
| ipc_cj_array_null_validation | ？ | ？ | ？ | ？ | ？ | ？ |
| ipc_cj_write_array_len_overflow | ？ | ？ | ？ | ？ | ？ | ？ |
| kv_ffi_array_validation | ？ | ？ | ？ | ？ | ？ | ？ |
| lwip_snmp_auth_param_stack_overflow | ？ | ？ | ？ | ？ | ？ | ？ |
| netmanager_ext_networkslice_missing_authz | ？ | ？ | ？ | ？ | ？ | ？ |
| openssl_ocb_oneshot_iv_discard | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 | 🔴 |
| osaccount_cj_setdataparameters_null_head | ？ | ？ | ？ | ？ | ？ | ？ |
| photos_imageeditor_format_string | ？ | ？ | ？ | ？ | ？ | ？ |
| rdb_cj_blob_null_head | ？ | ？ | ？ | ？ | ？ | ？ |
| samgr_lite_syscap_uaf | ？ | ？ | ？ | ？ | ？ | ？ |
| tee_os_kernel_procmgr_unlock_after_free | ？ | ？ | ？ | ？ | ？ | ？ |
| udmf_cj_free_null | ？ | ？ | ？ | ？ | ？ | ？ |
| udmf_ffi_setproperties_null_tag | ？ | ？ | ？ | ？ | ？ | ？ |
| udmf_record_details_null_head | ？ | ？ | ？ | ？ | ？ | ？ |
| udmf_record_null_type | ？ | ？ | ？ | ？ | ？ | ？ |
| usb_ddk_permission_dangling_fnptr | ？ | ？ | ？ | ？ | ？ | ？ |
| usbfn_cfgmgr_registerprop_null_deref | ？ | ？ | ？ | ？ | ？ | ？ |
| webview_cj_ffi_null_cstr | ？ | ？ | ？ | ？ | ？ | ？ |

> 本节按上游受影响范围与各分支基线比对得到**预测**，回答"上游版本视角该基线是否在风险范围内"；它不证明对应 OH 分支包含缺陷代码、也不证明已回移修复。分支级结论以上方主表（严格口径）为准，两区信息分别保留、互不覆盖。

## 判定依据

1. **kb 联接（首选）**：按 CVE 联接 `kb/third_party_targets/records.json`（源 cvelistV5）的上游受影响/修复版本，按 cvelist 边界语义（起点 ≤ 基线 < 修复点；无修复记录则上界开放）逐分支判定。
2. **结构化受影响范围**：case.json 的 `affected_raw`（CVE 5.0 语义）与分支基线做范围比较。
3. **上游推测**：版本范围与版本等价仅保存在 upstream_predictions，不能证明 OH 分支是否回移补丁或包含相关构建。
4. **分支实证**：原生代码与第三方组件统一要求 branch_evidence 中的 source_commit、reference、verdict；缺失时为 unknown。
5. **不跨组件借用基线**：某分支缺该组件基线时判 ？，绝不用其他组件的版本号代替（2026-09-29 审计 P0：旧实现以 ffmpeg 基线兜底，造成 curl/openssl/cjson 全红假象）。
6. ？格升级路径：补 case.json 的具体分支证据后重新生成；补上游版本信息不会自动提升为分支实证。

## 版本基线数据

| 分支 | ffmpeg | curl | openssl | cjson |
|---|---|---|---|---|
| v4.1 (2023-04) | 4.4.1 | 8.4.0 | 3.0.9 | 1.7.16 |
| v5.0 (2024-10) | 5.1.4 | 8.6.0 | 3.0.9 | 1.7.17 |
| v5.1 (2025-04) | 5.1.4 | 8.8.0 | 3.0.9 | 1.7.17 |
| v6.0 (2025-10) | 5.1.4 | 8.8.0 | 3.0.9 | 1.7.17 |
| v7.0 (2026-08) | 7.1.1 | 8.8.0 | 3.0.9 | 1.7.19 |
| master (2026-09) | 7.1.1 | 8.8.0 | 3.0.9 | 1.7.19 |

> cJSON 基线 2026-10-07 实测回填（各分支 README.OpenSource）：该仓 release 分支无 v 前缀，v7.0 仅存在于 gitcode 镜像（388cfc96=1.7.19）；gitee master 为停更镜像（1.7.17，2025-09），现行开发 master 在 gitcode（1.7.19，与本案 observed_version 一致）。
> 旧手写矩阵（13×6 全红/60 红）已归档至 `docs/analysis/IMPACT_MATRIX_HANDAUTHORED_20260929.md`，其全红口径未经分支级验证，以本工具输出为准。