# 修复补丁索引

补丁原件在各案目录：`cases/<case>/patch.diff`（66 案中 65 案有补丁，`netmanager_ext_networkslice_missing_authz` 无补丁文件）。
本目录是它的**镜像 + 索引**，只为评审方便：内容与原件逐字节一致（仅行尾统一为 LF）。

| 案例 | 原件 | 目标文件 | 执行目录 | hunk | 备注 |
|---|---|---|---|---|---|
| `ability_cj_context_null_errptr` | `cases/ability_cj_context_null_errptr/patch.diff` | `foundation/ability/ability_runtime/frameworks/cj/ffi/cj_application_context_ffi.cpp` | （OpenHarmony 源码根） | 14 |  |
| `ability_cj_getwantinfo_null_handle` | `cases/ability_cj_getwantinfo_null_handle/patch.diff` | `foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp` | （OpenHarmony 源码根） | 2 |  |
| `ability_cj_want_null_element` | `cases/ability_cj_want_null_element/patch.diff` | `foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp` | （OpenHarmony 源码根） | 2 |  |
| `asset_group_ids_overflow` | `cases/asset_group_ids_overflow/patch.diff` | `base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp` | （OpenHarmony 源码根） | 1 |  |
| `audio_usb_mixer_buildunitctl_null_deref` | `cases/audio_usb_mixer_buildunitctl_null_deref/patch.diff` | `drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c` | （OpenHarmony 源码根） | 2 |  |
| `avsession_cj_array_negsize` | `cases/avsession_cj_array_negsize/patch.diff` | `foundation/multimedia/av_session/frameworks/cj/src/cj_avsession_utils.cpp` | （OpenHarmony 源码根） | 1 |  |
| `bundle_cj_ffi_null_cstr` | `cases/bundle_cj_ffi_null_cstr/patch.diff` | `foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/bundle_manager_ffi.cpp` | （OpenHarmony 源码根） | 2 | 建议补丁（基于源码审阅生成，未构建验证） |
| `bundle_cj_zip_null_errptr` | `cases/bundle_cj_zip_null_errptr/patch.diff` | `foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/zip_ffi.cpp` | （OpenHarmony 源码根） | 22 |  |
| `bundle_ndk_resourceinfo_int_overflow` | `cases/bundle_ndk_resourceinfo_int_overflow/patch.diff` | `foundation/bundlemanager/bundle_framework/interfaces/kits/native/bundle/src/ability_resource_info.cpp` | （OpenHarmony 源码根） | 1 |  |
| `bundle_router_map_deep_copy_stack_overflow` | `cases/bundle_router_map_deep_copy_stack_overflow/patch.diff` | `foundation/bundlemanager/bundle_framework/services/bundlemgr/src/bundle_parser.cpp` | （OpenHarmony 源码根） | 3 |  |
| `calendar_cj_eventfree_invalid_free` | `cases/calendar_cj_eventfree_invalid_free/patch.diff` | `applications/standard/calendardata/calendarmanager/cj/src/cj_calendar.cpp` | （OpenHarmony 源码根） | 2 |  |
| `camera_requestbuffer_null_deref` | `cases/camera_requestbuffer_null_deref/patch.diff` | `drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp` | （OpenHarmony 源码根） | 1 |  |
| `cjson_merge_alias` | `cases/cjson_merge_alias/patch.diff` | `cJSON_Utils.c` | third_party/cJSON | 1 |  |
| `color_cj_null_errptr` | `cases/color_cj_null_errptr/patch.diff` | `foundation/graphic/graphic_2d/interfaces/kits/cj/color_manager/color_mgr_ffi.cpp` | （OpenHarmony 源码根） | 4 |  |
| `comevent_cj_setdataparameters_null_head` | `cases/comevent_cj_setdataparameters_null_head/patch.diff` | `base/notification/common_event_service/interfaces/kits/cj/src/parameter_parse.cpp` | （OpenHarmony 源码根） | 1 |  |
| `curl_native_ca_reuse` | `cases/curl_native_ca_reuse/patch.diff` | `third_party/curl/lib/vtls/vtls.c` | third_party/curl | 1 | 批量比对成员不在 ssl_primary_config，编译不过（见报告第 5 节） |
| `curl_psl_supercookie` | `cases/curl_psl_supercookie/patch.diff` | `lib/cookie.c` | third_party/curl | 1 |  |
| `dsoftbus_compress_flag_prefix_cmp` | `cases/dsoftbus_compress_flag_prefix_cmp/patch.diff` | `foundation/communication/dsoftbus/core/authentication/src/auth_session_json.c` | （OpenHarmony 源码根） | 1 |  |
| `egl_mesa_null_hook` | `cases/egl_mesa_null_hook/patch.diff` | `foundation/graphic/graphic_2d/frameworks/opengl_wrapper/src/EGL/egl.cpp` | （OpenHarmony 源码根） | 2 |  |
| `ffmpeg_cfhd_transform2_width_oob` | `cases/ffmpeg_cfhd_transform2_width_oob/patch.diff` | `libavcodec/cfhd.c` | third_party/ffmpeg | 4 |  |
| `ffmpeg_dvbsub_parser_capacity_overflow` | `cases/ffmpeg_dvbsub_parser_capacity_overflow/patch.diff` | `libavcodec/dvbsub_parser.c` | third_party/ffmpeg | 1 |  |
| `ffmpeg_exr_dwa_dim8_oob_write` | `cases/ffmpeg_exr_dwa_dim8_oob_write/patch.diff` | `libavcodec/exr.c` | third_party/ffmpeg | 2 | 按树内行号回排自上游修复；git apply --check 通过 |
| `ffmpeg_exr_dwa_mixed_pixel_type` | `cases/ffmpeg_exr_dwa_mixed_pixel_type/patch.diff` | `libavcodec/exr.c` | third_party/ffmpeg | 1 | 按树内行号回排自上游修复；git apply --check 通过 |
| `ffmpeg_exr_dwa_rle_raw_oob` | `cases/ffmpeg_exr_dwa_rle_raw_oob/patch.diff` | `libavcodec/exr.c` | third_party/ffmpeg | 5 | 按树内行号回排自上游修复；git apply --check 通过 |
| `ffmpeg_floodfill_point_stack_oob` | `cases/ffmpeg_floodfill_point_stack_oob/patch.diff` | `libavfilter/vf_floodfill.c` | third_party/ffmpeg | 3 |  |
| `ffmpeg_hqdn3d_dynamic_size_oob` | `cases/ffmpeg_hqdn3d_dynamic_size_oob/patch.diff` | `libavfilter/vf_hqdn3d.c` | third_party/ffmpeg | 1 |  |
| `ffmpeg_iamf_count_label_dos` | `cases/ffmpeg_iamf_count_label_dos/patch.diff` | `libavformat/iamf_parse.c` | third_party/ffmpeg | 1 |  |
| `ffmpeg_lcldec_zlib_tail_disclosure` | `cases/ffmpeg_lcldec_zlib_tail_disclosure/patch.diff` | `libavcodec/lcldec.c` | third_party/ffmpeg | 2 |  |
| `ffmpeg_nvdec_sep_ref_doublefree` | `cases/ffmpeg_nvdec_sep_ref_doublefree/patch.diff` | `libavcodec/nvdec.c` | third_party/ffmpeg | 2 |  |
| `ffmpeg_quirc_resize_oob` | `cases/ffmpeg_quirc_resize_oob/patch.diff` | `libavfilter/vf_quirc.c` | third_party/ffmpeg | 3 | 原件缺失，本目录为唯一副本 |
| `ffmpeg_rscc_short_deflate_uninit_leak` | `cases/ffmpeg_rscc_short_deflate_uninit_leak/patch.diff` | `libavcodec/rscc.c` | third_party/ffmpeg | 2 |  |
| `ffmpeg_swaprect_temp_row_oob` | `cases/ffmpeg_swaprect_temp_row_oob/patch.diff` | `libavfilter/vf_swaprect.c` | third_party/ffmpeg | 2 |  |
| `ffmpeg_ty_ac3_trim_underflow` | `cases/ffmpeg_ty_ac3_trim_underflow/patch.diff` | `libavformat/ty.c` | third_party/ffmpeg | 1 |  |
| `ffmpeg_wmaenc_extradata_padding` | `cases/ffmpeg_wmaenc_extradata_padding/patch.diff` | `libavcodec/wmaenc.c` | third_party/ffmpeg | 1 |  |
| `hiappevent_cj_params_null_head` | `cases/hiappevent_cj_params_null_head/patch.diff` | `frameworks/cj/ffi/src/hiappevent_ffi.cpp` | （OpenHarmony 源码根） | 1 |  |
| `hiappevent_ffi_watcher_null_filter` | `cases/hiappevent_ffi_watcher_null_filter/patch.diff` | `base/hiviewdfx/hiappevent/frameworks/cj/ffi/src/hiappevent_ffi.cpp` | （OpenHarmony 源码根） | 1 |  |
| `i18n_cj_ffi_null_cstr` | `cases/i18n_cj_ffi_null_cstr/patch.diff` | `interfaces/cj/src/i18n_ffi.cpp` | （OpenHarmony 源码根） | 4 |  |
| `image_cj_null_errptr` | `cases/image_cj_null_errptr/patch.diff` | `foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp` | （OpenHarmony 源码根） | 20 |  |
| `image_cj_props_null_head` | `cases/image_cj_props_null_head/patch.diff` | `foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp` | （OpenHarmony 源码根） | 3 |  |
| `image_convert_dest_size_mismatch_p010` | `cases/image_convert_dest_size_mismatch_p010/patch.diff` | `foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp` | （OpenHarmony 源码根） | 1 |  |
| `image_framework_p010_budget_wrap` | `cases/image_framework_p010_budget_wrap/patch.diff` | `foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp` | （OpenHarmony 源码根） | 4 |  |
| `image_p010_swap_bufsize_oob` | `cases/image_p010_swap_bufsize_oob/patch.diff` | `foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp` | （OpenHarmony 源码根） | 1 |  |
| `image_rgba1010102_budget_wrap` | `cases/image_rgba1010102_budget_wrap/patch.diff` | `foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp` | （OpenHarmony 源码根） | 4 |  |
| `image_stride_oob_read` | `cases/image_stride_oob_read/patch.diff` | `foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp` | （OpenHarmony 源码根） | 1 |  |
| `insight_intent_query_type_null_deref` | `cases/insight_intent_query_type_null_deref/patch.diff` | `foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp` | （OpenHarmony 源码根） | 1 |  |
| `installd_copydir_dest_symlink` | `cases/installd_copydir_dest_symlink/patch.diff` | `foundation/bundlemanager/bundle_framework/services/bundlemgr/src/installd/installd_operator.cpp` | （OpenHarmony 源码根） | 1 |  |
| `ipc_cj_array_null_validation` | `cases/ipc_cj_array_null_validation/patch.diff` | `foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp` | （OpenHarmony 源码根） | 1 | 2026-12-21 已完成隔离构建与四组输入回归验证（证据见 tools/harness/repro/ipc_cj/patch_verification/） |
| `ipc_cj_write_array_len_overflow` | `cases/ipc_cj_write_array_len_overflow/patch.diff` | `foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp` | （OpenHarmony 源码根） | 5 |  |
| `kv_ffi_array_validation` | `cases/kv_ffi_array_validation/patch.diff` | `foundation/distributeddatamgr/kv_store/frameworks/cj/src/distributed_kv_store_impl.cpp` | （OpenHarmony 源码根） | 1 |  |
| `netmanager_ext_networkslice_missing_authz` | — | — | — | — | 无补丁文件 |
| `openssl_ocb_oneshot_iv_discard` | `cases/openssl_ocb_oneshot_iv_discard/patch.diff` | `providers/implementations/ciphers/cipher_aes_ocb.c` | third_party/openssl | 1 |  |
| `osaccount_cj_setdataparameters_null_head` | `cases/osaccount_cj_setdataparameters_null_head/patch.diff` | `frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp` | （OpenHarmony 源码根） | 1 |  |
| `photos_imageeditor_format_string` | `cases/photos_imageeditor_format_string/patch.diff` | `applications/standard/photos/imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp` | （OpenHarmony 源码根） | 2 |  |
| `rdb_cj_blob_null_head` | `cases/rdb_cj_blob_null_head/patch.diff` | `foundation/distributeddatamgr/relational_store/frameworks/cj/src/relational_store_utils.cpp` | （OpenHarmony 源码根） | 1 |  |
| `samgr_lite_syscap_uaf` | `cases/samgr_lite_syscap_uaf/patch.diff` | `foundation/systemabilitymgr/samgr_lite/samgr_server/source/samgr_server.c` | （OpenHarmony 源码根） | 1 |  |
| `tee_os_kernel_procmgr_unlock_after_free` | `cases/tee_os_kernel_procmgr_unlock_after_free/patch.diff` | `base/tee/tee_os_kernel/user/system-services/system-servers/procmgr/procmgr.c` | （OpenHarmony 源码根） | 1 |  |
| `udmf_cj_free_null` | `cases/udmf_cj_free_null/patch.diff` | `foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp` | （OpenHarmony 源码根） | 4 |  |
| `udmf_ffi_setproperties_null_tag` | `cases/udmf_ffi_setproperties_null_tag/patch.diff` | `foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_data_ffi.cpp` | （OpenHarmony 源码根） | 1 |  |
| `udmf_record_details_null_head` | `cases/udmf_record_details_null_head/patch.diff` | `foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp` | （OpenHarmony 源码根） | 4 |  |
| `udmf_record_null_type` | `cases/udmf_record_null_type/patch.diff` | `foundation/distributeddatamgr/udmf/interfaces/cj/src/unified_record_ffi.cpp` | （OpenHarmony 源码根） | 3 |  |
| `usb_ddk_permission_dangling_fnptr` | `cases/usb_ddk_permission_dangling_fnptr/patch.diff` | `drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp` | （OpenHarmony 源码根） | 1 |  |
| `usbfn_cfgmgr_registerprop_null_deref` | `cases/usbfn_cfgmgr_registerprop_null_deref/patch.diff` | `drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c` | （OpenHarmony 源码根） | 2 |  |
| `webview_cj_ffi_null_cstr` | `cases/webview_cj_ffi_null_cstr/patch.diff` | `interfaces/kits/cj/src/geolocation_permission_ffi.cpp` | （OpenHarmony 源码根） | 3 |  |

| `bt_service_dereg_server_observer_null_deref` | `cases/bt_service_dereg_server_observer_null_deref/patch.diff` | `services/bluetooth/ipc/src/bluetooth_socket_stub.cpp`、`services/bluetooth/server/src/bluetooth_socket_server.cpp` | `foundation/communication/bluetooth_service` | 2 | 双守卫补丁（stub 键名修正＋Inner 判空） |
| `ffmpeg_convolution_setup_oob` | `cases/ffmpeg_convolution_setup_oob/patch.diff` | `libavfilter/convolution.h`、`libavfilter/vf_convolution.c` | third_party/ffmpeg | 4 |  |
| `lwip_snmp_auth_param_stack_overflow` | `cases/lwip_snmp_auth_param_stack_overflow/patch.diff` | `src/apps/snmp/snmp_msg.c` | third_party/lwip | 1 | 回移上游 0c957ec0 |

## 应用方式

```bash
# 到上表的「执行目录」下执行（a/ b/ 前缀与源码根对应）
patch -p1 --dry-run < patches/<case>.patch
patch -p1 < patches/<case>.patch
```

## 说明

- 镜像与原件的一致性：`diff <(tr -d "\r" < cases/<case>/patch.diff) patches/<case>.patch`
  应为空（原件在 Windows 检出下是 CRLF）。
- `curl_native_ca_reuse` 的补丁表达的是语义：比对成员 `native_ca_store` 实际位于
  `struct ssl_config_data`，而 `match_ssl_primary_config()` 只接收 `ssl_primary_config`，
  按现状编译不过；报告第 5 节给了可落地的方向。
- 补丁未做「应用后重建」验证（缺少对应组件的完整检出树）；EXR DWA 三案的
  `git apply --check` 已对 `third_party/ffmpeg` 检出通过。
- 2026-12-22 收尾核验：57 个 `patch.diff` 的 CRLF 行尾已规范为 LF；rscc、cfhd 两案重复 hunk 已去重；
  curl_psl 的 hunk 计数已修正；可定位到独立 git 仓的 23 个补丁 `git apply --check` 全部通过，
  其余 OH 主仓路径补丁在单仓检出形态下未独立验证。
- `bundle_cj_ffi_null_cstr` 为基于源码审阅生成的建议补丁，未构建验证。
