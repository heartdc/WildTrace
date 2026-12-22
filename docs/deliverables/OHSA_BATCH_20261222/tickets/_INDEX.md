# 43 案工单索引

> 本批 43 案已于 2026-12-22 提交 OpenHarmony 漏洞奖励计划（账号 北辰522），工单号见各行；每张正式工单均已按工单号拉取详情核对附件、文件路径、Commit Hash 与描述五段。连同此前已提交的 IPC（OHSA26-092953990）、HiAppEvent（OHSA26-100821855）两案，共 45 张工单在平台（第三方库 CVE 下游缺口不在受理范围）。

> **提交记录与去重说明**：本轮汇总 43 项新增提交记录（下表 01–43），另有 2 项历史提交记录（IPC：OHSA26-092953990，2026-09-29；HiAppEvent：OHSA26-100821855，2026-10-08），按案例编号去重后合计 45 项独立候选案例已提交；45 案各对应 1 个互异工单号，即 45 张独立工单。已提交数与官方确认数分列：已提交 45，官方确认 0（截至 2026-12-22 尚未收到反馈）。第三方库 CVE 下游缺口 15 张工单已被退回，不计入上述 45 案。

01. 01_asset_group_ids_overflow.md — asset_group_ids_overflow（High）— 工单 OHSA26-122202317
02. 02_bt_service_dereg_server_observer_null_deref.md — bt_service_dereg_server_observer_null_deref（High）— 工单 OHSA26-122228575
03. 03_installd_copydir_dest_symlink.md — installd_copydir_dest_symlink（High）— 工单 OHSA26-122247656
04. 04_tee_os_kernel_procmgr_unlock_after_free.md — tee_os_kernel_procmgr_unlock_after_free（High）— 工单 OHSA26-122237598
05. 05_ability_cj_context_null_errptr.md — ability_cj_context_null_errptr（Medium）— 工单 OHSA26-122259925
06. 06_ability_cj_getwantinfo_null_handle.md — ability_cj_getwantinfo_null_handle（Medium）— 工单 OHSA26-122226881
07. 07_ability_cj_want_null_element.md — ability_cj_want_null_element（Medium）— 工单 OHSA26-122233968
08. 08_audio_usb_mixer_buildunitctl_null_deref.md — audio_usb_mixer_buildunitctl_null_deref（Medium）— 工单 OHSA26-122247383
09. 09_avsession_cj_array_negsize.md — avsession_cj_array_negsize（Medium）— 工单 OHSA26-122256171
10. 10_bundle_cj_ffi_null_cstr.md — bundle_cj_ffi_null_cstr（Medium）— 工单 OHSA26-122256460
11. 11_bundle_cj_zip_null_errptr.md — bundle_cj_zip_null_errptr（Medium）— 工单 OHSA26-122204710
12. 12_bundle_ndk_resourceinfo_int_overflow.md — bundle_ndk_resourceinfo_int_overflow（Medium）— 工单 OHSA26-122212580
13. 13_bundle_router_map_deep_copy_stack_overflow.md — bundle_router_map_deep_copy_stack_overflow（Medium）— 工单 OHSA26-122204984
14. 14_calendar_cj_eventfree_invalid_free.md — calendar_cj_eventfree_invalid_free（Medium）— 工单 OHSA26-122213772
15. 15_camera_requestbuffer_null_deref.md — camera_requestbuffer_null_deref（Medium）— 工单 OHSA26-122222585
16. 16_color_cj_null_errptr.md — color_cj_null_errptr（Medium）— 工单 OHSA26-122212896
17. 17_comevent_cj_setdataparameters_null_head.md — comevent_cj_setdataparameters_null_head（Medium）— 工单 OHSA26-122220772
18. 18_egl_mesa_null_hook.md — egl_mesa_null_hook（Medium）— 工单 OHSA26-122230978
19. 19_hiappevent_cj_params_null_head.md — hiappevent_cj_params_null_head（Medium）— 工单 OHSA26-122229014
20. 20_i18n_cj_ffi_null_cstr.md — i18n_cj_ffi_null_cstr（Medium）— 工单 OHSA26-122237219
21. 21_image_cj_null_errptr.md — image_cj_null_errptr（Medium）— 工单 OHSA26-122221075
22. 22_image_cj_props_null_head.md — image_cj_props_null_head（Medium）— 工单 OHSA26-122229280
23. 23_image_convert_dest_size_mismatch_p010.md — image_convert_dest_size_mismatch_p010（Medium）— 工单 OHSA26-122237980
24. 24_image_framework_p010_budget_wrap.md — image_framework_p010_budget_wrap（Medium）— 工单 OHSA26-122246762
25. 25_image_p010_swap_bufsize_oob.md — image_p010_swap_bufsize_oob（Medium）— 工单 OHSA26-122255436
26. 26_image_rgba1010102_budget_wrap.md — image_rgba1010102_budget_wrap（Medium）— 工单 OHSA26-122204099
27. 27_image_stride_oob_read.md — image_stride_oob_read（Medium）— 工单 OHSA26-122213017
28. 28_insight_intent_query_type_null_deref.md — insight_intent_query_type_null_deref（Medium）— 工单 OHSA26-122240381
29. 29_ipc_cj_write_array_len_overflow.md — ipc_cj_write_array_len_overflow（Medium）— 工单 OHSA26-122221779
30. 30_kv_ffi_array_validation.md — kv_ffi_array_validation（Medium）— 工单 OHSA26-122248642
31. 31_netmanager_ext_networkslice_missing_authz.md — netmanager_ext_networkslice_missing_authz（Medium）— 工单 OHSA26-122256399
32. 32_osaccount_cj_setdataparameters_null_head.md — osaccount_cj_setdataparameters_null_head（Medium）— 工单 OHSA26-122245427
33. 33_photos_imageeditor_format_string.md — photos_imageeditor_format_string（Medium）— 工单 OHSA26-122257420
34. 34_rdb_cj_blob_null_head.md — rdb_cj_blob_null_head（Medium）— 工单 OHSA26-122205765
35. 35_samgr_lite_syscap_uaf.md — samgr_lite_syscap_uaf（Medium）— 工单 OHSA26-122226675
36. 36_udmf_cj_free_null.md — udmf_cj_free_null（Medium）— 工单 OHSA26-122239338
37. 37_udmf_ffi_setproperties_null_tag.md — udmf_ffi_setproperties_null_tag（Medium）— 工单 OHSA26-122247508
38. 38_udmf_record_details_null_head.md — udmf_record_details_null_head（Medium）— 工单 OHSA26-122255702
39. 39_udmf_record_null_type.md — udmf_record_null_type（Medium）— 工单 OHSA26-122203952
40. 40_usb_ddk_permission_dangling_fnptr.md — usb_ddk_permission_dangling_fnptr（Medium）— 工单 OHSA26-122235138
41. 41_usbfn_cfgmgr_registerprop_null_deref.md — usbfn_cfgmgr_registerprop_null_deref（Medium）— 工单 OHSA26-122243948
42. 42_webview_cj_ffi_null_cstr.md — webview_cj_ffi_null_cstr（Medium）— 工单 OHSA26-122253598
43. 43_dsoftbus_compress_flag_prefix_cmp.md — dsoftbus_compress_flag_prefix_cmp（Low）— 工单 OHSA26-122238658