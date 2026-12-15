# v9 全树高危线索收尾分诊（2026-12-15）

v9 全树扫描 `high` 共 32 条。此前各轮已消化一部分；本轮把剩余未判的逐条核读。

## 一、已成立 / 已入案

| 线索 | 归宿 |
|---|---|
| account_os_account `P1_null_len` `appaccount_parameter_parse.cpp:163` `SetDataParameters` | **第 28 条**（本轮新入案，重建库已复现） |
| distributeddatamgr_kv_store `P1_null_len` `distributed_kv_store_impl.cpp:374` | 第 18 条 `kv_ffi_array_validation`（同族） |
| hiviewdfx_hiappevent `P1_null_len` `hiappevent_ffi.cpp:137` | 第 21 条 `hiappevent_cj_params_null_head` |
| hiviewdfx_hiappevent `P3_nested_deref` `hiappevent_ffi.cpp:371,380` | 同族（第 16/21 条）——`watcher.appEventFilters.head[i].names.head[j]` 式链 |
| global_i18n `P3_nested_deref` `i18n_holiday_ffi.cpp:112` | 同族 CJ 数组（i18n 第 22 条已立） |
| systemabilitymgr_samgr_lite `P8_cross_uaf` `samgr_server.c:638` | 已有候选文档 `systemabilitymgr_samgr_lite_syscap_uaf_20261210.md`（ASan 复现 `evidence_asan.txt`） |
| drivers_hdf_core `P6_null_deref` `audio_usb_mixer.c:1663` | 已有候选文档 `hdf_audio_usb_mixer_null_deref_20261209.md` |
| drivers_peripheral `P6_null_deref` `usbfn_cfg_mgr.c:1265` | 已有候选文档 `drivers_peripheral_usbfn_cfgmgr_null_deref_20261209.md` |
| applications_calendar_data `P3_nested_deref` `cj_calendar.cpp:289-294` | 已有候选文档 `applications_calendar_cj_eventfree_invalid_free_20261210.md` |
| applications_photos `P9_format_string` `HmcDir.cpp:79` `HmcRemoveDirTree` | 已有候选文档 `applications_photos_imageeditor_format_string_20261210.md` |

> 上述「已有候选文档」的 4 条（samgr_lite / audio_usb_mixer / usbfn / calendar）是 12-09/10 留下的候选，**未并入本报告的 28 条**（口径不同：报告只收「可执行证据」条目）。它们在 `docs/analysis/` 有独立文档与部分 harness，按原样保留。

## 二、本轮判为误报（10 条告警 / 7 个理由）

| 线索 | 位置 | 判定理由 |
|---|---|---|
| `P6_null_deref` `ParseToNativeArgs` | ability_runtime `native_args_child_process.cpp:74` | 扫描器认为 `tail->next` 时 `tail` 可能为 NULL。但 `args.fdList.head` 仅在 `tail = node` 之前被置为 node；`head` 非空 ⇒ 至少已迭代过一次 ⇒ `tail` 必已赋值（`tail` 每轮末尾都更新）。无分支可造成 head 非空而 tail 空。**误报** |
| `P6_null_deref` `ProcessDeathObserver` | medical_sensor `medical_service_client.cpp:193` | 循环内 `afeServer_ = nullptr` 后接 `InitServiceClient()`；后者返回 `ERR_OK` 的每条路径都保证 `afeServer_ != nullptr`（早退分支要求非空；循环里判 `!= nullptr` 才 `return ERR_OK`）。`ERR_OK` 之后的 `afeServer_->...` 安全。**误报** |
| `P9_format_string` `OutputEvent` | hievent_lite `hiview_output_event_mini.c:36` | `printf(tmpBuffer)` 非字面量格式串，但 `EventContentFmt` 只写 `%02u/%u/%p`（数字、指针），结果串内不含 `%` 字符，无从触发格式串语义。**误报** |
| `P4_unbounded_copy` `HmcSimpleString::Assign` | applications_photos `HmcSimpleString.cpp:142` | `m_str = HmcMalloc(n + 1); memcpy(m_str, s, n)` —— 目标按 n+1 分配。**误报** |
| `P4_unbounded_copy` `wrap_buffer_to_js` | `NapiCommon.cpp:56` | `napi_create_arraybuffer(env, size, &native, ...)` 后 `memcpy(native, data, size)` —— 缓冲按同一 size 创建。**误报** |
| `P4_unbounded_copy` `Deserialize` | `HmcImageFromFileSerialized.cpp:91` | `m_fileData = HmacMalloc(size); memcpy(m_fileData, data, size)` —— 同上。**误报** |
| `P10_unchecked_auth` ×3 | bluetooth `pbap_pse_service_impl.cpp:214,289,304` | 告警标的 `VerifyPermissionResult()` 不是校验函数：它是 `void`，只向队列 `PostEvent(PBAP_PSE_VERIFY_RESULT_EVT)` 投递结果事件。扫描器按名字误判为权限判定。**误报** |
| `P10_log_only_auth` `ScanAllDirs` | filemanagement `ext_extension.cpp:1032` | 告警称 `CheckBundlePermissions()` 只打日志；实际两次返回值都进了 `if` 分支（决定是否过滤路径 / 是否做 Anco 扫描），并非仅记录。**误报** |
| `P8_cross_uaf` `ModemInit` | telephony `vendor_adapter.c:270` | 第一次 `SendCommandLock` 判了 `pResponse == NULL`，后两次只判 `!pResponse->success`。跟进 `SendCommandNoLock`：成功路径先 `NewResponseInfo()`（`g_response != NULL` 才继续），结尾 `*outResponse = g_response` 且 `g_response` 非空，`err=0` 时指针非空。**按当前代码判误报**（除非并发路径另有置空，未发现） |
| `P4_unbounded_copy` `hvb_memcpy` | startup_hvb `hvb_sysdeps.c:31` | 只是 `return memcpy(dest, src, n);` 的薄转发（libc 兼容 shim），自身不引入尺寸。**误报** |

（`P10` 三条同因并一行，`P4` 三处同因各列一行；共 10 条告警，归 7 类理由。）

## 三、仍未动（2 条 P9，留给后续）

| 线索 | 位置 | 备注 |
|---|---|---|
| `P9_format_string` `PrintInfo` | arkui_ace_engine_lite `ace_log.cpp:41` | `PrintInfo(const char *format, va_list args)` 把 `format` 拼成 `originalStr` 再 `vprintf`；需追调用点是否全部字面量。未做 |
| `P9_format_string` `Logger::VLog` | graphic_graphic_3d `lume/LumeEngine/src/log/logger.cpp:103` | `vsnprintf(formatString, ...)` 的 `formatString` 由调用方传入；同上未追完调用点 |

## 四、这一轮的结论

- v9 `high` 32 条的**存量**基本清完：本轮新立 1 条（第 28 条），并入既有案 5 条，候选文档 4 条，误报 10 条（7 个理由），待查 2 条（P9 调用点追踪）。
- 扫描器的三处典型误判再次出现：**路径不敏感的指针状态**（tail/afeServer_ 实际由前置条件保证非空）、**名字误导**（`VerifyPermissionResult` 是事件投递不是校验）、**语义盲区**（数字串当格式串）。
- 这些「误报」不影响已有数字：28 条案例、可执行 15 条不变；第 28 条已入报告与矩阵。
