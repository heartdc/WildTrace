# 可执行 PoC 证据核验（2026-12-15）

对象：报告总览表标 ✅ 的 14 条可执行案例（真库 5、重建库 8、等价 ASan 1）。
轴：**证据文件是否在、标记是否与声明一致、对照是否正常、能否复跑**。

## 一、逐条核验

| # | 案例 | 证据文件 | 关键标记 | 对照 | 判定 |
|---|---|---|---|---|---|
| 1 | bundle_cj_ffi_null_cstr | `bundle_cj/evidence/{control,trigger}.log` | trigger `Segmentation fault`、`run_exit=139` | control `run_exit=0` | 一致 |
| 2 | bundle_ndk_resourceinfo_int_overflow | `bundle_ndk/evidence/{create,destroy}.log` | create `ASan heap-buffer-overflow`（WRITE of size 40，分配区 32 字节） | destroy 正常返回 | 一致 |
| 3 | cjson_merge_alias | `thirdparty/evidence/cjson_*.log` | `heap-use-after-free`（cJSON_Duplicate_rec） | 四场景 `CASE_OK` | 一致 |
| 4 | ffmpeg_iamf_count_label_dos | `ffmpeg/evidence/iamf_trigger_asan.log` | `ASan allocation-size-too-big` | — | 一致 |
| 5 | ffmpeg_rscc_short_deflate_uninit_leak | `ffmpeg/evidence/rscc_{control,trigger}_fill{170,187}.log` | trigger 两 fill 值校验和不同（26da…/31b9…） | control 两次相同（3505…） | 一致（行为证据） |
| 6 | ffmpeg_ty_ac3_trim_underflow | `ffmpeg/evidence/ty_{control,trigger}.log` | trigger `pkt#2 size=-1`、`ref_size=-1` | control 同位置 98 | 一致（行为证据） |
| 7 | hiappevent_cj_params_null_head | `hiappevent_cj/evidence/{control,trigger}.log` | trigger `Segmentation fault` | control 无崩溃 | 一致 |
| 8 | hiappevent_ffi_watcher_null_filter | `hiappevent_watcher/evidence/`（归档 zip 解出） | gdb：case=1 SIGSEGV、`run.exit=139` | case=0 返回 11101001 | 一致（归档） |
| 9 | i18n_cj_ffi_null_cstr | `i18n_cj/evidence/{control,trigger}.log` | trigger `Segmentation fault`；**exit 字段写 0** | control exit 0 | **已更正 139** |
| 10 | ipc_cj_array_null_validation | `ipc_cj/evidence/run.log` | `run_exit=139`，case=1 在 write_array 处 SIGSEGV | case=0 走完 `write_error=0` | 一致 |
| 11 | kv_ffi_array_validation | **无归档日志**（case.json `archived:false`） | — | — | **缺口**（已知，见 EVIDENCE_AUDIT §3） |
| 12 | openssl_ocb_oneshot_iv_discard | `thirdparty/evidence/openssl_ocb_verdict.log` | `VERDICT: VULNERABLE`（S1 DIFF / S2 SAME） | S2 对照 SAME | 一致（行为证据） |
| 13 | udmf_ffi_setproperties_null_tag | `udmf_cj/evidence/run.log` | `run_exit=139`；case 0/1/2 done | case 3 才崩 | 一致 |
| 14 | webview_cj_ffi_null_cstr | `webview_cj/evidence/{control,trigger}.log` | trigger `Segmentation fault` | control 无崩溃 | 一致 |

**小结**：13/14 与声明一致；1 条（i18n）退出码字段写错；1 条（kv）无归档日志。

## 二、发现并修正：i18n 的 `trigger_exit=0`

`i18n_cj/evidence/trigger.log` 末尾先有 shell 的 `Segmentation fault (core dumped)`，
接着却写 `trigger_exit=0`。复跑：

```
$ bash tools/harness/repro/i18n_cj/run.sh trigger
... Segmentation fault (core dumped) ...
真实退出码 139
```

原因：采集日志时是 `run.sh ... | tee log; echo trigger_exit=$?` 这类管道写法，`$?`
取到的是管道末端命令的退出码（0），不是子进程的。`bundle_cj` 的 run.sh 直接在 loader
调用后 `echo "run_exit=$?"`（无管道），所以它记录的 139 是对的。

处置：在 `i18n_cj/evidence/trigger.log` 中保留原行并注明更正、补 `trigger_exit=139`，
不改动崩溃日志本身。

## 三、复跑（能跑的）

| 脚本 | 结果 |
|---|---|
| `i18n_cj/run.sh trigger` | Segmentation fault，**exit=139**（本次实测） |
| `i18n_cj/run.sh control` | exit=0 |
| `bundle_cj/run.sh trigger` | Segmentation fault，`run_exit=139` |
| `udmf_cj/run.sh` | Segfault（case 3），`run_exit=139` |

## 四、未解决的问题

1. **kv_ffi_array_validation 无归档日志**：case.json `archived:false`，当时在早期会话手工跑过，
   未落文件。EVIDENCE_AUDIT（12-11）已记，本轮未补。要补只能重做等价 ASan harness。
2. ffmpeg 的 rscc / ty / openssl 三条是**行为证据**（校验和差异、负值传播、密文差异），
   不是 ASan 崩溃——报告里应保持"行为级"的表述，别写成崩溃。
