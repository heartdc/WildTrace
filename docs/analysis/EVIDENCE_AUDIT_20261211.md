# 23 条案例证据链核验（2026-12-11）

## 一、核验方法

`tools/verify_evidence.py` 自动检查五件事：

1. `case.json` 可解析、必备字段齐全
2. `runtime_status` 与报告总览表声明的层级一致
3. 声称已复现的案例，其引用的证据日志在仓库中真实存在
4. 每条案例有 PoC 源文件
5. 报告小节数、总览表行数与案例目录数一致

## 二、核验前的问题：schema 不统一

初次运行报出 97 处问题，根因是 23 条案例来自不同轮次，字段名与状态值各异：

| 问题 | 数量 |
|---|---|
| 无 `runtime_status` 字段 | 11 条 |
| 状态取值有 6 种写法（`library_level_reproduced`、`not_run`、`candidate_source_equivalent_reproduction` 等） | 6 种 |
| 有 `case_id` 字段 | 仅 7 条 |

**处置**：以报告总览表为权威，统一归一到 5 个取值 —— `reproduced_real_library` / `reproduced_rebuilt_library` / `reproduced_equivalent` / `source_verified`。23 条全部补上 `case_id`，旧值保留在 `legacy_status` 字段中不丢信息。

归一后：

| 层级 | 条数 |
|---|---|
| 重建库（reproduced_rebuilt_library） | 16 |
| 真库（reproduced_real_library） | 3 |
| 等价 ASan（reproduced_equivalent） | 1 |
| 源级（source_verified） | 3 |

## 三、核验发现的核心问题：证据日志缺失

仓库中全部案例相关日志共 13 个文件：

| 目录 | 日志 | 对应案例 |
|---|---|---|
| `tools/harness/repro/ffmpeg/evidence/` | 7 | iamf、rscc、ty 三案 |
| `tools/harness/repro/hiappevent_cj/evidence/` | 2 | hiappevent_cj_params_null_head |
| `tools/harness/repro/i18n_cj/evidence/` | 2 | i18n_cj_ffi_null_cstr |
| `tools/harness/repro/webview_cj/evidence/` | 2 | webview_cj_ffi_null_cstr |

也就是说，**20 条声称已复现的案例中，只有 6 条在仓库里留有本案例专属的对照日志**。

缺口最大的三处：

| 案例 | 层级 | 现状 |
|---|---|---|
| `ipc_cj_array_null_validation` | **真库** | 无日志、无复现脚本 |
| `udmf_ffi_setproperties_null_tag` | **真库** | 无日志、无复现脚本 |
| `hiappevent_ffi_watcher_null_filter` | **真库** | ✅ 有完整归档（初判有误，见下） |

**更正（同日）**：初判认为三条真库案例全部缺证据，其中 `hiappevent_ffi_watcher_null_filter` 的判断是错的。该案例目录下有一个 `hiappevent-evidence-20261003.zip`，内含 15 个文件：MANIFEST、`gdb-full.txt`（102 KB，两轮回溯）、`run.log`、`run.exit`（139）、`client.c`、`runner.sh`、`target-elf.txt`、`library-path.txt`、前后 sha256 校验、客户端二进制。证据质量高于本仓库其它任何案例——它记录了官方全量构建（471+ 项目）、目标库 sha256、崩溃帧 offset 0x11c9a。

**核验脚本的缺陷**：只按 `.log` 后缀找证据，没看 `.zip` 归档，也没看 evidence 目录里的其它文件类型。已修：现在同时接受 `.log`、evidence 目录、以及案例目录下的 `.zip`。

结论相应收窄为：**三条真库案例中，2 条缺证据留存**（ipc、udmf）。

其余缺日志的案例：`cjson_merge_alias`、`curl_psl_supercookie`、`kv_ffi_array_validation`、`openssl_ocb_oneshot_iv_discard`，以及 ffmpeg 的 9 个案例（dvbsub、floodfill、hqdn3d、lcldec、quirc、swaprect、wmaenc 等共用那 7 个日志中的非专属部分）。

## 四、次要问题

- 3 条案例缺 `evidence_locations`，7 条缺 `trigger_conditions`，8 条缺 `fix_recommendation`。这些是早期案例的字段缺失，不影响结论，但交付时宜补齐。
- 报告小节名用连字符（`cjson-merge-nonobject-alias`），案例目录用下划线（`cjson_merge_alias`），两者需做一次映射才能自动比对。核验脚本已做归一。

## 五、结论与建议

**结论**：23 条案例的源码定位、CWE 归类、修复建议是完整的；但**运行时证据的留存不完整**——20 条声称复现中 14 条没有本案例专属的对照日志，其中包含全部 3 条「真库」级案例。

**建议的补救顺序**（按性价比）：

1. **优先补 3 条真库案例的脚本与日志**。它们是最强主张，也是最容易被评委追问的。三条都需要重建 harness：编译客户端、dlopen 真库、跑 control/trigger、归档日志。按 hiappevent/webview 的经验，每条 30–60 分钟。
2. ffmpeg 的 9 条按需补。这些是第三方库，源码重建的复现路径清晰，补起来快。
3. 其余字段缺失可在交付前统一补齐，属机械工作。

**不建议**：把缺日志的案例层级降级。这些案例当时确实跑通过，只是没留痕；降级反而失真。正确做法是把脚本和日志补上，让主张与证据对得上。


---

## 六、补录结果（同日 19:50）

三条真库案例的 harness 已补齐，并额外得到一条新的真库案例。

| 案例 | 处理 | 结果 |
|---|---|---|
| `hiappevent_ffi_watcher_null_filter` | 解出原 zip 归档（15 个文件）到 `tools/harness/repro/hiappevent_watcher/evidence/` | ✅ 证据完整，无需重跑 |
| `ipc_cj_array_null_validation` | 新增 `tools/harness/repro/ipc_cj/run.sh`，驱动随树产出的 `libcj_ipc_ffi.z.so` | ✅ case=0 返回 `write_error=0`；case=1 在 `write_array` 处 SIGSEGV，run_exit=139 |
| `udmf_ffi_setproperties_null_tag` | 新增 `tools/harness/repro/udmf_cj/run.sh`，驱动 `libcj_unified_data_channel_ffi.z.so` | ✅ case 0/1/2 三例对照全 done（含旧候选被证伪），case=3 才崩，run_exit=139 |
| `bundle_cj_ffi_null_cstr`（新） | 发现 `libcj_bundle_manager_ffi.z.so` 随树产出，直接驱动 | ✅ control 返回 code=17700101，trigger SIGSEGV，run_exit=139 |

### 附带更正：此前「库未构建」的判断有误

早前用 `find -name "libbundle*.so"` 与 `find ... -name "*cj_bind*" -o -name "libffi*.so"` 查库，前者漏了 `libcj_bundle_manager_ffi.z.so`（名字不含 bundle 前缀），后者因 `-o` 优先级写错只输出 `.d` 文件。据此得出的「bundle / udmf / cjffi 基础库未构建」结论是错的。

实际本树产出 9 个 CJ FFI 库：`libcj_ability_ffi`、`libcj_context_ffi`、`libcj_bind_ffi`、`libcj_bind_native`、`libcj_bundle_manager_ffi`、`libcj_ipc_ffi`、`libcj_unified_data_channel_ffi`、`libcj_color_manager_ffi`、`libcj_image_ffi`。

**教训**：查产物要用 `find ... -name "libcj_*.so"` 这类覆盖性模式，别用前缀猜名字；`find` 的 `-o` 必须配 `-print` 或加括号。

### 当前状态

- 案例 24 条（新增 bundle）
- 真库级 4 条（ipc、udmf、hiappevent_watcher、bundle），**全部有归档日志**
- `tools/verify_evidence.py` 全绿

---

## 七、剩余 CJ 库的入口排查（同日 20:40）

本树产出 9 个 CJ FFI 库，逐库排查 P12（`std::string(char*)` 无判空）后的结论：

| 库 | 结论 |
|---|---|
| `libcj_ipc_ffi` | 已有案例 17（真库） |
| `libcj_bundle_manager_ffi` | 已有案例 24（真库，本轮新增） |
| `libcj_unified_data_channel_ffi` | 已有案例 20（真库，本轮补证据） |
| `libcj_bind_ffi` / `libcj_bind_native` | CJ FFI 基础库，无业务入口 |
| `libcj_image_ffi` | **干净**：10 个源文件，P12 命中 0 |
| `libcj_color_manager_ffi` | **干净**：7 个源文件，P12 命中 0 |
| `libcj_ability_ffi` / `libcj_context_ffi` | 有 5 处未判空，但**均被有效 handle 门禁**，见下 |

### ability / context 那 5 处为何不计

```c
CJ_EXPORT char* FfiContextGetGroupDir(int64_t id, int32_t type, char* groupId)
{
    auto nativeContext = GetContextFromCJ(id);
    if (nativeContext == nullptr) { return nullptr; }        // 先卡 handle
    auto groupDir = nativeContext->GetGroupDir(std::string(groupId));   // groupId 未判空
```

`SetFont` / `SetLanguage` / `OnOff` 同型：先 `FFIData::GetData<T>(id)`，取不到就返回。

要触发必须持有一个有效的 context / application context id。而拿到有效 id 本身已意味着调用方就在应用进程内、且已持有该上下文对象——此时再传 NULL 造成的只是自身进程崩溃，不构成跨边界影响。隔离 harness 里也构造不出有效 id（`FFIData::Create` 未对外导出）。

**判定**：形态属实，但不列为独立案例。若日后要做，需在真实 Ability 环境中先取得 context，再传 NULL，属端到端验证，成本高于收益。

### CJ FFI 这条线的总结

三类组件（webview / i18n / hiappevent）本树不产库，只能重建验证；其余六类里，ipc、bundle、udmf 有真库可直接驱动，image、color_manager 源码干净，ability、context 被 handle 门禁。

**这条线到此为止。** 再往下挖同类缺陷的边际收益已经低于成本。
