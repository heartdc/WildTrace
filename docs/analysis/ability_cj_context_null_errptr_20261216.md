# ability_runtime CJ ApplicationContext FFI 空 errCode 指针解引用（2026-12-16）

## 缺陷

`foundation/ability/ability_runtime/frameworks/cj/ffi/cj_application_context_ffi.cpp`：

- 14 个导出的 `FfiCJApplicationContext*` 入口（5.1/6.0 为 13 个）接受 `int32_t *errCode` 输出参数；
- 入口通过 `FFI::FFIData::GetData<CJApplicationContext>(id)` 解析句柄，当 `context == nullptr`
  （未知/已失效 id）时直接执行 `*errCode = ERR_ABILITY_RUNTIME_EXTERNAL_INVALID_PARAMETER;`（401），
  全程未检查 `errCode == nullptr`；
- 代表性入口 `FfiCJApplicationContextSetColorMode`（L162-171）在 L167 写 `*errCode`；
  其余同形入口：`OnOnEnvironment`（L69）、`OnOnEnvironmentV2`（L81）、`OnOnAbilityLifecycle`（L92）、
  `OnOnApplicationStateChange`（L109）、`OnOff`（L120/L134）、`SetFont`（L143）、`SetLanguage`（L155）、
  `GetRunningProcessInformation`（L205/L210/L216）、`KillAllProcesses`（L237）、
  `GetCurrentAppCloneIndex`（L248）、`RestartApp`（L259/L265）、`ClearUpApplicationData`（L276）、
  `SetSupportedProcessCache`（L287）。

## 真库复现

- 真库：`out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so`。
- 步骤：调用 `FfiCJApplicationContextSetColorMode(-1, 0, nullptr)`（未知 id 加空 errCode）。
- 结果：trigger SIGSEGV（run_exit=139）；gdb pc `0x7fffec8664c1` 映射 file offset `0x264c1`，
  `llvm-addr2line` 符号化为 `FfiCJApplicationContextSetColorMode.cfi` `cj_application_context_ffi.cpp:167`；
  反汇编 `264c1: movl $401,(%r14)` 对应写 `*errCode = 401`。
  control：id=-1、`errCode=&err` 时两入口均正常返回且 `err=401`，exit=0。
- 证据：`tools/harness/repro/ability_cj_context_null_errptr/evidence/{trigger,control,gdb_trigger}.log`、
  `symbolize.txt`。

## 版本与上游

- v4.1（84b5ccf4）、v5.0（537c7c59）：`frameworks/cj/ffi/cj_application_context_ffi.cpp` raw 404 → not_affected。
- v5.1（ece6c4ad，12925B）：13 个函数、15 处 `*errCode` 写，SetColorMode L145-154（L150）→ 漏洞形态在位 affected。
- v6.0（67996fa5，13287B）：同形，L150 → 漏洞形态在位 affected。
- v7.0（af53a61a，13958B）：14 个函数、16 处写，SetColorMode L162-171（L167）→ 漏洞形态在位 affected。
- master（4ae23f04，13958B）：同形，L167 仍无 errCode 判空 → master 仍受影响，未见上游修复。

## 修复

在 14 个带 `int32_t *errCode` 的 `FfiCJApplicationContext*` 入口首行增加
`if (errCode == nullptr) { TAG_LOGE(...); return <默认值>; }`，再进入 FFIData 查找与错误分支
（见 `cases/ability_cj_context_null_errptr/patch.diff`）。
