# ability_runtime CJ Want Getter 空句柄解引用（2026-12-16）

## 缺陷

`foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp`：

- `FFICJWantGetWantInfo(WantHandle want)`（L187-212）：malloc(buffer) 后直接
  `auto actualWant = reinterpret_cast<Want*>(want);`（L195）→ `auto element = actualWant->GetElement();`（L196），
  未检查 `want == nullptr`；
- `FFICJWantGetWantInfoV2(WantHandle want)`（L251-277）：L260 同一 `actualWant->GetElement()` 无判空；
- 同文件 `FFICJWantDelete`（L178）、`FFICJWantAddEntity`（L234）、`FFICJWantParseUri`（L244）均先判空，
  说明空句柄属于 FFI 层预期输入，两 Getter 属漏检。

## 真库复现

- 真库：`out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so`。
- 步骤：直接调用 `FFICJWantGetWantInfo(nullptr)`。
- 结果：trigger SIGSEGV（run_exit=139）；gdb PC 映射 file offset `0x2829c` →
  `FFICJWantGetWantInfo.cfi` `cj_want_ffi.cpp:196`。control：
  `FFICJElementNameCreateWithContent("","com.example.test","MainAbility","")` +
  `FFICJWantCreateWithWantInfo`（uri="ohos://demo", action="act.demo"，parameters="{}"）创建有效 Want；
  `GetWantInfo` 返回 `uri=ohos://demo action=act.demo`，`GetWantInfoV2` 同，exit=0。
- 证据：`tools/harness/repro/ability_cj_getwantinfo_null_handle/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1：`cj_want_ffi.cpp` 不存在（raw 404）→ not_affected。
- v5.0 537c7c59（4095B）、v5.1 ece6c4ad（4107B）、v6.0 67996fa5（4107B）：仅有 V1，
  L61/L70 `actualWant->GetElement()` 无判空 → affected。
- v7.0 af53a61a、master 9e413b4d（各 10193B）：V1 L187/L196 与 V2 L251/L260 均无判空 → affected，未见上游修复。

## 修复

两入口首行 `if (want == nullptr) { TAG_LOGE(...); return nullptr; }`（见
`cases/ability_cj_getwantinfo_null_handle/patch.diff`）。
