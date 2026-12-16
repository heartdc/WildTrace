# ability_runtime CJ Want FFI 空 elementName 解引用（2026-12-16）

## 缺陷

`foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp`：

- L132-149 `FFICJWantCreateWithWantInfo`：L140 `reinterpret_cast<ElementName*>(params.elementName)`，
  L141 `want->SetElement(*element)`，未检查空句柄；
- L151-174 `FFICJWantCreateWithWantInfoV2`：L159-160 同形。

## 真库复现

- 真库：`out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so`（树内 x86_64_virt 产出）。
- 步骤：零初始化 `CJWantParams`（`elementName=nullptr`，uri/action/wantType 为空串、parameters="{}"）调用
  `FFICJWantCreateWithWantInfo`；对照用 `FFICJElementNameCreateWithContent("","com.example.test","MainAbility","")`
  创建有效句柄。
- 结果：trigger SIGSEGV（`run_exit=139`）；gdb `#0 libc++ basic_string::__grow_by_and_replace`，栈返回地址
  0x7ffff0067ac9 → `libcj_ability_ffi.z.so` file offset `0x27ac9` → `FFICJWantCreateWithWantInfo.cfi`
  `cj_want_ffi.cpp:142`（libwant 0x86c9d = `ElementName::GetBundleNameRef`, element_name.h:40）；
  control 返回有效 WantHandle，exit=0。
- 证据：`tools/harness/repro/ability_cj_want_null_element/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1：无 `frameworks/cj/ffi/cj_want_ffi.cpp`（raw 404）→ not_affected。
- v5.0：4095B，L31/L39-40 无判空；v5.1：4107B，同形；v6.0：4107B，同形 → affected。
- v7.0 af53a61a：10193B，L132/L140-141（V1）与 L151/L159-160（V2）无判空 → affected。
- master 9e413b4d（2026-12-16 复核 raw）：V1/V2 均无判空 → affected，未见上游修复。

## 修复

在 V1/V2 分配 Want 前判空（见 `cases/ability_cj_want_null_element/patch.diff`）：
`if (params.elementName == nullptr) { TAG_LOGE(...); return nullptr; }`。
