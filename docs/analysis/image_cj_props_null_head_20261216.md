# image_framework CJ 属性 FFI 空 head 解引用（2026-12-16）

## 缺陷

`foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp`：

- L695-717 `FfiImageImageSourceImplGetImageProperties`：L704-706 `keyStrArray.push_back(key.head[i])`
  以 `key.size` 为边界遍历 `CArrString`，未检查 `key.head`；
- L719-755 `FfiImageImageSourceImplGetImagePropertiesV2`：L730-732 `emplace_back(key.head[i])` 同形；
- L757-775 `FfiImageImageSourceImplModifyImageProperties`：L766-772 对 `key` 与 `value` 两段循环同形。

## 真库复现

- 真库：`out/x86_64_virt/multimedia/image_framework/libcj_image_ffi.z.so`（树内 x86_64_virt 产出）。
- 步骤：`FfiOHOSCreateImageSourceByPath(tiny.png)` → id=1、errCode=0；再传
  `CArrString{head=nullptr, size=1}` 调 `FfiImageImageSourceImplGetImageProperties`。
- 结果：trigger SIGSEGV（`run_exit=139`），gdb/llvm-addr2line 符号化到
  `FfiImageImageSourceImplGetImageProperties.cfi` `image_ffi.cpp:705`（libcj_image_ffi file offset `0x226c1`）；
  control（合法 key 数组 `{"Orientation"}`）返回 0，exit=0。
- 证据：`tools/harness/repro/image_cj_props_null_head/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1：无 `frameworks/kits/cj/src/image_ffi.cpp`（raw 404）→ not_affected。
- v5.0：文件在位但无属性数组 FFI（无 GetImageProperties/Modify）→ not_affected。
- v5.1：L628/L638 在位；v6.0：L615/L625 在位；v7.0：L673/L683、L697/L709、L734/L744/L748 在位 → affected。
- master 08b939bc（2026-12-15，2026-12-16 复核 raw）：L695/L704-706 仍无判空 → affected，未见上游修复。

## 修复

在三个入口循环前判空（见 `cases/image_cj_props_null_head/patch.diff`）：
`if (key.size > 0 && key.head == nullptr) return ERR_IMAGE_INIT_ABNORMAL;`（V2 置 errorInfo；Modify 同时检查 value）。
