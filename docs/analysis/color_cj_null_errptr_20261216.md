# color_manager CJ FFI 空 errCode 指针解引用（2026-12-16）

## 缺陷

`foundation/graphic/graphic_2d/interfaces/kits/cj/color_manager/color_mgr_ffi.cpp`：

- L45-58 `CJ_ColorMgrCreate(primaries, gamma, errCode)` 将 `errCode` 传给
  `CjColorManager::create(..., *errCode)`（v7/master L50-53）并在返回后解引用 `*errCode`（v5.0-v6.0 L52）；
  全程未检查 `errCode == nullptr`；
- L64-111 `CJ_ColorMgrGetColorSpaceName / GetWhitePoint / GetGamma` 在 `native == nullptr` 错误分支直接写
  `*errCode = ...`（v7/master L69/L81/L106），同样无判空。

## 真库复现

- 真库：`out/x86_64_virt/graphic/graphic_2d/libcj_color_manager_ffi.z.so`。
- 步骤：调用 `CJ_ColorMgrCreate(primaries={0.64,0.33,0.30,0.60,0.15,0.06,0.3127,0.3290}, 2.2f, nullptr)`。
- 结果：trigger SIGSEGV（run_exit=139）；gdb PC 映射 file offset `0x5085` →
  `CjColorManager::create(..., int&)` `cj_color_manager.cpp:49`（调用帧 `CJ_ColorMgrCreate.cfi`
  `color_mgr_ffi.cpp:53`）。control：errCode 指向有效 int32 → 返回 id=1、err=0，exit=0。
  （额外实测 `CJ_ColorMgrGetGamma(0, nullptr)` 亦在 `color_mgr_ffi.cpp:106` SIGSEGV。）
- 证据：`tools/harness/repro/color_cj_null_errptr/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1：`interfaces/kits/cj/color_manager/color_mgr_ffi.cpp` 不存在（raw 404）→ not_affected。
- v5.0 / v5.1 / v6.0：同文件 3325B（md5 一致），`CJ_ColorMgrCreate` 调 create 后 `if (*errCode != OK...)` 无判空 → affected。
- v7.0 4694cb8d：3908B，L50-53 `create(..., *errCode)` 直接解引用 + getter 错误路径 → affected。
- master edaa315d：3908B，同形且无 errCode 判空 → affected，未见上游修复。

## 修复

各入口在首行检查 `errCode == nullptr`（GetWhitePoint 返回 nullptr，其余返回 0）；CJ_ColorMgrCreateByColorSpace
对 id 同理判空（见 `cases/color_cj_null_errptr/patch.diff`）。
