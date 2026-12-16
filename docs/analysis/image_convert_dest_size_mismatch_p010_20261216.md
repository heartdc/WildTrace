# ImageFormatConvert 目标尺寸与转换尺寸不一致堆越界（2026-12-16）

## 缺陷

`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp`：

- `ConvertImageFormat(const ConvertDataInfo&, DestConvertInfo&)`（L354-368）只校验源 `ConvertDataInfo` 与目标格式，
  不校验 `destInfo.width/height` 与 `src.yuvDataInfo`（或 `src.imageSize`）的关系；
- `YUVConvert`（L279-317）按 `destInfo.width/height` 调 `CreateMemory` 分配目标缓冲（1x1 NV12 约 2–4 字节）；
- 随后 `NV12P010ToNV12` → `YuvP010ToYuv`（`image_format_convert_utils.cpp:738`）以
  `DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight}`（源 64x64）计算目的 slice/stride，
  swscale 将完整 64×64 P010 转 NV12（6144 字节）写入 1×1 分配 → 堆越界写。
  `YuvP010ToRGB10`、`RGBToYuvP010` 等以源尺寸构造 destParam 的转换路径同样存在该不一致。

## 真库复现

- 真库：`out/x86_64_virt/multimedia/image_framework/libimage_native.z.so`，导出
  `ImageFormatConvert::ConvertImageFormat(ConvertDataInfo const&, DestConvertInfo&)`。
- 步骤：源 `ConvertDataInfo{buffer=12288B, imageSize=64x64, pixelFormat=YCBCR_P010,
  yuvDataInfo{yWidth=64,yHeight=64,uvWidth=32,uvHeight=32,yStride=64,uvStride=64,uvOffset=4096}}`；
  目标 `DestConvertInfo{width=1,height=1,format=NV12,allocType=0}`。
- 结果：trigger SIGSEGV（run_exit=139）；gdb pc 落 `libc.so` `get_meta/__libc_free`，栈帧 #2
  `libohosffmpeg.z.so` offset `0x669e7f` = `ff_free_filters` `libswscale/slice.c:393`，调用方
  `sws_freeContext` `utils.c:2533`（堆元数据被 6144 字节越界写冲毁后在释放上下文时崩溃）。
  control：目标 64x64 返回 0、`bufferSize=6144`，exit=0。
- 证据：`tools/harness/repro/image_convert_dest_size_mismatch_p010/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1：`image_format_convert.cpp` raw 404 → not_affected。
- v5.0 / v5.1：`ConvertImageFormat(ConvertDataInfo,...)` 走 `RGBConvert`/`cvtFuncMap`（无 `YUVConvert`；映射表无
  `YCBCR_P010→NV12`）→ P010 源直接返回 invalid parameter，not_affected。
- v6.0 bb307c2d（conv 44620B，L346 YUVConvert、L152 P010→NV12 映射）、v7.0 a495bcfa（conv 48263B，L364/L155）、
  master 08b939bc（convert L354-367 / YUVConvert L279-317，utils YuvP010ToYuv L788 仍用 yWidth/yHeight）→ affected，
  未见上游修复。

## 修复

在 `ConvertImageFormat(ConvertDataInfo, DestConvertInfo)` 入口按源尺寸校验/补齐 `destInfo.width/height`
（不匹配即返回 invalid parameter），或统一让 P010 转换函数改用 `destInfo.width/height` 构造目的参数
（见 `cases/image_convert_dest_size_mismatch_p010/patch.diff`）。
