# image_framework RGB→YUV 转换源 stride 未校验越界读（2026-12-16）

## 缺陷

`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp`：

- `ConvertImageFormat(const ConvertDataInfo&, DestConvertInfo&)` 调用 `CheckConvertDataInfo`
  （L415-439）仅校验 `buffer != nullptr`、源格式、宽高和
  `GetBufferSizeByFormat(pixelFormat, imageSize) <= bufferSize`，**完全不校验
  `ConvertDataInfo::stride`**；
- v7.0/master 的 `RGBConvert`（L333-348）在 `srcDataInfo.stride != 0` 时直接
  `srcStride = srcDataInfo.stride`，并构造 `RGBDataInfo{width, height, srcStride}`；
- `RGBToYuv` → `AlignSrcBuffer(rgbInfo, ...)`：
  `rgbStride = rgbInfo.stride / GetPixelBytes(srcFormat)`，宽高皆为偶数时
  `AlignBufferCore` 直接 `return true`（不复制、不校验缓冲区大小）；
- `RGBToYuvParam` 把 `rgbInfo.stride` 原样写入 `srcParam.stride[0]`，`SoftDecode`
  再写入 `AVFrame::linesize[0]` 交给 swscale。传入超大 `stride`（如 0x10000000）时，
  swscale 在 `libswscale/input.c:278` 的 `rgb16_32ToY_c_template` 读取第 1 行源像素即落到
  未映射地址，SIGSEGV。
- v5.0/v5.1/v6.0 的 `RGBConvert` 始终调用 `CalcRGBStride(pixelFormat,width,srcStride)`
  计算行跨距，忽略 `srcDataInfo.stride`，不受该问题影响；该 `stride` 覆盖逻辑自 v7.0 引入。

## 真库复现

- 真库：`out/x86_64_virt/multimedia/image_framework/libimage_native.z.so`（swscale 位于
  `thirdparty/ffmpeg/libohosffmpeg.z.so`）。
- 步骤：`ConvertDataInfo{buffer=64x64 RGBA_8888 (16384B), bufferSize=16384,
  imageSize=64x64, pixelFormat=RGBA_8888, colorSpace=SRGB, stride=0x10000000}`，
  `DestConvertInfo{width=64,height=64,format=NV12,allocType=0}`，调用
  `ImageFormatConvert::ConvertImageFormat`。
- 结果：trigger SIGSEGV（run_exit=139）；gdb pc `0x7ffff4a84d95` 映射
  `libohosffmpeg.z.so` file offset `0x644d95`，`llvm-addr2line` 符号化为
  `rgb16_32ToY_c_template` `libswscale/input.c:278`（`rgb32ToY_c` 读源像素）。
  control：`stride=0` 时返回 0、`dest.bufferSize=6144`，exit=0。
- 证据：`tools/harness/repro/image_stride_oob_read/evidence/{trigger,control,gdb_trigger}.log`、
  `symbolize.txt`。

## 版本与上游

- v4.1（dffe7298）：converter 源文件 raw 404 → not_affected。
- v5.0（b7622e00，39507B）：RGBConvert L278 仅用 `CalcRGBStride(...)`，忽略 srcDataInfo.stride → not_affected。
- v5.1（3d19879d，42146B）：L293 同形 → not_affected。
- v6.0（bb307c2d，44620B）：L327 同形 → not_affected。
- v7.0（a495bcfa，48263B）：RGBConvert L336-338 使用 srcDataInfo.stride，CheckConvertDataInfo
  L415-439 无 stride 校验 → 漏洞形态在位 affected。
- master（08b939bc，47733B）：同形（L336-338、L415-439；utils RGBToYuv/AlignBufferCore 同上）→
  master 仍受影响，未见上游修复。

## 修复

在 `RGBConvert` 中对非零 `srcDataInfo.stride` 校验：不小于 `CalcRGBStride` 得到的行字节数，
且 `(height-1)*stride + rowBytes <= bufferSize`，否则返回 `ERR_IMAGE_INVALID_PARAMETER`
（见 `cases/image_stride_oob_read/patch.diff`）。
