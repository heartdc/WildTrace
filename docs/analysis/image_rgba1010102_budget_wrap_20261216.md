# image_framework RGBA1010102 转换中间缓冲 uint32 溢出（2026-12-16）

## 缺陷

`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp`：

- `YUVToRGBA1010102SoftDecode`（L586-607）L589：
  `size_t midBufferSize = static_cast<size_t>(yDInfo.yWidth * yDInfo.yHeight * BYTES_PER_PIXEL_RGB);`
  括号内为 uint32 乘法：`w=45761, h=62571` 时 `45761*62571*3 = 8,589,934,593 = 2*2^32+1`，回绕为 1；
  `new uint8_t[1]` 通过 `==0/超600MB` 检查后，`SoftDecode`（swscale NV12→RGB888）按 45761×62571 写满整帧，
  在 `yuv2rgb_write_full`（`libswscale/output.c:1948` `dest[0] = R >> 22;`）越界写堆。
- 同文件同形三处：L235 `P010ToRGBA10101012SoftDecode`（`yDInfo.yWidth*yDInfo.yHeight*STRIDES_PER_PLANE`）、
  L479 `RGB10ToYuv`、L517 `RGBA1010102ToP010SoftDecode`（`rgbInfo.width*rgbInfo.height*STRIDES_PER_PLANE`）。

## 真库复现

- 真库：`out/x86_64_virt/multimedia/image_framework/libimage_native.z.so`，导出 `NV12ToRGBA1010102`。
- 步骤：客户端用 `MAP_NORESERVE` 映射约 6 GiB 匿名 NV12 源缓冲（懒零页，保证先发生目的写而非源读越界）；
  `YUVDataInfo{yWidth=45761,yHeight=62571,uvWidth=22881,uvHeight=31286,yStride=45761,uvStride=45762,uvOffset=45761*62571}`，
  `DestConvertInfo{width=45761,height=62571,format=RGBA_1010102,buffer=64B}`，调 `NV12ToRGBA1010102`。
- 结果：trigger SIGSEGV（run_exit=139）；gdb pc `0x7ffff51cfc34` → `libohosffmpeg.z.so` file offset `0x64fc34`
  → `yuv2rgb_write_full` `libswscale/output.c:1948`（调用帧 `yuv2rgb_full_1_c_template` output.c:2184）。
  control：8x8 返回 true，exit=0。
- 证据：`tools/harness/repro/image_rgba1010102_budget_wrap/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1：converter 两个源文件 raw 404 → not_affected。
- v5.0（b7622e00，58624B L548）、v5.1（3d19879d，58454B L549）、v6.0（bb307c2d，62501B L554）、
  v7.0（a495bcfa，64053B L584）：同形 uint32 乘法、无 CheckMulOverflow → affected。
- master 08b939bc（69289B）：L624 `CheckMulOverflow<uint32_t>(yWidth,yHeight,3)` + `static_cast<size_t>(yWidth)*...`，
  全文件 8 处 CheckMulOverflow，已修复 → fixed。

## 修复

四处中间缓冲尺寸改为 64 位/显式溢出检查后再 cast（见 `cases/image_rgba1010102_budget_wrap/patch.diff`）。
