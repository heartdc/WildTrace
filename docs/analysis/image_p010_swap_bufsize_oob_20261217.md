# ImageFormatConvertUtils P010 swap 目标缓冲尺寸不一致越界读（2026-12-17）

## 缺陷

`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp`
（本地快照 L372-393 `SwapNV21P010(DestConvertInfo &destInfo)`）：

- L374-375 用调用方 `DestConvertInfo` 的 `yStride/uvStride/height` 计算中间缓冲：
  `midBufferSize = (destInfo.yStride * destInfo.height + destInfo.uvStride * ((height + 1) / 2)) * 2;`
  仅检查 `==0` 或 `> PIXEL_MAP_MAX_RAM_SIZE`，**未校验 `destInfo.bufferSize`（及 `buffer`）**；
- L387 `memcpy_s(midBuffer, midBufferSize, destInfo.buffer, midBufferSize)` 直接从调用方目标缓冲复制
  `midBufferSize` 字节。`RGBA1010102ToNV21P010` / `RGBA1010102ToNV12P010` 的导出入口
  `ImageFormatConvertUtils::RGBA1010102ToNV21P010` 经 `RGBToYuvP010` → `RGBA1010102ToP010SoftDecode`
  （按 `RGBDataInfo` 的 8×8 几何仅写 192 字节）后，因 `destInfo.format == YCRCB_P010` 进入 `SwapNV21P010`；
  调用方给出 `destInfo.width/height=64×64`、`yStride=uvStride=64` 时 `midBufferSize=12288`，
  远大于 `bufferSize=192` 与实际映射，`memcpy_s` 从 `destInfo.buffer` 读越界。
- v5.0/v5.1/v6.0 的 `SwapNV21P010` 使用
  `(width*height + 2*ceil(width/2)*ceil(height/2))*2` 计算 `midBufferSize`，同样不检查 `destInfo.bufferSize`，
  相同触发参数下 `midBufferSize=12288`（dest 64×64，rgb 8×8）亦越界读。

## 真库复现

- 真库：`out/x86_64_virt/multimedia/image_framework/libimage_native.z.so`。
- 对照：`destInfo 8×8, yStride=uvStride=8, bufferSize=192` → `midBufferSize=192`，返回 `true`，`control_exit=0`。
- 触发：`RGBDataInfo{8,8,stride=32}`，`DestConvertInfo{width=64,height=64,format=YCRCB_P010(12),allocType=0,
  buffer=mmap RW 页, bufferSize=192, yStride=64, uvStride=64}` → `midBufferSize=12288`，
  `memcpy_s` 读至 4096 字节后的 PROT_NONE 页 → SIGSEGV（`trigger_exit=139`）。
  gdb 帧：`memcpy` ← `libsec_shared.z.so memcpy_s (0x4365)` ← `libimage_native.z.so 0xbd049`；
  反汇编 `SwapNV21P010` 0xbd037 `movq 16(%r15),%rdx`（src=destInfo.buffer）、0xbd044 `callq memcpy_s@plt`；
  `llvm-addr2line 0xbd049` → `OHOS::Media::SwapNV21P010` `image_format_convert_utils.cpp:387`。
- 证据：`tools/harness/repro/image_p010_swap_bufsize_oob/evidence/{control,trigger,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1（dffe7298）：converter 源文件 raw 404 → not_affected。
- v5.0（b7622e00，58624B）L363-394（L379 memcpy_s）、v5.1（3d19879d，58454B）L364-395（L380）、
  v6.0（bb307c2d，62501B）L364-395（L380）：`SwapNV21P010` 用 width/height 计算 midBufferSize，无 bufferSize 校验 → affected。
- v7.0（a495bcfa，64053B）L367-396（L369-370 用 yStride/uvStride 计算，L382 memcpy_s）：无校验 → affected。
- master（ec5bd934，69289B）L404-413：`SwapNV21P010` 改为 size_t 乘法并新增
  `if (destInfo.buffer == nullptr || (destInfo.allocType != ALLOCATOR_TYPE_DMA_ALLOC && destInfo.bufferSize < midBufferSize)) return false;`
  → 已修复（fixed）。

## 修复

`SwapNV21P010` 增加 `buffer == nullptr` 与 `destInfo.bufferSize < midBufferSize` 校验并返回 false，同时将
midBufferSize 乘法提升到 size_t（`cases/image_p010_swap_bufsize_oob/patch.diff`，与 master ec5bd934 修复一致）。
