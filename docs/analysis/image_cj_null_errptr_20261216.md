# image_framework CJ FFI 空 errCode 输出指针解引用（2026-12-16）

## 缺陷

`foundation/multimedia/image_framework/frameworks/kits/cj/src/image_ffi.cpp`：

- 20 个导出的 ImageSource / ImageCreator / Picture / Metadata CJ FFI 入口接收
  `uint32_t *errCode`（部分命名 `errorCode`）输出指针；
- 入口未判 `errCode == nullptr`，直接把 `*errCode` 作为 `uint32_t&` 传给
  `ImageSourceImpl::CreateImageSource(path, *errCode)` 等 C++ 实现，或直接解引用判断
  `if (*errCode != SUCCESS_CODE)`；
- 代表性入口 `FfiOHOSCreateImageSourceByPath`（L46-70）把 `*errCode` 传入
  `ImageSourceImpl::CreateImageSource` → `ImageSource::CreateImageSource` →
  `ImageSource::DoImageSourceCreate(..., uint32_t &errorCode, ...)`，
  `DoImageSourceCreate` 在 L380 立即执行 `errorCode = ERR_IMAGE_SOURCE_DATA;`
  （62980110 / 0x03C1000E）→ 写空地址 SIGSEGV。
- 其余带 errCode 的导出入口：`FfiOHOSCreateImageSourceByPathWithOption`、
  `ByFd`、`ByFdWithOption`、`ByBuffer`、`ByBufferWithOption`、`ByRawFile`、
  `FfiOHOSCreateIncrementalSource`、`GetImageInfo`、`GetImageInfoV2`、
  `GetSupportedFormats`、`GetImageProperty`、`CreatePixelMapList`、`CreatePixelMapListV2`、
  `GetDelayTime`、`FfiImageImageSourceImplGetDisposalTypeList`、`FFiOHOSImageCreatorDequeueImage`、
  `FfiImagePictureImplCreatePicture`、`FfiImagePictureImplGetMetadata`、
  `FfiImageMetadataImplGetAllProperties`（共 20 个，51 处 `*errCode` 与 23 处 `*errorCode`）。

## 真库复现

- 真库：`out/x86_64_virt/multimedia/image_framework/libcj_image_ffi.z.so`（经同目录
  `libimage_native.z.so` 进入 `ImageSource::DoImageSourceCreate`）。
- 步骤：调用 `FfiOHOSCreateImageSourceByPath("/nonexistent-img", nullptr)`。
- 结果：trigger SIGSEGV（run_exit=139）；gdb pc `0x7fffefb1610c` 映射
  `libimage_native.z.so` file offset `0xd610c`，`llvm-addr2line` 符号化为
  `ImageSource::DoImageSourceCreate` `image_source.cpp:380`；反汇编
  `d610c: movl $62980110,(%r15)`（0x03C1000E = ERR_IMAGE_SOURCE_DATA）。
  control：无效路径 + 有效 `&err` 返回 `id=-1, err=62980110`；
  `FfiOHOSCreateImageSourceByFd(-1, &err)` 同值，exit=0。
- 证据：`tools/harness/repro/image_cj_null_errptr/evidence/{trigger,control,gdb_trigger}.log`、
  `symbolize.txt`。

## 版本与上游

- v4.1（dffe7298）：`frameworks/kits/cj/src/image_ffi.cpp` raw 404（CJ 层未引入）→ not_affected。
- v5.0（b7622e00，53734B）：L55-64 SetImageSourceByPath 把 errCode 传入并 L60
  `if (*errCode != SUCCESS_CODE)` 解引用无判空 → 漏洞形态在位 affected。
- v5.1（3d19879d，69581B）：L58-66 同形，L63 解引用 → 漏洞形态在位 affected。
- v6.0（bb307c2d，58422B）：L45-53 同形，L50 解引用 → 漏洞形态在位 affected。
- v7.0（a495bcfa，62778B）：L46-54 `ImageSourceImpl::CreateImageSource(path, *errCode)`
  L50 引用解引用无判空 → 漏洞形态在位 affected。
- master（08b939bc，64249B）：与本地源码一致，L50 仍解引用 → master 仍受影响，未见上游修复。

## 修复

在 20 个带 `uint32_t* errCode/errorCode` 的导出入口首行增加判空并返回默认值
（int64_t 返回 `INIT_FAILED`，uint32_t 返回 `ERR_IMAGE_INIT_ABNORMAL`，
`char*` 返回 `nullptr`，聚合结构返回 `{}`；见 `cases/image_cj_null_errptr/patch.diff`）。
