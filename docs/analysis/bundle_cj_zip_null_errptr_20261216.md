# bundle_framework CJ zip/gzip/checksum FFI 空 errCode 指针解引用（2026-12-16）

## 缺陷

`foundation/bundlemanager/bundle_framework/interfaces/kits/cj/src/zip_ffi.cpp`、`gzip_ffi.cpp`、`checksum_ffi.cpp`：

- 22 个导出入口以 `int32_t* errCode` 作为输出错误码指针，却把 `*errCode = 0;` 放在函数体最前面、早于任何参数校验：
  - `zip_ffi.cpp` 13 处：`FfiBundleManagerZipCompress`（L410）、`ZipCompress2`、`ZipCompressBound`、`ZipDeflate`、`ZipDeflateEnd`、
    `ZipDeflateInit2`、`ZipGetZStream`、`ZipInflate`、`ZipInflateEnd`、`ZipInflateInit`、`ZipInflateInit2`、`ZipUnCompress`、
    `GetOriginalSize`（L581）；
  - `gzip_ffi.cpp` 8 处：`FfiBundleManagerGZipDopen`（L145）… `GZipGets`（L231）；
  - `checksum_ffi.cpp` 1 处：`FfiBundleManagerChecksumCrc32`（L49）。
- 传入 `errCode == nullptr` 时首条语句写地址 0 → SIGSEGV；`ffiInst`/`param` 判空均在写之后，无法拦截。

## 真库复现

- 真库：`out/x86_64_virt/bundlemanager/bundle_framework/libcj_bundle_manager_ffi.z.so`。
- 步骤：`inst = FfiBundleManagerZipInstCreate()`；调用
  `FfiBundleManagerZipCompress(inst, &ZipCompressParam{destBuf=128B, destBufLen=128, srcBuf="hello-real-lib", srcBufLen=14, level=6}, nullptr)`。
- 结果：trigger SIGSEGV（run_exit=139）；gdb PC 映射 file offset `0x4e784` →
  `FfiBundleManagerZipCompress.cfi` `zip_ffi.cpp:410`。control：errCode 指向有效 int32 →
  err=0、outStatus=0、outDestLen=22，exit=0。
- 证据：`tools/harness/repro/bundle_cj_zip_null_errptr/evidence/{trigger,control,gdb_trigger}.log`、`symbolize.txt`。

## 版本与上游

- v4.1：`interfaces/kits` 仅 js/native（cj 目录不存在，zip_ffi.cpp raw 404）→ not_affected。
- v5.0：zip/gzip/checksum 三个文件 raw 404 → not_affected。
- v5.1：zip_ffi.cpp 3578B 为旧 API `FfiBundleManagerCompressFile(CArrUI8,...)`，无 errCode 参数；gzip/checksum 404 → not_affected。
- v6.0 927d4969：zip 18832B（13 处，L386/L388）、gzip 7659B（8 处）、checksum 1901B（1 处）→ affected。
- v7.0 5e3923a4：zip 18997B（L390/L392，13 处）+ gzip/checksum 同形 → affected。
- master 907747dd（gitcode）：zip 19955B（L412/L414，13 处）+ gzip 7999B（8 处）+ checksum（1 处）→ affected，未见上游修复。

## 修复

各入口首行判 `errCode == nullptr` 后立即返回（void 返回、int32/int64/uint64 返回 0、char* 返回 nullptr），再执行 `*errCode = 0;`
（见 `cases/bundle_cj_zip_null_errptr/patch.diff`，覆盖 22 处）。
