# 新候选：image_framework P010 中间缓冲预算回绕（CWE-190 → CWE-787）

日期：2026-12-16　状态：`reproduced_equivalent`（等价 ASan harness）　严重度：Medium 5.3

来源：快照缺口复核——本地检出快照（2026-12-10 01:22）缺上游 2026-12-10 18:38/19:11 合入的
image_framework 安全加固提交 `abcf51c4` / `dbbfec05`（`fix(image)` / `fix(converter): prevent
P010 budget byte-count wraparound`）。逐条核对本地修复前代码仍含缺陷后，提取三个函数做等价 harness 复现。

## 一、缺陷

`foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp`

```cpp
    if (srcParam.format == PixelFormat::YCRCB_P010) {                    // L769
        size_t midBufferSize = (static_cast<size_t>(yDInfo.uvOffset) +  // L770
            static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES;  // L771
        if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {        // L772
            ...
        }
        midBuffer = new(std::nothrow) uint8_t[midBufferSize]();           // L777
        ...
        NV12P010ToNV21P010SoftDecode(srcParam.slice[0], yDInfo, midBuffer); // L782
```

`uvStride / uvHeight / uvOffset` 是 `YUVDataInfo` 的 uint32 字段。取上游回归用例的几何：

| 字段 | 值 |
|---|---|
| uvStride | `0x80000001`（`UINT32_MAX / 2 + 2`） |
| uvHeight | `0xFFFFFFFE`（`UINT32_MAX - 1`） |
| uvOffset | `3` |

`3 + (2^31+1)(2^32-2) = 2^63 + 1`，乘 `TWO_SLICES=2` 得 `2^64 + 2`，按 size_t 无符号回绕为 **2**；
`midBufferSize = 2` 通过检查，`new uint8_t[2]()` 后 `NV12P010ToNV21P010SoftDecode` 的 L166-168
`for (i = 0; i < uvOffset(3); ++i) dst[i] = src[i]`（`uint16_t`）在 `i=1` 即写出 2 字节堆块（WRITE of size 2），
L169-172 第二循环（`dst_vu = dst + uvOffset`）继续外写。`YuvP010ToRGB10`（L301-340，L318-319/L330）同形。

## 二、等价 harness

`tools/harness/repro/image_p010/`：`extracted.inc` 逐字包含 L159-174、L724-751、L753-803；`shim.h`
提供 `YUVDataInfo`/`DestConvertInfo` 等类型与常量，`SoftDecode`（ffmpeg/libyuv 后端）为桩。

```
trigger: midBufferSize=2 -> ASan heap-buffer-overflow WRITE of size 2 at 0x502000000012
         (0 bytes after 2-byte region), #0 NV12P010ToNV21P010SoftDecode extracted.inc:17 (= 源 L167)
         #1 YuvP010ToYuv extracted.inc:84 (= 源 L782), trigger_exit=1
control: uvStride=2 uvHeight=1 uvOffset=4 -> midBufferSize=12 -> YuvP010ToYuv returned true, control_exit=0
```

证据：`tools/harness/repro/image_p010/evidence/{trigger,control}.log`。

## 三、版本与修复

- 本地检出（2026-12-10 01:22）：修复前代码 → 受影响（等价复现）。
- v4.1：`converter/src` 无 `image_format_convert_utils.cpp` → not_affected。
- v5.0 / v5.1：`(uvOffset + uvWidth*uvWidth*TWO_SLICES)*TWO_SLICES`（uint32 乘法，uvWidth=32768、uvOffset=4 → 8 字节）→ affected。
- v6.0：`(uvOffset + uvWidth*uvHeight*TWO_SLICES)*TWO_SLICES`（uvWidth=uvHeight=32768、uvOffset=4 → 8 字节）→ affected。
- v7.0：`(uvOffset + uvStride*uvHeight)*TWO_SLICES`（同一组 0x80000001/0xFFFFFFFE/3 → 2 字节）→ affected。
- gitcode master（08b939bc，2026-12-15）：已含 `CheckP010IntermediateBudget`（uint64 `outerSamples` 比较预算，L311-325、
  L343/L795/L907 调用）与 `uvSamples >= uvOffset/2` 守卫（L164-170）→ fixed。

## 四、诚实边界

- 已证：修复前三个函数逐字 + ASan 的堆越界写；上游修复与本地缺失关系有提交/文件逐字依据。
- 未证：端到端攻击入口。触发需要调用方/元数据给出极端 `YUVDataInfo` 平面几何（非典型解码宽高组合），
  跨进程 PixelMap 或文件解析到该几何的链路未闭合，故按 Medium 5.3、AC:H 计，不主张任意攻击者可直接触发。
- 性质说明：这是「本地快照缺失的更上游安全加固」，非独立 CVE；案例价值在快照缺口确认 + ASan 证据。

## 五、真库升级（2026-12-16 复核）

- 真库：`out/x86_64_virt/multimedia/image_framework/libimage_native.z.so`（树内构建，导出符号
  `OHOS::Media::ImageFormatConvertUtils::NV21P010ToNV12@@1.0`）。
- 驱动：`tools/harness/repro/image_p010_real/`（`client.cpp` dlopen 真库，`run.sh` / `run_gdb.sh`，musl 加载器）；
  `cases/image_framework_p010_budget_wrap/poc_real.c` 为同源驱动。
- 结果：
  - trigger：`uvStride=0x80000001 uvHeight=0xFFFFFFFE uvOffset=3` → budget=2 → `NV21P010ToNV12` 内 SIGSEGV
    （`run_exit=139`）；gdb `#0 __libc_free+150`，栈返回地址落 `libimage_native.z.so` file offset `0xbcb59`，
    `llvm-addr2line` 符号化为 `OHOS::Media::YuvP010ToYuv`。
  - control：`uvStride=2 uvHeight=1 uvOffset=4` → budget=12 → 返回 true，exit=0。
- 解释：真库同样把中间缓冲按回绕后的 2 字节分配，`NV12P010ToNV21P010SoftDecode` 写 6 字节破坏堆后，
  `delete[] midBuffer` 进入 musl `__libc_free` 崩溃；等价 ASan harness 已逐字确认 `WRITE of size 2`。
- 证据文件：`tools/harness/repro/image_p010_real/evidence/{trigger,control,gdb_trigger}.log`、
  `symbolize.txt`。
- 层级由 `reproduced_equivalent` 升为 `reproduced_real_library`。
