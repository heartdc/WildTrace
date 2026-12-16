/* Minimal stand-ins for the image_framework P010 budget-wrap harness.
 *
 * What is OpenHarmony code (verbatim):
 *   - extracted.inc : NV12P010ToNV21P010SoftDecode(const uint8_t*, const YUVDataInfo&, uint8_t*)
 *                     (L159-174), YuvP010ToYuvParam (L724-751), YuvP010ToYuv (L753-803)
 *                     copied as-is from
 *                     foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/
 *                     image_format_convert_utils.cpp (本地检出 2026-12-10 01:22 快照)
 *
 * Everything else below is a stand-in for the image_format_convert_utils.h / image_type.h /
 * image_log.h type-and-macro layer: the structs copy the field names/types used by the three
 * functions, and SoftDecode (the ffmpeg/libyuv-backed conversion backend) is stubbed because
 * the trigger aborts inside the swap helper before it is reached.
 */
#ifndef WT_IMAGE_P010_SHIM_H
#define WT_IMAGE_P010_SHIM_H

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <new>

namespace OHOS {
namespace Media {

enum class PixelFormat : int {
    UNKNOWN = 0,
    RGB_565,
    RGBA_8888,
    BGRA_8888,
    RGB_888,
    NV12,
    NV21,
    RGBA_F16,
    YCBCR_P010,
    YCRCB_P010,
    RGBA_1010102,
};

enum class AllocatorType : int {
    SHARE_MEM_ALLOC = 0,
    DMA_ALLOC,
    HEAP_ALLOC,
};

struct Size {
    int32_t width = 0;
    int32_t height = 0;
};

struct YUVDataInfo {
    Size imageSize = {0, 0};
    uint32_t yWidth = 0;
    uint32_t yHeight = 0;
    uint32_t uvWidth = 0;
    uint32_t uvHeight = 0;
    uint32_t yStride = 0;
    uint32_t uStride = 0;
    uint32_t vStride = 0;
    uint32_t uvStride = 0;
    uint32_t yOffset = 0;
    uint32_t uOffset = 0;
    uint32_t vOffset = 0;
    uint32_t uvOffset = 0;
};

struct SrcConvertParam {
    uint32_t width = 0;
    uint32_t height = 0;
    AllocatorType allocType = AllocatorType::SHARE_MEM_ALLOC;
    PixelFormat format = PixelFormat::UNKNOWN;
    const uint8_t *buffer = nullptr;
    uint32_t bufferSize = 0;
    int stride[4] = {0, 0, 0, 0};
    const uint8_t *slice[4] = {nullptr, nullptr, nullptr, nullptr};
};

struct DestConvertParam {
    uint32_t width = 0;
    uint32_t height = 0;
    AllocatorType allocType = AllocatorType::SHARE_MEM_ALLOC;
    PixelFormat format = PixelFormat::UNKNOWN;
    uint8_t *buffer = nullptr;
    uint32_t bufferSize = 0;
    int stride[4] = {0, 0, 0, 0};
    uint8_t *slice[4] = {nullptr, nullptr, nullptr, nullptr};
};

struct DestConvertInfo {
    uint32_t width = 0;
    uint32_t height = 0;
    PixelFormat format = PixelFormat::UNKNOWN;
    AllocatorType allocType = AllocatorType::SHARE_MEM_ALLOC;
    uint8_t *buffer = nullptr;
    uint32_t bufferSize = 0;
    uint32_t yStride = 0;
    uint32_t uvStride = 0;
    uint32_t yOffset = 0;
    uint32_t uvOffset = 0;
    void *context = nullptr;
};

constexpr uint32_t EVEN_ODD_DIVISOR = 2;
constexpr uint32_t TWO_SLICES = 2;
constexpr int32_t PIXEL_MAP_MAX_RAM_SIZE = 600 * 1024 * 1024;

}  // namespace Media
}  // namespace OHOS

/* image_log.h's IMAGE_LOGE stand-in; every call in the extracted code passes a literal. */
#define IMAGE_LOGE(...) do { fprintf(stderr, "[IMAGE_LOGE] "); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } while (0)

#endif
