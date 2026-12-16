/* Verbatim excerpt from
 * foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp
 * (本地检出 2026-12-10 01:22 快照；gitcode master 2026-12-16 已在 dbbfec05 中加入
 *  CheckP010IntermediateBudget 并在 NV12P010ToNV21P010SoftDecode 内追加 uvSamples 一致性守卫)
 *
 * Included inside namespace OHOS { namespace Media { ... } } by harness.cpp.
 */

static bool NV12P010ToNV21P010SoftDecode(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, uint8_t *destBuffer)
{
    const uint16_t *src = reinterpret_cast<const uint16_t *>(srcBuffer);
    uint16_t *dst = reinterpret_cast<uint16_t *>(destBuffer);
    const uint16_t *src_uv = src + yDInfo.uvOffset;
    uint16_t *dst_vu = dst + yDInfo.uvOffset;
    uint32_t size_uv = yDInfo.uvOffset / TWO_SLICES;
    for (uint32_t i = 0; i < yDInfo.uvOffset; i++) {
        dst[i] = src[i];
    }
    for (uint32_t i = 0; i < size_uv; i += TWO_SLICES) {
        dst_vu[i] = src_uv[i + 1];
        dst_vu[i + 1] = src_uv[i];
    }
    return true;
}

static bool YuvP010ToYuvParam(const YUVDataInfo &yDInfo, SrcConvertParam &srcParam, DestConvertParam &destParam,
                              DestConvertInfo &destInfo)
{
    srcParam.slice[0] = srcParam.buffer + yDInfo.yOffset;
    srcParam.slice[1] = srcParam.buffer + yDInfo.uvOffset * TWO_SLICES;

    srcParam.stride[0] = static_cast<int>(yDInfo.yStride * TWO_SLICES);
    srcParam.stride[1] = static_cast<int>(yDInfo.uvStride * TWO_SLICES);

    uint32_t dstyStride = 0;
    uint32_t dstuvStride = 0;
    if (destInfo.allocType == AllocatorType::DMA_ALLOC) {
        dstyStride = destInfo.yStride;
        dstuvStride = destInfo.uvStride;
        destParam.slice[0] = destInfo.buffer + destInfo.yOffset;
        destParam.slice[1] = destInfo.buffer + destInfo.uvOffset;
    } else {
        dstyStride = destParam.width;
        dstuvStride = (destParam.width % EVEN_ODD_DIVISOR == 0) ?
            destParam.width : (destParam.width + 1);
        destParam.slice[0] = destInfo.buffer;
        destParam.slice[1] = destInfo.buffer + static_cast<size_t>(dstyStride) * destParam.height;
    }

    destParam.stride[0] = static_cast<int>(dstyStride);
    destParam.stride[1] = static_cast<int>(dstuvStride);
    return true;
}

static bool YuvP010ToYuv(const uint8_t *srcBuffer, const YUVDataInfo &yDInfo, PixelFormat srcFormat,
    DestConvertInfo &destInfo, PixelFormat dstFormat)
{
    if (srcBuffer == nullptr || destInfo.buffer == nullptr || yDInfo.yWidth == 0 || yDInfo.yHeight == 0 ||
        yDInfo.uvWidth == 0 || yDInfo.uvHeight == 0) {
        return false;
    }
    SrcConvertParam srcParam = {yDInfo.yWidth, yDInfo.yHeight};
    srcParam.format = srcFormat;
    srcParam.buffer = srcBuffer;
    DestConvertParam destParam = {yDInfo.yWidth, yDInfo.yHeight};
    destParam.format = dstFormat;
    if (!YuvP010ToYuvParam(yDInfo, srcParam, destParam, destInfo)) {
        IMAGE_LOGE("yuv conversion to yuv failed!");
        return false;
    }
    if (srcParam.format == PixelFormat::YCRCB_P010) {
        size_t midBufferSize = (static_cast<size_t>(yDInfo.uvOffset) +
            static_cast<size_t>(yDInfo.uvStride) * yDInfo.uvHeight) * TWO_SLICES;
        if (midBufferSize == 0 || midBufferSize > PIXEL_MAP_MAX_RAM_SIZE) {
            IMAGE_LOGE("Invalid destination buffer size is 0!");
            return false;
        }
        uint8_t *midBuffer = nullptr;
        midBuffer = new(std::nothrow) uint8_t[midBufferSize]();
        if (midBuffer == nullptr) {
            IMAGE_LOGE("Apply space for dest buffer failed!");
            return false;
        }
        NV12P010ToNV21P010SoftDecode(srcParam.slice[0], yDInfo, midBuffer);
        SrcConvertParam midParam = {yDInfo.yWidth, yDInfo.yHeight};
        midParam.format = srcFormat;
        midParam.buffer = midBuffer;
        midParam.slice[0] = midParam.buffer + yDInfo.yOffset;
        midParam.slice[1] = midParam.buffer + yDInfo.uvOffset * TWO_SLICES;
        midParam.stride[0] = static_cast<int>(yDInfo.yStride) * TWO_SLICES;
        midParam.stride[1] = static_cast<int>(yDInfo.uvStride) * TWO_SLICES;
        if (!SoftDecode(midParam, destParam)) {
            IMAGE_LOGE("yuv manual conversion to yuv failed!");
            delete[] midBuffer;
            return false;
        }
        delete[] midBuffer;
        return true;
    }
    if (!SoftDecode(srcParam, destParam)) {
        IMAGE_LOGE("yuv manual conversion to yuv failed!");
        return false;
    }
    return true;
}
