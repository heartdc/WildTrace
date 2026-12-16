/* --- verbatim from drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp (30-69), gitee master == all 6 branches --- */
int BufferProducerRequestBuffer(GraphicBufferCIF* buffer)
{
    if (buffer == nullptr) {
        return -1;
    }

    OHOS::sptr<OHOS::SurfaceBuffer> sb = nullptr;
    int fence = 0;
    OHOS::BufferRequestConfig requestConfig = {};
    requestConfig.width = buffer->width;
    requestConfig.height = buffer->height;
    requestConfig.strideAlignment = 8;
    requestConfig.format = buffer->format;
    requestConfig.usage = buffer->usage;
    requestConfig.timeout = 0;

    OHOS::sptr<OHOS::Surface> producer = g_producerMap[buffer->streamId];
    if (producer == nullptr) {
        return -1;
    }
    OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);
    BufferHandle* handle = sb->GetBufferHandle();
    if (handle == nullptr) {
        return -1;
    }

    buffer->fd = handle->fd;
    buffer->width = handle->width;
    buffer->stride = handle->stride;
    buffer->height = handle->height;
    buffer->size = handle->size;
    buffer->format = handle->format;
    buffer->usage = handle->usage;
    buffer->virAddr = handle->virAddr;
    buffer->phyAddr = handle->phyAddr;
    buffer->fence = fence;

    g_surfaceBufferMap[buffer] = sb;
    return static_cast<int>(ret);
}
