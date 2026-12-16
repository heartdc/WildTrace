/* Reproduction driver for camera hdi_cif BufferProducerRequestBuffer (CWE-476).
 *
 * Case: camera_requestbuffer_null_deref
 * Defect: drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp
 *   L50: OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);
 *   L51: BufferHandle* handle = sb->GetBufferHandle();   // sb unchanged (nullptr) on error
 *
 * Same file as tools/harness/repro/camera_reqbuf/harness.cpp: extracted.inc is the
 * verbatim function (L30-69, gitee master == v4.1/v5.0/v5.1/v6.0/v7.0/master), shim.h
 * carries OH struct/signature copies. Build: bash tools/harness/repro/camera_reqbuf/build.sh
 */
/* Equivalent ASan harness for camera hdi_cif BufferProducerRequestBuffer (CWE-476).
 *
 * Case: camera_requestbuffer_null_deref
 * Defect: drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp
 *   L50: OHOS::SurfaceError ret = producer->RequestBuffer(sb, fence, requestConfig);
 *   L51: BufferHandle* handle = sb->GetBufferHandle();     // sb is still nullptr when ret != OK
 * ProducerSurface::RequestBuffer (producer_surface.cpp:180-193) returns early on
 * error without ever assigning `buffer`; the wrapper never looks at `ret`.
 *
 *   ./build.sh            trigger: RequestBuffer returns SURFACE_ERROR_NO_BUFFER,
 *                                   leaves sb null -> sb->GetBufferHandle() SEGV
 *   ./build.sh control    RequestBuffer succeeds and fills sb -> returns 0
 */
#include "shim.h"

/* same two statics as buffer_producer_wrapper.cpp:19-20 (upstream version) */
static std::map<int, OHOS::sptr<OHOS::Surface>> g_producerMap;
static std::map<GraphicBufferCIF*, OHOS::sptr<OHOS::SurfaceBuffer>> g_surfaceBufferMap;

#include "extracted.inc"

class FakeSurfaceBuffer : public OHOS::SurfaceBuffer {
public:
    BufferHandle* GetBufferHandle() const override { return &handle; }
    mutable BufferHandle handle{};
};

/* failure path: returns an error without writing `buffer` (mirrors ProducerSurface) */
class FakeSurfaceFail : public OHOS::Surface {
public:
    OHOS::SurfaceError RequestBuffer(OHOS::sptr<OHOS::SurfaceBuffer>& buffer, int32_t& fence,
                                     OHOS::BufferRequestConfig& config) override
    {
        (void)buffer; (void)fence; (void)config;
        return OHOS::SURFACE_ERROR_NO_BUFFER;
    }
};

/* success path (control) */
class FakeSurfaceOk : public OHOS::Surface {
public:
    OHOS::SurfaceError RequestBuffer(OHOS::sptr<OHOS::SurfaceBuffer>& buffer, int32_t& fence,
                                     OHOS::BufferRequestConfig& config) override
    {
        (void)config;
        static OHOS::sptr<OHOS::SurfaceBuffer> keep;
        if (keep == nullptr) {
            FakeSurfaceBuffer* sb = new FakeSurfaceBuffer();
            sb->handle.fd = 9;
            sb->handle.width = 640;
            sb->handle.height = 480;
            sb->handle.stride = 640;
            sb->handle.size = 640 * 480 * 4;
            sb->handle.format = 1;
            keep = static_cast<OHOS::SurfaceBuffer*>(sb);
        }
        buffer = keep;
        fence = 0;
        return OHOS::SURFACE_ERROR_OK;
    }
};

int main(int argc, char** argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);

    GraphicBufferCIF buf;
    memset(&buf, 0, sizeof(buf));
    buf.streamId = 7;
    buf.width = 640;
    buf.height = 480;
    buf.format = 1;

    OHOS::Surface* surface = control ? static_cast<OHOS::Surface*>(new FakeSurfaceOk())
                                     : static_cast<OHOS::Surface*>(new FakeSurfaceFail());
    g_producerMap[7] = OHOS::sptr<OHOS::Surface>(surface);

    fprintf(stderr, "[run] BufferProducerRequestBuffer(%s) streamId=%d\n",
            control ? "control/OK" : "trigger/NO_BUFFER", buf.streamId);
    fflush(stderr);
    int rc = BufferProducerRequestBuffer(&buf);
    fprintf(stderr, "[run] returned %d, fd=%d width=%d\n", rc, buf.fd, buf.width);
    if (control) {
        delete surface;
    }
    return 0;
}
