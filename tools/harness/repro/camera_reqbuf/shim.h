/* Minimal stand-ins for the camera hdi_cif buffer-producer wrapper harness.
 *
 * What is OpenHarmony code (verbatim):
 *   - extracted.inc : BufferProducerRequestBuffer (L33-80) copied as-is from
 *                     drivers/peripheral/camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp
 *   - GraphicBufferCIF  : camera_types_c_if.h:197-209 (copied)
 *   - BufferHandle      : graphic_surface buffer_handle.h:25-37 (copied)
 *   - sptr::operator->  : commonlibrary/c_utils base/include/refbase.h:775-778 (returns refs_ unchecked)
 *   - SurfaceBuffer::GetBufferHandle / Surface::RequestBuffer declarations
 *                        : graphic_surface interfaces/inner_api/surface/*.h (signatures only)
 * Everything else (FakeSurface etc.) is a test double.
 */
#ifndef WT_CAMERA_REQ_SHIM_H
#define WT_CAMERA_REQ_SHIM_H

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <map>
#include <mutex>
#include <cstdio>
#include <cstdlib>

/* camera_types_c_if.h:197-209 */
typedef struct GraphicBufferCIF {
    int fd;
    int width;
    int stride;
    int height;
    int size;
    int format;
    int64_t usage;
    void* virAddr;
    uint64_t phyAddr;
    int fence;
    int streamId;
} GraphicBufferCIF;

/* graphic_surface buffer_handle.h:25-37 */
typedef struct {
    int32_t fd;
    int32_t width;
    int32_t stride;
    int32_t height;
    int32_t size;
    int32_t format;
    uint64_t usage;
    void* virAddr;
    uint64_t phyAddr;
    uint32_t reserveFds;
    uint32_t reserveInts;
    int32_t reserve[0];
} BufferHandle;

namespace OHOS {

class RefBase {
public:
    virtual ~RefBase() = default;
};

/* refbase.h:637-779, the subset the wrapper needs.  The key behaviour is
 * operator->(): it returns refs_ with no null check. */
template <typename T>
class sptr {
public:
    sptr() : refs_(nullptr) {}
    sptr(T* other) : refs_(other) {}
    sptr(const sptr& other) : refs_(other.refs_) {}
    template <typename U>
    sptr(const sptr<U>& other) : refs_(other.get()) {}
    sptr& operator=(const sptr& other) { refs_ = other.refs_; return *this; }
    sptr& operator=(T* other) { refs_ = other; return *this; }
    inline T* operator->() const { return refs_; }
    inline T& operator*() const { return *refs_; }
    inline operator T*() const { return refs_; }
    inline explicit operator bool() const { return refs_ != nullptr; }
    T* get() const { return refs_; }
    bool operator==(const sptr& o) const { return refs_ == o.refs_; }
    bool operator!=(const sptr& o) const { return refs_ != o.refs_; }
    bool operator==(std::nullptr_t) const { return refs_ == nullptr; }
    bool operator!=(std::nullptr_t) const { return refs_ != nullptr; }
private:
    T* refs_;
};

/* surface.h (BufferRequestConfig fields touched by the wrapper) */
struct BufferRequestConfig {
    int32_t width = 0;
    int32_t height = 0;
    int32_t strideAlignment = 0;
    int32_t format = 0;
    uint64_t usage = 0;
    int32_t timeout = 0;
};

enum SurfaceError {
    SURFACE_ERROR_OK = 0,
    SURFACE_ERROR_NO_BUFFER = 1,
    SURFACE_ERROR_UNKNOWN = -1,
};

/* surface_buffer.h:71-73 — GetBufferHandle is a virtual member of SurfaceBuffer */
class SurfaceBuffer : public RefBase {
public:
    virtual BufferHandle* GetBufferHandle() const = 0;
protected:
    ~SurfaceBuffer() override = default;
};

/* surface.h:46-47 / 95-96 — the int32_t& fence overload is the one the wrapper calls */
class Surface : public RefBase {
public:
    virtual SurfaceError RequestBuffer(sptr<SurfaceBuffer>& buffer, int32_t& fence,
                                       BufferRequestConfig& config) = 0;
    ~Surface() override = default;
};

}  // namespace OHOS

#endif
