/* Minimal stand-ins for the av_session CJ FFI negative-size harness.
 *
 * What is OpenHarmony code (verbatim):
 *   - extracted.inc : InnerSetWantParamsArrayInt (L166-181) copied as-is from
 *                     multimedia_av_session frameworks/cj/src/cj_avsession_utils.cpp
 *                     (gitee master == v6.0 == v7.0, 50968 bytes)
 *   - CParameters layout copied from frameworks/cj/include/cj_avsession_prototypes.h:38-43
 * The AAFwk classes below are test doubles: only the vector construction and the
 * subsequent loop are exercised, none of the AAFwk behaviour matters here.
 */
#ifndef WT_AVSESSION_NEGSIZE_SHIM_H
#define WT_AVSESSION_NEGSIZE_SHIM_H

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <new>
#include <string>
#include <vector>

/* cj_avsession_prototypes.h:38-43 */
typedef struct {
    int32_t valueType;
    char* key;
    void* value;
    int64_t size;
} CParameters;

namespace OHOS {

template <typename T>
class sptr {
public:
    sptr(T* p) : refs_(p) {}
    ~sptr() { delete refs_; }
    T* operator->() const { return refs_; }
    bool operator!=(std::nullptr_t) const { return refs_ != nullptr; }
    bool operator==(std::nullptr_t) const { return refs_ == nullptr; }
private:
    T* refs_;
};

namespace AAFwk {

struct IArray {
    virtual ~IArray() = default;
    virtual void Set(size_t index, int value) = 0;
};

struct Array : public IArray {
    Array(size_t size, int iid) : size_(size), iid_(iid) {}
    void Set(size_t index, int value) override { (void)index; (void)value; }
private:
    size_t size_;
    int iid_;
};

struct Integer {
    static int Box(int32_t v) { return static_cast<int>(v); }
};

struct WantParams {
    template <typename T>
    void SetParam(const std::string& key, const T& value) { (void)key; (void)value; }
};

constexpr int g_IID_IInteger = 0;

}  // namespace AAFwk
}  // namespace OHOS

#endif
