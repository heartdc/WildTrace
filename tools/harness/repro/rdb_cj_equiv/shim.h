/* Minimal stand-ins for the relational_store CJ blob conversion harness.
 * extracted.inc: ValueTypeToValueObjectBlob copied verbatim from
 * frameworks/cj/src/relational_store_utils.cpp L74-81 (本地 2026-12-10 快照).
 * Types mirror relational_store_utils.h: CArrUI8 / ValueType and
 * OHOS::NativeRdb::ValueObject(Blob) constructor.
 */
#ifndef WT_RDB_CJ_EQUIV_SHIM_H
#define WT_RDB_CJ_EQUIV_SHIM_H

#include <cstdint>
#include <vector>

struct CArrUI8 {
    uint8_t *head;
    int64_t size;
};

struct ValueType {
    int64_t integer;
    double dou;
    char *string;
    bool boolean;
    CArrUI8 Uint8Array;
    uint8_t tag;
};

namespace OHOS {
namespace NativeRdb {
class ValueObject {
public:
    using Blob = std::vector<uint8_t>;
    ValueObject() = default;
    explicit ValueObject(const Blob &blob) : blob_(blob) {}
    explicit ValueObject(Blob &&blob) : blob_(std::move(blob)) {}
    const Blob &GetBlob() const { return blob_; }
private:
    Blob blob_;
};
}  // namespace NativeRdb
}  // namespace OHOS

using namespace OHOS;

#endif
