/* Minimal stand-ins for the asset ProcessGroupIds heap-overflow harness.
 *
 * What is OpenHarmony code (verbatim):
 *   - extracted.inc : ProcessGroupIds (L213-228) copied as-is from
 *                     base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp
 *                     (本地 2026-12-10 01:21 快照，修复前；上游 7ca53ef3 2026-12-12 修复)
 *
 * Replicated from the headers:
 *   - Asset_Blob / MutAssetBlobArrayChangeable (bms_wrapper.h:44-47; asset_type.h:418-427)
 *   - AssetGroupInfo (bundle_framework/.../bundle_info.h:264-275; only fields used)
 *   - Rust caller side (services/asset/core_service/src/lib.rs:378-390): allocates
 *     a 512-entry MutAssetBlob array and passes its count as groupIds->size.
 * Logging macros are no-ops; memcpy_s mirrors securec's destMax < count rejection.
 */
#ifndef WT_ASSET_GROUP_IDS_SHIM_H
#define WT_ASSET_GROUP_IDS_SHIM_H

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

struct Asset_Blob {
    uint32_t size;
    uint8_t *data;
};

struct MutAssetBlobArrayChangeable {
    uint32_t size;
    Asset_Blob *blob;
};

namespace OHOS {
namespace AppExecFwk {
struct AssetGroupInfo {
    int32_t appIndex = 0;
    std::string bundleName;
    std::string appId;
    std::string appIdentifier;
    std::string developerId;
    std::vector<std::string> assetAccessGroups;
};
}  // namespace AppExecFwk
}  // namespace OHOS

using AssetGroupInfo = OHOS::AppExecFwk::AssetGroupInfo;

constexpr int32_t EOK = 0;
constexpr int32_t ASSET_SUCCESS = 0;
constexpr int32_t ASSET_OUT_OF_MEMORY = 24000006;

inline int32_t memcpy_s(void *dest, size_t destMax, const void *src, size_t count)
{
    if (dest == nullptr || src == nullptr || destMax < count) {
        return -1;
    }
    if (count > 0) {
        std::memcpy(dest, src, count);
    }
    return EOK;
}

#define LOGE(...) do { } while (0)
#define LOGI(...) do { } while (0)

#endif
