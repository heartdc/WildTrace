/* Equivalent ASan harness for the asset ProcessGroupIds capacity-check omission
 * (CWE-787 / CWE-125; heap OOB access in the asset_service SA while copying the
 * caller HAP's assetAccessGroups).
 *
 * Case: asset_group_ids_overflow
 * Defect: base/security/asset/services/asset/os_dependency/src/bms_wrapper.cpp
 *   (本地 2026-12-10 01:21 快照，修复前)
 *   - L213-228 ProcessGroupIds iterates assetGroupInfo.assetAccessGroups and indexes
 *     groupIds->blob[i] without comparing i against the capacity carried in
 *     groupIds->size.
 *   - Rust caller construct_group_calling_infos (services/asset/core_service/src/lib.rs:378-390)
 *     pre-allocates only 512 MutAssetBlob entries and passes size=512; BMS returns the
 *     HAP's assetAccessGroups (parsed from app profile; generic MAX_JSON_ARRAY_LENGTH=2048),
 *     so an app declaring >512 groups makes ProcessGroupIds read/write past the array.
 *
 * Upstream fix 7ca53ef3 (2026-12-12): `uint32_t capacity = groupIds->size; if (i >= capacity) return ...`
 * and MAX_GROUP_ID_COUNT in Rust; master 993336e4 contains it.
 *
 *   ./repro control   3 groups, capacity 512 -> ASSET_SUCCESS, groupIds.size=3
 *   ./repro trigger   600 groups, capacity 512 -> ASan heap-buffer-overflow at blob[512]
 */
#include "shim.h"

#include <array>
#include <string>
#include <vector>

#include "extracted.inc"

static constexpr uint32_t GROUP_CAPACITY = 512;
static constexpr size_t GROUP_BLOB_LEN = 128;

struct Fixture {
    std::vector<std::array<uint8_t, GROUP_BLOB_LEN>> buffers;
    std::vector<Asset_Blob> blobs;

    Fixture()
    {
        buffers.resize(GROUP_CAPACITY);
        blobs.resize(GROUP_CAPACITY);
        for (uint32_t i = 0; i < GROUP_CAPACITY; ++i) {
            blobs[i].size = static_cast<uint32_t>(GROUP_BLOB_LEN);
            blobs[i].data = buffers[i].data();
        }
    }
};

static int run_case(bool control)
{
    AssetGroupInfo info;
    const uint32_t groupCount = control ? 3 : 600; /* profile array may hold up to 2048 */
    for (uint32_t i = 0; i < groupCount; ++i) {
        info.assetAccessGroups.push_back("asset_group_" + std::to_string(i));
    }

    Fixture fixture;
    MutAssetBlobArrayChangeable groupIds {GROUP_CAPACITY, fixture.blobs.data()};
    fprintf(stderr, "[run] %s assetAccessGroups=%zu groupIds.capacity=%u\n",
        control ? "control" : "trigger", info.assetAccessGroups.size(), groupIds.size);
    fflush(stderr);

    int32_t ret = ProcessGroupIds(info, &groupIds);
    fprintf(stderr, "[run] ProcessGroupIds returned %d groupIds.size=%u\n", ret, groupIds.size);
    fflush(stderr);

    if (control) {
        bool ok = (ret == ASSET_SUCCESS && groupIds.size == groupCount);
        for (uint32_t i = 0; ok && i < groupIds.size; ++i) {
            ok = (fixture.blobs[i].size == info.assetAccessGroups[i].size()) &&
                (memcmp(fixture.blobs[i].data, info.assetAccessGroups[i].c_str(),
                    info.assetAccessGroups[i].size()) == 0);
        }
        fprintf(stderr, "[run] control %s\n", ok ? "PASS" : "FAIL");
        return ok ? 0 : 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    return run_case(control);
}
