/* Verbatim excerpt from base/security/asset/services/asset/os_dependency/src/
 * bms_wrapper.cpp L213-228 (本地 2026-12-10 01:21 快照，修复前; 上游 7ca53ef3 2026-12-12 修复).
 * Contains ProcessGroupIds only.
 */

int32_t ProcessGroupIds(AssetGroupInfo &assetGroupInfo, MutAssetBlobArrayChangeable *groupIds)
{
    size_t i = 0;
    for (const std::string &groupId : assetGroupInfo.assetAccessGroups) {
        if (memcpy_s(groupIds->blob[i].data, groupIds->blob[i].size,
            groupId.c_str(), groupId.size()) != EOK) {
            LOGE("[FATAL]The grooupId buffer is too small. Expect size: %{public}zu, actual size: %{public}u",
                groupId.size(), groupIds->blob[i].size);
            return ASSET_OUT_OF_MEMORY;
        }
        groupIds->blob[i].size = groupId.size();
        i++;
    }
    groupIds->size = i;
    return ASSET_SUCCESS;
}
