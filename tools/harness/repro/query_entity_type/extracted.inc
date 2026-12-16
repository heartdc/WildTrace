/* Verbatim excerpt from foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/insight_intent_execute_manager.cpp L1637-1687 (本地 2026-12-10 01:22 快照，修复前；上游 7cdf147c 2026-12-13 在 CheckAndUpdateQueryEntityParam 增加 queryType 白名单) */

std::shared_ptr<AbilityRuntime::InsightIntentEntityInfo> InsightIntentExecuteManager::CheckEntityQueryable(
    const ExtractInsightIntentInfo& intentInfo, const std::string& className,
    const AppExecFwk::InsightIntentQueryEntityParam& queryEntityParam)
{
    TAG_LOGD(AAFwkTag::INTENT, "called");
    if (className.empty()) {
        TAG_LOGW(AAFwkTag::INTENT, "className is empty");
        return nullptr;
    }

    if (queryEntityParam.queryType_.compare("byProperty") == 0 && queryEntityParam.parameters_ == nullptr) {
        TAG_LOGW(AAFwkTag::INTENT, "parameters is nullptr");
        return nullptr;
    }

    if (intentInfo.entities.size() <= 0) {
        return nullptr;
    }

    for (size_t i = 0; i < intentInfo.entities.size(); i++) {
        const auto& entity = intentInfo.entities[i];
        TAG_LOGD(AAFwkTag::INTENT, "queryClassName:%{public}s, entityid:%{public}s, className:%{public}s,"
            "parentClassName:%{public}s, isQueryable:%{public}d, supportedProperty count:%{public}zu",
            className.c_str(), entity.entityId.c_str(), entity.className.c_str(), entity.parentClassName.c_str(),
            entity.isQueryable(), entity.supportedQueryProperties.size());

        if (!entity.isQueryable() || entity.className.compare(className) != 0) {
            continue;
        }

        if (queryEntityParam.queryType_.compare("all") == 0) {
            return std::make_shared<AbilityRuntime::InsightIntentEntityInfo>(entity);
        }

        bool found = true;
        auto queryKeys = queryEntityParam.parameters_->KeySet();
        for (const std::string& key : queryKeys) {
            TAG_LOGD(AAFwkTag::INTENT, "start check query key %{public}s", key.c_str());
            auto it = std::find(entity.supportedQueryProperties.begin(), entity.supportedQueryProperties.end(), key);
            if (it == entity.supportedQueryProperties.end()) {
                TAG_LOGW(AAFwkTag::INTENT, "query key %{public}s not found in supportedQueryProperties", key.c_str());
                found = false;
                break;
            }
        }
        if (found) {
            return std::make_shared<AbilityRuntime::InsightIntentEntityInfo>(entity);
        }
    }
    return nullptr;
}
