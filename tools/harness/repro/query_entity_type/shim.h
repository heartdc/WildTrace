/* Minimal stand-ins for the insight-intent QueryEntity null-deref harness.
 *
 * What is OpenHarmony code (verbatim):
 *   - extracted.inc : InsightIntentExecuteManager::CheckEntityQueryable (L1637-1687) copied
 *                     as-is from foundation/ability/ability_runtime/services/abilitymgr/src/
 *                     insight_intent/insight_intent_execute_manager.cpp
 *                     (本地 2026-12-10 01:22 快照，修复前；上游 7cdf147c 2026-12-13 修复)
 *
 * Everything below replicates the field names/types used by the function:
 *   - InsightIntentEntityInfo (extract_insight_intent_profile.h:154-168)
 *   - InsightIntentQueryEntityParam (insight_intent_query_param.h:27-31)
 *   - ExtractInsightIntentInfo (extract_insight_intent_profile.h:171)
 *   - WantParams::KeySet() (the set of parameter keys; only its return type is used)
 * Logging macros are no-ops (format strings use OHOS %{public}s extensions).
 */
#ifndef WT_QUERY_ENTITY_TYPE_SHIM_H
#define WT_QUERY_ENTITY_TYPE_SHIM_H

#include <algorithm>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace OHOS {
namespace AbilityRuntime {
struct InsightIntentEntityInfo {
    std::string decoratorFile;
    std::string className;
    std::string decoratorType;
    std::string entityId;
    std::string entityCategory;
    std::string parameters;
    std::string parentClassName;
    std::vector<std::string> supportedQueryProperties;
    InsightIntentEntityInfo() = default;
    bool isQueryable() const
    {
        return parentClassName.compare("insightIntent.AppIntentEntity") == 0;
    }
};
}  // namespace AbilityRuntime

namespace AppExecFwk {
class WantParams {
public:
    std::set<std::string> KeySet() const
    {
        return keys_;
    }
    void SetKeys(const std::set<std::string> &keys)
    {
        keys_ = keys;
    }
private:
    std::set<std::string> keys_;
};

class InsightIntentQueryEntityParam {
public:
    std::string queryType_;
    std::shared_ptr<WantParams> parameters_;
};
}  // namespace AppExecFwk

namespace AAFwk {
struct ExtractInsightIntentInfo {
    std::vector<AbilityRuntime::InsightIntentEntityInfo> entities {};
    std::vector<std::string> keywords;
    std::vector<std::string> permissions;
};

class InsightIntentExecuteManager {
public:
    std::shared_ptr<AbilityRuntime::InsightIntentEntityInfo> CheckEntityQueryable(
        const ExtractInsightIntentInfo& intentInfo, const std::string& className,
        const AppExecFwk::InsightIntentQueryEntityParam& queryEntityParam);
};
}  // namespace AAFwk
}  // namespace OHOS

#define TAG_LOGD(...) do { } while (0)
#define TAG_LOGW(...) do { } while (0)
#define TAG_LOGE(...) do { } while (0)

#endif
