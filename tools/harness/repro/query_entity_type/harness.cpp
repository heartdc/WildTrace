/* Equivalent ASan harness for the insight-intent query-entity null-pointer deref
 * (CWE-476; AMS crash from an unvalidated queryType).
 *
 * Case: ability_query_entity_type_null_deref
 * Defect: foundation/ability/ability_runtime/services/abilitymgr/src/insight_intent/
 *   insight_intent_execute_manager.cpp (本地 2026-12-10 01:22 快照，修复前)
 *   - CheckAndUpdateQueryEntityParam L1601-1635 does not validate queryEntityParam_.queryType_
 *     (only the JS caller checked "all" / "byProperty").
 *   - CheckEntityQueryable L1647: parameters_ null guard only for queryType_ == "byProperty".
 *   - L1667: "all" returns the entity; any other type falls through to L1672
 *     `auto queryKeys = queryEntityParam.parameters_->KeySet();` with parameters_ == nullptr.
 *
 * Upstream fix 7cdf147c (2026-12-13): reject queryType not in {"all", "byProperty"} in
 * CheckAndUpdateQueryEntityParam before GenerateQueryEntityWant reaches this function.
 *
 *   ./repro control   queryType="all" (or byProperty+null) -> safe, returns entity/nullptr
 *   ./repro trigger   queryType="invalid", parameters_=nullptr -> SIGSEGV at parameters_->KeySet()
 */
#include "shim.h"

#include <cstdio>
#include <cstring>

namespace OHOS {
namespace AAFwk {
#include "extracted.inc"
}  // namespace AAFwk
}  // namespace OHOS

using namespace OHOS::AAFwk;

static OHOS::AbilityRuntime::InsightIntentEntityInfo makeEntity()
{
    OHOS::AbilityRuntime::InsightIntentEntityInfo e;
    e.entityId = "entity1";
    e.className = "com.example.TestEntity";
    e.parentClassName = "insightIntent.AppIntentEntity";  // isQueryable() == true
    e.supportedQueryProperties = {"propA", "propB"};
    return e;
}

static int run_case(bool control)
{
    ExtractInsightIntentInfo intentInfo;
    intentInfo.entities.push_back(makeEntity());

    OHOS::AppExecFwk::InsightIntentQueryEntityParam param;
    if (control) {
        param.queryType_ = "all";
        param.parameters_ = nullptr;
    } else {
        param.queryType_ = "invalid";  /* non-JS direct IPC caller supplies an unknown type */
        param.parameters_ = nullptr;
    }

    fprintf(stderr, "[run] %s queryType=%s parameters_=%p className=%s\n",
        control ? "control" : "trigger", param.queryType_.c_str(),
        static_cast<void *>(param.parameters_.get()), "com.example.TestEntity");
    fflush(stderr);

    InsightIntentExecuteManager mgr;
    auto ret = mgr.CheckEntityQueryable(intentInfo, "com.example.TestEntity", param);
    fprintf(stderr, "[run] CheckEntityQueryable returned %s\n", ret ? "entity" : "nullptr");
    return 0;
}

int main(int argc, char **argv)
{
    const bool control = (argc > 1 && strcmp(argv[1], "control") == 0);
    return run_case(control);
}
