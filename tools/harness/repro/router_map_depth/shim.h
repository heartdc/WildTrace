/* Minimal stand-ins for the routerMap JSON deep-copy stack-overflow harness.
 *
 * What is OpenHarmony code (verbatim):
 *   - extracted.inc : BundleParser::CheckRouterData and BundleParser::ParseRouterArray
 *                     (L634-697) copied as-is from
 *                     foundation/bundlemanager/bundle_framework/services/bundlemgr/src/
 *                     bundle_parser.cpp (本地 2026-12-10 快照，修复前)
 *   - nlohmann/json.hpp : nlohmann::json 3.12.0 single header copied as-is from
 *                     third_party/json/single_include/nlohmann/json.hpp
 *
 * Everything below replicates the names/types used by the function:
 *   - RouterItem (interfaces/inner_api/appexecfwk_base/include/hap_module_info.h:96-110)
 *   - from_json(const nlohmann::json&, RouterItem&) (hap_module_info.cpp:585, string keys only)
 *   - ErrCode constants (appexecfwk_errors.h:181-183)
 * Logging macros are no-ops (format strings use OHOS %{public}s extensions).
 */
#ifndef WT_ROUTER_MAP_DEPTH_SHIM_H
#define WT_ROUTER_MAP_DEPTH_SHIM_H

#include <nlohmann/json.hpp>

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace OHOS {
namespace AppExecFwk {

using ErrCode = int32_t;
constexpr ErrCode ERR_OK = 0;
constexpr ErrCode ERR_APPEXECFWK_PARSE_NO_PROFILE = 8519883;
constexpr ErrCode ERR_APPEXECFWK_PARSE_PROFILE_PROP_TYPE_ERROR = 8519885;

/* bundle_parser.cpp anonymous-namespace constants (L41-43). */
static constexpr const char *ROUTER_MAP = "routerMap";
static constexpr const char *ROUTER_MAP_DATA = "data";
static constexpr const char *ROUTER_ITEM_KEY_CUSTOM_DATA = "customData";
static constexpr const uint16_t DATA_MAX_LENGTH = 4096;

struct RouterItem {
    std::string name;
    std::string pageSourceFile;
    std::string buildFunction;
    std::string customData;
    std::string ohmurl;
    std::string bundleName;
    std::string moduleName;
    std::map<std::string, std::string> data;
};

/* Shard of hap_module_info.cpp:585 from_json: copies the string keys the router
 * profile uses (name/pageSourceFile/buildFunction; optional keys ignored). */
inline void from_json(const nlohmann::json &jsonObject, RouterItem &routerItem)
{
    if (jsonObject.contains("name") && jsonObject.at("name").is_string()) {
        routerItem.name = jsonObject.at("name").get<std::string>();
    }
    if (jsonObject.contains("pageSourceFile") && jsonObject.at("pageSourceFile").is_string()) {
        routerItem.pageSourceFile = jsonObject.at("pageSourceFile").get<std::string>();
    }
    if (jsonObject.contains("buildFunction") && jsonObject.at("buildFunction").is_string()) {
        routerItem.buildFunction = jsonObject.at("buildFunction").get<std::string>();
    }
}

class BundleParser {
public:
    bool CheckRouterData(nlohmann::json data) const;
    ErrCode ParseRouterArray(const std::string &jsonString, std::vector<RouterItem> &routerArray) const;
};

}  // namespace AppExecFwk
}  // namespace OHOS

#define APP_LOGD(...) do { } while (0)
#define APP_LOGE(...) do { } while (0)
#define APP_LOGW(...) do { } while (0)

#endif
