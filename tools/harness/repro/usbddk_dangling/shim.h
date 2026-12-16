/* Minimal stand-ins for the usb_ddk permission dangling-pointer harness.
 *
 * What is OpenHarmony code: extracted.inc (usb_ddk_permission.cpp L27-102 from
 * gitcode OpenHarmony-7.0-Release 141a70d8, copied verbatim).
 * Everything else here (HDF_LOGE/HDF_LOGI, IPCSkeleton, the wrapper test
 * libraries) is a double.
 */
#ifndef WT_USBDDK_DANGLING_SHIM_H
#define WT_USBDDK_DANGLING_SHIM_H

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <mutex>
#include <dlfcn.h>

#define HDF_LOGE(...) ((void)0)
#define HDF_LOGI(...) ((void)0)
#define HDF_FAILURE (-1)

class IPCSkeleton {
public:
    static uint32_t GetCallingTokenID();
};

namespace OHOS {
namespace HDI {
namespace Usb {
namespace Ddk {

class DdkPermissionManager {
public:
    static bool VerifyPermission(const std::string &permissionName);
    static void Reset();
    static int32_t GetHapApiVersion(int32_t &apiVersion);
};

} // namespace Ddk
} // namespace Usb
} // namespace HDI
} // namespace OHOS

#endif
