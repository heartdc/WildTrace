/* Reproduction driver for usb_ddk_permission dangling function pointer (CWE-672).
 *
 * Case: usb_ddk_permission_dangling_fnptr
 * Defect: drivers/peripheral/usb/ddk_service/common/src/usb_ddk_permission.cpp
 *   L56  g_verifyAccessToken = reinterpret_cast<VerifyAccessTokenFunc>(funcPtr);
 *   L58  void *getApiVersionPtr = dlsym(g_libHandle, "GetApiVersion");
 *   L59  if (getApiVersionPtr == nullptr) {
 *   L61      dlclose(g_libHandle);          // library unloaded
 *   L62      g_libHandle = nullptr;
 *   L63      return;                        // g_verifyAccessToken NOT reset (v7.0, v6.0, v5.1)
 *   L87  int result = g_verifyAccessToken(callerToken, permissionName);  // jump into unmapped code
 *
 * The extracted functions are from gitcode OpenHarmony-7.0-Release 141a70d8
 * (affected). gitcode master d2c6600 adds `g_verifyAccessToken = nullptr;` in
 * the failure branch (fixed).
 *
 * The wrapper library libusb_ddk_dynamic_library_wrapper.z.so is supplied as a
 * test double by build.sh:
 *   lib_trigger/ : exports VerifyAccessToken only  -> dlsym(GetApiVersion) fails
 *   lib_control/ : exports both symbols            -> init succeeds
 */
#include "shim.h"

uint32_t IPCSkeleton::GetCallingTokenID()
{
    return 1;
}

namespace OHOS {
namespace HDI {
namespace Usb {
namespace Ddk {
#include "extracted.inc"
} // namespace Ddk
} // namespace Usb
} // namespace HDI
} // namespace OHOS

int main(void)
{
    printf("[run] DdkPermissionManager::VerifyPermission(\"ohos.permission.USB_MANAGE\")\n");
    fflush(stdout);
    bool ok = OHOS::HDI::Usb::Ddk::DdkPermissionManager::VerifyPermission("ohos.permission.USB_MANAGE");
    printf("[run] returned %d\n", (int)ok);
    return 0;
}
