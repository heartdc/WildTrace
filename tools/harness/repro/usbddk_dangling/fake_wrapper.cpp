/* Test double for libusb_ddk_dynamic_library_wrapper.z.so.
 *
 * The real wrapper (usb_service/src/usb_ddk_dynamic_library_wrapper.cpp, exported
 * via libusb_ddk_dynamic_library_wrapper.map) exports both VerifyAccessToken and
 * GetApiVersion. The defect needs a wrapper that exports VerifyAccessToken but
 * not GetApiVersion (service/library version mismatch) — that is the trigger
 * build. The control build defines WITH_GET_API_VERSION so both symbols exist.
 */
#include <cstdint>
#include <string>

extern "C" int VerifyAccessToken(uint32_t callerToken, const std::string &permissionName)
{
    (void)callerToken;
    (void)permissionName;
    return 0; /* PERMISSION_GRANTED */
}

#ifdef WITH_GET_API_VERSION
extern "C" int GetApiVersion(uint32_t callerToken, int32_t &apiVersion)
{
    (void)callerToken;
    apiVersion = 1;
    return 0;
}
#endif
