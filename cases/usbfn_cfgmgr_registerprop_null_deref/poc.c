/* Reproduction driver for usbfn_cfg_mgr UsbFnCfgMgrRegisterProp null write (CWE-476).
 *
 * Case: usbfn_cfgmgr_registerprop_null_deref
 * Defect: drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c:1276-1281
 *         struct UsbFnCfgPropMgr *fnCfgPropMgr = NULL;
 *         UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist, fnCfgPropMgr);
 *           -> assigns its own local copy (find / UsbFnMemCalloc), returns HDF_SUCCESS
 *         fnCfgPropMgr->isDevProp = isDevProp;   // caller's pointer is still NULL
 *
 * Same file as tools/harness/repro/usbfn_cfg/harness.c: it includes the 5
 * functions verbatim (extracted.inc) + DList defs from hdf_dlist.h (shim.h).
 * Build: bash tools/harness/repro/usbfn_cfg/build.sh
 */
/* Equivalent ASan harness for usbfn_cfg_mgr.c:1264 UsbFnCfgMgrRegisterProp.
 *
 * Defect (CWE-476 + CWE-401): UsbFnCfgMgrRegisterProp declares
 *   struct UsbFnCfgPropMgr *fnCfgPropMgr = NULL;              (L1273)
 * and passes it *by value* to UsbFnCfgMgrCheckRegist(), which assigns its own
 * local copy (find / UsbFnMemCalloc) and returns HDF_SUCCESS. The caller's
 * pointer stays NULL, and L1281 does fnCfgPropMgr->isDevProp = isDevProp.
 *
 * This harness compiles the two functions + their helpers verbatim
 * (extracted.inc). Only stdout/hilog/OSAL are shims.
 *
 *   ./build.sh            trigger: name = non-dev prop (isRegist=0 -> calloc branch)
 *   ./build.sh control    control: name = device descriptor prop (isDevProp=1,
 *                         isRegist->0 still goes calloc branch too... see below)
 */
#include "shim.h"

#define USBDEV_SUBCLASS "bDeviceSubClass"

static struct DListHead g_cfgEntry = {0};

#include "extracted.inc"

int main(int argc, char **argv)
{
    int control = (argc > 1 && strcmp(argv[1], "control") == 0);
    static char ifaceStorage[64];     /* UsbFnInterface is opaque here; only its address is used */
    const struct UsbFnInterface *iface = (const struct UsbFnInterface *)ifaceStorage;
    struct UsbFnRegistInfo ri;
    memset(&ri, 0, sizeof(ri));
    ri.name = control ? NULL : "myProp";   /* control: guard path (name == NULL -> HDF_FAILURE) */
    ri.value = "1";

    fprintf(stderr, "[run] UsbFnCfgMgrRegisterProp(name=%s value=%s)\n",
            ri.name ? ri.name : "(NULL)", ri.value);
    fflush(stderr);
    int32_t ret = UsbFnCfgMgrRegisterProp(iface, &ri);
    fprintf(stderr, "[run] returned %d\n", ret);
    return 0;
}
