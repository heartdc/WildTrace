/* Minimal stand-ins for the non-defect pieces of usbfn_cfg_mgr.c.
 *
 * What is OpenHarmony code:
 *   - extracted.inc : 5 functions copied verbatim from
 *                     drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c
 *                     (IsPropRegisted L965, IsDevDescProp L1022, UsbfnCfgMgrFindPropMgr
 *                      L1225, UsbFnCfgMgrCheckRegist L1241, UsbFnCfgMgrRegisterProp L1264)
 *   - DList definitions below are copied from
 *     drivers/hdf_core/interfaces/inner_api/utils/hdf_dlist.h (struct + macros)
 * Everything else (HDF_LOGE, UsbFnMemCalloc, snprintf_s) is a test double.
 */
#ifndef WT_USBFN_SHIM_H
#define WT_USBFN_SHIM_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

/* ---- from hdf_dlist.h ---- */
struct DListHead {
    struct DListHead *next;
    struct DListHead *prev;
};
#define CONTAINER_OF(ptr, type, member) \
    (type *)((char *)(ptr) - (char *)&((type *)0)->member)
static inline void DListHeadInit(struct DListHead *head)
{
    head->next = head;
    head->prev = head;
}
static inline bool DListIsEmpty(const struct DListHead *head)
{
    return (head->next == head) ? true : false;
}
static inline void DListInsertTail(struct DListHead *entry, struct DListHead *head)
{
    entry->next = head;
    entry->prev = head->prev;
    head->prev->next = entry;
    head->prev = entry;
}
#define DLIST_FOR_EACH_ENTRY_SAFE(pos, tmp, head, type, member) \
    for ((pos) = CONTAINER_OF((head)->next, type, member), \
        (tmp) = CONTAINER_OF((pos)->member.next, type, member); \
        &(pos)->member != (head); \
        (pos) = (tmp), (tmp) = CONTAINER_OF((pos)->member.next, type, member))

/* ---- hdf / usb headers needed by the copied functions ---- */
#define HDF_SUCCESS 0
#define HDF_FAILURE (-1)
#define HDF_ERR_INVALID_PARAM (-3)
#define MAX_LEN 64

#define DESC_TYPE "bDescriptorType"
#define USBDEV_CLASS "bDeviceClass"
#define USBDEV_SUBCLASS "bDeviceSubClass"
#define USBDEV_PROTOCOL "bDeviceProtocol"
#define USBDEV_MAXSIZE "bMaxPacketSize0"
#define USBDEV_MANUFACTURER "manufacturer"
#define USBDEV_PRODUCT "product"
#define USBDEV_SERIALNUM "serialnumber"
#define USBDEV_NUMCFG "numConfigurations"
#define USBDEV_BCD "bcdUSB"
#define USBDEV_VENDOR "idVendor"
#define USBDEV_IDPRODUCT "idProduct"
#define USBDEV_BCDDEVICE "bcdDevice"

struct UsbFnInterface;   /* opaque: not dereferenced on the exercised path */
typedef int32_t (*UsbFnPropCallback)(const struct UsbFnInterface *intf, const char *name, const char *value);

struct UsbFnRegistInfo {
    const char *name;
    const char *value;
    UsbFnPropCallback getProp;
    UsbFnPropCallback setProp;
};

struct UsbFnCfgPropMgr {          /* from usbfn_cfg_mgr.h:114 */
    const struct UsbFnInterface *intf;
    char name[MAX_LEN];
    char value[MAX_LEN];
    uint8_t isDevProp;
    UsbFnPropCallback getPropCallback;
    UsbFnPropCallback setPropCallback;
    struct DListHead entry;
};

/* ---- test doubles for OSAL / hilog / securec ---- */
static void *UsbFnMemCalloc(size_t size) { return calloc(1, size); }
static void UsbFnMemFree(void *p) { free(p); }
#define HDF_LOGE(...) ((void)0)
static int snprintf_s(char *dst, size_t size, size_t count, const char *fmt, ...)
{
    (void)count;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(dst, size, fmt, ap);
    va_end(ap);
    return n;
}
static int memcpy_s(void *dst, size_t dstSize, const void *src, size_t len)
{
    if (len > dstSize) { return -1; }
    memcpy(dst, src, len);
    return 0;
}

#endif
