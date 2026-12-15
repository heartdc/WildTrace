/* --- verbatim from drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c --- */
static uint8_t IsPropRegisted(const struct UsbFnInterface *intf, const char *name)
{
    if (DListIsEmpty(&g_cfgEntry) == true) {
        return 0;
    }

    struct UsbFnCfgPropMgr *obj = NULL;
    struct UsbFnCfgPropMgr *temp = NULL;
    DLIST_FOR_EACH_ENTRY_SAFE(obj, temp, &g_cfgEntry, struct UsbFnCfgPropMgr, entry) {
        if (obj->intf && (obj->intf == intf) && strcmp(name, obj->name) == 0) {
            return 1;
        }
    }
    return 0;
}

/* --- verbatim from drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c --- */
static int32_t IsDevDescProp(const char *name)
{
    if (name == NULL) {
        return 0;
    }
    if ((strcmp(USBDEV_SUBCLASS, name) == 0) || (strcmp(DESC_TYPE, name) == 0) || (strcmp(USBDEV_CLASS, name) == 0) ||
        (strcmp(USBDEV_PROTOCOL, name) == 0) || (strcmp(USBDEV_MAXSIZE, name) == 0) ||
        (strcmp(USBDEV_MANUFACTURER, name) == 0) || (strcmp(USBDEV_PRODUCT, name) == 0) ||
        (strcmp(USBDEV_SERIALNUM, name) == 0) || (strcmp(USBDEV_NUMCFG, name) == 0) ||
        (strcmp(USBDEV_BCD, name) == 0) || (strcmp(USBDEV_VENDOR, name) == 0) ||
        (strcmp(USBDEV_IDPRODUCT, name) == 0) || (strcmp(USBDEV_BCDDEVICE, name) == 0)) {
        return 1;
    }
    return 0;
}

/* --- verbatim from drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c --- */
static struct UsbFnCfgPropMgr *UsbfnCfgMgrFindPropMgr(const struct UsbFnInterface *intf, const char *name)
{
    if (DListIsEmpty(&g_cfgEntry) == true) {
        return NULL;
    }

    struct UsbFnCfgPropMgr *obj = NULL;
    struct UsbFnCfgPropMgr *temp = NULL;
    DLIST_FOR_EACH_ENTRY_SAFE(obj, temp, &g_cfgEntry, struct UsbFnCfgPropMgr, entry) {
        if (obj->intf && (obj->intf == intf) && strcmp(name, obj->name) == 0) {
            return obj;
        }
    }
    return NULL;
}

/* --- verbatim from drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c --- */
static int32_t UsbFnCfgMgrCheckRegist(const struct UsbFnInterface *intf, const struct UsbFnRegistInfo *registInfo,
    uint8_t isDevProp, int32_t isRegist, struct UsbFnCfgPropMgr *fnCfgPropMgr)
{
    if (isRegist != 0) {
        if (isDevProp == 0) {
            return HDF_FAILURE;
        } else {
            fnCfgPropMgr = UsbfnCfgMgrFindPropMgr(intf, registInfo->name);
            if (fnCfgPropMgr == NULL) {
                HDF_LOGE("%{public}s:%{public}s not found", __func__, registInfo->name);
                return HDF_FAILURE;
            }
        }
    } else {
        fnCfgPropMgr = UsbFnMemCalloc(sizeof(struct UsbFnCfgPropMgr));
        if (fnCfgPropMgr == NULL) {
            HDF_LOGE("%{public}s:%{public}d UsbFnMemCalloc failed", __func__, __LINE__);
            return HDF_FAILURE;
        }
    }
    return HDF_SUCCESS;
}

/* --- verbatim from drivers/peripheral/usb/ddk/device/src/usbfn_cfg_mgr.c --- */
int32_t UsbFnCfgMgrRegisterProp(const struct UsbFnInterface *intf, const struct UsbFnRegistInfo *registInfo)
{
    if (intf == NULL || registInfo == NULL || registInfo->name == NULL) {
        return HDF_FAILURE;
    }
    if (g_cfgEntry.next == 0) {
        DListHeadInit(&g_cfgEntry);
    }

    struct UsbFnCfgPropMgr *fnCfgPropMgr = NULL;
    uint8_t isDevProp = (uint8_t)IsDevDescProp(registInfo->name);
    int32_t isRegist = IsPropRegisted(intf, registInfo->name);
    int32_t ret = UsbFnCfgMgrCheckRegist(intf, registInfo, isDevProp, isRegist, fnCfgPropMgr);
    if (ret != HDF_SUCCESS) {
        HDF_LOGE("%{public}s: UsbFnCfgMgrCheckRegist failed", __func__);
        return HDF_FAILURE;
    }
    fnCfgPropMgr->isDevProp = isDevProp;
    fnCfgPropMgr->intf = intf;
    ret = snprintf_s(fnCfgPropMgr->name, MAX_LEN, MAX_LEN - 1, "%s", registInfo->name);
    if (ret < 0) {
        HDF_LOGE("%{public}s: snprintf_s failed", __func__);
        if (isRegist == 0) {
            UsbFnMemFree(fnCfgPropMgr);
        }
        return HDF_FAILURE;
    }
    ret = snprintf_s(fnCfgPropMgr->value, MAX_LEN, MAX_LEN - 1, "%s", registInfo->value);
    if (ret < 0) {
        HDF_LOGE("%{public}s: snprintf_s failed", __func__);
        if (isRegist == 0) {
            UsbFnMemFree(fnCfgPropMgr);
        }
        return HDF_FAILURE;
    }
    fnCfgPropMgr->getPropCallback = registInfo->getProp;
    fnCfgPropMgr->setPropCallback = registInfo->setProp;
    if (isRegist == 0) {
        DListInsertTail(&fnCfgPropMgr->entry, &g_cfgEntry);
    }

    return HDF_SUCCESS;
}
