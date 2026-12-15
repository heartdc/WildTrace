/* Minimal stand-ins for the audio USB mixer harness.
 *
 * Verbatim from OpenHarmony:
 *   - extracted.inc : UsbBuildMixerUnitCtlInitKcontrol (L1647-1659) and
 *                     AudioUsbBuildMixerUnitCtl (L1661-1714) copied as-is from
 *                     drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c
 *   - struct definitions below are copied from the same file (UsbMixerElemList,
 *     UsbMixerInterface, UsbMixerElemInfo, UsbMixerNameMap, MixerUnitCtlParam)
 *     and from audio_control.h / audio_host.h / audio_usb_linux.h for the
 *     fields the two functions touch.
 * Everything else (OSAL allocation, audio core calls, logging) is a stub.
 */
#ifndef WT_AUDIO_USB_MIXER_SHIM_H
#define WT_AUDIO_USB_MIXER_SHIM_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KCTL_NAME_LEN 64

/* dlist (same definitions as hdf_dlist.h) */
struct DListHead { struct DListHead *next; struct DListHead *prev; };
static inline void DListHeadInit(struct DListHead *head)
{
    head->next = head;
    head->prev = head;
}
static inline void DListInsertHead(struct DListHead *entry, struct DListHead *head)
{
    entry->next = head->next;
    entry->prev = head;
    head->next->prev = entry;
    head->next = entry;
}

/* ---- structs from audio_usb_mixer.c ---- */
struct AudioUsbDriver {            /* audio_usb_linux.h:122 — only the field used here */
    struct AudioCard *audioCard;
};
struct AudioCard {
    int32_t sapmComponentsNum;
    struct DListHead list;
    struct DListHead controls;
};

struct UsbMixerElemList {
    struct UsbMixerInterface *mixer;
    struct UsbMixerElemList *nextIdElem;
    uint32_t id;
    bool isStdInfo;
};

struct UsbMixerInterface {
    struct AudioUsbDriver *audioUsbDriver;
    void *hostIf;
    uint32_t ignoreCtlError;
    void *urb;
    struct UsbMixerElemList **idElems;
    void *rcSetupPacket;
    bool disconnected;
    void (*PrivateFree)(struct UsbMixerInterface *mixer);
    int32_t protocol;
    void *rcUrb;
};

struct UsbMixerElemInfo {
    struct UsbMixerElemList head;
    uint32_t control;
    uint32_t cmask;
    uint32_t idxOff;
    uint32_t chReadOnly;
    uint32_t masterReadOnly;
    int32_t channels;
    int32_t valType;
    int32_t min, max, res;
    int32_t dBMin, dBMax;
    void *privateData;
};

struct UsbMixerDBMap;
struct UsbMixerNameMap {
    int32_t id;
    const char *name;
    int32_t control;
    const struct UsbMixerDBMap *dB;
};

struct MixerUnitCtlParam {
    int32_t numOuts;
    int32_t itemChannels;
};

enum AudioUsbMixerType {            /* audio_usb_mixer.c:77 */
    USB_MIXER_BOOLEAN = 0,
    USB_MIXER_INV_BOOLEAN,
    USB_MIXER_S8,
    USB_MIXER_U8,
    USB_MIXER_S16,
    USB_MIXER_U16
};

struct UsbAudioTerm;                 /* opaque: not dereferenced here */
struct uac_mixer_unit_descriptor;    /* opaque: passed to uac_mixer_unit_bmControls */

struct UsbMixerBuild {
    struct AudioUsbDriver *audioUsbDriver;
    struct UsbMixerInterface *mixer;
    void *buffer;
    uint32_t bufLen;
    uint8_t unitBitMap[32];
    uint8_t termBitMap[32];
    struct UsbAudioTerm *oterm;
    const struct UsbMixerNameMap *map;
    const void *selectorMap;
};

struct AudioKcontrol {              /* audio_control.h:80 */
    char *name;
    int32_t iface;
    void *Info;
    void *Get;
    void *Set;
    void *privateData;
    void *pri;
    unsigned long privateValue;
    struct DListHead list;
};

/* ---- stubs for OSAL / audio core / helpers (never the point of the test) ---- */
static void *OsalMemCalloc(size_t size) { return calloc(1, size); }
static void OsalMemFree(void *p) { free(p); }

static const struct UsbMixerNameMap *AudioUsbFindMap(const struct UsbMixerNameMap *m, int32_t unitId, int32_t control)
{
    (void)m; (void)unitId; (void)control;
    return NULL;                     /* state->map is zeroed in the real path */
}
static void AudioUsbMixerElemInitStd(struct UsbMixerElemList *list, struct UsbMixerInterface *mixer, int32_t unitId)
{
    (void)list; (void)mixer; (void)unitId;
}
static uint8_t *uac_mixer_unit_bmControls(void *desc, int32_t protocol)
{
    (void)desc; (void)protocol;
    return NULL;
}
static int32_t AudioUsbCheckMatrixBitmap(const uint8_t *bmap, int32_t itemChannels, int32_t outChannel, int32_t numOuts)
{
    (void)bmap; (void)itemChannels; (void)outChannel; (void)numOuts;
    return 0;
}
static int32_t AudioUsbCtlGetMinMaxVal(struct UsbMixerElemInfo *e, int32_t def, struct AudioKcontrol *k)
{
    (void)e; (void)def; (void)k;
    return 0;
}
static int32_t AudioUsbCheckMappedName(const struct UsbMixerNameMap *m, char *buf, int32_t bufLen)
{
    (void)m; (void)buf; (void)bufLen;
    return 0;
}
static int32_t AudioUsbGetTermName(struct AudioUsbDriver *d, struct UsbAudioTerm *t, uint8_t *name, int32_t maxLen, int32_t termOnly)
{
    (void)d; (void)t; (void)name; (void)maxLen; (void)termOnly;
    return 0;
}
static size_t AudioUsbAppendCtlName(struct AudioKcontrol *k, const char *str, int32_t size)
{
    (void)k; (void)str; (void)size;
    return 0;
}
static struct AudioKcontrol *AudioAddControl(const struct AudioCard *card, const struct AudioKcontrol *ctl)
{
    (void)card; (void)ctl;
    return NULL;
}
static int sprintf_s(char *buf, size_t size, const char *fmt, ...)
{
    (void)buf; (void)size; (void)fmt;
    return -1;
}

#define AUDIO_DRIVER_LOG_ERR(...) ((void)0)
#define AUDIO_DEVICE_LOG_ERR(...) ((void)0)

#endif
