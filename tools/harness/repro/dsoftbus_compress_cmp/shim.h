/* Minimal stand-ins for the dsoftbus SetCompressFlag harness.
 *
 * What is OpenHarmony code:
 *   - extracted.inc : SetCompressFlag, core/authentication/src/auth_session_json.c
 *                     lines 2380-2398 (copied verbatim, LF endings)
 *   - IsFeatureSupport below: copied from
 *                     core/bus_center/lnn/net_ledger/common/src/lnn_feature_capability.c:45-48
 *   - BIT_INFO_COMPRESS value: from
 *                     interfaces/kits/lnn/lnn_feature_capability_struct.h (enum order)
 *   - TRUE_STRING_TAG: auth_session_json.c:185
 * Everything else (LnnGetLocalNodeInfo, NodeInfo shape, AUTH_LOGD) is a test double;
 * SetCompressFlag only reads node->feature and calls IsFeatureSupport / strncmp.
 */
#ifndef WT_DSOFTBUS_COMPRESS_SHIM_H
#define WT_DSOFTBUS_COMPRESS_SHIM_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TRUE_STRING_TAG "true"

/* interfaces/kits/lnn/lnn_feature_capability_struct.h */
typedef enum {
    BIT_WIFI_P2P_REUSE = 1,
    BIT_BR_DUP,
    BIT_WIFI_DIRECT_TLV_NEGOTIATION,
    BIT_META_NODE_CAPABILITY,
    BIT_INFO_COMPRESS,
} FeatureCapability;

/* lnn_feature_capability.c:45-48 verbatim */
static inline bool IsFeatureSupport(uint64_t feature, FeatureCapability capaBit)
{
    return ((feature & (1 << (uint64_t)capaBit)) != 0);
}

/* NodeInfo (interfaces/kits/lnn/lnn_node_info_struct.h:213 has "uint64_t feature;").
 * Only the feature member is touched by SetCompressFlag. */
typedef struct {
    uint64_t feature;
} NodeInfo;

#define AUTH_LOGD(...) ((void)0)

#endif
