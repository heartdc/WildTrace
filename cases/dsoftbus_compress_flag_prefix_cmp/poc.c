/* Reproduction driver for dsoftbus SetCompressFlag prefix comparison (CWE-697).
 *
 * Case: dsoftbus_compress_flag_prefix_cmp
 * Defect: foundation/communication/dsoftbus core/authentication/src/auth_session_json.c:2380-2398
 *     if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0)
 * strncmp is given strlen(compressCapa) — the peer-controlled string length —
 * instead of strlen(TRUE_STRING_TAG). Any prefix of "true", including the empty
 * string (n == 0, always equal), sets isRemoteSupportCompress = true.
 *
 * Same as tools/harness/repro/dsoftbus_compress_cmp/harness.c: SetCompressFlag
 * is included verbatim (extracted.inc), IsFeatureSupport is the upstream
 * implementation, LnnGetLocalNodeInfo/NodeInfo are doubles.
 *
 *   bash tools/harness/repro/dsoftbus_compress_cmp/build.sh            trigger
 *   bash tools/harness/repro/dsoftbus_compress_cmp/build.sh control    "true"/"false"
 */
/* Equivalent harness for dsoftbus SetCompressFlag length-from-peer comparison.
 *
 * Case: dsoftbus_auth_compress_flag_prefix_cmp
 * Defect: core/authentication/src/auth_session_json.c:2380-2398
 *     if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0)
 * The compared length is taken from compressCapa (the peer's JSON value), not
 * from the constant "true". Any prefix of "true" (including the empty string,
 * where strncmp compares 0 bytes and returns 0) is therefore accepted as
 * "remote supports compression".
 *
 * Reachable from the device-info exchange: the peer's JSON field
 * "supportInfoCompress" is parsed by OptString (auth_session_json.c:2561) and
 * handed to SetCompressFlag (2562).
 *
 * This harness includes SetCompressFlag verbatim (extracted.inc). LnnGetLocalNodeInfo
 * and the NodeInfo shape are doubles (shim.h); IsFeatureSupport is the upstream
 * implementation. The local node is given BIT_INFO_COMPRESS so that the flag
 * value under test is the comparison result itself.
 *
 *   ./build.sh            trigger: prefixes "t","tr","tru","" -> support=1 (expected 0)
 *   ./build.sh control    "true" -> 1, "false" -> 0, both as expected
 */
#include "shim.h"

static NodeInfo g_localNode;

const NodeInfo *LnnGetLocalNodeInfo(void)
{
    return &g_localNode;
}

#include "extracted.inc"

static int run_one(const char *compressCapa, int show)
{
    bool flag = false;
    int expect = (strcmp(compressCapa, TRUE_STRING_TAG) == 0) ? 1 : 0;
    SetCompressFlag(compressCapa, &flag);
    if (show) {
        printf("input=\"%s\" actual_support=%d expected=%d  %s\n",
               compressCapa, (int)flag, expect,
               ((int)flag == expect) ? "ok" : "MISMATCH");
    }
    return ((int)flag != expect);
}

int main(int argc, char **argv)
{
    int control = (argc > 1 && strcmp(argv[1], "control") == 0);

    /* local node advertises BIT_INFO_COMPRESS: flag==1 iff the comparison says
     * the remote also supports it. */
    g_localNode.feature = (1ULL << (unsigned)BIT_INFO_COMPRESS);
    printf("[run] local feature=0x%llx (BIT_INFO_COMPRESS=%d set)\n",
           (unsigned long long)g_localNode.feature, (int)BIT_INFO_COMPRESS);

    if (control) {
        int bad = 0;
        bad += run_one("true", 1);
        bad += run_one("false", 1);
        printf("[run] control mismatches=%d\n", bad);
        return bad ? 1 : 0;
    }

    int mism = 0;
    mism += run_one("t", 1);
    mism += run_one("tr", 1);
    mism += run_one("tru", 1);
    mism += run_one("", 1);
    mism += run_one("true", 1);
    mism += run_one("false", 1);
    printf("[run] trigger mismatches=%d (prefixes of \"true\" flip the flag)\n", mism);
    return mism ? 1 : 0;
}
