/* Reproduction driver for samgr_lite ParseSysCap free-then-read (CWE-416).
 *
 * Case: samgr_lite_syscap_uaf
 * Defect: systemabilitymgr_samgr_lite samgr_server/source/samgr_server.c:638-639
 *         if (VECTOR_Add(...) == INVALID_INDEX) {
 *             SAMGR_Free(impl);
 *             HILOG_ERROR(..., "system capability %s register failed!", impl->name);  // reads freed impl
 *             continue; }
 *
 * This file is the driver (same as tools/harness/repro/samgr_syscap/harness.c):
 * it includes OH's ParseSysCap body verbatim (parse_syscap_body.inc, lines
 * 594-645 of samgr_server.c) and links OH's own VECTOR code
 * (samgr/source/common.c). cJSON/hilog/securec are shims.
 *
 *   ./build.sh            trigger: inject the allocation failure -> ASan UAF
 *   ./build.sh control    no injection -> registration succeeds, exit 0
 *   (compile: cc -g -O1 -fsanitize=address -I<harness dir> harness.c common.c -o repro)
 */
/* Isolated reproduction of ParseSysCap's free-then-read.
 *
 * Everything that is OpenHarmony code here is verbatim from the tree:
 *   - parse_syscap_body.inc : samgr_server/source/samgr_server.c lines 594-642
 *   - common.c              : samgr/source/common.c (the real VECTOR_* code)
 * The cJSON tree, hilog and securec are test doubles (see cjson_shim.h).
 *
 * The failure branch only runs when VECTOR_Add cannot grow its array, which on
 * a healthy heap needs either 32,764 entries or a failed allocation. The
 * allocator below makes that allocation fail deterministically so the branch is
 * actually executed instead of merely being read.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "cjson_shim.h"
#include "memory_adapter.h"
#include "securec.h"

#define MAX_SYSCAP_NUM 512
#define MAX_SYSCAP_NAME_LEN 64
#define EC_SUCCESS 0

typedef struct SysCapImpl SysCapImpl;
struct SysCapImpl {
    char name[MAX_SYSCAP_NAME_LEN + 1];
    BOOL isRegister;
};

static struct {
    Vector sysCapabilitys;
} g_server;

static void *GetSysCapName(const void *element)
{
    return (void *)((const SysCapImpl *)element)->name;
}

/* ---- allocator with deterministic failure injection ---- */
int g_fail_size = -1;
int g_alloc_calls = 0;

void *SAMGR_Malloc(uint32 size)
{
    if (size == 0) {
        return NULL;
    }
    g_alloc_calls++;
    fprintf(stderr, "[alloc] #%d size=%u\n", g_alloc_calls, (unsigned)size);
    if (g_fail_size >= 0 && (int)size == g_fail_size) {
        fprintf(stderr, "[inject] refusing %u-byte allocation (call #%d)\n", size, g_alloc_calls);
        return NULL;
    }
    return malloc(size);
}

void SAMGR_Free(void *buffer)
{
    if (buffer == NULL) {
        return;
    }
    free(buffer);
}

/* ---- the JSON the server would have read from /system/etc/syscap.json ---- */
static CjNode g_reg;
static CjNode g_name = { CJ_STRING, "ohos.test.cap", "name", NULL, NULL };
static CjNode g_reg = { CJ_TRUE, NULL, "register-on-startup", NULL, NULL };
static CjNode g_item = { CJ_OBJECT, NULL, NULL, &g_name, NULL };
static CjNode g_arr = { CJ_ARRAY, NULL, "systemCapability", &g_item, NULL };
static CjNode g_root = { CJ_OBJECT, NULL, NULL, &g_arr, NULL };

static cJSON *GetJsonStream(void)
{
    g_name.next = &g_reg;      /* object members chain through next */
    g_root.child = &g_arr;
    return &g_root;
}

#include "parse_syscap_body.inc"

int main(int argc, char **argv)
{
    int control = (argc > 1 && strcmp(argv[1], "control") == 0);
    g_server.sysCapabilitys = VECTOR_Make((VECTOR_Key)GetSysCapName, (VECTOR_Compare)strcmp);
    /* VECTOR_Add's first growth asks for sizeof(void*) * GROW_STEP; refuse it so
     * the INVALID_INDEX branch runs on the very first capability.
     * control mode: no injection -> VECTOR_Add succeeds, branch never entered. */
    g_fail_size = control ? -1 : (int)(sizeof(void *) * 4);
    fprintf(stderr, "[run] ParseSysCap with growth allocation refused (size=%d)\n", g_fail_size);
    cJSON *dbgRoot = GetJsonStream();
    cJSON *dbgArr = cJSON_GetObjectItem(dbgRoot, "systemCapability");
    fprintf(stderr, "[dbg] root=%p arr=%p isArray=%d size=%d\n",
            (void *)dbgRoot, (void *)dbgArr, cJSON_IsArray(dbgArr),
            dbgArr ? cJSON_GetArraySize(dbgArr) : -1);
    ParseSysCap();
    fprintf(stderr, "[run] returned without a reported error\n");
    return 0;
}
