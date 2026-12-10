/* Minimal stand-ins for the headers ParseSysCap pulls in.
 *
 * Only the pieces the extracted function body touches are provided. The vector
 * implementation (common.c) and the function body (parse_syscap_body.inc) are
 * copied verbatim from the OpenHarmony tree; everything here is a test double
 * for cJSON, hilog and securec, which are not needed to observe the defect.
 */
#ifndef WT_SHIM_H
#define WT_SHIM_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t uint32;
typedef int32_t int32;
typedef int BOOL;
#define TRUE 1
#define FALSE 0
#define EC_SUCCESS 0
#define INVALID_INDEX (-1)
#define MAX_SYSCAP_NUM 512
#define MAX_SYSCAP_NAME_LEN 64

/* ---- cJSON model: just enough shape to carry one array of objects ---- */
typedef enum { CJ_NULL, CJ_FALSE, CJ_TRUE, CJ_STRING, CJ_OBJECT, CJ_ARRAY } CjType;

typedef struct CjNode CjNode;
struct CjNode {
    CjType type;
    char *valuestring;
    const char *key;      /* set on object members */
    CjNode *child;        /* first child (array element or object member) */
    CjNode *next;         /* next sibling */
};

typedef CjNode cJSON;

static inline int cJSON_IsArray(const cJSON *n) { return n && n->type == CJ_ARRAY; }
static inline int cJSON_IsObject(const cJSON *n) { return n && n->type == CJ_OBJECT; }
static inline int cJSON_IsString(const cJSON *n) { return n && n->type == CJ_STRING; }
static inline int cJSON_IsBool(const cJSON *n) { return n && (n->type == CJ_TRUE || n->type == CJ_FALSE); }
static inline int cJSON_IsTrue(const cJSON *n) { return n && n->type == CJ_TRUE; }
static inline char *cJSON_GetStringValue(const cJSON *n) { return n ? n->valuestring : NULL; }

static inline int cJSON_GetArraySize(const cJSON *n)
{
    int c = 0;
    for (const cJSON *p = n ? n->child : NULL; p; p = p->next) {
        c++;
    }
    return c;
}

static inline cJSON *cJSON_GetArrayItem(const cJSON *n, int i)
{
    cJSON *p = n ? n->child : NULL;
    while (p && i-- > 0) {
        p = p->next;
    }
    return p;
}

static inline cJSON *cJSON_GetObjectItem(const cJSON *n, const char *key)
{
    for (cJSON *p = n ? n->child : NULL; p; p = p->next) {
        if (p->key && strcmp(p->key, key) == 0) {
            return p;
        }
    }
    return NULL;
}

static inline void cJSON_Delete(cJSON *n) { (void)n; }

/* ---- hilog / securec ---- */
#define HILOG_MODULE_SAMGR 0
#define HILOG_ERROR(mod, fmt, ...) fprintf(stderr, "[E] " fmt "\n", ##__VA_ARGS__)
#define HILOG_WARN(mod, fmt, ...)  fprintf(stderr, "[W] " fmt "\n", ##__VA_ARGS__)

static inline int strcpy_s(char *dst, size_t dstMax, const char *src)
{
    if (dst == NULL || src == NULL || dstMax == 0) {
        return -1;
    }
    size_t n = strlen(src);
    if (n + 1 > dstMax) {
        return -1;
    }
    memcpy(dst, src, n + 1);
    return 0;
}

static inline int memcpy_s(void *dst, size_t dstMax, const void *src, size_t count)
{
    if (dst == NULL || src == NULL || count > dstMax) {
        return -1;
    }
    memcpy(dst, src, count);
    return 0;
}

/* ---- allocator with deterministic failure injection ---- */
extern int g_fail_size;     /* return NULL for allocations of exactly this size */
extern int g_alloc_calls;

void *SAMGR_Malloc(uint32 size);
void SAMGR_Free(void *buffer);

/* ---- structures the function body needs ---- */
typedef struct SysCapImpl SysCapImpl;
struct SysCapImpl {
    char name[MAX_SYSCAP_NAME_LEN + 1];
    BOOL isRegister;
};

typedef struct Server {
    void *sysCapabilitys[8];   /* opaque; only its address is taken below */
} Server;

#endif /* WT_SHIM_H */
