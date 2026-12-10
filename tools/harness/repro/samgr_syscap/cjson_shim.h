/* Test doubles for the three headers ParseSysCap needs that are not part of
 * this reproduction: cJSON, hilog and securec. The vector implementation
 * (common.c) and the function body (parse_syscap_body.inc) are the real files
 * from the OpenHarmony tree, unmodified.
 */
#ifndef WT_CJSON_SHIM_H
#define WT_CJSON_SHIM_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- cJSON: just enough shape to carry one array of objects ---- */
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

/* ---- hilog ---- */
#define HILOG_MODULE_SAMGR 0
#define HILOG_ERROR(mod, fmt, ...) fprintf(stderr, "[E] " fmt "\n", ##__VA_ARGS__)
#define HILOG_WARN(mod, fmt, ...)  fprintf(stderr, "[W] " fmt "\n", ##__VA_ARGS__)

#endif /* WT_CJSON_SHIM_H */
