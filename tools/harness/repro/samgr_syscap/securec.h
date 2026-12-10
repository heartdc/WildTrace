#ifndef WT_SECUREC_H
#define WT_SECUREC_H
/* Stand-in for securec: the two bounds-checked copies common.c calls. */
#include <stddef.h>
#include <string.h>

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
#endif
