#ifndef WT_GUARDED_HEAP_LINUX_H
#define WT_GUARDED_HEAP_LINUX_H

#include <stddef.h>

void *wt_guard_malloc(size_t size);
void wt_guard_free(void *pointer);
void *wt_guard_calloc(size_t count, size_t size);
void *wt_guard_realloc(void *pointer, size_t size);

#endif
