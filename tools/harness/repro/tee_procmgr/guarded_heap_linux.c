/* Linux guarded heap: freed blocks become PAGE_NOACCESS and are never reused.
 *
 * ASan cannot see this defect: the write happens inside glibc's
 * pthread_mutex_unlock, which ASan intercepts at the call boundary rather than
 * instrumenting the store. Giving every object its own page and revoking it on
 * free turns the store into a fault at the freed address instead.
 *
 * Build the code under test with
 *     -include guarded_heap_linux.h
 *     -Dmalloc=wt_guard_malloc -Dfree=wt_guard_free
 *     -Dcalloc=wt_guard_calloc -Drealloc=wt_guard_realloc
 * and link this file.
 */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "guarded_heap_linux.h"

#define WT_MAX_SLOTS 4096

static struct {
    void *base;
    size_t span;
} g_slots[WT_MAX_SLOTS];
static size_t g_slot_count;

static size_t page_size(void)
{
    static size_t cached;
    if (cached == 0) {
        cached = (size_t)sysconf(_SC_PAGESIZE);
    }
    return cached;
}

void *wt_guard_malloc(size_t size)
{
    if (size == 0) {
        return NULL;
    }
    size_t page = page_size();
    /* one page for the object, one guard page after it */
    size_t body = ((size + page - 1) / page) * page;
    size_t span = body + page;
    unsigned char *base = mmap(NULL, span, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        return NULL;
    }
    if (g_slot_count < WT_MAX_SLOTS) {
        g_slots[g_slot_count].base = base;
        g_slots[g_slot_count].span = span;
        g_slot_count++;
    }
    return base;
}

void wt_guard_free(void *pointer)
{
    if (pointer == NULL) {
        return;
    }
    size_t page = page_size();
    for (size_t i = 0; i < g_slot_count; i++) {
        if (g_slots[i].base == pointer) {
            /* revoke, keep the mapping: the address is never handed out again */
            mprotect(g_slots[i].base, g_slots[i].span, PROT_NONE);
            return;
        }
    }
    /* not ours (libc allocation): leave it alone */
    (void)page;
}

void *wt_guard_calloc(size_t count, size_t size)
{
    size_t total = count * size;
    void *p = wt_guard_malloc(total);
    if (p != NULL) {
        memset(p, 0, total);
    }
    return p;
}

void *wt_guard_realloc(void *pointer, size_t size)
{
    if (pointer == NULL) {
        return wt_guard_malloc(size);
    }
    void *fresh = wt_guard_malloc(size);
    if (fresh != NULL) {
        memcpy(fresh, pointer, size);   /* best effort */
        wt_guard_free(pointer);
    }
    return fresh;
}
