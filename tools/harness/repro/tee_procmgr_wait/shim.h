/* Minimal stand-ins for the TEE OS procmgr handle_wait harness.
 *
 * What is OpenHarmony (actually the ChCore-derived TEE OS) code, verbatim:
 *   - extracted.inc : handle_wait(), lines 180-244 of
 *                     user/system-services/system-servers/procmgr/procmgr.c
 *                     (copied line for line, LF endings)
 *   - struct list_head + init_list_head / list_add / list_del / container_of /
 *     for_each_in_list: copied from chcore/container/list.h
 *   - struct proc_node / enum proc_state: copied from procmgr/include/proc_node.h
 *                     (the #ifdef CHCORE_OH_TEE fields are omitted; they are not
 *                      touched by handle_wait)
 *   - struct proc_request (wait member): copied from chcore-internal/procmgr_defs.h
 * Everything else (get_proc_node, free_proc_node_resource, debug, ipc_return,
 * recycle_lock init, the pthread_mutex_unlock probe) is a test double.
 */
#ifndef WT_TEE_PROCMGR_SHIM_H
#define WT_TEE_PROCMGR_SHIM_H

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

typedef uint32_t badge_t;
typedef uint32_t cap_t;
typedef uint64_t u64;

#define READ_ONCE(t) (*(volatile typeof((t)) *)(&(t)))

/* ---- chcore/container/list.h (verbatim except comments) ---- */
struct list_head {
    struct list_head *prev;
    struct list_head *next;
};

static inline void init_list_head(struct list_head *list)
{
    list->next = list;
    list->prev = list;
}

static inline void list_add(struct list_head *new_node, struct list_head *head)
{
    new_node->next = head->next;
    new_node->prev = head;
    head->next->prev = new_node;
    head->next = new_node;
}

static inline void list_del(struct list_head *node)
{
    node->prev->next = node->next;
    node->next->prev = node->prev;
}

#define container_of(ptr, type, field) \
    ((type *)((char *)(ptr) - (uintptr_t)(&(((type *)(0))->field))))

#define for_each_in_list(elem, type, field, head)        \
    for (elem = container_of((head)->next, type, field); \
         &((elem)->field) != (head);                     \
         elem = container_of(((elem)->field).next, type, field))

/* ---- procmgr/include/proc_node.h ---- */
struct hlist_node {
    struct hlist_node *next, **pprev;
};

enum proc_state {
    PROC_STATE_INIT = 1,
    PROC_STATE_RUNNING,
    PROC_STATE_EXIT,
    PROC_STATE_MAX
};

struct proc_node {
    char *name;
    cap_t proc_cap;
    cap_t proc_mt_cap;
    pid_t pid;
    u64 pcid;
    badge_t badge;
    enum proc_state state;
    pthread_mutex_t wait_lock;
    pthread_cond_t wait_cv;
    int exitstatus;

    struct proc_node *parent;
    pthread_mutex_t lock;
    struct list_head children;
    struct list_head node;

    struct hlist_node hash_node;

    size_t stack_size;
};

/* ---- chcore-internal/procmgr_defs.h (only the member handle_wait uses) ---- */
struct proc_request {
    int req;
    union {
        struct {
            pid_t pid;
            int exitstatus;
        } wait;
    };
};

typedef struct {
    long ret;
} ipc_msg_t;

/* ---- test doubles ---- */
extern pthread_mutex_t recycle_lock;
extern struct proc_node *g_client_proc;
extern long g_ipc_return_ret;
extern int g_ipc_return_called;

static inline struct proc_node *get_proc_node(badge_t client_badge)
{
    (void)client_badge;
    return g_client_proc;
}

/* Real function removes the node from the badge/pid hash tables and frees the
 * pid/pcid ids (proc_node.c:185). None of that changes the free-vs-unlock
 * order, and it all happens BEFORE free(child), so a no-op double is enough. */
static inline void free_proc_node_resource(struct proc_node *proc)
{
    (void)proc;
}

static inline void wt_debug(const char *fmt, ...)
{
    (void)fmt;
}
#define debug(...) wt_debug(__VA_ARGS__)

/* _Noreturn in chcore/ipc.h:130 */
static inline void ipc_return(ipc_msg_t *ipc_msg, long ret)
{
    g_ipc_return_ret = ret;
    g_ipc_return_called = 1;
    (void)ipc_msg;
    printf("[run] ipc_return(ret=%ld)\n", ret);
    fflush(stdout);
    exit(0);
}

/* The real pthread_mutex_unlock reads and writes the mutex word (owner / futex
 * state) before waking waiters. ASan does not instrument libc internals, so a
 * plain free() + pthread_mutex_unlock() is invisible to it (measured: no report).
 * This double performs one instrumented read of the same mutex word and then
 * calls the real unlock, which lets ASan observe the access the real unlock
 * would make. The (pthread_mutex_unlock) form avoids re-expanding the macro. */
static inline int wt_pthread_mutex_unlock(pthread_mutex_t *mutex)
{
    volatile int *word = (volatile int *)mutex;
    int before = *word;            /* the access real unlock makes */
    int rc = (pthread_mutex_unlock)(mutex);
    (void)before;
    return rc;
}
#define pthread_mutex_unlock(m) wt_pthread_mutex_unlock(m)

#endif
