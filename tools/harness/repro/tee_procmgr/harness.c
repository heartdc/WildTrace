/* Isolated reproduction of procmgr's unlock-after-free.
 *
 * handle_wait_frag.inc is lines 213-237 of
 *   tee_os_kernel/user/system-services/system-servers/procmgr/procmgr.c
 * copied verbatim. Everything else here is a stub for the TEE OS scheduler,
 * IPC and list primitives, which are not needed to observe the defect: the
 * fragment frees `child` and then unlocks a mutex embedded in that block.
 *
 * The trigger is the ordinary return path - the waited-for process has already
 * exited - so nothing has to be forced.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROC_STATE_EXIT 3
#define READ_ONCE(x) (x)

struct list_head {
    struct list_head *prev;
    struct list_head *next;
};

struct proc_node {
    struct list_head node;
    int pid;
    int state;
    int exitstatus;
    pthread_mutex_t lock;
    pthread_mutex_t wait_lock;
    pthread_cond_t wait_cv;
};

struct wait_args {
    struct {
        int pid;
        int exitstatus;
    } wait;
};

struct proc_node *client_proc;
pthread_mutex_t recycle_lock = PTHREAD_MUTEX_INITIALIZER;

static void list_del(struct list_head *entry)
{
    entry->prev->next = entry->next;
    entry->next->prev = entry->prev;
}

/* Stands in for the TEE-side resource teardown; irrelevant to the defect. */
static void free_proc_node_resource(struct proc_node *node)
{
    (void)node;
}

#define debug(...) fprintf(stderr, "[dbg] " __VA_ARGS__)

struct fragment_result {
    int ret_pid;
};

static int run_fragment(struct proc_node *child, struct wait_args *pr,
                        void *ipc_msg, struct fragment_result *out)
{
    int ret_pid = -1;
#define ipc_return(msg, val) do { (void)(msg); out->ret_pid = (val); return (val); } while (0)

#include "handle_wait_frag.inc"
        }   /* closes the `if (state == PROC_STATE_EXIT)` opened in the fragment;
             * the original's `else` branch is not part of this reproduction */

#undef ipc_return
    out->ret_pid = ret_pid;
    return ret_pid;
}

int main(void)
{
    struct proc_node *child = calloc(1, sizeof(*child));
    if (child == NULL) {
        return 1;
    }
    child->pid = 42;
    child->state = PROC_STATE_EXIT;      /* the child has exited: normal path */
    child->exitstatus = 7;
    pthread_mutex_init(&child->wait_lock, NULL);
    pthread_cond_init(&child->wait_cv, NULL);
    child->node.prev = &child->node;      /* self-linked: list_del is a no-op */
    child->node.next = &child->node;

    client_proc = calloc(1, sizeof(*client_proc));
    pthread_mutex_init(&client_proc->wait_lock, NULL);
    client_proc->node.prev = &client_proc->node;
    client_proc->node.next = &client_proc->node;

    struct wait_args args = { .wait = { .pid = 42, .exitstatus = 0 } };
    struct fragment_result res = { .ret_pid = -1 };

    fprintf(stderr, "[run] handle_wait, child already exited (pid=%d)\n", child->pid);
    int ret = run_fragment(child, &args, NULL, &res);
    fprintf(stderr, "[run] returned pid=%d exitstatus=%d\n", ret, args.wait.exitstatus);
    return 0;
}
