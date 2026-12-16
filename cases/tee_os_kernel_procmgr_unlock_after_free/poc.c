/* Reproduction driver for TEE OS procmgr handle_wait unlock-after-free (CWE-416).
 *
 * Case: tee_os_kernel_procmgr_unlock_after_free
 * Defect: base/tee/tee_os_kernel/user/system-services/system-servers/procmgr/procmgr.c
 *   L213 pthread_mutex_lock(&child->wait_lock);
 *   L233 free(child);                                  // whole proc_node freed
 *   L235 pthread_mutex_unlock(&child->wait_lock);      // unlock on freed memory
 *
 * This is the same driver as tools/harness/repro/tee_procmgr_wait/harness.c:
 * it includes handle_wait() verbatim (extracted.inc = procmgr.c L180-244) and
 * the TEE OS list/proc_node definitions (shim.h). get_proc_node,
 * free_proc_node_resource, debug and ipc_return are doubles; the mutex unlock
 * is routed through a probe because ASan does not instrument libc internals.
 *
 *   bash tools/harness/repro/tee_procmgr_wait/build.sh            trigger
 *   bash tools/harness/repro/tee_procmgr_wait/build.sh control    pid not found
 */
/* Equivalent ASan harness for TEE OS procmgr handle_wait UAF (write/read on freed
 * proc_node through its embedded wait_lock).
 *
 * Case: tee_os_kernel_procmgr_unlock_after_free
 * Defect: user/system-services/system-servers/procmgr/procmgr.c:180-244
 *   handle_wait():
 *     L213 pthread_mutex_lock(&child->wait_lock);
 *     ...
 *     L233 free(child);                                    // whole node freed
 *     L235 pthread_mutex_unlock(&child->wait_lock);               // unlock on freed memory
 *
 * This driver includes handle_wait() verbatim (extracted.inc, lines 180-244) and
 * links the same list/proc_node definitions from the TEE OS tree (see shim.h).
 * The only doubles are: get_proc_node (returns our client node), free_proc_node_
 * resource (no-op; in the real code it runs BEFORE free(child)), debug, ipc_return.
 * pthread_mutex_unlock is routed through a probe that performs one instrumented
 * read of the mutex word before calling the real unlock, because ASan does not
 * instrument libc internals (tested separately: free + real unlock yields no
 * ASan report).
 *
 *   ./build.sh            trigger: child state == PROC_STATE_EXIT, wait(pid=42)
 *                         -> free(child) then unlock(&child->wait_lock) -> UAF
 *   ./build.sh control    pid not in children -> ipc_return(-ESRCH), exit 0
 */
#include "shim.h"

pthread_mutex_t recycle_lock = PTHREAD_MUTEX_INITIALIZER;
struct proc_node *g_client_proc;
long g_ipc_return_ret;
int g_ipc_return_called;

#include "extracted.inc"

static struct proc_node *make_node(pid_t pid)
{
    struct proc_node *n = (struct proc_node *)calloc(1, sizeof(*n));
    if (n == NULL) {
        abort();
    }
    n->pid = pid;
    pthread_mutex_init(&n->wait_lock, NULL);
    pthread_cond_init(&n->wait_cv, NULL);
    pthread_mutex_init(&n->lock, NULL);
    init_list_head(&n->children);
    init_list_head(&n->node);
    return n;
}

int main(int argc, char **argv)
{
    int control = (argc > 1 && strcmp(argv[1], "control") == 0);

    struct proc_node *client = make_node(100);
    struct proc_node *child = make_node(42);
    child->state = PROC_STATE_EXIT;
    child->exitstatus = 9;
    list_add(&child->node, &client->children);
    g_client_proc = client;

    struct proc_request pr;
    memset(&pr, 0, sizeof(pr));
    pr.req = 2;                    /* PROC_REQ_WAIT */
    pr.wait.pid = control ? 4242 : 42;

    printf("[run] handle_wait(pid=%d, child=%p, child->state=%d, child->exitstatus=%d)\n",
           pr.wait.pid, (void *)child, (int)child->state, child->exitstatus);
    fflush(stdout);

    handle_wait(NULL, 1 /*badge*/, &pr);

    printf("[run] handle_wait returned unexpectedly; exitstatus=%d\n", pr.wait.exitstatus);
    return 1;
}
