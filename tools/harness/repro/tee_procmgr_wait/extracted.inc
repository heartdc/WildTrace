/* --- verbatim from tee_os_kernel user/system-services/system-servers/procmgr/procmgr.c (180-244), master f4ef1db --- */
static void handle_wait(ipc_msg_t *ipc_msg, badge_t client_badge,
                        struct proc_request *pr)
{
    struct proc_node *client_proc;
    struct proc_node *child;
    struct proc_node *proc;
    pid_t ret_pid;

    /* Get client_proc */
    client_proc = get_proc_node(client_badge);
    assert(client_proc);

    while (1) {
        /* Use a lock to synsynchronize this function and del_proc_node */
        pthread_mutex_lock(&client_proc->lock);
        child = NULL;
        for_each_in_list (
            proc, struct proc_node, node, &client_proc->children) {
            if (proc->pid == pr->wait.pid || pr->wait.pid == -1) {
                child = proc;
                break;
            }
        }

        if (!child || (child->pid != pr->wait.pid && pr->wait.pid != -1)) {
            /* wrong pid */
            pthread_mutex_unlock(&client_proc->lock);
            ipc_return(ipc_msg, -ESRCH);
        }

        /* Found. */
        debug("Found process with pid=%d proc=%p\n", pr->wait.pid, child);

        pthread_mutex_lock(&child->wait_lock);
        if (READ_ONCE(child->state) == PROC_STATE_EXIT) {
            /*
             * The exit status has been set but the node
             * has not been removed from its parent process`s
             * child list.
             */
            debug("Process (pid=%d, proc=%p) exits with %d\n",
                  pr->wait.pid,
                  child,
                  child->exitstatus);
            pr->wait.exitstatus = child->exitstatus;
            ret_pid = child->pid;
            /*
             * Delete the child node from the children list of
             * parent. and recycle the proc node of child.
             */
            pthread_mutex_lock(&recycle_lock);
            list_del(&child->node);
            free_proc_node_resource(child);
            free(child);
            pthread_mutex_unlock(&recycle_lock);
            pthread_mutex_unlock(&child->wait_lock);
            pthread_mutex_unlock(&client_proc->lock);
            ipc_return(ipc_msg, ret_pid);
        } else {
            pthread_mutex_unlock(&client_proc->lock);
            pthread_cond_wait(&child->wait_cv, &child->wait_lock);
            pthread_mutex_unlock(&child->wait_lock);
        }
    }
}
