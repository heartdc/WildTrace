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
