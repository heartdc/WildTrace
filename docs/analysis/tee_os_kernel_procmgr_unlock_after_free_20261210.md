# Candidate: OpenHarmony TEE OS procmgr 释放后解锁互斥量（UAF，正常路径必然命中）

Status: `candidate` → **第 38 条（2026-12-16 立）**：等价 ASan 复现已归档（`tools/harness/repro/tee_procmgr_wait/build.sh`，trigger=heap-use-after-free / control=ipc_return(-3) exit 0）；上游核对：gitcode tee_tee_os_kernel 6.0/7.0/master 均在位，4.1/5.0/5.1 发布清单无此组件。

## 一、缺陷

`tee_os_kernel` `user/system-services/system-servers/procmgr/procmgr.c`，`handle_wait`（181 行起）：

```c
/* 213 */
pthread_mutex_lock(&child->wait_lock);
if (READ_ONCE(child->state) == PROC_STATE_EXIT) {
    ...
    pthread_mutex_lock(&recycle_lock);
    list_del(&child->node);
    free_proc_node_resource(child);
    free(child);                                    /* 233：整块释放 */
    pthread_mutex_unlock(&recycle_lock);            /* 234 */
    pthread_mutex_unlock(&child->wait_lock);        /* 235：对已释放块内的互斥量解锁 */
    pthread_mutex_unlock(&client_proc->lock);
    ipc_return(ipc_msg, ret_pid);
}
```

`child` 是 `struct proc_node *`，`wait_lock` 是**内嵌**在该结构体里的 `pthread_mutex_t`（213 行加锁用的同一个地址）。第 233 行 `free(child)` 把整块还回分配器，第 235 行又在同一个地址上执行 `pthread_mutex_unlock`。

`free()` 在 ChCore/TEE 侧的分配器里会把空闲链表指针写进被释放块的头几个字节 —— 也就是说，解锁动作操作的是**可能已经被覆盖**的 `pthread_mutex_t`。

对比同一函数的 `else` 分支（238–241 行）是正确的：只在未释放时 `pthread_cond_wait(&child->wait_cv, &child->wait_lock)`。

## 二、为什么这不是「解锁一个即将销毁的锁」的常规写法

常规写法是先 `unlock` 再 `free`：

```c
pthread_mutex_unlock(&child->wait_lock);
free(child);
```

这里顺序反了。而且 213 行加锁、235 行解锁是配对的 —— 中间插入了 `free`，等于把「临界区」结束在了一块已经不属于自己的内存上。

`pthread_mutex_unlock` 不是只读：它要写 mutex 的 owner/state 字段，并（在需要时）通过 `sys_futex` 唤醒等待者。所以这是**对已释放内存的写**，不是读。

## 三、可达性：正常路径就会命中

这一点是与本轮其它候选的关键差别 —— 它不需要内存耗尽、不需要异常时序：

- `handle_wait` 是 procmgr 处理 `PROC_REQ_WAIT` IPC 的入口，也就是 `wait()` / `waitpid()` 的服务端实现。
- 进入 `READ_ONCE(child->state) == PROC_STATE_EXIT` 分支的条件是「被等待的子进程已经退出」—— 这正是 `wait()` 的**常规返回条件**，不是错误分支。
- 因此任何客户端进程对已退出的子进程调用 `wait()`，服务端就走到 233→235。

调用链：

```
客户端 TA / 进程  wait(pid)
  → IPC PROC_REQ_WAIT
  → procmgr handle_wait                    procmgr.c:181
  → 子进程已退出，命中 213 锁 + 214 分支
  → free(child)                            procmgr.c:233
  → pthread_mutex_unlock(&child->wait_lock) procmgr.c:235   ← 写已释放内存
```

## 四、影响

- 破坏 `procmgr` 的堆：`pthread_mutex_unlock` 写入已被分配器回收（并可能已被重新分配）的内存。轻则解锁无效、互斥量状态错乱（其它线程的 `wait` 可能永久阻塞或误唤醒），重则在下一次堆分配/释放时崩溃。
- `procmgr` 是 TEE 内的进程管理服务；它崩掉意味着 TEE 侧进程生命周期管理失效，属于 TEE 可用性问题。
- 不直接构成提权（不是任意写，写的是 mutex 结构），但在 TEE 这种「一个进程出错影响整机可信执行环境」的语境下，影响面比普通应用进程大。

## 五、为什么它不是误报

- 加锁与解锁用的是**同一个表达式** `&child->wait_lock`（213 / 235），中间 `free(child)` 释放了包含它的整块 —— 不存在「wait_lock 指向别处」的可能。
- `wait_lock` 是结构体成员，不是指针成员，不存在「释放的是另一个对象」的余地。
- 函数内没有任何地方在 235 行之前把 `child` 重新赋值。

## 六、建议修复

```c
pthread_mutex_lock(&recycle_lock);
list_del(&child->node);
free_proc_node_resource(child);
pthread_mutex_unlock(&recycle_lock);
pthread_mutex_unlock(&child->wait_lock);   /* 先解锁 */
free(child);                               /* 再释放 */
pthread_mutex_unlock(&client_proc->lock);
ipc_return(ipc_msg, ret_pid);
```

注意 `recycle_lock` 与 `wait_lock` 的相对顺序：把 `free` 移到两次 unlock 之后，同时保持 `recycle_lock` 先于 `wait_lock` 释放，避免引入新的锁序问题。

## 七、提交表单要点

| 字段 | 内容 |
|---|---|
| 仓库 / 构建提交 | `tee_os_kernel` @ `f4ef1db`（`!23 merge multicore into master`，manifest 同步分支 master） |
| 漏洞类型 | 内存破坏与执行类 / 释放后使用（UAF，写入） |
| CWE | CWE-416 |
| 受影响组件 | `user/system-services/system-servers/procmgr/procmgr.c`，`handle_wait` |
| 攻击面 | 任意 TEE 内进程对已退出子进程调用 `wait()`，经 IPC `PROC_REQ_WAIT` 进入 |
| 触发条件 | **正常路径**：子进程已退出（`PROC_STATE_EXIT`）即命中 |
| 影响 | procmgr 堆破坏；互斥量状态错乱 → 其它 `wait` 阻塞/误唤醒，或后续分配处崩溃 |
| 修复 | `free(child)` 移到两次 `pthread_mutex_unlock` 之后 |

## 八、发现方式与复算

全树扫描的 `P8_use_after_free` 在 `free(child)` 处命中（此前报告的是函数定义行，已修为报释放所在行）。

```bash
python -c "from pathlib import Path; from ohvul.autopilot import scan_p8; \
  print([ (f.file, f.line) for f in scan_p8(Path('D:/oh_full/base/tee/tee_os_kernel')) if f.severity=='high'])"
# [('user\\system-services\\system-servers\\procmgr\\procmgr.c', 233)]
```

## 九、需要如实标注的两点

1. 上游 `tee_os_kernel` 的 master 是否已修此问题，本轮未联网核对；提交前应在 gitee 上确认，避免与已修复版本重复。
2. 该文件头注释显示代码源自上海交大 IPADS 的 ChCore，`free_proc_node_resource` 的实现在别处（本仓 `proc_node.c` 一类），本轮只核对了 `free(child)` 与解锁的先后关系，未逐行核对资源释放函数本身。
