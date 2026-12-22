# 工单 04/43：tee_os_kernel_procmgr_unlock_after_free

## 漏洞名称
base/tee/tee_os_kernel tee_os_kernel_procmgr_unlock_after_free（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 释放后使用（CWE-416）

## 一、受影响的系统版本或硬件信息
组件：base/tee/tee_os_kernel
影响分支：OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/tee_os_kernel_procmgr_unlock_after_free/case.json）

## 二、漏洞影响
严重程度：High（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H 7.1）
定级理由：TEE OS procmgr 的 handle_wait 在正常等待路径（子进程已退出）先 free(child) 再 pthread_mutex_unlock(&child->wait_lock)：unlock 要读写已释放块内的 mutex 字（owner/futex 状态），属对已释放堆的写。AC:L（无竞争、无注入），TEE 内进程管理服务堆破坏；未证明代码执行，故 C:N / I:H / A:H = 7.1。



## 三、漏洞技术细节
tee_os_kernel_procmgr_unlock_after_free

任意 TEE 进程对已经退出的子进程调用 wait()/waitpid()：procmgr 的 handle_wait 里 child->state == PROC_STATE_EXIT 为真（这是 wait 的常规返回条件），执行 free(child) 后再 pthread_mutex_unlock(&child->wait_lock)。无需错误注入或竞态。

源码定位：user/system-services/system-servers/procmgr/procmgr.c:180-244（handle_wait）；user/system-services/system-servers/procmgr/procmgr.c:213（pthread_mutex_lock(&child->wait_lock)）；user/system-services/system-servers/procmgr/procmgr.c:233（free(child)）；user/system-services/system-servers/procmgr/procmgr.c:235（pthread_mutex_unlock(&child->wait_lock)）；user/system-services/system-servers/procmgr/procmgr.c:343-344（case PROC_REQ_WAIT → handle_wait）；user/system-services/system-servers/procmgr/include/proc_node.h:40-63（wait_lock 为 proc_node 内嵌成员）

候选文档 docs/analysis/tee_os_kernel_procmgr_unlock_after_free_20261210.md（原记'上游是否已修未核对'）；本轮核对：gitcode tee_tee_os_kernel 的 6.0/6.1/7.0/master 分支均在位，4.1/5.0/5.1 发布清单无此组件。立为第 38 条。等价 ASan 需解锁替身（ASan 不查 libc 内部），已在 runtime_evidence.scope 如实标注。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/tee_procmgr_wait/build.sh          # trigger -> ASan heap-use-after-free；bash tools/harness/repro/tee_procmgr_wait/build.sh control  # pid not found -> ipc_return(-3), exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/tee_procmgr_wait/build.sh：host cc -O1 + ASan，harness.c 含 extracted.inc（handle_wait 逐字，procmgr.c:180-244）+ shim.h（list_head/list_del/for_each_in_list 取自 chcore/container/list.h；proc_node/proc_state 取自 procmgr/include/proc_node.h；proc_request.wait 取自 procmgr_defs.h；get_proc_node/free_proc_node_resource/debug/ipc_return 为桩）；另有 2026-12-10 受保护堆路线 tools/harness/repro/tee_procmgr/（handle_wait_frag.inc=procmgr.c:213-237 逐字 + guarded_heap_linux.c，free 时 mprotect(PROT_NONE)）",
 "command": "bash tools/harness/repro/tee_procmgr_wait/build.sh [control]",
 "observed": "trigger（child->state=PROC_STATE_EXIT, pid=42）：ASan heap-use-after-free on 0x5110000001a8（240 字节堆块内偏移 40 = wait_lock 字段，harness 结构布局），READ of size 4；#0 wt_pthread_mutex_unlock shim.h:164 → #1 handle_wait extracted.inc:57（= procmgr.c:235），freed by handle_wait extracted.inc:55（= procmgr.c:233 free(child)）；trigger_exit=1。control（pid=4242 不在 child 链表）：走 !child 分支，ipc_return(-3)，control_exit=0。 另（受保护堆路线，2026-12-10 两轮、2026-12-16 复跑仍 SIGSEGV）：gdb #0 ___pthread_mutex_unlock (mutex=0x7ffff7fb9048) ← #1 run_fragment handle_wait_frag.inc:23（= procmgr.c:235），互斥量地址落在被撤

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
把 free(child) 移到 pthread_mutex_unlock(&child->wait_lock) 之后（补丁放在 unlock(&client_proc->lock) 之前）；保持 recycle_lock 先于 wait_lock 的释放顺序。见 cases/tee_os_kernel_procmgr_unlock_after_free/patch.diff（镜像 patches/tee_os_kernel_procmgr_unlock_after_free.patch）。

补丁：cases/tee_os_kernel_procmgr_unlock_after_free/patch.diff（对 OpenHarmony 树 git apply --check 通过）
