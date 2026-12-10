# 两条函数级运行复现（2026-12-10）

本轮新增两条**运行级**证据，均在本机 WSL Ubuntu 24.04（gcc 13.3 / gdb 15.1）上实跑。先把口径说清楚：这两条是**函数级隔离复现**，不是真库级——被测函数体逐行取自官方树，但依赖用测试桩替代，未链接 OpenHarmony 构建出的 `.so`。报告里「真库级 SIGSEGV 4 项」的计数不因此改变。

## 一、samgr_lite `ParseSysCap`：ASan 报 heap-use-after-free

**被测代码**：`foundation/systemabilitymgr/samgr_lite/samgr_server/source/samgr_server.c` 第 594–645 行，逐行取出为 `parse_syscap_body.inc`；向量实现直接用同仓 `samgr/source/common.c` 原件，未改一行。

**缺陷**：

```c
637        if (VECTOR_Add(&(g_server.sysCapabilitys), impl) == INVALID_INDEX) {
638            SAMGR_Free(impl);
639            HILOG_ERROR(HILOG_MODULE_SAMGR, "system capability %s register failed!", impl->name);
640            continue;
641        }
```

释放后仍在日志里读 `impl->name`。

**触发条件**：`VECTOR_Add` 扩容失败。健康堆上这需要 32,764 个系统能力，或一次失败的分配。复现用注入式分配器，只拒绝 32 字节（即 `sizeof(void*) * GROW_STEP`，向量首次扩容）的申请，其余照常走 `malloc`：

```
[alloc] #1 size=72      ← SysCapImpl，放行
[alloc] #2 size=32      ← 向量扩容，拒绝
[inject] refusing 32-byte allocation (call #2)
=================================================================
ERROR: AddressSanitizer: heap-use-after-free ... READ of size 2
    #3 ParseSysCap  parse_syscap_body.inc:46        ← 源码 639 行
freed by thread T0 here:
    #2 ParseSysCap  parse_syscap_body.inc:45        ← 源码 638 行
0x...090 is located 0 bytes inside of 72-byte region
```

行号映射是算术的：`.inc` 第 n 行 = 源码第 593+n 行。45→638（`SAMGR_Free`），46→639（读 `impl->name`）。

两轮输出除 PID 外逐字节一致。完整输出见 `evidence_asan.txt`。

## 二、TEE OS `handle_wait`：解锁已释放的互斥量，SIGSEGV

**被测代码**：`base/tee/tee_os_kernel/user/system-services/system-servers/procmgr/procmgr.c` 第 213–237 行，逐行取出为 `handle_wait_frag.inc`。

**缺陷**：

```c
232            free_proc_node_resource(child);
233            free(child);
234            pthread_mutex_unlock(&recycle_lock);
235            pthread_mutex_unlock(&child->wait_lock);   ← 对已释放块内嵌互斥量解锁
```

**触发条件**：不需要任何注入——`wait()` 的子进程已退出即可，是常规返回路径。

**为什么不用 ASan**：ASan 在 `pthread_mutex_unlock` 的调用边界拦截，不插桩 libc 内部那次原子写，跑下来不报错（已实测）。改用受保护堆：每个对象独占一页，`free` 时 `mprotect(PROT_NONE)` 且地址永不回收，于是那次写变成页错误。

```
[run] handle_wait, child already exited (pid=42)
[dbg] Process (pid=42, proc=0x7ffff7fb9000) exits with 7
Segmentation fault (core dumped)

Program received signal SIGSEGV, Segmentation fault.
___pthread_mutex_unlock (mutex=0x7ffff7fb9048) at pthread_mutex_unlock.c:368
#0 ___pthread_mutex_unlock (mutex=0x7ffff7fb9048)
#1 run_fragment (child=0x7ffff7fb9000, ...) at handle_wait_frag.inc:23
```

`.inc` 第 23 行 = 源码第 235 行，正是 `pthread_mutex_unlock(&child->wait_lock)`。互斥量地址 `0x…9048` 落在被撤销的块 `0x…9000` 内（偏移 0x48），归属明确。

两轮均 SIGSEGV。完整输出见 `evidence_run.txt`、`evidence_gdb.txt`。

## 三、为什么没有第三条、第四条

先把候选池过了一遍，结论是没有可做真库级的目标：

| 池 | 状况 |
|---|---|
| 原生非内核 30 条 | 逐条看过：2 条是已提交工单，其余为循环不变式（`ParseToNativeArgs` 的 `tail`）、宏包守卫（`post_proc.cpp`）、跨函数契约（`medical_service_client.cpp`）——没有新的崩溃型缺陷 |
| CJ FFI `P1_null_len` 5 条 | 同一形态已有 4 条完成真库验证；第 5 条（`parameter_parse.cpp:161`）所在的 `libcj_common_event` **未构建** |
| 内核 2,196 条 | 需内核运行环境，本机无法执行 |
| 第三方 1,723 条 | 上游归属，且现有 `cases/` 已覆盖 ffmpeg/openssl 的已验证项 |

真库级的链路本身是通的：WSL 里 `/home/beichen/oh` 有一棵 81G 的 OpenHarmony 树，`out/x86_64_virt` 下 **791 个已构建 `.so`**，`prebuilts/clang/ohos/linux-x86_64/llvm/bin/clang` 与 `out/x86_64_virt/obj/third_party/musl/usr/lib/x86_64-linux-ohos/libc.so` 都在，`tools/harness/ohos/run_real.sh` 要求的三个前提全部满足。缺的不是工具链，是**映射到已构建库的候选**：

- `libcj_ability_ffi` / `libcj_ipc_ffi` / `libcj_unified_data_channel_ffi` / `libcj_bundle_manager_ffi` / `libcj_image_ffi` 等 9 个仓颉 FFI 库已构建；
- 当前高危里落在这几个库上的只有 `ipc`、`udmf` 两处，且都已验证；
- 其余候选所在的 `netmanager_ext`、`common_event_service`、`medical_sensor`、`tee_os_kernel`、`samgr_lite` 均未在这棵树里构建。

要再拿真库证据，有两条路：给上述某个组件补构建目标（`./build.sh --build-target <target>`，单组件增量可行），或在新一轮扫描中把范围收到已构建的 9 个 FFI 库上。

## 四、复现工程

| 目录 | 内容 |
|---|---|
| `tools/harness/repro/samgr_syscap/` | `harness.c`、`common.c`（原件）、`common.h`（原件）、cJSON/hilog/securec 桩、`evidence_asan.txt` |
| `tools/harness/repro/tee_procmgr/` | `harness.c`、`handle_wait_frag.inc`、`guarded_heap_linux.[ch]`、`evidence_run.txt`、`evidence_gdb.txt` |

两个 `.inc` 都是 `sed -n` 直接从官方树切出来的，可用文首记录的起止行复算。
