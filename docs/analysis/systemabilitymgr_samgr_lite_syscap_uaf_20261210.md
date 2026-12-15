# Candidate: OpenHarmony samgr_lite 系统能力注册失败路径释放后使用（UAF）

Status: `candidate` → **第 29 条（2026-12-15 立）**：等价 ASan 复现已归档（`tools/harness/repro/samgr_syscap/build.sh`，trigger=heap-use-after-free / control=exit 0），未在真机复现。

## 一、缺陷

`systemabilitymgr_samgr_lite` `samgr_server/source/samgr_server.c`，`ParseSysCap`（594 行起）：

```c
/* 628 */
SysCapImpl *impl = (SysCapImpl *)SAMGR_Malloc(sizeof(SysCapImpl));
if (impl == NULL) {
    continue;
}
if (strcpy_s(impl->name, sizeof(impl->name), cJSON_GetStringValue(name)) != EC_SUCCESS) {
    SAMGR_Free(impl);                       /* 633：这里释放后没有再读 impl */
    continue;
}
impl->isRegister = cJSON_IsTrue(isRegister);
if (VECTOR_Add(&(g_server.sysCapabilitys), impl) == INVALID_INDEX) {
    SAMGR_Free(impl);                       /* 638：释放 */
    HILOG_ERROR(HILOG_MODULE_SAMGR, "system capability %s register failed!", impl->name);
    continue;                               /* 639：紧接着读 impl->name —— 已释放内存 */
}
```

第 638 行的 `SAMGR_Free(impl)` 之后，第 639 行的日志参数 `impl->name` 是对已释放内存的读取。两行之间没有任何分支、没有重新赋值，`continue` 在读取之后才执行，因此这条路径上**必然**是 UAF，不需要构造竞争或异常时序。

同类写法在 633 行是对的 —— 那里释放后直接 `continue`，没有再碰 `impl`。可见这是 638–639 的笔误：修复者把「释放」插在日志之前，而没有把日志移到释放之前。

## 二、`SAMGR_Free` 确实是释放

`samgr/adapter/posix/memory_adapter.c:25`：

```c
void SAMGR_Free(void *buffer)
{
    if (buffer == NULL) {
        return;
    }
    (void)free(buffer);
}
```

不是引用计数、不是池化回收，就是 `free`。

## 三、触发条件

`VECTOR_Add`（`samgr/source/common.c:41`）返回 `INVALID_INDEX` 只有两条路：

```c
if (vector->top >= vector->max) {
    ...
    if (vector->max + GROW_STEP < 0) {
        return INVALID_INDEX;                    /* int16 容量溢出 */
    }
    void **data = (void **)SAMGR_Malloc(sizeof(void *) * (vector->max + GROW_STEP));
    if (data == NULL) {
        return INVALID_INDEX;                    /* 扩容分配失败 */
    }
    ...
}
```

如实说明可达性：**这条缺陷在日常启动路径上不可达**。`ParseSysCap` 在 `InitializeRegistry` 里跑一次（`samgr_server.c:99`），注册的是 `/system/etc/syscap.json` 里声明的系统能力，数量固定且很少；要走到 `VECTOR_Add` 失败，需要扩容那次 `SAMGR_Malloc` 失败（内存紧张），或 `vector->max + GROW_STEP` 把 int16 撑爆（需要已注册 32767 个能力，不现实）。

也就是说，这是一条「错误处理分支本身写错」的缺陷：分配失败本来是应当被妥善处理的时刻，代码却先在失败处理里读了已释放内存 —— 把「内存不足」升级成「读取已回收堆块」。轻则日志里打印垃圾（`impl->name` 是 128 字节定长数组，读的是已回收块），重则在下一次堆分配踩到该块时崩溃。

## 四、影响

- 进程：`samgr`（系统能力管理器，mini/small 系统上的核心进程）。读取已释放内存本身不写堆，因此不是内存破坏；后果是日志内容不可信，以及在该块被重新分配后可能读到非法页而崩溃。
- 不构成提权：`impl->name` 只是被格式化进日志。
- 与安全问题最接近的一面是**启动期可靠性**：samgr 崩溃会导致整机服务发现失败。

## 五、为什么它不是误报

- 释放与使用在同一基本块内相邻，中间无分支、无重新赋值 —— 不存在「两条路径互斥」的可能。
- `SAMGR_Free` 的实现确认是 `free`，不是延迟回收。
- 同一函数 633 行的对照写法（释放后立即 `continue`）说明作者本意就是「不再使用」，638–639 是写反了顺序。

## 六、建议修复

```c
if (VECTOR_Add(&(g_server.sysCapabilitys), impl) == INVALID_INDEX) {
    HILOG_ERROR(HILOG_MODULE_SAMGR, "system capability %s register failed!", impl->name);
    SAMGR_Free(impl);          /* 先记录，再释放 */
    continue;
}
```

## 七、复算方式

```bash
python -m unittest tests.test_cross_uaf -v
# findings.json 中 pattern=P8_cross_uaf,
#   file=samgr_server/source/samgr_server.c, line=638,
#   struct_type=impl, function=ParseSysCap
```

## 八、发现方式

全树扫描的 `P8_cross_uaf`（Pattern B：被调方释放、调用方随后使用）在 `SAMGR_Free(impl)` 处命中。这条不是靠正则形态猜的 —— `SAMGR_Free` 被识别为「参数即被释放对象」的释放族函数，判定链是「`impl` 作为实参传给释放族 → 调用后同一变量被解引用」。

同批扫描里这条一度和 `multimedia_player_framework` 的 `GetServerIpAddress` 混在一起（后者只在失败臂释放、调用方从失败臂直接返回，属误报）。区分二者的正是「调用之后是否有跳转把成功路径与失败路径分开」：player_framework 有，samgr 没有。

## 九、严重程度定位

按「能否被攻击者主动触发」排，这条低于已提交的第一单（USB DDK 属性注册必然空指针）和第四单（Camera HAL RequestBuffer），属于**错误路径的可靠性缺陷**而非可主动利用的内存破坏。若平台只收可主动触发的内存安全问题，这一单可能被评为低危或不予受理 —— 提交前应如实标注触发条件，不夸大为「可远程触发」。

## 十、提交表单要点

| 字段 | 内容 |
|---|---|
| 仓库 / 构建提交 | `systemabilitymgr_samgr_lite` @ `4ec0d916e3d5d94a4621672e6d983c2784d8869a` |
| 漏洞类型 | 内存破坏与执行类 / 释放后使用（UAF） |
| CWE | CWE-416 |
| 受影响组件 | `samgr_server/source/samgr_server.c`，`ParseSysCap` 的系统能力注册失败分支 |
| 攻击面 | 启动期 `InitializeRegistry` → `ParseSysCap`，解析 `syscap.json` |
| 触发条件 | `VECTOR_Add` 返回 `INVALID_INDEX`（扩容 `SAMGR_Malloc` 失败，或 int16 容量溢出） |
| 影响 | 读已释放堆块 128 字节；日志内容不可信，块被复用后可能崩溃 `samgr` |
| 修复 | 把 `HILOG_ERROR` 移到 `SAMGR_Free` 之前 |

建议排在日历那单之后提交：两单都是「错误路径写错」，但这一条的利用面更窄（读而非写，且只进日志），评审优先级预计更低。
