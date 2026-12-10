# 全树扫描结论（2026-12-10）

本轮把扫描面从“十五棵树”推到 OpenHarmony 全树，并对着扫描结果做了一轮误报收敛。下面所有数字都来自本机实际跑出来的产物，没有估算。

## 一、扫描规模

| 轮次 | 范围 | 仓库数 | 文件数 | high |
|---|---|---|---|---|
| v3 | 全树（`D:/oh_full`，509 仓） | 509 | 2,829,907 | 4,758 |
| v5 | 原生非内核面（承载全部 118 条高危的 50 仓） | 50 | 546,693 | 104 |
| v10 | 同一子集，第二轮误报收敛后 | 50 | 546,630 | 50 |
| 合并 v10/v11 | 同一子集 | 50 | — | 33 |
| v12 | 同一子集，定稿检测器全量重扫 | 50 | 546,630 | **30** |
| v12 | 内核 5 仓，定稿检测器全量重扫 | 5 | 1,515,496 | **2,196** |

口径沿用赛题与影响矩阵里的二分：**第三方**（`third_party_*`）与**原生**（其余），原生内部再按是否内核仓细分。v3 的 4,758 条 high 里，第三方 182 仓占 1,723 条，原生 327 仓占 3,035 条；原生之中内核仓 8 仓占 2,917 条，原生非内核 319 仓占 118 条。三行相加即合计（1,723 + 2,917 + 118 = 4,758），可直接核对。

真正落在**原生非内核**上的 118 条才是可以成单的池子（v5 重扫后 104 条）。内核仓的 2,917 条不作为工单来源：内核代码有大量 `DEFINE_MUTEX`、`rcu_dereference` 一类的惯用法，检测器起初没有对应建模，噪声比其余代码高一个量级。后续补了四类建模——具名格式串常量、变参打印后端、宏尺寸数组与同宏守卫、小写命名的分配器——五个内核仓全量重扫后由 **2,917 降到 2,196（降幅 25%）**，其中 `kernel_linux_5.10` 单仓由 1,420 降到 1,049。余下的仍以模型无法判定的惯用法为主，因此内核读数继续不计入成果。第三方库同理（OpenHarmony 只做适配引入，缺陷归属上游）。

## 二、v5 的 104 条怎么分布

按规则：

| 规则 | 条数 | 说明 |
|---|---|---|
| `P6_null_deref` | 39 | 空指针解引用，已证明是最能成单的品类（现有 5 单里有 4 单是它） |
| `P10_*` | 21 | 权限类（unchecked 12 / self_token 5 / log_only 4） |
| `P3_nested_deref` | 10 | 纯正则形态匹配，无语义判断，全部落在仓颉 FFI 层 |
| `P8_*` | 12 | UAF / cross-UAF / double-free |
| `P4_unbounded_copy` | 8 | |
| `P9_format_string` | 6 | |
| `P1_null_len` | 5 | |

按仓库，前五名是 `arkcompiler_ets_frontend` 13、`applications_app_samples` 8、`ability_ability_runtime` 5、`applications_photos` 5、`security_dlp_permission_service` 5。

## 三、这轮消掉的九类误报

每一条都对着真实仓库的代码逐行看过，不是“看起来像就压掉”。全部配了成对的正/负用例（`tests/test_whole_tree_fp_shapes.py`，23 个用例）。

### 1. switch 臂之间不连通（收敛 7 条）

`communication_bluetooth_service` 的 RFCOMM 状态机里到处都是这个形状：

```c
case ST_CHANNEL_DISC_REQ_WAIT_UA:
    RfcommRemoveChannel(channel);      /* free */
    RfcommCloseInvalidSession(session);
    break;
case ST_CHANNEL_WAIT_RESTART:
    ... channel->dlci ...              /* 被当成 free 之后的使用 */
```

`break` 跳出的是 switch，源码顺序上的下一个 `case` 根本不在这条路径上。检测器把函数体当一维字符流扫，于是“下一臂”变成了 use-after-free。修法是引入 switch 臂边界（`_p8_switch_arm_exclusive`），并且允许 `switch` 体内的 `break` 作为终止（`_p8_switch_blocks` + `_p8_flat_loop_exit`）——后半段是必须的，因为 free 常常嵌在一个以 `break` 结尾的 `if` 里，后面同臂还有代码。

### 2. 同文件重载遮住了头文件的出参契约（收敛 2 条）

`multimedia_midi_framework`：

```cpp
// midi_service_controller.cpp 里定义的四参数版本
int32_t MidiServiceController::OpenInputPort(uint32_t clientId, std::shared_ptr<MidiSharedRing> &buffer, ...);

// 同一文件的调用点，三实参
auto ret = deviceManager_->OpenInputPort(inputConnection, deviceId, portIndex);
```

调用解析到的是 `midi_device_mananger.h` 里的 `OpenInputPort(std::shared_ptr<DeviceConnectionForInput> &inputConnection, ...)`，`inputConnection` 是出参。但检测器只要发现“本文件有同名定义”就直接采信它，参数个数不匹配也不回头查头文件，于是 `= nullptr` 的状态一路带到了 `inputConnection->AddClientConnection`。

修法：本文件定义只在**参数个数正好对上**时才优先，否则回落到头文件的（多份重载按 arity 选）。

### 3. 语句里的 `||` 短路（收敛 1 条）

`multimedia_camera_framework`：

```cpp
bool isNewSizeProfile = maxSizeProfile == nullptr || detailInfo.width > maxSizeProfile->width;
```

右侧只在左侧为假时求值，也就是 `maxSizeProfile` 非空时。已有的短路建模只覆盖 `if (...)` / `while (...)` 里的条件，没管普通语句里的初始化式。补上之后，`&&` 与 `||` 两种运算符在“语句级初始化”和“条件级”两种位置都齐了。窗口在第一个 `)` 处截断，避免把 `(p == NULL || q) && p->x` 这种“提前闭合再与”的形态误判为安全。

### 4. 延迟执行的 lambda（收敛 3 条）

两个真实形状：

```cpp
std::shared_ptr<unsigned char> ptr(cache, [](unsigned char *p) { free(p); });   // telephony sim_utils.cpp:60
auto cleanup = [cmdInfo, fd]() { if (cmdInfo) { free(cmdInfo); } ... };         // hiview dfr_util_dump.cpp:126
```

删除器和具名回调体内的 `free` 都不在定义处执行。检测器把 lambda 体当直线代码扫，于是紧随其后的 `ptr.get()`、`cmdInfo->data` 都成了 UAF。区分“立即调用”靠的是 lambda 体后面的那个 `(`——`[&]{ free(p); }()` 是真的在这里释放，仍然照报。

### 5. 局部变量与成员同名（收敛 2 条）

`arkui_ace_engine`：

```cpp
auto placement = paramObj->GetProperty("placement");
sheetStyle.placement.reset();          // 复位的是成员，不是这个局部变量
if (placement->IsNumber()) { ... }
```

`p.reset()` 的智能指针复位识别用裸变量名匹配，`sheetStyle.placement.reset()` 于是给局部变量 `placement` 记了一笔“已置空”。`placement`、`type`、`size` 这类名字做成员太常见，这一条在别的仓还会再碰到。修法是匹配前先看前两个字符是不是 `.` 或 `->`。

### 6. 被调方只在错误路径释放（收敛 1 条）

`drivers_peripheral` 的 `wpa_supplicant_hal.c`：

```c
static int CheckTokenAndLog(char *token, char *buf)
{
    if (token == NULL) { ...; free(buf); return -1; }   /* 只在失败时释放 */
    return 0;
}
/* 调用方 */
if (CheckTokenAndLog(token, buf) != 0) { return -1; }  /* 失败就返回，走不到下面的 free */
...
free(buf);
```

两次 free 分别在不同路径上，不是 double-free。修法是把“被调方每次 free 后立即 return”+“调用方的返回值检查臂里有 return 且该臂在本地 free 之前闭合”这两个条件凑齐才压制；调用方忽略返回值时仍然照报（那才是真的双释放）。

### 7. `for` 的自增表达式在循环体之后执行（收敛 1 条）

`developtools_profiler` 的 `plugin_watcher.cpp`：

```c
const struct inotify_event *event = nullptr;
for (ptr = buffer; ptr < buffer + readLength;
     ptr += sizeof(struct inotify_event) + event->len) {   /* 文本位置在赋值之前 */
    event = reinterpret_cast<const struct inotify_event *>(ptr);   /* 体里第一条就赋值 */
```

按文本位置判状态，`event->len` 落在赋值之前，取到声明处的 `= nullptr`，报成确定空解引用。实际上自增表达式在整轮循环体之后才求值。修法不是把自增段整体跳过（那样会漏掉“从没赋过值的指针”这种真缺陷），而是把它挪到循环体末尾求值——那里体里的赋值已经生效，而从没赋过值的仍然报。

### 8. 引用捕获的 lambda 体在调用时才执行（收敛 1 条）

`ability_form_fwk` 的 `ets_form_host.cpp`：

```cpp
ani_env *env = nullptr;
auto doCallback = [this, &env, ...]() -> bool {
    ... env->FindClass(...) ...        /* 定义处看是空指针 */
};
env = FormAniUtil::GetEnvFromVm(...);  /* 调用之前才赋值 */
if (env == nullptr) { return false; }
...
doCallback();
```

按定义处顺序读，lambda 体里的解引用落在赋值之前。仅对**引用捕获**成立时才压制：按值捕获（`[env]`）拷的是定义那一刻的指针，为空就真的是空指针解引用，必须照报。

### 9. 嵌套声明遮蔽了同名参数（收敛 1 条）

`notification_eventhandler` 的 `ani_emitter.cpp`：函数签名是 `GetSharedSerializeData(ani_env *env)`，而里面 shared_ptr 删除器的 lambda 又声明了一个 `ani_env *env;`。局部声明表只按名字收集、不区分作用域，于是**参数**被记成“未初始化的局部变量”，函数开头那句 `env->GetVM(&vm)`（用的是参数）就被报成确定空解引用。参数的值由调用方给，同名遮蔽与它无关，因此把参数名从局部声明表里排除。

## 三之二、示例代码不再计入产品缺陷

`applications_app_samples` 贡献了 8 条 high，抽检发现是**故意写的反面示例**——`ChildProcess::RequestExit` 里

```c
int *ptr = nullptr;
*ptr = 1;                  /* “mock child proces crash generate signal” */
```

就是用来模拟子进程崩溃的教学代码。加了 `sample` 代码归属（`app_samples` / `DocSample` / `sample(s)` / `codelab` 目录），按测试代码同样的口径降级为 low 并单独计数，不再进 high 桶。

## 四、这轮新增的两个候选

### 1. Calendar 仓颉 FFI 事件数组按元素地址释放（堆破坏）

`applications_calendar_data` `cj_calendar.cpp` 的 `CArrEventfree`：数组由 `malloc(sizeof(CEvent) * n)` 一次分配，释放却在循环里对每个元素做 `free(&arr.head[i])`。`i = 0` 时地址恰好等于 `arr.head`，第一轮就把整块放了；`i >= 1` 的地址落在块内部，是非法释放，同时对该元素的读取已经是 UAF。

触发点唯一：`GetEvents` 在 `VectorToCArrEvents` 失败时调它，此时 `arr.size` 已被设成事件数（而每个元素的 `memset_s` 是循环体里逐轮做的），失败点之后的元素是未清零的原始堆内容。只要事件数 ≥ 2，失败发生在哪一轮都会崩——`i = 0` 那轮 `free(&arr.head[0])` 恰好把整块放了，`i = 1` 那轮读的是已释放内存里的指针。失败条件只有成块分配失败（attendee / recurrenceRule / reminderTime 三处），触发需要内存吃紧，但错误处理分支恰恰是最该写对的地方。同函数还隐含第二条问题——FFI 层没有任何导出负责释放返回给仓颉侧的 `CArrEvents`（`calendar_manager_ffi.h` 里 0 个 free 导出），正常路径整个泄漏。

详见 `applications_calendar_cj_eventfree_invalid_free_20261210.md`。

### 2. 图库图片编辑器把运行期路径当格式串

`applications_photos` `HmcDir.cpp` 的 `HmcRemoveDirTree`：先把调用方路径拷进缓冲区并拼上 `/%s`，再把这个缓冲区当 `snprintf` 的格式串用。路径里出现 `%s` / `%n` 就会被解释成转换说明符。递归时 `dir_path` 换成由 `readdir` 得到的真实子目录名拼成的路径，形成第二条进入路径。

可达性有前提（素材 ID 或素材目录下的子目录名要能含 `%`），这一段在素材导入链路上游，本轮没追到底，文档里标为待确认。

详见 `applications_photos_imageeditor_format_string_20261210.md`。

### 3. TEE OS procmgr 释放后解锁互斥量（正常路径必然命中）

`tee_os_kernel` `procmgr.c` 的 `handle_wait`：`pthread_mutex_lock(&child->wait_lock)` 之后，在「子进程已退出」分支里 `free(child)`，然后紧接着 `pthread_mutex_unlock(&child->wait_lock)` —— 对已释放块内嵌的互斥量解锁，是**对已释放内存的写**。`wait()` 命中已退出的子进程正是常规返回条件，不需要内存吃紧也不需要异常时序，这是本轮唯一一条非错误路径可达的内存安全问题。

详见 `tee_os_kernel_procmgr_unlock_after_free_20261210.md`。

### 4. samgr_lite 系统能力注册失败路径 UAF

`samgr_lite` `samgr_server.c` 的 `ParseSysCap`：`VECTOR_Add` 失败分支里先 `SAMGR_Free(impl)`，再用 `impl->name` 打日志，两行之间没有分支也没有重新赋值。同函数 633 行的对照写法（释放后立即 `continue`）说明这是把顺序写反了。触发需要向量扩容分配失败。

详见 `systemabilitymgr_samgr_lite_syscap_uaf_20261210.md`。

## 五、还没收敛、但已判明不值的

- **`P10_unchecked_auth`（4 条，`ability_ability_runtime` uripermmgr）**：`CheckUriPermission()` 的返回值（`CHECK_PERMISSION_FAILED` / `ERR_OK`）被丢弃，但逐 URI 的检查结果是通过 `BatchUri &` 出参回传的，调用方紧接着 `batchUri.SetCheckUriAuthorizationResult(funcResult)` 取用。功能上等价，不是绕过。
- **`arkcompiler_*` 的 10 条 P6**：几乎全是“依赖循环不变式”的形态——`ifRoot == nullptr` 分支里赋 `ifCurrent`，下一轮才解引用 `ifCurrent`。要证明非空需要循环不变式推理，当前模型给不出，误报为确定解引用。
- **`multimedia_image_framework` `post_proc.cpp`**：`ctx.m` 是引用成员，`PrepareSLRTargets` 通过 `ctx` 整包填充，守卫写成 `cond = ctx.m == nullptr; CHECK_ERROR_RETURN_RET_LOG(cond, ...)`。要做对需要“聚合结构体传递出参 + 宏包装守卫”两层建模，成本高、只剩 1 条，暂时留着。
- **`sensors_medical_sensor` `medical_service_client.cpp` 的 `afeServer_`**：`TransferDataChannel` / `DestroyDataChannel` 先调 `InitServiceClient()`，`ret != ERR_OK` 就返回，随后直接 `afeServer_->...`。读过 `InitServiceClient`：`afeServer_` 在 61 行被赋值，只有拿到非空句柄才 `return ERR_OK`，所以 `ret == ERR_OK` 蕴含 `afeServer_ != nullptr` —— 这是**跨函数契约**，当前模型没有函数摘要，看不出来。要压制得建“`Init` 成功 ⇒ 成员非空”的摘要，只剩 1 条，先记账。
- **`P1_null_len` 5 条（`account` / `kv_store` / `hiappevent` / `common_event_service` / `work_scheduler` 的 `*/cj/` 桥接层）**：形态统一是 `for (i < params.size) { params.head[i]… }`，`head` 未判空。仓颉侧构造 `CArr*` 时 `head` 与 `size` 成对赋值，只有分配失败才会出现 `size > 0 && head == nullptr`，与日历那单同源。作为「FFI 边界防御性缺口」记账，不当缺陷成单。
- **`tee_os_kernel` 的 3 条 P4**：`tlogger.c` 的容量证明是「守卫一个派生尺寸」（`item_size` 由 `len` 加出来，`if (item_size >= LOG_ITEM_SIZE) return`）；`fs_client.c:186` 的 `strcat` 累积写入被明确排除在容量证明之外；`fs_wrapper_ops.c:77` 的守卫是 `BUG_ON(strlen(path) > FS_FEQ_PATH_BUF_LEN)`，宏包守卫未建模，而且边界取 `>` 本身可能就差一字节。

## 五之三、第二轮收敛（v10 / v11）

第一轮之后剩下的 93 条又逐条看过一遍，五类判定错误 + 两类口径问题，全部配成对用例（`tests/test_whole_tree_fp_shapes.py` 现 38 个）：

| 形态 | 现场 | 处理 |
|---|---|---|
| void 函数被当成「丢弃了权限判定」 | `pbap_pse_service_impl.cpp` 的 `VerifyPermissionResult`（它是结果**上报者**，发事件） | 同文件里声明为 void 的被调方不能算检查 |
| 正向条件被当成「拒绝后只记日志」 | `if (IsSystemApp() && type == TEMPLATE) { LOGI }` | 条件必须是否定式（`!` / `!=` / `== false` / `< 0`） |
| 被调方只在失败时释放、调用方从同一失败臂返回 | `if (!GetServerIpAddress(f, infos, idx)) { return; }` | 极性 + 臂末必须跳转；条件带 `&&` 不算 |
| 目标容量来自项目自有分配器 / 出参契约 | `x = HmcMalloc(n+1)`、`napi_create_arraybuffer(env, size, &native, &box)` | `_ALLOC_CALL` 认 `*Malloc/*Alloc`；新增出参容量证明 |
| 日志后端转发调用方的格式串 | `string originalStr(format); vprintf(originalStr.c_str(), args)` | 签名有 `va_list`/变参 + 格式变量确实从形参派生 |
| `SendCommand(…, &p)` 之后再用 `p->x` | telephony `ModemInit` | `&p` 是出参重绑，不是使用过期指针（只在 Pattern B 启用） |
| `hvb_memcpy` 就是 memcpy | `hvb_sysdeps.c` | 函数名以被调名结尾的直通绑定不报 |

另外两处口径修正：`P3_nested_deref` 从 high 降为 medium（纯正则无语义，日历那四条命中恰恰都是正确代码）；`napi/` 目录下的 `P10_self_token` 不再报（NAPI 跑在调用者进程里，self token 就是调用者 token）。

| 复扫 | 范围 | 结果 |
|---|---|---|
| v10 | 原生非内核子集 50 仓 / 546,630 文件 | high **93 → 50** |
| v11 | 受最后三项修复影响的 13 仓 | 该批 20 → 10 |
| 合并 | 50 仓 | high **33** |

从 v3 的 115 条到 33 条，其中 **2 条是已提交工单本身**（`usbfn_cfg_mgr.c:1265`、`audio_usb_mixer.c:1663`），其余按上面「已判明」逐条记账。

## 五之二、本轮收敛的验证

用最终代码定点复扫（每仓独立 out）：

| 复扫 | 仓库 | 结果 |
|---|---|---|
| v6 | `communication_bluetooth_service`、`telephony_core_service`、`hiviewdfx_hiview` | high 全部归零 |
| v7 | `developtools_profiler`、`ability_form_fwk`、`notification_eventhandler`、`sensors_medical_sensor` | 4 → 2（`for` 自增 + 引用捕获 lambda 两类修掉后，profiler 与 form_fwk 归零） |
| v8 | `notification_eventhandler`、`sensors_medical_sensor`、`applications_app_samples` | 3 → 1：参数遮蔽修掉后 `ani_emitter.cpp` 归零；示例仓 8 条全部降为 low（`sample` 归属）；剩 `sensors_medical_sensor` 那条即上面记账的跨函数契约 |

## 六、产物位置

| 内容 | 路径 |
|---|---|
| 全树原始扫描（v3，509 仓） | `D:/cve_data/v3_full/` |
| 原生非内核子集重扫（v5，50 仓） | `D:/cve_data/v5_full/` |
| 定点复扫（v6/v7/v8/v11） | `D:/cve_data/v6_full/` … `v8_full/`、`v11_full/` |
| 第二轮全量（v10，50 仓） | `D:/cve_data/v10_full/` |
| 聚合脚本 / 现场取证工具 | `_scratch/_agg.py`、`_scratch/_peek.py`、`_scratch/_full_scan.py` |
| 误报回归测试 | `tests/test_whole_tree_fp_shapes.py`（38 个用例） |
