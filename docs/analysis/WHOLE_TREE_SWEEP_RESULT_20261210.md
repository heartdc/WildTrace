# 全树扫描结论（2026-12-10）

本轮把扫描面从“十五棵树”推到 OpenHarmony 全树，并对着扫描结果做了一轮误报收敛。下面所有数字都来自本机实际跑出来的产物，没有估算。

## 一、扫描规模

| 轮次 | 范围 | 仓库数 | 文件数 | high |
|---|---|---|---|---|
| v3 | 全树（`D:/oh_full`，509 仓） | 509 | 2,829,907 | 4,758 |
| v5 | 自研非内核子集（46 仓 + 4 个 `_lite` 前缀匹配） | 50 | 546,693 | 104 |

v3 的 4,758 条 high 里，`kernel_linux_5.10/6.6` 占 2,885、`third_party_*` 占 1,723，两者合计 4,608。真正落在 **OpenHarmony 自研非内核产品代码**上的只有 115 条（v3），v5 重扫后是 104 条——这 115/104 才是可以成单的池子。

内核仓的 2,885 条不作为工单来源：内核代码有大量 `DEFINE_MUTEX`、`rcu_dereference` 一类的惯用法，当前检测器没有对应建模，噪声比自研代码高一个量级。第三方库同理（OpenHarmony 只做适配引入，缺陷归属上游）。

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

## 三、这轮消掉的六类误报

每一条都对着真实仓库的代码逐行看过，不是“看起来像就压掉”。全部配了成对的正/负用例（`tests/test_whole_tree_fp_shapes.py`，13 个用例）。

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

## 四、这轮新增的两个候选

### 1. Calendar 仓颉 FFI 事件数组按元素地址释放（堆破坏）

`applications_calendar_data` `cj_calendar.cpp` 的 `CArrEventfree`：数组由 `malloc(sizeof(CEvent) * n)` 一次分配，释放却在循环里对每个元素做 `free(&arr.head[i])`。`i = 0` 时地址恰好等于 `arr.head`，第一轮就把整块放了；`i >= 1` 的地址落在块内部，是非法释放，同时对该元素的读取已经是 UAF。

触发点唯一：`GetEvents` 在 `VectorToCArrEvents` 失败时调它，此时 `arr.size` 已被设成事件数，只要事件数 ≥ 2 且失败发生在第二项及以后就必崩。同函数还隐含第二条问题——FFI 层没有任何导出负责释放返回给仓颉侧的 `CArrEvents`，正常路径整个泄漏。

详见 `applications_calendar_cj_eventfree_invalid_free_20261210.md`。

### 2. 图库图片编辑器把运行期路径当格式串

`applications_photos` `HmcDir.cpp` 的 `HmcRemoveDirTree`：先把调用方路径拷进缓冲区并拼上 `/%s`，再把这个缓冲区当 `snprintf` 的格式串用。路径里出现 `%s` / `%n` 就会被解释成转换说明符。递归时 `dir_path` 换成由 `readdir` 得到的真实子目录名拼成的路径，形成第二条进入路径。

可达性有前提（素材 ID 或素材目录下的子目录名要能含 `%`），这一段在素材导入链路上游，本轮没追到底，文档里标为待确认。

详见 `applications_photos_imageeditor_format_string_20261210.md`。

## 五、还没收敛、但已判明不值的

- **`P10_self_token`（5 条，全在 `security_dlp_permission_service`）**：`GetSelfTokenID()` 出现在 `interfaces/kits/*/napi/` 下。NAPI 接口本来就跑在调用者进程里，self token 就是调用者 token，这个写法是对的。要压掉得加“NAPI 语境豁免”，本轮没做。
- **`P10_unchecked_auth`（4 条，`ability_ability_runtime` uripermmgr）**：`CheckUriPermission()` 的返回值（`CHECK_PERMISSION_FAILED` / `ERR_OK`）被丢弃，但逐 URI 的检查结果是通过 `BatchUri &` 出参回传的，调用方紧接着 `batchUri.SetCheckUriAuthorizationResult(funcResult)` 取用。功能上等价，不是绕过。
- **`arkcompiler_*` 的 23 条 P6**：几乎全是“依赖循环不变式”的形态——`ifRoot == nullptr` 分支里赋 `ifCurrent`，下一轮才解引用 `ifCurrent`。要证明非空需要循环不变式推理，当前模型给不出，误报为确定解引用。
- **`P3_nested_deref` 10 条**：规则本身是 `x.head[i].y.head` 的正则，没有任何语义判断，命中的代码人工看过都是正常的“判空后释放元素内数组”。规则应当降级或重写。
- **`multimedia_image_framework` `post_proc.cpp`**：`ctx.m` 是引用成员，`PrepareSLRTargets` 通过 `ctx` 整包填充，守卫写成 `cond = ctx.m == nullptr; CHECK_ERROR_RETURN_RET_LOG(cond, ...)`。要做对需要“聚合结构体传递出参 + 宏包装守卫”两层建模，成本高、只剩 1 条，暂时留着。

## 六、产物位置

| 内容 | 路径 |
|---|---|
| 全树原始扫描（v3，509 仓） | `D:/cve_data/v3_full/` |
| 自研子集重扫（v5，50 仓） | `D:/cve_data/v5_full/` |
| 聚合脚本 / 现场取证工具 | `_scratch/_agg.py`、`_scratch/_peek.py`、`_scratch/_full_scan.py` |
| 误报回归测试 | `tests/test_whole_tree_fp_shapes.py` |
