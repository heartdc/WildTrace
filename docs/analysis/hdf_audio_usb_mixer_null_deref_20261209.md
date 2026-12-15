# Candidate: HDF 音频 USB 驱动 mixer 单元必然空指针解引用

Status: `candidate` → **第 32 条（2026-12-15 立）**：等价 ASan 复现已归档（`tools/harness/repro/audio_usb_mixer/build.sh`，trigger=SEGV on NULL / control=k after helper=(nil)）；分支：v5.0/v5.1/v6.0/master 在位，v4.1 为内联写法未受影响。

## 一、缺陷

`framework/model/audio/usb/src/audio_usb_mixer.c`，两个函数：

**被调方（1647 行）** 形参是**一级指针**，函数体第一句就把形参本身改成全局对象地址：

```c
static void UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol *kcontrol, struct UsbMixerElemInfo *mixElemInfo)
{
    kcontrol = &g_usbFeatureUnitCtl;                     /* 1649：只改了本地副本 */
    kcontrol->name = (char *)OsalMemCalloc(KCTL_NAME_LEN);
    ...
    kcontrol->privateValue = (unsigned long)(uintptr_t)(void *)mixElemInfo;
    DListHeadInit(&kcontrol->list);
}
```

**调用方（1661 行）** 的 `kcontrol` 声明为 `NULL`，此后**再没有任何赋值**：

```c
static void AudioUsbBuildMixerUnitCtl(...)
{
    struct AudioKcontrol *kcontrol = NULL;               /* 1666 */
    ...
    UsbBuildMixerUnitCtlInitKcontrol(kcontrol, mixElemInfo);   /* 1698：传进去的就是 NULL */
    len = AudioUsbCheckMappedName(map, kcontrol->name, KCTL_NAME_LEN);   /* 1699：解引用 */
    ...
    if (AudioAddControl(audioCard, kcontrol) == NULL) {   /* 1707 */
        OsalMemFree(kcontrol->name);                      /* 1710 */
        return;
    }
    DListInsertHead(&kcontrol->list, &audioCard->controls);   /* 1713 */
}
```

C 的参数是值传递，`kcontrol = &g_usbFeatureUnitCtl;` 改的是被调方栈上的副本，调用方的
`kcontrol` 依旧是 `NULL`。**1699 行的 `kcontrol->name` 是一次必然的空指针解引用**，不是"可能"。

## 二、旁证：这是笔误，不是有意设计

同文件里做同一件事的**特性单元**版本写法是对的（1329 行），形参是**二级指针**：

```c
static int32_t AudioUsbFeatureCtlInit(struct UsbMixerInterface *mixer, struct AudioKcontrol **kcontrol, ...)
{
    ...
    if (mixElemInfo->channels == featureControl->readOnlyMask) {
        *kcontrol = &g_usbFeatureUnitCtlRo;      /* 1367 */
    } else {
        *kcontrol = &g_usbFeatureUnitCtl;        /* 1369 */
    }
    ...
    DListHeadInit(&((*kcontrol)->list));         /* 1375 */
}
```

调用方（1494 行）传 `&kcontrol`，并且**在返回后立刻检查了 `kcontrol == NULL`**：

```c
ret = AudioUsbFeatureCtlInit(state->mixer, &kcontrol, mixElemInfo, featureControl);
if (ret != HDF_SUCCESS || kcontrol == NULL) {     /* 1495 */
    ...
    return;
}
```

两份实现面对同一个全局对象 `g_usbFeatureUnitCtl`、同一套初始化动作：一份用 `**` 交换所有权并在
调用方复检，另一份用 `*` 指望它生效。mixer 版本是照着 feature 版本抄的时候，把 `**` 降成了一级、
把 `&kcontrol` 的 `&` 丢了。

## 三、可达性

`AudioUsbBuildMixerUnitCtl` 的调用点与上层入口：

| 层级 | 位置 | 说明 |
|---|---|---|
| 触发 | `audio_usb_codec_ops.c:34` | `AudioUsbCreateMixer()`，HDF 音频 codec 设备初始化 |
| → | `audio_usb_mixer.c:2067` | `AudioUsbMixerControls()`，遍历接口附加描述符里的 OUTPUT_TERMINAL |
| → | `2085`–`2098` | `AudioUsbParseUnit(&state, desc->bSourceID)` |
| → | `2011`–`2013` | `switch(type)`：`UAC_MIXER_UNIT`（0x0004 / 0x2004）→ `AudioUsbParseMixerUnit` |
| → | `1765`–`1767` | 位图命中后 `AudioUsbBuildMixerUnitCtl(...)` |

即：**插入一个带 MIXER UNIT 描述符的 USB 音频设备 → 设备枚举 → HDF 音频驱动建卡 → 空指针解引用**。
描述符内容来自外部设备，属于物理接触（恶意 U 盘形态的 USB 音频设备）即可触发的攻击面，不是
需要特殊权限的本地接口。

路径上没有提前返回：

- 1673 行的 `map` 判断是 `if (!(map == NULL || map->name != NULL || map->dB != NULL))`，只有当
  `map != NULL` 且两个字段都为空时才 return。`state.map` 在 `AudioUsbMixerControls`（2078 行）
  被 `memset_s` 清零后未再赋值，`AudioUsbFindMap(NULL, …)` 的循环条件 `usbMixerNameMap != NULL`
  直接不成立 → 返回 `NULL` → 条件为假 → **不 return**。
- 1678 行的 `mixElemInfo` 分配失败才 return，与 `kcontrol` 无关。

## 四、影响

- **崩溃**：内核态/驱动态空指针解引用，`kcontrol->name` 读的是 `0x0 + offsetof(name)`。
- **可用性**：影响 USB 音频外设接入，恶意或缺陷固件的外设可稳定触发。
- **附带资源泄漏**：即便把传参改对，`g_usbFeatureUnitCtl.name` 在 1650 行被无条件覆盖，上一次
  的 `name` 缓冲不会被释放（同一个全局被反复复用）；`g_usbFeatureUnitCtlRo/…Mult` 同理。

**诚实评级**：CWE-476 空指针解引用，T1 级（确定赋值 NULL 后解引用、无任何检查），
可达且无需特权。按 OpenHarmony 安全评分属于"拒绝服务 / 稳定性"类，不属于越权或内存破坏。

## 五、未证明的部分

- 没有编译并运行 OpenHarmony 的 HDF 音频驱动（无真机、无镜像），未实测崩溃点。
- 未确认 `audio_usb_mixer.c` 在 openharmony 主线各产品形态里是否默认编入（本仓库 `framework/model/audio/usb/`
  下未见该文件专属的 `BUILD.gn`，实际编译单元由产品配置决定）。
- 未核查 `AudioAddControl(audioCard, kcontrol)` 在 `kcontrol != NULL` 时对全局对象的并发复用是否
  还有第二个问题。

## 六、建议修复

```c
/* 方案一：恢复成二级指针，与 AudioUsbFeatureCtlInit 一致 */
static void UsbBuildMixerUnitCtlInitKcontrol(struct AudioKcontrol **kcontrol,
                                             struct UsbMixerElemInfo *mixElemInfo)
{
    *kcontrol = &g_usbFeatureUnitCtl;
    (*kcontrol)->name = (char *)OsalMemCalloc(KCTL_NAME_LEN);
    if ((*kcontrol)->name == NULL) { ... return; }
    (*kcontrol)->privateValue = (unsigned long)(uintptr_t)(void *)mixElemInfo;
    DListHeadInit(&(*kcontrol)->list);
}
/* 调用处 */
UsbBuildMixerUnitCtlInitKcontrol(&kcontrol, mixElemInfo);
if (kcontrol == NULL) { ... return; }        /* 补一次复检，与 1495 行对齐 */

/* 方案二：改成返回指针，调用方判空 */
static struct AudioKcontrol *UsbBuildMixerUnitCtlInitKcontrol(struct UsbMixerElemInfo *mixElemInfo);
```

两种方案都需要在调用方补 `kcontrol == NULL` 的复检——`g_usbFeatureUnitCtl.name` 的
`OsalMemCalloc` 可能失败，原代码在 1651 行只是 `return`，调用方拿不到失败信号。

## 七、复算方式

```bash
python -m ohvul.autopilot <drivers_hdf_core 根目录> --output <out>
# findings.json 中 pattern=P6_null_deref,
#   file=framework/model/audio/usb/src/audio_usb_mixer.c, line=1663,
#   struct_type=kcontrol, provability=T1, confidence=100
```

检出规则：`ohvul/autopilot.py` 的 `_p6_access_states` + `_p6_pointer_vars`（2026-12-09 版）。
该规则在 `drivers_hdf_core`（6,682 条候选）上总共只报 1 条高危，就是本条；同一批扫描在
`communication_ipc`（2,548 条候选）上报的 4 条经核验均为误报（C++ 引用形参回填），
已在同日加入 `_p6_ref_out_params` 判据消掉。
