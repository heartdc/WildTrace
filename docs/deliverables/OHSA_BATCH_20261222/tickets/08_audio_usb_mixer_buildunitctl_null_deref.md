# 工单 08/43：audio_usb_mixer_buildunitctl_null_deref

## 漏洞名称
drivers/hdf_core audio_usb_mixer_buildunitctl_null_deref（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：drivers/hdf_core
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, master, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/audio_usb_mixer_buildunitctl_null_deref/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：AudioUsbBuildMixerUnitCtl 把初始为 NULL 的 kcontrol 按值传给 UsbBuildMixerUnitCtlInitKcontrol，被调方把形参改成 &g_usbFeatureUnitCtl（只改本地副本）；返回后调用方立刻解引用 kcontrol->name → 必然空指针读。触发为 USB 音频设备描述符中的 MIXER UNIT。



## 三、漏洞技术细节
audio_usb_mixer_buildunitctl_null_deref

插入带 MIXER UNIT 描述符的 USB 音频设备 → 枚举 → HDF 音频驱动建卡 → AudioUsbMixerControls → AudioUsbParseUnit → AudioUsbBuildMixerUnitCtl → UsbBuildMixerUnitCtlInitKcontrol(kcontrol=NULL, ...) → L1699 kcontrol->name 解引用。路径上无提前返回（map==NULL 直达，见 L1673 条件）。

源码定位：drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c:1647-1659（UsbBuildMixerUnitCtlInitKcontrol）；drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c:1661-1714（AudioUsbBuildMixerUnitCtl，L1698 调用 / L1699 解引用）；drivers/hdf_core/framework/model/audio/usb/src/audio_usb_mixer.c:1367,1495（AudioUsbFeatureCtlInit 二级指针正确写法对照）；drivers/hdf_core/framework/model/audio/usb/src/audio_usb_codec_ops.c:34（AudioUsbCreateMixer 入口）

候选文档 docs/analysis/hdf_audio_usb_mixer_null_deref_20261209.md；2026-12-15 补等价 ASan 复现并立为第 32 条。v4.1 为内联写法不受影响，缺陷随 helper 拆分（5.0）引入。v7.0 分支 gitee 未发布标 unknown。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/audio_usb_mixer/build.sh          # trigger -> ASan SEGV at kcontrol->name；bash tools/harness/repro/audio_usb_mixer/build.sh control  # helper leaves caller pointer NULL

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/audio_usb_mixer/build.sh：host cc -O0 + ASan，harness.c 含 extracted.inc（两个函数逐字取自 OH audio_usb_mixer.c L1647-1714）+ shim.h（结构体按 audio_usb_mixer.c / audio_control.h 复制；OSAL/audio core 为桩）",
 "command": "bash tools/harness/repro/audio_usb_mixer/build.sh [control]",
 "observed": "trigger：ASan SEGV on unknown address 0x000000000000（READ，zero page），栈顶 AudioUsbBuildMixerUnitCtl extracted.inc:54 = audio_usb_mixer.c:1699 的 kcontrol->name 行；trigger_exit=1。control：直接调 UsbBuildMixerUnitCtlInitKcontrol(k=NULL,&info) 后打印 k 仍为 (nil) → exit 0。",
 "evidence": "tools/harness/repro/audio_usb_mixer/evidence/{trigger,control}.log",
 "scope": "等价 ASan 级：两个函数逐字取自 OH；-O0 编译（-O1 时桩内联会把 kcontrol->name 加载优化掉，崩溃点将后移到桩调用）；未在真机驱动域运行。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
UsbBuildMixerUnitCtlInitKcontrol 的形参改为二级指针 struct AudioKcontrol **kcontrol，调用处传 &kcontrol（同文件 AudioUsbFeatureCtlInit 的写法），并在调用后复检 kcontrol == NULL。见 cases/audio_usb_mixer_buildunitctl_null_deref/patch.diff（镜像 patches/audio_usb_mixer_buildunitctl_null_deref.patch）。

补丁：cases/audio_usb_mixer_buildunitctl_null_deref/patch.diff（对 OpenHarmony 树 git apply --check 通过）
