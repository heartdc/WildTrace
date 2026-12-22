# 工单 24/43：image_framework_p010_budget_wrap

## 漏洞名称
foundation/multimedia/image_framework image_framework_p010_budget_wrap（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 整数溢出（CWE-190）

## 一、受影响的系统版本或硬件信息
组件：foundation/multimedia/image_framework
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/image_framework_p010_budget_wrap/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:H 5.3）
定级理由：YuvP010ToYuv / YuvP010ToRGB10 的 YCRCB_P010 分支用 (size_t(uvOffset) + size_t(uvStride)*uvHeight)*2 计算中间缓冲区大小；uvStride/uvHeight/uvOffset 为 32 位元数据字段，乘积与乘 2 在 size_t 内回绕后可得到 2 并通过 ==0/超 600MB 检查，new uint8_t[2]() 后 swap helper 按 uvOffset=3 写 dst[0..2]（uint16_t，6 字节）→ 堆越界写（ASan heap-buffer-overflow WRITE of size 2）。触发需调用方/解码元数据给出极端 YUVDataInfo 组合（具体跨进程或文件入口未闭合），故 AC:H；后果为堆破坏/进程崩溃（A:H、I:L），定 Medium 5.3。



## 三、漏洞技术细节
image_framework_p010_budget_wrap

源格式 YCRCB_P010、目标 NV12（NV21 同路径）；YUVDataInfo{yWidth=2, yHeight=2, yStride=2, uvWidth=1, uvStride=UINT32_MAX/2+2 (0x80000001), uvHeight=UINT32_MAX-1 (0xFFFFFFFE), uvOffset=3}；srcBuffer 至少 6 字节有效（PoC 用 64 字节）使源读取不先崩；预算回绕为 2 字节后，NV12P010ToNV21P010SoftDecode 在 dst[1]（偏移 2..3）越界写。对照几何 uvStride=2,uvHeight=1,uvOffset=4 得到 midBufferSize=12，正常返回。

源码定位：foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:753-803（YuvP010ToYuv：L769 分支、L770-771 预算、L772 检查、L777 分配、L782 调用）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:159-174（NV12P010ToNV21P010SoftDecode：L166-168 按 uvOffset 写 dst、L169-172 第二循环）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:301-340（YuvP010ToRGB10 同形：L318-319 预算、L330 调用）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:724-751（YuvP010ToYuvParam：L728 uvOffset*2、L731 uvStride*2）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp:164（YCRCB_P010→NV12 映射）、:794-843（YUVConvertImageFormatOption：L805 GetImageYUVInfo、L833 调用 converter）；tools/harness/repro/image_p010/extracted.inc（上述三函数逐字副本）、shim.h、harness.cpp、build.sh；evidence/{trigger,control}.log；tools/harness/repro/image_p010_real/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库：libimage_native.z.so NV21P010ToNV12 → SIGSEGV in __libc_free, YuvP010ToYuv）；cases/image_framework_p010_budget_wrap/poc_real.c（真库 dlopen 驱动）

第 41 条。性质为「本地检出缺失的上游安全加固」：缺陷与修复均由上游 2026-12-10 提交确认。证据层级已由等价 ASan harness 升级为真库（2026-12-16）：直接驱动树内 libimage_native.z.so 的导出符号 NV21P010ToNV12，同一几何下 budget=2、进程在 __libc_free 崩溃（run_exit=139，返回地址符号化到 YuvP010ToYuv），control 返回 true；ASan 等价 harness 精确显示 2 字节堆块被写 6 字节（WRITE of size 2）。未主张端到端利用链（触发需特定 YUVDataInfo 几何，跨进程/文件入口未闭合），按 Medium 5.3 计。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/image_p010/build.sh          # 等价 ASan trigger -> heap-buffer-overflow, exit 1；bash tools/harness/repro/image_p010/build.sh control  # 等价 control returned true, exit 0；bash tools/harness/repro/image_p010_real/run.sh       # 真库 trigger -> SIGSEGV (__libc_free), exit 139; control -> true, exit 0；bash tools/harness/repro/image_p010_real/run_gdb.sh   # 真库 gdb：__libc_free，返回地址 libimage_native 0xbcb59 = YuvP010ToYuv

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/image_p010_real/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），直接调用随树产出 libimage_native.z.so 的导出符号 NV21P010ToNV12；等价 ASan harness 见 tools/harness/repro/image_p010/（extracted.inc 逐字三函数 + ASan）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/image_p010_real/run.sh（及 run_gdb.sh）",
 "observed": "真库 trigger：FfiOhos 接口返回前 midBufferSize=2，NV21P010ToNV12 调用后 SIGSEGV（run_exit=139），gdb #0 __libc_free+150、栈返回地址 libimage_native file offset 0xbcb59 = YuvP010ToYuv；control（midBufferSize=12）NV21P010ToNV12 returned true，control_exit=0。等价 ASan trigger：heap-buffer-overflow WRITE of size 2 at 0x502000000012（0 bytes after 2-byte region），栈 NV12P010ToNV21P010SoftDecode extracted.inc:17（= 源 L167）→ YuvP010ToYuv extracted.inc:84（= 源 L782）；control：returned true。",
 "evidence": "tools/harness/repro/image_p010_real/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt；等价证据 tools/harness/repro/image_p010/evidence/{trigger,control}.log",
 "scope": "真库：直接驱动 out/x86_64_virt/multimedia/image_framework/libimage_native.z.so（由树内源码构建，修复前形态），trigger 在 YuvP010ToYuv 释

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
按上游 abcf51c4/dbbfec05（master 08b939bc）修复：在 YCRCB_P010 中间缓冲分配前用 64 位无回绕算术校验样本数不超过预算（CheckP010IntermediateBudget：outerSamples = uint64(uvOffset) + uint64(uvStride)*uvHeight，与 PIXEL_MAP_MAX_RAM_SIZE/2 比较），并在 NV12P010ToNV21P010SoftDecode 入口校验 uvStride*uvHeight >= uvOffset/2 以拒绝不一致的 YUVDataInfo；YuvP010ToRGB10 与 YuvP010ToYuv 两处都要调用。见 cases/image_framework_p010_budget_wrap/patch.diff（镜像 patches/image_framework_p010_budget_wrap.patch）。

补丁：cases/image_framework_p010_budget_wrap/patch.diff（对 OpenHarmony 树 git apply --check 通过）
