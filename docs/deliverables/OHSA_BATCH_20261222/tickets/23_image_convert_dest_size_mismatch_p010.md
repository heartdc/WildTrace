# 工单 23/43：image_convert_dest_size_mismatch_p010

## 漏洞名称
foundation/multimedia/image_framework image_convert_dest_size_mismatch_p010（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 越界写（CWE-787）

## 一、受影响的系统版本或硬件信息
组件：foundation/multimedia/image_framework
影响分支：OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/image_convert_dest_size_mismatch_p010/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:H 5.3）
定级理由：真库 libimage_native.z.so 导出 ImageFormatConvert::ConvertImageFormat(const ConvertDataInfo&, DestConvertInfo&)：YUVConvert 按调用方给的 destInfo.width/height 分配目标缓冲（1x1 NV12 ≈2-4 字节），但 YuvP010ToYuv 用 yuvDataInfo.yWidth/yHeight（源 64x64）构造 DestConvertParam 并 swscale 写入完整 6144 字节，堆元数据被冲毁后 sws_freeContext→ff_free_filters→free 崩溃（真库 SIGSEGV run_exit=139）。ConvertImageFormat 未校验目标尺寸与源尺寸关系；master 08b939bc 仍未修复。后果为堆越界写/崩溃，定 Medium 5.3。



## 三、漏洞技术细节
image_convert_dest_size_mismatch_p010

调用 ImageFormatConvert::ConvertImageFormat(ConvertDataInfo{buffer=12288B P010, bufferSize=12288, imageSize=64x64, pixelFormat=YCBCR_P010, yuvDataInfo{yWidth=64,yHeight=64,uvWidth=32,uvHeight=32,yStride=64,uvStride=64,uvOffset=4096}}, DestConvertInfo{width=1,height=1,format=NV12,allocType=0})。对照：dest 64x64 返回 0。

源码定位：foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp:279-317（YUVConvert：按 destInfo.width/height 分配；无尺寸一致性校验）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp:354-368（ConvertImageFormat 入口仅校验源与目标格式）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:738-748（YuvP010ToYuv：destParam 取 yDInfo.yWidth/yHeight）；tools/harness/repro/image_convert_dest_size_mismatch_p010/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV；gdb 帧 sws_freeContext→ff_free_filters→free）

与 image_rgba1010102_budget_wrap 不同：本案不依赖整数回绕，而是目标分配尺寸（destInfo）与转换写入尺寸（yuvDataInfo）不一致且入口未校验。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/image_convert_dest_size_mismatch_p010/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/image_convert_dest_size_mismatch_p010/run_gdb.sh  # gdb：libohosffmpeg 0x669e7f = swscale slice.c:393 (sws_freeContext)

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/image_convert_dest_size_mismatch_p010/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端，驱动随树产出 libimage_native.z.so（dlsym ImageFormatConvert::ConvertImageFormat 符号）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/image_convert_dest_size_mismatch_p010/run.sh（及 run_gdb.sh）",
 "observed": "trigger：源 64x64 P010、dest 1x1 NV12 → SIGSEGV（run_exit=139）；gdb pc 落 libc.so get_meta/__libc_free，栈帧 #2 libohosffmpeg.z.so offset 0x669e7f = ff_free_filters slice.c:393 ← sws_freeContext utils.c:2533（堆元数据被 6144 字节越界写破坏后在释放时崩溃）。control：dest 64x64 → returned 0 dest.bufferSize=6144，control_exit=0。",
 "evidence": "tools/harness/repro/image_convert_dest_size_mismatch_p010/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/multimedia/image_framework/libimage_native.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 ConvertImageFormat(ConvertDataInfo,DestConvertInfo) 入口补齐目标尺寸约定：destInfo.width/height 为 0 时按源 imageSize 填充，非 0 且小于/不等于源尺寸时拒绝（或让 YuvP010ToYuv/YuvP010ToRGB10/RGBToYuvP010 统一用 destInfo.width/height 构造 DestConvertParam 并保证分配尺寸一致）。补丁见 cases/image_convert_dest_size_mismatch_p010/patch.diff（镜像 patches/image_convert_dest_size_mismatch_p010.patch）。

补丁：cases/image_convert_dest_size_mismatch_p010/patch.diff（对 OpenHarmony 树 git apply --check 通过）
