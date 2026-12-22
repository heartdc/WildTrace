# 工单 27/43：image_stride_oob_read

## 漏洞名称
foundation/multimedia/image_framework image_stride_oob_read（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 越界读（CWE-125）

## 一、受影响的系统版本或硬件信息
组件：foundation/multimedia/image_framework
影响分支：OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/image_stride_oob_read/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:H 6.1）
定级理由：真库 libimage_native.z.so 导出 ImageFormatConvert::ConvertImageFormat(const ConvertDataInfo&, DestConvertInfo&)：CheckConvertDataInfo 只按宽高校验源 bufferSize，不校验 ConvertDataInfo::stride；v7.0/master 的 RGBConvert 直接将非零 srcDataInfo.stride 写入 RGBDataInfo，经 RGBToYuvParam → AVFrame::linesize[0] 传给 swscale。传 stride=0x10000000 时 swscale 在 libswscale/input.c:278 读取越界源行，真库 SIGSEGV（run_exit=139）。越界读到的源内存被转换为输出 YUV 数据（潜在信息泄露）并能确定致崩溃，定 Medium 6.1。



## 三、漏洞技术细节
image_stride_oob_read

调用 ImageFormatConvert::ConvertImageFormat(src, dest)：src.buffer 为 64x64 RGBA_8888（16384 字节堆缓冲），src.bufferSize=16384，src.imageSize=64x64，src.pixelFormat=RGBA_8888(3)，src.colorSpace=SRGB(2)，src.stride=0x10000000；dest.width=64，dest.height=64，dest.format=NV12(9)，dest.allocType=0。对照：同一输入 stride=0 时返回 0，dest.bufferSize=6144。

源码定位：foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp:415-439（CheckConvertDataInfo 无 stride 校验）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert.cpp:319-352（RGBConvert：L336-338 使用 srcDataInfo.stride）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:1333-1362,1215-1225,134-145（RGBToYuv/AlignBufferCore/RGBToYuvParam 把 stride 交给 swscale）；tools/harness/repro/image_stride_oob_read/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at libswscale/input.c:278）

与 image_convert_dest_size_mismatch_p010 不同：本案不涉及目标尺寸不一致或整数回绕，而是源 RGB 行跨距 stride 未做下界/缓冲边界校验，被 swscale 直接当 linesize 使用导致越界读。宽高取偶数以绕过 AlignSrcBuffer 的补齐复制。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/image_stride_oob_read/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/image_stride_oob_read/run_gdb.sh  # gdb：libohosffmpeg 0x644d95 = input.c:278

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/image_stride_oob_read/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），直接驱动随树产出 libimage_native.z.so（dlsym ConvertImageFormat 符号）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/image_stride_oob_read/run.sh（及 run_gdb.sh）",
 "observed": "trigger：stride=0x10000000 打印调用行后 SIGSEGV（run_exit=139）；gdb pc 0x7ffff4a84d95 映射 libohosffmpeg.z.so file offset 0x644d95，llvm-addr2line 符号化为 rgb16_32ToY_c_template libswscale/input.c:278；反汇编 rgb32ToY_c 0x644d95 `movl (%rsi,%rcx),%ecx` 读取源行。control：stride=0 返回 0、dest.bufferSize=6144，control_exit=0。",
 "evidence": "tools/harness/repro/image_stride_oob_read/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/multimedia/image_framework/libimage_native.z.so（树内构建产物，修复前形态）及依赖 libohosffmpeg.z.so；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 RGBConvert 中对 srcDataInfo.stride 增加校验：先调用 CalcRGBStride 得到最小行字节数 minStride；若 srcDataInfo.stride != 0，则要求 stride >= minStride 且 (uint64_t)stride*(height-1)+minStride <= bufferSize，否则返回 ERR_IMAGE_INVALID_PARAMETER；缓冲不足时先释放 CreateMemory 分配。补丁见 cases/image_stride_oob_read/patch.diff（镜像 patches/image_stride_oob_read.patch）。

补丁：cases/image_stride_oob_read/patch.diff（对 OpenHarmony 树 git apply --check 通过）
