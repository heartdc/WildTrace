# 工单 26/43：image_rgba1010102_budget_wrap

## 漏洞名称
foundation/multimedia/image_framework image_rgba1010102_budget_wrap（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 整数溢出（CWE-190）

## 一、受影响的系统版本或硬件信息
组件：foundation/multimedia/image_framework
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/image_rgba1010102_budget_wrap/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:H 5.3）
定级理由：真库 libimage_native.z.so 导出 ImageFormatConvertUtils::NV12ToRGBA1010102/NV21ToRGBA1010102：YUVToRGBA1010102SoftDecode 以 `(size_t)(yDInfo.yWidth * yDInfo.yHeight * BYTES_PER_PIXEL_RGB)` 计算中间缓冲，乘法在 uint32 内回绕（w=45761,h=62571 时 3*w*h=0x200000001→1），new uint8_t[1] 后 swscale NV12→RGB24 按 45761×62571 写满整帧，在 yuv2rgb_write_full（output.c:1948 `dest[0]=R>>22`）越界写堆。真库 SIGSEGV run_exit=139；同文件 P010ToRGBA10101012SoftDecode/RGB10ToYuv/RGBA1010102ToP010SoftDecode 三处同形。触发需调用方或解码元数据给出极端宽度/高度组合，AC:H；后果为堆破坏/崩溃，定 Medium 5.3（与 image_framework_p010_budget_wrap 同口径）。



## 三、漏洞技术细节
image_rgba1010102_budget_wrap

调用 NV12ToRGBA1010102(src=6GiB MAP_NORESERVE 匿名源缓冲, YUVDataInfo{yWidth=45761,yHeight=62571,uvWidth=22881,uvHeight=31286,yStride=45761,uvStride=45762,yOffset=0,uvOffset=45761*62571}, DestConvertInfo{width=45761,height=62571,format=RGBA_1010102,buffer=64B}, SRGB)。对照：w=8,h=8→midBufferSize=192，返回 true。

源码定位：foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:586-607（YUVToRGBA1010102SoftDecode：L589 uint32 乘法回绕）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:232-245,476-489,514-526（同形三处）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:1029-1036（NV12/NV21ToRGBA1010102 导出包装）；tools/harness/repro/image_rgba1010102_budget_wrap/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at swscale output.c:1948）

触发利用了导出符号直接可传 YUVDataInfo 的边界；6GiB 源缓冲用 MAP_NORESERVE 懒映射，保证先到目的堆越界写而非源读越界。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/image_rgba1010102_budget_wrap/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/image_rgba1010102_budget_wrap/run_gdb.sh  # gdb：libohosffmpeg 0x64fc34 = output.c:1948

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/image_rgba1010102_budget_wrap/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端，直接驱动随树产出 libimage_native.z.so（dlsym NV12ToRGBA1010102）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/image_rgba1010102_budget_wrap/run.sh（及 run_gdb.sh）",
 "observed": "trigger：w=45761 h=62571，midBufferSize=(uint32)(w*h*3)=1，打印调用行后 SIGSEGV（run_exit=139）；gdb pc 0x7ffff51cfc34 映射 libohosffmpeg.z.so file offset 0x64fc34，llvm-addr2line 符号化为 yuv2rgb_write_full libswscale/output.c:1948（dest[0] = R >> 22;），调用帧 yuv2rgb_full_1_c_template output.c:2184。control：8x8 返回 true，control_exit=0。",
 "evidence": "tools/harness/repro/image_rgba1010102_budget_wrap/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/multimedia/image_framework/libimage_native.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
将四处 width*height*bytes 的中间缓冲计算提前用 64 位或显式溢出检查（与 master 08b939bc 一致：`CheckMulOverflow<uint32_t>(w,h,bpp)`，随后 `static_cast<size_t>(w)*h*bpp`），并拒绝超过 PIXEL_MAP_MAX_RAM_SIZE 的结果；不要在 uint32 中先乘后 cast。补丁见 cases/image_rgba1010102_budget_wrap/patch.diff（镜像 patches/image_rgba1010102_budget_wrap.patch，覆盖 L235/L479/L517/L589 四处）。

补丁：cases/image_rgba1010102_budget_wrap/patch.diff（对 OpenHarmony 树 git apply --check 通过）
