# 工单 25/43：image_p010_swap_bufsize_oob

## 漏洞名称
foundation/multimedia/image_framework image_p010_swap_bufsize_oob（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 越界读（CWE-125）

## 一、受影响的系统版本或硬件信息
组件：foundation/multimedia/image_framework
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/image_p010_swap_bufsize_oob/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:H 6.1）
定级理由：真库 libimage_native.z.so 导出 ImageFormatConvertUtils::RGBA1010102ToNV21P010（RGBA1010102→YCRCB_P010）：SwapNV21P010 按 DestConvertInfo.width/height 或 yStride/uvStride 计算 midBufferSize 后，未校验 destInfo.bufferSize 即执行 memcpy_s(midBuffer, midBufferSize, destInfo.buffer, midBufferSize)。调用方给出 8×8 RGBDataInfo 但 destInfo 64×64（bufferSize=192）时 midBufferSize=12288，memcpy_s 从 destInfo.buffer 读越界（真库 SIGSEGV run_exit=139，SwapNV21P010 image_format_convert_utils.cpp:387）；越界读取的数据随后写回输出缓冲，且可确定致崩溃，定 Medium 6.1。



## 三、漏洞技术细节
image_p010_swap_bufsize_oob

调用 ImageFormatConvertUtils::RGBA1010102ToNV21P010(src=8×8 RGBA_1010102 256B, RGBDataInfo{8,8,32}, DestConvertInfo{width=64,height=64,format=YCRCB_P010,allocType=0,buffer=页首可读写页,bufferSize=192,yStride=64,uvStride=64}, SRGB)。对照：destInfo 8×8、yStride=uvStride=8、bufferSize=192 时 midBufferSize=192，返回 true、control_exit=0。

源码定位：foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:372-393（SwapNV21P010：L374-375 midBufferSize，L387 memcpy_s 无 bufferSize 校验）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:518-540（RGBA1010102ToP010SoftDecode 按 RGBDataInfo 写入后调用 SwapNV21P010）；foundation/multimedia/image_framework/frameworks/innerkitsimpl/converter/src/image_format_convert_utils.cpp:1130-1140（RGBA1010102ToNV21P010 导出包装）；tools/harness/repro/image_p010_swap_bufsize_oob/{client.cpp,run.sh,run_gdb.sh}；evidence/{control,trigger,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at SwapNV21P010 image_format_convert_utils.cpp:387）

与 #54（RGBA1010102 中间缓冲 uint32 回绕）/#55（dest 尺寸不一致）不同：本案发生在 P010 输出的 SwapNV21P010 交换步骤，根因是 midBufferSize 未与 destInfo.bufferSize 校验；5.0-6.0 与 7.0 计算 midBufferSize 的字段不同但均缺该校验，同一组 (rgb 8×8, dest 64×64) 参数可在两条公式下均得到 12288。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/image_p010_swap_bufsize_oob/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/image_p010_swap_bufsize_oob/run_gdb.sh  # gdb：libimage_native 0xbd049 = SwapNV21P010 image_format_convert_utils.cpp:387

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/image_p010_swap_bufsize_oob/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端（--target=x86_64-linux-ohos --sysroot=$OUT/obj/third_party/musl），直接驱动随树产出 libimage_native.z.so（dlsym RGBA1010102ToNV21P010）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/image_p010_swap_bufsize_oob/run.sh（及 run_gdb.sh）",
 "observed": "trigger：rgb 8×8、dest 64×64、bufferSize=192、yStride=uvStride=64 → SwapNV21P010 midBufferSize=12288，打印调用行后 SIGSEGV（trigger_exit=139）；gdb：memcpy ← libsec_shared memcpy_s ← libimage_native offset 0xbd049（SwapNV21P010，反汇编 bd044 callq memcpy_s@plt，src=16(%r15)=destInfo.buffer），llvm-addr2line → image_format_convert_utils.cpp:387。control：dest 8×8、stride 8/8、bufferSize=192 → midBufferSize=192，返回 true，control_exit=0。",
 "evidence": "tools/harness/repro/image_p010_swap_bufsize_oob/evidence/{control,trigger,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/multimedia/image_framework/libimage_native.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 SwapNV21P010 计算 midBufferSize 后校验 `destInfo.buffer != nullptr` 及 `destInfo.allocType != AllocatorType::DMA_ALLOC && destInfo.bufferSize < midBufferSize` 时返回 false，同时把 midBufferSize 乘法提升为 size_t（与上游 master ec5bd934 修复一致）；补丁见 cases/image_p010_swap_bufsize_oob/patch.diff（镜像 patches/image_p010_swap_bufsize_oob.patch）。

补丁：cases/image_p010_swap_bufsize_oob/patch.diff（对 OpenHarmony 树 git apply --check 通过）
