# 工单 29/43：ipc_cj_write_array_len_overflow

## 漏洞名称
foundation/communication/ipc/interfaces/innerkits/cj ipc_cj_write_array_len_overflow（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 整数溢出（CWE-190）

## 一、受影响的系统版本或硬件信息
组件：foundation/communication/ipc/interfaces/innerkits/cj
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/ipc_cj_write_array_len_overflow/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ IPC FFI 库 libcj_ipc_ffi.z.so 导出 Write*Array 入口：CJIntArray.len 为 uint32_t，CJ_WriteIntArray 以 `BYTE_SIZE_32 * (value.len + 1)` 做容量预检，其中 `(value.len + 1)` 在 uint32_t 内回绕：len=0xFFFFFFFF 时得 0，CheckWriteCapacity(0) 放行，随后 `for (i < value.len)` 循环解引用 value.data[i] 越界读（0x40000000*4 亦回绕）。随树真库因开启 UBSan minimal，溢出被 add-overflow 检查在小节前 trap：'ubsan: add-overflow'，SIGILL run_exit=132，符号化到 message_sequence_impl.cpp:416；无 UBSan 的生产构建将沿该回绕跳过容量检查并发生堆外读。影响限调用进程，按 Medium 5.5 计。



## 三、漏洞技术细节
ipc_cj_write_array_len_overflow

FfiRpcMessageSequenceImplCreate() 得合法 id=1；构造 CJIntArray{data=可读写页末 4 字节, len=0xFFFFFFFF}，调用 FfiRpcMessageSequenceImplWriteIntArray(id,arr,&err)。对照：CJIntArray{data=2 个 int32, len=2} 返回 err=0（exit 0）。

源码定位：foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp:411-432（CJ_WriteIntArray：L416 容量预检 uint32 回绕；L419-426 越界读循环）；foundation/communication/ipc/interfaces/innerkits/cj/src/message_sequence_impl.cpp:367-388,389-410,499-520,521-542（Byte/Short/Boolean/CharArray 同形）；foundation/communication/ipc/interfaces/innerkits/cj/include/ipc_utils_ffi.h:79-122（CJ*Array 的 `uint32_t len` 定义）；tools/harness/repro/ipc_cj_write_array_len_overflow/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGILL at message_sequence_impl.cpp:416，ubsan add-overflow）

随树 x86_64_virt 库开启 libclang_rt.ubsan_minimal（NEEDED），故回绕在 incl 处被 trap 为 SIGILL 而非走到越界读；这恰证明溢出点在 L416。guard-page 客户端用于说明无插桩构建的后续访存后果。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/ipc_cj_write_array_len_overflow/run.sh      # 真库 trigger ubsan add-overflow SIGILL exit 132; control exit 0；bash tools/harness/repro/ipc_cj_write_array_len_overflow/run_gdb.sh  # gdb：libcj_ipc_ffi 0x21b12 返址 = CJ_WriteIntArray message_sequence_impl.cpp:416

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/ipc_cj_write_array_len_overflow/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端，驱动随树产出 libcj_ipc_ffi.z.so（FfiRpcMessageSequenceImplCreate / WriteIntArray）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/ipc_cj_write_array_len_overflow/run.sh（及 run_gdb.sh）",
 "observed": "trigger：len=4294967295 -> 打印调用行后 'ubsan: add-overflow'，SIGILL run_exit=132；gdb rip 落 libclang_rt.ubsan_minimal.so file offset 0x23f8，栈返址映射 libcj_ipc_ffi.z.so file offset 0x21b12；反汇编 CJ_WriteIntArray 0x21a30 起 `movl %edx,%eax; incl %eax; je 0x21b0d; callq __ubsan_handle_add_overflow_minimal_abort@plt`，addr2line 0x21b14 → message_sequence_impl.cpp:416。control：len=2 data 有效 -> returned err=0，control_exit=0。",
 "evidence": "tools/harness/repro/ipc_cj_write_array_len_overflow/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/communication/ipc/libcj_ipc_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
五处容量预检把 uint32 加法提升到 size_t：`CheckWriteCapacity(SIZE * (static_cast<size_t>(value.len) + 1))`（Byte/Short/Int/Boolean/CharArray），或显式拒绝 `value.len == UINT32_MAX` 并在循环前校验；同时保持现有 data 判空（既有修复见 ipc_cj_array_null_validation）。补丁见 cases/ipc_cj_write_array_len_overflow/patch.diff（镜像 patches/ipc_cj_write_array_len_overflow.patch）。

补丁：cases/ipc_cj_write_array_len_overflow/patch.diff（对 OpenHarmony 树 git apply --check 通过）
