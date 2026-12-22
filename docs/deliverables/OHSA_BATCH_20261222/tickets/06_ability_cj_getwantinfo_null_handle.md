# 工单 06/43：ability_cj_getwantinfo_null_handle

## 漏洞名称
foundation/ability/ability_runtime ability_cj_getwantinfo_null_handle（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/ability/ability_runtime
影响分支：OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/ability_cj_getwantinfo_null_handle/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 库 libcj_ability_ffi.z.so 导出 FFICJWantGetWantInfo / FFICJWantGetWantInfoV2：两入口未判 want 为空即把 want 强转为 AAFwk::Want* 并调用 actualWant->GetElement()（cj_want_ffi.cpp:195-196 / 259-260）；传 WantHandle=NULL 触发空指针解引用 SIGSEGV（真库 run_exit=139）。同文件 FFICJWantDelete/AddEntity/ParseUri 均有判空，唯两 Getter 缺失。影响限调用进程，按 Medium 5.5 计。



## 三、漏洞技术细节
ability_cj_getwantinfo_null_handle

调用 FFICJWantGetWantInfo(nullptr)。对照：用 FFICJElementNameCreateWithContent("","com.example.test","MainAbility","") 与 FFICJWantCreateWithWantInfo 创建有效 Want，GetWantInfo/GetWantInfoV2 正常返回 uri="ohos://demo" action="act.demo"。

源码定位：foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp:187-212（FFICJWantGetWantInfo：L196 actualWant->GetElement() 无判空）；foundation/ability/ability_runtime/frameworks/cj/ffi/cj_want_ffi.cpp:251-277（FFICJWantGetWantInfoV2：L260 同形）；tools/harness/repro/ability_cj_getwantinfo_null_handle/{client.cpp,run.sh,run_gdb.sh}；evidence/{trigger,control,gdb_trigger}.log 与 symbolize.txt（真库 SIGSEGV at cj_want_ffi.cpp:196）

同文件删除/增实体/解析 URI 入口已判空，两个 Getter 遗漏；触发无需服务端，纯本地 dlopen 即可。

## 四、PoC & Exploit
验证层级：真库级复现（官方构建产物直接驱动）

bash tools/harness/repro/ability_cj_getwantinfo_null_handle/run.sh      # 真库 trigger SIGSEGV exit 139; control exit 0；bash tools/harness/repro/ability_cj_getwantinfo_null_handle/run_gdb.sh  # gdb：libcj_ability_ffi 0x2829c = cj_want_ffi.cpp:196

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/ability_cj_getwantinfo_null_handle/run.sh：树内 clang + musl sysroot 编译 dlopen 客户端，直接驱动随树产出 libcj_ability_ffi.z.so（FFICJWantGetWantInfo / V2）",
 "command": "MSYS_NO_PATHCONV=1 wsl bash tools/harness/repro/ability_cj_getwantinfo_null_handle/run.sh（及 run_gdb.sh）",
 "observed": "trigger：调用 FFICJWantGetWantInfo(nullptr) 打印后 SIGSEGV（run_exit=139）；gdb pc 映射 libcj_ability_ffi.z.so file offset 0x2829c，llvm-addr2line 符号化为 FFICJWantGetWantInfo.cfi cj_want_ffi.cpp:196。control：创建合法 ElementName+Want 后 GetWantInfo 返回 uri=ohos://demo action=act.demo，GetWantInfoV2 同，control_exit=0。",
 "evidence": "tools/harness/repro/ability_cj_getwantinfo_null_handle/evidence/{trigger,control,gdb_trigger}.log；symbolize.txt",
 "scope": "真库：直接驱动 out/x86_64_virt/ability/ability_runtime/libcj_ability_ffi.z.so（树内构建产物，修复前形态）；仅用树内 clang + musl sysroot 编译客户端，未复制被测实现。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 FFICJWantGetWantInfo / FFICJWantGetWantInfoV2 入口增加 `if (want == nullptr) { TAG_LOGE(AAFwkTag::DEFAULT, "null want"); return nullptr; }`（补丁见 cases/ability_cj_getwantinfo_null_handle/patch.diff，镜像 patches/ability_cj_getwantinfo_null_handle.patch）。

补丁：cases/ability_cj_getwantinfo_null_handle/patch.diff（对 OpenHarmony 树 git apply --check 通过）
