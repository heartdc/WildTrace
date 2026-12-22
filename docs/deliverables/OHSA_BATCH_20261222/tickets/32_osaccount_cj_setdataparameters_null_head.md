# 工单 32/43：osaccount_cj_setdataparameters_null_head

## 漏洞名称
base/account/os_account osaccount_cj_setdataparameters_null_head（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：base/account/os_account
影响分支：OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/osaccount_cj_setdataparameters_null_head/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 入口，调用方可控的 CArrParameters{head=NULL,size>0} 进入 SetDataParameters 循环后对 head->key 解引用；影响限于调用进程



## 三、漏洞技术细节
osaccount_cj_setdataparameters_null_head

调用 FfiAppAccountAppAccountManagerVerifyCredential 或 FfiAppAccountAppAccountManagerSetAuthenticatorProperties，把 options.parameters（或 properties）设为 {head=NULL, size>0}。两个调用方（ParseContextForVerifyCredential / ParseContextForSetAuthenticatorProperties）都只判 `size != 0` 即进入 SetDataParameters —— 这正是进循环的条件。

源码定位：frameworks/appaccount/cj/src/appaccount_parameter_parse.cpp:162-166；frameworks/appaccount/cj/src/appaccount_impl.cpp:510-516,565-572；frameworks/appaccount/cj/src/appaccount_ffi.cpp:282-300；frameworks/appaccount/cj/include/appaccount_defination.h:96-112

同族 CJ 数组字段 head 未判空的第 9 个实例（udmf/ipc/kv/hiappevent/i18n/webview/bundle/rdb 之后，os_account 为新组件）。同批 P1_null_len 的另一条 bluetooth SppWrite 判为误报，见 docs/analysis/CANDIDATE_osaccount_setdataparameters_20261215.md。

## 四、PoC & Exploit
验证层级：重建库级复现（官方源码+官方编译参数重建）

bash tools/harness/repro/osaccount/build.sh；bash tools/harness/repro/osaccount/run.sh trigger   # expect SIGSEGV, run_exit=139；bash tools/harness/repro/osaccount/run.sh control   # expect returned=0, run_exit=0；bash tools/harness/repro/osaccount/run.sh control0  # head=NULL size=0 -> run_exit=0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/osaccount/build.sh（树内 clang + musl sysroot 编译 OH 的 appaccount_parameter_parse.cpp + shim，链接已构建 libwant.z.so / libutils.z.so；os_account 的 CJ FFI 库本产品未产出）",
 "command": "tools/harness/repro/osaccount/run.sh trigger|control|control0（musl libc.so 作加载器）",
 "observed": "trigger（head=NULL,size=1）：SIGSEGV，run_exit=139；gdb 崩溃 PC 落在 libappaccount_parse_rt.so 的代码段内，addr2line 定位 OHOS::AccountSA::SetDataParameters(CArrParameters, OHOS::AAFwk::WantParams&) @ appaccount_parameter_parse.cpp:166（即 head->key 那行）；control（valid head,size=1）正常返回 0；control0（head=NULL,size=0）循环未进入，返回 0。",
 "evidence": "tools/harness/repro/osaccount/evidence/{trigger,control,control0,addr2line}.log",
 "scope": "证据层级为「重建库（部分目标）」：编译 OH 的 appaccount_parameter_parse.cpp 全文件（未改一行），加上 C-linkage shim 以便 C 客户端调用；不是完整的 libcj_appAccount_ffi.z.so。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 SetDataParameters 入口对 parameters.head 判空（size<=0 或 head==nullptr 直接返回）。三个调用点（ParseContextForVerifyCredential 一处、ParseContextForSetAuthenticatorProperties 两处）也应同步校验，或统一在 CJ FFI 入口层校验。补丁示例见 patch.diff。

补丁：cases/osaccount_cj_setdataparameters_null_head/patch.diff（对 OpenHarmony 树 git apply --check 通过）
