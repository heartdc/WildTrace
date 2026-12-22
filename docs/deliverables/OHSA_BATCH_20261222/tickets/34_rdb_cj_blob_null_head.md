# 工单 34/43：rdb_cj_blob_null_head

## 漏洞名称
foundation/distributeddatamgr/relational_store rdb_cj_blob_null_head（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 空指针解引用（CWE-476）

## 一、受影响的系统版本或硬件信息
组件：foundation/distributeddatamgr/relational_store
影响分支：master, OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/rdb_cj_blob_null_head/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H 5.5）
定级理由：本地 CJ FFI 入口，调用方传入的 blob 数组 head 未判空即下标解引用，空指针解引用；影响限于调用进程



## 三、漏洞技术细节
rdb_cj_blob_null_head

调用任一含 ValueType 参数的 RdbPredicates FFI 入口，把 value.type 设为 TYPE_BLOB、value.Uint8Array.head 设为 NULL、size 设为正数。控制流进入 ValueTypeToValueObjectBlob 的 for 循环，第一次迭代即对 NULL 取下标。

源码定位：frameworks/cj/src/relational_store_utils.cpp:74-80；frameworks/cj/src/relational_store_impl_rdbpredicatesproxy_comparison.cpp:22-52；frameworks/cj/src/relational_store_predicates_ffi.cpp:248-350；tools/harness/repro/rdb_cj_equiv/{extracted.inc,shim.h,harness.cpp,build.sh}；evidence/{trigger,control}.log

与 udmf_ffi_setproperties_null_tag、ipc_cj_array_null_validation、kv_ffi_array_validation、hiappevent_cj_params_null_head 同属「CJ 数组字段未判空」一族，本条是该族在 relational_store 上的实例。该族已在 ipc / udmf / kv / hiappevent 四处取得运行级证据，本条因 CJ 库未构建而停在源码级。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）



运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/rdb_cj_equiv/build.sh：host c++ -g -O0 -fsanitize=address；extracted.inc 逐字包含 ValueTypeToValueObjectBlob（relational_store_utils.cpp L74-81，本地 2026-12-10 快照）；shim.h 按 relational_store_utils.h 复刻 CArrUI8/ValueType 与 NativeRdb::ValueObject(Blob)",
 "command": "bash tools/harness/repro/rdb_cj_equiv/build.sh [control]",
 "observed": "trigger：ValueType{Uint8Array.head=NULL,size=4} → ASan SEGV on unknown address 0x0（READ，zero page），栈 #4 ValueTypeToValueObjectBlob extracted.inc:10（= 源 L78 head[j]），trigger_exit=1；control：head 指向 4 字节 payload → blob size=4 且字节一致，control PASS，control_exit=0。",
 "evidence": "tools/harness/repro/rdb_cj_equiv/evidence/{trigger,control}.log",
 "scope": "等价 harness：ValueTypeToValueObjectBlob 逐字取自本地修复前文件；CArrUI8/ValueType/ValueObject 按原头文件最小复刻；未链接真 libcj_relational_store_ffi.z.so（该库在本产品构建中缺失，早期真库构建尝试见 historical_blocker），证据层级为 reproduced_equivalent。",
 "historical_blocker": "本产品未构建 libcj_relational_store_ffi.z.so（out/x86_64_virt 下只有 libnative_rdb.z.so 等依赖库）。尝试单独编译 relational_store_utils.cpp 链真 rdb 库时，遇到 libcxx（libcxx-ohos 的 __threading_support / __errc）与 musl sysroot 的配置不匹配：errno / EINTR / E

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
在 ValueTypeToValueObjectBlob 循环前判空：if (value.Uint8Array.size > 0 && value.Uint8Array.head == nullptr) { 返回空 ValueObject 或错误 }。或统一在 FFI 入口处校验 ValueType 的数组字段，与 udmf / ipc / kv 的修法保持一致。

补丁：cases/rdb_cj_blob_null_head/patch.diff（对 OpenHarmony 树 git apply --check 通过）
