# 工单 43/43：dsoftbus_compress_flag_prefix_cmp

## 漏洞名称
foundation/communication/dsoftbus dsoftbus_compress_flag_prefix_cmp（新发现）

## 漏洞类型 / 子类型
逻辑漏洞类 / 不正确的比较（CWE-697）

## 一、受影响的系统版本或硬件信息
组件：foundation/communication/dsoftbus
影响分支：OpenHarmony-v4.1-Release, OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release, master（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/dsoftbus_compress_flag_prefix_cmp/case.json）

## 二、漏洞影响
严重程度：Low（CVSS: CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N 3.5）
定级理由：对端设备信息里的 supportInfoCompress 被按其自身长度与常量 "true" 做 strncmp，任何前缀（含空串）都会把本地 isSupportCompress 置 true；后果是本地在认证消息上启用对端未必支持的压缩（协议状态与对端声明不符、认证可能失败）。无内存破坏、无机密性影响，按 Low 计。



## 三、漏洞技术细节
dsoftbus_compress_flag_prefix_cmp

对端在设备信息交换阶段把 supportInfoCompress 置为 "true" 的任一前缀（"t" / "tr" / "tru" / 空串）；本地 L2559 的分支（link type 不为 WIFI/USB/SESSION_KEY）即进入 SetCompressFlag，随后 isSupportCompress 被置 true，SetCompressFlagByAuthInfo（auth_session_message.c:199-213）据此对 deviceInfo 消息做 DataCompress。

源码定位：core/authentication/src/auth_session_json.c:2380-2398（SetCompressFlag）；core/authentication/src/auth_session_json.c:2387（strncmp 第三参为 strlen(compressCapa)）；core/authentication/src/auth_session_json.c:717（同文件同类比较取 strlen(TRUE_STRING_TAG)，正确写法对照）；core/authentication/src/auth_session_json.c:2561-2562（OptString → SetCompressFlag）；core/authentication/src/auth_session_message.c:199-213（SetCompressFlagByAuthInfo 依 isSupportCompress 决定是否 DataCompress）

候选文档 docs/analysis/dsoftbus_auth_compress_flag_prefix_cmp_20261210.md；2026-12-16 补等价 harness 并立为第 39 条。六分支均受影响（4.1 文件位置为 auth_session_message.c，5.0 起迁至 auth_session_json.c）。按候选文档口径定 Low：逻辑缺陷，非可利用的内存安全问题。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/dsoftbus_compress_cmp/build.sh          # trigger -> 4 MISMATCH, exit 1；bash tools/harness/repro/dsoftbus_compress_cmp/build.sh control  # true/false ok, exit 0

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/dsoftbus_compress_cmp/build.sh：host cc + ASan，harness.c 含 extracted.inc（SetCompressFlag 逐字，auth_session_json.c:2380-2398）+ shim.h（IsFeatureSupport 按 lnn_feature_capability.c:45-48 原样；NodeInfo/LnnGetLocalNodeInfo/AUTH_LOGD 为桩）",
 "command": "bash tools/harness/repro/dsoftbus_compress_cmp/build.sh [control]",
 "observed": "trigger：input=\"t\"→actual_support=1 expected=0 MISMATCH；\"tr\"、\"tru\"、\"\" 同样 MISMATCH；\"true\"→1 ok；\"false\"→0 ok；mismatches=4，trigger_exit=1。control：仅 \"true\"(1)/\"false\"(0)，mismatches=0，control_exit=0。",
 "evidence": "tools/harness/repro/dsoftbus_compress_cmp/evidence/{trigger,control}.log",
 "scope": "等价（函数级）：SetCompressFlag 逐字取自 gitcode master（与本地检出逐字一致）；IsFeatureSupport 上游原样；本地节点 feature 置 BIT_INFO_COMPRESS。逻辑缺陷无内存破坏，输出表即证据。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
改为等值比较 strcmp(compressCapa, TRUE_STRING_TAG) == 0，或与同文件 L717 一致用常量长度 strncmp(compressCapa, TRUE_STRING_TAG, strlen(TRUE_STRING_TAG)) == 0。见 cases/dsoftbus_compress_flag_prefix_cmp/patch.diff（镜像 patches/dsoftbus_compress_flag_prefix_cmp.patch）。

补丁：cases/dsoftbus_compress_flag_prefix_cmp/patch.diff（对 OpenHarmony 树 git apply --check 通过）
