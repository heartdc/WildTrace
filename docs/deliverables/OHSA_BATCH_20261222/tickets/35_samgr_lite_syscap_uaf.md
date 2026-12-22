# 工单 35/43：samgr_lite_syscap_uaf

## 漏洞名称
foundation/systemabilitymgr/samgr_lite samgr_lite_syscap_uaf（新发现）

## 漏洞类型 / 子类型
内存破坏与执行类 / 释放后使用（CWE-416）

## 一、受影响的系统版本或硬件信息
组件：foundation/systemabilitymgr/samgr_lite
影响分支：OpenHarmony-v4.1-Release, OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, master, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/samgr_lite_syscap_uaf/case.json）

## 二、漏洞影响
严重程度：Medium（CVSS: CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H 5.1）
定级理由：samgr_lite ParseSysCap 的错误处理分支在 SAMGR_Free(impl) 之后立刻用 impl->name 作为日志参数读取已释放堆块；触发需 VECTOR_Add 扩容分配失败（内存紧张）或 int16 容量溢出，故 AC:H



## 三、漏洞技术细节
samgr_lite_syscap_uaf

ParseSysCap 遍历 systemCapability 数组，对每个能力分配 SysCapImpl 后 VECTOR_Add；当 VECTOR_Add 返回 INVALID_INDEX（扩容 SAMGR_Malloc 失败或容量溢出）时进入错误分支：SAMGR_Free(impl) 后 HILOG_ERROR 仍读取 impl->name。

源码定位：samgr_server/source/samgr_server.c:594-645（ParseSysCap）；samgr_server/source/samgr_server.c:638-639（释放后读取）；samgr/source/common.c（VECTOR_Add，OH 原样）；samgr/adapter/posix/memory_adapter.c:25（SAMGR_Free = free）

候选文档 docs/analysis/systemabilitymgr_samgr_lite_syscap_uaf_20261210.md；本轮（12-15）补等价 ASan 复现并立为第 29 条。v7.0 分支 gitee 尚未发布，标 unknown。缺陷属错误处理路径的 UAF 读（非写入），严重度按 AC:H 计 5.1。

## 四、PoC & Exploit
验证层级：等价级复现（源码同构单元+同输入形态）

bash tools/harness/repro/samgr_syscap/build.sh      # trigger -> ASan heap-use-after-free；（在 build.sh 内对照：./repro control -> exit 0）

运行证据：
{
 "archived": true,
 "result": "REPRODUCED",
 "build": "tools/harness/repro/samgr_syscap/build.sh：host cc + ASan，编译 harness.c（ParseSysCap 函数体 parse_syscap_body.inc 取自 OH samgr_server.c:594-645，逐行一致）+ OH 原样 common.c（VECTOR_*）",
 "command": "bash tools/harness/repro/samgr_syscap/build.sh（trigger/control 模式）",
 "observed": "trigger：注入 VECTOR_Add 扩容分配失败（32 字节），ASan 报 heap-use-after-free，READ of size 2，栈顶 ParseSysCap parse_syscap_body.inc:46（即 HILOG_ERROR 行），free 发生在 SAMGR_Free harness.c:64；control：不注入分配失败，正常注册，exit=0。",
 "evidence": "tools/harness/repro/samgr_syscap/evidence/{trigger,control}.log",
 "scope": "等价 ASan 级：OH 函数体与 VECTOR 代码原样，cJSON/hilog/securec 为测试替身；未在真机/镜像运行；触发依赖分配失败注入而非真实内存压力。"
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
把 HILOG_ERROR 移到 SAMGR_Free 之前（先记录再释放）；见 cases/samgr_lite_syscap_uaf/patch.diff（镜像 patches/samgr_lite_syscap_uaf.patch）。

补丁：cases/samgr_lite_syscap_uaf/patch.diff（对 OpenHarmony 树 git apply --check 通过）
