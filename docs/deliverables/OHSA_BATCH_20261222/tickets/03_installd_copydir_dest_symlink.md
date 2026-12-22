# 工单 03/43：installd_copydir_dest_symlink

## 漏洞名称
foundation/bundlemanager/bundle_framework installd_copydir_dest_symlink（新发现）

## 漏洞类型 / 子类型
内存安全类 / CWE-59

## 一、受影响的系统版本或硬件信息
组件：foundation/bundlemanager/bundle_framework
影响分支：master, OpenHarmony-v4.1-Release, OpenHarmony-v5.0-Release, OpenHarmony-v5.1-Release, OpenHarmony-v6.0-Release, OpenHarmony-v7.0-Release（branch_evidence 逐分支核验）
源码基线：OpenHarmony master 检出（详见 WildTrace 仓 cases/installd_copydir_dest_symlink/case.json）

## 二、漏洞影响
严重程度：High（CVSS: CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H 7.0）
定级理由：installd 以 root 身份运行；目的路径的符号链接未被拒绝，可导致对任意文件执行截断、chown、chmod。利用需竞态/预置条件（AC:H），但一旦成立影响为高（改属主后可写系统文件）



## 三、漏洞技术细节
installd_copydir_dest_symlink

在目的目录中预先放置一个符号链接（指向目标文件），随后触发 CopyDir 拷贝同名普通文件：ofstream 截断目标文件，chown 把目标属主改为传入的 uid/gid，chmod 改其权限。三步均以 installd 的 root 身份执行。

源码定位：services/bundlemgr/src/installd/installd_operator.cpp:4407-4495；services/bundlemgr/src/installd/installd_operator.cpp:2502-2525；services/bundlemgr/src/installd/installd_operator.cpp:1865-1875

与本报告 bundle_cj_ffi_null_cstr 同属「防护不一致」类：同一文件内部分路径已加固、部分未加固。本条汇总了 7 个同型位置，不再拆成多个案例——形态相同、修法相同，合并更能支撑「系统性」判断。扫描器在 LinkDedupedSo 处报的 P11_toctou 经核为误报：那里用 lstat() 取状态、rename() 操作链接本身，均不跟随符号链接。

## 四、PoC & Exploit
验证层级：源码级核验（缺陷形态在位，运行环境未建立）



运行证据：
{
 "archived": true,
 "result": "PRIMITIVE_DEMONSTRATED",
 "what_is_demonstrated": "CopyDir 在目的路径上执行的三步操作（截断 / chown / chmod）全部跟随预置的符号链接——用等价的系统调用序列在用户态完整复现。",
 "what_is_not_demonstrated": "installd 本身未被驱动。它是常驻 root 守护进程、经 IPC 接收请求，隔离 harness 无法以同等权限与真实调用链跑通；且具体可行性取决于目的目录可写性这一前置条件。",
 "observed": "前置：target mode=0644 size=17 content=\"PROTECTED-CONTENT\"；三步之后：target mode=0666 size=1 content=\"X\"。目标文件被截断且权限被改。",
 "evidence": "tools/harness/repro/installd/evidence/primitive_demo.log",
 "poc": "cases/installd_copydir_dest_symlink/poc.c（cc -O1 -o poc_symlink poc.c && ./poc_symlink）",
 "conclusion": "机制层面已可复现，但服务层面的端到端证据缺失，层级保持源码级。",
 "real_function_attempt": {
  "date": "2026-12-15",
  "goal": "独立编译 installd_operator.cpp 并直接调用 InstalldOperator::CopyDir()，把机制演示升级为真函数执行",
  "progress": "tools/harness/repro/installd/build.sh 已补 10 个 include 路径 + ffrt.h 桩头",
  "blocked_at": "el5_filekey_manager_kit.h 缺 data_lock_type.h —— 每补一个头拉出下一个子系统，链条未收敛",
  "decision": "停止追头；保留脚本供后续接手。第 26 条维持源码级 + 机制演示。"
 }
}

对照结果：
边界声明（如实）：

## 五、修复及缓解措施建议
目的侧统一改为不跟随符号链接：拷贝前用 O_NOFOLLOW 打开目的文件（已有 L4244、L7554 的先例可参照），随后对已打开的 fd 调用 fchown/fchmod；或拷贝前用 fstatat(AT_SYMLINK_NOFOLLOW) 拒绝目的路径上的链接。

补丁：cases/installd_copydir_dest_symlink/patch.diff（对 OpenHarmony 树 git apply --check 通过）
