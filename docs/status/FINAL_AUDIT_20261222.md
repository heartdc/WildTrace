# 收尾核验报告（2026-12-22）

停止挖掘后的全量收尾核验：PoC 有效性、严重度与影响范围、修复方案完备性、报告生成链路。

## 1. 档案完整性盘点（66 案）

| 检查项 | 结果 |
|---|---|
| PoC 文件（poc.c/poc.cpp/poc） | 66/66 |
| severity + severity_rationale + CVSS | 66/66（无缺 rationale、无缺 CVSS） |
| branch_evidence 六分支 | 66/66（396 格） |
| 修复表示（patch.diff 或 fix_recommendation） | 66/66 |
| runtime_evidence 字段 | 4 案缺失属口径正常：3 案 source_verified 有 evidence_locations 源级定位替代（curl_native_ca/cfhd/nvdec），netmanager 有 result=SOURCE_ONLY 说明 |
| 基本归档材料覆盖 | 66/66（案例级归档覆盖率 100%）；按 12 类证据字段审计：703 个适用字段中 613 个完整（证据字段完整率 87.20%），另 83 部分完整、7 空缺 |

runtime_status 分布：真库 22 / 等价 17 / 源码级 14 / 重建库 13。

工单状态：45 案已提交 OpenHarmony 漏洞奖励计划（截至 2026-12-22；21 个第三方 CVE 下游缺口不在受理范围，其中 IPC、HiAppEvent 2 案此前已提交，其余 43 案本轮提交），官方确认尚未反馈。

工单统计口径：45 项独立候选案例 = 本轮 43 项新增提交记录 + 2 项历史提交记录（IPC、HiAppEvent），按案例编号去重；45 案与 45 个互异工单号一一对应，即 45 张独立工单。已提交数与官方确认数分列：已提交 45，官方确认 0（截至 2026-12-22 尚未反馈）；第三方库 CVE 下游缺口 15 张工单已被退回，不计入 45。

## 2. PoC 复跑（分层抽样 + 全量可跑面）

**真库层（22 案中 15 案复跑）**：ability×2、bundle_zip、color、image_null、udmf_free、ipc_len_overflow（exit 132 断言形态符合）、openssl（VULNERABLE 语义差异判定）、ipc_cj、udmf_setproperties、hiappevent、i18n、osaccount、webview、comevent、**bt（修复 runner 的 include 解析后 exit=139，归因帧 bluetooth_socket_server.cpp:54:51 与 case.json 逐字一致）**——全部复现，control 全部 exit=0。

**等价层（17 案中 15 案复跑）**：asset（heap-buffer-overflow）、audio_usb（SEGV）、avsession（abort）、calendar（UAF）、camera（SEGV）、router_map（stack-overflow）、dsoftbus_cmp（mismatches=4 语义差异）、egl（null hook SEGV）、query_entity（SEGV）、kv_ffi（CArrStrToVectorKey SEGV）、photos_fmt（格式串差异）、rdb（SEGV）、samgr_syscap、tee（UAF）、usbddk（139）、usbfn（SEGV）、lwip（stack-buffer-overflow WRITE）——全部复现。

**重建库层（13 案中 11 案复跑）**：exr×3（ASan heap-buffer-overflow，control 干净解码）、hiappevent/i18n/osaccount/webview/comevent（SIGSEGV trigger / control 返回）、bundle_ndk（heap-buffer-overflow）、iamf（allocation-size-too-big 0x7ffffff8）、ty（pkt size=-1 传播）、rscc（fill byte 差异 26da…/31b9… 与归档一致）、cjson（subtree/scalar/self-array 触发）——全部复现。

**source_verified 层（14 案）**：按口径无运行需求。其中 5 案 BLOCKED（组件不在构建）、3 案 NOT_REPRODUCED（PoC 前置不满足，如实自降级）、1 案 PRIMITIVE_DEMONSTRATED，均有原因记录。

## 3. 严重度与影响范围核验

- 分层交叉：真库层 Medium 20/High 2；重建库 Medium 9/High 4；等价 Medium 13/High 2/Low 1/Critical 1；源码级 High 8/Medium 4/Low 2。
- **无「真库复现但 Low」的低估案**；唯一 Critical（lwip 9.8）有 CNA 参照定级理由且如实声明「产品可达性未建立（SNMPFILES 无消费者）」。
- 影响 attack_path 与 runtime 层级一致：lwip 案的「产品未编译 SNMP」、convolution 案的「滤镜不在产品 4-filter 集合」等限制均如实写入。
- 分支 verdict 分布：affected 291 / not_affected 94 / fixed 11（396 格）。

## 4. 修复方案完备性（本轮修复项）

- **CRLF 行尾修复**：57 个 patch.diff（Windows 写入引入），LF 化后 git apply 恢复。
- **重复 diff 段去重**：rscc、cfhd 两案 patch 含双份相同 hunk，去重后 apply 通过。
- **hunk 计数修正**：curl_psl（new 13→14）。
- **路径层级适配**：curl_native_ca 从 OH 根 `-p1`；samgr 从 samgr_lite 仓根 `-p4`；openssl/ffmpeg 系 `--ignore-whitespace`（树内部分文件 CRLF）。
- **最终核验**：23/23 个可定位到独立 git 仓的 patch（ffmpeg×16、cJSON、curl×2、openssl、lwip、samgr_lite、bluetooth_service）全部 `git apply --check` 通过。其余 41 案 patch 为 OH 主仓路径，单仓检出形态下无法独立验证（需完整仓/repo 工具）——补丁内容均为源级建议，格式与已验证 23 案同构。
- 合并后 65/66 案有 patch.diff；仅 netmanager_ext 无 patch.diff（有文字修复建议，口径合理）。`bundle_cj_ffi_null_cstr` 的后补建议补丁来自 master 回填，与其余 OH 主仓路径补丁一样未在单仓检出形态下独立 apply 验证。
- 补丁镜像：`patches/` 已补齐 lwip、ffmpeg convolution、bt 三案的镜像，共 65 个 patch 文件。

## 5. 报告生成链路

- `ohvul.vuln_report`：66 案全量重新生成成功，含「分析对象与版本窗口」与 66 行案例总览，CWE/CVSS/PoC 状态齐全。
- 修复 PoC 状态判定：bt 案（poc.cpp 无扩展名兼容），总览表「源级」误标已修。
- `ohvul.impact_matrix`：66 案 396 格矩阵生成正常。
- 63 项单测通过（14 skip 既有惯例）；`verify_evidence` 对 66 案全部一致、未发现问题；质量矩阵按 66 案合并口径重生成至 2026-12-22（792 格：§613/◐83/○7/—89，证据字段完整率 87.20%）。
- bt 案 runner（tools/validation_cases/run_bt_dereg.sh）include 解析修复已固化进仓库与归档证据目录（ashmem.h 用 commonlibrary/c_utils/base/include 的带 class 定义版本 + bluetooth 各层 include）。

## 遗留事项

1. kv 真库级验证未完成（PoC 已写 poc.cpp 未提交；真库二进制链构建卡在 musl loader 静态初始化崩溃，等价级证据已在案）。
2. ~~60 vs 66 报告差~~：已随 master 合并统一重算，`VULN_REPORT.md` 与 `IMPACT_MATRIX.md/json` 均为 66 案口径。
3. 42 案 OH 主仓路径 patch（原 41 案＋bundle_cj 后补补丁）无法在当前检出形态独立 apply 验证（非补丁缺陷，是工作树限制）。

## 工单号回填（2026-12-22 13:47–13:58 提交，逐单核对）

本批 43 案在 OpenHarmony 漏洞奖励计划（账号 北辰522）的工单号如下；每张正式工单均已按工单号拉取详情，核对了附件（每单 1 个证据包）、文件路径、Commit Hash、类型/子类型、代码仓、版本与描述五段，零不一致；连同此前的 IPC（OHSA26-092953990）与 HiAppEvent（OHSA26-100821855），共 45 张工单在平台。

- 内存破坏与执行类（33）：10→OHSA26-122256460、11→OHSA26-122204710、12→OHSA26-122212580、14→OHSA26-122213772、16→OHSA26-122212896、17→OHSA26-122220772、18→OHSA26-122230978、19→OHSA26-122229014、20→OHSA26-122237219、21→OHSA26-122221075、22→OHSA26-122229280、23→OHSA26-122237980、24→OHSA26-122246762、25→OHSA26-122255436、26→OHSA26-122204099、27→OHSA26-122213017、29→OHSA26-122221779、30→OHSA26-122248642、32→OHSA26-122245427、33→OHSA26-122257420、34→OHSA26-122205765、35→OHSA26-122226675、36→OHSA26-122239338、37→OHSA26-122247508、38→OHSA26-122255702、39→OHSA26-122203952、40→OHSA26-122235138、42→OHSA26-122253598、05→OHSA26-122259925、06→OHSA26-122226881、07→OHSA26-122233968、01→OHSA26-122202317、04→OHSA26-122237598
- 拒绝服务与配置类（7）：13→OHSA26-122204984、15→OHSA26-122222585、28→OHSA26-122240381、41→OHSA26-122243948、02→OHSA26-122228575、08→OHSA26-122247383、09→OHSA26-122256171
- 权限管理与绕过类（2）：31→OHSA26-122256399、03→OHSA26-122247656
- 组件通信与逻辑类（1）：43→OHSA26-122238658
