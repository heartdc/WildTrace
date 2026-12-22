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

runtime_status 分布：真库 22 / 等价 17 / 源码级 14 / 重建库 13。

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
- 2 案无 patch.diff（bundle_cj/netmanager）有文字修复建议（上游无修复版场景，口径合理）。

## 5. 报告生成链路

- `ohvul.vuln_report`：66 案全量生成成功（641KB），案例总览/CWE/CVSS/PoC 状态齐全。
- 修复 PoC 状态判定：bt 案（poc.cpp 无扩展名兼容），总览表「源级」误标已修。
- `ohvul.impact_matrix`：66 案 396 格矩阵生成正常。
- 63 项单测通过（14 skip 既有惯例）；verify_evidence 仅剩 60 vs 66 报告差（预期状态，报告窗口统一重算）；质量矩阵重写至 2026-12-22。
- bt 案 runner（tools/validation_cases/run_bt_dereg.sh）include 解析修复已固化进仓库与归档证据目录（ashmem.h 用 commonlibrary/c_utils/base/include 的带 class 定义版本 + bluetooth 各层 include）。

## 遗留事项

1. kv 真库级验证未完成（PoC 已写 poc.cpp 未提交；真库二进制链构建卡在 musl loader 静态初始化崩溃，等价级证据已在案）。
2. 60 vs 66 报告差：报告轨道（docs/deliverables/）按 handoff 规则留待报告窗口 cherry-pick 后统一重算。
3. 主仓 41 案 patch 无法在当前检出形态独立 apply 验证（非补丁缺陷，是工作树限制）。
