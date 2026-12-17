# 大语言模型在本项目中的实际角色评估（2026-12-17）

本文件基于仓库当前 `master` 的代码、归档产物与提交记录核查，回答一个问题：**大语言模型（LLM）在本项目里到底起了什么作用**。
核查日期：2026-12-17；覆盖范围：`ohvul/llm_*.py`、`tools/llm_*.py`、`ohvul/workbench/`、`tests/test_llm_*.py`、`docs/analysis/LLM_*`、`D:/llm_review_work/archive/` 与 `D:/cve_data/llm_*.c`。

## 一、结论（先给判断）

1. LLM 在本项目中是**可选增强支线**：只做三类事——验证程序/修复建议草稿、对已独立验证证据的审阅提议、跨模型差异对照；默认关闭、按需启用，主扫描与判定链路不依赖它，也不导入它。
2. 有记录的运行只有三次（早期在线验收 3 次请求全 403；PoC 起草实验 10/10 自模仿→修正后 5/5 real_link；26 组证据审阅全量跑完、26/26 `final_verdict=undetermined`）。
3. **对成果的贡献为 0**：63 个 `cases/`、378 格分支矩阵、17 张工单、五级证据分层、3,033→2,662 的治理计数，均不含 LLM 产物；`grep` 全部 `case.json` 无 `llm` 字段或引用；`tools/harness/repro/` 与 `tools/validation_cases/` 的 PoC/客户端均无 LLM 标记。
4. 它真正留下来的东西是**治理设计**（“模型永不裁决”的工程约束与 16 项专项安全测试、自模仿守卫），不是漏洞发现或分析方法的贡献。

## 二、代码位置与硬边界

| 模块 | 行数/规模 | 作用 | 默认 | 能否产生结论 |
|---|---:|---|---|---|
| `ohvul/llm_adapter.py` | 23 KB | 统一传输层：端点/模型白名单（z.ai 或 bigmodel 的 glm-5.3；api.deepseek.com 的 deepseek-chat/reasoner）、禁重定向、禁重试、字节上限、凭据筛查、canonical payload | — | 否 |
| `ohvul/llm_poc.py` | 36 KB | 从 lead + 源码上下文起草可编译 C PoC；4 层结构校验；自模仿守卫（`_defines_function` + 头文件豁免）；拒收回灌重写（预算 1）；危险 API 输出屏蔽；路径包含；注入防御 | 选配，默认关 | 否（草稿须过闸门） |
| `ohvul/llm_verify.py` | 14.5 KB | 编译→执行反馈环（失败 stderr 回喂重写；执行看 SIGSEGV/ASan） | 选配 | 否 |
| `ohvul/llm_review.py` | 31 KB | 对已独立验证的本地证据做五问审阅提议；强制 `final_verdict=undetermined`；不删候选、不改状态 | 选配（需 `--run --allow-network`） | 否 |
| `ohvul/llm_evidence.py` | 4 KB | 证据片段的确定性、有界投影（只送裁剪的相对行窗口） | — | — |
| `tools/llm_local.py` / `llm_review_run.py` / `llm_cross_compare.py` / `llm_probe.py` | 4 个工具 | 本地操作入口 / 队列驱动 / 跨模型分歧比对 / 端点探测 | 工具 | — |
| `ohvul/workbench/worker.py`（`kind == "model"`） | — | 工作台按需的 PoC 草稿 / 审阅建议任务；结果写 `result.json`，`confirmed_vulnerabilities: 0` | 手动触发 | 否 |

边界事实（可从代码验证）：

- `ohvul/cli.py`、`ohvul/autopilot.py`、`ohvul/impact_matrix.py`、`ohvul/vuln_report.py` 均不导入 `llm_*`；全仓库对 `llm` 的词边界匹配只在 `review_handoff.py`（读历史运行目录、转人工复核任务）出现。
- 回归里有“扫描器网络隔离：不触发网络或 LLM”的用例；`llm_adapter` 的端点与模型是闭集，无兜底 URL。
- 测试：`tests/test_llm_*.py` 10 个文件、137 项（含 16 项安全专项）。

## 三、有记录的运行

| 时间 | 运行 | 规模 | 结果 | 出处 |
|---|---|---|---|---|
| 2026-09 中旬 | 在线审阅验收 | 3 次请求 | **三次均 HTTP 403**，0 条回答、0 条有效草稿；当日结论写明“不得称作在线研判成功” | `docs/analysis/LLM_INTEGRATION_AUDIT_20260914.md`、`LLM_OPERATOR_AUDIT_*`、`LLM_HANDOFF_AUDIT_*` |
| 2026-10-17 | LLM PoC 起草实验（DeepSeek + Chat-Completions，cJSON 目标） | 10 条 lead | **10/10 为“自实现副本”**（把 `static` 目标函数体抄进 main 制造崩溃，套套逻辑）；根因在“函数名须出现”的校验规则；修正后同一 prompt **5/5 走 real_link** | `TECHNICAL_SPEC` §3.9.2；工件 `D:/cve_data/llm_generated_poc.c`、`llm_real_lib_poc.c` |
| 2026-10-17 | 有界证据审阅全量（glm-5.3） | 26 组（securec 23 + hilog 3，均为 clang-analyzer 诊断），7 轮补跑以绕开通道抖动 | **26/26 有效草稿；`final_verdict` 26/26 = undetermined，确认漏洞 0**；建议 24 lower_priority / 1 manual_review / 1 needs_context；五问矩阵：input_control 仅 2/26 有本地观察、independent_validation 26/26 unknown；用量 46 次调用 / 66,782 tokens | `docs/analysis/LLM_REVIEW_RUN_20261017.md`、`LLM_REVIEW_RERUN_20261017.md`；归档 `D:/llm_review_work/archive/`（2.5 MB：`comp_review_20261017`、`llm_run*_glm-5_3`） |

另：双模型交叉（gpt-6-astra 曾入白名单）因仅存 GLM 密钥**判定不可行**，比对器 `tools/llm_cross_compare.py` 保留备用，未产出结论。

## 四、对成果的贡献核查

| 成果项 | 是否含 LLM 产物 | 核查方式 |
|---|---|---|
| 63 个案例（19 CVE 缺口 + 44 新识别候选） | 否 | 全部 `case.json` 以 `\bllm\b|大语言模型|大模型` 检索命中 0；PoC 为 `cases/<id>/poc.c` 与 `tools/harness/repro/*`（人工/模板），无 LLM 标记 |
| 378 格分支矩阵（277/90/11） | 否 | `case.json.branch_evidence` 的 tier 只来自运行/源码/分支源码/符号探测，判分代码 `ohvul/impact_matrix.py` 无 LLM 调用 |
| 17 张工单 | 否 | 工单材料为源码级/运行级证据与人工补丁 |
| 3,033→2,662 治理计数 | 否 | `autopilot.py` 词边界检索 `llm` 0 次；142 去重与 229 规则抑制均为规则产物 |
| 审阅/起草产物 | 是，但仅作提议/草稿 | 26/26 undetermined；草稿工件只在 `D:/cve_data/`，不进 `cases/` |

## 五、它实际起到的三类作用

1. **增强路径**：为高置信度 lead 起草可编译 PoC 的尝试路径、为证据组做一次结构化自检（五问 + 引用校验）、为人工复核导出“带证据引用的开放任务”。功能完整、加固到位，但**没有规模化跑过**，也未进入最终证据链。
2. **治理设计的反向样本**：10/10 自模仿暴露出“不可外部调用的 static 目标”这一校验漏洞，修好后化为“定义检测 vs 出现检测”这条被起草与验证两端复用的规则；配合“模型永不裁决”，形成一组可测试的工程约束（端点白名单、路径包含、注入防御、输出屏蔽、强制 undetermined）。这是真实产出，属**工程治理**。
3. **对结论零贡献**：因此报告把它降为可选增强、并从关键词中移除是准确的。

## 六、口径一致性检查

- Overleaf 报告（问题八修订后）：关键词不含“大语言模型”；§1 相关工作中“大语言模型辅助漏洞分析”一节明确“不构成本作品的方法贡献、未做消融或独立评测、报告不给出效果读数”；§2 验证程序段写明“默认关闭、按需接入、仅发送裁剪证据片段”；§5 局限段有同样声明。
- 仓库侧草稿 `docs/deliverables/WORKS_REPORT_DRAFT.md` §4.4 已按同一口径改写为“可选增强：LLM 辅助起草与审阅（非判定依据）”（2026-12-17）。
- 本次并入的 3 个 EXR DWA 案例（60→63）与 LLM 无关：PoC 为人工构造，证据为重建库 ASan 日志，分支证据为 raw 源码哈希 + 形态核验。

## 七、可复核材料索引

- `docs/deliverables/TECHNICAL_SPEC.md` §3.4（有界 LLM 审查）、§3.9（PoC 生成器与加固）、§3.15（四道闸门）
- `docs/engineering/LLM_REVIEW.md`、`docs/engineering/LLM_LOCAL_OPERATOR.md`
- `docs/analysis/LLM_REVIEW_RUN_20261017.md`、`LLM_REVIEW_RERUN_20261017.md`、`LLM_INTEGRATION_AUDIT_20260914.md`
- 归档运行目录：`D:/llm_review_work/archive/{comp_review_20261017,llm_run*_glm-5_3}`（2.5 MB）
- PoC 草稿工件：`D:/cve_data/llm_generated_poc.c`（自模仿版）、`D:/cve_data/llm_real_lib_poc.c`（修正后 dlopen 版）
- 测试：`tests/test_llm_adapter.py`、`test_llm_poc.py`、`test_llm_poc_security.py`、`test_llm_review.py`、`test_llm_transport.py`、`test_llm_verify.py`、`test_llm_inspection.py`、`test_llm_expanded.py`、`test_llm_local_operator.py`、`test_llm_semantic_context.py`
