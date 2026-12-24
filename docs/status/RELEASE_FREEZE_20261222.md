# WildTrace 封版与版本登记（2026-12-22）

本记录用于登记正式封版时的软件基线、报告版本、交付物摘要、验收结果、已知问题与匿名化
检查结论。正式交付材料清单见 `docs/deliverables/README.md`。

## 1. 版本登记

| 对象 | 版本 / 位置 | 说明 |
|---|---|---|
| 软件基线（代码与测试） | GitHub `heartdc/WildTrace` `master` 提交 `88d35fd` | 本轮软件验收基线（含 `hunt/2026-12` 合并 `929fe34`）；代码与测试此后未再改动 |
| 文档封版提交 | `master` 提交 `a44b69a` | 技术说明书 v3.0、视频脚本 v3、交付目录说明、历史草稿归档、工单去重说明、USAGE 计数同步；本记录另行提交 |
| 作品报告 | Overleaf 工程 `main` 分支提交 `7140940` | PDF 79 页：封面、填写说明、目录共 4 页不编号；标注页码 75 页（摘要 1 页，正文即第一至五章＋参考文献＋附录 74 页，正文自第 2 页起）；含 3.8.1 验收小节与表 3-23；封面提交日期 2026 年 12 月，表 B-2 状态与 45 案口径一致，附录 C.6 使用占位路径；已删除 Wilson 置信区间脚注及 ref19（参考文献 29 条）；已按评审意见清理防御性表述；摘要成果表述统一为“66 个安全案例（21 个公开 CVE 下游缺口 + 45 项新识别候选）、52 个可执行、45 项已提交 OpenHarmony 漏洞奖励计划工单”，加粗仅保留核心数字；参考文献引用改为上标 |
| 封版日期 | 2026-12-22 | 本地全量回归与验收当日执行 |

## 2. 产物摘要（SHA-256）

| 产物 | 字节数 | SHA-256 |
|---|---:|---|
| 作品报告 PDF（Overleaf 构建产物） | 1,482,582 | `2dbd1deddeea304108fb1d709521cb963fe7161c8f910a4de6c8d5d7b2c00b86` |
| `docs/deliverables/TECHNICAL_SPEC.md` | 64,802 | `7550c33eec714cefeef7ccdcb095f0afde18391434d5a4f80fc1e37236a825d2` |
| `docs/deliverables/TECHNICAL_SPEC.pdf` | 927,579 | `0baa9358fdfb5176e86a66b1f15d243859002de472c41f27f30307f3d28cde61` |
| `docs/deliverables/VIDEO_SCRIPT.md` | 8,203 | `8946e755bba041d670d4b41bec223839053f26a85177527a45ba5655c6e2fde1` |
| `docs/deliverables/USAGE.md` | 12,464 | `dd1e8699f09dab436acc785c5bed2e87da2dd42d5738420e6a06bc92b920906b` |
| `docs/deliverables/USAGE.pdf` | 356,688 | `b61f2938fc437b41bcf811e6abbffdbdece3cc74900ed5052b4ab78b7d8baf07` |
| `docs/deliverables/PERFORMANCE.md` | 16,822 | `f2bcc3128b311d7b233c9086bd19f788dd2fb6198cd70725d530329242f7abc9` |
| `docs/deliverables/PERFORMANCE.pdf` | 477,730 | `7fd59684c4ac8156576e39de89f89d5394c728cc0ce5f0be0f18c1e7c3d99803` |
| `docs/deliverables/VULN_REPORT.md` | 714,268 | `292ab1b1131240d42343716a3fef4aba16424f6aac3b2e8f5c95baffe2e1c62c` |
| `docs/deliverables/VULN_REPORT.pdf` | 2,690,242 | `5198a75e08cff5c27f4508e91472c8d4e36a01db95f67a5646c012a87b1a92b6` |
| `docs/deliverables/IMPACT_MATRIX.md` | 19,817 | `b1ca5deaf0b2c9b3d9d53f05ba84283df87e08abfb4d6d63208ac751b852cdab` |
| `docs/deliverables/IMPACT_MATRIX.json` | 280,447 | `a25a2d27af19d5754dfea6d39df07dc95158b455a1c6a5133c0b63042169d68c` |
| `docs/deliverables/IMPACT_MATRIX.pdf` | 817,904 | `43edaf93c52ed03d41fc46ae39ad3d7922ac0deb8dce952002a5019d1beb841d` |
| `docs/analysis/EVIDENCE_QUALITY_MATRIX_2026-12-22.md` | 23,606 | `eba88c1412aa21b71ef2bdd2f7c11c8019f4f2370f8bb5754f6c1b0925992f78` |
| `docs/status/FINAL_AUDIT_20261222.md` | 8,100 | `4c99b8d7bdfb1143b919ec6be9054e9b3c1d67c97f04a05b1a93fb5fcd325cb0` |

## 3. 验收结果（2026-12-22）

| 验收项目 | 检查规模 | 验收结果 |
|---|---:|---|
| Python 全量回归测试 | 1,402 项 | 1,382 通过、19 跳过、1 预期失败；退出码 0；570.815 s |
| 工作台后端专项测试 | 19 项 | 19 项通过（Python 3.12 + fastapi/httpx/uvicorn） |
| 前端生产构建 | 1 次 | 构建成功（单 JS 包约 1.05 MB 警告） |
| 浏览器端到端测试 | 9 项 | 6 通过、3 跳过（验收环境无预置任务数据） |
| 案例证据一致性检查 | 66 案 | `tools/verify_evidence.py` 全部一致 |
| 报告多格式一致性检查 | Markdown、PDF | 核心统计一致（VULN_REPORT 66 案/65 补丁） |
| 分支矩阵一致性检查 | Markdown、JSON、PDF | 396 格统计一致（291/94/11） |
| 证据质量审计 | 66 案 × 12 字段 | 792 格：89 不适用、703 适用、613 完整（87.20%）、83 部分、7 空缺 |
| 工单记录 | 45 案 | 43 项本轮 + 2 项历史（IPC、HiAppEvent），按案例编号去重；45 个互异工单号；官方确认 0 |

口径说明：工作台后端专项测试在具备 Web 依赖的 Python 3.12 环境中独立执行，与全量回归
测试存在测试集合交叠，不重复累加；端到端 3 项按测试设计跳过，不宣称全部通过。验收记录
同时写入作品报告 3.8.1 节与表 3-23。

## 4. 已知问题（封版保留）

| 级别 | 问题 | 现状与处置 |
|---|---|---|
| P1 | 工作台移动端总览响应偏慢 | 默认 5 s 断言超时首测失败，放宽至 15 s 后通过（约 9.3 s）；`/api/cases` 约 2.17 MB、单次 1.8–2.2 s，快速切换触发重复请求。功能可完成，性能问题未解决；已记录，列为封版后优先优化项；演示使用桌面分辨率 |
| P2 | 前端单 JS 包约 1.05 MB | 构建警告，非阻塞 |
| — | 3 项端到端测试跳过 | 验收环境缺少已保存的扫描任务与 cJSON 运行任务数据，按测试设计跳过 |
| — | 42 个 OH 主仓路径补丁未独立适用性检查 | 受单仓检出形态限制；23 个可定位补丁通过 `git apply --check`，仅 IPC 案完成隔离构建与回归验证 |
| — | KV 案例真实库级验证未完成 | 现有证据为等价级，按等价库计入 52 个可执行证据案例 |
| — | 官方确认数 0 | 45 案已提交，截至 2026-12-22 尚未收到反馈；15 张第三方库 CVE 工单已被退回 |

## 5. 匿名化与敏感信息检查

| 检查对象 | 结果 |
|---|---|
| 作品报告（`main.tex`、`sections/*.tex`、`main.pdf`） | 无姓名、学校、院系、指导教师、邮箱、电话、学号与本地路径（附录 C.6 以占位路径 A/B 说明默认白名单与预检示例）；PDF 元数据无 Author 字段；文本中“学校”“指导教师”仅出现在模板自带的填写说明页。工单号（OHSA26-…）作为证据追溯保留，若要求严格双向匿名可考虑脱敏 |
| 正式交付件（TECHNICAL_SPEC、VIDEO_SCRIPT、USAGE、USER_GUIDE、VULN_REPORT、IMPACT_MATRIX、deliverables/README） | 无姓名、本地路径、邮箱；未检出 `sk-` 形态密钥 |
| 内部状态文档（`docs/status/` 等 10 个文件） | 含漏洞奖励计划平台账号昵称“北辰522”与工单号；属内部工作记录，如需对外分享仓库建议统一脱敏 |

## 6. 复现方式

```bash
# 全量回归（默认 Python 环境即可）
python -m unittest discover -s tests -q
# 工作台后端专项（需 fastapi/httpx/uvicorn）
python -m unittest tests.test_workbench -v
# 证据一致性
python tools/verify_evidence.py
# 证据质量审计
python tools/evidence_quality_audit.py
# 交付物重生成
python -m ohvul.vuln_report --cases cases --kb kb/third_party_targets/records.json --output docs/deliverables/VULN_REPORT.md --force
python -m ohvul.impact_matrix --cases cases --kb kb/third_party_targets/records.json --output docs/deliverables/IMPACT_MATRIX.md
```
