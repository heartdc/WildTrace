# 正式交付材料清单

本目录为 WildTrace 的正式交付材料目录（版本登记与验收记录见 `docs/status/RELEASE_FREEZE_20261222.md`）。
历史草稿已移出本目录，归档于 `docs/archive/historical/`。

| 交付件 | 文件 | 口径 / 状态 |
|---|---|---|
| 作品报告 | Overleaf 工程（`main` 分支，提交 `4e9e2f4`）；PDF 81 页（前 4 页不编号；标注页码 77 页＝摘要 1 页＋正文 76 页） | 66 案、45 案已提交工单、396 格矩阵、证据字段完整率 87.20%、表 3-23 验收结果 |
| 技术说明书 | `TECHNICAL_SPEC.md` / `.pdf` | v3.0（2026-12-22 封版），66 案口径 |
| 使用说明书 | `USAGE.md` / `.pdf`（v1.2，2026-12-22）、`USER_GUIDE.md` | 与封版版本一致（测试计数 1,402 项） |
| 性能说明 | `PERFORMANCE.md` / `.pdf` | 2026-12-08/09 测量口径（§0 为现役读数；§1–§9 为历史轮次记录） |
| 漏洞分析报告 | `VULN_REPORT.md` / `.pdf` | 66 案全量生成（21 个公开 CVE 下游缺口 + 45 项新识别候选） |
| 版本分支影响矩阵 | `IMPACT_MATRIX.md` / `.json` / `.pdf` | 66 案 × 6 分支 = 396 格：291 受影响 / 94 不受影响 / 11 已修复 |
| 工单材料 | `OHSA_BATCH_20261222/tickets/`（43 份 + `_INDEX.md`） | 本批 43 案；连同历史提交的 IPC、HiAppEvent 共 45 案已提交，官方确认 0 |
| 演示视频脚本 | `VIDEO_SCRIPT.md` | v3（2026-12-22），66 案口径 |
| 版本与验收记录 | `docs/status/RELEASE_FREEZE_20261222.md`、`docs/status/FINAL_AUDIT_20261222.md` | 软件基线、报告版本、验收结果与已知问题 |

说明：
- 作品报告源文件（`main.tex`、`sections/`、`assets/`）维护在 Overleaf 工程，不在本仓库；本仓库记录其提交号与 PDF 摘要哈希。
- 证据质量审计矩阵见 `docs/analysis/EVIDENCE_QUALITY_MATRIX_2026-12-22.md`（66 案 × 12 字段，792 格）。
- 历史归档（20 案阶段草稿）见 `docs/archive/historical/`，不随正式交付包分发。
