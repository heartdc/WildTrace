# 交接说明：漏洞挖掘轨道（2026-12-17）

本文件写给接手"继续挖漏洞"的新会话。原会话/原窗口继续负责作品报告（Overleaf 目录与
`docs/deliverables/` 的数字口径），两条轨道并行，本文件只约定挖洞轨道的边界。

## 0. 工作树与分支

| 轨道 | 目录 | 分支 | 说明 |
|---|---|---|---|
| 报告（原窗口） | `C:\Users\lenovo\WorkBuddy\2026-08-31-16-30-31\WildTrace` | `master` | 保持干净，用于出交付物与报告数字 |
| 挖掘（新窗口） | `C:\Users\lenovo\WorkBuddy\2026-08-31-16-30-31\WildTrace-hunt` | `hunt/2026-12` | git worktree，与 master 共用 .git 对象库 |

`WildTrace-hunt` 是 `git worktree` 出来的独立工作目录，起点为提交 `52a4600` 加上本文件所在提交。
两边的 `git` 操作共用仓库对象，**不要**在任一边执行 `git worktree remove` 或 `git reset --hard master`。

## 1. 硬规则（不可协商）

1. **新案例、改判、补 branch_evidence 只进 `hunt/2026-12` 分支**，不合并回 master、不改
   `docs/deliverables/` 下任何文件、不动 Overleaf 仓库（`2026-12-08-13-21-12/overleaf-report`）。
   报告里的全部数字由 `cases/*.json` 派生，新增案例会让 60 案 / 360 格 / 259 格等全部过期；
   是否纳入、何时重算由报告窗口统一做（流程见第 4 节）。
2. **不以 `pin`（版本推定）作受影响终判**；判断"分支未引入"必须走分支树清单
   （`tools/verify_absence_via_tree.py`，gitee API `git/trees/<ref>?recursive=1`），
   单次 raw 404 不算证据。
3. **措辞**：未经外部确认的发现只能写"新识别的安全缺陷候选"，不写"新漏洞""已确认漏洞"；
   分支未运行验证的只能写"源码级/分支级"，不能写"复现"。
4. **每个 case 的 `branch_evidence` 六列齐全**（master + 5 个发布分支），每项带显式
   `tier`（reproduced / source / branch_src / probe / pin）；没有材料的留 unknown/空，不猜。
5. `git add` 写具体路径，不用 `git add -A`（避免把 `_scratch/`、临时文件带进提交）。
6. 不动 `docs/analysis/` 里已有的复盘笔记（`REPORT_NUMBER_RECONCILIATION_20261217.md` 等），
   那是报告轨道的记录；挖洞自己的记录写到 `docs/status/` 或 `docs/analysis/<主题>_<日期>.md`。

## 2. 当前快照（已冻结，供参考，不是让你改的）

- 案例 60 = 16 个公开 CVE 下游缺口（curl 2、openssl 1、ffmpeg 12、cJSON 1）
  ＋ 44 项新识别安全缺陷候选。注意：`cases/kv_ffi_array_validation/case.json` 的
  `new_discovery` 字段缺失（值为 null），按 `cve_reference` 为空应视为 true，新加案例别漏。
- `runtime_status`：`reproduced_real_library` 21、`reproduced_rebuilt_library` 10、
  `reproduced_equivalent` 16、`source_verified` 13（合计 60）。
- 版本分支影响矩阵：60 案 × 6 分支 = 360 格；259 affected / 90 not_affected / 11 fixed。
  259 格按 tier：reproduced 37、source 13、branch_src 72、probe 137、pin 0。
  全量 tier：reproduced 47、source 13、branch_src 80、probe 220。
- 工单 17 = 15 张公开 CVE 缺口（curl 2、openssl 1、ffmpeg 12；cJSON 未开单）＋ 2 张新识别候选
  （IPC、HiAppEvent），截至 2026-10-20 评审中。
- 高价值线索 13 条（dsoftbus 扫描 3,033→2,662→13；6 条完成构建产物验证）；验证目标 7 个，
  4 个进入 60 案（IPC、HiAppEvent、UDMF、KV）；线索编号与验证目标、案例序号**没有**逐条映射索引。
- 与主干外推基线相比：95 格（26.39%）受影响状态不同；只算 5 个历史分支 300 格为 31.67%。
- 告警治理：去重 142（重复记录，非误报）、源码复核确认误报 229、P8 规则修正移除 379、
  四轮规则收敛移除 88（未确认为误报，只按源码形态核对）；全库精确率/召回率**尚未测量**。

## 3. 目录地图与常用命令

- `cases/<id>/`：`case.json`（schema 见字段：component、runtime_status、new_discovery、
  evidence_locations、runtime_evidence、trigger_conditions、branch_evidence、status、
  fix_recommendation 等）、`patch.diff`、`poc.c`、`README.md`。
- `ohvul/`：`cli.py`（扫描入口）、`impact_matrix.py`（矩阵生成，读分支证据与显式 tier）、
  `vuln_report.py`（单案报告块）、`verify.py`、`report/`、`workflow/` 等。
- `tools/`：`backfill_b1_source.py`、`backfill_branch_tier.py`、`verify_absence_via_tree.py`、
  `verify_evidence.py`、`evidence_quality_audit.py`、`export_pdf.py`、
  `funnel_ledger.py`、`seed_benchmark.py`、`poc_gen.py`、`make_release.py` 等。
- `docs/deliverables/`：`VULN_REPORT.md/pdf`、`IMPACT_MATRIX.md/pdf/json`、`TECHNICAL_SPEC.md`、
  `USAGE.md`、`PERFORMANCE.md`、`WORKS_REPORT_DRAFT.md` —— 报告轨道产物，只读。
- `docs/engineering/`：`RUNTIME_EVIDENCE.md`（运行证据接口与命令）、`WORKBENCH.md`、
  `REVIEW_HANDOFF.md` 等；`docs/status/`：阶段交接与台账（如 `CASE_LEDGER_20260924.md`）。
- `kb/third_party_targets/records.json`：第三方组件受影响区间知识库（`impact_matrix` 读它）。
- 关键命令（Python 用 `C:\Users\lenovo\AppData\Local\Programs\Python\Python312\python.exe`，
  依赖较重的脚本用这个解释器）：

```bash
python -m ohvul.cli <源码目录> --output findings.json
python -m ohvul.impact_matrix --cases cases --output docs/deliverables/IMPACT_MATRIX.md
python tools/verify_evidence.py
python tools/evidence_quality_audit.py
python tools/verify_absence_via_tree.py --apply     # 分支树清单复核（gitee API）
python -m unittest tests.test_impact_matrix tests.test_impact_contract tests.test_report_robustness tests.test_workbench
```

## 4. 新案例要进 60 案时的合并流程（由报告窗口执行）

1. 挖洞侧：在 `hunt/2026-12` 提交新 case（`cases/<id>/` 全套 + 必要的 tools/kb 改动）。
2. 报告窗口：`git cherry-pick` 到 master → 重跑 `impact_matrix`（`docs/deliverables/IMPACT_MATRIX.md/json`）
   → 重算并改报告表 3-1、表 3-13、表 A-4、摘要/第三至五章的全部计数（60、360、259/90/11、
   五级 37/13/72/137/0、95/26.39%、31.67%）→ 重编译 PDF → 两个窗口核对。
3. 挖洞侧不要自行更新上述报告数字；如果只是局部实验（没有新 case），只写自己的状态文档即可。

## 5. 已知边界与历史坑（别重复踩）

- cJSON 的 26/26 对照矩阵是 **ASan 重建库**（`reproduced_rebuilt_library`），不是真实 `.so`，
  不计入真实库 21；16 个 CVE 缺口的真实库证据只有 openssl 1 个。
- `insight_intent_query_type_null_deref` 的 v4.1/v5.0 曾因路径多写 `insight_intent/` 报 404，
  实为文件在位而 `QueryEntity` 符号 0 命中；404 不能直接当"未引入"。同类记录已逐格补树清单。
- `ffmpeg_lcldec_zlib_tail_disclosure` 的 v4.1 单块路径长度校验反而更严，但 `FLAG_MULTITHREAD`
  （flags 取自 extradata，攻击者可控）路径不校验 `2×outlen==decomp_size`，同根形态在位。
- 五类证据是**工程化分类，不是严格全序**；`reproduced` 只表示"案例在验证基线取得过运行证据"，
  与"当前分支判决"是两个维度（master 已修复 10 格仍属 reproduced）。
- 142 条去重 ≠ 误报；P8 的 379 与四轮 88 是规则修正后不再报告，不是已确认误报；
  全库精确率/召回率尚未测量，任何地方不得写"准确率提升"。

## 6. 推送

`git push` 偶发 GitHub 502，可走本地代理重试：

```bash
git -c http.proxy=http://127.0.0.1:10909 -c http.version=HTTP/1.1 push
```

## 7. 待办

- `kv_ffi_array_validation` 的 `new_discovery` 补为 true（不影响数字，属字段完整性）。
- 其余按挖洞轨道自己的节奏；上一阶段停在哪看 `docs/status/CASE_LEDGER_20260924.md` 与
  `docs/engineering/RUNTIME_EVIDENCE.md`。
