# 比赛演示视频脚本（v3，2026-12-22 封版）

> v3 修订要点：全面对齐封版口径——66 案（21 个公开 CVE 下游缺口 + 45 项新识别安全缺陷
> 候选）、45 案已提交漏洞奖励计划工单（本轮 43 项 + IPC、HiAppEvent 历史 2 项，按案例
> 编号去重；官方确认 0）、66 案 × 6 分支 = 396 格影响矩阵（291 受影响 / 94 不受影响 /
> 11 已修复）、证据字段完整率 87.20%、案例级归档覆盖率 100%、全量回归 1,402 项
> （1,382 通过、19 跳过、1 预期失败，退出码 0）。v2（2026-10-17）的 20 案、1,248 项
> 回归等阶段数字已全部替换。
> 目标时长 10–14 分钟；每段落标注画面必须出现的要素与旁白要点。
> 纪律：验证层级分开陈述，不把等价复现说成产品复现，不把已提交说成已确认，
> 失败记录不删不改，模型输出永远是 proposal。

## 0. 片头（30s）

- 画面：仓库根目录 `git log --oneline -3`（封版基线 `88d35fd`）+ `python -m unittest discover -s tests -q` 结尾摘要行
- 旁白：版本与本地全量回归作为基线声明——1,402 项，1,382 通过、19 跳过、1 项预期失败，
  退出码 0；不念"全部通过"

## 1. 环境预检（1min）

```powershell
python -m ohvul.toolchain --output .\demo-out\preflight.json
```

- 画面：preflight JSON 全文（含 resolved 路径与逐项 status）
- 旁白：演示前先证明工具链可用与路径来源（env 覆盖 → 内置默认）；
  任一 required 项非 ok 时演示终止——这就是"预检失败不继续"的现场证明

## 2. 扫描与候选队列（2-3min）

按下列四条命令逐条执行，每条：

```powershell
python -m ohvul.cli .\demo-source --output .\demo-out\findings.json
python -m ohvul.candidate_triage --result .\demo-out\findings.json --output .\demo-out\triage.json
python -m ohvul.verify .\demo-out\findings.json
python -m ohvul.candidate_triage --result .\demo-out\findings.json --verify .\demo-out\triage.json
```

- 画面：完整命令行 + 退出码 + 输出 JSON 关键字段（source_file/line/file_sha256/rule/final_verdict=undetermined）
- 旁白：候选≠结论；指出 input_errors 的保留（故意演示一个不存在文件路径）
- 补一句现状：dsoftbus 全量 3,033 条 lead 经治理后 2,662 条，再经指针状态模型语义收敛
  至 13 条高价值线索（每个不发射的访问都有抑制日志原因——可审计）；告警数量变化不构成
  准确率读数。全量扫描覆盖 509 个仓库、2,829,907 个文件，计时器 9,528 s（8 进程并行，
  2026-12-10）；最终提交编号同参数复跑 dsoftbus 为 14,130（239），差异来自 P6 判定口径
  扩展与分级收紧，与扫描范围无关

## 3. 分诊队列与工作台（2min，UI 段）

```powershell
.\Start-Workbench.ps1   # 或 python -m ohvul.workbench.launch
```

- 画面：浏览器（桌面分辨率）打开工作台——总览页指标（案例完整度矩阵）、案例对话框
  （源码/审查/版本影响三标签）、候选审查页、报告中心
- 旁白：概览指标为"计数无关"断言口径；打开 ipc 案例对话框展示证据链字段；
  指出双引擎（P6 规则层 + Joern CPG 选配）在工作台同一界面下工作
- 如实说明一句：移动端视口下总览页功能可完成，但响应偏慢（默认 5 s 断言超时首测失败，
  放宽至 15 s 后约 9.3 s 完成；`/api/cases` 约 2.17 MB、单次 1.8–2.2 s），已作为已知
  问题记录，现场演示使用桌面分辨率

## 4. 案例证据层级（3-4min，核心段）

- 画面：`python -m ohvul.vuln_report --cases cases --output docs/deliverables/VULN_REPORT.md --force`
  生成的报告头部与案例总览（66 行）
- 旁白逐层讲（统一成果表述）：系统累计归档 66 个安全案例，其中包括 21 个公开 CVE 下游
  缺口和 45 项新识别安全缺陷候选。52 个案例具有可执行证据，45 项新识别安全缺陷候选均
  已提交 OpenHarmony 漏洞奖励计划工单。展开：52 个可执行证据 = 真实库 22 / 重建库 13 /
  等价库 17，14 个为源码级；65/66 附补丁文件（23 个通过独立适用性检查、42 个未在单仓
  检出形态下独立检查、仅 IPC 案完成隔离构建与回归验证）
- 重点三案：
  - **IPC / HiAppEvent**：真实库 dlopen 复现 SIGSEGV（帧归因库内）→ 已提交漏洞奖励计划
    （IPC：OHSA26-092953990；HiAppEvent：OHSA26-100821855），属 45 案中的历史 2 项；
  - **UDMF**：round-trip 自毁论据（getter 合法输出回喂 setter 必崩）+ run_malformed exit 139；
  - **cJSON**：公开 CVE 回验（ASan 矩阵 + 第二人独立复现），属 21 个 CVE 缺口之一。
- 明确声明边界：真实库级证实 = 隔离配置下的官方完整树真实库崩溃（gdb 帧归因库内），
  产品整机环境复现未建立；45 案已提交、官方确认 0（截至 2026-12-22 尚未反馈）；15 张
  第三方库 CVE 工单已被退回；证伪（account/avsession 两案）与"源级三侧对照"案的层级
  差异也讲一句——证据分级是本工具的属性

## 5. 真实库验证一键化（2min，接第 4 段）

- 画面：`bash tools/validation_cases/run_malformed.sh ...` 与
  `bash tools/validation_cases/run_bt_dereg.sh ...` 两条命令的完整输出
  （run.exit=139、attribution.txt 的符号化行 `bluetooth_socket_server.cpp:54`）
- 旁白：bluetooth 服务端空指针从构建到帧归因一键完成；等价性论证（逐字节一致 + 修复
  diff apply --check）解释为什么上游构建的结论代表 OH 组件；IPC 建议补丁在隔离构建中
  完成四组输入矩阵（case0=0、case1/2=1900009、case3=0）与长度 5 合法数组写入/读回 PASS

## 6. 漏洞报告组装与证据审计（1-2min）

- 画面：`IMPACT_MATRIX.md` 的 66 案 × 6 分支矩阵（396 格）与"上游预测独立呈现"分区；
  `EVIDENCE_QUALITY_MATRIX_2026-12-22.md` 的字段汇总表
- 旁白：报告只投影 case.json、未知项显式保留、不发明 confirmed 数字；396 格 = 291 受影响
  / 94 不受影响 / 11 已修复，受影响按五类证据来源标注（运行实证 42 / 源码实证 14 / 分支
  源码核验 98 / 符号探测 137 / 版本推定 0），与主干外推相差 99 格（25.0%）；证据审计
  792 格中 89 格不适用、703 个适用字段中 613 完整（87.20%）、83 部分完整、7 空缺；
  案例级归档覆盖率 100%，与字段完整率是两个口径；45 案 = 本轮 43 项新增提交记录 +
  2 项历史提交记录，按案例编号去重，对应 45 个互异工单号

## 7. 软件验收与片尾交付清单（1min）

- 画面：表 3-23 验收结果（全量回归 1,402 项；工作台后端 19/19；前端构建成功；浏览器
  端到端 9 项 6 通过 3 跳过；证据一致性、报告多格式与矩阵三格式核对一致）
- 旁白：本次本地全量回归测试正常完成，退出码为 0；端到端 3 项因验收环境缺少预置任务
  数据按测试设计跳过，不宣称全部通过；交付材料口径一致（VULN_REPORT、IMPACT_MATRIX、
  证据质量审计与作品报告 66 案 / 45 案 / 396 格 / 87.20% 对齐）
- 逐项过下面的交付清单，念出各文件位置

录屏交付清单（片尾逐项展示）：

- 演示环境的 Python、工具链与源码提交摘要（`88d35fd`）；
- 每条命令及其退出码；
- findings / triage / verify / 报告的 JSON；
- 失败输入或缺失工具的保留记录（不删不改）；
- 不出现 API key、真实用户数据、设备凭据或未授权源码。

## 预检清单（录制前 24h 核对）

- [ ] 干净 Python 3.10+ 环境 `pip install -e . --no-deps` 成功
- [ ] `toolchain_preflight` required 全 ok（或按环境变量指向演示工具链后全 ok）
- [ ] demo-source 固定源码目录 + 快照摘要就绪
- [ ] 全量回归当前 HEAD 通过（封版基线 1,402 项，退出码 0）
- [ ] 磁盘上有预演产物（避免录制时首次冷启动等待）
- [ ] 工作台可启动且预置案例数据就绪（第 3 段依赖）；演示使用桌面分辨率
- [ ] run_malformed / run_bt_dereg 预演过一次（第 5 段依赖，WSL 环境就绪）
- [ ] 无 API key/真实用户数据/未授权源码入镜
