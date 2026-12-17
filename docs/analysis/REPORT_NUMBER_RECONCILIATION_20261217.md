# 报告数字口径对齐（2026-12-17）

针对“60 案 / 44 新发现 / 47 可执行证据 / 21 真库 / 17 工单 / 7 验证目标 / 13 线索 / 6 条构建产物验证”之间关系不清的问题，逐项从 `cases/*/case.json` 与 `docs/deliverables/IMPACT_MATRIX.json` 复核，并在报告第三章开头新增成果总览表（表 3-1）。

## 复核结果

- 案例集 60 = 16 个公开 CVE 下游缺口（curl 2、openssl 1、ffmpeg 12、cJSON 1）+ 44 项新识别安全缺陷候选。
- 证据层级（60 案）：
  - 可执行证据 47 = 真实库 21 + 重建库 10 + 等价库 16；源码级 13。
  - 按组别拆分：缺口 16 = 真库 1（openssl）+ 重建库 4 + 源码级 11（可执行 5）；新识别候选 44 = 真库 20 + 重建库 6 + 等价库 16 + 源码级 2（可执行 42）。
  - 真实库 21 = 缺口 1 + 新识别候选 20。
- 工单 17 = 15 张公开 CVE 缺口（curl 2、openssl 1、ffmpeg 12；cJSON 未开单，因上游修复状态待定）+ 2 张新识别候选（IPC、HiAppEvent）。
- 高价值线索 13 条（dsoftbus 扫描 3,033→2,662→13）：6 条完成构建产物验证；另 7 条待验证、不计入成果。
- 验证目标 7 个（表 3-8）：4 项运行级 SIGSEGV（IPC、HiAppEvent、UDMF + bluetooth 单独归档），2 项证伪归档（account、AVSession），1 项真实库阶段隔离受限（KV）。
  - 与 60 案的交叠为 4 项：IPC、HiAppEvent、UDMF、KV（KV 后经等价环境复现 `kv_ffi_array_validation` 补证并入 60 案）；bluetooth、account、AVSession 不进入 60 案。

## 本次更正

1. ch3 原句“验证记录共覆盖 7 个高价值目标，其中 6 个纳入 60 个案例的统计范围”与逐案核对不符，改为 4 项交叠（IPC、HiAppEvent、UDMF、KV），并写明 bluetooth 单独归档、account/AVSession 证伪、KV 等价复现补证。
2. 表 3-8 脚注“不计入 20 案”为 20 案时期遗留，改为“不计入 60 案”，并补 KV 补证说明。
3. “44 项新发现”统一改为“44 项新识别的安全缺陷候选”（摘要、ch3、ch4、ch5）；涉及具体案例处改为“新识别候选”。
4. 第三章开头新增表 3-1 成果总览（计数项/数量/构成与包含关系/说明），并注明验证轨道与 60 案仅部分交叠、不合并相加。
5. 摘要补齐证据构成：47 可执行（真库 21、重建库 10、等价库 16）、13 源码级、17 工单（15+2）。

## 补充（同日）：cJSON 与 13 条线索的归属边界

1. **cJSON 的 26/26 矩阵属重建库证据，不是真实库**：`cases/cjson_merge_alias/case.json` 的 `runtime_status`
   为 `reproduced_rebuilt_library`；该矩阵在从 OH 检出源码以 ASan 重建的库上运行（`clang -fsanitize=address`，
   见 `CJSON_RUNTIME_CASE_20260915.md`、`CJSON_INDEPENDENT_REPRO_20260916.md`），是同一公开案例的库级对照与
   独立环境复跑，不是官方发布的 `.so`。因此它计入 60 案中 cJSON 案的“重建库”证据（16 个公开 CVE 缺口的
   可执行证据 5 = 真库 1（openssl）＋重建库 4（cJSON、ffmpeg_iamf、ffmpeg_rscc、ffmpeg_ty）），不计入真实库
   21 项。报告 ch3“独立环境重跑与对照矩阵”段已补此说明；`RISK_RESPONSE_20261018.md` 旧表中把 cJSON 与 udmf
   并列为“真库 SIGSEGV”的表述与此不符，以 case.json 与报告表 3-1/表 3-13 为准。
2. **13 条线索与 7 个验证目标/60 案无逐条映射索引**：扫描产物逐条保留线索标识，但线索编号、表 3-8 的 7 个
   验证目标与 60 案序号之间未建立一一对应归档。可确认的仅为批次级关系：13 条线索中 6 条完成构建产物验证；
   7 个验证目标中 4 个（IPC、HiAppEvent、UDMF、KV）进入 60 案，bluetooth、account、AVSession 不进 60 案。
   报告 ch3 线索段与表 3-1 注已明确披露该限制，不据 6 与 4 的差数推算案例数。
