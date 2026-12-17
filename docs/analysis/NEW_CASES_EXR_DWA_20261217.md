# 新案例批次：OpenEXR DWA 三联（2026-12-17，hunt/2026-12 分支）

## 一、来源与筛选

GAP_TRIAGE_20261211 的 ffmpeg 版本命中候选 5 条（59731/59732/59733/59734/90815）。
本轮对前四条做函数级核验（方法同 curl 43 条试点：定位 CVE 涉及函数，检查修复
引入的守卫是否在树内）：

| CVE | 涉及文件 | 树内状态 | 处置 |
|---|---|---|---|
| CVE-2025-59731 | libavcodec/exr.c dwa_uncompress | 修复特征 3 处全缺 | **新案**（case 建立 + ASan 复现） |
| CVE-2025-59732 | libavcodec/exr.c dwa_uncompress | bw/bh FFMIN 特征缺 | **新案**（同上） |
| CVE-2025-59733 | libavcodec/exr.c decode_frame | mixed pixel type 校验缺 | **新案**（同上） |
| CVE-2025-59734 | libavcodec/sanm.c | **不成立**（见二） | 候选排除，不开案 |
| CVE-2026-90815 | （未核验） | — | 留待下轮 |

## 二、CVE-2025-59734 的排除依据（sanm.c，代码级）

上游 SANM STOR/FTCH 于 2025-03（b48bd233 系列）重写：引入 `process_ftch()`
在 FTCH 块重放存置的 FOBJ，`ctx->gb` 临时指向 `ctx->stored_frame`。
CVE-2025-59734 的 UAF 链（invalid-size 早退 → has_dimensions=false → FTCH
重放触发 init_buffers realloc → gb 悬垂 → 恢复 left/top 写已释放内存 offset 6）
**只存在于该重写后的实现**。

树内（master 检出）与 5 个发布分支的 sanm.c 全部为**旧式实现**：
- 无 `process_ftch`（grep 0 命中，全部分支实测 2026-12-17）；
- FTCH 处理是单行 `memcpy(ctx->frm0, ctx->stored_frame, ctx->buf_size)`
  （7.0 分支 L1465-1466，各分支同形）；
- STOR 是 `to_store` 标志 + 帧末 `memcpy(ctx->stored_frame, ctx->frm0, ctx->buf_size)`。

旧式实现中 stored_frame 由 `init_buffers` 按 `ctx->buf_size` 分配、FTCH 的
memcpy 长度同样是 `ctx->buf_size`——两者同步（同一函数内先后调用
init_sizes/init_buffers，块级 resize 走 process_frame_obj 的 realloc 路径，
但旧式 FTCH 不解引用 gb 到 stored_frame），无 59734 的悬垂指针链。
**判定：版本命中但缺陷代码路径未引入 → not_affected（代码级证据，非 404、
非版本 pin）**。各分支 sanm.c 均实际取到（53-54KB 源文件，非 404 页）。

## 三、三个新案的证据链

### 公共口径

- 等价性：OH third_party_ffmpeg 基线 n7.1.1；exr.c 与上游同源
  （工作树 sha256 12710c1dd96a…，v7.0 分支同哈希）。
- 构建口径：`build_all_cases.sh` 重建（本次为三案把 `exr` 加入
  --enable-decoder 列表；ASan、宿主原生 glibc——同 iamf/rscc/ty 先例）；
  证据层级 **reproduced_rebuilt_library**（非 OH 发布二进制）。
- 三个 patch.diff 均按树内行号重排自上游修复，`git apply --check` 对
  ~/oh/third_party/ffmpeg 通过（2026-12-17 实测）。

### 逐案

| 案 | 上游修复 | 触发 | ASan 观测 | 对照 |
|---|---|---|---|---|
| ffmpeg_exr_dwa_rle_raw_oob | 0d9c003d（n8.0）/ d7e188f3（n7.1.2） | rle_raw_size=8（畸形小值）+ 4ch HALF，64x40 | heap-buffer-overflow **READ** exr.c:1165 dwa_uncompress（ai0[x] 越过 8+padding） | rle_raw_size=4096（合法）同路径正常 |
| ffmpeg_exr_dwa_dim8_oob_write | f45da79b（n8.0）/ 97932677（n7.1.2） | 65x9（宽高双非 8 对齐） | heap-buffer-overflow **WRITE** exr.c:966 convert ← dwa_uncompress（主色循环 8x8 固定写越界） | 64x40（全对齐）正常 |
| ffmpeg_exr_dwa_mixed_pixel_type | 0469d68ac | B/G/R/A=UINT + 附加 'D'=HALF（未映射通道绕过同深度检查），64x40 | heap-buffer-overflow **WRITE** exr.c:966 convert（nb×4 寻址 > current_channel_offset 分配） | 全 HALF 正常 |

### 分支证据（三案相同模式，tier 全显式）

- master：reproduced（ASan 重建库 + 树内形态核验）；
- v4.1：branch_src（gitee raw exr.c 78177B sha256:b7d0a5206116，独立旧版）；
- v5.0/v5.1/v6.0：branch_src（78792B sha256:8db7514b028e，三者同哈希）；
- v7.0：branch_src（raw.gitcode 78361B sha256:12710c1dd96a，与 master 逐字节一致）；
- 全部分支：修复特征 grep 0 命中 + 缺陷形态行在位（rle_raw_size/2、yy<8/xx<8、
  无 mixed 校验）→ affected。
- 六列齐全（master + 5 发布分支），无 404 依据、无 pin 终判。

### 证据文件

- 日志：`tools/harness/repro/ffmpeg/evidence/exr_dwa_{rle_raw_oob,dim8_oob_write,mixed_pixel_type}_{control,trigger}.log`
- PoC：`cases/ffmpeg_exr_dwa_{...}/poc.c`（文件内含触发原理、上游修复对照、判读说明）
- 补丁：`cases/ffmpeg_exr_dwa_{...}/patch.diff`

## 四、PoC 构造要点（交接用）

1. EXR 头：magic 20000630 LE、version 2、flags 0（扫描线单部分）；
   channels=chlist（B/G/R/A 全 HALF 或混合）；compression=DWAA 注意
   **枚举值是 8 不是 4**（enum ExrCompr 0 起：RAW,RLE,ZIP1,ZIP16,PIZ,PXR24,
   B44,B44A,DWAA…）——本次踩过坑（写成 4 走了 PIZ 路径，帧解码成功但无
   dwa 调用，gdb 断点不命中才暴露）。
2. dwa 载荷 88 字节头（11×int64）：version=2；lo/ac 全 0；dc_count 必须
   == dc_w*dc_h*3（xsize>>3 × ysize>>3 × 3）；rle 三元组全正才进 rle 分支。
3. rle() 语义（exr.c L217）：要求**恰好写满** uncompressed_size=rle_raw_size
   （结尾 `if (dend != d) return AVERROR_INVALIDDATA`）；repeat 码 count>=0
   写 count+1 次耗 2 字节；literal 码 count<0（int8）拷 -count 字节。
   写满 4096 用 32 对 (0x7F,0x00)；写满 8 用 (0x07,0x00)。
4. dc/rle 段是 zlib 流（compress2 生成即可）；消费顺序 skip2 → lo → ac
   → dc → rle。
5. 59733 的附加通道名必须不在 R/G/B/Y/A/Z/W/U/V/X 映射表（如 'D'），
   否则触发 'RGB channels not of the same depth' 拒绝。

## 五、对既有数字的影响（如实声明，不自行更新报告）

- 案例目录 60 → **63**（+3）；矩阵 378 格 = 277 affected + 90 not_affected
  + 11 fixed（+18 affected：3 案 × 6 分支全 affected）；
- affected tier 分布变化：reproduced 37→40、branch_src 72→87、
  probe 137 不变、pin 0；
- 工单 17 张不变（新 3 案未提交）；
- `docs/deliverables/` 一字未动（按 HUNTING_HANDOFF 硬规则 1）；
  `tools/verify_evidence.py` 现报「报告 60 节 vs 目录 63」——这是**预期状态**
  （报告窗口 cherry-pick 后统一重算，流程见 handoff §4）。
- kv_ffi_array_validation 的 `new_discovery` 已补 true（handoff §7 待办 1）。

## 六、遗留

- CVE-2026-90815（ffmpeg，kb 命中）未核验；
- GAP_TRIAGE 剩余未核验候选：libxml2 3 条（2025-32414/32415/8732）、
  lwIP 1 条（2026-8836）、nghttp2 1 条（2026-27135）、cJSON 1 条
  （2026-16554）、ffmpeg 90815——按同方法（版本圈定 + 函数级核验 + 必要时
  PoC）继续；
- dsoftbus 三入口（TransPagingParseMessage 头部闸门、UnpackProxyExternal
  MessageHead 长度检查、TransProxyParseD2DData len<=HEAD_LEN 检查）源审
  无发现；paging 处理器（Handshake/Ack/BadKey/Reset）JSON 链与
  ConvertHexStringToBytes 出参检查也核过，无收获——线索关闭，避免重复劳动。
