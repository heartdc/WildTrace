# 公开 CVE 回验 · 补充批次（2026-12-15）

目标：把「已公开 CVE 回验」从 16 条往上补。来源是 `gap_audit_ffmpeg.json` 里 25 条
`gap_candidate` 中尚未做成案例的 13 条 + `gap_audit_libxml2.json` 的 1 条，共 14 条候选。

判定口径与既有 16 条一致：**OH 树内存在该漏洞代码、且上游修复的签名不在树内**→ 缺口成立（源级）。
每条都同时核了「漏洞代码在位」与「修复签名缺失」两侧；只缺一侧不成立。

---

## 一、确认成立（9 条，均为 ffmpeg 组件、源级）

| CVE | CWE | 文件:函数 | 上游修复 | 树内核对 |
|---|---|---|---|---|
| CVE-2026-64834 | CWE-835 | `libavformat/rtpdec_asf.c` `rtp_asf_fix_header` | `11d5f475` — reject ASF objects smaller than their header | 树内只有 `if (chunksize > end - p)`，无 `chunksize < sizeof(ff_asf_guid) + 8` 守卫 |
| CVE-2026-66039 | CWE-190 / CWE-122 | `libavcodec/mace.c` `mace_decode_frame` | `aafb5c65` — reject sample counts that overflow int | 树内 `frame->nb_samples = 3 * (buf_size << (1 - is_mace3)) / channels;`（无 int64 提升、无 `INT_MAX` 检查） |
| CVE-2026-65703 | CWE-787 | `libavcodec/tdsc.c` `tdsc_decode_frame` | `fd3ee52f` — unref the reference frame before reallocating | 树内在 `init_refframe` 分支直接 `av_frame_get_buffer`，无 `av_frame_unref(ctx->refframe)` |
| CVE-2026-70630 | CWE-908 | `libavcodec/screenpresso.c` `screenpresso_decode_frame` | `c22667d0` — reject deflate output shorter than the frame | 树内 `uncompress` 返回后不检查 `length` 是否覆盖 `src_linesize * height` 即整帧拷贝 |
| CVE-2026-70631 | CWE-908 | `libavcodec/tiff.c` `tiff_unpack_zlib` / `tiff_uncompress` | `3c287af3` — reject inflate output shorter than the strip | 树内 `tiff_uncompress` 返回后无 `outlen < (unsigned long)width * rows` 检查，后续按 `lines` 行读 `zbuf` |
| CVE-2026-75142 | CWE-121 | `libavformat/mpegenc.c` `flush_packet` / `get_system_header_size` | `9d786e4b` — reject stream counts that overflow the system header | 树内 `uint8_t buffer[128]` 固定缓冲；`system_header_size` 随流数线性增长，无 `> 128 - 14` 守卫 |
| CVE-2026-75146 | CWE-125 | `libavformat/dashdec.c` `move_timelines` | `65b0dab9` — reject a negative fragment index | 树内 `move_timelines` 直接 `rep_dest->cur_seq_no = rep_src->cur_seq_no;`，无 `cur_seq_no < 0` 拒绝 |
| CVE-2026-8461 | CWE-787 | `libavcodec/magicyuv.c` `magy_decode_slice10` / `magy_decode_frame` | upstream PR 23159 — reject slice_height misaligned with chroma vshift | 树内 L597 仍是旧判断 `<= ... < 2`，且 `lefttop = left = dst[0]` 无 `1 + interlaced < height` 守卫 |
| CVE-2026-90815 | CWE-125 / CWE-119 | `libavfilter/vf_convolution.c` `setup_3x3`/`5x5`/`7x7` + `convolution.h` | `8970658472d1` — Use avpriv_mirror | 树内仍是手写 `xoff = xoff >= w ? 2 * w - 1 - xoff : xoff;` 的旧镜像算法（4 处），无 `avpriv_mirror` |

### 核对命令（可复算）

在上游：拉修复 diff（`code.ffmpeg.org/.../commit/<sha>.patch` 或 PR 页）。
在树内：对每条的「修复签名」`grep -F`（全部 0 命中），再对「漏洞代码」上下文确认在位：

```bash
cd third_party/ffmpeg
grep -n "chunksize > end - p" libavformat/rtpdec_asf.c      # 64834：只有旧守卫
grep -n "nb_samples" libavcodec/mace.c                    # 66039：无 int64
grep -n "refframe" libavcodec/tdsc.c                      # 65703：无 unref
grep -n "uncompress(ctx->inflated_buf" libavcodec/screenpresso.c   # 70630
grep -n "tiff_uncompress(zbuf, &outlen" libavcodec/tiff.c  # 70631
grep -n "buffer\[128\]" libavformat/mpegenc.c             # 75142
grep -n "cur_seq_no = rep_src->cur_seq_no" libavformat/dashdec.c  # 75146
grep -n "slice_height >> s->vshift" libavcodec/magicyuv.c  # 8461：旧判断仍在
grep -n "xoff = xoff >= w" libavfilter/vf_convolution.c libavfilter/convolution.h  # 90815：旧镜像仍在
```

---

## 二、核过但不计入（5 条）

| CVE | 结论 | 依据 |
|---|---|---|
| CVE-2026-66040 | **不适用**（功能不在树内） | `libavcodec/pngenc.c` 全文 0 处 `exif`（`grep -c exif` = 0），被修的 exif 写块路径不存在 |
| CVE-2026-52295 | **不成立（已修）** | L4 报「缺失」的三行在树内均在位：`if (st->codecpar->extradata_size > INT_MAX - AV_INPUT_BUFFER_PADDING_SIZE)`、`av_malloc(... + AV_INPUT_BUFFER_PADDING_SIZE)`（iamf_writer.c）；`ret = ff_alloc_extradata(st->codecpar, descriptors_size);`（mov.c）。属 L4 那轮的行匹配误报，判为已修 |
| CVE-2026-52297 | **不成立（已修）** | 同上（同一修复提交 `8439e020`） |
| CVE-2026-75147 | **不适用** | 修复文件 `libavformat/rtpenc_av1.c` 不在 OH 树内 |
| CVE-2025-7425（libxml2） | **不适用** | 缺陷在 libxslt（摘要即说 libxslt）；OH 树无 `third_party/libxslt` |

---

## 三、更新后的口径

| 项 | 之前 | 现在 |
|---|---|---|
| 已公开 CVE 回验（成立） | 16 | **25**（16 主案例 + 9 补充；均可给 CVE 编号） |
| 其中「可执行 PoC」 | 5 | **5**（这 9 条是源级，未做 PoC） |
| 候选池已核 / 未核 | — | ffmpeg 25 全核完；libxml2 1 核完；无剩余 |
| 补充批次判定 | — | 9 成立 / 5 排除（2 已修 + 3 不适用） |

**边界**：9 条补充条目的证据层级为**源级**（修复签名缺失 + 漏洞代码在位），未做 PoC，更未做运行级验证；写进报告时按"源级"列示，不并入「可执行 PoC」的计数。

**一句提醒**：这批比既有 16 条单薄——既有条目里有 12 条 ffmpeg 是做成完整案例（含 §1-5 章节）；这 9 条只是回验条目（表 + 依据），放附录即可，正文数字表述建议用「25 条公开 CVE 回验（其中 5 条可执行 PoC）」并注明层级。
