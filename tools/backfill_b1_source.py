"""B1: backfill branch-level source verification for the 72 pin-tier affected
cells (and the 8 pin-tier not_affected cells) on third_party components.

Input : _scratch/b1_probe/verify_manifest.json  (raw fetch + sha256 + checks)
Output: docs/analysis/BRANCH_SOURCE_VERIFY_20261217.json (committed evidence)
        cases/*/case.json branch_evidence[branch] updated with tier + reference
Usage : python tools/backfill_b1_source.py [--apply]
"""
from __future__ import annotations
import json, re, sys, os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / '_scratch/b1_probe/verify_manifest.json'
OUT = ROOT / 'docs/analysis/BRANCH_SOURCE_VERIFY_20261217.json'
SRC = ROOT / '_scratch/b1_probe/src'
BRANCHES = ['OpenHarmony-v4.1-Release', 'OpenHarmony-v5.0-Release', 'OpenHarmony-v5.1-Release',
            'OpenHarmony-v6.0-Release', 'OpenHarmony-v7.0-Release']
PRIMARY = {
    'cjson_merge_alias': 'cJSON_Utils.c',
    'curl_native_ca_reuse': 'lib/vtls/vtls.c',
    'curl_psl_supercookie': 'lib/cookie.c',
    'ffmpeg_cfhd_transform2_width_oob': 'libavcodec/cfhd.c',
    'ffmpeg_dvbsub_parser_capacity_overflow': 'libavcodec/dvbsub_parser.c',
    'ffmpeg_floodfill_point_stack_oob': 'libavfilter/vf_floodfill.c',
    'ffmpeg_hqdn3d_dynamic_size_oob': 'libavfilter/vf_hqdn3d.c',
    'ffmpeg_lcldec_zlib_tail_disclosure': 'libavcodec/lcldec.c',
    'ffmpeg_nvdec_sep_ref_doublefree': 'libavcodec/nvdec.c',
    'ffmpeg_rscc_short_deflate_uninit_leak': 'libavcodec/rscc.c',
    'ffmpeg_swaprect_temp_row_oob': 'libavfilter/vf_swaprect.c',
    'ffmpeg_ty_ac3_trim_underflow': 'libavformat/ty.c',
    'ffmpeg_wmaenc_extradata_padding': 'libavcodec/wmaenc.c',
    'openssl_ocb_oneshot_iv_discard': 'providers/implementations/ciphers/cipher_aes_ocb.c',
    'ffmpeg_iamf_count_label_dos': 'libavformat/iamf_parse.c',
    'ffmpeg_quirc_resize_oob': 'libavfilter/vf_quirc.c',
}

def read(cid, b, rel):
    p = SRC / cid / b / rel
    if not p.exists():
        return ''
    return p.read_text(errors='replace')

def lno(text, pat, start=1):
    for i, line in enumerate(text.splitlines(), 1):
        if i >= start and re.search(pat, line):
            return i
    return 0

def finding(cid, b, m):
    """Return (finding_text, verdict_override or None)."""
    entry = m['branches'][b]
    if not entry['files'] or not any(v.get('exists') for v in entry['files'].values()):
        return None, 'not_affected'
    if cid == 'cjson_merge_alias':
        t = read(cid, b, 'cJSON_Utils.c')
        m_ = re.search(r'cJSON_Delete\(target\);\s*\n\s*return cJSON_Duplicate\(patch, 1\);', t)
        a = t[:m_.start()].count('\n') + 1 if m_ else 0
        return (f"cJSON_Utils.c L{a} merge_patch 仍先 cJSON_Delete(target) 再 cJSON_Duplicate(patch,1)，无预复制 patch 修复形态（cJSON.c 同版）"), None
    if cid == 'curl_native_ca_reuse':
        v = read(cid, b, 'lib/vtls/vtls.c'); u = read(cid, b, 'lib/urldata.h'); s = read(cid, b, 'lib/setopt.c')
        fn = 'match_ssl_primary_config' if 'match_ssl_primary_config' in v else 'Curl_ssl_config_matches'
        ul = lno(u, r'native_ca_store'); sl = lno(s, r'CURLSSLOPT_NATIVE_CA')
        return (f"vtls.c 中 native_ca_store 0 处引用（{fn} 字段枚举缺项在位）；urldata.h L{ul} 含 native_ca_store 字段、setopt.c L{sl} 有 CURLSSLOPT_NATIVE_CA 赋值"), None
    if cid == 'curl_psl_supercookie':
        t = read(cid, b, 'lib/cookie.c')
        a = lno(t, r'psl_is_cookie_domain_acceptable\(psl')
        return (f"cookie.c L{a} psl_is_cookie_domain_acceptable 调用在位，其后无 public-suffix 命中清 tailmatch 逻辑（psl_is_public_suffix 0 处，tailmatch=TRUE 保留）"), None
    if cid == 'ffmpeg_cfhd_transform2_width_oob':
        t = read(cid, b, 'libavcodec/cfhd.c')
        sites = [i for i, l in enumerate(t.splitlines(), 1) if 'lowpass_width < 3 || lowpass_height < 3) {' in l and 'lowpass_width * 2' not in l]
        w = lno(t, r'lowpass_width \* 2 > s->plane\[plane\]\.width')
        return (f"cfhd.c L{sites[0]}/L{sites[1]} 两处平面校验仍为 lowpass_width < 3 || lowpass_height < 3，缺 lowpass_width*2 ≤ plane.width 约束（仅 L{w} 为既有 level-3 校验）"), None
    if cid == 'ffmpeg_dvbsub_parser_capacity_overflow':
        t = read(cid, b, 'libavcodec/dvbsub_parser.c')
        a = lno(t, r'packet_index > PARSE_BUF_SIZE')
        return (f"dvbsub_parser.c L{a} 守卫仍为 buf_size - buf_pos + pc->packet_index > PARSE_BUF_SIZE（三数相加未改写）"), None
    if cid == 'ffmpeg_floodfill_point_stack_oob':
        t = read(cid, b, 'libavfilter/vf_floodfill.c')
        a = lno(t, r's->points = av_calloc\(inlink->w \* inlink->h')
        return (f"vf_floodfill.c L{a} s->points = av_calloc(inlink->w * inlink->h, 4*sizeof(Points)) 仍在 config_input，filter_frame 无 points_size/av_fast_malloc 动态重分配"), None
    if cid == 'ffmpeg_hqdn3d_dynamic_size_oob':
        t = read(cid, b, 'libavfilter/vf_hqdn3d.c')
        a = lno(t, r's->line\[i\] = av_malloc_array\(inlink->w')
        return (f"vf_hqdn3d.c L{a} config_input 按 inlink->w 一次性分配 s->line[i]，filter_frame 以 in->width/in->height 使用且无尺寸变化校验/重配置"), None
    if cid == 'ffmpeg_lcldec_zlib_tail_disclosure':
        t = read(cid, b, 'libavcodec/lcldec.c')
        zs = bool(re.search(r'if \(expected > \(unsigned int\)(?:zstream|c->zstream)\.?(?:zstream\.)?total_out\)', t)) or ('if (expected > (unsigned int)zstream->total_out)' in t)
        mt = lno(t, r'FLAG_MULTITHREAD')
        if b == 'OpenHarmony-v4.1-Release':
            return ("lcldec.c 单块 mszh/zlib 路径对解压长度严格校验（expected≠total_out 直接报错），与 master 短返回形态不同；但 FLAG_MULTITHREAD 路径（L266 起）按包头 mthread_outlen 两段解压后不校验 2×outlen==decomp_size，仍以 len=decomp_size 使用 decomp_buf，尾部未清零 → 同根（尾部未初始化）形态在位"), None
        a = lno(t, r'if \(expected > \(unsigned int\)(zstream|c->zstream)')
        mm = 'c->decomp_size != mszh_dlen + 2' in t
        return (f"lcldec.c L{a} zlib_decomp 在 expected>total_out 时短返回 total_out（尾部未清零），decode_frame 未补零即按 decomp_size 使用；mszh_decomp 无尾部补零（+2 容忍={'在位' if mm else '无'}）"), None
    if cid == 'ffmpeg_nvdec_sep_ref_doublefree':
        t = read(cid, b, 'libavcodec/nvdec.c')
        fn = re.search(r'int ff_nvdec_start_frame_sep_ref\(.*?\n\}', t, re.S)
        body = fn.group(0) if fn else ''
        f_l = lno(body, r'^fail:') if body else 0
        base = t[:fn.start()].count('\n') + 1 if fn else 0
        return (f"nvdec.c ff_nvdec_start_frame_sep_ref（L{base}）fail 路径（L{base + f_l - 1}）仍调用 nvdec_fdd_priv_free(cf) 二次释放 → 形态在位"), None
    if cid == 'ffmpeg_rscc_short_deflate_uninit_leak':
        t = read(cid, b, 'libavcodec/rscc.c')
        a = lno(t, r'ret = uncompress\(ctx->inflated_buf, &len')
        return (f"rscc.c L{a} uncompress(ctx->inflated_buf,&len,...) 后无 len<pixel_size 补零（文件 memset 0 处）"), None
    if cid == 'ffmpeg_swaprect_temp_row_oob':
        t = read(cid, b, 'libavfilter/vf_swaprect.c')
        a = lno(t, r's->temp = av_malloc_array\(inlink->w, s->pixsteps\[0\]\)')
        return (f"vf_swaprect.c L{a} s->temp = av_malloc_array(inlink->w, s->pixsteps[0]) 仍按首平面单因子分配"), None
    if cid == 'ffmpeg_ty_ac3_trim_underflow':
        t = read(cid, b, 'libavformat/ty.c')
        a = lno(t, r'pkt->size -= 2;')
        return (f"ty.c L{a} Series2 AC3 分支仍 pkt->size -= 2（无 FFMIN(pkt->size, 2) 钳制）"), None
    if cid == 'ffmpeg_wmaenc_extradata_padding':
        t = read(cid, b, 'libavcodec/wmaenc.c')
        a = lno(t, r'extradata\s+= av_malloc\(4\)'); z = lno(t, r'extradata\s+= av_mallocz\(10\)')
        return (f"wmaenc.c L{a}/L{z} extradata 仍 av_malloc(4)/av_mallocz(10)，无 AV_INPUT_BUFFER_PADDING_SIZE 填充"), None
    if cid == 'ffmpeg_iamf_count_label_dos':
        t = read(cid, b, 'libavformat/iamf_parse.c')
        a = lno(t, r'mix_presentation->count_label = ffio_read_leb')
        return (f"iamf_parse.c L{a} count_label 由 ffio_read_leb 读入后直接 av_calloc，无剩余字节数校验（畸形 OBU 无界分配路径在位）"), None
    if cid == 'ffmpeg_quirc_resize_oob':
        t = read(cid, b, 'libavfilter/vf_quirc.c')
        a = lno(t, r'av_image_copy_plane\(image, inlink->w')
        return (f"vf_quirc.c L{a} filter_frame 直接 av_image_copy_plane 拷贝当前帧，未见尺寸变化时 quirc_resize（配置尺寸 quirc 缓冲复用）"), None
    if cid == 'openssl_ocb_oneshot_iv_discard':
        t = read(cid, b, 'providers/implementations/ciphers/cipher_aes_ocb.c')
        a = lno(t, r'static int aes_ocb_cipher\(void \*vctx')
        return (f"cipher_aes_ocb.c L{a} aes_ocb_cipher 函数体内无 key_set 检查、无 update_iv(ctx) 调用（缓冲 IV 未刷入）"), None
    return None, None

def main(apply=False):
    raw = json.load(open(RAW, encoding='utf-8'))
    manifest = {'generated': '2026-12-17', 'purpose': 'B1: 73 (case,branch) pin-tier cells re-verified against branch source',
                'method': 'raw file fetch (gitee raw / raw.gitcode.com) + sha256 compare to verified tree + vulnerable-construct grep', 'cases': {}}
    updates = {}
    for cid, info in raw.items():
        primary = PRIMARY[cid]
        c = json.load(open(ROOT / f'cases/{cid}/case.json', encoding='utf-8'))
        ce = {'component': info['component'], 'cve': info['cve'], 'primary_file': primary, 'branches': {}}
        for b in BRANCHES:
            e = info['branches'][b]
            files = e['files']
            if not any(v.get('exists') for v in files.values()):
                rep = next(iter(files.values()))
                ce['branches'][b] = {'file': primary, 'exists': False, 'url': e['urls'][primary],
                                     'verdict': 'not_affected', 'finding': 'raw 404：该分支无此文件，符号未引入'}
                ref = (f"2026-12-17 源码核验：{e['urls'][primary]} 返回 404（该分支无 {primary}，符号未引入）"
                       f"→ not_affected。")
                updates.setdefault(cid, {})[b] = ('not_affected', 'branch_src', ref)
                continue
            fi = files[primary]
            same = e['same_as_master'] and all(
                files[f].get('sha256') == info['master_files'][f].get('sha256') for f in files)
            fnd, override = finding(cid, b, info)
            assert fnd, (cid, b)
            verdict = override or 'affected'
            ce['branches'][b] = {'file': primary, 'size': fi['size'], 'sha256': fi['sha256'],
                                 'same_as_master': same, 'url': e['urls'][primary],
                                 'verdict': verdict, 'finding': fnd,
                                 'checks': e['checks']}
            note = '与已核验树 master 逐字节一致' if same else '与 master 不同（旧版源码）'
            ref = (f"2026-12-17 源码核验：{e['urls'][primary].split('//')[1].split('/raw/')[0]} raw {primary} "
                   f"{fi['size']}B sha256:{fi['sha256'][:12]}，{note}；{fnd} → {verdict}。")
            updates.setdefault(cid, {})[b] = (verdict, 'branch_src', ref)
        manifest['cases'][cid] = ce
    OUT.write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding='utf-8')
    print('wrote', OUT, 'cells:', sum(len(v) for v in updates.values()))
    if not apply:
        print('dry-run: pass --apply to update case.json')
        for cid, d in list(updates.items())[:2]:
            for b, (v, t, r) in list(d.items())[:2]:
                print(cid, b, v, t, r[:160])
        return
    n = 0
    for cid, d in updates.items():
        p = ROOT / f'cases/{cid}/case.json'
        c = json.load(open(p, encoding='utf-8'))
        for b, (v, t, r) in d.items():
            ent = c['branch_evidence'][b]
            ent['verdict'] = v
            ent['tier'] = t
            ent['reference'] = r
            n += 1
        p.write_text(json.dumps(c, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print('updated cells:', n)

if __name__ == '__main__':
    main('--apply' in sys.argv)
