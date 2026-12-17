"""Strengthen 'file absent' evidence: verify against the branch's git tree.

raw 404 alone only says one raw request failed. This tool fetches
`GET /repos/openharmony/<repo>/git/trees/<ref>?recursive=1` (gitee API),
caches it, and checks the claimed path/prefix/suffix matches nothing in the
branch tree. Output: docs/analysis/BRANCH_ABSENCE_TREE_CHECK_20261217.json;
`--apply` appends the tree-check sentence to branch_evidence references.
"""
from __future__ import annotations
import json, re, sys, time, urllib.request, urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / '_scratch/trees'
OUT = ROOT / 'docs/analysis/BRANCH_ABSENCE_TREE_CHECK_20261217.json'

REF = {
 'OpenHarmony-v4.1-Release': 'OpenHarmony-4.1-Release',
 'OpenHarmony-v5.0-Release': 'OpenHarmony-5.0-Release',
 'OpenHarmony-v5.1-Release': 'OpenHarmony-5.1.0-Release',
 'OpenHarmony-v6.0-Release': 'OpenHarmony-6.0-Release',
}
# (case, branch, repo, [patterns that must match 0 blob paths])
TARGETS = [
 ('ability_cj_context_null_errptr', 'OpenHarmony-v4.1-Release', 'ability_ability_runtime', ['frameworks/cj/ffi/cj_application_context_ffi.cpp']),
 ('ability_cj_context_null_errptr', 'OpenHarmony-v5.0-Release', 'ability_ability_runtime', ['frameworks/cj/ffi/cj_application_context_ffi.cpp']),
 ('ability_cj_getwantinfo_null_handle', 'OpenHarmony-v4.1-Release', 'ability_ability_runtime', ['frameworks/cj/ffi/cj_want_ffi.cpp']),
 ('ability_cj_want_null_element', 'OpenHarmony-v4.1-Release', 'ability_ability_runtime', ['frameworks/cj/ffi/cj_want_ffi.cpp']),
 ('bundle_cj_zip_null_errptr', 'OpenHarmony-v4.1-Release', 'bundlemanager_bundle_framework', ['interfaces/kits/cj']),
 ('bundle_cj_zip_null_errptr', 'OpenHarmony-v5.0-Release', 'bundlemanager_bundle_framework', ['zip_ffi.cpp', 'gzip_ffi.cpp', 'checksum_ffi.cpp']),
 ('bundle_cj_zip_null_errptr', 'OpenHarmony-v5.1-Release', 'bundlemanager_bundle_framework', ['gzip_ffi.cpp', 'checksum_ffi.cpp']),
 ('calendar_cj_eventfree_invalid_free', 'OpenHarmony-v4.1-Release', 'applications_calendar_data', ['calendarmanager/cj']),
 ('color_cj_null_errptr', 'OpenHarmony-v4.1-Release', 'graphic_graphic_2d', ['color_mgr_ffi.cpp']),
 ('comevent_cj_setdataparameters_null_head', 'OpenHarmony-v4.1-Release', 'notification_common_event_service', ['interfaces/kits/cj']),
 ('ffmpeg_iamf_count_label_dos', 'OpenHarmony-v4.1-Release', 'third_party_ffmpeg', ['libavformat/iamf_parse.c']),
 ('ffmpeg_iamf_count_label_dos', 'OpenHarmony-v5.0-Release', 'third_party_ffmpeg', ['libavformat/iamf_parse.c']),
 ('ffmpeg_iamf_count_label_dos', 'OpenHarmony-v5.1-Release', 'third_party_ffmpeg', ['libavformat/iamf_parse.c']),
 ('ffmpeg_iamf_count_label_dos', 'OpenHarmony-v6.0-Release', 'third_party_ffmpeg', ['libavformat/iamf_parse.c']),
 ('ffmpeg_quirc_resize_oob', 'OpenHarmony-v4.1-Release', 'third_party_ffmpeg', ['libavfilter/vf_quirc.c']),
 ('ffmpeg_quirc_resize_oob', 'OpenHarmony-v5.0-Release', 'third_party_ffmpeg', ['libavfilter/vf_quirc.c']),
 ('ffmpeg_quirc_resize_oob', 'OpenHarmony-v5.1-Release', 'third_party_ffmpeg', ['libavfilter/vf_quirc.c']),
 ('ffmpeg_quirc_resize_oob', 'OpenHarmony-v6.0-Release', 'third_party_ffmpeg', ['libavfilter/vf_quirc.c']),
 ('image_cj_null_errptr', 'OpenHarmony-v4.1-Release', 'multimedia_image_framework', ['image_ffi.cpp']),
 ('image_cj_props_null_head', 'OpenHarmony-v4.1-Release', 'multimedia_image_framework', ['image_ffi.cpp']),
 ('image_convert_dest_size_mismatch_p010', 'OpenHarmony-v4.1-Release', 'multimedia_image_framework', ['image_format_convert.cpp']),
 ('image_framework_p010_budget_wrap', 'OpenHarmony-v4.1-Release', 'multimedia_image_framework', ['image_format_convert_utils.cpp', 'image_format_convert.cpp']),
 ('image_p010_swap_bufsize_oob', 'OpenHarmony-v4.1-Release', 'multimedia_image_framework', ['image_format_convert_utils.cpp']),
 ('image_rgba1010102_budget_wrap', 'OpenHarmony-v4.1-Release', 'multimedia_image_framework', ['image_format_convert.cpp', 'image_format_convert_utils.cpp']),
 ('image_stride_oob_read', 'OpenHarmony-v4.1-Release', 'multimedia_image_framework', ['image_format_convert.cpp', 'image_format_convert_utils.cpp']),
 ('ipc_cj_write_array_len_overflow', 'OpenHarmony-v4.1-Release', 'communication_ipc', ['message_sequence_impl.cpp']),
 ('ipc_cj_write_array_len_overflow', 'OpenHarmony-v5.0-Release', 'communication_ipc', ['message_sequence_impl.cpp']),
 ('udmf_cj_free_null', 'OpenHarmony-v4.1-Release', 'distributeddatamgr_udmf', ['unified_data_ffi.cpp']),
 ('udmf_cj_free_null', 'OpenHarmony-v5.0-Release', 'distributeddatamgr_udmf', ['unified_data_ffi.cpp']),
 ('udmf_record_details_null_head', 'OpenHarmony-v4.1-Release', 'distributeddatamgr_udmf', ['unified_record_ffi.cpp']),
 ('udmf_record_details_null_head', 'OpenHarmony-v5.0-Release', 'distributeddatamgr_udmf', ['unified_record_ffi.cpp']),
 ('udmf_record_null_type', 'OpenHarmony-v4.1-Release', 'distributeddatamgr_udmf', ['unified_record_ffi.cpp']),
 ('udmf_record_null_type', 'OpenHarmony-v5.0-Release', 'distributeddatamgr_udmf', ['unified_record_ffi.cpp']),
]


# Earlier reference claimed a 404 under .../insight_intent/insight_intent_execute_manager.cpp.
# Tree listing shows the file exists at services/abilitymgr/src/insight_intent_execute_manager.cpp
# (older layout); re-checked by content: the QueryEntity feature is absent in that version.
INSIGHT = {
 'OpenHarmony-v4.1-Release': {'ref': 'OpenHarmony-4.1-Release', 'size': 10029,
   'sha256': '485784b6775ff8fe59b160b7857bb8f5b455c1d813a951ee198af2701a7ed2ae',
   'url': 'https://gitee.com/openharmony/ability_ability_runtime/raw/OpenHarmony-4.1-Release/services/abilitymgr/src/insight_intent_execute_manager.cpp'},
 'OpenHarmony-v5.0-Release': {'ref': 'OpenHarmony-5.0-Release', 'size': 11243,
   'sha256': '05b5a50a59698d2e44328526f38897696758ca90b8f5699c11ce1328c7555092',
   'url': 'https://gitee.com/openharmony/ability_ability_runtime/raw/OpenHarmony-5.0-Release/services/abilitymgr/src/insight_intent_execute_manager.cpp'},
}

def tree(repo, ref):
    CACHE.mkdir(parents=True, exist_ok=True)
    f = CACHE / f'{repo}__{ref}.json'
    if f.exists() and f.stat().st_size > 100:
        return json.loads(f.read_text(encoding='utf-8'))
    url = (f'https://gitee.com/api/v5/repos/openharmony/{repo}/git/trees/{ref}?recursive=1')
    last = ''
    for _ in range(4):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=120) as r:
                data = json.loads(r.read().decode('utf-8'))
            if not isinstance(data, dict) or 'tree' not in data:
                raise ValueError('bad tree payload')
            f.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
            return data
        except Exception as e:
            last = str(e); time.sleep(3)
    raise RuntimeError(f'{repo}@{ref}: {last}')

def main(apply=False):
    out = {'generated': '2026-12-17', 'method': 'gitee API git/trees/<ref>?recursive=1 (recursive blob list)', 'cells': []}
    appended = 0
    for case, branch, repo, patterns in TARGETS:
        ref = REF[branch]
        d = tree(repo, ref)
        blobs = [t['path'] for t in d['tree'] if t.get('type') == 'blob']
        res = {}
        for p in patterns:
            hits = [b for b in blobs if p in b]
            res[p] = {'hits': len(hits), 'sample': hits[:3]}
            if hits:
                print('WARN hit', case, branch, p, hits[:3])
        rec = {'case': case, 'branch': branch, 'repo': repo, 'ref': ref,
               'api': f'https://gitee.com/api/v5/repos/openharmony/{repo}/git/trees/{ref}?recursive=1',
               'tree_sha': d.get('sha'), 'blobs': len(blobs), 'patterns': res}
        out['cells'].append(rec)
        print(case[:34], branch.replace('OpenHarmony-',''), repo, 'blobs', len(blobs),
              {k: v['hits'] for k, v in res.items()})
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding='utf-8')
    print('wrote', OUT, len(out['cells']))
    if not apply:
        return
    by = {(c['case'], c['branch']): c for c in out['cells']}
    for (case, branch), rec in by.items():
        p = ROOT / f'cases/{case}/case.json'
        c = json.loads(p.read_text(encoding='utf-8'))
        e = c['branch_evidence'][branch]
        absent = '、'.join(k for k, v in rec['patterns'].items() if v['hits'] == 0)
        sent = (f'；2026-12-17 分支树复核：gitee API git/trees/{rec["ref"]}?recursive=1 共 {rec["blobs"]} 个 blob，'
                f'无匹配「{absent}」的路径（排除单次 raw 404 误判）')
        if sent not in e['reference']:
            e['reference'] = e['reference'].rstrip('。') + sent + '。'
            e['tree_check'] = {'blobs': rec['blobs'], 'absent': absent, 'api': rec['api']}
            appended += 1
        p.write_text(json.dumps(c, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    # insight_intent: replace wrong-path 404 evidence with content-based absence
    out['insight_manual'] = []
    for branch, meta in INSIGHT.items():
        out['insight_manual'].append({'case': 'insight_intent_query_type_null_deref', 'branch': branch, 'repo': 'ability_ability_runtime', **meta,
            'symbols': {'QueryEntity': 0, 'InsightIntentQueryParam': 0, 'CheckEntityQueryable': 0, 'CheckAndUpdateQueryEntityParam': 0}})
        if apply:
            p = ROOT / 'cases/insight_intent_query_type_null_deref/case.json'
            c = json.loads(p.read_text(encoding='utf-8'))
            e = c['branch_evidence'][branch]
            e['reference'] = (f"2026-12-17 源码复核：gitee ability_ability_runtime@{meta['ref']} 的 "
                f"services/abilitymgr/src/insight_intent_execute_manager.cpp（{meta['size']}B，sha256:{meta['sha256'][:12]}）存在，"
                f"但 QueryEntity / InsightIntentQueryParam / CheckEntityQueryable / CheckAndUpdateQueryEntityParam 命中 0 次"
                f"（旧记录 404 系路径差异：该分支无 insight_intent/ 子目录）→ QueryEntity 特性未引入 → not_affected。")
            e['tree_check'] = {'file_exists': True, 'size': meta['size'], 'sha256': meta['sha256'],
                               'symbol_hits': 0, 'url': meta['url']}
            p.write_text(json.dumps(c, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding='utf-8')
    print('appended', appended)

if __name__ == '__main__':
    main('--apply' in sys.argv)
