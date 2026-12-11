"""Cross-check the CVE knowledge base against the versions this OpenHarmony tree
actually vendors, and emit the candidate gap list.

The point is to separate *candidates* from *findings*. A CVE whose affected
range covers the vendored version is only a candidate: OpenHarmony routinely
backports fixes without bumping the version string (see the ``Backport-CVE-*``
patches sitting in ``third_party/libxml2``), so every row this tool emits still
needs a source-level check before it may be called a gap. The tool therefore
never writes the word "vulnerable" — only "version_match", with the evidence
that produced it.

Version source: ``third_party/<name>/README.OpenSource``, the machine-readable
declaration OpenHarmony ships for every third-party component. It is preferred
over grepping headers because the overlay repos do not always carry the
upstream sources at rest.

    python -m ohvul.gap_triage --third-party /d/oh_full/third_party \
        --kb kb/third_party_targets/records.json --output out/gap_triage
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

SCHEMA = 'wildtrace-gap-triage-0.1'

# KB component name -> README.OpenSource "Name" spellings seen in the tree.
ALIASES = {
    'openssl': ('openssl',),
    'curl': ('curl',),
    'ffmpeg': ('ffmpeg',),
    'libxml2': ('libxml2',),
    'libexpat': ('libexpat', 'expat'),
    'libpng': ('libpng',),
    'c-ares': ('c-ares', 'c_ares', 'cares'),
    'cjson': ('cjson',),
    'mbedtls': ('mbedtls', 'mbed tls'),
    'sqlite': ('sqlite', 'sqlite3'),
    'nghttp2': ('nghttp2',),
    'zlib': ('zlib',),
}

_HEX_HASH = re.compile(r'^[0-9a-f]{32,}$', re.I)
_VERSION = re.compile(r'\d+(?:[._]\d+)+')
_ANY_NUM = re.compile(r'\d+')


def normalise_version(raw) -> str:
    """Pull a comparable version out of the loose forms found in the tree.

    README.OpenSource is hand-maintained, so the field shows up as "3.44.4",
    "v1.2.15.3", "ersion-3.44.4", "cares-1_34_5" and, for components pinned to
    a commit, as a 40-hex hash. Only the first three are comparable; a hash
    returns "" so the caller can mark it unparsed instead of guessing.
    """
    text = str(raw or '').strip()
    if _HEX_HASH.match(text):
        return ''
    match = _VERSION.search(text) or _ANY_NUM.search(text)
    if not match:
        return ''
    return match.group(0).replace('_', '.')


def version_key(version: str) -> tuple:
    return tuple(int(part) for part in version.split('.') if part.isdigit())


def probe_header_version(third_party: Path, directory: str) -> str:
    """Last resort when README.OpenSource pins a commit instead of a release.

    libexpat is pinned that way in this tree, so its version is read from the
    three macros in expat.h rather than guessed from the commit.
    """
    header = third_party / directory / 'expat' / 'lib' / 'expat.h'
    if not header.is_file():
        return ''
    text = header.read_text(encoding='utf-8', errors='replace')
    parts = []
    for macro in ('XML_MAJOR_VERSION', 'XML_MINOR_VERSION', 'XML_MICRO_VERSION'):
        match = re.search(rf'#define\s+{macro}\s+(\d+)', text)
        if not match:
            return ''
        parts.append(match.group(1))
    return '.'.join(parts)


def load_vendored(third_party: Path) -> dict:
    """component(alias-normalised) -> {name, version, dir} from README.OpenSource."""
    found: dict = {}
    for path in sorted(third_party.glob('*/README.OpenSource')):
        try:
            data = json.loads(path.read_text(encoding='utf-8', errors='replace'))
        except json.JSONDecodeError:
            continue
        entries = data if isinstance(data, list) else [data]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get('Name') or '').strip()
            raw = entry.get('Version Number')
            if not name or raw in (None, ''):
                continue
            key = name.lower()
            if key in found:
                continue
            version = normalise_version(raw)
            if not version:
                version = probe_header_version(third_party, path.parent.name)
            found[key] = {
                'name': name,
                'version': version,
                'raw': str(raw),
                'dir': path.parent.name,
            }
    return found


def lookup(vendored: dict, component: str) -> dict | None:
    for alias in ALIASES.get(component.lower(), (component.lower(),)):
        if alias in vendored:
            return vendored[alias]
    return None


def version_matches(record: dict, version: str) -> tuple[bool, str]:
    """True if the vendored version is listed as affected, plus the reason.

    The KB stores explicit per-release version lists, and occasionally a
    'before X' or 'A - B' range, so all three forms are handled.
    """
    if not version:
        return False, ''
    affected = record.get('affected_versions') or []
    target = version_key(version)
    for entry in affected:
        text = str(entry).strip()
        if not text:
            continue
        parsed = normalise_version(text)
        if parsed and parsed == version:
            return True, f'exact:{text}'
        low = text.lower()
        if low.startswith('before '):
            bound = normalise_version(text.split()[1]) if len(text.split()) > 1 else ''
            if bound and target < version_key(bound):
                return True, f'range:before {bound}'
        elif ' - ' in text:
            lo_raw, hi_raw = (part.strip() for part in text.split(' - ', 1))
            lo, hi = normalise_version(lo_raw), normalise_version(hi_raw)
            if lo and hi and version_key(lo) <= target <= version_key(hi):
                return True, f'range:{lo}-{hi}'
    return False, ''


def build(third_party: Path, kb_path: Path) -> dict:
    vendored = load_vendored(third_party)
    records = json.loads(kb_path.read_text(encoding='utf-8')).get('records') or []

    rows = []
    covered: dict = {}
    for rec in records:
        component = rec.get('component') or ''
        hit = lookup(vendored, component)
        if hit is None:
            info = covered.setdefault(component, {'vendored': None, 'records': 0,
                                                  'matches': 0, 'unparsed': 0})
            info['records'] += 1
            continue
        info = covered.setdefault(component, {'vendored': hit['version'] or '不可解析（commit 钉版）',
                                              'dir': hit['dir'], 'records': 0,
                                              'matches': 0, 'unparsed': 0})
        info['records'] += 1
        if not hit['version']:
            info['unparsed'] += 1
            continue
        matched, why = version_matches(rec, hit['version'])
        if matched:
            info['matches'] += 1
            rows.append({
                'cve': rec.get('id'),
                'component': component,
                'oh_version': hit['version'],
                'match': why,
                'cwe': '/'.join(rec.get('cwe')) if isinstance(rec.get('cwe'), list)
                       else (rec.get('cwe') or ''),
                'fixed_versions': rec.get('fixed_versions') or [],
                'summary': (rec.get('summary') or '').strip(),
                'source': rec.get('source') or '',
            })

    rows.sort(key=lambda r: (r['component'].lower(), r['cve']))
    return {
        'schema': SCHEMA,
        'candidate_count': len(rows),
        'record_count': len(records),
        'components': covered,
        'candidates': rows,
    }


def render_markdown(report: dict) -> str:
    lines = [
        '# 第三方 CVE 缺口候选清单（版本比对）',
        '',
        f"知识库记录 **{report['record_count']}** 条，其中 **{report['candidate_count']}** 条"
        '所声明的受影响版本覆盖了本树实际引入的版本。',
        '',
        '> **这是候选，不是结论。** OpenHarmony 大量以 backport 方式回移修复而不改版本号'
        '（`third_party/libxml2` 下就躺着 `Backport-CVE-*` 补丁），因此每一行都必须再核'
        '「修复代码是否已在树内」才能称缺口。本表只声明版本比对结果。',
        '',
        '## 组件覆盖',
        '',
        '| 组件 | 树内版本 | 目录 | 记录数 | 版本命中 | 不可解析 |',
        '|---|---|---|---|---|---|',
    ]
    seen = set()
    for comp, info in sorted(report['components'].items(), key=lambda kv: kv[0].lower()):
        if comp.lower() in seen:
            continue
        seen.add(comp.lower())
        lines.append(f"| {comp} | {info.get('vendored') or '未在树内找到'} | "
                     f"{info.get('dir') or '—'} | {info['records']} | "
                     f"{info['matches']} | {info.get('unparsed', 0)} |")

    lines += ['', '## 候选明细', '',
              '| CVE | 组件 | 树内版本 | 命中依据 | CWE | 已修复版本 | 摘要 |',
              '|---|---|---|---|---|---|---|']
    for row in report['candidates']:
        fixed = ', '.join(str(x) for x in row['fixed_versions'][:3]) or '—'
        summary = row['summary'].replace('|', '/')[:60]
        lines.append(f"| {row['cve']} | {row['component']} | {row['oh_version']} | "
                     f"{row['match']} | {row['cwe']} | {fixed} | {summary} |")
    lines.append('')
    return '\n'.join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--third-party', type=Path, required=True)
    parser.add_argument('--kb', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True,
                        help='base path; writes <output>.json and <output>.md')
    args = parser.parse_args(argv)

    report = build(args.third_party, args.kb)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.with_suffix('.json').write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8', newline='\n')
    args.output.with_suffix('.md').write_text(
        render_markdown(report), encoding='utf-8', newline='\n')
    print(f"GAP_TRIAGE records={report['record_count']} "
          f"candidates={report['candidate_count']} -> {args.output}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
