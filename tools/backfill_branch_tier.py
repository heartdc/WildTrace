"""Make the per-branch evidence tier explicit in every case.json record.

tier values:
  reproduced — master tree with runtime reproduction (real/rebuilt/equivalent library)
  source     — master tree verified by three-sided source comparison (no runtime)
  branch_src — third-party branch raw file: sha256 pinned + vulnerable shape (2026-12-17 B1)
  probe      — branch source inspected for symbol/shape (line-level record)
  pin        — version-pin only (must not be used as final affected verdict)
"""
from __future__ import annotations
import json, glob, os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def master_tier(rs: str) -> str:
    return 'reproduced' if str(rs).startswith('reproduced') else 'source'

def main(apply=False):
    n = {}
    for p in sorted(glob.glob(str(ROOT / 'cases/*/case.json'))):
        c = json.load(open(p, encoding='utf-8'))
        changed = False
        for b, e in (c.get('branch_evidence') or {}).items():
            if 'tier' in e:
                n[e['tier']] = n.get(e['tier'], 0) + 1
                continue
            t = master_tier(c.get('runtime_status') or '') if b == 'master' else 'probe'
            e['tier'] = t
            n[t] = n.get(t, 0) + 1
            changed = True
        if changed and apply:
            Path(p).write_text(json.dumps(c, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(n, 'applied' if apply else 'dry-run')

if __name__ == '__main__':
    import sys
    main('--apply' in sys.argv)
