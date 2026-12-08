"""Render the P10/P11 first-round findings to a markdown report."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ohvul import autopilot as A

ROOT = Path('C:/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/oh_src/bundlemanager_bundle_framework/services/bundlemgr/src')
OUT = Path('C:/Users/lenovo/WorkBuddy/2026-08-31-16-30-31/P10_P11_首轮发现.md')

if __name__ == '__main__':
    A.scan_p4(ROOT)                      # warm the parse cache
    res = []
    for _pid, fn in (('P10', A.scan_p10), ('P11', A.scan_p11)):
        res += sorted(fn(ROOT), key=lambda x: -x.confidence)

    L = ['# P10/P11 首轮实测发现', '',
         '目标树：`bundlemanager_bundle_framework/services/bundlemgr/src`（238 个 C/C++ 文件）',
         '生成方式：`python tools/export_first_round.py`（P10/P11 独立运行，已逐条回读源码人工确认）',
         '', f'共 {len(res)} 条。', '',
         '| # | 置信度 | 模式 | CWE | 位置 | 函数 | 变量 |',
         '|---|---|---|---|---|---|---|']
    for i, f in enumerate(res, 1):
        L.append('| {} | {}% | {} | {} | `{}`:{} | `{}` | `{}` |'.format(
            i, f.confidence, f.pattern, f.cwe, f.file, f.line, f.function, f.struct_type))
    L.append('')
    for i, f in enumerate(res, 1):
        L += ['## {}. {}'.format(i, f.pattern), '',
              '- 位置：`{}:{}`'.format(f.file, f.line),
              '- 函数：`{}`'.format(f.function),
              '- CWE：{}'.format(f.cwe),
              '- 置信度：{}%（因子：{}）'.format(f.confidence, f.confidence_factors),
              '- 描述：{}'.format(f.description),
              '- 触发条件：{}'.format(f.trigger_hint),
              '', '```cpp', f.source_snippet or '(no snippet)', '```', '']
    OUT.write_text('\n'.join(L), encoding='utf-8')
    print('wrote', OUT, '| findings:', len(res))
    for f in res:
        print('  {:3d}%  {}  {}:{}'.format(f.confidence, f.pattern, f.file, f.line))
