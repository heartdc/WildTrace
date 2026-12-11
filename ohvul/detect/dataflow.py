"""函数内轻量数据流：参数是否在「被使用」之前「被校验」。

动机见 docs/analysis/TRIAGE_20261211_PM.md：现有形态匹配规则不区分
「参数先判空再解引用」与「直接解引用」，于是
    if (cBundleName == nullptr) { return; }
    std::string s(cBundleName);
这种正确写法照样被报。本模块补上「校验在前、使用在后」的判定。

设计取舍：
- 只做函数内、语句级顺序分析，不做跨函数传播。已确认的缺陷全部是入口函数内
  缺校验，函数内分析足够；跨函数要建调用图，成本远高于收益。
- 校验识别用近似：参数出现在条件表达式里即视为已校验。方向偏保守——宁可认为
  已校验而少报，不误报。
- 使用点识别为 C 字符串构造、内存/字符串拷贝、按参数分配、数组下标、解引用。

对外接口：
    analyze(body, params, start_line) -> list[Sink]
    is_validated_before(body, param, line, start_line) -> bool
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# 校验分两类，不能混用：
#   null  —— 只证明指针非空，不约束长度
#   bound —— 比较/容量判断，才真正约束取值范围
_GUARD_KINDS = {
    "null": (
        r"\b{var}\b\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b",
        r"(?:NULL|nullptr)\s*(?:==|!=)\s*\b{var}\b",
        r"!\s*\b{var}\b",
    ),
    "bound": (
        r"\b{var}\b\s*(?:<=|<|>=|>)\s*[\w.]+",
        r"\b{var}\b\s*(?:<=|<|>=|>)\s*sizeof",
        r"\b{var}\b\.(?:empty|size|length)\s*\(",
        r"sizeof\s*\([^)]*\)\s*(?:<=|<)\s*\b{var}\b",
    ),
}

# 使用点模板，{var} 在匹配前替换
_SINK_TMPL = (
    ("cstr_construct", r"\bstd::string\s*\(\s*{var}\s*\)"),
    ("cstr_construct", r"\b(?:strlen|strdup)\s*\(\s*{var}\s*\)"),
    ("copy", r"\b(?:memcpy|memcpy_s|strncpy|strncpy_s|memmove|strcpy_s)\s*\([^;]*\b{var}\b"),
    ("alloc", r"\b(?:malloc|calloc|realloc)\s*\([^;]*\b{var}\b"),
    ("index", r"\b{var}\s*\["),
)


@dataclass
class Sink:
    line: int
    kind: str
    param: str
    code: str
    guarded_at: int | None


def _iter_lines(body: str, start_line: int):
    for offset, text in enumerate(body.splitlines()):
        yield start_line + offset, text


def _guard_lines(body: str, start_line: int, param: str,
                 kinds: tuple = ("null", "bound")) -> list[int]:
    """参数被校验的行号（升序）。kinds 指定认可哪类校验。"""
    hits = []
    esc = re.escape(param)
    forms = [f for k in kinds for f in _GUARD_KINDS[k]]
    for lineno, text in _iter_lines(body, start_line):
        if not re.search(rf"\b{esc}\b", text):
            continue
        if not any(k in text for k in ("if", "CHECK", "RETURN_IF", "assert", "&&", "||")):
            continue
        for form in forms:
            if re.search(form.format(var=esc), text):
                hits.append(lineno)
                break
    return hits


def analyze(body: str, params: list[str], start_line: int = 1,
            guard_kinds: tuple = ("null", "bound")) -> list[Sink]:
    """找出「参数未被校验即使用」的点。已校验的调用点也会返回，但 guarded_at 非空。

    guard_kinds 用于区分场景：判空类缺陷认 ("null","bound")；长度类缺陷只认
    ("bound",)——否则 `if (p == NULL)` 会被误当成对长度的约束。
    """
    out: list[Sink] = []
    for param in params:
        esc = re.escape(param)
        guards = _guard_lines(body, start_line, param, guard_kinds)
        compiled = [(kind, re.compile(tmpl.format(var=esc))) for kind, tmpl in _SINK_TMPL]
        for lineno, text in _iter_lines(body, start_line):
            if not re.search(rf"\b{esc}\b", text):
                continue
            for kind, pat in compiled:
                if pat.search(text):
                    prior = [g for g in guards if g < lineno]
                    out.append(Sink(line=lineno, kind=kind, param=param,
                                    code=text.strip(), guarded_at=(prior[-1] if prior else None)))
                    break
    return out


def unguarded(sinks: list[Sink]) -> list[Sink]:
    return [s for s in sinks if s.guarded_at is None]


def is_validated_before(body: str, param: str, line: int, start_line: int = 1) -> bool:
    return any(g < line for g in _guard_lines(body, start_line, param))
