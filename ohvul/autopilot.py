"""End-to-end automated vulnerability analysis pipeline (v3 — confidence + cross-function).

Given any C/C++ source tree, this tool automatically:
  1. Discovers files and classifies the code surface (CJ FFI / general native)
  2. Runs 11 pattern-family scanners (P1–P11) + cross-function UAF layer;
     optionally a further layer, Joern CPG deep analysis (--joern, requires
     WSL /opt/joern — skipped with a warning when unavailable)
  3. Scores each finding with a confidence (0–100) to prioritize real issues
  4. Traces cross-function variable flow (lightweight CPG, Joern-inspired)
  5. Auto-generates PoC templates for high-confidence findings
  6. Produces a unified report sorted by confidence

Pattern families:
  memory safety   P1 array header/length mismatch, P2 truncation,
                  P3 nested pointer, P4 unbounded copy, P5 stack buffer,
                  P6 null deref, P7 allocation overflow,
                  P8 use-after-free / double free, P9 format string
  authorization   P10 missing / ineffective permission checks (CWE-862/863/252)
  logic defects   P11 TOCTOU, asymmetric comparison, off-by-one (CWE-367/697/193)

Confidence scoring (Coverity-inspired statistical prioritization):
  Each pattern family has specific heuristics that raise or lower confidence:
  - P6 null-deref: more derefs ↑, early returns ↓, related checks ↓
  - P8 UAF: more post-free uses ↑, reassignment ↓, error-path free ↓
  - P4 unbounded copy: param-as-size ↑, any nearby bounds check ↓
  - P10 authz: log-only/discarded result ↑, file-scope absence ↓
  - P11 logic: two-site relation ↑, credential context ↑
  - All: known CWE pattern ↑, defensive coding style ↓

Usage: python -m ohvul.autopilot <source_root> --output <dir> [--min-confidence N]
"""
from __future__ import annotations
import json, hashlib, os, re, sys, time
from functools import lru_cache
from bisect import bisect_left
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, field, asdict


@dataclass
class Finding:
    finding_id: str; pattern: str; severity: str; file: str; line: int
    function: str; struct_type: str; cwe: str; description: str
    ffi_export: str = ""; reachability: str = "n/a"; poc_file: str = ""
    source_snippet: str = ""; trigger_hint: str = ""
    confidence: int = 0        # 0–100
    confidence_factors: str = ""  # human-readable scoring breakdown
    # Pointer nullability provability tier (P6 only; other families stay "").
    #   T1 = state=Null, the pointer was assigned NULL and deref'd unchecked
    #   T2 = a nullable source or a check that does not protect (evidence)
    #   T3 = no nullability evidence at all (missing contract / unknown source)
    # Ranking device *and* opt-in filter (--min-provability); see
    # _provability_of() for the 2026-12-09 rationale.
    provability: str = ""
    # "product" | "test". OpenHarmony builds its `test/` trees into separate
    # GN targets that never enter the image, so a defect there is not a
    # shipping vulnerability. It is still reported (and still carries its
    # evidence), but demoted out of the high bucket — see _code_kind().
    code_kind: str = "product"


# ---------------------------------------------------------------------------
# Shared parser (unchanged from v2)
# ---------------------------------------------------------------------------
_FUNC_RE = re.compile(
    r'(\w+)\s*\(([^;{}()]{0,800}?)\)\s*'
    # trailing cv/exception/override qualifiers. `int Foo::Bar(X *&a) const {`
    # carries `const` between the parameter list and the body, so the plain
    # `\)\s*\{` anchor rejected the whole definition — 315 definitions across
    # 82 files of drivers_peripheral alone were never parsed, and their bodies
    # were never scanned. It is also why `_p6_ref_out_params` could not see
    # the `T *&` contract that makes those very bodies correct.
    r'(?:const\s*)?(?:volatile\s*)?'
    r'(?:noexcept\s*(?:\([^()]*\))?\s*)?(?:override\s*)?(?:final\s*)?'
    r'\{', re.S)
# 2026-12-08（A1 重跑）：删掉了原先的前缀组
#     (?:(?:static\s+|inline\s+|...)* [\w:<>~\[\]*&\s]{0,80}?)
# 它对"匹配与否"完全冗余——整个组可匹配零长度，且字符类是惰性的，
# 于是任何 `名字(...)` {` 都能以空前缀匹配成功；它唯一的作用是把每个
# 匹配的**起点**往前挪，而 _parse_functions 从不读 m.start()（只读
# m.start(1)/m.end()/两个分组，这三者在前缀长度变化下不变）。
# 留着它的代价是：正则引擎要在每个字符位置尝试最多 80 次惰性展开，
# 这就是调用图构建吃掉整轮 85% 时间的原因（dsoftbus 上 814.5s 里
# 689.6s 花在这里）。dbinder_service_unittest.cpp 实测 0.679s → 0.046s，
# 捕获到的 155 个函数逐字节相同。
# 2026-10-15: separator relaxed \s+ -> \s* — out-of-line C++ method
# definitions (Class::Method(...), the standard OH frameworks style)
# carry no whitespace after '::' and parsed to ZERO functions before;
# bluetooth replay GT4 was triply unreachable: file-level parse, sptr
# param shape, deref-count threshold. The keyword filter and the
# '){'-anchored brace walk keep control flow out.

_NON_FUNC_KEYWORDS = {'if', 'for', 'while', 'switch', 'else', 'return', 'sizeof'}

# `HWTEST_F`, `LIST_FOR_EACH_ENTRY_SAFE`, `OSSL_TRACE_BEGIN`, `TEST` — an
# identifier that is entirely upper-case. Every real function in the trees we
# scan is camelCase or snake_case, none all-caps, which is what makes this a
# usable discriminator for "this block belongs to a macro, not a definition".
_ALL_CAPS_MACRO = re.compile(r'[A-Z][A-Z0-9_]{2,}')
# Test-case declaration macros carry the real test identity in their
# arguments: HWTEST_F(Suite, Name, TestSize.Level1) / TEST_F(Fixture, Name).
_TEST_CASE_MACRO = re.compile(r'(?:HWTEST_[FP]|HWTEST|TYPED_TEST|TEST|TEST_[FP])')


def _macro_block_name(name, params):
    """`HWTEST_F(AuthManagerTest, Case001, ...)` -> `AuthManagerTest.Case001`.

    Unit-test files are a flat list of these blocks, so the block has to be
    kept (dropping it would lose the whole file). Naming it after its case
    makes a finding point at something a maintainer can navigate to, instead
    of at the framework macro shared by 2,970 unrelated blocks.
    """
    if _TEST_CASE_MACRO.fullmatch(name):
        parts = [p.strip() for p in params.split(',')]
        if len(parts) >= 2 and all(re.fullmatch(r'\w+', p) for p in parts[:2]):
            return f"{parts[0]}.{parts[1]}"
    return name


def _mask_comments_strings(text: str) -> str:
    """Blank out comments and literal contents with spaces (newlines kept).

    Length-preserving, so offsets and line numbers computed against the
    mask match the original text. Brace/paren scanning must run on the
    masked copy: an apostrophe inside a comment used to put the old
    scanner into an unbalanced quote-skip and silently drop the function.
    """
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == '//':
            j = text.find('\n', i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = ' '
            i = j
        elif two == '/*':
            j = text.find('*/', i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] != '\n':
                    out[k] = ' '
            i = j
        elif c in '"\'':
            q = c
            j = i + 1
            while j < n and text[j] != q:
                if text[j] == '\\':
                    j += 1
                j += 1
            j = min(j, n - 1)
            for k in range(i, j + 1):
                if out[k] != '\n':
                    out[k] = ' '
            i = j + 1
        else:
            i += 1
    return ''.join(out)


_BRACE_RE = re.compile(r'[{}]')

# Per-process parse cache: P1–P9, CallGraph and cross_uaf each walk the
# same files — without this the tree is re-masked and re-split 8×, which
# made large-tree runs hours long (found while measuring PERFORMANCE).
# Bounded by cumulative source size (not entry count) so trees with more
# files than a fixed cap still get cross-scanner reuse.
_PARSE_CACHE: dict = {}
_PARSE_CACHE_CHARS = 0
_PARSE_CACHE_BUDGET_CHARS = 220 * 1024 * 1024


def _parse_functions(text):
    """Split source text into functions (mask → headers → brace match).

    Two passes since 2026-12-09. A macro invocation followed by a block is
    syntactically indistinguishable from a function definition —

        LIST_FOR_EACH_ENTRY_SAFE(it, next, &list, T, m) { ... }
        HWTEST_F(AuthManagerTest, Case001, TestSize.Level1) { ... }

    — so the single-pass version registered `HWTEST_F` and `LIST_FOR_EACH_*`
    as function names. On dsoftbus that mis-attributed 4,205 of 13,925
    candidates (29.8%: 2,970 `HWTEST_F`, 1,092 traversal macros), inflated
    per-variable dereference counts (the block is scanned once for the macro
    and once inside its real parent) and made the `function` field unusable
    for a bug ticket.

    Pass 1 collects every candidate with its brace span. Pass 2 sorts them
    and walks with a stack: a candidate that starts inside a still-open
    candidate is *nested*, and its bytes are already covered by the parent's
    body, so it is dropped rather than reported twice. Nesting is what makes
    this safe — the code inside a macro block is still scanned, by its parent.

    A macro block that is NOT nested (OpenHarmony unit tests are a flat list
    of `HWTEST_F(...) { ... }`, with no enclosing function) is kept, because
    dropping it would lose all of that file's coverage. It gets a synthesised
    name — `AuthManagerTest.Case001` — so a finding still points somewhere
    meaningful instead of at the macro.
    """
    masked = _mask_comments_strings(text)
    out = []
    # 行号表：`text.count('\n', 0, start)` 对每个函数都要从文件头数一遍，
    # 单文件内是 O(函数数 × 文件长)。大文件（上万行的 unittest/impl）上
    # 这一项与正则回溯叠加，是调用图卡住的第二个来源。建一次偏移表，
    # 之后每次查找退化为 O(log n)，取值与原式逐位相同。
    nl = [i for i, ch in enumerate(text) if ch == '\n']
    raw = []
    for m in _FUNC_RE.finditer(masked):
        name, params = m.group(1), m.group(2)
        if name in _NON_FUNC_KEYWORDS:
            continue  # `else if (x) { ...` is not a function named "if"
        # the header regex's type part can span newlines, so decide on the
        # line that actually carries the function name
        name_line_start = masked.rfind('\n', 0, m.start(1)) + 1
        if masked[name_line_start:m.start(1)].lstrip().startswith('#'):
            continue  # preprocessor directive (e.g. #define macro body)
        start = m.end() - 1
        depth = 0
        end = -1
        # iterate brace POSITIONS only — a per-character walk over large
        # bodies dominated whole-tree runtime before this
        for bm in _BRACE_RE.finditer(masked, start):
            if bm.group(0) == '{':
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    end = bm.start()
                    break
        if end < 0 or end - start > 50000:
            continue
        raw.append((start, end, name, params))

    # Pass 2: drop every candidate contained in another one.
    raw.sort()
    kept = []
    stack = []          # spans of the candidates that are still open
    for start, end, name, params in raw:
        while stack and stack[-1][1] < start:
            stack.pop()
        if stack and end <= stack[-1][1]:
            # inside an enclosing body: its text is scanned with that parent
            continue
        stack.append((start, end))
        kept.append((start, end, name, params))

    for start, end, name, params in kept:
        line = bisect_left(nl, start) + 1
        if _ALL_CAPS_MACRO.fullmatch(name):
            name = _macro_block_name(name, params)
        body = text[start:end + 1]
        # `cleaned` is a slice of the SAME mask the brace scanner used, not a
        # fresh scrub of `body`. Re-scrubbing raw text let the string regex
        # pair quotes across statements: in `e_loader_attic.c:975` the `"//"`
        # of a strncmp paired with a quote forty lines below, swallowing
        # everything between them — including `ctx = OPENSSL_zalloc(...)` and
        # its `if (ctx == NULL) return` — so the surviving `ctx->` accesses
        # all looked like certain null dereferences with confidence 100.
        # Slicing the mask keeps byte offsets identical to `body` (so block
        # spans, suppression reasons and snippet line numbers stop drifting)
        # and is also cheaper: one mask per file instead of five regex passes
        # per function.
        cleaned = masked[start:end + 1]
        out.append((name, params, line, body, cleaned))
    return out


def _iter_functions(text):
    global _PARSE_CACHE_CHARS
    key = hashlib.sha1(text.encode('utf-8', errors='replace')).hexdigest()
    cached = _PARSE_CACHE.get(key)
    if cached is not None:
        return iter(cached[1])
    funcs = _parse_functions(text)
    _PARSE_CACHE[key] = (text, funcs)
    _PARSE_CACHE_CHARS += len(text)
    while _PARSE_CACHE and _PARSE_CACHE_CHARS > _PARSE_CACHE_BUDGET_CHARS:
        old_text, _funcs = _PARSE_CACHE.pop(next(iter(_PARSE_CACHE)))
        _PARSE_CACHE_CHARS -= len(old_text)
    return iter(funcs)

def _has_null_check(cleaned, var):
    return bool(re.search(
        rf'if\s*\([^)]*{var}\s*(?:==\s*(?:NULL|nullptr|0)\b|!=\s*(?:NULL|nullptr))',
        cleaned, re.I))

def _has_bound_check(cleaned, var):
    """Is there an `if` that bounds a write by this buffer?

    Two idioms carry the same meaning. The literal one compares against a
    hard-coded size (`if (n < 16)`); the capacity one compares against the
    declaration itself (`if (len >= sizeof(buf))`), which is the safer of
    the two. Only the first was recognised, so curl's websocket key got
    reported with its guard four lines above
    (`if(randlen >= sizeof(keyval))` at ws.c:721, `strcpy` at 725), and so
    did socks_gssapi.c's three copies, each sitting directly under a
    `if(sizeof(buf) > len + ...)` — the mirror image of the same guard."""
    if re.search(rf'if\s*\([^)]*{var}\s*(?:[<>]=?|==)\s*\d', cleaned):
        return True
    cap = rf'(?:sizeof\s*\(\s*{var}\s*\)|sizeof\s+{var}(?!\w))'
    return bool(re.search(
        rf'if\s*\([^)]*(?:[<>]=?\s*{cap}|{cap}\s*[<>]=?)', cleaned))


# ---------------------------------------------------------------------------
# P6 provability tiers (2026-12-09)
# ---------------------------------------------------------------------------
# The P6 state model already records *why* an access was deemed MaybeNull, but
# until now every reason landed in the same output bucket and the confidence
# model largely ignored it: the dominant term was the deref count (>=5 -> +20)
# while the pointer-state evidence added at most +10 through an elif chain.
# Measured on dsoftbus: the 12,437 candidates with NO nullability evidence
# produced 2,035 findings at conf>=70, versus only 107 for the 1,444 that do
# have evidence — i.e. confidence was ranking "code shape", not "proof".
#
# Three tiers, ordered by what the evidence actually proves:
#   T1  assigned-null            the pointer is written NULL and deref'd
#                                without an intervening check -> certain
#   T2  nullable source /        the source API can return NULL, or the
#       broken check             author's check exists but does not protect
#   T3  missing contract /       nothing establishes nullability either way;
#       unknown source           genuinely unprovable inside the function
# T3 is NOT discarded by default — "unchecked pointer parameter" is a real
# defect surface the task statement cares about. It is demoted, and callers
# who want the provable subset pass --min-provability T2.
_PROVABILITY_T2_REASONS = {
    "known-nullable-source": "source API can return NULL (verified contract)",
    "reassigned-known-nullable": "reassigned from a nullable API",
    "check-after-access": "author checks, but only after the first deref",
    "log-only-check": "author logs the NULL case instead of returning",
    "reassigned-after-check": "check invalidated by a later reassignment",
    "merged-branches": "one branch leaves the pointer MaybeNull",
}
# Tokens that can precede `*p` in a dereference-assignment but can never be
# part of a declaration, so `else *p = NULL` is not read as `p = NULL`.
_C_KEYWORDS = {
    'else', 'do', 'return', 'while', 'for', 'if', 'case', 'goto', 'sizeof',
    'break', 'continue', 'default', 'switch', 'void',
}
_PROV_RANK = {"T1": 3, "T2": 2, "T3": 1}
_PROV_RE = re.compile(r'access state=(\w+)\s*\(([^)]*)\)')
# Contexts where `*p` is a type query, not a memory read
_P6_UNEVALUATED_HEAD = re.compile(
    r'\b(?:sizeof|_Alignof|alignof|offsetof|decltype|typeof|__typeof__)\s*\($')


def _provability_of(description: str) -> str:
    """Map a P6 finding's 'access state=...' rationale onto T1/T2/T3."""
    m = _PROV_RE.search(description or '')
    if not m:
        return "T3"
    state, reason = m.group(1), m.group(2)
    if state == "Null":
        return "T1"
    return "T2" if reason in _PROVABILITY_T2_REASONS else "T3"


# ---------------------------------------------------------------------------
# Confidence scoring engine (Coverity-inspired)
# ---------------------------------------------------------------------------

def score_finding(f: Finding, body: str, cleaned: str, params: str) -> Finding:
    """Assign confidence 0-100 with human-readable factor breakdown."""
    factors = []
    score = 50  # base

    if f.pattern == "P6_null_deref":
        # Higher confidence: more dereferences of the same pointer
        deref_count = len(re.findall(
            rf'\b{re.escape(f.struct_type)}\s*(?:->\w+|\[|\.\w)', cleaned))
        if deref_count >= 5:
            score += 20; factors.append(f"+20 ({deref_count} derefs)")
        elif deref_count >= 3:
            score += 10; factors.append(f"+10 ({deref_count} derefs)")
        elif deref_count == 1:
            # Ranking signal only (Gap-A contract 2026-10-15): a single
            # unprotected deref still generates — it just sorts lower.
            score -= 10; factors.append("-10 (single deref)")
        # Lower: function has early returns (defensive style)
        early_returns = len(re.findall(r'\bif\s*\(.*\)\s*\{?\s*return', cleaned))
        if early_returns >= 2:
            score -= 15; factors.append(f"-15 ({early_returns} early returns)")
        elif early_returns == 1:
            score -= 5; factors.append("-5 (1 early return)")
        # Lower: pointer is checked in a different form (e.g., !ptr in a macro)
        if re.search(rf'\b(?:ASSERT|CHECK|RET_VAL|RETURN_IF)\s*\([^)]*{re.escape(f.struct_type)}', cleaned, re.I):
            score -= 20; factors.append("-20 (macro-based check)")
        # Higher: in a security-critical path (auth/crypto/ipc) — demoted
        # from +15 to +5 per mentor ranking guidance ("目录名最多作为次
        # 要提示"): semantic evidence should dominate over path keywords
        if any(k in f.file.lower() for k in ('auth', 'crypto', 'ipc', 'ssl', 'tls', 'security')):
            score += 5; factors.append("+5 (security-critical path, secondary)")
        # Provability ranking (Gap-A, mentor step: 排序依据问题证据):
        # an Ffi* export symbol is directly reachable by a dlopen driver —
        # the exact validation ladder WildTrace already runs — so those
        # leads sort first in the proof funnel.
        if re.match(r'Ffi[A-Z0-9]', f.function or ''):
            score += 15; factors.append("+15 (FFI export: dlopen-provable entry)")
        # Provability tier is the dominant term (2026-12-09, 方案 B).
        # It replaces the old elif chain that awarded +10 for the strongest
        # evidence (known-nullable-source) and 0 for no evidence at all —
        # which let T3 outrank T2 by 19:1 above the conf>=70 line.
        desc = f.description or ''
        tier = _provability_of(desc)
        if tier == "T1":
            score += 30; factors.append("+30 (T1: assigned null, deref'd unchecked)")
        elif tier == "T2":
            _m = _PROV_RE.search(desc)
            score += 20
            factors.append("+20 (T2: %s)" % _PROVABILITY_T2_REASONS.get(
                _m.group(2) if _m else "", "nullable evidence"))
        else:
            score -= 20; factors.append("-20 (T3: no nullability evidence)")
        # Lower: very short function (likely just a wrapper with caller-side check)
        if len(cleaned) < 200:
            score -= 10; factors.append("-10 (very short function)")

    elif f.pattern in ("P8_cross_uaf", "P8_double_free"):
        # Cross-function findings carry positional-alias evidence, but no
        # in-function context was scored (score_finding receives no body).
        # Keep them above the flat base so confidence sorting and
        # --min-confidence do not silently discard the whole layer.
        score += 5
        factors.append("+5 (cross-function alias evidence)")
        if f.severity == "high":
            score += 10
            factors.append("+10 (severity high)")

    elif f.pattern == "P8_use_after_free":
        freed = f.struct_type
        # Higher: more post-free uses
        post_uses = len(re.findall(rf'\b{re.escape(freed)}\s*(?:->|\[|\.|\+\+|=)', cleaned))
        if post_uses >= 3:
            score += 25; factors.append(f"+25 ({post_uses} post-free uses)")
        elif post_uses == 2:
            score += 15; factors.append(f"+15 ({post_uses} post-free uses)")
        # Lower: pointer is reassigned before use. Locate the free via the
        # same wrapper-aware pattern the scanner uses — plain `free(x)`
        # matching never fired for SoftBusFree/av_free codebases (audit B5)
        fm = re.search(rf'\b(?:free|SoftBusFree|av_free)\s*\(\s*{re.escape(freed)}\s*\)', cleaned)
        if fm and re.search(rf'{re.escape(freed)}\s*=\s*\w+', cleaned[fm.end():]):
            score -= 30; factors.append("-30 (reassigned after free)")
        # Lower: free is in error/cleanup path
        if re.search(rf'(?:error|fail|cleanup|goto\s+\w+_fail|goto\s+cleanup)', cleaned, re.I):
            if fm and re.search(rf'(?:free|SoftBusFree|av_free)\s*\(\s*{re.escape(freed)}',
                                cleaned[cleaned.lower().find('error') if 'error' in cleaned.lower() else 0:]):
                score -= 15; factors.append("-15 (error-path free)")
        # Higher: use is a write (more dangerous than read)
        if re.search(rf'{re.escape(freed)}\s*(?:->\w+\s*=|\[\w+\]\s*=)', cleaned):
            score += 10; factors.append("+10 (post-free write)")

    elif f.pattern == "P4_unbounded_copy":
        # f.struct_type carries the size variable (audit P1: it used to hold
        # the copy-function name, so these factors never tested the size).
        size_var = f.struct_type
        # Higher: size is directly a function parameter
        if _has_named_param(params, size_var):
            score += 20; factors.append("+20 (size is direct parameter)")
        # Lower: any bounds check anywhere in function
        if size_var and _has_bound_check(cleaned, re.escape(size_var)):
            score -= 25; factors.append("-25 (bounds check exists)")
        # Lower: size is used with sizeof or min()
        if size_var and re.search(rf'(?:sizeof|min|MIN|clamp)\s*\([^)]*{re.escape(size_var)}', cleaned):
            score -= 15; factors.append("-15 (size clamped)")
        # Higher: network-facing (attacker controls the size)
        if any(k in f.file.lower() for k in ('network', 'socket', 'parse', 'decode', 'receive', 'input')):
            score += 15; factors.append("+15 (network-facing)")

    elif f.pattern == "P1_null_len":
        # Already well-filtered by CJ type matching
        score += 20; factors.append("+20 (CJ FFI pattern match)")
        # Lower: has partial check (one of null/len)
        if f.severity == "medium":  # medium = one check present
            score -= 15; factors.append("-15 (partial check exists)")

    elif f.pattern == "P5_stack_overflow":
        score += 15; factors.append("+15 (stack buffer + strcpy pattern)")
        # Lower: buffer size is very large (likely intentional)
        size_match = re.search(r'\[(\d+)\]', f.struct_type or '')
        if size_match and int(size_match.group(1)) >= 1024:
            score -= 15; factors.append("-15 (large buffer, likely intentional)")

    elif f.pattern == "P9_format_string":
        # Lower: variable is a known-safe constant format
        if re.search(rf'{re.escape(f.struct_type)}\s*=\s*"', cleaned):
            score -= 20; factors.append("-20 (assigned literal string)")
        # Higher: variable comes from parameter (external input)
        if _has_named_param(params, f.struct_type):
            score += 20; factors.append("+20 (from function parameter)")

    elif f.pattern == "P7_alloc_overflow":
        # Lower: there's a max cap
        if re.search(r'(?:MAX|_MAX|max|UINT_MAX|SIZE_MAX|limit)', cleaned, re.I):
            score -= 20; factors.append("-20 (max cap exists)")

    elif f.pattern.startswith("P10_"):
        # Authorization leads: evidential strength differs sharply by shape.
        # Only the two syntactic shapes earn the context bonuses — the
        # file-scoped "no check here" shape stays in the lead tier on
        # purpose, because absence of a call is not proof of a missing
        # check (the service may delegate to its base).
        precise = f.pattern in ("P10_log_only_auth", "P10_unchecked_auth",
                                "P10_self_token")
        if f.pattern == "P10_log_only_auth":
            score += 30; factors.append("+30 (check present but failure branch does not abort)")
        elif f.pattern == "P10_self_token":
            score += 30; factors.append("+30 (check reads own token, not the caller's)")
        elif f.pattern == "P10_unchecked_auth":
            score += 25; factors.append("+25 (permission result discarded)")
        elif f.struct_type == "file-scope":
            score += 10; factors.append("+10 (no permission API anywhere in file)")
        else:
            score -= 20; factors.append("-20 (file consults a permission API elsewhere; entry may delegate)")
        if precise:
            if any(k in f.file.lower() for k in
                   ('stub', 'ipc', 'hdf', 'dispatch', 'service')):
                score += 15; factors.append("+15 (dispatch/stub/service path)")
            if re.search(r'\b(?:Read|Get)\w*(?:Parcel|Token|InterfaceToken)', cleaned):
                score += 10; factors.append("+10 (parses caller-supplied parcel data)")

    elif f.pattern.startswith("P11_"):
        if f.pattern == "P11_toctou":
            score += 25; factors.append("+25 (check-then-use on one path, no O_EXCL)")
            if _has_named_param(params, f.struct_type):
                score += 10; factors.append("+10 (path is a function parameter)")
        elif f.pattern == "P11_cmp_bypass":
            score += 25; factors.append("+25 (comparison length taken from one operand)")
            if re.search(r'\b(?:password|passwd|pwd|token|secret|key|auth|sign)',
                         cleaned, re.I):
                score += 15; factors.append("+15 (credential comparison context)")
        elif f.pattern == "P11_off_by_one":
            score += 20; factors.append("+20 (index equals allocation count)")

    # Common modifiers for all patterns
    # Higher: finding is in a header file (likely inline, more widely used)
    if f.file.endswith('.h'):
        score += 5; factors.append("+5 (header file, wider impact)")

    # Lower: function is marked as test/mock/example
    if any(k in f.function.lower() for k in ('test', 'mock', 'example', 'demo', 'sample')):
        score -= 30; factors.append("-30 (test/mock function)")

    # Clamp to [0, 100]
    f.confidence = max(0, min(100, score))
    f.confidence_factors = "; ".join(factors) if factors else "base score"
    return f


# ---------------------------------------------------------------------------
# Lightweight cross-function analysis (Joern-inspired)
# ---------------------------------------------------------------------------

class CallGraph:
    """Lightweight function-level call graph for cross-function analysis."""

    def __init__(self):
        self.functions: dict[str, dict] = {}  # name -> {file, params, calls, frees}
        self.callers: dict[str, set[str]] = {}  # callee -> set of callers

    def build(self, root: Path):
        """Scan all C/C++ files and build the call graph."""
        for src in _src_files(root):
            try:
                text = src.read_text(encoding='utf-8', errors='replace')
            except OSError:
                continue
            rel = str(src.relative_to(root))
            for name, params, line, body, cleaned in _iter_functions(text):
                if name in ('if', 'for', 'while', 'switch', 'return', 'sizeof', 'main'):
                    continue
                # Find calls to other functions
                calls = set(re.findall(r'\b(\w+)\s*\(', cleaned))
                calls -= {'if', 'for', 'while', 'switch', 'return', 'sizeof',
                         'free', 'malloc', 'calloc', 'realloc', 'memcpy', 'strcpy',
                         'memset', 'strlen', 'printf', 'fprintf', 'snprintf', 'sprintf'}
                # Find frees
                frees = set(re.findall(r'\b(?:free|SoftBusFree|av_free)\s*\(\s*(\w+)\s*\)', cleaned))
                # Variables this function null-checks (for caller-side
                # P6 filtering; stored compactly instead of whole bodies)
                null_checked = set(re.findall(
                    r'if\s*\(\s*!?\s*(\w+)\s*(?:==\s*(?:NULL|nullptr|0)\s*)?\)', cleaned))
                self.functions[name] = {
                    'file': rel, 'line': line, 'params': params,
                    'calls': calls, 'frees': frees, 'null_checked': null_checked,
                }
                for callee in calls:
                    self.callers.setdefault(callee, set()).add(name)

    def caller_null_checks_arg(self, func_name: str, arg_name: str) -> bool:
        """True if some caller of func_name null-checks a variable it passes
        (or an identically-named one). Heuristic — no path analysis; callers
        are keyed by name only."""
        for caller in self.callers.get(func_name, ()):
            cinfo = self.functions.get(caller)
            if cinfo and arg_name in cinfo.get('null_checked', ()):
                return True
        return False

    def get_reachability(self, func_name: str, depth: int = 3) -> list[str]:
        """Get the chain of callers up to depth levels."""
        chain = []
        current = func_name
        for _ in range(depth):
            if current in self.callers:
                callers = self.callers[current]
                if callers:
                    next_caller = min(callers)  # deterministic
                    chain.append(next_caller)
                    current = next_caller
                else:
                    break
            else:
                break
        return chain


# ---------------------------------------------------------------------------
# CJ FFI patterns (P1–P3)
# ---------------------------------------------------------------------------
CJ_TYPES = {
    'CArrEntry': ('head','size'), 'CArrStr': ('head','size'),
    'CJByteArray': ('data','len'), 'CArrUI32': ('head','size'),
    'CArrDouble': ('head','size'), 'CArrParameters': ('head','size'),
    'CParameters': ('value','size'), 'CArrUI8': ('head','size'),
}

def scan_p1(root):
    out = []
    for src in _cpp_files(root):
        rel = str(src.relative_to(root))
        if '/cj/' not in rel.replace(os.sep, '/'): continue
        try: text = src.read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        for name, params, line, body, cl in _iter_functions(text):
            for tn, pf, lf in [(t, *CJ_TYPES[t]) for t in CJ_TYPES
                               if re.search(rf'\b{re.escape(t)}\b', params)]:
                if not (re.search(r'(?:->|\.)' + pf + r'\s*(?:\[|->|\.|\s*\+)', cl)
                        and re.search(r'(?:->|\.)' + lf + r'\b', cl)):
                    continue
                if _has_null_check(cl, r'\w+(?:->|\.)' + pf): continue
                if re.search(r'(?:->|\.)' + lf + r'\s*(?:==|<=|<)\s*0', cl): continue
                f = Finding(_fid("P1", rel, line, pf), "P1_null_len",
                           "high" if tn in ('CArrParameters','CArrEntry') else "medium",
                           rel, line, name, tn, "CWE-476",
                           f"{tn}.{pf} unchecked in loop",
                           trigger_hint=f"{{{pf}=NULL, {lf}=1}}")
                out.append(score_finding(f, body, cl, params))
    return out

def scan_p2(root):
    out = []
    for src in _cpp_files(root):
        rel = str(src.relative_to(root))
        if '/cj/' not in rel.replace(os.sep, '/'): continue
        try: text = src.read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        lines = text.splitlines()
        for m in re.finditer(r'static_cast<\s*(u?int(?:8|16|32)_t)\s*>\s*\(\s*\w+(?:\.\w+|->\w+)*(?:\.|->)\s*(?:size|len)\s*\)', text, re.I):
            line = text.count('\n', 0, m.start()) + 1
            f = Finding(_fid("P2", rel, line, ""), "P2_truncation", "medium", rel, line,
                       "", m.group(1), "CWE-190", f"int64→{m.group(1)} truncation",
                       trigger_hint="Pass negative size")
            # a window of LINES around the finding, not ~21 characters
            # (audit B6: the old slice was a character window)
            window = "\n".join(lines[max(0, line - 1):line + 20])
            out.append(score_finding(f, "", window, ""))
    return out

def scan_p3(root):
    """Shape hint, not a verdict — hence `medium`, not `high`.

    The rule is one regular expression over `*/cj/*` files:
    `x.head[i].y.head`. It proves nothing about whether either level can be
    NULL; the calendar FFI case that motivated the rewrite
    (`cj_calendar.cpp:289–294`) turned out to be four CORRECT lines — the
    real defect was `free(&arr.head[i])` three lines below, which this
    pattern never looks at. Reporting a regex match at `high` inflated the
    whole-tree count by ten and taught triage to skip the rule entirely.
    """
    out = []
    for src in _cpp_files(root):
        rel = str(src.relative_to(root))
        if '/cj/' not in rel.replace(os.sep, '/'): continue
        try: text = src.read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        for m in re.finditer(r'\w+\s*\.\s*head\s*\[\s*\w+\s*\]\s*\.\s*\w+\s*\.\s*head', text, re.I):
            line = text.count('\n', 0, m.start()) + 1
            f = Finding(_fid("P3", rel, line, ""), "P3_nested_deref", "medium", rel, line,
                       "", "nested", "CWE-476", "Multi-level pointer chain",
                       trigger_hint="Inner head=NULL")
            out.append(score_finding(f, "", text[max(0,m.start()-50):m.end()], ""))
    return out


# ---------------------------------------------------------------------------
# General C/C++ patterns (P4–P9)
# ---------------------------------------------------------------------------
_PARAM_TYPE_WORDS = {
    'const', 'volatile', 'struct', 'union', 'enum', 'unsigned', 'signed',
    'int', 'char', 'long', 'short', 'float', 'double', 'void', 'bool',
    'size_t', 'ssize_t', 'auto', 'register', 'restrict', 'static',
}


def _split_param_chunks(params: str):
    """Top-level comma split that respects (), [] and <>. A naive
    `params.split(',')` cuts `void (*cb)(int, int)` and
    `std::map<int, int> m` in half, inventing parameters that never were."""
    chunks, cur = [], []
    depth = tmpl = 0
    for ch in params:
        if ch in '([':
            depth += 1
        elif ch in ')]':
            depth = max(0, depth - 1)
        elif ch == '<':
            tmpl += 1
        elif ch == '>':
            tmpl = max(0, tmpl - 1)
        if ch == ',' and depth == 0 and tmpl == 0:
            chunks.append(''.join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        chunks.append(''.join(cur))
    return [c.strip() for c in chunks if c.strip()]


def _param_names(params: str) -> set:
    """Identifiers a function actually declares as parameters.

    Array dimensions are NOT parameters. `uint8_t out[32]` declares `out`,
    and `entropy[ML_KEM_RANDOM_BYTES]` declares `entropy` — substring
    matching against the raw signature text made `'32' in params` true and
    P4 reported a literal constant as attacker-controlled size input
    (openssl curve25519 x4, ml_kem x7, modes/*.c x6). Same defect let any
    name that merely appeared inside a longer identifier count as a param."""
    names = set()
    for chunk in _split_param_chunks(params or ''):
        m = re.search(r'\(\s*\*+\s*(\w+)\s*\)', chunk)   # void (*cb)(int)
        if m:
            names.add(m.group(1))
            continue
        bare = re.sub(r'\[[^\[\]]*\]', '', chunk)        # drop dimensions
        ids = re.findall(r'\b([A-Za-z_]\w*)\b', bare)
        if not ids:
            continue
        last = ids[-1]
        if last in _PARAM_TYPE_WORDS:
            continue                                     # unnamed param
        if re.fullmatch(r'\d+', last):
            continue                                     # `int [16]` style
        names.add(last)
    return names


def _has_named_param(params: str, name: str) -> bool:
    """Exact-declarator membership, not substring containment."""
    return bool(name) and name in _param_names(params)


_DANGEROUS_COPY = [
    (r'\bmemcpy\s*\(\s*(\w+)\s*,\s*\w+\s*,\s*(\w+)\s*\)', 'memcpy', 'CWE-120'),
    (r'\bmemmove\s*\(\s*(\w+)\s*,\s*\w+\s*,\s*(\w+)\s*\)', 'memmove', 'CWE-120'),
    (r'\bstrcpy\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)', 'strcpy', 'CWE-121'),
    (r'\bstrcat\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)', 'strcat', 'CWE-121'),
    (r'\bsprintf\s*\(\s*(\w+)\s*,\s*(\w+)\s*[^"]', 'sprintf', 'CWE-134'),
]

# Tail of an allocator whose first/size argument decides the buffer's
# capacity. `strdup` is here because `dst = strdup(src)` is exactly
# `strlen(src)+1` — the copy that follows cannot overflow.
_ALLOC_CALL = re.compile(
    r'(?:OPENSSL_malloc|OPENSSL_zalloc|OPENSSL_realloc|CRYPTO_malloc'
    r'|CRYPTO_zalloc|CRYPTO_realloc|CRYPTO_strdup|CRYPTO_memdup'
    r'|av_malloc|av_strdup|strdup|strndup|malloc|calloc|realloc|memdup|dup'
    r'|_alloca|alloca|_malloca'
    # project-local and kernel allocators: HmcMalloc (applications_photos),
    # MallocObject / MallocCString (every Cangjie FFI bridge), SoftBusMalloc,
    # g_malloc, zalloc, kmalloc/vmalloc/devm_kzalloc, dma_alloc_coherent…
    # The match is case-insensitive because the kernel spells them in lower
    # case and the OH userland spells them in CamelCase; matching only the
    # CamelCase form left `eos_vaddr = dma_alloc_coherent(dev, len + 32)`
    # followed by `memcpy(eos_vaddr, data, len)` unbounded.
    r'|(?i:\w*(?:malloc|alloc)\w*))\s*\(')


# ---------------------------------------------------------------------------
# P4 destination-capacity proofs (2026-12-09)
# ---------------------------------------------------------------------------
# `memcpy(dst, src, n)` with `n` a parameter is a defect only when nothing in
# the function proves `n <= capacity(dst)`. Until now the only proof accepted
# was a literal `if (n < 16)` or an allocation whose argument mentioned `n`,
# so 33 of openssl's 36 high-severity hits were "length comes from a
# parameter" — true of every well-formed buffer API in the tree.
#
# Three shapes carry the proof, all read off openssl's own code:
#
#   guard     `if (!ossl_assert(mac_secret_length <= sizeof(hmac_pad)))`
#             `if (len > (int)(sizeof(name) - 1)) return 1;`
#             `if (len > sizeof(hmac_key)) { ...hash... } else { memcpy(...) }`
#   identity  `copy_integer(dest, dest_len, ...)` then `memcpy(dest, ..,
#             dest_len)` — the length *is* the declared capacity
#   alloc     `ret = OPENSSL_malloc(num)` under `if (num < old_len) return str;`
#
# The capacity of `dst` is read from two places: `sizeof(dst)` when it is an
# array in scope, and a parameter whose name is `dst` plus a size word
# (`dest_len`, `outsize`, `data_size`). The second is a naming convention, so
# it is only trusted when the stem matches exactly — no keyword matching.
_P4_CAST = re.compile(
    r'\(\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?'
    r'(?:int|long|short|char|size_t|ssize_t|uint\d+_t|int\d+_t|DWORD|WORD|BYTE)'
    r'\s*\**\s*\)')
_P4_CAP_SUFFIX = re.compile(r'^_?(?:len|length|size|sz|bytes|capacity|capa)$', re.I)
_P4_ASSIGN = re.compile(r'(?<![\w.>])(\w+)\s*=(?!=)\s*([^;{}]{1,160});')


def _p4_capacity_tokens(cl, dst, params):
    """(regex, label) for every name that denotes the capacity of `dst`."""
    toks = [(rf'sizeof\s*\(\s*{re.escape(dst)}\s*\)', f"sizeof({dst})"),
            (rf'sizeof\s+{re.escape(dst)}(?!\w)', f"sizeof({dst})")]
    # The array's own declared dimension. Kernel and driver code sizes stack
    # buffers with a macro and then guards against the same macro:
    #     char fw_name[NAME_MAX];
    #     if (count >= NAME_MAX) { return -EINVAL; }
    #     memcpy(fw_name, buf, count);
    # The capacity never appears in the signature, so without reading the
    # declaration the guard had nothing to compare against.
    dm = re.search(
        rf'\b(?:char|uint8_t|u8|unsigned\s+char)\s+{re.escape(dst)}\s*'
        rf'\[\s*([^\]\s][^\]]{{0,40}}?)\s*\]', cl)
    if dm and re.fullmatch(r'[A-Za-z_]\w*', dm.group(1)):
        dim = dm.group(1)
        toks.append((rf'\b{re.escape(dim)}\b', dim))
    for p in _param_names(params):
        if p != dst and p.startswith(dst) and _P4_CAP_SUFFIX.match(p[len(dst):]):
            toks.append((rf'\b{re.escape(p)}\b', p))
    return toks


def _p4_cmp_direction(cond, sv, tok):
    """'le' when `cond` asserts `sv <= tok`, 'gt' when it asserts `sv > tok`.

    Casts are stripped (`(int)sizeof(x)` and `(size_t)len` are still about the
    same two quantities) and a trailing `- 1` is dropped: `len <= sizeof(b)-1`
    and `len > sizeof(b)-1` keep their direction when the offset goes away,
    and the byte it reserves is the NUL slot, which is exactly the bound
    strcpy needs. `!ossl_assert(c)` inverts whatever `c` said.
    """
    c = _P4_CAST.sub('', cond)
    c = re.sub(r'\s*-\s*1\b', '', c)
    # redundant parentheses around an operand are noise for this comparison
    # (`(int)(sizeof(name) - 1)` leaves `( sizeof(name) )` behind)
    sep = r'[\s()]*'
    le = (re.search(rf'\b{sv}\b{sep}(?:<=|<){sep}{tok}', c)
          or re.search(rf'{tok}{sep}(?:>=|>){sep}\b{sv}\b', c))
    gt = (re.search(rf'\b{sv}\b{sep}(?:>=|>){sep}{tok}', c)
          or re.search(rf'{tok}{sep}(?:<=|<){sep}\b{sv}\b', c))
    if not le and not gt:
        return None
    direction = 'le' if le else 'gt'
    if re.search(r'!\s*(?:ossl_assert\s*)?\(', c):
        direction = 'gt' if direction == 'le' else 'le'
    return direction


def _p4_guard_bounds(cl, size_var, tokens, copy_pos):
    """Is the copy provably inside a guard that bounds it by `dst`'s capacity?

    Propability is entirely syntactic — the guard must be an `if` in this
    function that ends before the copy, and the copy must sit on the arm the
    guard leaves safe:
      - `if (sv <= cap) { ...copy... }`      the arm asserts the bound
      - `if (sv > cap) { ...jump... }`       reaching the copy means sv <= cap
      - `if (sv > cap) { ... } else { copy }` the else arm asserts the bound
    An `if (sv > cap)` whose then-arm merely logs, with the copy after it, is
    NOT a proof and stays a finding.
    """
    sv = re.escape(size_var)
    for if_pos, ts, te, es, ee in _p8_if_arms(cl):
        if ts > copy_pos:
            continue
        lp = cl.find('(', if_pos)
        if lp < 0 or lp > ts:
            continue
        cond = cl[lp:ts + 1]
        for tok, label in tokens:
            d = _p4_cmp_direction(cond, sv, tok)
            if d is None:
                continue
            if d == 'le' and ts <= copy_pos < te:
                return f"guard-in-arm ({size_var} bounded by {label} in the guarded arm)"
            if d == 'gt' and es is not None and es <= copy_pos < ee:
                return f"guard-else-arm ({size_var} overflows only in the if arm)"
            if d == 'gt' and te <= copy_pos and _P8_JUMP.search(cl[ts:te]):
                return f"guard-bail ({size_var} over {label} leaves the function)"
    return None


def _p4_expand(cl, pos, expr, depth=3):
    """Substitute local definitions into `expr` (nearest assignment wins).

    `merged = OPENSSL_malloc(len + 2)` says nothing on its own; `len =
    filespec1_len + filespec2_len + 1` and `filespec2_len = strlen(filespec2)`
    turn the capacity into a statement about the string being copied. Three
    levels is enough for the idioms in this tree and keeps the expansion from
    wandering into unrelated code.
    """
    defs = {}
    for m in _P4_ASSIGN.finditer(cl[:pos]):
        defs[m.group(1)] = m.group(2)
    for _ in range(depth):
        grew = False
        for name, val in defs.items():
            if len(name) < 2:
                continue
            pat = rf'(?<![\w.>]){re.escape(name)}\b(?!\s*\()'
            if re.search(pat, expr):
                expr = re.sub(pat, lambda _m, v=val: '(' + v + ')', expr, count=1)
                grew = True
        if not grew:
            break
    return expr


def _p4_guard_floor(cl, name, other, copy_pos):
    """Is `name >= other` established by a bail-out guard before the copy?

    `CRYPTO_clear_realloc` is the shape:

        if (num < old_len) { OPENSSL_cleanse(...); return str; }
        ret = CRYPTO_malloc(num);
        memcpy(ret, str, old_len);

    Nothing in the malloc argument mentions `old_len`; the capacity is large
    enough because the small case already left the function.
    """
    ne, oe = re.escape(name), re.escape(other)
    for if_pos, ts, te, _es, _ee in _p8_if_arms(cl):
        if te > copy_pos:
            continue
        lp = cl.find('(', if_pos)
        if lp < 0 or lp > ts:
            continue
        c = _P4_CAST.sub('', cl[lp:ts + 1])
        if not (re.search(rf'\b{ne}\b\s*(?:<=|<)\s*\b{oe}\b', c)
                or re.search(rf'\b{oe}\b\s*(?:>=|>)\s*\b{ne}\b', c)):
            continue
        if _P8_JUMP.search(cl[ts:te]):
            return True
    return False


def _p4_dest_sized_from(cl: str, dst: str, size_var: str, copy_pos: int,
                        fname: str = "") -> bool:
    """Was `dst` allocated inside this function with a capacity derived from
    the very length the copy uses?

    `ret = OPENSSL_malloc(strlen(str) + 1); strcpy(ret, str);` is the
    strdup idiom; `merged = OPENSSL_malloc(strlen(a) + strlen(b) + 2)` then
    two `strcpy` is the path-merge idiom; `ret = OPENSSL_realloc(str,
    old_len + num)` then `memcpy(ret, str, old_len)` is clear_realloc. In all
    of them the length argument is the contract, not a defect, and the
    allocated capacity is the proof.

    String copies carry one extra byte of requirement, so a capacity of
    exactly `strlen(src)` is an off-by-one rather than a proof — the "+1"
    is checked for the strcpy family and not for the length-counted ones.
    """
    de = re.escape(dst)
    se = re.escape(size_var)
    # Only the closest assignment before the copy counts: a `merged =
    # OPENSSL_strdup(a)` in a sibling branch says nothing about the copy
    # taken in the other branch.
    last = None
    for m in re.finditer(rf'\b{de}\s*=(?!=)\s*(?:\([^()]*\)\s*)?', cl[:copy_pos]):
        last = m
    if last is None:
        return False
    am = _ALLOC_CALL.match(cl, last.end())
    if not am:
        return False
    end = _p5_close_paren(cl, am.end() - 1)
    if end < 0:
        return False
    raw_args = cl[am.end():end]
    args = _p4_expand(cl, last.start(), raw_args)
    # A size computed one statement earlier is still the size: ChCore's
    # `path_join` does
    #     size = strlen(dir) + strlen(file) + 2;
    #     buf = malloc(size * sizeof(char));
    #     strcpy(buf, dir); strcat(buf, "/"); strcat(buf, file);
    # and the capacity is exactly `size`. Without following `size` back to
    # its definition the malloc argument says nothing about `dir`. The
    # identifiers come from the RAW argument list: `_p4_expand` substitutes
    # macro arguments and leaves `strlen(( ))` behind, which would erase the
    # very name being looked for.
    exprs = [args, raw_args]
    for ident in set(re.findall(r'\b([A-Za-z_]\w*)\b', raw_args)):
        d = _p4_local_def(cl, ident, last.start())
        if d:
            exprs.append(d)
    if fname in ('strcpy', 'strcat', 'sprintf'):
        for ex in exprs:
            if (re.search(rf'strlen\s*\(\s*{se}\s*\)', ex)
                    and re.search(r'\+\s*[1-9]', ex)):
                return True
        return False
    if re.search(rf'\b{se}\b', args):
        return True
    for ident in set(re.findall(r'\b([A-Za-z_]\w*)\b', args)):
        if ident != size_var and _p4_guard_floor(cl, ident, size_var, copy_pos):
            return True
    return False


def _p4_local_def(cl: str, ident: str, before: int) -> str:
    """The right-hand side of the last `ident = …` before `before`.

    Returns '' when there is none, when the assignment is a comparison, or
    when the expression subtracts or divides — a capacity of `n - 8` is not
    a proof that `n` fits.
    """
    last = None
    for m in re.finditer(rf'\b{re.escape(ident)}\s*=(?!=)', cl[:before]):
        last = m
    if last is None:
        return ''
    end = cl.find(';', last.end())
    if end < 0:
        return ''
    expr = cl[last.end():end]
    if re.search(r'[-\/]', expr):
        return ''
    return expr


def _p4_passthrough(cl: str, m, name: str = '', fname: str = '') -> bool:
    """Is this an alias binding of the very function being called?

    `startup_hvb` `libhvb/src/deps/hvb_sysdeps.c:29` is the sysdeps binding
    itself:

        void *hvb_memcpy(void *dest, const void *src, size_t n)
        {
            return memcpy(dest, src, n);
        }

    There is no capacity to check because there is no buffer here — the
    destination belongs to the caller and the function's entire contract is
    the copy. Everything that makes P4 meaningful (a destination whose size
    is knowable, a length that could exceed it) lives one frame up.

    The name has to say so (`hvb_memcpy` ends in `memcpy`). A function that
    merely happens to be a one-line copy — `void cipher(out, in, inl) {
    memcpy(out, in, inl); }` — keeps its finding: it invents a contract where
    the length is unbounded and the capacity is nowhere in the signature.
    """
    if not name or not fname or not name.lower().endswith(fname.lower()):
        return False
    rest = cl[:m.start()] + cl[m.end():]
    rest = re.sub(r'\b(?:return|else)\b', ' ', rest)
    return re.sub(r'[\s{};()]+', '', rest) == ''


# Callees whose name says they produce storage. Only these are read as an
# allocating out-parameter contract by `_p4_outparam_capacity`.
_P4_ALLOCATING_CALLEE = re.compile(
    r'\b\w*(?:[Cc]reate|[Aa]lloc|[Mm]alloc)\w*\s*\(')


def _p4_outparam_capacity(cl: str, dst: str, size_var: str, copy_pos: int) -> bool:
    """Was `dst` handed to an allocating callee together with this length?

    `napi_create_arraybuffer(env, size, &native, &buffer)` (applications_photos
    `NapiCommon.cpp:56`) allocates exactly `size` bytes and writes the data
    pointer through `&native`; the `memcpy(native, data, size)` right after
    is a fill, not an overflow.

    Recognising this needs a contract rather than a name, so the callee has
    to look like an allocator (`*create*`, `*alloc*`, `*malloc*`) AND take
    `&dst` AND take the very length the copy uses. A plain `foo(&dst, n)`
    does not qualify — it may not allocate anything.
    """
    de = re.escape(dst)
    se = re.escape(size_var)
    for m in reversed(list(_P4_ALLOCATING_CALLEE.finditer(cl))):
        if m.start() > copy_pos:
            continue
        end = _p5_close_paren(cl, m.end() - 1)
        if end < 0:
            continue
        parts = [a.strip() for a in cl[m.end():end].split(',')]
        if not any(re.search(rf'&\s*{de}\s*$', a) for a in parts):
            continue
        if any(re.fullmatch(se, a) for a in parts):
            return True
    return False


def scan_p4(root, _suppressed=None):
    out = []
    for src in _src_files(root):
        rel = str(src.relative_to(root))
        try: text = src.read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        for name, params, line, body, cl in _iter_functions(text):
            for regex, fname, cwe in _DANGEROUS_COPY:
                for m in re.finditer(regex, cl):
                    dst, size_var = m.group(1), m.group(2)
                    if _p4_passthrough(cl, m, name, fname):
                        continue        # the function IS the copy binding
                    if size_var and _has_named_param(params, size_var) \
                            and not _has_bound_check(cl, re.escape(size_var)):
                        why = None
                        # the copy length is the buffer's declared capacity:
                        # `copy_integer(dest, dest_len, ...)` then
                        # `memcpy(dest, src, dest_len)` fills but never overruns
                        caps = _p4_capacity_tokens(cl, dst, params)
                        if any(re.fullmatch(t, size_var) for t, _l in caps):
                            why = f"length-is-capacity ({size_var} sizes {dst})"
                        # a guard in this function bounds the copy by that
                        # capacity, on the arm the copy sits on
                        if why is None:
                            why = _p4_guard_bounds(cl, size_var, caps, m.start())
                        # `strcat` accumulates onto whatever the buffer
                        # already held, so a matching allocation proves
                        # nothing; the rest are safe when the capacity was
                        # derived from the same length.
                        if why is None and fname != 'strcat' and _p4_dest_sized_from(
                                cl, dst, size_var, m.start(), fname):
                            why = f"dest-capacity-derived ({dst} sized from {size_var})"
                        # …or an allocating callee was handed `&dst` together
                        # with the same length (napi_create_arraybuffer)
                        if why is None and fname != 'strcat' and _p4_outparam_capacity(
                                cl, dst, size_var, m.start()):
                            why = f"out-param-capacity ({dst} allocated by a callee)"
                        if why is not None:
                            if _suppressed is not None:
                                # `kind` is the rule that fired, without the
                                # variable names: P4 reasons name a destination
                                # and a length, so grouping on the full string
                                # left every record at ×1 in the ledger.
                                _suppressed.append({
                                    "pattern": "P4", "file": rel, "function": name,
                                    "var": size_var, "kind": why.split(" (")[0],
                                    "line": line + cl.count('\n', 0, m.start()),
                                    "reason": why,
                                })
                            continue
                        # The copy's own line, not the definition's: a
                        # 400-line function reported at its signature is
                        # untriageable, and two copies into different
                        # destinations (ffc_params_generate.c:405/406 —
                        # `buf` and `buf2`, one of them a 32-byte array)
                        # used to collapse into one row on the id.
                        cline = line + cl.count('\n', 0, m.start())
                        f = Finding(_fid("P4", rel, cline, f"{dst}_{size_var}"),
                                   "P4_unbounded_copy", "high",
                                   rel, cline, name, size_var, cwe,
                                   f"{fname}() into '{dst}' with param size '{size_var}'",
                                   trigger_hint=f"oversized {size_var}")
                        out.append(score_finding(f, body, cl, params))
    return out

# --- P5: literal-bound reasoning -------------------------------------------
# A literal write is bounded by construction, so "unchecked write into a
# stack buffer" is the wrong verdict for it. `strcpy(group, "unknown group")`
# into `char group[80]` and `sprintf(tmp_buf, "rounds=%u", rounds)` into
# `char tmp_buf[80]` were both reported high; the copy cannot exceed the
# buffer no matter what the process does.
_P5_CONV = re.compile(
    r'%([-+ #0]*)(\d+|\*)?(?:\.(\d+|\*))?(hh|h|ll|l|j|z|t|L)?'
    r'([diouxXeEfgGaAcspn%])')

# C guarantees the printed width from the conversion's own type, so the
# bound is valid for every possible argument value. 11 covers a signed
# 32-bit int including the sign; the long family gets 20.
_P5_INT_LEN = {'d': 11, 'i': 11, 'u': 11, 'o': 11, 'x': 11, 'X': 11}
_P5_LONG_MODS = {'l', 'll', 'j', 'z', 't'}


def _p5_literal_body(expr):
    """Body of a single C string literal, or None if `expr` is not one."""
    if expr is None:
        return None
    e = expr.strip()
    if len(e) < 2 or not (e.startswith('"') and e.endswith('"')):
        return None
    body = e[1:-1]
    if '"' in body.replace('\\"', ''):
        return None                      # adjacent literals / concatenation
    return body


def _p5_literal_bytes(body: str) -> int:
    """Decoded byte length of a literal body.

    Escapes are decoded, not counted source-character-by-source-character:
    curl writes `strcpy(buf, "\\x3D\\x0D\\x0A")` into `char buf[4]`, which is
    exactly 3 bytes plus the terminator. Counting `\\x3D` as three characters
    made a buffer that fits look like an overflow."""
    n = i = 0
    while i < len(body):
        if body[i] != '\\' or i + 1 >= len(body):
            i += 1; n += 1; continue
        nxt = body[i + 1]
        if nxt == 'x':
            j = i + 2
            while j < len(body) and body[j] in '0123456789abcdefABCDEF':
                j += 1
            i = j if j > i + 2 else i + 2
        elif nxt in '01234567':
            j = i + 1
            while j < len(body) and j < i + 4 and body[j] in '01234567':
                j += 1
            i = j
        else:
            i += 2
        n += 1
    return n


def _p5_close_paren(text: str, open_paren: int):
    depth = 0
    for i in range(open_paren, len(text)):
        if text[i] == '(':
            depth += 1
        elif text[i] == ')':
            depth -= 1
            if depth == 0:
                return i
    return -1


def _p5_format_bound(fmt: str):
    """Worst-case bytes a literal printf format can emit, or None when it
    is unbounded. `%s` without precision, `%f`, `%p`, `%*d` and `%n` all
    return None, which keeps the finding."""
    total = i = 0
    n = len(fmt)
    while i < n:
        ch = fmt[i]
        if ch == '\\' and i + 1 < n:
            total += 1; i += 2; continue
        if ch != '%':
            total += 1; i += 1; continue
        m = _P5_CONV.match(fmt, i)
        if not m:
            return None
        width, prec, length, conv = m.group(2), m.group(3), m.group(4), m.group(5)
        i = m.end()
        if conv == '%':
            total += 1; continue
        if width == '*' or prec == '*':
            return None
        w = int(width) if width else 0
        if conv in _P5_INT_LEN:
            base = 20 if length in _P5_LONG_MODS else _P5_INT_LEN[conv]
            total += max(w, base); continue
        if conv == 'c':
            total += max(w, 1); continue
        if conv == 's' and prec:
            total += max(w, int(prec)); continue
        return None
    return total


def _p5_overflow_is_numeric(cl: str, raw: str, buf: str) -> bool:
    """Is every write into `buf` bounded by a literal, only too wide?

    `char name[10]; sprintf(name, "%d", irq);` overflows only for an irq of
    10^10, which no driver has: the expansion is fixed by the conversion,
    not by anything a caller supplies. A `%s` from a parameter is a
    different matter — there the length is attacker-side and the bound is
    unknowable.

    `_p5_format_bound` already draws exactly that line: it returns None for
    `%s`, `%f`, `%p`, `%*d` and `%n`, and a finite byte count otherwise.
    So "every write has a finite bound" is the same statement as "nothing
    here is length-controlled", and it costs one extra pass over the same
    call sites.
    """
    be = re.escape(buf)
    seen = False
    for m in _P5_WRITE_RE.finditer(cl):
        op = _p5_close_paren(cl, m.end() - 1)
        dst = _nth_argument(raw, m.end() - 1, 0) if op > 0 else None
        if dst is None or not re.search(rf'\b{be}\b', dst) or dst.strip() != buf:
            continue
        seen = True
        arg = _nth_argument(raw, m.end() - 1, 1)
        if m.group(1) == 'sprintf':
            body = _p5_literal_body(arg)
            if body is None or _p5_format_bound(body) is None:
                return False
        else:
            body = _p5_literal_body(arg)
            if body is None or _p5_literal_bytes(body) is None:
                return False
    return seen


def _p5_provably_bounded(cl: str, raw: str, buf: str, size: int) -> bool:
    """True when every write this rule is about is bounded below `size`
    before it happens, purely from literal arguments.

    The claim stays inside the finding's own evidence: P5 says "this
    function writes into a stack buffer without a bound", so a buffer whose
    in-function copies are all literal-bounded does not support that claim.
    What a callee later does with the buffer is a different finding, and a
    write we cannot bound (`memcpy(dst, src, n)`, `gets`, `strcpy` from a
    variable, an offset destination) keeps this one.

    `cl` is the masked body (strings blanked out) and drives the structural
    matching; `raw` is the same text with literals intact and the same
    offsets, so argument text is read from there."""
    be = re.escape(buf)
    writes = []
    for m in _P5_WRITE_RE.finditer(cl):
        op = _p5_close_paren(cl, m.end() - 1)
        dst = _nth_argument(raw, m.end() - 1, 0) if op > 0 else None
        if dst is None:
            continue
        if not re.search(rf'\b{be}\b', dst):
            continue
        if dst.strip() != buf:
            return False                 # `strcpy(buf + off, ...)`: offset unknown
        if m.group(1) == 'sprintf':
            body = _p5_literal_body(_nth_argument(raw, m.end() - 1, 1))
            writes.append((m.start(), 'sprintf',
                           _p5_format_bound(body) if body is not None else None))
        else:
            body = _p5_literal_body(_nth_argument(raw, m.end() - 1, 1))
            writes.append((m.start(), m.group(1),
                           _p5_literal_bytes(body) if body is not None else None))
    # Writes this layer cannot bound at all: any byte-count copy, plus the
    # libc calls that overflow on purpose.
    for m in _P5_OPAQUE_WRITE.finditer(cl):
        op = _p5_close_paren(cl, m.end() - 1)
        dst = _nth_argument(raw, m.end() - 1, 0) if op > 0 else None
        if dst is not None and re.search(rf'\b{be}\b', dst):
            return False
    if not writes:
        return False
    cur = 0
    for _pos, kind, bound in sorted(writes):
        if bound is None:
            return False
        cur = bound if kind in ('strcpy', 'sprintf') else cur + bound
        if cur + 1 > size:               # +1 for the terminator
            return False
    return True


_P5_WRITE_RE = re.compile(r'\b(strcpy|strcat|sprintf)\s*\(')
_P5_OPAQUE_WRITE = re.compile(
    r'\b(?:memcpy|memmove|memset|gets|wcscpy|wcscat|stpcpy|strncpy'
    r'|vsprintf|fgets)\s*\(')


def scan_p5(root):
    out = []
    for src in _src_files(root):
        rel = str(src.relative_to(root))
        try: text = src.read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        for name, params, line, body, cl in _iter_functions(text):
            for bm in re.finditer(r'\b(?:char|uint8_t)\s+(\w+)\s*\[\s*(\d+)\s*\]', cl):
                buf, sz = bm.group(1), int(bm.group(2))
                if sz > 4096: continue
                if re.search(rf'\b(?:strcpy|strcat|sprintf)\s*\(\s*{re.escape(buf)}\b', cl):
                    if not _has_bound_check(cl, re.escape(buf)) \
                            and not _p5_provably_bounded(cl, body, buf, sz):
                        # A literal-bounded write that merely exceeds the
                        # buffer for an extreme numeric value is not the
                        # same claim as an unbounded one; it drops a tier
                        # instead of claiming "unchecked write".
                        numeric = _p5_overflow_is_numeric(cl, body, buf)
                        f = Finding(_fid("P5", rel, line, buf), "P5_stack_overflow",
                                   "medium" if numeric else "high",
                                   rel, line, name, f"char[{sz}]", "CWE-121",
                                   (f"Stack buf {buf}[{sz}] + write bounded by a "
                                    f"literal but wider than the buffer"
                                    if numeric else
                                    f"Stack buf {buf}[{sz}] + unchecked write"),
                                   trigger_hint=f">{sz} bytes")
                        out.append(score_finding(f, body, cl, params))
    return out

# Smart-pointer parameter shapes: std::shared_ptr<T> name / const& —
# null-deref risk identical to bare pointers but invisible to the raw
# pointer param regex (retro eval 2026-09-30: GT4's observer fixes).
# sptr/wptr added 2026-10-15: GT4's real sites use OH's own refbase
# smart pointers (const sptr<...>& observer) — the std::-only shape was
# the second, previously unnamed reason GT4 stayed unreachable.
_SMART_PTR_PARAM = re.compile(
    r'(?:const\s+)?(?:(?:std::)?(?:shared|unique)_ptr|[sw]ptr)\s*<[^>;()]*>\s*(?:&\s*)?(\w+)')

# OH truthiness guard macros: bare *CHECK*(param, ...) returns when the
# first argument is falsy — a null guard the plain if-form matcher cannot
# see (retro eval 2026-09-30: SocketUpdateCocConnectionParams FP).
# Extended 2026-10-11 (dsoftbus FP audit, 229 explainable P6 leads):
#   - bare form now also matches prefixed families (AUTH_/TRANS_/_CHECK*)
#   - condition form (var ==/!= NULL) is only trusted for macros whose
#     name carries RETURN/RET polarity — CHECK_INVOKE(param != nullptr)
#     acts when NON-null and must NOT suppress (PR #95 semantics)
_TRUTHY_MACRO_GUARD = r'\b[A-Z0-9_]*CHECK[A-Z0-9_]*\s*\(\s*{var}\s*[,)]'
_CONDITION_RETURN_GUARD = r'\b[A-Z0-9_]*CHECK[A-Z0-9_]*(?:RETURN|RET)[A-Z0-9_]*\s*\(\s*!?\s*{var}\s*(?:==|!=)'
_RETURN_MACRO_GUARD = r'\bRETURN[A-Z0-9_]*\s*\(\s*!?\s*{var}\b'


def _fid(prefix, rel, line, var):
    """finding_id carries the triggering variable: one location can host
    several distinct observations (different params/fields) and triage
    state is keyed by id — the 2026-10-11 dsoftbus audit counted 501
    collided rows sharing a location id across different vars."""
    v = re.sub(r'[^A-Za-z0-9_]', '_', var or '')
    return f"{prefix}_{rel}_{line}" + (f"_{v}" if v else "")


# ---------------------------------------------------------------------------
# P6 protection analysis (Gap-A rework, mentor review 2026-10): a null
# check protects an access only when it (a) occurs BEFORE the access,
# (b) actually aborts the null path (return/goto — a log-only check does
# not), and (c) the pointer has not been reassigned in between. The old
# function-wide suppression treated "the function mentions a check" as
# "the access is protected"; the access/count/name-length gates deleted
# candidates before protection was even considered. Count is now a
# ranking factor only (score_finding), never a generation gate.
# ---------------------------------------------------------------------------

_ABORT_KW = re.compile(r'\b(?:return|goto|break|continue)\b')
# Not every effective denial is an abort. The IPC service convention is to
# latch an error code and let the caller's `if (ret != ERR_OK) return ret;`
# do the leaving — `filemanagement_app_file_service/…/module_ipc/service.cpp`
# writes `ret = BError(BError::Codes::SA_REFUSED_ACT);` inside the denied
# branch and was still reported as "logs but does not abort", which is the
# one shape where this pattern would have been a genuine finding.
_FAIL_LATCH = re.compile(
    r'\b\w*(?:ret|err|res|code|result|status)\w*\s*=\s*[^;]{0,120}?'
    r'(?:ERR|Error|error|REFUSED|Refused|DENI|Denied|DENIED|FAIL|Fail|'
    r'INVALID|Invalid|REJECT|Reject|PERMISSION_DENIED|NOT_ALLOWED)')
_COND_LINE_HEAD = re.compile(r'\b(?:if|for|while|else|case)\b')


def _p6_abort_kind(text: str):
    """Which terminator (if any) unconditionally leaves `text`'s guard block.

    `return` leaves the function; `continue` leaves the iteration. Both make
    everything after the guard in the *same* control region unreachable, so
    both confirm fall-through safety — the difference is only how far that
    region extends, and the caller's scope check already draws the line.

    `continue` was excluded on the grounds that it "jumps to a place that may
    reach the access anyway". That is true for an access placed *after the
    loop*, not for one further down the same iteration, and it cost a certain
    (confidence 100) null dereference on `bundle_data_mgr.cpp:8280`:

        for (auto &item : bundleInfos_) {
            const InnerBundleUserInfo *p = nullptr;
            if (!info.GetInnerBundleUserInfo(uid, p) || !p || p->cloneInfos.empty()) {
                continue;                       /* p is non-null below */
            }
            p->cloneInfos.find(...);            /* reported as deref-of-null */
        }

    `return` must still sit at the guard's own level (external review F03: a
    nested `if (flag) return;` is conditional). goto/break stay excluded.
    """
    best = None
    for m in re.finditer(r'\b(return|continue|break)\b', text):
        prefix = text[:m.start()]
        depth = prefix.count('{') - prefix.count('}')
        if depth not in (0, 1):
            continue  # nested sub-block: conditional context
        line_head = text[text.rfind('\n', 0, m.start()) + 1:m.start()]
        if _COND_LINE_HEAD.search(line_head):
            continue  # guarded on the same logical line
        if line_head.count('(') != line_head.count(')'):
            continue  # inside an unbalanced condition/ternary
        kind = m.group(1)
        if kind == 'return':
            return 'return'
        if kind == 'continue' and best is None:
            best = 'continue'
    return best


def _p6_abort_confirms(text: str) -> bool:
    """Backwards-compatible predicate: does the guard block abort?"""
    return _p6_abort_kind(text) is not None


def _p6_block_span(text: str, if_end: int):
    """Span of the statement/block guarded by an `if` whose ')' ends at
    if_end: braced block via brace matching, else the single statement
    through the next ';'. Returns (start, end) or None."""
    i = if_end
    while i < len(text) and text[i] in ' \t\r\n':
        i += 1
    if i >= len(text):
        return None
    if text[i] == '{':
        depth = 0
        for j in range(i, len(text)):
            if text[j] == '{':
                depth += 1
            elif text[j] == '}':
                depth -= 1
                if depth == 0:
                    return (i, j + 1)
        return None
    semi = text.find(';', i)
    return (i, semi + 1) if semi != -1 else None


def _p6_guards(cleaned: str, varesc: str):
    """Position/semantics-aware null checks of one pointer variable.

    Yields dicts {kind, start, end, block}:
      neg-abort : condition true-when-null AND guarded block aborts —
                  protects everything after `end`
      pos-block : condition true-when-non-null — protects only its block
    Log-only negative checks yield nothing (they protect no path).
    """
    guards = []
    # condition may itself contain calls: allow one level of balanced parens
    # (`p == nullptr || !dev.IsValid()`) — the old [^()]* could not match
    # such an if at all, silently dropping every compound guard.
    for m in re.finditer(
            r'if\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*[{;]?', cleaned):
        cond = m.group(1)
        # GT3: macro invocations — GATTSERVICE(x, y) == nullptr is a null
        # check on the macro's pointer-typed expansion result
        def _neg(c):
            return re.fullmatch(rf'\s*!\s*{varesc}\s*', c) or \
                re.fullmatch(rf'\s*{varesc}\s*==\s*(?:NULL|nullptr|0)\s*', c) or \
                re.fullmatch(rf'\s*{varesc}\s*\([^()]*\)\s*==\s*(?:NULL|nullptr|0)\s*', c)
        is_neg = _neg(cond)
        if not is_neg:
            parts = re.split(r'\|\|', cond)
            if len(parts) > 1 and any(_neg(p) for p in parts):
                is_neg = True
        is_pos = re.fullmatch(rf'\s*{varesc}\s*', cond) or \
            re.fullmatch(rf'\s*{varesc}\s*!=\s*(?:NULL|nullptr)\s*', cond) or \
            re.fullmatch(rf'\s*{varesc}\s*\([^()]*\)\s*!=\s*(?:NULL|nullptr)\s*', cond)
        if not (is_neg or is_pos):
            continue
        block = _p6_block_span(cleaned, m.end() - 1) or (m.end(), m.end())
        if is_neg:
            if _p6_abort_confirms(cleaned[block[0]:block[1]]):
                guards.append({"kind": "neg-abort", "start": m.start(),
                               "end": block[1], "block": block})
        else:
            guards.append({"kind": "pos-block", "start": m.start(),
                           "end": block[1], "block": block})
    # Truthy/return macro guards are neg-abort by definition (their name
    # carries RETURN polarity — PR #95 / 2026-10-11 dsoftbus audit).
    for rx in (_TRUTHY_MACRO_GUARD, _CONDITION_RETURN_GUARD, _RETURN_MACRO_GUARD):
        for m in re.finditer(rx.format(var=varesc), cleaned):
            guards.append({"kind": "neg-abort", "start": m.start(),
                           "end": m.end(), "block": (m.start(), m.end())})
    return guards


def _p6_block_spans(cleaned: str):
    """Innermost brace span for every position (positions between spans
    get None). Assignments inside a conditional block must not project
    their state past the block end: 'if (x) p = foo(); else p = NULL;'
    leaves p MaybeNull after the merge, not Null (straight-line
    latest-wins fabricated ~1.2k certain-deref FPs on dsoftbus)."""
    stack, spans = [], {}
    for i, c in enumerate(cleaned):
        if c == '{':
            stack.append(i)
        elif c == '}' and stack:
            s = stack.pop()
            spans[(s, i)] = None  # span markers kept by interval below
    # build position -> innermost span via sorted intervals
    intervals = sorted(spans.keys())
    import bisect
    starts = [s for s, _ in intervals]

    def enclosing(pos):
        # innermost interval containing pos
        idx = bisect.bisect_right(starts, pos) - 1
        while idx >= 0:
            s, e = intervals[idx]
            if s <= pos <= e:
                return (s, e)
            idx -= 1
        return None
    return enclosing


# Function summaries (mentor step 6 item 4): VERIFIED nullable-return
# patterns. Each entry must cite the implementation or contract that
# verifies it. These affect the MaybeNull reason tag (known-nullable vs
# source-unknown) and ranking (+10 known > +5 unknown), never candidate
# generation. Patterns are name-prefix/suffix conventions from the
# OpenHarmony codebase, not guesses.
_P6_KNOWN_NULLABLE = [
    # Allocators: standard contract — allocation can fail → NULL
    # (SoftBusMalloc/Calloc verified in common/include/softbus_utils.h;
    #  malloc/calloc/new are ISO C/C++ contracts)
    re.compile(r'\b(?:\w*Malloc|\w*Calloc|\w*Alloc|malloc|calloc|new)\b'),
    # Getters returning pointers: OH convention — Get* can return NULL
    # when the target is not found/available
    # (GetRemoteProxy verified: callers all guard with CHECK_AND_RETURN;
    #  LnnGet*Info verified in bus_center/lnn; GetSession* in transmission)
    re.compile(r'\b(?:Get\w+Proxy|LnnGet\w+|Get\w*Session\w*|Find\w+)\b'),
]


def _p6_known_nullable_source(rhs: str) -> bool:
    """Does this assignment RHS call a verified nullable-returning API?"""
    for pattern in _P6_KNOWN_NULLABLE:
        if pattern.search(rhs):
            return True
    return False


def _p6_nonnull_else_spans(cl, varesc):
    """Branches where `vares` is provably non-null: the `else` arm of a bare
    `if (!p)` or `if (p == NULL)`.

    Only the *whole* condition counts. `if (!p && x)` does not qualify — its
    else arm is `p || !x`, where p may still be NULL — so the test requires
    the parenthesised condition to be exactly the null test.

    Motivating shape (curl `cookie.c:406`):

        if(!pv) {
            cookies->cookies[i] = co->next;
        }
        else {
            pv->next = co->next;      /* reported as a null deref, 95% */
        }
    """
    spans = sorted(_p8_block_spans(cl))
    exact = re.compile(
        rf'\bif\s*\(\s*(?:!\s*{varesc}|{varesc}\s*==\s*(?:NULL|nullptr|0))\s*\)\s*$')
    out = []
    for s, e in spans:
        if not exact.search(cl[max(0, s - 120):s]):
            continue
        for s2, e2 in spans:
            if s2 <= e:
                continue
            if re.fullmatch(r'\s*else\s*', cl[e + 1:s2]):
                out.append((s2, e2))
                break
    return out


_P6_HDR_DECL = re.compile(
    r'\b(\w+)\s*\(([^;{}()]*(?:\([^;{}()]*\)[^;{}()]*)*)\)\s*(?:const\s*)?'
    r'(?:noexcept\s*)?(?:override\s*)?(?:=\s*0\s*)?;')
# Not every contract in a header is a `;`-terminated declaration. A C++
# constructor has no return type and is often DEFINED inline, in either of
# two shapes that _P6_HDR_DECL cannot see:
#
#     explicit CameraNapiParamParser(napi_env env, napi_callback_info info,
#                                    T*& nativeObjPointer)
#         : CameraNapiParamParser(env, info, 0, nativeObjPointer, nullptr) {}
#
#     explicit CameraNapiParamParser(...) { if (napiError != napi_ok) ... }
#
# The first ends in `: base(...)`, the second in `{`. Both are followed by
# an argument member-init or a body, so neither terminates with `;`.
# `camera_manager_napi.cpp` opens every NAPI entry with
# `CameraManagerNapi* cameraManagerNapi = nullptr;` then
# `CameraNapiParamParser(env, info, cameraManagerNapi, cameraInfoObj)` —
# the `T*&` fills it, but the contract was invisible and 145 sites in
# multimedia_camera_framework alone came out as certain null dereferences.
_P6_HDR_INLINE = re.compile(
    r'\b(\w+)\s*\(([^;{}()]*(?:\([^;{}()]*\)[^;{}()]*)*)\)\s*(?:const\s*)?'
    r'(?:noexcept\s*)?(?::|\{)')


def _p6_is_decl_chunk(chunk: str) -> bool:
    if any(ch in chunk for ch in '()=,'):
        return False
    if chunk.strip().startswith('&'):
        return False
    parts = chunk.split()
    return bool(parts) and bool(re.fullmatch(r'[*&]*\w+', parts[-1]))


def _p6_header_sig_map(root) -> dict:
    """Parameter lists of functions DECLARED in the tree's headers.

    `virtual int32_t AllocMem(const AllocInfo &info, BufferHandle *&handle)`
    is the contract that makes `BufferHandle *buffer = nullptr;
    AllocMem(info, buffer);` correct — but the declaration lives in a header
    while `sig_map` only ever held the functions DEFINED in the same .c file.
    Every HDI stub in drivers_peripheral therefore read as "assigned NULL,
    deref'd unchecked" (display x2, camera, distributed_camera, codec).

    Only declaration-shaped chunks are admitted (a type word, the operator,
    then the name), so an inline call inside a header cannot register a
    fake out-param contract by passing `&x` as an argument.
    """
    out = {}
    for hdr in _walk_files(root, ('.h', '.hpp')):
        try:
            text = hdr.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        # Cheap pre-filter: a header with no reference operator cannot state
        # an out-param contract, and the regexes below are expensive enough
        # that running them over Linux' 16k headers cost 187 s per kernel
        # repository.
        if '&' not in text and '**' not in text:
            continue
        for rx in (_P6_HDR_DECL, _P6_HDR_INLINE):
            for m in rx.finditer(text):
                name = m.group(1)
                if name in _C_KEYWORDS:
                    continue
                chunks = [c.strip() for c in _split_call_args('(' + m.group(2) + ')', 0)]
                if not any(re.search(r'&|\*\*', c) for c in chunks):
                    continue
                if not all(_p6_is_decl_chunk(c) for c in chunks):
                    continue
                # Overloads are kept, not first-wins. `Find(name, data)` and
                # `Find(transport, name, data)` differ in ARITY, so a single
                # stored list puts the out-param at position 1 for one caller
                # and position 2 for the other; keeping only the first made
                # `startedProfiles_.Find(profileName, profile)` read as a
                # call that cannot fill `profile`
                # (communication_bluetooth/profile_service_manager.cpp:609).
                alts = out.setdefault(name, [])
                if chunks not in alts:
                    alts.append(chunks)
    return out


def _p6_outparam_chunk(chunk: str) -> bool:
    """Can the callee write the CALLER's pointer through this parameter?

    `const` used to disqualify a chunk outright, which is wrong: `const T *&p`
    is a reference to a pointer-to-const — the pointee is read-only, the
    POINTER is an out-parameter and the callee reassigns it freely.
    `BundleDataMgr::GetInnerBundleInfoForClone(..., const InnerBundleInfo *&info, ...)`
    is exactly that, and its `info = &innerBundleInfo` was invisible, so
    `bundle_data_mgr.cpp:7847` dereferenced "a pointer assigned NULL".

    What actually makes a reference an input is `const`-ness of the REFEREE:
    `const T&` / `T const&` (object) and `const T *const&` (const pointer).
    """
    c = chunk.strip()
    amp = c.find('&')
    if amp < 0:
        # by-value `T **p` is still an out-param: the callee writes *p
        return '**' in c.replace(' ', '')
    head = c[:amp]
    if '*' in head:
        # reference to a pointer — writable unless it is a const pointer
        return not re.search(r'\*\s*const\s*$', head)
    # reference to an object — an out-param only when it is not const
    return 'const' not in c


def _p6_sig_alternatives(sig_map: dict, callee: str, argc: int = -1):
    """Candidate parameter lists for `callee`, best arity match first.

    A name may map to a single chunk list (a plain function) or to a list of
    chunk lists (overloads / several declarations of the same helper). When
    the call's arity picks exactly one candidate, that narrows the guess;
    otherwise every candidate participates and an out-param in ANY of them
    counts, because the caller-facing hazard is the same either way.
    """
    v = sig_map.get(callee)
    if not v:
        return []
    alts = v if isinstance(v[0], list) else [v]
    if argc >= 0:
        exact = [c for c in alts if len(c) == argc]
        if exact:
            return exact
    return alts


def _p6_ref_out_params(cl: str, sig_map: dict, hdr_sig: dict = None):
    """(pos, var) where a same-file callee fills `var` through an out-param.

    The existing out-param rule keys off a literal `&` at the call site
    (`Func(..., &var, ...)`). C++ has a second spelling — the callee declares
    the parameter as a reference or a pointer-to-pointer and the caller just
    passes the name:

        NAPI_MessageSequence *data = nullptr;
        CheckArgs(env, argv, data, reply, option);   /* T* &data */
        return Send(..., data->GetMessageParcel(), ...);

    Without the callee's signature that reads as "assigned NULL, deref'd
    unchecked", which is how all five P6 leads on OpenHarmony `communication_ipc`
    and `drivers_hdf_core` came out. A `const T&` parameter is an input and
    stays out of this rule.
    """
    out = []
    if not sig_map and not hdr_sig:
        return out
    # Two call spellings reach the same contract. The plain one is
    # `Callee(a, b, var)`. The C++ one declares-and-constructs in a single
    # statement — `CameraNapiParamParser jsParamParser(env, info, var, obj)`
    # — where the name before `(` is the VARIABLE, not the callee, so the
    # signature lookup has to skip over it to the type.
    for cm in re.finditer(r'\b([A-Za-z_]\w*)\s*\(|\b([A-Za-z_]\w*)\s+\w+\s*\(', cl):
        callee = cm.group(1) or cm.group(2)
        args = _split_call_args(cl, cm.end() - 1)
        # A definition in THIS file is the contract the linker resolves for
        # a static helper, so it wins outright — the header's same-named
        # overload must not re-open a by-value parameter as an out-param
        # (that is the `_p6_is_decl_chunk` / audio_usb_mixer.c guarantee).
        # Only when the file does not define the callee do the header's
        # declarations (all of them, arity-matched) decide.
        #
        # "Defines the callee" has to mean "defines THIS overload of it".
        # `MidiServiceController::OpenInputPort(clientId, buffer, deviceId,
        # portIndex)` lives in midi_service_controller.cpp, while the call
        # `deviceManager_->OpenInputPort(inputConnection, deviceId,
        # portIndex)` in the same file resolves to
        # `MidiDeviceManager::OpenInputPort(shared_ptr<…> &inputConnection,
        # …)` declared in midi_device_mananger.h. Taking any same-named
        # local definition as the contract read the out-pointer as
        # by-value, so `inputConnection` kept its `= nullptr` state and
        # `inputConnection->AddClientConnection` came out as a certain null
        # dereference (midi_service_controller.cpp:600/691).
        src_sig = sig_map.get(callee)
        exact = [c for c in (src_sig or []) if len(c) == len(args)]
        for chunks in (exact
                       if exact else _p6_sig_alternatives(hdr_sig or {}, callee,
                                                         len(args))):
            for i, arg in enumerate(args):
                if i >= len(chunks):
                    break
                chunk = chunks[i]
                if not _p6_outparam_chunk(chunk):
                    continue
                a = arg.strip()
                if re.fullmatch(r'\w+', a):
                    out.append((cm.start(), a))
    return out


_P6_DECL_HEAD = re.compile(
    r'^\s*(?:(?:const|volatile|static|extern|register|thread_local|unsigned|'
    r'signed|struct|union|enum|class|typename|inline|constexpr)\s+)*'
    r'[\w:]+(?:<[^<>]*>)?\s*\*+\s*(.+)$')
_P6_DECL_SKIP = ('static', 'extern', 'thread_local')
# a statement keyword is never a type name. `void` is deliberately absent:
# `void *ctx;` is a real uninitialised declaration (it can never be
# dereferenced with ->, so it costs nothing to keep).
_P6_DECL_FIRST_SKIP = frozenset({
    'return', 'else', 'do', 'while', 'for', 'if', 'case', 'goto', 'sizeof',
    'break', 'continue', 'default', 'switch', 'typedef', 'using', 'delete',
    'new', 'throw', 'catch', 'try', 'co_return', 'co_await', 'co_yield',
})


_P6_SMART_PTR_HEADS = frozenset({
    'sptr', 'wptr', 'sp', 'wp', 'OHOS::sptr', 'OHOS::wptr',
    'shared_ptr', 'unique_ptr', 'std::shared_ptr', 'std::unique_ptr',
    'AutoPtr', 'RefPtr', 'ref_ptr', 'WeakPtr', 'SkRefCntPtr',
})
# C++ spells a null pointer without a star when the type is a smart pointer:
# `sptr<SurfaceBuffer> buffer = nullptr;`. _P6_DECL_HEAD requires the `*`, so
# these declarations were invisible to the state machine and the following
# `surface->AcquireBuffer(buffer, ...)` read as a certain null dereference.
_P6_SMART_NULL_DECL = re.compile(
    r'^\s*(?:(?:const|static|constexpr|mutable)\s+)*'
    r'([\w:]+)\s*(?:<[^<>;]*>)?\s+(\w+)\s*=\s*(?:NULL|nullptr|0)\s*;\s*$', re.M)


def _p6_param_names(params: str) -> set:
    """Bare names from a parameter list: `ani_env *env, int n` -> {env, n}."""
    names = set()
    for chunk in (params or '').split(','):
        chunk = chunk.split('=')[0].strip().rstrip(';').strip()
        m = re.search(r'([A-Za-z_]\w*)\s*$', chunk)
        if m and m.group(1) not in _C_KEYWORDS:
            names.add(m.group(1))
    return names


def _p6_decl_locals(cl: str, skip_names=frozenset()):
    """(bare declarations, declarations initialised to null).

    Both sets come from the same parse — the difference is only whether an
    initialiser is present:

        struct AudioKcontrol *kcontrol;            -> uninit
        sptr<SurfaceBuffer> buffer = nullptr;      -> null_init

    They answer different questions. The first is "nothing can ever have
    given this a value". The second is "it held null until something
    wrote it", which is where a callee's out-parameter contract decides —
    and that contract is often in ANOTHER repository's header
    (`surface->AcquireBuffer(buffer, fence, ...)` lives in
    graphic_graphic_2d while the caller is in camera_framework), so the
    scan cannot see it and must not call the dereference certain.

    `skip_names` carries the function's parameters. This set is name-based,
    not scope-aware, so a nested declaration that SHADOWS a parameter
    poisons the parameter for the whole body: `ani_emitter.cpp:83` takes
    `ani_env *env` and its shared_ptr deleter declares a fresh
    `ani_env *env;`, which made the very first `env->GetVM(&vm)` — using
    the PARAMETER — read as an indeterminate local. A parameter already
    holds a caller-supplied value, so a shadowing re-declaration says
    nothing about it.
    """
    uninit, null_init = set(), set()
    type_spans = _p6_type_def_spans(cl)
    for m in _P6_SMART_NULL_DECL.finditer(cl):
        typ = m.group(1).rsplit('::', 1)[-1]
        if typ in _P6_SMART_PTR_HEADS or m.group(1) in _P6_SMART_PTR_HEADS:
            if m.group(2) not in _C_KEYWORDS and m.group(2) not in skip_names:
                null_init.add(m.group(2))
    offset = 0
    for line in cl.splitlines(keepends=True):
        line_start = offset
        offset += len(line)
        if any(s <= line_start <= e for s, e in type_spans):
            continue                       # a member of a local struct/union
        head = line.strip()
        if not head or head.startswith('#') or '(*' in head:
            continue
        # a brace on the line means an initialiser list or a block opener,
        # never a bare declaration: `const Uint8Buff *inParams[] = { key,
        # message, outHmac };` would otherwise split on the initialiser
        # commas and harvest `message` as an uninitialised local — which is
        # how all fifteen `security_deviceauth` hmac/kdf helpers lit up.
        if '{' in line or '}' in line:
            continue
        # a declaration that does not close on this line continues below,
        # where the initialiser may be: openssl writes
        # `THREAD_EVENT_HANDLER **hands \n = init_get_thread_local(...)`,
        # so the `=` never appeared on the declaration line
        if not head.endswith(';'):
            continue
        if any(re.match(rf'{k}\b', head) for k in _P6_DECL_SKIP):
            continue
        m = _P6_DECL_HEAD.match(line)
        if not m:
            continue
        # `return *rc;` / `else *p = NULL;` fit the "type *name" shape
        # exactly — the first token is what tells a declaration from a
        # statement, and a keyword is never a type name. Without this,
        # every `return *rc;` in a driver made the OUTPUT PARAMETER rc look
        # like an uninitialised local (`gas_bme688_driver.c:843`).
        first = re.match(r'\s*(\w+)', line)
        if first and first.group(1) in _P6_DECL_FIRST_SKIP:
            continue
        for decl in re.split(r',(?![^()\[\]]*[)\]])', m.group(1)):
            decl = decl.strip().rstrip(';').strip()
            if '[' in decl or '(' in decl or '*' in decl:
                continue
            if '=' in decl:
                # only an explicit null counts; `p = GetX()` already reaches
                # the state machine as an assignment
                lhs, rhs = decl.split('=', 1)
                if re.fullmatch(r'\s*(?:NULL|nullptr|0)\s*', rhs):
                    nm = re.fullmatch(r'\s*(\w+)\s*', lhs)
                    if (nm and nm.group(1) not in _C_KEYWORDS
                            and nm.group(1) not in skip_names):
                        null_init.add(nm.group(1))
                continue
            dm = re.fullmatch(r'(\w+)', decl)
            if (dm and dm.group(1) not in _C_KEYWORDS
                    and dm.group(1) not in skip_names):
                uninit.add(dm.group(1))
    return uninit, null_init


def _p6_uninit_locals(cl: str, skip_names=frozenset()) -> set:
    """Locals declared as a bare pointer with no initialiser.

    `struct AudioKcontrol *kcontrol;` names an INDETERMINATE pointer: unlike
    a member (which a constructor may have filled) or a parameter (whose
    contract the caller knows), nothing outside this function can give it a
    value. Dereferencing it before the first assignment is undefined, and
    that is a different claim from "no contract" — so it must not ride the
    MaybeNull/param-no-contract default that members and globals use.

    Only the no-initialiser form is collected; `T *p = ...;` and
    `T *p = NULL;` already reach the state machine through their assignment.
    A `static` local is zero-initialised by C, so it is excluded: it is a
    null pointer, not an indeterminate one.
    """
    return _p6_decl_locals(cl, skip_names)[0]


_P6_NONWRITE_CALLEES = frozenset({
    'free', 'SoftBusFree', 'av_free', 'strlen', 'strnlen', 'strcmp', 'strncmp',
    'memcmp', 'strcpy', 'strncpy', 'memcpy', 'memset', 'printf', 'fprintf',
    'sprintf', 'snprintf', 'vprintf', 'assert', 'printk', 'close', 'fclose',
    'dlclose', 'delete', 'sizeof',
})


def _p6_bare_arg_positions(cl: str, known: set, names: set) -> dict:
    """Where each of `names` is handed bare to a callee with no visible body.

        CodecOMXCore *core;
        mgr_->GetCoreOfComponent(core, name_);   /* T* &core, another TU */
        core->GetRolesOfComponent(name_, roles);

    Whether that writes `core` back depends entirely on the callee's
    parameter: `T*&`/`T**` fills it, `T*` cannot. Both spellings look
    identical at the call site and the signature lives in another
    translation unit, so "indeterminate" would be a guess — the honest
    state is unknown. A same-file callee is NOT listed here: its parameter
    spelling is visible, which is what keeps the genuine by-value case
    (`audio_usb_mixer.c`, `UsbBuildMixerUnitCtlInitKcontrol(T*)`) reportable.
    """
    if not names:
        return {}
    out = {}
    for cm in re.finditer(r'\b([A-Za-z_]\w*)\s*\(', cl):
        callee = cm.group(1)
        if callee in known or callee in _C_KEYWORDS \
                or callee in _P6_NONWRITE_CALLEES or callee.isupper():
            continue
        for a in _split_call_args(cl, cm.end() - 1):
            a = a.strip()
            if re.fullmatch(r'\w+', a) and a in names:
                out.setdefault(a, []).append(cm.start())
    return out


_P6_PP_DIRECTIVE = re.compile(
    r'(?m)^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b')


def _p6_pp_arms(cl: str):
    """Spans of each arm of the preprocessor conditionals in this body.

    `#ifdef A ... request = NULL; #else ... request->numIsoPackets ... #endif`
    is one arm or the other, never both — exactly like an if/else. The
    scanner does not preprocess, so without this the two arms are read as a
    straight line and the deallocation arm's `= NULL` lands on the live
    arm's dereference (`usb/ddk/host/src/linux_adapter.c:1469`).
    """
    arms, stack = [], []
    for m in _P6_PP_DIRECTIVE.finditer(cl):
        kw = m.group(1)
        if kw in ('if', 'ifdef', 'ifndef'):
            stack.append([m.start(), m.start()])
        elif kw in ('elif', 'else'):
            if stack:
                stack[-1][1] = m.start()
                arms.append((stack[-1][0], stack[-1][1]))
                stack[-1][0] = m.start()
        elif stack:
            stack[-1][1] = m.start()
            arms.append((stack[-1][0], stack[-1][1]))
            stack.pop()
    for start, _end in stack:            # unterminated: run to the end
        arms.append((start, len(cl)))
    return arms


_P6_CASE_LABEL = re.compile(r'(?m)^[ \t]*(?:case\b[^:;]*|default\s*)\s*:')
# an arm that ends in one of these cannot reach the next label
_P6_ARM_EXITS = re.compile(r'\b(?:break|return|continue|throw)\b[^;{}]*;\s*$')


def _p6_case_arms(cl: str):
    """Spans of `case`/`default` arms that cannot fall through.

    A `switch` arm is a branch in every way that matters here: the fact
    `execInfo_ = nullptr; break;` inside `case STEP_TRANS_END:` is dead the
    moment the arm exits, yet with the whole body as its scope it reached
    `default:` and every one of the seven `execInfo_->…` in
    `rdb/src/rdb_perfStat.cpp:110` came out as a certain null dereference
    under an `if (execInfo_ == nullptr) return;` guard.

    Arms that CAN fall through (`case A: a(); [[fallthrough]];`) are
    deliberately not returned — the fact really does reach the next arm, and
    narrowing there would trade a false positive for a false negative.
    """
    arms = []
    for m in re.finditer(r'\bswitch\s*\(', cl):
        # `_p6_block_span` starts AT the index it is given, so hand it the
        # switch's opening brace rather than the '(' of the condition
        brace = cl.find('{', m.end())
        blk = _p6_block_span(cl, brace) if brace >= 0 else None
        if not blk:
            continue
        lo, hi = blk
        labels, depth, i = [], 0, lo
        while i < hi:
            ch = cl[i]
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
            elif depth == 1:
                lm = _P6_CASE_LABEL.match(cl, i)
                if lm:
                    labels.append(lm.start())
                    i = lm.end()
                    continue
            i += 1
        for k, s in enumerate(labels):
            e = labels[k + 1] if k + 1 < len(labels) else hi
            if _P6_ARM_EXITS.search(cl[s:e].rstrip()):
                arms.append((s, e))
    return arms


_P6_BRANCH_CACHE = {}


def _p6_branch_spans(cl: str):
    """Every span that a fact must not escape: preprocessor arms + switch arms.

    `_p6_access_states` runs once per pointer variable of a function, so this
    is memoised on the body — the switch scan walks characters, and a
    ten-pointer function would otherwise pay for it ten times.
    """
    key = hash(cl)
    hit = _P6_BRANCH_CACHE.get(key)
    if hit is not None and hit[0] is cl:
        return hit[1]
    spans = _p6_pp_arms(cl) + _p6_case_arms(cl)
    if len(_P6_BRANCH_CACHE) >= 512:
        _P6_BRANCH_CACHE.clear()
    _P6_BRANCH_CACHE[key] = (cl, spans)
    return spans


_P6_TYPE_OPEN = re.compile(r'\b(?:struct|union|enum|class)\b[^;{}]*\{')


def _p6_type_def_spans(cl: str):
    """Brace spans of struct/union/enum definitions written inside the body.

    Their members are NOT locals:
        union { STACK_OF(...) *s; const ASN1_VALUE *a; } intname = { NULL };
        struct { void *drbg; int count; } data;
    reads as two bare pointer declarations to a line-wise parser, and both
    then get reported as indeterminate locals that are "dereferenced" — via
    `a->entries` / `drbg->provctx` on the real parameter of the same name
    (openssl x_name.c:235, drbg.c:321).
    """
    spans = []
    for m in _P6_TYPE_OPEN.finditer(cl):
        depth, i = 0, m.end() - 1
        while i < len(cl):
            if cl[i] == '{':
                depth += 1
            elif cl[i] == '}':
                depth -= 1
                if depth == 0:
                    spans.append((m.start(), i))
                    break
            i += 1
    return spans


_P6_DECL_PREFIX = re.compile(
    r'\s*(?:(?:const|volatile|static|extern|register|unsigned|signed|'
    r'struct|union|enum|class|typename|inline|constexpr)\s+)*'
    r'[\w:]+(?:\s*<[^<>]*>)?\s*\*+\s*')


def _p6_loop_body_end(cl: str, after_paren: int):
    """Index just past the body of a loop whose header closes at `after_paren`."""
    i = after_paren + 1
    while i < len(cl) and cl[i].isspace():
        i += 1
    if i >= len(cl):
        return None
    if cl[i] != '{':
        end = cl.find(';', i)
        return None if end < 0 else end + 1
    depth = 0
    for j in range(i, len(cl)):
        if cl[j] == '{':
            depth += 1
        elif cl[j] == '}':
            depth -= 1
            if depth == 0:
                return j + 1
    return None


def _p6_for_increment_spans(cl: str):
    """`(start, end, body_end)` for the third clause of every `for` header.

    The increment expression runs AFTER the loop body, so textual order
    does not describe when it executes. In `plugin_watcher.cpp:119`
    (developtools_profiler) the header reads

        for (ptr = buffer; ptr < buffer + readLength;
             ptr += sizeof(struct inotify_event) + event->len) {
            event = reinterpret_cast<const struct inotify_event*>(ptr);

    `event` is assigned as the first statement of the body, yet `event->len`
    sits textually before that assignment, so position-order semantics gave
    it the state of the `= nullptr` declaration and reported a certain null
    deref. The state the clause actually sees is the one at the END of an
    iteration — `body_end` — which is what a caller should evaluate it at.

    Skipping the clause outright would be sound but lose a real defect: a
    pointer that nothing ever assigns is still a null deref there.

    Returns [] for a range-based `for (x : xs)` (no top-level semicolons).
    """
    spans = []
    for m in re.finditer(r'\bfor\s*\(', cl):
        open_paren = m.end() - 1
        close = _p5_close_paren(cl, open_paren)
        if close < 0:
            continue
        parts, depth, start = [], 0, open_paren + 1
        for i in range(open_paren + 1, close):
            c = cl[i]
            if c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
            elif c == ';' and depth == 0:
                parts.append((start, i))
                start = i + 1
        parts.append((start, close))
        if len(parts) >= 3:
            body_end = _p6_loop_body_end(cl, close)
            spans.append((parts[2][0], parts[2][1],
                          body_end if body_end is not None else close))
    return spans


def _p6_ref_captured_lambda_spans(cl: str):
    """Spans of deferred lambdas that capture by reference.

    `EtsFormRouterProxyMgr::DeleteFormsCallbackInner` (ability_form_fwk
    `ets_form_host.cpp:3942`) does

        ani_env *env = nullptr;
        auto doCallback = [this, &env, ...]() -> bool {
            ... env->FindClass(...) ...
        };
        ...
        env = FormAniUtil::GetEnvFromVm(deleteFormsCallbackVM_);
        if (env == nullptr) { return false; }
        ...
        doCallback();

    The lambda body is a separate execution context: by the time it runs,
    `env` has been assigned and checked. Reading the body at its definition
    site sees the `= nullptr` and calls it a certain null deref.

    Only capture-by-reference shapes qualify. A by-value capture (`[=]`,
    `[env]`) copies the pointer AT DEFINITION TIME — if that copy is null,
    the deref inside really is a null deref, so those must keep firing.
    """
    spans = []
    deferred = set(_p8_deferred_lambda_spans(cl))
    for m in _P8_ANY_LAMBDA_HEAD.finditer(cl):
        blk = _p6_block_span(cl, m.end() - 1)
        if not blk or blk not in deferred:
            continue
        if re.match(r'\[[^\]]*&', m.group(0)):
            spans.append(blk)
    return spans


def _p6_deferred_lambda_skips(cl: str, assigns: list):
    """Lambda bodies whose state is decided outside the lambda.

    A reference-captured body reads whatever the variable holds when it is
    CALLED, so it only drops out when this variable is (re)assigned after
    the lambda is written — that later assignment is what the body sees.
    """
    skips = []
    for lo, hi in _p6_ref_captured_lambda_spans(cl):
        if any(a["pos"] > hi for a in assigns):
            skips.append((lo, hi))
    return skips


def _p6_access_states(cleaned: str, varesc: str, accesses: list, ref_outs=None,
                      undefined=frozenset(), unknown_arg=None):
    """Intra-function pointer-state timeline (mentor step 4, Gap A).

    Walks the cleaned body as ordered events (guards + assignments) and
    evaluates each access's state: Null / NonNull / MaybeNull(reason).
    Model scope is deliberately tiny: straight-line position semantics,
    the two guard forms from _p6_guards, direct assignments. Anything
    else (compound conditions, aliasing, loops) stays MaybeNull — an
    explicit unknown, never a guess of safety. Note NonNull means
    non-null only, not alive or valid (malloc results stay MaybeNull:
    allocation can return NULL).
    """
    guards = _p6_guards(cleaned, varesc)
    neg_aborts = [g for g in guards if g["kind"] == "neg-abort"]
    pos_blocks = [g for g in guards if g["kind"] == "pos-block"]
    # the else arm of a bare `if (!p)` is just as much a non-null block as
    # `if (p != NULL)` is, so it rides the same machinery below
    for s0, e0 in _p6_nonnull_else_spans(cleaned, varesc):
        pos_blocks.append({"kind": "pos-block", "block": (s0, e0),
                           "start": s0, "end": e0})
    enclosing = _p6_block_spans(cleaned)
    assigns = []
    for m in re.finditer(rf'\b{varesc}\s*=\s*([^;=][^;]*);', cleaned):
        # `*p = 0;` writes THROUGH p, it does not assign NULL to p — but the
        # bare identifier match above reads it as an assignment (2026-12-09:
        # 4 of dsoftbus' 14 T1 leads were this, all out-params the function
        # had already null-checked at entry). Distinguish it from the
        # declaration form `Type *p = NULL;` by what precedes the `*`:
        # a type name -> declaration (a real assignment), an operator or
        # start of statement -> write-through (not an assignment of p).
        head = cleaned[max(0, m.start() - 40):m.start()].rstrip()
        if head.endswith('*'):
            before_star = head[:-1].rstrip()
            # `else *p = NULL;` / `if (x) *p = 1;` write THROUGH p just like
            # `*p = 0;` does — the token before the star decides whether this
            # is a declaration (`Type *p = NULL`, a real assignment) or a
            # dereference-assignment. A trailing keyword is never a type name,
            # and openssl's `BIO_accept` assigns the out-parameter exactly
            # this way in an else arm (`bio_sock.c:273`).
            tail_word = re.search(r'(\w+)$', before_star)
            # a preprocessor line is never a type: openssl guards a
            # `*comp = NULL;` with `#endif` directly above it
            # (`ssl_ciph.c:531`), and `endif` reads as an identifier
            tail_line = before_star[before_star.rfind('\n') + 1:].lstrip()
            is_decl = (before_star and (before_star[-1].isalnum()
                                        or before_star[-1] in '_>]')
                       and not tail_line.startswith('#')
                       and not (tail_word
                                and tail_word.group(1) in _C_KEYWORDS))
            if not is_decl:
                continue
        elif head.endswith('->') or head.endswith('.'):
            continue
        rhs = m.group(1).strip()
        if re.fullmatch(r'(?:NULL|nullptr|0)\b.*', rhs):
            assigns.append({"pos": m.start(), "state": "Null",
                            "reason": "assigned-null"})
        elif re.match(r'&\s*\w', rhs):
            assigns.append({"pos": m.start(), "state": "NonNull",
                            "reason": "assigned-address"})
        else:
            reason = ("reassigned-source-unknown"
                      if neg_aborts else "assigned-source-unknown")
            # function summaries: known-nullable APIs rank above unknown
            if _p6_known_nullable_source(rhs):
                reason = ("reassigned-known-nullable"
                          if neg_aborts else "known-nullable-source")
            assigns.append({"pos": m.start(), "state": "MaybeNull",
                            "reason": reason})
    for a in assigns:
        a["scope"] = enclosing(a["pos"])
    # a preprocessor arm is a branch too: a fact born under `#ifdef A` does
    # not reach the `#else` arm, and vice versa. `enclosing` returns the
    # *innermost braced block*, and for a statement at function top level
    # that is the whole body — so every top-level assignment carried a
    # body-wide scope and this refinement never fired. Narrow it instead:
    # an arm that sits inside the current scope is a stricter one.
    #
    # `usb/ddk/host/src/linux_adapter.c:1469` is the case that exposed it —
    # `#ifdef USB_EVENT_NOTIFY ... request = NULL; #else ... request->bufLen
    # #endif` read as a straight line, so the deallocation arm's NULL landed
    # on the live arm's dereference.
    pp_arms = _p6_branch_spans(cleaned)
    for a in assigns:
        s0_a, e0_a = a["scope"] if a.get("scope") else (None, None)
        for s0, e0 in pp_arms:
            if not s0 <= a["pos"] <= e0:
                continue
            if s0_a is None or (s0 >= s0_a and e0 <= e0_a):
                a["scope"] = (s0, e0)
            break
    # unbraced conditional assignment (external review F03): `if (flag)
    # p = &x;` is a scoped fact — it must not project past the statement
    # (the skipped branch keeps the earlier state); give it a self-ending
    # synthetic scope so the branch-merge rule applies exactly as in the
    # braced form
    for a in assigns:
        if a.get("scope") is not None:
            continue
        line_head = cleaned[cleaned.rfind('\n', 0, a["pos"]) + 1:a["pos"]]
        if ('{' not in line_head and line_head.count('(') == line_head.count(')')
                and re.search(r'\b(?:if|else|for|while)\b[^;]*$', line_head)):
            a["scope"] = (a["pos"], a["pos"])
    # out-param fills: Func(..., &var, ...) supersedes an earlier NULL init —
    # the callee's contract decides, so the honest state is MaybeNull
    # (40/43 of the top-funnel state=Null leads were this pattern).
    #
    # The argument window must tolerate a cast before it: openssl writes
    # `prov->init_function((OSSL_CORE_HANDLE *)prov, core_dispatch,
    #                       &provider_dispatch, &tmp_provctx)` and the old
    # `[^();]*` class stopped at the cast's '(' — so provider_dispatch stayed
    # "assigned NULL" and every later `provider_dispatch->function_id` in the
    # dispatch loop was reported as a certain null dereference
    # (`provider_core.c:939`, confidence 100). Bounded and ';'-free so the
    # window cannot walk into the next statement.
    #
    # Braces must be tolerated too, not treated as an end: a braced-init
    # argument is common in the graphics stack —
    # `NativeWindowLockBuffer(nativeWindow, {}, &buffer)` — and excluding
    # `{}` truncated the window right before the `&buffer` that proves the
    # parameter is an out-param (`graphic_graphic_2d/…/canvas_utils.cpp:35`).
    # a parenthesised address is the same out-param: `(const bt_interface_t**)
    # &(bluetoothInterface)` passes the address of the variable through a cast
    # (`communication_bluetooth/pan_service_impl.cpp:56`)
    for m in re.finditer(rf'\w+\s*\([^;]{{0,400}}?&\s*(?:\(\s*)?{varesc}\b', cleaned):
        assigns.append({"pos": m.start(), "state": "MaybeNull",
                        "reason": "out-param-source", "scope": enclosing(m.start())})
    # same contract, C++ spelling: the callee's parameter is declared `T*&`
    # or `T**`, so the bare name at the call site is still an out-param
    if ref_outs:
        for pos, var in ref_outs:
            if re.fullmatch(varesc, var):
                assigns.append({"pos": pos, "state": "MaybeNull",
                                "reason": "out-param-reference",
                                "scope": enclosing(pos)})
    # smart-pointer rebinding: `std::unique_ptr<X> p = nullptr;
    # p.reset(X::Create());` is an ASSIGNMENT spelled as a member call, so
    # neither the `p = …` regex nor the `&p` window sees it and the earlier
    # `= nullptr` survives as a certain null dereference. Every
    # `ForegroundWindowWithInsightIntent` in ability_runtime writes its async
    # callback exactly this way (5 files × several entry points = the largest
    # remaining P6 cluster on the whole-tree sweep).
    # A no-argument reset() releases the pointer, i.e. writes null.
    #
    # `placement` is a very ordinary local name, and `sheetStyle.placement`
    # is a very ordinary member name. `sheetStyle.placement.reset()` resets
    # the MEMBER, not the local, so the local keeps whatever GetProperty
    # gave it — but the bare name matched and handed the local a "reset to
    # null" fact, making the next `placement->IsNumber()` a certain null
    # dereference (arkui_ace_engine js_popups.cpp:2914, twice).
    for m in re.finditer(rf'\b{varesc}\s*\.\s*reset\s*\(', cleaned):
        if cleaned[max(0, m.start() - 2):m.start()].endswith(('->', '.')):
            continue          # someone else's member, not this variable
        end = _p5_close_paren(cleaned, m.end() - 1)
        empty = end > 0 and not cleaned[m.end():end].strip()
        assigns.append({"pos": m.start(),
                        "state": "Null" if empty else "MaybeNull",
                        "reason": "smart-ptr-reset",
                        "scope": enclosing(m.start())})
    # `p.assign(...)` / `p.swap(...)` on a smart pointer or a container of
    # pointers rebinds `p` no less than `p =` does.
    for m in re.finditer(rf'\b{varesc}\s*\.\s*(?:assign|reset|swap)\s*\(', cleaned):
        if any(a["pos"] == m.start() for a in assigns):
            continue
        assigns.append({"pos": m.start(), "state": "MaybeNull",
                        "reason": "smart-ptr-reset",
                        "scope": enclosing(m.start())})
    # `std::tie(succ, p, len) = obj.ToUTF8String();` — the tuple assignment
    # writes `p` through the reference std::tie built for it. It is an
    # out-param fill spelled on the LEFT of the '=', so neither the `p = …`
    # assignment regex nor the `&p` argument window sees it, and the earlier
    # `= nullptr` init survived into a confident null deref
    # (`common_func.cpp:1412`, fdopen's `std::tie` sibling in curl/openssl).
    for m in re.finditer(r'\bstd::tie\s*\(([^()]*)\)\s*=', cleaned):
        if re.search(rf'\b{varesc}\b', m.group(1)):
            assigns.append({"pos": m.start(), "state": "MaybeNull",
                            "reason": "out-param-tie", "scope": enclosing(m.start())})
    # macro arguments: a function-like macro may assign to its arguments
    # (RETURN_IF_GET_NODE_VALID(networkId, buf, info) fills `info` and aborts
    # on failure), and we do not expand macros. 42 of dsoftbus' 65 T1 leads
    # were exactly that shape — the lnn_* ledger getters — so a `= NULL`
    # followed by a macro call carrying the variable no longer proves Null.
    #
    # Surgical form on purpose: this only demotes the preceding Null fact, it
    # does NOT inject a new event. Injecting one would also invalidate a
    # proven `p = &x` before the macro and re-report every later dereference
    # (+659 T3 findings on dsoftbus for -49 false highs — measured, rejected).
    for m in re.finditer(rf'\b[A-Z][A-Z0-9_]{{3,}}\s*\(([^;]*?)\)', cleaned):
        if not re.search(rf'\b{varesc}\b', m.group(1)):
            continue
        prior = [a for a in assigns
                 if a["pos"] < m.start() and a["state"] == "Null"]
        if prior:
            prior[-1]["state"] = "MaybeNull"
            prior[-1]["reason"] = "macro-arg"
    assigns.sort(key=lambda a: a["pos"])
    for g in neg_aborts:
        g["scope"] = enclosing(g["start"])
        # same narrowing rule as the assignments above: an aborting guard
        # inside a preprocessor arm only clears the pointer in that arm
        s0_g, e0_g = g["scope"] if g.get("scope") else (None, None)
        for s0, e0 in pp_arms:
            if not s0 <= g["start"] <= e0:
                continue
            if s0_g is None or (s0 >= s0_g and e0 <= e0_g):
                g["scope"] = (s0, e0)
            break
    # loop bodies: list-cursor variables are assigned inside traversal
    # macros (LIST_FOR_EACH* et al.) the model cannot see; a Null carried
    # into a loop-body access is 'loop-scope-unknown', never certain —
    # ~1.2k macro-cursor FPs on dsoftbus were labeled state=Null before
    loop_spans = []
    for m in re.finditer(r'(?:for|while)\s*\(', cleaned):
        blk = _p6_block_span(cleaned, m.end() - 1)
        if blk:
            loop_spans.append(blk)
    # traversal-macro cursors: LIST_FOR_EACH(item, ...)- and camelCase
    # ForEach(capability, ...)-style invocations carry their for-loop inside
    # a macro defined elsewhere — no literal for/while appears at the call
    # site, so match the invocation shape (adjudication lead #15:
    # cJSON_ArrayForEach)
    #
    # The cursor is not always the FIRST argument: OpenHarmony's vector
    # macros put the container first and the cursor last —
    # `FOR_EACH_HC_VECTOR(g_sessionInfoList, index, ptr) { ptr->session->…
    # }` (`security_device_auth/…/dev_session_mgr.c:131`). Requiring the
    # name right after `(` missed that spelling entirely, so the loop cursor
    # read as an uninitialised local dereferenced on the first iteration.
    traversal_macro = re.search(
        rf'\b\w*(?:LIST|FOR_EACH|FOREACH|ITER|TRAVERSE)\w*\s*\([^;]{{0,200}}?\b{varesc}\b',
        cleaned, re.I)

    def in_loop(pos):
        if any(s <= pos <= e for s, e in loop_spans):
            return True
        return bool(traversal_macro) and traversal_macro.start() < pos
    # short-circuit: in `A || !p || p->x` the deref is only evaluated when the
    # `!p` operand failed, i.e. when p is non-null — so everything to the
    # right of a null test in the same `||` chain of one condition is safe.
    # `bundle_data_mgr.cpp:8290` guards exactly this way and was reported at
    # confidence 100 with four dereferences.
    short_circuit = []
    for m in re.finditer(
            r'\b(?:if|while)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)', cleaned):
        cond, base, off, tested = m.group(1), m.start(1), 0, False
        for part in cond.split('||'):
            if tested:
                short_circuit.append((base + off, base + off + len(part)))
            if (re.fullmatch(rf'\s*!\s*{varesc}\s*', part)
                    or re.fullmatch(rf'\s*{varesc}\s*==\s*(?:NULL|nullptr|0)\s*', part)):
                tested = True
            off += len(part) + 2      # '||'
        # `&&` is the mirror image and just as binding a proof: in
        # `head && !head->UnmarshalTrailers(parcel)` the right operand only
        # runs when `head` is non-null, so the dereference is guarded. Only
        # conditions without `||` are handled here, because mixing the two
        # operators in one split would shift the byte offsets.
        # (`graphic_graphic_2d/…/rs_render_shader_base.cpp:202`)
        if '||' in cond:
            continue
        off, tested = 0, False
        for part in cond.split('&&'):
            if tested:
                short_circuit.append((base + off, base + off + len(part)))
            if (re.fullmatch(rf'\s*{varesc}\s*', part)
                    or re.fullmatch(rf'\s*{varesc}\s*!=\s*(?:NULL|nullptr|0)\s*', part)):
                tested = True
            off += len(part) + 2      # '&&'
    # Not every `&&` guard sits in an if-condition: the shader unmarshaller
    # writes it as a plain initialiser —
    #     bool trailerFailed = head && !head->UnmarshalTrailers(parcel);
    # — where `head &&` alone proves the right-hand dereference safe. Scope
    # the proof to the rest of that statement (`;`), never beyond it.
    for m in re.finditer(rf'\b{varesc}\s*&&', cleaned):
        end = cleaned.find(';', m.start())
        short_circuit.append((m.start(), len(cleaned) if end < 0 else end))
    # The mirror image of that `&&` initialiser: a `||` chain living in a
    # plain statement rather than an if-condition —
    #     bool isNewSizeProfile = maxSizeProfile == nullptr ||
    #         detailInfo.width > maxSizeProfile->width;
    # — proves the same thing about its right-hand side. `hcamera_preconfig.cpp:81`
    # reads the size of the profile it is about to replace, exactly like this,
    # and came out as a certain null dereference because the `||` split above
    # only ever looked inside `if (…)` / `while (…)`.
    # The window stops at the first `)` so that a chain closed early and then
    # combined with `&&` (`(p == NULL || q) && p->x`, where p CAN be null at
    # the deref) is not swept in.
    for m in re.finditer(
            rf'(?:!\s*{varesc}\b|{varesc}\s*==\s*(?:NULL|nullptr|0))\s*\|\|', cleaned):
        end = cleaned.find(';', m.start())
        rp = cleaned.find(')', m.start())
        if rp >= 0 and (end < 0 or rp < end):
            end = rp
        short_circuit.append((m.start(), len(cleaned) if end < 0 else end))
    out = []
    # positions whose state the definition-site ordering cannot describe:
    # a `for` increment runs after the body (evaluate it at the body's end),
    # a captured lambda body runs whenever its owner calls it (skip it)
    inc_remap = _p6_for_increment_spans(cleaned)
    deferred = _p6_deferred_lambda_skips(cleaned, assigns)
    for acc in accesses:
        p = acc.start()
        for lo, hi, body_end in inc_remap:
            if lo <= p <= hi:
                p = body_end
                break
        if any(lo <= p <= hi for lo, hi in deferred):
            continue
        in_pos_block = any(g["block"][0] <= p <= g["block"][1]
                           for g in pos_blocks)
        if any(lo <= p <= hi for lo, hi in short_circuit):
            out.append((acc, "NonNull", "short-circuit-guard"))
            continue
        state, reason = None, None
        # latest fact before the access wins (chronological walk); facts
        # born inside a conditional block do NOT project past that block —
        # after the merge the variable is at best MaybeNull (branch-merge
        # rule; straight-line projection fabricated certain-deref FPs)
        def _applies(f):
            s = f.get("scope")
            return s is None or p <= s[1] or s[0] <= p <= s[1]
        facts = [{"pos": g["end"], "state": "NonNull",
                  "reason": "guard-fallthrough", "scope": g["scope"]}
                 for g in neg_aborts
                 if g["end"] <= p and _applies(g)] + \
                [a for a in assigns if a["pos"] < p and _applies(a)]
        merged = None
        if in_pos_block:
            state, reason = "NonNull", "positive-block"
            # an assignment between the positive check and the access
            # still applies (external review F02: if (p) { p = nullptr;
            # p->a; } is Null, not NonNull)
            g0 = max((g["block"][0] for g in pos_blocks
                      if g["block"][0] <= p <= g["block"][1]), default=None)
            if g0 is not None:
                # ...but only an assignment whose block still encloses the
                # access. A Null written inside a NESTED branch that has
                # already closed does not reach here: openssl's
                # `if (sess) { if (slen != 0) { SSL_SESSION_free(sess);
                # sess = NULL; goto end; } memcpy(sess->session_id, ...); }`
                # kept reporting sess as a certain null deref at 100%.
                inner = [a for a in assigns if g0 <= a["pos"] < p and _applies(a)]
                if inner:
                    a = max(inner, key=lambda x: x["pos"])
                    if a["state"] != "NonNull":
                        state, reason = a["state"], a["reason"]
        elif facts:
            last = max(facts, key=lambda f: f["pos"])
            s = last.get("scope")
            if s is not None and p > s[1]:
                state, reason = "MaybeNull", "merged-branches"
                merged = True
            else:
                state, reason = last["state"], last["reason"]
            # a scoped assignment whose block already closed joins the
            # merge: carried Null + conditional reassign = MaybeNull
            # (only the branch that skipped the block still carries Null)
            excluded = [a for a in assigns
                        if a["pos"] < p and a.get("scope")
                        and p > a["scope"][1] and a["pos"] > last["pos"]]
            if excluded and not merged and state != "MaybeNull":
                differing = [a for a in excluded if a["state"] != state]
                if differing:
                    state, reason = "MaybeNull", "merged-branches"
                    merged = True
            # a guard BEFORE a later assignment does not survive it
            if last["reason"] == "guard-fallthrough" and not merged:
                later_assign = [a for a in assigns
                                if a["pos"] < p and a["reason"] != "assigned-address"
                                and any(g["end"] <= a["pos"] for g in neg_aborts
                                        if g["end"] <= a["pos"] < p)]
                if later_assign:
                    a = max(later_assign, key=lambda x: x["pos"])
                    if a["state"] != "NonNull":
                        state, reason = a["state"], \
                            "reassigned-after-check" if neg_aborts else a["reason"]
        else:
            # No applicable fact. Three different situations land here and
            # they must not share one verdict:
            #  * an assignment exists but sits in a branch that has already
            #    closed (`if (o == NULL) { o = New(); } else { o = *p; }`
            #    then use o) — that is the merge rule, NOT an undefined read;
            #    openssl asn_pack.c/x_name.c/bss_mem.c and curl's six
            #    auth-output helpers are all this shape
            #  * a bare local declaration, never assigned anywhere — truly
            #    indeterminate
            #  * a member/global/parameter with no contract — merely unknown
            prior = [a for a in assigns if a["pos"] < p]
            if prior:
                state, reason = "MaybeNull", "merged-branches"
            elif any(re.fullmatch(varesc, u) for u in undefined):
                state, reason = "Undefined", "local-declared-without-initialiser"
            else:
                state, reason = "MaybeNull", "param-no-contract"
        if state in ("Null", "Undefined") and in_loop(p):
            state, reason = "MaybeNull", "loop-scope-unknown"
        # ...unless it was already handed bare to a callee whose parameter
        # spelling this tree cannot see: then the callee may have filled it
        # through `T*&` and nothing about the access is indeterminate any
        # more, only unknown. This MUST run for the `= nullptr` shape too —
        # `sptr<SurfaceBuffer> buffer = nullptr; surface->AcquireBuffer(
        # buffer, fence, ...)` reaches the state machine as a plain Null
        # assignment, so keeping the check inside the undefined branch left
        # every cross-repository out-param reading as a certain dereference
        # (145 sites in multimedia_camera_framework, 3 of them surviving
        # every other refinement).
        if state in ("Null", "Undefined"):
            for u, poss in (unknown_arg or {}).items():
                if re.fullmatch(varesc, u) and any(q < p for q in poss):
                    state = "MaybeNull"
                    reason = "arg-to-callee-without-visible-signature"
                    break
        if state == "MaybeNull":
            late = [g for g in guards if g["start"] > p]
            non_abort_checks = len(guards) - len(neg_aborts)
            if late:
                reason = "check-after-access"
            elif non_abort_checks:
                reason = "log-only-check"
        out.append((acc, state, reason))
    return out


def _p6_pointer_vars(params: str, cl: str) -> set:
    """Candidate pointer variables of one function: parameters, GT1 local
    declarations, and GT2 member pointers.

    Members behave exactly like no-contract parameters from the single
    function's perspective — it cannot see the constructor. The state
    timeline, guards, and branch-merge rules apply unchanged (mentor step
    6 second item; retro GT2: bluetooth_socket pimpl)."""
    out = set(re.findall(r'(?:const\s+)?\w+\s*\*+\s*(\w+)', params))
    out |= set(_SMART_PTR_PARAM.findall(params))
    local_smart = re.compile(
        r'(?:const\s+)?(?:(?:std::)?(?:shared|unique)_ptr|[sw]ptr)'
        r'\s*<[^>;()]*>\s*(\w+)\s*=')
    local_raw = re.compile(r'(?:const\s+)?\w+\s*\*+\s*(\w+)\s*=')
    out |= set(local_smart.findall(cl)) | set(local_raw.findall(cl))
    # GT2: identifiers dereferenced with -> that aren't params/locals are
    # member or global pointers — treat as no-contract candidates. Only
    # those appearing at a dereference site (not in declarations/strings).
    # GT3: ALL-CAPS macro invocations dereferenced as *MACRO(...) or
    # MACRO(...)-> — the macro expands to a struct-member chain
    # (GATTSERVICE(serverId, handle) → g_gattServers[x].gattServices[y].gattService)
    keywords = ('if', 'for', 'while', 'return', 'sizeof', 'NULL', 'void',
                'new', 'delete', 'this', 'true', 'false', 'else', 'case',
                'break', 'continue', 'goto', 'switch', 'default')
    for m in re.finditer(r'\b(\w+)\s*->\w', cl):
        name = m.group(1)
        if name not in out and name not in keywords and len(name) > 1:
            out.add(name)
    # GT3: *MACRO(...) — macro call result is dereferenced
    for m in re.finditer(r'\*(\w+)\s*\(', cl):
        name = m.group(1)
        if (name.isupper() and name not in out and len(name) > 2
                and name not in keywords):
            out.add(name)
    return {v for v in out if v not in keywords}


def scan_p6(root, call_graph=None, _suppressed=None):
    out = []
    hdr_sig = _p6_header_sig_map(root)
    for src in _src_files(root):
        rel = str(src.relative_to(root))
        try: text = src.read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        # A definition in THIS file wins over any header declaration of the
        # same name, so the two sources stay separate all the way to the
        # lookups: `sig_map` is local-only, `hdr_sig` is the fallback.
        sig_map = {}
        for _n, _p, _l, _b, _c in _iter_functions(text):
            if _p:
                chunks = [x.strip() for x in _p.split(',')]
                alts = sig_map.setdefault(_n, [])
                if chunks not in alts:
                    alts.append(chunks)
        known = set(sig_map) | set(hdr_sig)
        for name, params, line, body, cl in _iter_functions(text):
            ref_outs = _p6_ref_out_params(cl, sig_map, hdr_sig)
            undefined, null_init = _p6_decl_locals(cl, _p6_param_names(params))
            # A null-initialised local is as indeterminate as an uninitialised
            # one when it is handed bare to a callee whose signature lives in
            # another repository — the scan cannot see whether that parameter
            # is `T*&` (fills it) or `T*` (cannot).
            unknown_arg = _p6_bare_arg_positions(cl, known,
                                                undefined | null_init)
            for pp in sorted(_p6_pointer_vars(params, cl)):
                varesc = re.escape(pp)
                # access = the variable itself dereferenced; a match
                # preceded by -> or . is a MEMBER NAME (fileList->fileInfo[i]),
                # not an access of the variable — adjudication lead #1
                # GT3: *MACRO(...) is also an access (macro call deref).
                def _real_access(m):
                    if cl[max(0, m.start() - 2):m.start()].endswith(('->', '.')):
                        return False
                    # `p.reset(x)` / `p.assign(x)` / `p.swap(q)` are member
                    # CALLS on the smart pointer itself, not dereferences of
                    # what it points at — the whole point of the idiom is that
                    # they are safe on a null pointer. Reading `.reset` as a
                    # member access reported 52 sites in ability_runtime as
                    # "deref of a pointer assigned null" even though the very
                    # next statement null-checks it.
                    tail = cl[m.start():m.start() + 24]
                    if re.match(rf'{varesc}\s*\.\s*(?:reset|assign|swap|get|use_count|'
                                r'operator\s*\w+|release)\s*\(', tail):
                        return False
                    # `sizeof(req->method)` sizes the member without touching
                    # memory: curl's Curl_http_req_make bounds its copy that
                    # way before req is assigned, and the access was counted
                    # as a use of the still-empty pointer (http.c:4045).
                    # The same guard already covered the bare `*p` form.
                    return not _P6_UNEVALUATED_HEAD.search(
                        cl[max(0, m.start() - 20):m.start()])
                accesses = [m for m in re.finditer(
                    rf'(?:\*{varesc}\s*\(|\b{varesc}\s*(?:->\w+|\[|\.\w))', cl)
                    if _real_access(m)]
                # bare *p deref (return *p; a = *p;): an access, but ONLY
                # when the token before `*` is `return` or a non-identifier —
                # `Type *p` declarations and `a * p` multiplication must not
                # count (seeded recall benchmark S03 vs P6 contract tests).
                # Identifier boundary + whitespace/parenthesized forms per
                # external review F05: *ptr must not prefix-match *p, and
                # `* p` / `*(p)` are equivalent dereferences. A `)`-headed
                # match (e.g. `(a) *p`) stays counted: `if (x) *p = 1;` is
                # a legitimate unbraced deref-assign, and pointer-typed `p`
                # makes the multiplication reading ill-typed anyway.
                for m in re.finditer(
                        rf'\*\s*(?:\(\s*{varesc}\s*\)|{varesc}\b)(?!\s*\()', cl):
                    if not _real_access(m):
                        continue
                    head = cl[max(0, m.start() - 12):m.start()].rstrip()
                    # sizeof/offsetof/alignof operands are NOT evaluated:
                    # `sizeof(*polys)` on a just-declared NULL pointer sizes
                    # the pointee type without touching memory, and openssl
                    # weighs allocations exactly this way
                    # (`ml_dsa_sign.c:83` — 100% "certain" null deref, x1).
                    if _P6_UNEVALUATED_HEAD.search(head):
                        continue
                    if (not head or head.endswith('return')
                            or not (head[-1].isalnum() or head[-1] == '_')):
                        # `OPENSSL_LH_NODE **rn;` — the SECOND star belongs to
                        # the declaration, and reading it as `*rn` made the
                        # variable look dereferenced before its assignment
                        # (openssl lhash.c:164, initthread.c x4, curl http.c x2)
                        line_head = cl[cl.rfind('\n', 0, m.start()) + 1:m.start()]
                        if _P6_DECL_PREFIX.fullmatch(line_head):
                            continue
                        accesses.append(m)
                accesses.sort(key=lambda m: m.start())
                if not accesses:
                    continue
                acc, state, reason = None, None, None
                for a, st, rs in _p6_access_states(cl, varesc, accesses, ref_outs,
                                                    undefined, unknown_arg):
                    if st != "NonNull":
                        acc, state, reason = a, st, rs
                        break
                if acc is None:
                    # mentor: "这次访问没有出现在最终结果里，原因是什么？"
                    # log the suppression reason for every protected access
                    if _suppressed is not None:
                        for a, st, rs in _p6_access_states(cl, varesc, accesses, ref_outs,
                                                    undefined, unknown_arg):
                            _suppressed.append({
                                "pattern": "P6",
                                "file": rel, "function": name, "var": pp,
                                "line": line, "state": st, "reason": rs,
                            })
                    continue
                severity = "high" if state in ("Null", "Undefined") else "medium"
                f = Finding(_fid("P6", rel, line, pp), "P6_null_deref", severity,
                           rel, line, name, pp, "CWE-476",
                           f"Ptr '{pp}' ×{len(accesses)} deref(s), access state="
                           f"{state} ({reason})",
                           trigger_hint=f"{name}(NULL)")
                f.provability = "T1" if state in ("Null", "Undefined") else (
                    "T2" if reason in _PROVABILITY_T2_REASONS else "T3")
                f = score_finding(f, body, cl, params)
                if state == "Null":
                    f.confidence = min(100, f.confidence + 25)
                    f.confidence_factors += "; +25 (access state=Null: certain deref)"
                elif state == "Undefined":
                    f.confidence = min(100, f.confidence + 25)
                    f.confidence_factors += (
                        "; +25 (local declared without initialiser: "
                        "indeterminate deref)")
                # Cross-function: a caller that null-checks the argument
                # lowers confidence — it must NOT silently drop the finding
                # (audit P1: name coincidence with a caller param used to
                # discard the report entirely).
                if call_graph and call_graph.caller_null_checks_arg(name, pp):
                    f.confidence = max(0, f.confidence - 20)
                    f.confidence_factors += "; -20 (caller null-checks arg)"
                out.append(f)
    return out

def scan_p7(root):
    out = []
    for src in _src_files(root):
        rel = str(src.relative_to(root))
        try: text = src.read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        for name, params, line, body, cl in _iter_functions(text):
            for m in re.finditer(r'(?:malloc|calloc|av_malloc)\s*\(\s*(?:sizeof\s*\([^)]+\)\s*\*\s*(\w+)|(\w+)\s*\*\s*sizeof)', cl):
                sv = m.group(1) or m.group(2)
                if not sv or not _has_named_param(params, sv): continue
                if re.search(r'OVERFLOW|overflow|MAX|_MAX|UINT_MAX|SIZE_MAX', cl, re.I): continue
                f = Finding(_fid("P7", rel, line, sv), "P7_alloc_overflow", "medium",
                           rel, line, name, sv, "CWE-680",
                           f"malloc(sizeof×{sv}), no overflow guard",
                           trigger_hint=f"{sv}=SIZE_MAX/8")
                out.append(score_finding(f, body, cl, params))
    return out

def _p8_block_spans(cl):
    """Every {...} in the (comment-masked, length-preserving) function body
    as (open, close) index pairs."""
    stack, spans = [], []
    for i, ch in enumerate(cl):
        if ch == '{':
            stack.append(i)
        elif ch == '}' and stack:
            spans.append((stack.pop(), i))
    return spans


_P8_ESCAPE = re.compile(
    r'\breturn\b'
    # A noreturn call ends the path where it stands, exactly like `return`.
    # `tee_os_framework …/drv_thread.c:190` does
    #     if (ret != 0) { free(info); tee_abort("init pthread attr failed\n"); }
    # and then initialises `info` again further down; without this the free
    # was read as falling through into the next use. `assert` is NOT here —
    # it returns when the condition holds.
    r'|\b(?:abort|exit|_exit|_Exit|quick_exit|panic|tee_abort|TeeAbort|'
    r'CHECK_FATAL|FATAL_ERROR|__builtin_unreachable|__builtin_trap|'
    r'Die|die|PANIC|BUG_ON|BUG)\s*\(')
# What counts as "using" the freed pointer: a member/element access or a
# read-modify-write. A bare `p = x;` is a REBIND, not a use of the freed
# block — `while (node) { next = node->next; SoftBusFree(node); node = next; }`
# is the idiomatic list teardown (`lnn_map.c:316`) and `buffer = newBuffer;`
# after `SoftBusFree(buffer)` is the idiomatic buffer swap
# (`lnn_compress.c:95`). Both were reported as use-after-free because '='
# sat in this class. Compound assignment and ++/-- stay: those read the old
# value, so they do touch the freed block.
_P8_USE_SUFFIX = r'(?:->|\[|\.|\+\+|--|[-+*/%&|^]=)'
_P8_LAMBDA_HEAD = re.compile(
    r'\]\s*(?:\([^()]*(?:\([^()]*\)[^()]*)*\))?\s*(?:->\s*[\w:<>,\s\*&]+)?\s*$')


def _p8_innermost(pos, spans):
    """Deepest (latest-opening) block span containing pos, or None."""
    best = None
    for s, e in spans:
        if s < pos < e and (best is None or s > best[0]):
            best = (s, e)
    return best


def _p8_flat_escape(text):
    """A `return` at the top level of this slice — the branch terminator
    itself, not one inside a nested block or guarded on its own line
    (external review F04a: `if (stop) return;` without braces is still a
    CONDITIONAL return — stop=false falls through to the freed use, so it
    must not confirm. goto/break/continue stay excluded: they can jump to
    a later use).

    The statement must also *end* inside the slice: when the slice is cut
    at the use, `free(s); return s->len;` truncates to `; return ` and the
    `return` keyword lies before the use while the use is part of that very
    return statement. Requiring the closing ';' keeps the case firing.
    """
    for m in _P8_ESCAPE.finditer(text):
        prefix = text[:m.start()]
        if prefix.count('{') != prefix.count('}'):
            continue
        line_head = text[text.rfind('\n', 0, m.start()) + 1:m.start()]
        if _COND_LINE_HEAD.search(line_head):
            continue
        if line_head.count('(') != line_head.count(')'):
            continue
        if text.find(';', m.end()) < 0:
            continue
        return True
    return False


_P8_LOOP_EXIT = re.compile(r'\b(?:break|continue)\b')
# `LIST_FOR_EACH_ENTRY_SAFE(it, next, &list, T, m) { ... }` is a for-loop in
# disguise: the macro expands to `for (it = Head(..); ..; it = next)`. Its
# body therefore ends an iteration exactly like a real loop, which is what
# makes `Destroy(it); continue;` inside it safe.
_P8_LOOP_HEAD = re.compile(
    r'\b(?:for|while)\s*\([^{}]*\)\s*$|\bdo\s*$|\b\w*FOR_EACH\w*\s*\([^{}]*\)\s*$',
    re.I)


def _p8_flat_loop_exit(text):
    """A top-level `break;`/`continue;` in this slice — the loop body is
    left here, so nothing after it in the same iteration runs."""
    for m in _P8_LOOP_EXIT.finditer(text):
        prefix = text[:m.start()]
        if prefix.count('{') != prefix.count('}'):
            continue
        line_head = text[text.rfind('\n', 0, m.start()) + 1:m.start()]
        if _COND_LINE_HEAD.search(line_head):
            continue
        if line_head.count('(') != line_head.count(')'):
            continue
        if text.find(';', m.end()) < 0:
            continue
        return True
    return False


def _p8_enclosing_loop(cl, spans, pos):
    """Innermost enclosing block whose header is a loop (for/while/do)."""
    seen = set()
    cur = _p8_innermost(pos, spans)
    while cur is not None and cur not in seen:
        seen.add(cur)
        if _P8_LOOP_HEAD.search(cl[max(0, cur[0] - 400):cur[0]]):
            return cur
        cur = _p8_innermost(cur[0], spans)
    return None


def _p8_return_stmt_end(cl, pos):
    """If `pos` sits inside a `return ...;` statement, return the index just
    past that statement's ';' — nothing after it can run on this path.

    The shape that motivated it (`softbus_tcp_connect_manager.c:597`):

        if (fd < 0) {
            return TcpOpenClientSocketErr(option, requestId, statistics, result);
        }
        ...
        SoftBusFree(statistics);      /* reported as a double free */

    Here the *callee* frees `statistics` and the caller frees it again — but
    the call is the return expression, so the second free is dead code on
    that path. Statement boundaries are taken from the nearest preceding
    ';'/'{'/'}' so an argument list spanning lines still resolves.
    """
    head = cl[:pos]
    stmt_start = max(head.rfind(';'), head.rfind('{'), head.rfind('}')) + 1
    if not re.search(r'\breturn\b', head[stmt_start:]):
        return None
    end = cl.find(';', pos)
    return end + 1 if end >= 0 else None


def _p8_goto_skips(cl, start, use_start):
    """Does a `goto L;` between `start` and the use land past the use?

    OpenHarmony's error handling is `goto EXIT_ERR` into a tail label, so a
    free followed by the jump leaves the rest of the function unreachable
    from that point (`trans_channel_manager.c:751`, `softbus_proxychannel_
    manager.c:1608`). Only labels that sit *after* the use count — a label
    before it means control comes back and the use is still reachable, which
    is why `goto` was excluded from the flat-escape check in the first place.
    """
    if use_start <= start:
        return False
    for m in re.finditer(r'\bgoto\s+(\w+)\s*;', cl[start:use_start]):
        lm = re.search(rf'(?m)^[ \t]*{re.escape(m.group(1))}[ \t]*:', cl)
        if lm is not None and lm.start() > use_start:
            return True
    return False


_P8_ANY_LAMBDA_HEAD = re.compile(
    r'\[[^\]]*\]\s*(?:\([^)]*\))?\s*(?:mutable\s*)?(?:->\s*[\w:<>*&\s]{1,40}?)?\{')


def _p8_deferred_lambda_spans(cl):
    """Bodies of lambdas that are NOT invoked where they are written.

    Two shapes matter and both are ordinary C++:

        std::shared_ptr<unsigned char> ptr(cache, [](unsigned char *p) { free(p); });
        auto cleanup = [p, fd]() { free(p); close(fd); };   … later … cleanup();

    The first frees when the last owner drops the buffer, the second when the
    lambda is called — never at the point of definition. Scanning either body
    as an immediate release made the equally ordinary `ptr.get()` after it
    (telephony `sim_utils.cpp:61`) and `cmdInfo->data` after it (hiview
    `dfr_util_dump.cpp:145`) read as use-after-free.

    A lambda that IS invoked on the spot (`[&]{ free(p); }();`) runs in this
    execution and keeps its free — the trailing `(` is what tells them apart.
    """
    spans = []
    for m in _P8_ANY_LAMBDA_HEAD.finditer(cl):
        blk = _p6_block_span(cl, m.end() - 1)
        if not blk:
            continue
        lo, hi = blk
        if cl[hi:hi + 12].lstrip().startswith('('):
            continue
        spans.append((lo, hi))
    return spans


_P8_ARM_CACHE = {}


def _p8_switch_arms(cl):
    """`_p6_case_arms` memoised for the P8 reachability tests.

    `_p8_escape_terminated` runs once per candidate use, and the arm scan
    walks the body character by character — a state machine with forty
    `case` labels would otherwise pay for it forty times.
    """
    key = hash(cl)
    hit = _P8_ARM_CACHE.get(key)
    if hit is not None and hit[0] is cl:
        return hit[1]
    arms = _p6_case_arms(cl)
    if len(_P8_ARM_CACHE) >= 512:
        _P8_ARM_CACHE.clear()
    _P8_ARM_CACHE[key] = (cl, arms)
    return arms


_P8_SWITCH_CACHE = {}


def _p8_switch_blocks(cl):
    """Spans of every `switch` body. Memoised — see `_p8_switch_arms`."""
    key = hash(cl)
    hit = _P8_SWITCH_CACHE.get(key)
    if hit is not None and hit[0] is cl:
        return hit[1]
    blocks = []
    for m in re.finditer(r'\bswitch\s*\(', cl):
        brace = cl.find('{', m.end())
        if brace < 0:
            continue
        blk = _p6_block_span(cl, brace)
        if blk:
            blocks.append(blk)
    if len(_P8_SWITCH_CACHE) >= 512:
        _P8_SWITCH_CACHE.clear()
    _P8_SWITCH_CACHE[key] = (cl, blocks)
    return blocks


def _p8_switch_arm_exclusive(cl, free_start, use_start):
    """Is the free sealed inside a `switch` arm that the use lies outside of?

    An arm that ends in `break` leaves the switch there, so the code that
    follows it *in source order* — the next `case` — never runs on the
    path that took this arm. Reading the body as one flat character stream
    made every RFCOMM state machine entry look like a use-after-free:

        case ST_CHANNEL_DISC_REQ_WAIT_UA:
            RfcommRemoveChannel(channel);   /* frees */
            RfcommCloseInvalidSession(session);
            break;
        case ST_CHANNEL_WAIT_RESTART:
            ... channel->dlci ...           /* "used 1× after the call" */

    `_p8_flat_loop_exit` refused the `break` because a `switch` sat
    between the loop head and the free (a switch `break` normally jumps
    *to* the code after the switch), and no other test covered the arm
    boundary, so seven findings in `communication_bluetooth_service` stood
    on nothing. An arm that falls through is not returned by
    `_p6_case_arms`, so real cross-arm reachability is left alone.
    """
    for s, e in _p8_switch_arms(cl):
        if s <= free_start < e:
            return not (s <= use_start < e)
    return False


def _p8_escape_terminated(cl, spans, free_start, free_end, use_start):
    """Does every path from the free reach a terminator before the use?

    Walks the block chain *outward* from the free instead of looking at one
    level only (2026-12-09 P0 fix). The single-level test missed the most
    common error-handling shape in OpenHarmony:

        if (ProcessSessionKey(...) != SOFTBUS_OK) {
            if (isNewCreated) {
                DelAuthManager(auth, ...);     /* free, inner block */
            }
            ReleaseAuthLock();
            return SOFTBUS_AUTH_SESSION_KEY_PROC_ERR;   /* return, OUTER block */
        }
        UpdateSessionKeyScheduled(auth, info);          /* only when the call succeeded */

    The `return` is in the parent block, so `cl[free_end:fb[1]]` was empty and
    the finding stood. Each level is checked only up to the use, so a `return`
    that sits *after* a reachable use still does not confirm anything
    (`if (err) { free(p); } p[0] = 1; return 0;` keeps firing — the free falls
    through to the use).

    `break`/`continue` count as terminators only when the free and the use
    share the same loop body (leaving the iteration is what makes the rest
    unreachable) and no `switch` sits between the loop head and the free —
    a `break` belonging to a switch jumps *to* the following code, not past it.
    """
    loop = _p8_enclosing_loop(cl, spans, free_start)
    same_loop = loop is not None and loop[0] < use_start < loop[1]
    loop_exit_ok = same_loop and not re.search(
        r'\bswitch\s*\(', cl[loop[0]:free_start])
    # a `break` inside a switch body leaves the SWITCH, so the rest of the
    # arm after it is unreachable for this path. The RFCOMM state machines
    # free the channel in an error `if` that ends in `break;` and then
    # `return` to touch the same struct a few lines lower in the same arm —
    # seven findings in communication_bluetooth_service stood on that.
    # Requires the use to sit INSIDE the same switch: after the switch the
    # `break` lands exactly there and the use is reachable again.
    switch_exit_ok = any(blk[0] <= free_start < use_start < blk[1]
                         for blk in _p8_switch_blocks(cl))

    # a free (or a call to a freeing callee) as the value of a `return` ends
    # the path where it stands — everything textually after it is dead code
    stmt_end = _p8_return_stmt_end(cl, free_start)
    if stmt_end is not None and use_start > stmt_end:
        return "branch-exclusive (return-statement free)"

    # the free sits in a switch arm that exits there; the use is in another
    # arm, so it is only reached by a different dispatch value
    if _p8_switch_arm_exclusive(cl, free_start, use_start):
        return "branch-exclusive (switch-arm free, use in a neighbouring arm)"

    if _p8_goto_skips(cl, free_end, use_start):
        return "branch-exclusive (goto skips the use)"

    pos_end = free_end
    seen = set()
    cur = _p8_innermost(free_start, spans)
    while cur is not None and cur not in seen:
        seen.add(cur)
        limit = use_start if use_start < cur[1] else cur[1]
        seg = cl[pos_end:limit]
        if _p8_flat_escape(seg):
            return "branch-exclusive (escape-terminated free branch)"
        if loop_exit_ok and _p8_flat_loop_exit(seg):
            return "branch-exclusive (loop-exit free branch)"
        if switch_exit_ok and _p8_flat_loop_exit(seg):
            return "branch-exclusive (switch-break free branch)"
        if use_start < cur[1]:
            return None      # the use is inside this level: same path
        # step past this level's closing brace: the outer slice must not
        # start with it, or the brace balance in _p8_flat_escape is off by one
        # and every `return` in the parent block looks nested
        pos_end = cur[1] + 1
        cur = _p8_innermost(cur[0], spans)
    return None


def _p8_match_char(cl, pos, open_ch, close_ch):
    """Index just past the bracket matching the one at `pos`, or None."""
    depth = 0
    for i in range(pos, len(cl)):
        c = cl[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
    return None


# `free(p); /* trailing comment … */ else {` — the comment is masked to
# spaces, so the `else` can sit a long way past the terminating ';'. Only
# whitespace may intervene, so a bounded window is safe: any statement in
# between would show up as non-space and stop the match.
_P8_ELSE_AFTER = re.compile(r'\s{0,400}?else\b')


def _p8_stmt_end(cl, pos, depth=0):
    """End offset (exclusive) of the single statement starting at `pos`.

    Handles the three statement forms that matter for arm extents: a braced
    block, an `if…else` chain (recursing so the `else` belongs to the right
    `if`), and a plain expression statement terminated by a top-level `;`.
    Returns None when the enclosing block closes first (malformed slice).
    """
    if depth > 40:
        return None
    n = len(cl)
    i = pos
    while i < n and cl[i].isspace():
        i += 1
    if i >= n:
        return None
    if re.match(r'if\s*\(', cl[i:i + 16]):
        p = cl.find('(', i)
        close = _p8_match_char(cl, p, '(', ')')
        if close is None:
            return None
        te = _p8_stmt_end(cl, close, depth + 1)
        if te is None:
            return None
        m = re.match(r'\s*else\b', cl[te:te + 32])
        if m:
            return _p8_stmt_end(cl, te + m.end(), depth + 1)
        return te
    if cl[i] == '{':
        return _p8_match_char(cl, i, '{', '}')
    paren = 0
    while i < n:
        c = cl[i]
        if c in '([':
            paren += 1
        elif c in ')]':
            paren -= 1
        elif c == '{':
            return _p8_match_char(cl, i, '{', '}')
        elif c == '}':
            if paren == 0:
                return i          # enclosing block closed: unterminated
        elif c == ';' and paren == 0:
            return i + 1
        i += 1
    return None


def _p8_if_arms(cl):
    """(kw, then_start, then_end, else_start, else_end) for every if.

    `else_*` are None on an if without an else. This exists because block
    nesting alone misreads the brace-less arm shape —

        if (cond)
          free(p);                  /* then-arm: a bare statement   */
        else {
          ...
          p[len] = '\\0';           /* else-arm                     */
        }

    — where the free's innermost *block* is the enclosing `else{}`, i.e. the
    same block the use lives in, so the sibling check never fires and a
    textbook mutual exclusion is reported as a use-after-free
    (curl `ftp.c:3347`, `ftp_done`).
    """
    arms = []
    for m in re.finditer(r'\bif\s*\(', cl):
        p = cl.find('(', m.start())
        close = _p8_match_char(cl, p, '(', ')')
        if close is None:
            continue
        ts = close
        te = _p8_stmt_end(cl, ts)
        if te is None or te <= ts:
            continue
        es = ee = None
        m2 = _P8_ELSE_AFTER.match(cl, te)
        if m2:
            # .end() is already absolute against `cl` (match started at pos=te)
            es = m2.end()
            ee = _p8_stmt_end(cl, es)
        arms.append((m.start(), ts, te, es, ee))
    return arms


def _p8_arm_exclusive(cl, free_start, use_start):
    """Are the free and the use in opposite arms of one and the same if?"""
    for _kw, ts, te, es, ee in _p8_if_arms(cl):
        in_then_f = ts <= free_start < te
        in_then_u = ts <= use_start < te
        in_else_f = es is not None and es <= free_start < ee
        in_else_u = es is not None and es <= use_start < ee
        if (in_then_f and in_else_u) or (in_else_f and in_then_u):
            return True
    return False


def _else_between(gap):
    """Is `gap` nothing but closing braces followed by the `else` keyword?

    The free and the use are siblings when the only thing separating them is
    the end of the enclosing blocks. One brace is not enough: an error branch
    nested inside the `if` closes *its* block and then the outer one —

        if (info->recvFileInfo.timeOut >= TIMEOUT) {
            if (info->objRefCount == 0) { ...; SoftBusFree(info); }
        } else {
            info->recvFileInfo.timeOut++;      /* never runs after the free */
        }

    — so the closure chain is stripped before looking for `else`. Any real
    statement in between (`foo();`) breaks the match, which is what keeps a
    free on one path from suppressing a use that genuinely follows it.
    """
    g = gap
    while True:
        g2 = re.sub(r'^\s*\}', '', g)
        if g2 == g:
            break
        g = g2
    return bool(re.match(r'\s*else\b', g))


# A statement-level `flag = <literal>;` / `flag = SYMBOL;`. The lookbehind
# keeps member writes (`s->ret = x`) and array stores out of the match.
_P8_FLAG_ASSIGN = re.compile(r'(?<![\w.>])(\w+)\s*=(?!=)\s*(-?[A-Za-z_]\w*|-?\d+)\s*;')
_P8_FLAG_CMP = re.compile(r'\bif\s*\(\s*(!?)\s*(\w+)\s*(==|!=)\s*(-?\w+)\s*\)\s*$')
_P8_FLAG_TEST = re.compile(r'\bif\s*\(\s*(!?)\s*(\w+)\s*\)\s*$')
_P8_JUMP = re.compile(r'\b(?:return|goto|break|continue)\b')


def _p8_enclosing_chain(pos, spans):
    """Every block containing `pos`, innermost first."""
    return sorted((s for s in spans if s[0] < pos < s[1]),
                  key=lambda s: -s[0])


def _p8_flag_kill_exclusive(cl, spans, free_start, free_end, use_start):
    """`free(p); rc = ERR;` … `if (rc == OK) { p->x }` — the use cannot run.

    The escape-terminated and else-sibling rules both compare *block shapes*;
    this one reads a data fact instead. dsoftbus `PostJoinRequestToConnFsm`
    (`lnn_net_builder_init.c:252/259`) frees on the failure arm of
    `LnnSendJoinRequestToConnFsm`, sets `rc` to the error code right after,
    and the only use sits behind `if (rc == SOFTBUS_OK)`. Nothing escapes —
    the arm falls through — but the flag makes the guard unsatisfiable.

    Claiming exclusion needs three things, and each is checked rather than
    assumed: the flag write must run whenever the free runs (it sits at the
    level of a block that already contains the free, with no jump in
    between), the guard must be a literal comparison on that same flag, and
    the flag must not be rewritten before the use.
    """
    chain = _p8_enclosing_chain(use_start, spans)
    if not chain:
        return None
    for m in _P8_FLAG_ASSIGN.finditer(cl, free_end, use_start):
        flag, val = m.group(1), m.group(2)
        # the write has to be unconditional on the free path
        b = _p8_innermost(m.start(), spans)
        if b is not None and not (b[0] <= free_start < b[1]):
            continue
        if _P8_JUMP.search(cl[free_end:m.start()]):
            continue
        # a later write to the same flag retires this one
        if re.search(rf'(?<![\w.>]){re.escape(flag)}\s*=(?!=)', cl[m.end():use_start]):
            continue
        for s, _e in chain:
            head = cl[max(0, s - 200):s].rstrip()[-160:]
            mc = _P8_FLAG_CMP.search(head)
            if mc and mc.group(2) == flag:
                neg, op, rhs = mc.group(1), mc.group(3), mc.group(4)
                if op == '==' and not neg and rhs != val:
                    return ("flag-exclusive guard (if %s == %s, flag set to %s on the free path)"
                            % (flag, rhs, val))
                if op == '!=' and not neg and rhs == val:
                    return ("flag-exclusive guard (if %s != %s, flag set to %s on the free path)"
                            % (flag, rhs, val))
                continue
            mt = _P8_FLAG_TEST.search(head)
            if mt and mt.group(2) == flag:
                neg = mt.group(1)
                if not neg and val in ('0', 'NULL', 'nullptr', 'false'):
                    return f"flag-exclusive guard (if {flag}, flag cleared to {val} on the free path)"
                if neg and re.fullmatch(r'-?\d+', val) and val != '0':
                    return f"flag-exclusive guard (if !{flag}, flag set to {val} on the free path)"
    return None


def _p8_use_exclusive_reason(cl, spans, free_start, free_end, use_start):
    """Why `use_start` is unreachable from the free at (free_start, free_end)
    on the same-function level — or None if the use is a live signal.

    Two documented false-positive shapes (works report 不足#2):
    - branch-exclusive free: the free sits in a branch that is
      escape-terminated before the block closes (error-path free + return),
      or the use lives in the sibling else-arm;
    - callback closure: the use is inside a lambda body while the free is
      outside it (async/registered lifetime, not the same execution).
    """
    fb = _p8_innermost(free_start, spans)
    ub = _p8_innermost(use_start, spans)

    # closure shape: the use's enclosing block opens right behind a lambda
    # introducer `]…(…) -> …` while the free is not inside that same closure;
    # an immediately-invoked closure (`}()`) runs in THIS execution and is
    # not suppressed (external review F04b)
    if ub is not None:
        head = cl[:ub[0]].rstrip()
        if _P8_LAMBDA_HEAD.search(head[-160:]) and not (fb and fb[0] >= ub[0]):
            tail = cl[ub[1] + 1:ub[1] + 8].lstrip()
            if not tail.startswith('('):
                return "closure-use (free outside the callback body)"

    if fb is None:
        return None
    # the mirror of the shape above: a free written inside a lambda that is
    # not invoked in place does not run here either — a custom deleter or a
    # named `cleanup` callback releases later. A use inside the SAME body
    # still matters (the callback does free and then touch it), so only the
    # cross-boundary pair is suppressed.
    for lo, hi in _p8_deferred_lambda_spans(cl):
        if lo <= free_start < hi:
            if not (lo <= use_start < hi):
                return "closure-body free (lambda runs when called)"
            break
    reason = _p8_escape_terminated(cl, spans, free_start, free_end, use_start)
    if reason is not None:
        return reason
    reason = _p8_flag_kill_exclusive(cl, spans, free_start, free_end, use_start)
    if reason is not None:
        return reason
    # else-sibling shape: the use is in the sibling arm of the free's if/else
    if ub is not None and ub != fb and fb[1] < ub[0]:
        if _else_between(cl[fb[1] + 1:ub[0]]):
            return "branch-exclusive (else-sibling use)"
    # same shape when the arm carries no braces: the free's enclosing block is
    # then the *parent* (the else block), so the test above cannot see it and
    # the arms have to be measured from the if itself (curl ftp.c:3347)
    if _p8_arm_exclusive(cl, free_start, use_start):
        return "branch-exclusive (opposite arms of one if)"
    return None


def scan_p8(root, _suppressed=None):
    out = []
    for src in _src_files(root):
        rel = str(src.relative_to(root))
        try: text = src.read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        for name, params, line, body, cl in _iter_functions(text):
            for fm in re.finditer(r'\b(?:free|SoftBusFree|av_free)\s*\(\s*(\w+)\s*\)', cl):
                fv = fm.group(1)
                if fv in ('NULL','nullptr'): continue
                after = cl[fm.end():]
                # A rebind after the free retires it: whatever the name means
                # from there on is a different object. Two shapes matter —
                #   `p = NULL;`            (post-free reset, review F04c)
                #   `p = newBuffer;`       (buffer swap / list advance)
                # Only accesses AT or AFTER the rebind are killed, so
                # `free(p); p[0]=1; p=NULL;` still reports the use in between.
                # Take whichever form comes FIRST: preferring the reset made
                # `free(ptr); ... ptr = cmd; ... ptr++; ... ptr = NULL;`
                # (curl `tests/server/rtspd.c:768 send_doc`) resolve the kill
                # point to the trailing `= NULL` and report the `ptr++` that
                # actually runs on the freshly bound `cmd` as a UAF.
                cands = []
                reset = re.search(
                    rf'\b{re.escape(fv)}\s*=\s*(?:NULL|nullptr|0)\s*;', after)
                if reset:
                    cands.append((fm.end() + reset.start(),
                                  "reset-before-use (pointer nulled before this access)"))
                rebind = re.search(rf'\b{re.escape(fv)}\s*=(?!=)', after)
                if rebind:
                    cands.append((fm.end() + rebind.start(),
                                  "rebound-before-use (pointer now names a new object)"))
                # earliest wins; on a tie `p = NULL` explains it better than
                # the generic rebind reason, so it is listed first
                kill_at, kill_why = (min(cands, key=lambda c: c[0])
                                     if cands else (None, ""))
                spans = _p8_block_spans(cl)
                kept, suppressed = [], []
                for um in re.finditer(
                        rf'\b{re.escape(fv)}\s*{_P8_USE_SUFFIX}', after):
                    if kill_at is not None and fm.end() + um.start() >= kill_at:
                        # at-or-after the rebind: the rebind's own assignment
                        # is not a use (benchmark N02 — the reset is not a use)
                        suppressed.append((um, kill_why))
                        continue
                    reason = _p8_use_exclusive_reason(cl, spans, fm.start(), fm.end(), fm.end() + um.start())
                    if reason is None:
                        kept.append(um)
                    else:
                        suppressed.append((um, reason))
                if _suppressed is not None:
                    for um, reason in suppressed:
                        _suppressed.append({
                            "pattern": "P8",
                            "file": rel, "function": name, "var": fv,
                            "line": line, "reason": reason,
                        })
                if kept:
                    # The free's own line, not the definition's: a 200-line
                    # handler with two frees of the same variable used to
                    # collapse onto one id, and every P8 in the tree read as
                    # "function head" — `tee_os_kernel procmgr.c` reported
                    # `handle_wait` at 182 while the defect sits at 233.
                    fline = line + cl.count('\n', 0, fm.start())
                    f = Finding(_fid("P8", rel, fline, fv), "P8_use_after_free", "high",
                               rel, fline, name, fv, "CWE-416",
                               f"'{fv}' freed then used ({len(kept)}×)",
                               trigger_hint=f"UAF path in {name}()")
                    out.append(score_finding(f, body, cl, params))
    return out

_P9_FMT_ARG = {
    # function name -> 0-based position of the format argument
    'printf': 0, 'vprintf': 0,
    'fprintf': 1, 'vfprintf': 1, 'syslog': 1,
    'sprintf': 1, 'vsprintf': 1,
    'snprintf': 2, 'vsnprintf': 2,
}


def _split_call_args(text: str, open_paren: int):
    """Every top-level argument of the call whose '(' sits at `open_paren`."""
    depth = 0
    args = []
    cur = open_paren + 1
    i = open_paren
    while i < len(text):
        c = text[i]
        if c in '([{':
            depth += 1
        elif c in ')]}':
            depth -= 1
            if depth == 0:
                args.append(text[cur:i])
                return args
        elif c == ',' and depth == 1:
            args.append(text[cur:i])
            cur = i + 1
        i += 1
    return args


def _nth_argument(text: str, open_paren: int, n: int):
    """Return the n-th (0-based) top-level argument of a call whose opening
    '(' sits at `open_paren`; splits on commas at nesting depth 1."""
    depth = 0
    args = []
    cur = open_paren + 1
    i = open_paren
    while i < len(text):
        c = text[i]
        if c in '([{':
            depth += 1
        elif c in ')]}':
            depth -= 1
            if depth == 0:
                args.append(text[cur:i])
                return args[n].strip() if n < len(args) else None
        elif c == ',' and depth == 1:
            args.append(text[cur:i])
            cur = i + 1
        i += 1
    return None


# <inttypes.h> conversion macros: PRI/SCN + the length/type suffix. They are
# string literals by construction (`PRIu64` → "lu"), and call sites concatenate
# them inside the literal: `printf("%" PRIu64 "\n", n)`.
_P9_INTTYPES_MACRO = re.compile(r'(?:PRI|SCN)[diouxX](?:8|16|32|64|LEAST\d+|FAST\d+'
                                r'|MAX|PTR|WIDTH)?')

_P9_FMT_PARAM_NAMES = {'format', 'fmt', 'formatstr', 'logformat'}

def _p9_format_forwarder(params, var, cl=''):
    """Is `var` this function's own `format` parameter (or a copy of it)?

    A logging backend takes a format string and forwards it —
    `DefaultLogImpl(tag, level, const char *format, va_list args)` ends in
    `vprintf(format, args)`. That is the entire purpose of the signature, so
    flagging it reports the printf family for being the printf family
    (`nstackx_log.c:25`, `sys_log.c:24` ×2). The genuine defect is the
    caller that passes a non-literal through the logging macro, which this
    family cannot see without expanding macros; the limitation is recorded
    rather than papered over.

    Copying the format first does not change what it is —
    `ace_log.cpp:41` does `string originalStr(format); … vprintf(
    originalStr.c_str(), args)`, and `originalStr` is exactly as
    caller-controlled as `format` was. The gate for that is the va_list in
    the signature: without one, `var` being derived from a format-shaped
    parameter is not evidence of forwarding.
    """
    if (var.lower() in _P9_FMT_PARAM_NAMES
            and re.search(rf'\b{re.escape(var)}\b', params) is not None):
        return True
    # A function that takes a `va_list` (or is variadic) and hands one of its
    # OWN parameters to the printf family is a print backend by construction,
    # whatever that parameter is called. The kernel names them `str` (`arch/arm
    # /kernel/setup.c:366`), `msg`, `name_fmt`, `curr_event`; requiring the
    # literal names format/fmt missed all of them and P9 alone produced 566
    # findings on the two kernel trees. The contract is the signature, not
    # the identifier.
    if (('va_list' in params or '...' in params)
            and _has_named_param(params, var)):
        return True
    if not cl or ('va_list' not in params and '...' not in params):
        return False
    v = re.escape(var)
    for pm in _P9_FMT_PARAM_NAMES:
        if not re.search(rf'\b{pm}\b', params, re.I):
            continue
        p = re.escape(pm)
        # `string originalStr(format)` / `char *s = format;` /
        # `char *newFormat = ReplaceSubstring(format, "%{public}", "%");` /
        # `vsnprintf(format, sizeof(format), fmt, args)` — every one of them
        # hands the wrapper's own format parameter through unchanged (or
        # merely rewrites the privacy markers inside it).
        for pat in (rf'\b{v}\s*[\(=]\s*(?:std::)?(?:string\s*\(\s*)?(?:{p})\b',
                    rf'\b{v}\s*[\(=]\s*(?:std::)?\w*\s*\(\s*{p}\b',
                    rf'\b{v}\s*\[[^\]]{{0,40}}\]\s*=\s*{p}\s*\[',
                    rf'\b(?:vsnprintf|snprintf|vsprintf|sprintf)\s*\(\s*'
                    rf'{v}\s*,[^;{{}}]{{0,120}}?\b{p}\b'):
            if re.search(pat, cl, re.I):
                return True
    return False


_P9_CONST_FORMAT = re.compile(
    r'^[ \t]*(?:static\s+|extern\s+|static\s+const\s+|const\s+)*'
    r'char\s+(?:\*\s*const\s*|\*+\s*)?{name}\s*(?:\[[^\]]*\])?\s*=\s*'
    r'(?P<init>\{{?[^;]{{0,600}})', re.M)


def _p9_is_string_constant(text: str, name: str) -> bool:
    """Is `name` a file-scope `char` object initialised from a string literal?

    The kernel names its format strings instead of inlining them:

        static const char format_string_serialnumber[] = "S:  SerialNumber=%.100s\\n";
        static const char * const cs_etm_priv_fmts[] = { "%s ...", … };

    Both were reported as "non-literal format" — the identifier is not a
    literal *token*, but what it names is a literal, fixed at compile time.
    The check is one hop and same-file on purpose: following `extern` symbols
    across a 700k-file tree needs a project-wide symbol table, and this
    keeps the direction of the mistake (suppress only proven constants)
    rather than guessing from the name.
    """
    for m in re.finditer(_P9_CONST_FORMAT.pattern.format(
            name=re.escape(name)), text, re.M):
        init = m.group('init').lstrip()
        # the initialiser often carries a leading comment:
        #     static const char fmt[] =
        #     /* S:  SerialNumber=xxxx */
        #       "S:  SerialNumber=%.100s\n";
        init = re.sub(r'^/\*.*?\*/', '', init, flags=re.S).lstrip()
        init = re.sub(r'^//[^\n]*\n', '', init).lstrip()
        if init.startswith(('"', '{')):
            return True
    return False


def scan_p9(root):
    out = []
    for src in _src_files(root):
        rel = str(src.relative_to(root))
        try: text = src.read_text(encoding='utf-8', errors='replace')
        except OSError: continue
        for name, params, line, body, cl in _iter_functions(text):
            for m in re.finditer(r'\b(vprintf|vfprintf|vsprintf|vsnprintf|'
                                 r'printf|fprintf|sprintf|snprintf|syslog)\s*\(', cl):
                fname = m.group(1)
                # Only plain printf has the format as argument 1: the old
                # code flagged fprintf's stream / snprintf's buffer as the
                # "format string" (audit P1, systematic false positives).
                fmt = _nth_argument(cl, m.end() - 1, _P9_FMT_ARG.get(fname, 0))
                if not fmt:
                    continue
                fmt = fmt.strip()
                if fmt.startswith('"'): continue
                vm = re.match(r'(\w+)', fmt)
                if not vm or vm.group(1) in ('NULL', 'nullptr', 'sizeof'):
                    continue
                if _p9_format_forwarder(params, vm.group(1), cl):
                    continue
                if _p9_is_string_constant(text, vm.group(1)):
                    continue        # the identifier names a literal
                # `printf(PRIu64, n)` / `fprintf(f, CURL_FORMAT_CURL_OFF_T, n)`
                # pass a macro that expands to a string literal — we do not
                # expand macros, so an all-caps identifier in the format slot
                # is a literal by naming convention, not user data. This is
                # the same discriminator P11 uses for `strlen(CONST)`.
                # `<inttypes.h>` breaks the all-caps convention (`PRIu64`,
                # `PRId32`, `SCNxPTR` carry a lowercase conversion letter), so
                # it needs its own pattern — three dsoftbus unit tests were
                # still reported as format-string bugs for `printf(PRIu64 …)`.
                if (_ALL_CAPS_MACRO.fullmatch(vm.group(1))
                        or _P9_INTTYPES_MACRO.fullmatch(vm.group(1))):
                    continue
                f = Finding(_fid("P9", rel, line, vm.group(1)), "P9_format_string", "high",
                            rel, line, name, vm.group(1), "CWE-134",
                            f"Non-literal format '{vm.group(1)}' in {fname}()",
                            trigger_hint=f"'%n%n%n' as {vm.group(1)}")
                out.append(score_finding(f, body, cl, params))
    return out


# ---------------------------------------------------------------------------
# P10 — authorization family (2026-12-01)
#
# 赛题 "三.2" lists 权限提升 as one of the eight required vulnerability
# types, and the v2.4 report's 表 2-2 declared it "not covered because it
# needs authorization semantics". That argument holds for full semantic
# modelling but not for the structural core: OpenHarmony performs
# privilege checks through a small, stable set of AccessToken APIs, and
# routes privileged requests through a recognizable family of stub /
# dispatch entry points. "Is there an AccessToken call on the path out of
# a dispatch entry?" is a question about call presence, not about
# business meaning.
#
# Three shapes, ordered by evidential strength — the first two are
# syntactic and precise, the third is a deliberately file-scoped lead
# (a service may legitimately delegate to a base class), which is why it
# scores lower and must go through triage:
#   P10_unchecked_auth  result of the check is discarded   CWE-252/863
#   P10_log_only_auth   failure branch only logs           CWE-863
#   P10_missing_authz   dispatch entry, no check in file   CWE-862
# ---------------------------------------------------------------------------

# Directly privilege-sensitive operations. A dispatcher that only forwards
# to handlers is NOT evidence of a missing check — the handlers are where
# OH puts it (LocalPluginInstallerHost::OnRemoteRequest reads the interface
# token and switches; every real gate sits in Handle*Message). Requiring
# the operation to appear in the function itself is what keeps the family
# from reporting the delegation pattern as a vulnerability.
_P10_PRIV_OP = re.compile(
    r'\b(?:system|popen|execv\w*|execl\w*|'
    r'setuid|setgid|seteuid|setegid|setresuid|'
    r'unlink|remove|rmdir|chmod|chown|mount|umount|'
    r'reboot|ioctl|ptrace|kill|mmap|fork|'
    r'truncate|mkfifo|symlink|link)\s*\(')

# Verified OH AccessToken / permission surfaces. Every name here is a
# real API family in the OpenHarmony tree (security/access_token,
# foundation/ability, base/security, drivers/hdf):
#   AccessTokenKit::VerifyAccessToken / VerifyNativeToken
#   Security::AccessToken::AccessTokenKit / IPermissionManager
#   PermissionKit::CheckPermission, SecurityGuard::CheckPermission
#   HDF-side CheckPermission / IsSystemApp gating
_AUTH_API = re.compile(
    r'\b(?:'
    # Every permission-checking name in the OH tree STARTS with one of
    # these verbs: CheckPermission, VerifyCallingPermission,
    # EnforceCallingPermission, HasPermission. The anchor matters — an
    # unanchored \w*(?:Verify…) also matches SetVerifyPermissionResult,
    # a plain setter, and nine such setters became "discarded permission
    # result" findings before this was tightened.
    r'(?:Verify|Check|Enforce|Has)\w*Permission\w*|'
    # token-shaped checks: VerifyAccessToken, CheckAccessToken,
    # CheckTokenPermission, VerifyNativeToken. The leading \w* was the same
    # mistake the verb branch above had already been fixed for: it admitted
    # `InitVerifyAccessToken()`, a void state-initialiser, as a discarded
    # *permission check* — the only two P10 findings on all fifteen trees
    # were this shape (`usb/ddk_service/common/src/usb_ddk_permission.cpp:81`
    # and `:95`, where the very next statement is the `== nullptr` guard).
    r'(?:Verify|Check)\w*(?:AccessToken|TokenPermission)\w*|'
    r'VerifyNativeToken\w*|'
    r'IsSystemApp|IsNativeTokenType|'
    r'\w*(?:Check|Verify)(?:Privilege|Authz)\w*'
    r')\s*\(')

# Declarations/definitions of a void function, keyed on the name.
# `void *Foo(` deliberately does not match (the `*` breaks the \w+ run).
_P10_VOID_DECL = re.compile(r'\bvoid\s+(?:[\w:]+::)?(\w+)\s*\(')

# A `napi/` directory segment: code that only ever runs inside the calling
# application's process.
_NAPI_PATH = re.compile(r'(?:^|/)napi(?:/|$)', re.I)


def _p10_denial_condition(cond: str) -> bool:
    """Does `cond` test that the permission check FAILED?

    `P10_log_only_auth` says "the denial only gets logged, execution
    continues". That claim only makes sense when the `if` body is taken on
    the DENIED path. A positive test — `if (IsSystemApp() &&
    type == TEMPLATE_PROCESS_TYPE) { LOGI("skip pre create") } else {
    CreateWorkers(); }` (commonlibrary_ets_utils `task_manager.cpp:589`),
    or `if (CheckBundlePermissions(b)) { …work… }` (app_file_service
    `ext_extension.cpp:1032`) — logs on the ALLOWED path; the work sits in
    the same statement, not after a swallowed denial. Both were reported.

    So the negation has to be visible: `!Check(…)`, `Check(…) != …`, or
    `Check(…) == false` / `< 0`. `== 0` is deliberately NOT accepted —
    in this codebase 0 is usually ERR_OK.
    """
    m = _AUTH_API.search(cond)
    if m is None:
        return False
    if cond[:m.start()].rstrip().endswith('!'):
        return True
    close = _p5_close_paren(cond, m.end() - 1)
    if close < 0:
        return False
    return bool(re.match(r'\s*(?:!=[^=]|==\s*false\b|<\s*0\b)',
                         cond[close + 1:]))


def _p10_void_callees(text):
    """Names this file declares or defines as returning void.

    A void function cannot hand a permission decision back to its caller,
    so "the result was discarded" cannot be said of a call to one. This is
    what killed three findings in
    `communication_bluetooth/.../pbap_pse/pbap_pse_service_impl.cpp`:
    `VerifyPermissionResult(address, isAccess)` is the REPORTER of a
    decision its caller already took — it posts
    `PBAP_PSE_VERIFY_RESULT_EVT` and erases the request timestamp. The
    `Verify*Permission` name alone made it look like a check whose verdict
    was being thrown away, and the "fix" it suggested (act on the return
    value) does not even compile.

    Name-based and same-file only, matching the rest of P10's resolution:
    the direction is suppression, so a miss costs nothing but a false
    positive that survives.
    """
    return set(_P10_VOID_DECL.findall(text))


# Token-taking permission APIs. Kept separate from _AUTH_API because
# CheckPermission(perm) takes a permission NAME in slot 0, not a token —
# scanning it for GetSelfTokenID would compare the wrong argument.
_AUTH_TOKEN_API = re.compile(
    r'\b(?:VerifyAccessToken\w*|VerifyNativeToken\w*)\s*\(')

# Logging surface used to recognise "the failure branch only logs".
_LOG_CALL = re.compile(
    r'\b(?:'
    r'HILOG_[A-Z]+|HILOG\w*|hilog\w*|'
    r'SLOGE|SLOGW|SLOGI|SLOGD|'
    r'LOGE|LOGW|LOGI|LOGD|LOGF|'
    r'AV_LOG\w*|LOG_ERR|LOG_WARN|LOG_INFO|'
    r'PRINT_ERR|PrintErr\w*|PrintLog\w*'
    r')\s*[\(\[]')

# Privileged entry-point names (OH IPC stub / HDF dispatch conventions).
# Broad on purpose — RemoteRequest covers Remote/DBinder/Rpc/Samgr spellings,
# Dispatch covers both the HDF and the C-lite skeletons.
_IPC_ENTRY_NAME = re.compile(
    r'^(?:'
    r'\w*RemoteRequest\w*|'
    r'\w*Dispatch\w*|'
    r'HandleRequest\w*|HandleRemoteRequest\w*|HandleMessage|'
    r'ProcessRequest\w*|OnReceiveRequest\w*|'
    r'HdfDeviceIoCommand|OnIoCommand|IoServiceDispatch'
    r')$')

# Names that look like entry points but are not: serialization helpers that
# implement the parcel handshake, the NAPI/CJ/FFI bindings that only forward,
# and the proxy (client) side. Flagging these marks the *mechanism* as
# unguarded, which is what produced most of the 47 false leads on
# communication_ipc.
_P10_NOT_ENTRY = re.compile(
    r'InterfaceToken|Marshalling|Unmarshalling|'
    r'^(?:JS_|CJ_|OH_IPC|Napi|Ffi|Ani|Register)\w*|'
    r'\w*(?:Proxy|SendRequest|RemoteObject)\w*', re.I)

# Directories whose contents are test scaffolding, not shipped surface
# (赛题 备注 3: functional/test-only code is not a security finding).
_P10_TEST_PATH = re.compile(
    r'(^|[/\\])(?:test|tests|fuzztest|fuzzer|mock|mocks|example|examples|'
    r'auxiliary|distributedtest|moduletest|unittest|sample|demo)([/\\]|$)',
    re.I)


def _call_span_end(text: str, open_paren: int) -> int:
    """Index just past the ')' matching the '(' at ``open_paren``."""
    depth = 0
    i = open_paren
    n = len(text)
    while i < n:
        c = text[i]
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _p10_is_entry(name: str, cl: str, params: str, rel: str = "") -> bool:
    """Is this function a privileged request entry point?

    Deliberately conservative. Two earlier signals were dropped after the
    communication_ipc run produced 47 leads that were all mechanism, not
    defect: a bare `ReadInterfaceToken` call (that names the handshake
    helper, not the dispatcher) and any `switch (code)` (parcel codecs
    switch too). What survives is the OH naming convention plus a code
    dispatch on a `code` parameter, with the helper/proxy/test names
    excluded up front.
    """
    name = name or ''
    if _P10_NOT_ENTRY.search(name):
        return False
    if rel and _P10_TEST_PATH.search(rel):
        return False
    if _IPC_ENTRY_NAME.match(name):
        return True
    if _has_named_param(params, 'code') and re.search(r'switch\s*\(\s*code\s*\)', cl):
        return True
    return False


def _p10_is_stub_context(name: str, rel: str, cl: str) -> bool:
    """Does the missing-authz lead sit where permission checks belong?

    A dispatch entry only needs an authorization check when it fronts a
    concrete service. OH names those `*_stub.cpp` / `*Stub`; the framework
    base class and the C skeletons are the mechanism that services plug
    into. Requiring this context is what separates "this service forgot to
    check" from "this is the layer below the check".
    """
    if 'stub' in (name or '').lower() or 'stub' in (rel or '').lower():
        return True
    # the C-lite / DBinder skeletons have no stub suffix but do dispatch a
    # concrete command table
    return bool(re.search(r'switch\s*\(\s*code\s*\)', cl))


def _p10_is_handler(name: str, params: str, cl: str, rel: str) -> bool:
    """A request handler one level below the dispatcher.

    OH splits the entry in two: OnRemoteRequest switches on the code and
    each branch calls HandleXxx(data, reply). The permission check may sit
    in either half, so a checker that only models the dispatcher misses
    the case where neither half checks. Handler-shaped names plus a
    parcel-derived parameter is what distinguishes this from an ordinary
    utility that happens to call unlink().
    """
    if not re.match(r'(?:Handle|On|Process|Do|Exec|Perform)\w+', name or ''):
        return False
    if _P10_NOT_ENTRY.search(name):
        return False
    if _P10_TEST_PATH.search((rel or '').replace(os.sep, '/')):
        return False
    if 'stub' not in (rel or '').lower() and 'stub' not in (name or '').lower():
        # allow plainly service-flavoured paths too
        if not re.search(r'(?:service|server|ipc|hdf)', (rel or ''), re.I):
            return False
    return bool(re.search(r'\b(?:data|reply|parcel|option)\b', params, re.I))


def _p10_prepass(root):
    """name -> {'auth','priv','calls'} across the whole tree.

    P10 has to answer "is there a permission check anywhere on the path
    from a dispatch entry to a privileged operation", and OpenHarmony
    splits that path across files and classes: BundleMgrHostImpl delegates
    to BundlePermissionHostImpl, installd handlers reach InstalldOperator
    in another translation unit. Judging from one function body therefore
    fired zero times — drivers_hdf_core has 118 entry-shaped functions and
    only 2 holding a privileged operation of their own.

    `_iter_functions` caches per process, so when P10 runs after P4–P9 the
    parse is already done and this pass is regex work over cached bodies.
    Resolution is name-based, which can only over-approximate the call
    set: that direction suppresses findings rather than inventing them.
    """
    info = {}
    for src in _src_files(root):
        try:
            text = src.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        for name, params, line, body, cl in _iter_functions(text):
            if not name:
                continue
            rec = info.get(name)
            if rec is None:
                rec = info[name] = {'auth': False, 'priv': False,
                                    'calls': set()}
            if _AUTH_API.search(cl):
                rec['auth'] = True
            if _P10_PRIV_OP.search(cl):
                rec['priv'] = True
            # callee names only — argv-length bodies would blow memory on
            # a full platform tree
            rec['calls'].update(re.findall(r'\b(\w+)\s*\(', cl))
    return info


def _p10_reach(info, start, depth=3):
    """Does the bounded call closure of `start` contain an auth call and a
    privileged operation? Two booleans, no path reconstruction."""
    has_auth = has_priv = False
    seen = {start}
    frontier = {start}
    for _ in range(depth):
        nxt = set()
        for f in frontier:
            rec = info.get(f)
            if not rec:
                continue
            has_auth = has_auth or rec['auth']
            has_priv = has_priv or rec['priv']
            nxt |= (rec['calls'] - seen)
        seen |= nxt
        frontier = nxt
        if not nxt:
            break
    return has_auth, has_priv


def _p10_framework_gated(text: str, handler: str) -> bool:
    """Is `handler` authorized by the IPC framework rather than by its body?

    OpenHarmony stubs declare authorization next to the dispatch entry, so a
    handler that never mentions a permission can still be gated:

        memberFuncMap_[CMD_NM_ADD_STATIC_ARP] = {
            &NetConnServiceStub::OnAddStaticArp, {Permission::CONNECTIVITY_INTERNAL}};

    and the neighbouring idiom gates a whole list of codes on caller identity:

        const std::vector<uint32_t> SYSTEM_CODE{…};
        if (std::find(SYSTEM_CODE…)) { if (!IsSystemCaller()) return …NOT_SYSTEM_CALL; }

    Neither is visible from the handler body, which is why netmanager_base
    alone produced 15 `P10_missing_authz` findings for handlers that are in
    fact protected. An entry with an EMPTY `{}` list is not a gate — that is
    how `CMD_NM_SET_PROXY_MODE` is declared, and it is covered by SYSTEM_CODE
    instead, so the two checks have to be independent.
    """
    h = re.escape(handler)
    for m in re.finditer(rf'&\s*[\w:]+::{h}\s*,\s*\{{([^}}]*)\}}\s*;?', text):
        if m.group(1).strip():
            return True                  # per-code permission declared
    # uid gate: the file keeps a code list and asks the framework for the
    # caller's identity on every request
    if re.search(r'IsSystemCaller\s*\(|IsSystemApp\s*\(', text) and \
       re.search(r'\bSYSTEM_CODE\w*\b', text):
        return True
    return False


def scan_p10(root):
    out = []
    reach = _p10_prepass(root)
    for src in _src_files(root):
        rel = str(src.relative_to(root))
        try:
            text = src.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        if _P10_TEST_PATH.search(rel.replace(os.sep, '/')):
            continue            # test scaffolding is not shipped surface
        # cheap prefilter: a file with none of these tokens cannot host an
        # entry point, and one with none of the auth hints cannot host a
        # permission check either (keeps the whole-tree extra pass affordable)
        if not any(t in text for t in (
                'RemoteRequest', 'Dispatch', 'IoCommand', 'InterfaceToken',
                'HandleRequest', 'ProcessRequest', 'OnMessage',
                'OnReceiveRequest',
                'AccessToken', 'CheckPermission', 'VerifyPermission',
                'EnforcePermission', 'CheckCallingPermission',
                'IsSystemApp', 'CheckPrivilege', 'CheckAuthz', 'VerifyAuthz')):
            continue
        funcs = list(_iter_functions(text))
        if not funcs:
            continue
        # a void callee has no verdict to discard (see _p10_void_callees)
        void_callees = _p10_void_callees(text)
        # file-scoped facts: which functions consult a permission API
        auth_funcs = {wname for wname, _p, _l, _b, wcl in funcs
                      if _AUTH_API.search(wcl)}
        file_has_auth = bool(auth_funcs)
        emitted_missing = 0
        for name, params, line, body, cl in funcs:
            def _ln(offset):
                # newlines survive comment/string masking in order, so a
                # newline count over the cleaned body is line-accurate
                return line + cl.count('\n', 0, offset)

            # Shapes 1 and 2 both require a permission call in THIS
            # function. Gating on that first turns the per-function `if`
            # walk (the same expensive nested-quantifier scan P6 runs)
            # from "every function in the tree" into "the few hundred
            # functions that actually consult AccessToken" — the
            # difference between a 3× and a 1.1× pipeline cost.
            has_auth_here = bool(_AUTH_API.search(cl))

            # --- shape 0: the check reads the WRONG token ---
            # VerifyAccessToken(GetSelfTokenID(), perm) asks "does *this
            # process* hold the permission", not "does the caller". Every
            # caller then passes, which is a privilege check that always
            # succeeds — CWE-863. Only token-taking APIs are inspected;
            # CheckPermission(perm) takes a permission NAME, not a token.
            #
            # Except under a `napi/` directory: a NAPI module is loaded into
            # the CALLING application's process, so there the self token IS
            # the caller's token and the check is written the only way it
            # can be. All five remaining findings on the whole tree were
            # this shape (security_dlp_permission_service
            # `napi_dlp_connection_plugin.cpp` ×4, `napi_dlp_permission.cpp`
            # ×1).
            napi_surface = _NAPI_PATH.search(rel.replace(os.sep, '/')) is not None
            for m in (_AUTH_TOKEN_API.finditer(cl)
                      if has_auth_here and not napi_surface else ()):
                # the token argument is itself a call — GetSelfTokenID() —
                # so a flat [^,()]+ capture cannot reach it; split on the
                # top-level comma instead
                arg = (_nth_argument(cl, m.end() - 1, 0) or '').strip()
                if not re.search(r'GetSelf(?:Token|Uid)\w*', arg, re.I):
                    continue
                if re.search(r'GetCalling|IPCSkeleton', cl):
                    continue        # correct caller-side API present too
                f = Finding(
                    _fid("P10S", rel, _ln(m.start()), name),
                    "P10_self_token", "high", rel, _ln(m.start()),
                    name, arg.strip()[:40], "CWE-863",
                    f"{name}() verifies the permission against its OWN "
                    f"token ({arg.strip()}) instead of the caller's: the "
                    f"check passes for every caller",
                    trigger_hint="call the interface from an unprivileged "
                                 "process; the check still returns granted")
                out.append(score_finding(f, body, cl, params))

            # --- shape 2: check present, failure branch does not abort ---
            for m in (re.finditer(
                    r'if\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*', cl)
                    if has_auth_here else ()):
                cond = m.group(1)
                if not _AUTH_API.search(cond):
                    continue
                if not _p10_denial_condition(cond):
                    continue
                block = _p6_block_span(cl, m.end() - 1)
                if not block:
                    continue
                inner = cl[block[0]:block[1]]
                if _ABORT_KW.search(inner):
                    continue        # really aborts: check is effective
                if _FAIL_LATCH.search(inner):
                    # latches a failure code the caller must honour; the
                    # denial itself is not swallowed
                    continue
                if not _LOG_CALL.search(inner):
                    continue        # some other handler: unknown, stay quiet
                api = _AUTH_API.search(cond)
                f = Finding(
                    _fid("P10L", rel, _ln(m.start()), name),
                    "P10_log_only_auth", "high", rel, _ln(m.start()),
                    name, api.group(0).rstrip('(').strip(), "CWE-863",
                    f"Permission check in {name}() logs but does not abort "
                    f"(denied callers continue into the handler)",
                    trigger_hint="call a privileged interface without the "
                                 "required permission")
                out.append(score_finding(f, body, cl, params))

            # --- shape 1: permission result discarded ---
            for m in (_AUTH_API.finditer(cl) if has_auth_here else ()):
                open_paren = m.end() - 1
                end = _call_span_end(cl, open_paren)
                if end < 0:
                    continue
                before = cl[:m.start()].rstrip()
                after = cl[end:].lstrip()
                if not after.startswith(';'):
                    continue        # used in an expression / condition
                if before and before[-1] not in ';{}':
                    continue        # assigned or returned — result consumed
                api = m.group(0).rstrip('(').strip()
                if api in void_callees:
                    continue        # no return value to enforce
                f = Finding(
                    _fid("P10U", rel, _ln(m.start()), name),
                    "P10_unchecked_auth", "high", rel, _ln(m.start()),
                    name, api, "CWE-252",
                    f"{api}() result discarded in {name}(): the caller's "
                    f"permission is never enforced",
                    trigger_hint="invoke the interface with any/zero permission")
                out.append(score_finding(f, body, cl, params))

            # --- shape 3: dispatch entry / handler, no check on the path ---
            # Two entry shapes qualify: the dispatcher itself, and the
            # request handler one level below it (OH may put the gate in
            # either half). Both must actually perform a privileged
            # operation — a pure forwarder proves nothing.
            as_entry = (_p10_is_entry(name, cl, params, rel)
                        and _p10_is_stub_context(name, rel, cl))
            as_handler = _p10_is_handler(name, params, cl, rel)
            if not (as_entry or as_handler):
                continue
            # bounded call closure: does the path this entry fronts reach a
            # privileged operation, and does it consult a permission API
            # anywhere on the way?
            reach_auth, reach_priv = _p10_reach(reach, name)
            if not reach_priv:
                continue        # nothing privileged behind this entry
            if emitted_missing >= 2:
                continue        # one file rarely hosts several independent entries
            if reach_auth:
                continue        # some function on the path checks
            if _AUTH_API.search(cl):
                continue        # this function checks for itself
            calls_wrapper = any(re.search(rf'\b{re.escape(w)}\s*\(', cl)
                                for w in auth_funcs)
            if calls_wrapper:
                continue        # delegates to a same-file checking helper
            if _p10_framework_gated(text, name):
                continue        # the stub framework checks, not the handler
            kind = "Dispatch entry" if as_entry else "Request handler"
            if file_has_auth:
                scope = "entry-scope"
                desc = (f"{kind} {name}() performs no permission "
                        f"check of its own, although the file consults a "
                        f"permission API elsewhere (may delegate)")
            else:
                scope = "file-scope"
                desc = (f"{kind} {name}() and its whole file perform "
                        f"no permission check: privileged operations reachable "
                        f"without authorization")
            f = Finding(
                _fid("P10M", rel, line, name),
                "P10_missing_authz", "medium", rel, line, name, scope,
                "CWE-862", desc,
                trigger_hint=f"reach {name}() through the IPC surface "
                             f"without holding the required permission")
            out.append(score_finding(f, body, cl, params))
            emitted_missing += 1
    return out


# ---------------------------------------------------------------------------
# P11 — logic-defect family (2026-12-01)
#
# 赛题 "三.2" also lists 逻辑漏洞, which 表 2-2 marked "not covered (needs
# business semantics)". Full business-logic reasoning does need intent,
# but three logic-error shapes are decidable from structure alone and are
# the ones that actually produce security impact:
#   P11_toctou       check-then-use on the same path        CWE-367
#   P11_cmp_bypass   comparison length from one operand     CWE-697
#   P11_off_by_one   index equal to the allocation count    CWE-193
# Each is a two-site relation inside one function, which is why it can
# be proven rather than guessed.
# ---------------------------------------------------------------------------

_P11_STAT_PRED = re.compile(
    r'\b(?:access|stat|lstat|fstatat|faccessat|accessat)\s*\(\s*'
    r'([A-Za-z_]\w*)(?:\s*(?:\.|->)\s*c_str\s*\(\s*\))?\s*[,)]')

# Only privileged follow-ups count. A read-open after access() is not a
# security boundary — the open is the real gate, so a race merely changes
# which file the process reads. The boundary is crossed when the post-check
# action writes, deletes, retargets or executes. `openat`/`fstatat` are
# deliberately absent: their first argument is a directory fd, not a path,
# so matching them compares an fd and reports hardened code as vulnerable
# (rdb_recover_manager RemoveDirEntrySafely: AT_SYMLINK_NOFOLLOW + O_NOFOLLOW).
# Only follow-symlink sinks count. unlink/remove/rmdir are absent because
# they act on the link itself, never on what it points at — racing one
# changes which entry disappears from a directory the attacker could
# already modify, so no privilege is crossed. rdb_recover_manager
# CleanDbLeftoverFiles is exactly this: lstat + S_ISLNK + unlink, with a
# comment saying so, and an earlier build reported it as vulnerable.
_P11_SINK_RX = (
    (re.compile(r'\bcreat\s*\(\s*([A-Za-z_]\w*)'), 'creat'),
    (re.compile(r'\btruncate\s*\(\s*([A-Za-z_]\w*)'), 'truncate'),
    (re.compile(r'\b(?:chmod|chown|lchown|fchmodat|fchownat)\s*\(\s*([A-Za-z_]\w*)'), 'chmod'),
    (re.compile(r'\brename\s*\(\s*([A-Za-z_]\w*)'), 'rename'),
    (re.compile(r'\b(?:system|popen|execv\w*|execl\w*)\s*\(\s*([A-Za-z_]\w*)'), 'exec'),
)
# Flags that close the race outright: O_NOFOLLOW pins the object identity
# the check saw, O_EXCL makes creation atomic.
_P11_SAFE_FLAGS = re.compile(r'O_NOFOLLOW|O_EXCL|O_PATH|O_DIRECTORY')
_P11_WRITE_FLAGS = re.compile(r'O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND')

# The bypass shape: the length argument is derived from ONE operand, so
# the comparison stops at the shorter of the two. `strncmp(input, expect,
# strlen(input))` accepts the empty string for any expected value.
_P11_ASYM_CMP = re.compile(
    r'\b(strncmp|strncasecmp|strnicmp|_strnicmp|memcmp|wcsncmp|memcmp_s)\s*'
    r'\(\s*(\w+)\s*,\s*(\w+)\s*,\s*(strlen|wcslen|sizeof)\s*\(\s*(\w+)\s*\)')

_P11_ALLOC = re.compile(
    r'\b(\w+)\s*=\s*(?:\([^;()]*\)\s*)?'
    r'(?:malloc|calloc|MemAlloc|mallocz|av_malloc|new)\s*\(([^;{}]*)\)\s*;')

_P11_SIZE_WORDS = {'sizeof', 'NULL', 'nullptr', 'unsigned', 'signed', 'int',
                   'char', 'void', 'long', 'short', 'const', 'uint8_t',
                   'uint16_t', 'uint32_t', 'int32_t', 'size_t', 'true', 'false'}


def _p11_priv_sinks(cl: str):
    """[(var, offset, kind)] — privileged follow-ups on a path inside one
    function, already filtered down to the shapes where a race matters."""
    out = []
    for m in re.finditer(
            r'\bopen\s*\(\s*([A-Za-z_]\w*)'
            r'(?:\s*(?:\.|->)\s*c_str\s*\(\s*\))?\s*,\s*', cl):
        open_paren = cl.find('(', m.start())
        end = _call_span_end(cl, open_paren) if open_paren >= 0 else -1
        args = cl[m.end():end] if end > 0 else ''
        if _P11_SAFE_FLAGS.search(args):
            continue            # no-follow / exclusive: race already closed
        if not _P11_WRITE_FLAGS.search(args):
            continue            # read-only open: check is not the boundary
        out.append((m.group(1), m.start(), 'write-open'))
    for rx, kind in _P11_SINK_RX:
        for m in rx.finditer(cl):
            out.append((m.group(1), m.start(), kind))
    return out


def scan_p11(root):
    out = []
    for src in _src_files(root):
        rel = str(src.relative_to(root))
        try:
            text = src.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        # prefilter: all three shapes need one of these tokens
        if not any(t in text for t in ('access', 'stat(', 'lstat', 'fopen',
                                       'strncmp', 'memcmp', 'malloc',
                                       'calloc', 'MemAlloc')):
            continue
        for name, params, line, body, cl in _iter_functions(text):
            def _ln(offset):
                return line + cl.count('\n', 0, offset)

            # --- TOCTOU: predicate on a path, then a privileged use ---
            preds = {}
            if 'access' in cl or 'stat' in cl:
                for m in _P11_STAT_PRED.finditer(cl):
                    preds.setdefault(m.group(1), m.start())
            sinks = _p11_priv_sinks(cl) if preds else ()
            for var, p_pos in preds.items():
                hit = None
                for svar, s_pos, kind in sinks:
                    if svar == var and s_pos > p_pos:
                        hit = (svar, s_pos, kind)
                        break
                if not hit:
                    continue
                svar, s_pos, kind = hit
                f = Finding(
                    _fid("P11T", rel, _ln(s_pos), var),
                    "P11_toctou", "medium", rel, _ln(s_pos),
                    name, var, "CWE-367",
                    f"'{var}' is checked at line {_ln(p_pos)} then used "
                    f"for a privileged '{kind}' without an atomic "
                    f"handle: the path can be swapped between the two",
                    trigger_hint=f"replace or symlink '{var}' between the "
                                 f"predicate and the {kind}")
                out.append(score_finding(f, body, cl, params))

            # --- asymmetric comparison: evidence stops at the short side ---
            for m in (_P11_ASYM_CMP.finditer(cl)
                      if ('ncmp' in cl or 'memcmp' in cl) else ()):
                fn, a1, a2, kind, lvar = m.group(1), m.group(2), \
                    m.group(3), m.group(4), m.group(5)
                # pointer vars are needed only for the sizeof() shape, and
                # _p6_pointer_vars walks the whole body — compute lazily
                ptr_vars = _p6_pointer_vars(params, cl) if kind == 'sizeof' else ()
                # strncmp(x, y, strlen(x)) compares only x's length: an
                # empty x satisfies every y. Dangerous when x is the
                # caller-supplied side (a parameter).
                #
                # Not dangerous when x is a compile-time constant macro:
                # `strncmp(CMD_IDLE, line, strlen(CMD_IDLE))` is the CORRECT
                # spelling (the length of a literal), so the shape only
                # matters when the left operand is a runtime value. Without
                # this the whole curl tests/server family (CMD_AUTH_REQUIRED,
                # CMD_STREAM, CMD_CONNECTIONMONITOR…) reported as bypasses.
                # ...and not when x is a local pointer bound to a literal:
                # curl's `static const char *if_prefix = "if!";` is followed
                # by `strncmp(if_prefix, dev, strlen(if_prefix))`, which
                # compares exactly the three bytes it means to.
                is_const_lhs = (bool(re.fullmatch(r'[A-Z][A-Z0-9_]{2,}', a1))
                                or bool(re.search(
                                    rf'\b{re.escape(a1)}\s*=\s*[LuU8]*"', cl)))
                asymmetric = (kind in ('strlen', 'wcslen') and lvar == a1
                              and not is_const_lhs)
                undersized = (kind == 'sizeof' and lvar in ptr_vars)
                if not (asymmetric or undersized):
                    continue
                why = (f"length taken from the first operand '{lvar}'"
                       if asymmetric else
                       f"sizeof() on pointer '{lvar}' compares the address "
                       f"width, not the data")
                f = Finding(
                    _fid("P11C", rel, _ln(m.start()), f"{fn}_{a1}"),
                    "P11_cmp_bypass", "medium", rel, _ln(m.start()),
                    name, f"{fn}:{lvar}", "CWE-697",
                    f"{fn}() in {name}(): {why} — "
                    f"comparison can be satisfied by a shorter value",
                    trigger_hint=f"pass a value shorter than '{lvar}' and "
                                 f"equal to its prefix")
                out.append(score_finding(f, body, cl, params))

            # --- off-by-one: index equal to the allocated element count ---
            for am in (_P11_ALLOC.finditer(cl)
                       if ('alloc' in cl or 'new' in cl) else ()):
                var, size_expr = am.group(1), am.group(2)
                if re.search(r'\+\s*1\b', size_expr):
                    continue        # the +1 is exactly the guard
                idents = {i for i in re.findall(r'\b([A-Za-z_]\w*)\b', size_expr)
                          if i not in _P11_SIZE_WORDS}
                if not idents or var in idents:
                    continue
                tail = cl[am.end():]
                for ident in sorted(idents):
                    um = re.search(
                        rf'\b{re.escape(var)}\s*\[\s*{re.escape(ident)}\s*\]', tail)
                    if not um:
                        continue
                    off = am.end() + um.start()
                    f = Finding(
                        _fid("P11O", rel, _ln(off), ident),
                        "P11_off_by_one", "medium", rel, _ln(off),
                        name, ident, "CWE-193",
                        f"'{var}' is allocated for '{ident}' elements and "
                        f"then indexed at [{ident}] — one past the end",
                        trigger_hint=f"make '{ident}' the exact element count "
                                     f"(no spare slot)")
                    out.append(score_finding(f, body, cl, params))
                    break
    return out


# ---------------------------------------------------------------------------
# PoC templates (unchanged from v2, using confidence-filtered generation)
# ---------------------------------------------------------------------------
_POC = {
"P1_null_len": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function}
 * Trigger: {trigger_hint} */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
int main(int c, char **v) {{
    if (c != 2) return 2;
    void *lib = dlopen(v[1], RTLD_NOW); if (!lib) return 3;
    printf("P1: malformed -> {function}\\n"); return 0;
}}''',
"P4_unbounded_copy": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function}
 * size variable: {struct_type} */
#include <stdio.h>
#include <string.h>
int main(void) {{
    char small[8]; char big[256]; memset(big,'A',255);
    printf("P4: unbounded copy size={struct_type}\\n"); return 0;
}}''',
"P5_stack_overflow": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function} */
#include <stdio.h>
#include <string.h>
int main(void) {{
    char in[4096]; memset(in,'A',4095); in[4095]=0;
    printf("P5: {struct_type}\\n"); return 0;
}}''',
"P6_null_deref": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function} */
#include <stdio.h>
#include <stddef.h>
int main(void) {{ printf("P6: {function}(NULL)\\n"); return 0; }}''',
"P7_alloc_overflow": '''#include <stdio.h>
#include <stdint.h>
int main(void) {{ printf("P7: {function}({struct_type}=SIZE_MAX/8)\\n"); return 0; }}''',
"P8_use_after_free": '''#include <stdio.h>
int main(void) {{ printf("P8: {function}() UAF '{struct_type}'\\n"); return 0; }}''',
"P9_format_string": '''#include <stdio.h>
int main(void) {{ char *f="%n%n%n"; printf("P9: {function}(f)\\n"); return 0; }}''',
"P10_missing_authz": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function}
 * Trigger: {trigger_hint}
 *
 * Shape (no live target required): issue a marshalled request to the
 * dispatch entry while holding NO permission. Expected defect signal:
 * the handler proceeds past the entry instead of returning a permission
 * denial — i.e. the reply carries real data rather than an error code.
 * Run against a real service with tools/validation_cases drivers; the
 * assertion is "entry completed" (rc == NO_ERROR), not a crash. */
#include <stdint.h>
#include <stdio.h>
int main(void) {{
    printf("{pattern}: reach {function}() with zero permission\\n");
    printf("expected defect: handler runs, no PERMISSION_DENIED\\n");
    return 0;
}}''',
"P10_log_only_auth": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function}
 * Trigger: {trigger_hint}
 *
 * Shape: drive the interface WITHOUT '{struct_type}' permission. The
 * entry logs the denial and falls through, so the observable proof is a
 * successful operation plus a denial line in hilog — not a crash. */
#include <stdio.h>
int main(void) {{
    printf("{pattern}: call {function}() without {struct_type}\\n");
    printf("expected defect: hilog denial followed by normal completion\\n");
    return 0;
}}''',
"P10_unchecked_auth": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function}
 * Trigger: {trigger_hint}
 *
 * Shape: call the interface with a caller token that lacks the required
 * permission. Because {struct_type}()'s return value is discarded, the
 * permission state never reaches the control flow. */
#include <stdio.h>
int main(void) {{
    printf("{pattern}: {struct_type}() result discarded in {function}()\\n");
    printf("expected defect: operation succeeds for an unprivileged caller\\n");
    return 0;
}}''',
"P10_self_token": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function}
 * Trigger: {trigger_hint}
 *
 * Shape: the check asks "does this process hold the permission" instead
 * of "does the caller". Any caller therefore passes whenever the service
 * itself is privileged — which a system service always is. */
#include <stdio.h>
int main(void) {{
    printf("{pattern}: {function}() verifies against "
           "{struct_type} instead of the caller token\\n");
    printf("expected defect: granted==1 for a caller holding no permission\\n");
    return 0;
}}''',
"P11_toctou": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function}
 * Trigger: {trigger_hint}
 *
 * Shape (self-contained, reproduces the race without a target binary):
 * the pattern under test is "predicate then open" on one path. Race the
 * two steps with a swapper and observe the use of the replacement. */
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
int main(void) {{
    const char *victim = "/tmp/{struct_type}_poc_victim";
    const char *swap   = "/tmp/{struct_type}_poc_swap";
    struct stat st;
    printf("{pattern}: racing access('%s') against open('%s')\\n", victim, victim);
    /* the check the program trusts */
    if (access(victim, R_OK) != 0) {{ printf("no victim file\\n"); return 0; }}
    /* attacker window: replace the checked path before the open */
    (void)rename(swap, victim);
    int fd = open(victim, O_RDONLY);
    printf("opened %s -> fd=%d (this is the post-check object)\\n", victim, fd);
    if (fd >= 0) close(fd);
    return 0;
}}''',
"P11_cmp_bypass": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function}
 * Trigger: {trigger_hint}
 *
 * Shape: reproduce the asymmetric comparison in isolation. The length
 * comes from the first operand, so an empty/shorter first operand
 * satisfies any expected value. */
#include <stdio.h>
#include <string.h>
int main(void) {{
    const char *expected = "REQUIRED_SECRET_VALUE";
    const char *attacker = "";           /* shorter than expected */
    int taken = strncmp(attacker, expected, strlen(attacker)) == 0;
    printf("{pattern}: strncmp(attacker, expected, strlen(attacker)) = %d\\n", taken);
    printf("expected defect: taken==1 although attacker != expected\\n");
    return 0;
}}''',
"P11_off_by_one": '''/* Auto-PoC: {pattern} {cwe} conf={confidence}% {file}:{line} {function}
 * Trigger: {trigger_hint}
 *
 * Shape: allocate exactly '{struct_type}' elements and touch index
 * '{struct_type}' — the byte past the end. ASan reports the write. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {{
    size_t count = 8;
    char *p = (char *)malloc(count);
    if (!p) return 2;
    memset(p, 'A', count);
    p[count] = 0;                        /* one past the end */
    printf("{pattern}: wrote p[%zu] into a %zu-byte block\\n", count, count);
    free(p);
    return 0;
}}''',
}
_POC["P2_truncation"] = _POC["P1_null_len"]
_POC["P3_nested_deref"] = _POC["P1_null_len"]

def generate_poc(f, out_dir):
    tpl = _POC.get(f.pattern)
    if not tpl: return ""
    sid = re.sub(r'[^a-zA-Z0-9_]', '_', f.finding_id)[:40]
    # hash suffix: long finding_ids sharing the first 40 sanitized
    # characters used to overwrite each other's PoC files (audit B4)
    digest = hashlib.sha256(f.finding_id.encode('utf-8')).hexdigest()[:8]
    name = f"poc_{f.pattern}_{sid}_{digest}.c"
    (out_dir / name).write_text(tpl.format(
        pattern=f.pattern, cwe=f.cwe, confidence=f.confidence,
        file=f.file, line=f.line,
        function=f.function or "target", struct_type=f.struct_type or "buf",
        trigger_hint=f.trigger_hint or "see desc"), encoding='utf-8')
    return name


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------
SCANNERS = [
    ("P1", scan_p1, "cj"), ("P2", scan_p2, "cj"), ("P3", scan_p3, "cj"),
    ("P4", scan_p4, "gen"), ("P5", scan_p5, "gen"), ("P6", scan_p6, "gen"),
    ("P7", scan_p7, "gen"), ("P8", scan_p8, "gen"), ("P9", scan_p9, "gen"),
    ("P10", scan_p10, "gen"), ("P11", scan_p11, "gen"),
]

# Joern CPG findings (J4/J6/J8) → pipeline Finding conversion table
JOERN_PATTERN_MAP = {
    "J4": ("J4_unbounded_copy", "high", "CWE-120"),
    "J6": ("J6_null_deref", "medium", "CWE-476"),
    "J8": ("J8_use_after_free", "high", "CWE-416"),
}


def _convert_joern_findings(joern_findings) -> list:
    """JoernFinding → Finding (confidence carried over from the CPG query)."""
    out = []
    for j in joern_findings:
        pname, sev, cwe = JOERN_PATTERN_MAP.get(
            j.pattern, (f"{j.pattern}_joern", "medium", "CWE-Other"))
        fid = re.sub(r'[^a-zA-Z0-9_]', '_', f"{pname}_{j.file}_{j.line}")[:80]
        out.append(Finding(
            finding_id=fid, pattern=pname, severity=sev,
            file=j.file, line=j.line, function=j.function or "",
            struct_type="", cwe=cwe,
            description=f"[Joern CPG] {j.detail}",
            trigger_hint="path-sensitive CPG query hit",
            confidence=max(0, min(100, int(j.confidence))),
            confidence_factors="Joern CPG query (path-sensitive)",
        ))
    return out


# Directory names that never carry product source. Pruned while walking, not
# filtered after: a whole-tree scan holds 509 shallow clones, and every
# scanner walking their .git object stores again is pure waste — the walk
# happens fifteen times per repository.
_SKIP_DIRS = frozenset({
    '.git', '.svn', '.hg', '.repo', '.gitmodules', 'node_modules',
    '__pycache__', '.ccache', '.cache', 'oh_modules',
})


@lru_cache(maxsize=24)
def _walk_cached(root_str, suffixes):
    """One directory walk per (root, extension set).

    Fifteen scanners each enumerate the same tree; on a whole-tree scan that
    is 509 repositories walked fifteen times over. The filesystem does not
    change during a run, so the listing is cached and cleared by `run()`."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root_str):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in filenames:
            if fn.endswith(suffixes):
                out.append(Path(dirpath) / fn)
    return tuple(out)


def _walk_files(root, suffixes):
    """Yield source files under `root` with the given suffixes, pruning
    VCS and build-cache directories. `root.rglob` cannot prune, so a tree
    of shallow clones pays for every .git store on every scanner."""
    return _walk_cached(str(Path(root)), tuple(suffixes))


def _src_files(root):
    """Every .c/.cpp under `root` — the input of the pattern scanners."""
    return list(_walk_files(root, ('.c', '.cpp')))


def _cpp_files(root):
    return list(_walk_files(root, ('.cpp',)))


# Directories whose sources OpenHarmony builds into test-only GN targets
# (`ohos_unittest`, `ohos_fuzztest`, `ohos_moduletest`) — they never enter
# `ohos_images`. Matched by whole path segment lowercased, never by substring:
# `contest_parser.c` is product code, `test/`, `unittest/`, `fuzztest/` are not.
_TEST_CODE_DIRS = frozenset({
    'test', 'tests', 'testing', 'unittest', 'unittests', 'moduletest',
    'systemtest', 'fuzztest', 'fuzz', 'fuzzer', 'perftest', 'benchmark',
    'testcases', 'testcase', 'testtools', 'test_utils', 'mock', 'mocks',
})


# Documentation samples, not shipped binaries. `applications_app_samples`
# is teaching material and contains anti-patterns ON PURPOSE: its
# `ChildProcess::RequestExit` is literally
#
#     int *ptr = nullptr;
#     *ptr = 1;                 // “mock child proces crash generate signal”
#
# so a null deref there is the lesson, not a defect. Demoted exactly like
# test-only sources, and counted separately so the number is auditable.
_SAMPLE_CODE_DIRS = frozenset({
    'sample', 'samples', 'app_samples', 'docsample', 'codelab',
})


# OpenHarmony names its unit tests `<subject>_test.cpp` and keeps them in the
# same directory as the code under test, so the DIRECTORY says "product"
# while the FILE says "built into ohos_unittest". `rs_dirty_rects_dfx.cpp`
# and `rs_dirty_rects_dfx_test.cpp` sit side by side in graphic_2d.
_TEST_FILE_SUFFIX = re.compile(r'_(?:test|unittest|fuzztest|moduletest)$', re.I)
_TEST_FILE_PREFIX = re.compile(r'^(?:test|unittest|fuzztest)_', re.I)


def _is_test_file(rel_path: str) -> bool:
    stem = re.split(r'[\\/]+', rel_path)[-1].rsplit('.', 1)[0]
    return bool(_TEST_FILE_SUFFIX.search(stem) or _TEST_FILE_PREFIX.match(stem))


def _code_kind(rel_path: str, repo_path: str = '') -> str:
    """'test' when the file sits under a test-only directory, else 'product'.

    `repo_path` is where the repository sits inside the checkout (e.g.
    `test/xts/acts`). A whole-tree scan makes it load-bearing: `xts_acts` is
    entirely test code, but every path inside it is relative to the repo
    root, so the `test/` segment is only visible in the repository's own
    location. Scanning one repository at a time hides this; scanning the
    tree does not."""
    if _is_test_file(rel_path):
        return 'test'
    parts = [p for p in re.split(r'[\\/]+', repo_path) if p]
    parts += re.split(r'[\\/]+', rel_path)
    if len(parts) < 2:          # a file at the tree root is product code
        return 'product'
    dirs = [p.lower() for p in parts[:-1]]
    if any(p in _TEST_CODE_DIRS for p in dirs):
        return 'test'
    if any(p in _SAMPLE_CODE_DIRS for p in dirs):
        return 'sample'
    return 'product'


# Whole-file platform wrapping: openssl keeps one implementation of each
# portability layer per OS and `#ifdef`s the entire body —
# `crypto/dso/dso_vms.c` opens with `#ifdef OPENSSL_SYS_VMS` at line 12 and
# closes at EOF; `apps/lib/vms_term_sock.c` does the same with `__VMS`.
# Nothing in those files is compiled for an ELF target, so a defect there is
# evidence about OpenVMS, not about the shipped binary. Detected from the
# guard rather than the file name, and demoted (not dropped) the same way
# test-only sources are.
_PLATFORM_GATE = re.compile(
    r'^\s*#\s*if(?:def|\s+defined)?\s*\(?\s*('
    r'OPENSSL_SYS_VMS|__VMS|OPENSSL_SYS_WINDOWS|_WIN32|_WIN64|WIN32'
    r'|_MSC_VER|__APPLE__|OPENSSL_SYS_MACOSX|__sun|_AIX'
    r'|__FreeBSD__|__NetBSD__|__OpenBSD__)\b')
_PP_IF = re.compile(r'^\s*#\s*if(?:n?def|\s+defined)?\b')
_PP_ENDIF = re.compile(r'^\s*#\s*endif\b')


def _platform_gate(text: str):
    """The platform macro wrapping this whole file, or None.

    Requires the guard to open at depth 1 and be the last `#if` closed in the
    file, with nothing but comments after it — a guard around one function
    says the function is conditional, not that the file is another platform's.
    """
    lines = text.split('\n')
    depth = 0
    gate = None
    gate_close = None
    for i, ln in enumerate(lines):
        if _PP_IF.match(ln):
            depth += 1
            if gate is None and depth == 1:
                m = _PLATFORM_GATE.match(ln)
                if m:
                    gate = m.group(1)
        elif _PP_ENDIF.match(ln):
            if gate is not None and depth == 1 and gate_close is None:
                gate_close = i
            depth = max(0, depth - 1)
    if gate is None or gate_close is None:
        return None
    for ln in lines[gate_close + 1:]:
        s = ln.strip()
        if s and not s.startswith(('/*', '*', '//')):
            return None
    return gate


def _platform_of(source_root, rel, cache):
    """Cached `_platform_gate` for one file of the scanned tree."""
    if rel not in cache:
        try:
            text = (Path(source_root) / rel).read_text(encoding='utf-8',
                                                       errors='replace')
            cache[rel] = _platform_gate(text)
        except OSError:
            cache[rel] = None
    return cache[rel]


def run(source_root: Path, output_dir: Path, min_confidence: int = 0,
        joern: bool = False, progress=None,
        min_provability: str = "T3", origin: str = "openharmony",
        repo_path: str = "") -> dict:
    """Run the full pipeline. ``progress(phase, detail)`` is an optional
    observer (webapp/CI friendly): called with coarse phases
    (surface/callgraph/layer/cross_uaf/joern/report) and never interrupts
    the scan when it raises."""
    source_root = Path(source_root)
    _walk_cached.cache_clear()      # the tree may have changed since last run
    def _emit(phase, detail=""):
        if progress is None:
            return
        try:
            progress(phase, detail)
        except Exception:
            pass
    if not source_root.is_dir():
        raise ValueError('Source directory does not exist')
    if not 0 <= min_confidence <= 100:
        raise ValueError('Confidence must be between 0 and 100')
    if origin not in ('openharmony', 'third_party'):
        raise ValueError('origin must be openharmony or third_party')
    input_errors = []
    source_hashes = {}
    def walk_error(error):
        input_errors.append({'phase': 'enumeration', 'error': str(error)})
    for folder, dirs, names in os.walk(source_root, onerror=walk_error):
        dirs[:] = [d for d in dirs if not (Path(folder) / d).is_symlink()]
        for name in names:
            path = Path(folder) / name
            if path.suffix not in ('.c', '.cpp'):
                continue
            try:
                if path.is_symlink():
                    raise ValueError('Symbolic source link is not supported')
                raw = path.read_bytes()
                raw.decode('utf-8')
                source_hashes[str(path.relative_to(source_root))] = hashlib.sha256(raw).hexdigest()
            except (OSError, ValueError) as exc:
                input_errors.append({'file': str(path), 'error': str(exc)})
    t0 = time.time()
    _emit("surface")
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "pocs").mkdir(exist_ok=True)
    all_cpp = _cpp_files(source_root)
    all_c = list(_walk_files(source_root, ('.c',)))
    cj = [p for p in all_cpp if '/cj/' in str(p).replace(os.sep, '/')]
    has_cj = len(cj) > 0
    # Deterministic sample, closed handles, OSError-proof (a directory
    # named *.c must not kill the run before the report is written).
    sample = sorted(all_cpp + all_c)[:200]
    sampled_lines = 0
    for p in sample:
        try:
            with p.open('rb') as fh:
                sampled_lines += sum(1 for _ in fh)
        except OSError:
            continue
    total_lines = sampled_lines
    if len(all_cpp + all_c) > 200:
        total_lines = sampled_lines * len(all_cpp + all_c) // 200

    # Build call graph for cross-function analysis
    t_cg = time.time()
    _emit("callgraph")
    cg = CallGraph()
    cg.build(source_root)
    cg_time = time.time() - t_cg

    # Run scanners (P6 uses call graph for cross-function filtering)
    findings = []
    executed = []
    suppressed = []          # every access that did NOT become a finding + why
    for pid, scanner, scope in SCANNERS:
        if scope == "cj" and not has_cj: continue
        _emit("layer", pid)
        try:
            if pid == "P6":
                results = scanner(source_root, call_graph=cg, _suppressed=suppressed)
            elif pid in ("P4", "P8"):
                results = scanner(source_root, _suppressed=suppressed)
            else:
                results = scanner(source_root)
            findings.extend(results)
            executed.append(pid)
        except Exception as e:
            print(f"WARN {pid}: {e}", file=sys.stderr)
            input_errors.append({'phase': pid, 'error': str(e)})

    # Enrich reachability from the call graph (the field used to stay
    # "n/a" for every regex finding — audit B8)
    for f in findings:
        if f.reachability in ("", "n/a") and f.function in cg.functions:
            chain = cg.get_reachability(f.function)
            if chain:
                f.reachability = " ← ".join(chain)

    # Cross-function UAF detection (P8-Cross)
    cross_ran = False
    _emit("cross_uaf")
    try:
        from .cross_uaf import build_facts, scan_cross_uaf
        t_x = time.time()
        xfacts = build_facts(source_root)
        cross_findings = scan_cross_uaf(source_root, xfacts, _suppressed=suppressed)
        cross_time = time.time() - t_x
        findings.extend(cross_findings)
        cross_ran = True
        if cg_time == 0:
            cg_time = cross_time
        else:
            cg_time = round(cg_time + cross_time, 2)
    except Exception as e:
        print(f"WARN cross_uaf: {e}", file=sys.stderr)
        input_errors.append({'phase': 'cross_uaf', 'error': str(e)})

    # Joern CPG deep analysis (opt-in layer; requires WSL /opt/joern).
    # Degrades gracefully — never crashes the pipeline when unavailable.
    joern_info = {"enabled": bool(joern), "available": False,
                  "findings": 0, "seconds": 0.0, "error": ""}
    if joern:
        _emit("joern")
        try:
            from .joern_bridge import JoernAnalyzer
            analyzer = JoernAnalyzer(source_root, verbose=False)
            if not analyzer.is_available():
                joern_info["error"] = "joern-unavailable (WSL /opt/joern not found)"
                print("WARN joern: unavailable, continuing without CPG layer",
                      file=sys.stderr)
            else:
                t_j = time.time()
                jfindings = analyzer.run_all_queries()
                joern_info["available"] = True
                joern_info["seconds"] = round(time.time() - t_j, 2)
                joern_info["findings"] = len(jfindings)
                findings.extend(_convert_joern_findings(jfindings))
        except Exception as e:
            joern_info["error"] = f"{type(e).__name__}: {e}"
            print(f"WARN joern: {e}", file=sys.stderr)

    # Same-id duplicates (one var, several free events) keep the most
    # informative copy; distinct vars no longer collide since _fid.
    _best = {}
    for f in findings:
        k = f.finding_id
        if k not in _best or (f.confidence, len(f.description)) > \
                (_best[k].confidence, len(_best[k].description)):
            _best[k] = f
    findings = list(_best.values())

    # Fill source snippets for triage: a window around the finding line,
    # straight from the scanned tree (P6/P8 never carried snippets).
    _lines_cache = {}
    for f in findings:
        if f.source_snippet or not f.line:
            continue
        if f.file not in _lines_cache:
            try:
                _lines_cache[f.file] = (source_root / f.file).read_text(
                    encoding='utf-8', errors='replace').splitlines()
            except OSError:
                _lines_cache[f.file] = None
        lines = _lines_cache[f.file]
        if lines:
            lo, hi = max(0, f.line - 6), min(len(lines), f.line + 8)
            f.source_snippet = "\n".join(lines[lo:hi])[:1200]

    # Test-only sources are not shipped: `drivers_peripheral/test/**` and
    # `user_auth/test/unittest/**` accounted for 28 of the tree's 34 high
    # findings, every one of them a defect inside a `HWTEST_F` body or a
    # fuzz harness. Reporting them at `high` inflates the vulnerability
    # count with code that never reaches a device; dropping them loses
    # evidence. So they are classified, kept, and demoted — the summary
    # prints the split so the number that remains `high` is auditable.
    test_demoted = 0
    sample_demoted = 0
    for f in findings:
        f.code_kind = _code_kind(f.file, repo_path)
        if f.code_kind in ('test', 'sample') and f.severity in ('high', 'medium'):
            if f.severity == 'high':
                if f.code_kind == 'test':
                    test_demoted += 1
                else:
                    sample_demoted += 1
            f.severity = 'low'
            f.description += (" [test-only source: not built into ohos_images]"
                              if f.code_kind == 'test'
                              else " [sample code: documentation material, not shipped]")

    # Whole-file platform guards (`#ifdef OPENSSL_SYS_VMS` … EOF) are the
    # same kind of non-signal: the file is not compiled for this target at
    # all. Checked only for what survived the test split, so this costs one
    # read per remaining finding rather than a second pass over the tree.
    platform_demoted = 0
    platform_hits = {}
    gate_cache = {}
    for f in findings:
        if f.severity not in ('high', 'medium'):
            continue
        gate = _platform_of(source_root, f.file, gate_cache)
        if gate:
            if f.severity == 'high':
                platform_demoted += 1
            platform_hits[gate] = platform_hits.get(gate, 0) + 1
            f.severity = 'low'
            f.description += (f" [platform-exclusive source: whole file under "
                              f"#ifdef {gate}, not built for this target]")

    # Sort by confidence (descending)
    findings.sort(key=lambda f: f.confidence, reverse=True)

    # Filter by minimum confidence
    all_count = len(findings)
    # Provability census is taken on the *unfiltered* set so the report can
    # quote the funnel (T1/T2/T3 of 14,120) and the gated view (T1+T2 of
    # 1,683) from the same run.
    prov_all = {t: sum(1 for f in findings if f.provability == t)
                for t in ("T1", "T2", "T3")}
    findings = [f for f in findings if f.confidence >= min_confidence]

    # Provability gate — applies to P6 only; other families carry "" and are
    # never gated (P8 cross-function UAF etc. have their own evidence model).
    if min_provability not in _PROV_RANK:
        raise ValueError('min_provability must be one of T1/T2/T3')
    if min_provability != "T3":
        floor = _PROV_RANK[min_provability]
        findings = [f for f in findings
                    if not f.provability or _PROV_RANK[f.provability] >= floor]

    # PoC generation only for confidence >= 50
    for f in findings:
        if f.confidence >= 50:
            f.poc_file = generate_poc(f, output_dir / "pocs")

    elapsed = time.time() - t0
    pc = {}
    for f in findings: pc[f.pattern] = pc.get(f.pattern, 0) + 1
    conf_bins = {"80+": 0, "60-79": 0, "40-59": 0, "0-39": 0}
    for f in findings:
        c = f.confidence
        if c >= 80: conf_bins["80+"] += 1
        elif c >= 60: conf_bins["60-79"] += 1
        elif c >= 40: conf_bins["40-59"] += 1
        else: conf_bins["0-39"] += 1

    # Layers that actually executed (the report must not omit a layer that
    # produced findings, nor list one that did not run).
    for rel, expected_hash in source_hashes.items():
        try:
            if hashlib.sha256((source_root / rel).read_bytes()).hexdigest() != expected_hash:
                input_errors.append({'file': rel, 'error': 'Source changed during scan'})
        except OSError as exc:
            input_errors.append({'file': rel, 'error': str(exc)})
    if cross_ran:
        executed.append("P8X_cross_uaf")
    if joern_info["available"]:
        executed.append("J_joern_cpg")

    # Suppression ledger (2026-12-09): every access P6/P8 examined and did
    # NOT report, with the reason. Findings alone cannot show how much was
    # filtered, so the "governance" split in the report used to be
    # un-recomputable without re-instrumenting the scanners.
    supp_counts = {}
    if suppressed:
        for rec in suppressed:
            kind = rec.get("kind") or rec.get("reason", "?")
            key = f"{rec.get('pattern', '?')}:{kind}"
            supp_counts[key] = supp_counts.get(key, 0) + 1
        (output_dir / "suppressions.json").write_text(json.dumps({
            "tool": "WildTrace Autopilot v3",
            "timestamp": datetime.now().isoformat(),
            "total": len(suppressed),
            "by_reason": dict(sorted(supp_counts.items(), key=lambda kv: -kv[1])),
            "records": suppressed,
        }, ensure_ascii=False, indent=2), encoding='utf-8')

    report = {
        "status": "partial" if input_errors else "completed",
        "input_errors": input_errors,
        "source_hashes": source_hashes,
        "tool": "WildTrace Autopilot v3",
        "timestamp": datetime.now().isoformat(),
        "elapsed_seconds": round(elapsed, 2),
        "call_graph_seconds": round(cg_time, 2),
        "joern": joern_info,
        "surface": {"cpp": len(all_cpp), "c": len(all_c), "cj": len(cj),
                     "lines_est": total_lines, "has_cj": has_cj,
                     "call_graph_functions": len(cg.functions)},
        "summary": {
            "total": len(findings), "before_filter": all_count,
            "high": sum(1 for f in findings if f.severity == "high"),
            "medium": sum(1 for f in findings if f.severity == "medium"),
            "pocs": sum(1 for f in findings if f.poc_file),
            "patterns": pc,
            "confidence_distribution": conf_bins,
            "conf_70plus": sum(1 for f in findings if f.confidence >= 70),
            "min_confidence": min_confidence,
            # A vendored tree (openssl / curl / cjson are scanned from
            # `third_party/`) is a different conversation from OpenHarmony's
            # own code: 43 of the 47 highs on the fifteen-tree sweep are
            # upstream's C API contracts. The scanner cannot tell them apart
            # from the path alone — the scan root IS the vendored tree — so
            # the caller declares it and the report states it.
            "origin": origin,
            # Where this repository sits inside the checkout. Findings carry
            # repository-relative paths, so without this the full-tree report
            # cannot say `test/xts/acts/...` — the segment that decides
            # whether a finding is product code at all.
            "repo_path": repo_path,
            "code_kind": {
                "product": sum(1 for f in findings if f.code_kind == "product"),
                "test": sum(1 for f in findings if f.code_kind == "test"),
                "sample": sum(1 for f in findings if f.code_kind == "sample"),
                "test_high_demoted": test_demoted,
                "sample_high_demoted": sample_demoted,
            },
            "platform": {
                "guards": platform_hits,
                "high_demoted": platform_demoted,
            },
            "provability": {
                "tiers": prov_all,
                "kept": {t: sum(1 for f in findings if f.provability == t)
                         for t in ("T1", "T2", "T3")},
                "min": min_provability,
            },
            "scanners": executed,
            "suppressed": {
                "total": len(suppressed),
                "by_reason": supp_counts,
            },
        },
        "findings": [asdict(f) for f in findings],
    }
    _emit("report")
    (output_dir / "findings.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    (output_dir / "findings.md").write_text(_md(report), encoding='utf-8')
    return report

def _prov_line(s):
    """Human-readable provability line for findings.md ('' when absent)."""
    pv = s.get("provability") or {}
    tiers, kept = pv.get("tiers"), pv.get("kept")
    if not tiers:
        return ""
    return (f"可证明性分层（仅 P6）：T1 {tiers['T1']} / T2 {tiers['T2']} / "
            f"T3 {tiers['T3']} | 保留 T1 {kept['T1']} / T2 {kept['T2']} / "
            f"T3 {kept['T3']} | 门控 --min-provability {pv.get('min', 'T3')}")


def _kind_line(s):
    """Code origin + product/test split for findings.md ('' when absent)."""
    ck = s.get("code_kind") or {}
    if not ck:
        return ""
    origin = s.get("origin") or "openharmony"
    label = "第三方引入（third_party）" if origin == "third_party" else "OpenHarmony 自研"
    line = ("代码来源：%s | 代码归属：产品代码 %d 条 / 测试代码 %d 条（其中 %d 条原判高危，"
            "因所在目录不参与 ohos_images 构建已降为 low）"
            % (label, ck.get("product", 0), ck.get("test", 0),
               ck.get("test_high_demoted", 0)))
    if ck.get("sample"):
        line += (" / 示例代码 %d 条（其中 %d 条原判高危，文档样例不是出厂二进制，同降为 low）"
                 % (ck.get("sample", 0), ck.get("sample_high_demoted", 0)))
    pf = s.get("platform") or {}
    if pf.get("high_demoted"):
        guards = "、".join(f"#ifdef {g}" for g in sorted(pf.get("guards") or {}))
        line += ("；另有 %d 条原判高危位于整文件被平台宏包住的实现里（%s），"
                 "该目标上不参与编译，同降为 low"
                 % (pf["high_demoted"], guards))
    return line


def _supp_line(s):
    """Suppression ledger summary for findings.md ('' when absent)."""
    sup = s.get("suppressed") or {}
    total = sup.get("total") or 0
    if not total:
        return ""
    counts = list((sup.get("by_reason") or {}).items())
    top = counts[:5]
    line = ("抑制记录：%d 处未报警的访问（%s" % (total,
            "、".join("%s ×%d" % (k, v) for k, v in top)))
    if len(counts) > len(top):
        line += " 等 %d 类规则" % len(counts)
    return line + "）；明细见 suppressions.json"


def _md(r):
    s = r["summary"]; sf = r["surface"]
    jn = r.get("joern") or {}
    joern_line = ""
    if jn.get("enabled"):
        if jn.get("available"):
            joern_line = (f"\nJoern CPG 层：启用，{jn['findings']} 条发现，"
                          f"{jn['seconds']}s")
        else:
            joern_line = f"\nJoern CPG 层：已请求但不可用（{jn.get('error', '')}）"
    L = ["# 自动化漏洞分析报告", "",
         f"工具：{r['tool']} | {r['timestamp'][:19]} | 耗时 {r['elapsed_seconds']}s (含调用图 {r['call_graph_seconds']}s)",
         "", f"扫描面：C++ {sf['cpp']} | C {sf['c']} | CJ {sf['cj']} | ~{sf['lines_est']:,} 行 | 调用图 {sf['call_graph_functions']} 函数",
         joern_line,
         "", f"发现：**{s['total']}** 条（高危 {s['high']} / 中危 {s['medium']}）",
         f"PoC（置信度≥50）：{s['pocs']} 个 | 最低置信度：{s['min_confidence']}",
         _kind_line(s),
         _prov_line(s),
         _supp_line(s),
         "", "### 置信度分布", "",
         "| 置信度 | 数量 |", "|---|---|"]
    for k, v in s["confidence_distribution"].items():
        L.append(f"| {k} | {v} |")
    L += ["", "| 模式 | 数量 |", "|---|---|"]
    for p, c in sorted(s["patterns"].items()): L.append(f"| {p} | {c} |")
    L += ["", "### 高置信度发现（≥70）", "",
          "| 置信度 | 模式 | 严重度 | 位置 | 函数 | CWE | 因子 |", "|---|---|---|---|---|---|---|"]
    for f in r["findings"]:
        if f["confidence"] >= 70:
            L.append(f"| {f['confidence']} | {f['pattern']} | {f['severity']} "
                    f"| {f['file']}:{f['line']} | {f['function']} | {f['cwe']} "
                    f"| {f['confidence_factors'][:50]} |")
    L += ["", "> lead ≠ 漏洞。置信度是基于模式启发式的优先级排序，不是准确率保证。"]
    return "\n".join(L)

def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("source_root", type=Path)
    p.add_argument("--output", type=Path, default=Path("autopilot_output"))
    p.add_argument("--min-confidence", type=int, default=0,
                   help="Filter findings below this confidence (0-100)")
    p.add_argument("--min-provability", default="T3",
                   choices=("T1", "T2", "T3"),
                   help="P6 pointer-nullability provability gate. T3 keeps "
                        "every candidate (default, backwards compatible); "
                        "T2 keeps only those with nullable evidence; T1 only "
                        "certain nulls. Other families are unaffected.")
    p.add_argument("--joern", action="store_true",
                   help="Enable the 11th layer: Joern CPG deep analysis "
                        "(requires WSL with /opt/joern; skipped with a "
                        "warning when unavailable)")
    p.add_argument("--origin", default="openharmony",
                   choices=("openharmony", "third_party"),
                   help="Whose code this tree is. A vendored tree scanned "
                        "from third_party/ (openssl, curl, cjson) is labelled "
                        "in the report so its C-API-contract findings are not "
                        "read as OpenHarmony defects.")
    p.add_argument("--repo-path", default="",
                   help="Where this repository sits inside the checkout "
                        "(`test/xts/acts`). Findings carry repo-relative "
                        "paths, so this is the only way the run can tell "
                        "that an entire repository is test code.")
    a = p.parse_args()
    r = run(a.source_root, a.output, a.min_confidence, joern=a.joern,
            min_provability=a.min_provability, origin=a.origin,
            repo_path=a.repo_path)
    s = r["summary"]
    pv = s.get("provability") or {}
    tiers = pv.get("tiers") or {}
    print(f"AUTOPILOT v3: {s['total']}/{s['before_filter']} findings "
          f"(H={s['high']} M={s['medium']}) pocs={s['pocs']} "
          f"conf>=70: {s['conf_70plus']} "
          f"T1/T2/T3: {tiers.get('T1', 0)}/{tiers.get('T2', 0)}/{tiers.get('T3', 0)} "
          f"in {r['elapsed_seconds']}s")
    return 0 if r['status'] == 'completed' else 1

if __name__ == "__main__":
    raise SystemExit(main())
