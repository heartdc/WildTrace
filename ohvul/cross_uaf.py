"""Cross-function UAF / double-free / alias tracking (P8-Cross).

Detects three patterns that single-function P8 cannot see:

  Pattern A (Free→Pass):    caller frees ptr, then passes ptr to callee that derefs it
  Pattern B (Callee-Frees): callee frees ptr, caller uses ptr after the call
  Pattern C (Double-Free):  callee frees ptr, caller also frees ptr

Alias resolution: when caller passes `var` to callee at arg position N,
we look up callee's Nth parameter name to check if that param is freed/deref'd.
This handles the common case where param names differ between caller and callee.

2026-12-09 (P0 fix): the layer was correct about *which* functions touch a
pointer but blind to *when* — it paired (callee, variable) and compared
offsets, never asking whether a free even precedes its use on a live path.
Measured on dsoftbus: 80 of 170 high-severity findings came from here and
a spot check穿帮 immediately. `nstackx_dfile.c:600 SendFilesInner`:

    ctx = malloc(...);
    if (ctx->fileListInfo == NULL) {
        free(ctx);            /* error arm */
        return NSTACKX_ENOMEM; /* ... and it leaves the function */
    }
    SetVtransInfo(ctx, ...);   /* line 600 — reached only when ctx is ALIVE */

The reported order (free → use) is the reverse of the source order, because
the free sits in a branch that terminates. curl `cookie.c:413/420` was the
same shape one level up: `freecookie(co)` in the `if` arm, `co->expires` in
the `else` arm.

Three fixes, all reusing machinery that already existed for single-function
P8 (`_p8_use_exclusive_reason`) instead of inventing a second reachability
model:

  1. argument-position truth — the old code accepted *any* call to the
     callee, or only a call whose first argument was the variable. Both
     are wrong when the variable is argument 2+ or when the call passes
     something else entirely. Every pass now carries the exact offset of
     the `(` and the position it was found at.
  2. path reachability — free-at-(fs,fe) → use-at-u is only live when
     `_p8_use_exclusive_reason` finds no escape (return-terminated branch)
     and no else-sibling exclusivity between them.
  3. identity through time — an intervening `var = ...` retires the
     pointer (free(p); p = malloc(); p->x is not a UAF), and Pattern C
     additionally requires both frees to be reachable from each other.
"""
from __future__ import annotations
import re
from bisect import bisect_left
from pathlib import Path
from dataclasses import dataclass, field

from .autopilot import (
    Finding, _iter_functions, score_finding, _src_files,
    _p8_block_spans, _p8_use_exclusive_reason, _p8_innermost,
)


@dataclass
class FuncFacts:
    """Per-function facts for cross-reference."""
    file: str = ""
    line: int = 0
    params_str: str = ""          # raw parameter string
    param_list: list = field(default_factory=list)  # ordered param names
    freed: set = field(default_factory=set)     # param names freed
    freed_any: set = field(default_factory=set)  # params AND locals freed
    param_rebound: set = field(default_factory=set)  # params rebound before their free
    deref: set = field(default_factory=set)     # param names dereferenced
    passes: list = field(default_factory=list)  # [{callee, arg_pos, var, pos, lp, offset}]
    body_clean: str = ""


_SKIP = {
    'if', 'for', 'while', 'switch', 'return', 'sizeof', 'main', 'void',
    'static', 'inline', 'extern', 'const', 'struct', 'unsigned', 'signed',
    'free', 'malloc', 'calloc', 'realloc', 'memcpy', 'strcpy', 'memmove',
    'memset', 'strlen', 'printf', 'fprintf', 'snprintf', 'sprintf',
    'NULL', 'EOK', 'SOFTBUS_OK',
}


_TYPE_WORDS = {'const', 'struct', 'unsigned', 'signed', 'int',
               'char', 'long', 'short', 'float', 'double',
               'size_t', 'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t',
               'int8_t', 'int16_t', 'int32_t', 'int64_t', 'bool'}

_FREE_RE = re.compile(r'\b(?:free|SoftBusFree|av_free)\s*\(\s*(\w+)\s*\)')
_CALL_RE = re.compile(r'\b([A-Za-z_]\w*)\s*\(')


def _parse_params(params_str: str) -> list[str]:
    """Extract ordered parameter variable names, positionally aligned.

    Chunks without a resolvable name (function pointers, arrays, unnamed
    params) keep an empty slot so later indices still line up with the
    callee's real signature (audit P1: dropping them shifted every
    following alias to the wrong parameter)."""
    names = []
    for chunk in params_str.split(','):
        chunk = chunk.strip()
        if not chunk or chunk == 'void':
            continue
        # Match "*name" or "**name" at end (pointer params)
        m = re.search(r'\*+\s*(\w+)\s*$', chunk)
        if m:
            names.append(m.group(1))
            continue
        # Match "type name" (non-pointer)
        m2 = re.search(r'\b(\w+)\s*$', chunk)
        if m2 and m2.group(1) not in _TYPE_WORDS:
            names.append(m2.group(1))
        else:
            names.append('')  # unnamed / fn-ptr / array: keep the slot
    return names


def _split_args(text: str, open_paren: int, limit: int = 4000):
    """All top-level arguments of the call whose '(' is at `open_paren`.

    Splits on commas at nesting depth 1 so `f(g(a, b), c)` yields two
    arguments. Returns None when the parenthesis never closes inside
    `limit` characters (macro soup, truncated bodies).
    """
    depth, args, cur = 0, [], open_paren + 1
    i, n = open_paren, min(len(text), open_paren + limit)
    while i < n:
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
    return None


def _base_ident(arg: str):
    """`(Type *)var` / `var` -> 'var'; anything compound -> None.

    Only a bare identifier can be followed through an alias table: `&var`,
    `arr[i]`, `p->field` and `var + 1` all name something the callee's
    parameter facts do not describe.
    """
    a = arg.strip()
    while True:
        m = re.match(r'^\(\s*[^()]*?\s*\)\s*(.+)$', a, re.S)
        if not m:
            break
        a = m.group(1).strip()
    if re.fullmatch(r'[A-Za-z_]\w*', a):
        return a
    return None


def _call_close(text: str, open_paren: int, limit: int = 4000) -> int:
    """Index just past the ')' matching the '(' at `open_paren`."""
    depth = 0
    for i in range(open_paren, min(len(text), open_paren + limit)):
        c = text[i]
        if c in '([{':
            depth += 1
        elif c in ')]}':
            depth -= 1
            if depth == 0:
                return i + 1
    return open_paren + 1


def build_facts(root: Path) -> dict[str, FuncFacts]:
    """Scan all C/C++ files and build per-function facts.

    A function name defined in more than one file (common for static
    helpers) cannot be resolved to a single implementation by name.
    Definitions with identical facts are kept (attribution is then
    irrelevant); any factual difference makes the name ambiguous and it
    is dropped instead of silently attributing everything to the last
    definition seen (audit P1)."""
    facts = {}
    ambiguous = set()
    for src in _src_files(root):
        rel = str(src.relative_to(root))
        try:
            text = src.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        for fname, params, line, body, cleaned in _iter_functions(text):
            if fname in _SKIP or fname.startswith('<'):
                continue
            ff = FuncFacts(file=rel, line=line, params_str=params, body_clean=cleaned)
            ff.param_list = _parse_params(params)

            # Classify parameters
            freed_sites = _free_sites(cleaned)
            for pn in ff.param_list:
                if not pn or len(pn) < 1:
                    continue
                pe = re.escape(pn)
                if freed_sites.get(pn):
                    ff.freed.add(pn)
                    # `newurl = strdup(newurl); … free(newurl);` retires the
                    # parameter before the free: what gets released is the
                    # callee's own copy, never the caller's object, so neither
                    # a caller-side use nor a caller-side second free can be a
                    # UAF/double-free on this pointer (curl `Curl_follow`,
                    # `lib/transfer.c:776`, called from `lib/multi.c:2300`).
                    if _reassigned(cleaned, pn, 0, freed_sites[pn][0][0]):
                        ff.param_rebound.add(pn)
                if re.search(rf'\b{pe}\s*(?:->\w+|\[|\.\w)', cleaned):
                    ff.deref.add(pn)

            # Track freed LOCAL variables too: `T *loc = malloc(..);
            # free(loc); sink(loc);` is a real UAF shape the param-only
            # classification used to miss entirely (audit B7)
            for fv in _FREE_RE.findall(cleaned):
                ff.freed_any.add(fv)
            ff.freed_any |= ff.freed

            # Find call sites, with the argument position each variable
            # actually occupies. The line offset is computed against a
            # prebuilt newline table: `cleaned[:pos].count('\n')` is O(n)
            # per call and on a 20k-line file that alone was minutes.
            nl = [i for i, ch in enumerate(cleaned) if ch == '\n']
            for cm in _CALL_RE.finditer(cleaned):
                callee = cm.group(1)
                if callee in _SKIP or callee == fname:
                    continue
                lp = cm.end() - 1
                args = _split_args(cleaned, lp)
                if not args:
                    continue
                for arg_pos, arg in enumerate(args):
                    base = _base_ident(arg)
                    if base is None:
                        continue
                    ff.passes.append({
                        'callee': callee,
                        'arg_pos': arg_pos,
                        'var': base,
                        'pos': cm.start(),
                        'lp': lp,
                        'offset': bisect_left(nl, cm.start()),
                        'call': cleaned[cm.start():cm.start() + 60],
                    })

            if not (ff.freed or ff.freed_any or ff.deref or ff.passes):
                continue
            if fname in facts:
                existing = facts[fname]
                same = (existing.param_list == ff.param_list
                        and existing.freed == ff.freed
                        and existing.freed_any == ff.freed_any
                        and existing.param_rebound == ff.param_rebound
                        and existing.deref == ff.deref
                        and {(p['callee'], p['arg_pos'], p['var'])
                             for p in existing.passes}
                            == {(p['callee'], p['arg_pos'], p['var'])
                                for p in ff.passes})
                if same:
                    continue  # identical facts: attribution is irrelevant
                ambiguous.add(fname)
                continue
            facts[fname] = ff
    for name in ambiguous:
        facts.pop(name, None)
    return facts


def _param_at(facts: dict, callee: str, pos: int) -> str | None:
    """Get the parameter name at position `pos` in callee's signature."""
    cf = facts.get(callee)
    if cf and 0 <= pos < len(cf.param_list):
        return cf.param_list[pos]
    return None


def _pos_of(body: str, pattern: str) -> int:
    m = re.search(pattern, body)
    return m.start() if m else -1


def _pos_all(body: str, pattern: str) -> list[int]:
    return [m.start() for m in re.finditer(pattern, body)]


def _free_sites(cl: str) -> dict:
    """variable -> [(start, end)] of every `free(var)` in the body.

    A `free` inside a deferred lambda body is kept: whether it counts
    depends on where the *use* sits, which `_p8_use_exclusive_reason`
    decides. Dropping it here would also drop the genuine case of a free
    and its use inside the same callback.
    """
    sites = {}
    for m in _FREE_RE.finditer(cl):
        sites.setdefault(m.group(1), []).append((m.start(), m.end()))
    return sites


def _reassigned(cl: str, var: str, start: int, end: int,
                via_address: bool = False) -> bool:
    r"""Was `var` rebound anywhere in [start, end)?

    `var = ...` retires the pointer: whatever it names afterwards is a
    different object, so a use on the far side is not a use of the freed
    block. `var == NULL` and `var->f = x` are not rebinds — the `[^=]`
    after `=` rejects the comparison, and `\bvar\s*=` does not match
    `var->`.

    A traversal macro's cursor counts as a rebind: `LIST_FOR_EACH_ENTRY_SAFE`
    expands to `for (it = Head(list); ...; it = next)`, so the loop assigns
    `it` again on every iteration. Without this, a free inside one traversal
    and an access in the *next* traversal of the same list (`auth_manager.c`
    walks g_authClientList, then g_authServerList, both with `item`) read as
    one pointer's lifetime.

    `via_address` additionally accepts `&var` as a rebind. That is how an
    out-parameter looks at the call site, and the AT-command path in
    telephony `vendor_adapter.c:269` is exactly it:

        FreeResponseInfo(pResponse);
        SendCommandLock("AT+CREG=2", NULL, 0, &pResponse);   /* new pointer */
        if (err != 0 || !pResponse->success) { … }

    The flag is only passed where the direction of the mistake is "a stale
    pointer was used", never where `&var` would be passing a dangling
    pointer INTO a callee (that stays a finding).
    """
    if end <= start:
        return False
    seg = cl[start:end]
    if re.search(rf'\b{re.escape(var)}\s*=[^=]', seg):
        return True
    if via_address and re.search(rf'&\s*{re.escape(var)}\b', seg):
        return True
    return bool(re.search(rf'\b\w*FOR_EACH\w*\s*\(\s*{re.escape(var)}\s*[,)]',
                          seg, re.I))


def _note(_suppressed, rel, name, var, line, reason):
    if _suppressed is not None:
        _suppressed.append({
            "pattern": "P8_cross", "file": rel, "function": name,
            "var": var, "line": line, "reason": reason,
        })


# "frees it and reports success" — an ownership transfer, not a double free
_CONSUME_RETURN = re.compile(
    r'\s*;\s*return\s+(?:SOFTBUS_OK|EOK|NSTACKX_EOK|AV_OK|OK|0|true)\s*;')
_FAIL_GUARD = re.compile(
    r'\bif\s*\([^)]*(?:!=\s*(?:SOFTBUS_OK|EOK|NSTACKX_EOK|AV_OK|OK)\b'
    r'|\bret\b\s*!=|<\s*0\b)[^)]*\)')


def _callee_consumes_on_success(callee_f: FuncFacts, param: str) -> bool:
    """Does the callee free `param` and return a success code straight after?

    `TransSessionServerAddItem` (`trans_session_manager.c:169`) is the
    canonical shape:

        SoftBusFree(newNode);
        return SOFTBUS_OK;

    That is an ownership transfer on the success path — the callee takes the
    object and destroys it. Its caller (`trans_session_service.c:190`) frees
    `newNode` only when the return value is not OK, so the two frees are on
    disjoint paths and the "double free" is not one. Without the return value
    in the model, both frees look like two unconditional frees of one pointer.
    """
    cl = callee_f.body_clean
    for m in _FREE_RE.finditer(cl):
        if m.group(1) != param:
            continue
        if _CONSUME_RETURN.match(cl[m.end():m.end() + 120]):
            return True
    return False


def _guarded_by_failure(cl: str, spans, pos: int) -> bool:
    """Is `pos` inside an `if (ret != OK)` / `if (ret < 0)` failure arm?"""
    b = _p8_innermost(pos, spans)
    if b is None:
        return False
    head = cl[max(0, b[0] - 200):b[0]].rstrip()
    return bool(_FAIL_GUARD.search(head[-160:]))


_TERMINATING_TAIL = re.compile(r'\b(?:return|break|continue|goto)\b[^;]*$')


def _call_failure_guard(cl: str, call_pos: int, call_end: int, use_pos: int):
    """Is the freeing call the subject of an `if (!Cal(...)) { <exit> }`?

    `GetServerIpAddress` (player_framework `cj_avplayer_ffi.cpp:1154`)
    releases the `infos` array on its own failure arm, and its caller exits
    from that same arm:

        if (!GetServerIpAddress(format, infos, index)) {
            return ret;                 /* the only path that frees */
        }
        if (!GetAvgDnowloadRate(format, infos, index)) {   /* success path */
            return ret;
        }

    Everything after the `if` runs only when the call SUCCEEDED, i.e. when
    nothing was freed, so the following `infos` use is not a
    use-after-free.

    Polarity is the whole point: `if (Cal(x)) { return; }` exits on the
    SUCCESS arm and lets the failure arm fall through — there the callee
    really has freed, and suppressing it would hide a real UAF. For the
    same reason a condition that conjoins the call with `&&` does not
    qualify: the arm can then be missed while the call still failed.
    """
    best = None
    for m in reversed(list(re.finditer(r'\bif\s*\(', cl[:call_pos + 1]))):
        open_paren = m.end() - 1
        close = _call_close(cl, open_paren) - 1      # index of the ')'
        if close + 1 >= call_end:
            best = (open_paren, close)
            break
    if best is None:
        return None
    open_paren, close = best

    pre = cl[open_paren + 1:call_pos]
    tail = cl[call_end:close]
    if '&&' in pre or '&&' in tail:
        return None
    failed = (pre.rstrip().endswith('!')
              or bool(re.match(r'\s*(?:!=\s*\w|==\s*(?:false|NULL|nullptr)\b)',
                               tail)))
    if not failed:
        return None

    j = close + 1
    while j < len(cl) and cl[j].isspace():
        j += 1
    if j >= len(cl):
        return None
    if cl[j] == '{':
        depth, k = 0, j
        while k < len(cl):
            if cl[k] == '{':
                depth += 1
            elif cl[k] == '}':
                depth -= 1
                if depth == 0:
                    break
            k += 1
        if k >= len(cl):
            return None
        arm_end = k
    else:
        k = cl.find(';', j)
        if k < 0:
            return None
        arm_end = k
    if arm_end >= use_pos:
        return None             # the use sits inside the arm itself
    # the arm must END in a jump — a bare `break` inside a nested loop does
    # not keep the fall-through path away from the use
    stem = re.sub(r'[\s;}]+\Z', '', cl[j:arm_end + 1])
    if not _TERMINATING_TAIL.search(stem):
        return None
    return "failure-arm-exit (call frees only when it fails)"


def _callee_frees_on_error(callee_f: FuncFacts, param: str) -> bool:
    """Does the callee free `param` and leave straight away — on every free?

    The mirror image of `_callee_consumes_on_success`. `CheckTokenAndLog`
    (drivers_peripheral `wpa_supplicant_hal.c:1487`) releases the caller's
    buffer only when the token it was handed is NULL:

        if (token == NULL) { …; free(buf); return -1; }

    Its caller does `if (CheckTokenAndLog(token, buf) != 0) { return -1; }`
    and frees `buf` at the end of its own body. Both frees are real, but
    they sit on different paths — the caller's `free(buf)` is only reached
    when the callee returned 0, which is exactly the arm where the callee
    did NOT free. Reading the callee's free as unconditional reported
    `WpaCliCmdGetSignalInfo` as a double free.

    A callee that also frees on the success path (ownership transfer) or
    frees without returning fails the test, so the guard stays narrow.
    """
    cl = callee_f.body_clean
    hits = 0
    for m in _FREE_RE.finditer(cl):
        if m.group(1) != param:
            continue
        if not re.match(r'\s*;\s*return\b', cl[m.end():m.end() + 80]):
            return False
        hits += 1
    return hits > 0


def _call_guards_later_free(cl: str, call_pos: int, call_end: int, free_pos: int) -> bool:
    """Does an `if (...callee(...)...)` arm ending in `return` sit in between?

    `if (CheckTokenAndLog(token, buf) != 0) { return -1; }` — the callee's
    error arm leaves the caller before the `free(buf)` further down, so a
    free inside the callee and a free at the end of the caller never run in
    one execution. Only an arm that *returns* counts: an arm that logs and
    falls through still reaches the caller's free, and that is a genuine
    double free.
    """
    for m in re.finditer(r'\bif\s*\(', cl[:call_end]):
        lp = m.end() - 1
        if lp > call_pos:
            continue                    # this if starts after the call
        rp = _call_close(cl, lp)
        if rp < call_end:
            continue                    # the condition does not cover the call
        i = rp
        while i < len(cl) and cl[i] in ' \t\r\n':
            i += 1
        if i >= len(cl) or cl[i] != '{':
            continue
        b1 = _call_close(cl, i)
        if b1 > free_pos:
            continue                    # the arm still straddles the free
        if re.search(r'\breturn\b', cl[i:b1]):
            return True
    return False


def scan_cross_uaf(root: Path, facts: dict | None = None, _suppressed=None) -> list[Finding]:
    """Detect cross-function UAF / double-free using positional alias resolution."""
    if facts is None:
        facts = build_facts(root)

    findings = []

    for caller_name, cf in facts.items():
        cl = cf.body_clean
        if not cl:
            continue
        spans = _p8_block_spans(cl)
        sites = _free_sites(cl)
        # (pattern, callee, variable) is the identity of a report: 3000
        # sink() calls used to produce 3000 identical findings (audit P1)
        used = set()

        for p in cf.passes:
            var = p['var']               # variable name in caller
            callee_name = p['callee']
            arg_pos = p['arg_pos']       # position in callee's args
            call_pos = p['pos']
            call_end = _call_close(cl, p['lp'])
            line_no = cf.line + p['offset']

            # Resolve what this variable maps to in the callee
            callee_param = _param_at(facts, callee_name, arg_pos)
            callee_f = facts.get(callee_name)
            if not callee_f or not callee_param:
                continue

            # The callee released its *own* object, not the caller's: a param
            # rebound before its free (`newurl = strdup(newurl)`) never gives
            # the callee custody of the caller's pointer. Patterns B and C
            # both rest on that custody, so both drop out.
            # Pattern A is left alone — a deref can still precede the rebind.
            callee_owns_own = callee_param in callee_f.param_rebound
            if callee_owns_own and callee_param in callee_f.freed and var in cf.freed_any:
                _note(_suppressed, cf.file, caller_name, var, line_no,
                      "callee-rebound-param (callee frees its own copy)")

            # --- Pattern A: caller frees var, then passes to callee that derefs ---
            if (var in cf.freed_any and callee_param in callee_f.deref
                    and ("A", callee_name, var) not in used):
                for fs, fe in sites.get(var, ()):
                    if fs > call_pos:
                        continue        # this free happens after the call
                    reason = _p8_use_exclusive_reason(cl, spans, fs, fe, call_pos)
                    if reason is not None:
                        _note(_suppressed, cf.file, caller_name, var, line_no, reason)
                        continue
                    if _reassigned(cl, var, fe, call_pos):
                        _note(_suppressed, cf.file, caller_name, var, line_no,
                              "reassigned-between-free-and-call")
                        continue
                    used.add(("A", callee_name, var))
                    findings.append(Finding(
                        finding_id=f"P8A_{cf.file}_{line_no}",
                        pattern="P8_cross_uaf", severity="high",
                        file=cf.file, line=line_no,
                        function=caller_name, struct_type=var, cwe="CWE-416",
                        description=(f"'{var}' freed in {caller_name}() then passed to "
                                     f"{callee_name}() which derefs its param '{callee_param}'"),
                        trigger_hint=f"{caller_name}() frees '{var}' → {callee_name}() derefs",
                        reachability=f"{caller_name} → {callee_name}"))
                    break

            # --- Pattern B: callee frees, caller uses after the call ---
            if (not callee_owns_own
                    and callee_param in callee_f.freed
                    and ("B", callee_name, var) not in used):
                for um in re.finditer(rf'\b{re.escape(var)}\s*(?:->\w+|\[|\.\w)', cl[call_end:]):
                    u_pos = call_end + um.start()
                    # a rebind between the freeing call and the use means
                    # the use names a new object — and so does every later
                    # use, so stop scanning rather than skip one
                    if _reassigned(cl, var, call_end, u_pos, via_address=True):
                        _note(_suppressed, cf.file, caller_name, var, line_no,
                              "reassigned-after-freeing-call")
                        break
                    reason = _call_failure_guard(cl, call_pos, call_end, u_pos)
                    if reason is None:
                        reason = _p8_use_exclusive_reason(
                            cl, spans, call_pos, call_end, u_pos)
                    if reason is not None:
                        _note(_suppressed, cf.file, caller_name, var, line_no, reason)
                        continue
                    post = re.findall(
                        rf'\b{re.escape(var)}\s*(?:->\w+|\[)', cl[call_end:u_pos + 1])
                    used.add(("B", callee_name, var))
                    findings.append(Finding(
                        finding_id=f"P8B_{cf.file}_{line_no}",
                        pattern="P8_cross_uaf", severity="high",
                        file=cf.file, line=line_no,
                        function=caller_name, struct_type=var, cwe="CWE-416",
                        description=(f"'{var}' freed by {callee_name}() (param '{callee_param}'), "
                                     f"then used {max(1, len(post))}× after the call in {caller_name}()"),
                        trigger_hint=f"{caller_name}() calls {callee_name}() → frees → uses",
                        reachability=f"{caller_name} → {callee_name} → {caller_name}"))
                    break

            # --- Pattern C: double-free (both caller and callee free) ---
            if (not callee_owns_own and var in cf.freed_any
                    and callee_param in callee_f.freed
                    and ("C", callee_name, var) not in used):
                consume = _callee_consumes_on_success(callee_f, callee_param)
                error_only = (not consume
                              and _callee_frees_on_error(callee_f, callee_param))
                for fs, fe in sites.get(var, ()):
                    if consume and _guarded_by_failure(cl, spans, fs):
                        _note(_suppressed, cf.file, caller_name, var, line_no,
                              "ownership-transfer (callee frees on the success path)")
                        continue
                    # callee frees on its error arm only, and the caller bails
                    # out of that same failure before reaching its own free
                    if (error_only and fs > call_pos
                            and _call_guards_later_free(cl, call_pos, call_end, fs)):
                        _note(_suppressed, cf.file, caller_name, var, line_no,
                              "callee-frees-on-error (caller returns first)")
                        continue
                    if fs < call_pos:
                        # caller frees, then hands the dead pointer over;
                        # a rebind in between means a different object
                        if _reassigned(cl, var, fe, call_pos):
                            _note(_suppressed, cf.file, caller_name, var, line_no,
                                  "reassigned-between-free-and-call")
                            continue
                        reason = _p8_use_exclusive_reason(cl, spans, fs, fe, call_pos)
                    else:
                        # callee frees it first, caller frees it again
                        if _reassigned(cl, var, call_end, fs):
                            _note(_suppressed, cf.file, caller_name, var, line_no,
                                  "reassigned-between-call-and-free")
                            continue
                        reason = _p8_use_exclusive_reason(cl, spans, call_pos, call_end, fs)
                    if reason is not None:
                        _note(_suppressed, cf.file, caller_name, var, line_no, reason)
                        continue
                    used.add(("C", callee_name, var))
                    findings.append(Finding(
                        finding_id=f"P8C_{cf.file}_{line_no}",
                        pattern="P8_double_free", severity="high",
                        file=cf.file, line=line_no,
                        function=caller_name, struct_type=var, cwe="CWE-415",
                        description=(f"Double-free: '{var}' freed in both "
                                     f"{caller_name}() and {callee_name}() (as '{callee_param}')"),
                        trigger_hint=f"{caller_name}() and {callee_name}() both free '{var}'",
                        reachability=f"{caller_name} ↔ {callee_name}"))
                    break

    for f in findings:
        score_finding(f, "", "", "")
    return findings
