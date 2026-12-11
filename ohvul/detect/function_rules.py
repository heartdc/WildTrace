"""Function-scope rule drafts; candidates only, never vulnerability verdicts.

Draft rules reduce two known false-positive classes of the line-level scanner:
every-dereference CWE-476 hits and sizeof-only CWE-190 hits.

Parsing model and documented limitations (PR review feedback):
- Braces inside strings/char literals/line/block comments are stripped before
  structural analysis; preprocessor lines are skipped for both function
  detection and depth tracking. Multi-line macros (backslash continuation)
  are NOT modeled.
- Multi-line function signatures are supported via a pending-header state.
- Path sensitivity is limited: a NULL check inside one branch suppresses the
  dereference report (known false negative; cross-branch returns likewise).
  Aliases of fixed buffers and non-char arrays are not tracked.
- CWE-190 rule targets size-argument arithmetic only; signedness, constant
  ranges and wrap proofs are out of scope. Guards must be if/else lines with
  a relational operator on an operand (loop conditions do not suppress).
"""
from __future__ import annotations
import hashlib
import pathlib
import re
from datetime import datetime, timezone
from ohvul.domain.evidence import make_bundle, validate_bundle

EXTENSIONS = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"}

_CONTROL_KEYWORDS = {"if", "for", "while", "switch", "else", "do", "return", "case"}
_NULLABLE_CALLS = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:\(\s*[A-Za-z_]\w*\s*\*\s*\)\s*)?"
    r"([A-Za-z_]*alloc[A-Za-z_]*|getenv|strdup|fopen|realloc)\s*\(")
_TYPE_KEYWORDS = {"sizeof", "char", "int", "long", "short", "unsigned", "size_t",
                  "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t",
                  "int16_t", "int32_t", "int64_t", "void", "const", "struct"}
_SIZE_CALL = re.compile(r"\b(malloc|calloc|realloc|alloca|memcpy|memmove)\s*\(")
_DEREF = r"{var}\s*->|\*\s*{var}\b|{var}\s*\["
_NULL_CHECK = (
    r"\b{var}\b\s*(?:==\s*(?:NULL|nullptr|0)|!=\s*(?:NULL|nullptr))"
    r"|(?:NULL|nullptr)\s*(?:==|!=)\s*\b{var}\b"
    r"|!\s*\b{var}\b"
)
_COPY_CALL = re.compile(r"\b(strcpy|strcat|sprintf|memcpy)\s*\(")
_LOCAL_ARRAY = re.compile(r"\bchar\s+([A-Za-z_]\w*)\s*\[\s*([0-9]+)\s*\]\s*;")


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.strip().encode()).hexdigest()[:16]


def _structural_lines(lines: list[str]) -> list[str]:
    """Copy of lines with comments, string and char literal contents removed."""
    result: list[str] = []
    in_block = False
    for line in lines:
        text: list[str] = []
        in_string = in_char = False
        index = 0
        while index < len(line):
            char = line[index]
            if in_block:
                if char == "*" and index + 1 < len(line) and line[index + 1] == "/":
                    in_block = False
                    index += 2
                    continue
                index += 1
                continue
            if in_string or in_char:
                if char == "\\":
                    index += 2
                    continue
                if in_string and char == '"':
                    in_string = False
                elif in_char and char == "'":
                    in_char = False
                index += 1
                continue
            if char == "/" and index + 1 < len(line) and line[index + 1] == "*":
                in_block = True
                index += 2
                continue
            if char == "/" and index + 1 < len(line) and line[index + 1] == "/":
                break
            if char == '"':
                in_string = True
            elif char == "'":
                in_char = True
            text.append(char)
            index += 1
        result.append("".join(text))
    return result


def _function_name(header_text: str) -> str:
    before_paren = header_text[:header_text.index("(")]
    identifiers = re.findall(r"[A-Za-z_]\w*", before_paren)
    return identifiers[-1] if identifiers else "<anonymous>"


def extract_functions(text: str) -> list[dict]:
    """Return [{'name','start','end','lines'}] with 1-based inclusive line numbers."""
    lines = text.splitlines()
    structural = _structural_lines(lines)
    functions: list[dict] = []
    depth = 0
    header: tuple[str, int] | None = None
    pending: int | None = None
    for index, raw in enumerate(structural, 1):
        stripped = raw.strip()
        if stripped.startswith("#"):
            continue
        if depth == 0 and header is None:
            first_word = re.match(r"([A-Za-z_]\w*)", stripped)
            starts_control = bool(first_word and first_word.group(1) in _CONTROL_KEYWORDS)
            if pending is not None and (stripped == "{" or stripped.endswith("{")) and not starts_control:
                header = (_function_name(structural[pending - 1]), pending)
                pending = None
            elif pending is not None and stripped.endswith(";"):
                pending = None
            elif pending is None and ("(" in stripped and stripped.endswith("{")
                                      and not starts_control):
                header = (_function_name(stripped), index)
            elif pending is None and ("(" in stripped and not stripped.endswith(";")
                                      and not stripped.endswith("{") and not starts_control):
                pending = index
        if header is not None or depth > 0:
            depth += raw.count("{") - raw.count("}")
        if header is not None and depth <= 0:
            functions.append({"name": header[0], "start": header[1],
                              "end": index, "lines": lines[header[1] - 1:index]})
            header = None
            depth = 0
    return functions


def _top_level_args(line: str, call_start: int) -> list[str] | None:
    """Split the argument list of the call whose '(' is at call_start."""
    depth = 0
    current: list[str] = []
    args: list[str] = []
    for position in range(call_start, len(line)):
        char = line[position]
        if char == "(":
            depth += 1
            if depth == 1:
                continue
        elif char == ")":
            depth -= 1
            if depth == 0:
                args.append("".join(current))
                return args
        if depth >= 1:
            if char == "," and depth == 1:
                args.append("".join(current))
                current = []
            else:
                current.append(char)
    return None


def _size_operands(expression: str) -> set[str]:
    return {name for name in re.findall(r"[A-Za-z_]\w*", expression)
            if name not in _TYPE_KEYWORDS}


def _rule_integer_overflow(function: dict, file: str, root: str) -> list[dict]:
    hits: list[dict] = []
    for offset, line in enumerate(function["lines"]):
        if "ohvul:ignore" in line:
            continue
        for match in _SIZE_CALL.finditer(line):
            args = _top_level_args(line, match.start(1) + len(match.group(1)))
            if not args:
                continue
            size_expression = args[-1].strip()
            if not re.search(r"[+*]", size_expression):
                continue
            operands = _size_operands(size_expression)
            if not operands:
                continue
            guarded = any(
                operand in before and re.search(r"[<>]=?", before)
                and (before.strip().startswith("if") or before.strip().startswith("else"))
                for operand in operands
                for before in function["lines"][:offset])
            if guarded:
                continue
            hits.append({"cwe": "CWE-190", "rule": "integer-overflow-size-arg",
                         "detail": f"size expression '{size_expression}' uses unchecked operand(s) "
                                   f"{sorted(operands)}",
                         "line": function["start"] + offset, "code": line})
    return hits


def _rule_nullable_deref(function: dict, file: str, root: str) -> list[dict]:
    nullable: dict[str, int] = {}
    checked: set[str] = set()
    hits: list[dict] = []
    for offset, line in enumerate(function["lines"], start=function["start"]):
        if "ohvul:ignore" in line:
            continue
        for match in _NULLABLE_CALLS.finditer(line):
            nullable.setdefault(match.group(1), offset)
        for var in list(nullable):
            if re.search(_NULL_CHECK.format(var=var), line):
                checked.add(var)
            deref = re.search(_DEREF.format(var=var), line)
            if deref and offset > nullable[var] and var not in checked:
                hits.append({"cwe": "CWE-476", "rule": "nullable-return-deref",
                             "detail": f"'{var}' from nullable-returning call at line "
                                       f"{nullable[var]} is dereferenced without a NULL check",
                             "line": offset, "code": line})
    return hits


def _rule_fixed_buffer_copy(function: dict, file: str, root: str) -> list[dict]:
    arrays: dict[str, str] = {m.group(1): m.group(2)
                              for line in function["lines"]
                              for m in _LOCAL_ARRAY.finditer(line)}
    hits: list[dict] = []
    for offset, line in enumerate(function["lines"]):
        if "ohvul:ignore" in line:
            continue
        for match in _COPY_CALL.finditer(line):
            args = _top_level_args(line, match.start(1) + len(match.group(1)))
            if not args:
                continue
            dest = args[0].strip()
            name = re.fullmatch(r"&?\*?([A-Za-z_]\w*)", dest)
            if not name or name.group(1) not in arrays:
                continue
            api = match.group(1)
            declared = int(arrays[name.group(1)])
            risky = False
            if api in ("strcpy", "strcat"):
                source = args[1].strip() if len(args) > 1 else ""
                if source.startswith('"'):
                    literal = re.match(r'"((?:[^"\\]|\\.)*)"', source)
                    risky = bool(literal and len(literal.group(1)) + 1 > declared)
                else:
                    risky = True
            elif api == "sprintf":
                source = args[1].strip() if len(args) > 1 else ""
                risky = not source.startswith('"') or "%s" in source
            elif api == "memcpy":
                size = args[2].strip() if len(args) > 2 else "0"
                risky = not (size.isdigit() and int(size) <= declared)
            if risky:
                hits.append({"cwe": "CWE-121", "rule": "fixed-buffer-copy",
                             "detail": f"{api} into fixed local array '{name.group(1)}' "
                                       f"[{declared}] requires boundary review",
                             "line": function["start"] + offset, "code": line})
    return hits



# --- P12: 未经判空的指针形参被送进 std::string / strlen ---------------------
# OpenHarmony 的 C++ 服务层普遍把 C ABI 传来的裸指针直接交给 std::string 构造
# 或 strlen。这两者都不接受空指针（std::string(nullptr) 是未定义行为，libstdc++
# 里会直接抛/崩），而入口处常常只校验了别的字段。
_CSTR_CONVERT = re.compile(
    r'std::string\s*\(\s*([A-Za-z_]\w*)\s*\)'
    r'|\bstrlen\s*\(\s*([A-Za-z_]\w*)\s*\)'
    r'|\bstrcmp\s*\(\s*[^,()]+,\s*([A-Za-z_]\w*)\s*\)'
)


def _pointer_params(function: dict) -> set[str]:
    """Names of pointer-typed parameters in the function header."""
    header = " ".join(function["lines"][:8])
    header = header.split("{", 1)[0]
    depth = 0
    start = None
    for index, char in enumerate(header):
        if char == "(":
            if depth == 0 and start is None:
                start = index
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0 and start is not None:
                header = header[start + 1:index]
                break
    else:
        return set()
    names = set()
    depth = 0
    token = ""
    for char in header + ",":
        if char in "(<[":
            depth += 1
        elif char in ")>]":
            depth -= 1
        if char == "," and depth == 0:
            part = token.strip()
            token = ""
            if "*" in part:
                match = re.search(r'([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$', part)
                if match:
                    names.add(match.group(1))
        else:
            token += char
    return names


def _rule_unchecked_cstr_param(function: dict, file: str, root: str) -> list[dict]:
    params = _pointer_params(function)
    if not params:
        return []
    body_start = function["start"] + 1
    checked = set()
    hits: list[dict] = []
    for offset, line in enumerate(function["lines"], start=function["start"]):
        if "ohvul:ignore" in line:
            continue
        for name in params:
            if re.search(_NULL_CHECK.format(var=re.escape(name)), line):
                checked.add(name)
        for match in _CSTR_CONVERT.finditer(line):
            name = next(group for group in match.groups() if group)
            if name not in params or name in checked:
                continue
            # 三元式里做了兜底（p ? p : ""）不算
            if re.search(rf'{re.escape(name)}\s*\?[^;]*:\s*""', line):
                continue
            hits.append({"cwe": "CWE-476", "rule": "unchecked-cstr-param",
                         "detail": f"pointer parameter '{name}' is passed to "
                                   f"{'std::string/strlen'} without a NULL check in "
                                   f"'{function['name']}'",
                         "line": offset, "code": line})
    return hits




def _rule_unbounded_copy_from_param(function: dict, file: str, root: str) -> list[dict]:
    """拷贝类调用的长度来自参数、且此前没有对该参数做上界校验。

    与 P4_unbounded_copy 的区别：那条只看「有没有用 _s 版本」，这条看
    「长度参数在调用前有没有被约束过」，误报率低得多。
    """
    from ohvul.detect.dataflow import analyze, unguarded

    params = _all_params(function)
    if not params:
        return []
    body = "\n".join(function["lines"])
    # 只认边界类校验：判空不能替代对长度的约束
    sinks = unguarded(analyze(body, params, start_line=function["start"],
                              guard_kinds=("bound",)))
    hits = []
    for sink in sinks:
        if sink.kind != "copy" or "ohvul:ignore" in sink.code:
            continue
        # 只有当参数落在「长度参数位」才算——出现在 dst/src 位不算
        if not _param_in_length_position(sink.code, sink.param):
            continue
        hits.append({"cwe": "CWE-120", "rule": "unbounded-copy-from-param",
                     "detail": f"copy takes parameter '{sink.param}' as its length "
                               f"argument without an upper-bound check in "
                               f"'{function['name']}'",
                     "line": sink.line, "code": sink.code})
    return hits


# 各拷贝函数的长度参数下标（0 起）。
# 只收「无边界检查」的变体：_s 系列自带目标尺寸校验，长度超限会返回错误而不是
# 溢出，把它们算进来只会制造噪声。
_LENGTH_ARG_INDEX = {
    "memcpy": 2, "memmove": 2, "strncpy": 2, "memset": 2,
}


def _split_args(text: str) -> list[str]:
    """按顶层逗号切分调用实参，忽略嵌套括号与字符串里的逗号。"""
    start = text.find("(")
    if start < 0:
        return []
    depth, quote, cur, args = 0, "", [], []
    for ch in text[start:]:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
            cur.append(ch)
            continue
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                args.append("".join(cur).strip())
                return [a for a in args if a]
        elif ch == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    return args


def _param_in_length_position(code: str, param: str) -> bool:
    match = re.search(r"\b(memcpy|memmove|strncpy|memset)\s*\(", code)
    if not match:
        return False
    idx = _LENGTH_ARG_INDEX.get(match.group(1))
    if idx is None:
        return False
    args = _split_args(code[match.start():])
    if len(args) <= idx:
        return False
    length_arg = args[idx]
    # sizeof(...) 是编译期常量，不是调用方可控长度
    if "sizeof" in length_arg:
        return False
    # _s 系列：目标缓冲尺寸与拷贝长度是同一表达式时，拷贝天然被目标尺寸限制
    if match.group(1).endswith("_s") and len(args) > 1 and args[1].strip() == length_arg.strip():
        return False
    # 必须是参数本身参与长度计算；param->field / param.field 属于结构体内部量，
    # 其取值范围由结构体决定，不构成「调用方可控长度」
    for m in re.finditer(rf"\b{re.escape(param)}\b", length_arg):
        tail = length_arg[m.end():m.end() + 2]
        if tail.startswith("->") or tail.startswith("."):
            continue
        return True
    return False


def _all_params(function: dict) -> list[str]:
    """函数签名里的全部参数名（含非指针的标量）。"""
    names = set(_pointer_params(function))
    signature = " ".join(function["lines"][:3])
    match = re.search(r"\(([^)]*)\)", signature)
    if not match:
        return sorted(names)
    for part in match.group(1).split(","):
        part = part.strip()
        if not part or part == "void":
            continue
        token = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$", part)
        if token:
            names.add(token.group(1))
    return sorted(names)


# --- 入口点闸门 -------------------------------------------------------------
# 这一轮误报复盘出的共同病根：规则只看语法形态，不区分「数据来自调用方」还是
# 「内部数据」。window_manager 的 malloc、RFCOMM 的 cross-UAF 全部因此误报。
# 闸门的作用是把上报范围收窄到外部可触达的入口：
#   FFI  —— 导出给 CJ/NAPI 的 extern "C" 函数，命名以 Ffi 开头
#   IPC  —— *_stub*.cpp 里的 OnRemoteRequest 及其分发
#   SA   —— 服务侧 OnRemoteRequest / On*Request 处理器
_FFI_NAME = re.compile(r"^Ffi[A-Z]")
_IPC_HANDLER = re.compile(r"(OnRemoteRequest|On[A-Z]\w*Request)$")


def is_entrypoint_function(function: dict, file: str) -> bool:
    """判断函数是否为外部可触达的入口点。"""
    name = function["name"]
    lowered = file.lower()
    if _FFI_NAME.match(name):
        return True
    if _IPC_HANDLER.search(name):
        return True
    # stub 文件里的分发函数同样视为入口
    if "_stub" in lowered and name.startswith("On"):
        return True
    return False


_RULES = (_rule_integer_overflow, _rule_nullable_deref, _rule_fixed_buffer_copy,
          _rule_unchecked_cstr_param, _rule_unbounded_copy_from_param)


def _iter_target_files(root: pathlib.Path, relative_files):
    """Yield files under root; explicit lists never walk the tree."""
    if relative_files is None:
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not path.is_file() or path.suffix.lower() not in EXTENSIONS:
                continue
            yield path
        return
    for entry in relative_files:
        candidate = pathlib.PurePosixPath(entry)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise ValueError(f"relative_files entry escapes scan root: {entry}")
        path = root / candidate
        resolved = path.resolve()
        if not resolved.is_relative_to(root.resolve()):
            raise ValueError(f"relative_files entry resolves outside scan root: {entry}")
        if path.is_symlink() or not path.is_file() or path.suffix.lower() not in EXTENSIONS:
            continue
        yield path


def scan_functions(root, relative_files=None, entrypoint_only=False) -> dict:
    """Function-scope scan with the same result contract as detect.scanner.scan_path.

    entrypoint_only=True 时只上报外部入口点函数内的告警，用于压制内部数据路径
    上的形态匹配误报（见 docs/analysis/TRIAGE_20261211_PM.md）。
    """
    root = pathlib.Path(root).resolve()
    findings: list[dict] = []
    bundles: list[dict] = []
    files = 0
    for path in _iter_target_files(root, relative_files):
        relative = path.relative_to(root).as_posix()
        files += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for function in extract_functions(text):
            if entrypoint_only and not is_entrypoint_function(function, relative):
                continue
            for rule in _RULES:
                for hit in rule(function, relative, str(root)):
                    evidence = {"code": hit["code"].strip(), "line_hash": _line_hash(hit["code"]),
                                "function": function["name"], "rule_detail": hit["detail"]}
                    bundle = make_bundle("static_scan",
                                         {"root": str(root), "file": relative,
                                          "line": hit["line"], "function": function["name"],
                                          "scanner": "function_rules"},
                                         evidence=evidence)
                    validate_bundle(bundle.to_dict())
                    bundles.append(bundle.to_dict())
                    findings.append({"alert_id": f"AL-{len(findings) + 1:06d}",
                                     "source": "function_rule",
                                     "cwe_candidate": hit["cwe"],
                                     "rule": hit["rule"],
                                     "description": hit["detail"],
                                     "location": {"file": relative, "line": hit["line"]},
                                     "evidence": evidence,
                                     "evidence_id": bundle.evidence_id,
                                     "status": "candidate"})
    return {"schema_version": "0.3",
            "scan": {"root": str(root), "files_scanned": files,
                     "completed_at": datetime.now(timezone.utc).isoformat(),
                     "scanner": "function_rules"},
            "findings": findings,
            "evidence_bundles": bundles,
            "safety": {"local_only": True, "no_execution": True, "no_network": True}}
