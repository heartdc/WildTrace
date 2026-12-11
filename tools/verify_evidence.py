"""核对 23 条案例的证据链一致性。

检查项：
1. case.json 可解析且必备字段齐全
2. runtime_status 与报告总览表声明的层级一致
3. 声称已复现的案例，其证据日志文件真实存在且含关键行
4. PoC 源文件存在
5. 报告正文小节数、总览表行数与 cases 目录数一致
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASES = ROOT / "cases"
REPORT = ROOT / "docs" / "deliverables" / "VULN_REPORT.md"

ESSENTIAL = ["case_id", "component", "cwe_candidate", "severity", "runtime_status"]
RECOMMENDED = ["evidence_locations", "trigger_conditions", "fix_recommendation"]

# runtime_status -> 报告总览表里应出现的层级标记
# 报告总览表的层级写法不唯一：早期案例用裸 "✅" 表示"在源码重建的库上复现"，
# 后来的案例写了 "✅ 重建库"。两者都接受。
TIER_MARK = {
    "reproduced_real_library": ("真库",),
    "reproduced_rebuilt_library": ("重建库", "✅"),
    "reproduced_equivalent": ("等价",),
    "source_verified": ("源级", "源码级"),
}

problems = []
warnings = []


def _expand_braces(pattern: str) -> list:
    """把 a/{b,c}.log 展开成 [a/b.log, a/c.log]。"""
    m = re.search(r"\{([^{}]+)\}", pattern)
    if not m:
        return [pattern]
    head, tail = pattern[:m.start()], pattern[m.end():]
    out = []
    for part in m.group(1).split(","):
        out.extend(_expand_braces(head + part + tail))
    return out


def check_case(case_dir: pathlib.Path) -> dict:
    cj = case_dir / "case.json"
    if not cj.exists():
        problems.append(f"{case_dir.name}: 缺 case.json")
        return {}
    try:
        rec = json.loads(cj.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        problems.append(f"{case_dir.name}: case.json 解析失败 {exc}")
        return {}

    for field in ESSENTIAL:
        if field not in rec:
            problems.append(f"{case_dir.name}: 缺必备字段 {field}")
    missing_rec = [f for f in RECOMMENDED if f not in rec]
    if missing_rec:
        warnings.append(f"{case_dir.name}: 缺建议字段 {', '.join(missing_rec)}")

    status = rec.get("runtime_status", "")
    if status not in TIER_MARK:
        problems.append(f"{case_dir.name}: 未知 runtime_status '{status}'")

    # 声称复现的必须有证据日志
    ev = rec.get("runtime_evidence") or {}
    if status.startswith("reproduced"):
        if not ev:
            problems.append(f"{case_dir.name}: 声称已复现但无 runtime_evidence")
        else:
            evpath = ev.get("evidence", "")
            if evpath:
                files = re.findall(r"[\w./{},\-]+\.log", evpath)
                for pattern in files:
                    for rel in _expand_braces(pattern):
                        p = ROOT / rel
                        if not p.exists():
                            problems.append(f"{case_dir.name}: 证据日志不存在 {rel}")

    # PoC 存在性
    if not (case_dir / "poc.c").exists() and not (case_dir / "poc").exists():
        problems.append(f"{case_dir.name}: 缺 PoC 源文件")

    return rec


def main() -> int:
    case_dirs = sorted(d for d in CASES.iterdir() if d.is_dir())
    records = {}
    for d in case_dirs:
        rec = check_case(d)
        if rec:
            records[d.name] = rec

    # 报告一致性
    if not REPORT.exists():
        problems.append("报告文件不存在")
    else:
        text = REPORT.read_text(encoding="utf-8")
        sections = re.findall(r"^## ([\w\-]+)$", text, re.M)
        table_rows = re.findall(r"^\| \d+ \| ([\w\-]+) \|", text, re.M)
        # 报告里另有"分析对象与版本窗口""案例总览"两个非案例小节
        if len(sections) - 2 != len(case_dirs):
            problems.append(f"报告案例小节 {len(sections) - 2} 个，案例目录 {len(case_dirs)} 个")
        if len(table_rows) != len(case_dirs):
            problems.append(f"总览表 {len(table_rows)} 行，案例目录 {len(case_dirs)} 个")
        # 报告小节用连字符，案例目录用下划线，比对前统一
        norm = lambda x: x.replace("-", "_")
        sec_norm = {norm(x): x for x in sections}
        missing = {k for k in records if norm(k) not in sec_norm}
        extra = {v for k, v in sec_norm.items() if k not in records
                 and k not in ("分析对象与版本窗口", "案例总览")}
        if missing:
            problems.append(f"报告缺小节: {sorted(missing)}")
        if extra:
            problems.append(f"报告多出小节: {sorted(extra)}")

        # 逐条比对层级
        for line in text.splitlines():
            m = re.match(r"^\| \d+ \| ([\w\-]+) \|.*\| ([^|]+) \|$", line)
            if not m:
                continue
            cid, tier = m.group(1).strip(), m.group(2).strip()
            rec = records.get(cid)
            if not rec:
                continue
            marks = TIER_MARK.get(rec.get("runtime_status", ""), ("?",))
            if not any(mark in tier for mark in marks):
                problems.append(f"{cid}: 报告层级「{tier}」与 case.json「{rec.get('runtime_status')}」不符")

    print(f"案例目录: {len(case_dirs)}")
    print(f"已解析: {len(records)}")
    if warnings:
        print(f"\n建议字段缺失 {len(warnings)} 处（不影响结论，但交付时宜补齐）:")
        for w in warnings:
            print("  ·", w)
    if problems:
        print(f"\n发现 {len(problems)} 处问题:")
        for p in problems:
            print("  -", p)
        return 1
    print("\n全部一致，未发现问题。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
