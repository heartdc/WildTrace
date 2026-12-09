import json
import tempfile
import unittest
from pathlib import Path

from ohvul.autopilot import Finding, generate_poc, run


class AutopilotV2Tests(unittest.TestCase):
    """End-to-end autopilot v2 pipeline tests (9 pattern families)."""

    def _make_cj_source(self, root: Path):
        d = root / "comp" / "frameworks" / "cj" / "src"
        d.mkdir(parents=True)
        (d / "impl.cpp").write_text(
            "typedef struct { int8_t vt; char* key; void* value; int64_t size; } CParameters;\n"
            "typedef struct { CParameters* head; int64_t size; } CArrParameters;\n"
            "void ProcessData(CArrParameters params) {\n"
            "    for (int i = 0; i < params.size; i++) {\n"
            "        auto item = params.head + i;\n"
            "        process(item->key);\n"
            "    }\n"
            "}\n", encoding="utf-8")

    def _make_general_source(self, root: Path):
        d = root / "native"
        d.mkdir(parents=True)
        # P4: unbounded memcpy
        (d / "copy.c").write_text(
            "#include <string.h>\n"
            "void copy_data(char *dst, const char *src, int len) {\n"
            "    memcpy(dst, src, len);\n"
            "}\n", encoding="utf-8")
        # P5: stack buffer + strcpy
        (d / "stack.c").write_text(
            "#include <string.h>\n"
            "void handle_name(const char *name) {\n"
            "    char buf[32];\n"
            "    strcpy(buf, name);\n"
            "}\n", encoding="utf-8")
        # P8: UAF
        (d / "uaf.c").write_text(
            "#include <stdlib.h>\n"
            "void use_ptr(int *p) { return; }\n"
            "void process(int *data) {\n"
            "    free(data);\n"
            "    use_ptr(data);\n"
            "    data[0] = 1;\n"
            "}\n", encoding="utf-8")

    def test_cj_pipeline_produces_findings_and_pocs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_cj_source(root)
            out = root / "output"
            report = run(root, out)
            self.assertGreater(report["summary"]["total"], 0)
            self.assertGreater(report["summary"]["pocs"], 0)
            self.assertTrue((out / "findings.json").exists())
            self.assertTrue((out / "findings.md").exists())
            self.assertTrue(list((out / "pocs").glob("*.c")))

    def test_general_pipeline_produces_findings(self):
        """General C/C++ patterns (P4-P9) work on non-CJ code."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_general_source(root)
            out = root / "output"
            report = run(root, out)
            # Should find P4 (memcpy), P5 (stack overflow), P8 (UAF)
            self.assertGreater(report["summary"]["total"], 0)
            patterns = set(report["summary"]["patterns"].keys())
            self.assertTrue(
                patterns & {"P4_unbounded_copy", "P5_stack_overflow", "P8_use_after_free"},
                f"Expected at least one general pattern, got {patterns}")

    def test_poc_generation_v2(self):
        finding = Finding(
            finding_id="test_42", pattern="P4_unbounded_copy", severity="high",
            file="test.c", line=10, function="TestFunc", struct_type="memcpy",
            cwe="CWE-120", description="test", trigger_hint="oversized len",
            confidence=75)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            name = generate_poc(finding, out)
            self.assertTrue(name)
            content = (out / name).read_text()
            self.assertIn("P4", content)
            self.assertIn("CWE-120", content)

    def test_all_findings_have_cwe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_cj_source(root)
            self._make_general_source(root)
            out = root / "output"
            report = run(root, out)
            for f in report["findings"]:
                self.assertTrue(f["cwe"].startswith("CWE-"),
                                f"Missing CWE: {f['finding_id']}")

    def test_scanner_selection(self):
        """CJ-specific scanners only run when CJ files present."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # No CJ files → P1-P3 should not run
            (root / "plain.c").write_text("int main() { return 0; }\n", encoding="utf-8")
            out = root / "output"
            report = run(root, out)
            self.assertNotIn("P1", report["summary"]["scanners"])
            self.assertIn("P4", report["summary"]["scanners"])


class SuppressionLedgerTests(unittest.TestCase):
    """2026-12-09: 抑制台账必须落盘。

    只有 findings 时，"某个治理手段消除了多少"无法复算 —— 报告表 3-5 的治理
    分项因此一直靠一次性插桩得出。suppressions.json 把"看过但没报"的访问连同
    原因一起写出来，让每一项治理效果都能被第三方核验。
    """

    SRC = (
        "typedef struct Node { int a; } Node;\n"
        "void guarded(Node *p) {\n"
        "    if (p == NULL) { return; }\n"
        "    p->a = 1;\n"
        "}\n"
        "void keeper(Node *q) {\n"
        "    q = NULL;\n"
        "    q->a = 1;\n"
        "}\n"
    )

    def test_suppression_ledger_is_written(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "src"
            root.mkdir()
            (root / "sample.c").write_text(self.SRC, encoding="utf-8")
            out = Path(d) / "out"
            report = run(root, out)

            ledger_path = out / "suppressions.json"
            self.assertTrue(ledger_path.exists(),
                            "suppressions.json 未生成，表 3-5 无法复算")
            ledger = json.loads(ledger_path.read_text(encoding="utf-8"))

            self.assertGreater(ledger["total"], 0)
            self.assertEqual(ledger["total"], len(ledger["records"]))
            self.assertTrue(any(k.startswith("P6:")
                                for k in ledger["by_reason"]))
            self.assertEqual(sum(ledger["by_reason"].values()), ledger["total"])
            # 每条记录都要能被独立核验：定位到文件/函数/变量/行
            for rec in ledger["records"]:
                self.assertIn("file", rec)
                self.assertIn("function", rec)
                self.assertIn("reason", rec)
                self.assertIn(rec["pattern"], ("P6", "P8"))

            # summary 里也要有汇总，避免调用方为了取计数再读一遍大文件
            self.assertEqual(report["summary"]["suppressed"]["total"],
                             ledger["total"])
            # 台账记录的是"没成为候选"的访问：受守卫的函数不应出现在候选里，
            # 未受保护的函数必须仍在
            funcs = {f["function"] for f in report["findings"]}
            self.assertNotIn("guarded", funcs)
            self.assertIn("keeper", funcs)


if __name__ == "__main__":
    unittest.main()
