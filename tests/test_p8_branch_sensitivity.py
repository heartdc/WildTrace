"""Paired true/false baselines for the P8 same-function UAF heuristic.

Locks the two documented false-positive shapes (works report 不足#2):
branch-exclusive free (escape-terminated / else-sibling) and callback
closure use — while keeping every true-positive shape firing.
"""
import tempfile
import unittest
from pathlib import Path

from ohvul.autopilot import scan_p8


def _ids(findings, var):
    return [f.finding_id for f in findings if f.struct_type == var]


class P8BranchSensitivityTests(unittest.TestCase):

    def _scan(self, sources):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in sources.items():
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")
            suppressed = []
            findings = scan_p8(root, _suppressed=suppressed)
            return findings, suppressed

    def test_plain_uaf_still_fires(self):
        findings, _ = self._scan({
            "a.c": "void f(int *p) {\n    free(p);\n    p[0] = 1;\n}\n"})
        self.assertTrue(_ids(findings, "p"), "plain free-then-use must fire")

    def test_free_in_nonescaping_branch_still_fires(self):
        findings, _ = self._scan({
            "a.c": ("int f(int err, int *p) {\n"
                    "    if (err) { free(p); }\n"
                    "    p[0] = 1;\n    return 0;\n}\n")})
        self.assertTrue(_ids(findings, "p"),
                        "free without return falls through to the use — live UAF")

    def test_use_before_branch_return_still_fires(self):
        findings, _ = self._scan({
            "a.c": ("int f(int err, int *p) {\n"
                    "    if (err) { free(p); p[0] = 1; return -1; }\n"
                    "    return 0;\n}\n")})
        self.assertTrue(_ids(findings, "p"),
                        "use between the free and the return is on the free path")

    def test_escape_terminated_free_branch_suppressed(self):
        findings, suppressed = self._scan({
            "a.c": ("int f(int err, int *p) {\n"
                    "    if (err != 0) { free(p); return -1; }\n"
                    "    p[0] = 1;\n    return 0;\n}\n")})
        self.assertFalse(_ids(findings, "p"),
                         "error-branch free + return cannot reach the later use")
        self.assertTrue(any("escape-terminated" in s["reason"] for s in suppressed))

    def test_else_sibling_use_suppressed(self):
        findings, suppressed = self._scan({
            "a.c": ("void f(int a, int *p) {\n"
                    "    if (a) { free(p); }\n"
                    "    else { p[0] = 1; }\n}\n")})
        self.assertFalse(_ids(findings, "p"),
                         "the else arm never runs on the free path")
        self.assertTrue(any("else-sibling" in s["reason"] for s in suppressed))

    def test_closure_use_suppressed_with_reason(self):
        findings, suppressed = self._scan({
            "a.cpp": ("struct S { int len; };\n"
                      "void f(S *s) {\n"
                      "    free(s);\n"
                      "    queue.Push([s]() { return s->len; });\n}\n")})
        self.assertFalse(_ids(findings, "s"),
                         "use inside a lambda body is a registered-lifetime lead, "
                         "not a same-execution UAF")
        self.assertTrue(any("closure" in s["reason"] for s in suppressed))

    def test_free_inside_closure_use_inside_still_fires(self):
        findings, _ = self._scan({
            "a.cpp": ("struct S { int len; };\n"
                      "void f(S *s) {\n"
                      "    queue.Push([s]() { free(s); return s->len; });\n}\n")})
        self.assertTrue(_ids(findings, "s"),
                        "free and use inside the same closure body is a live UAF")

    # ---- flag-exclusive ("kill switch") shape -------------------------
    # dsoftbus lnn_net_builder_init.c:252/259. The free branch falls
    # through, so the escape rule sees nothing; the flag set on the free
    # path is what makes the later guard unsatisfiable.

    def test_flag_guard_suppressed(self):
        findings, suppressed = self._scan({
            "a.c": ("int f(int err, int *p) {\n"
                    "    int rc = 0;\n"
                    "    if (err) { free(p); rc = -1; }\n"
                    "    if (rc == 0) { p[0] = 1; }\n"
                    "    return rc;\n}\n")})
        self.assertFalse(_ids(findings, "p"),
                         "rc is -1 on every path that frees, so `if (rc == 0)` "
                         "never reaches the use")
        self.assertTrue(any("flag-exclusive" in s["reason"] for s in suppressed))

    def test_flag_guard_with_error_symbol_suppressed(self):
        findings, suppressed = self._scan({
            "a.c": ("#define OK 0\n#define ERR -1\n"
                    "int f(int bad, int *p) {\n"
                    "    int rc = OK;\n"
                    "    if (bad) { free(p); rc = ERR; }\n"
                    "    if (rc == OK) { p[0] = 1; }\n"
                    "    return rc;\n}\n")})
        self.assertFalse(_ids(findings, "p"))
        self.assertTrue(any("flag-exclusive" in s["reason"] for s in suppressed))

    def test_matching_flag_guard_still_fires(self):
        findings, _ = self._scan({
            "a.c": ("int f(int err, int *p) {\n"
                    "    int rc = 0;\n"
                    "    if (err) { free(p); rc = -1; }\n"
                    "    if (rc == -1) { p[0] = 1; }\n"
                    "    return rc;\n}\n")})
        self.assertTrue(_ids(findings, "p"),
                        "the guard selects exactly the path that freed — live UAF")

    def test_flag_reset_before_use_still_fires(self):
        findings, _ = self._scan({
            "a.c": ("int f(int err, int *p) {\n"
                    "    int rc = 0;\n"
                    "    if (err) { free(p); rc = -1; }\n"
                    "    rc = 0;\n"
                    "    if (rc == 0) { p[0] = 1; }\n"
                    "    return rc;\n}\n")})
        self.assertTrue(_ids(findings, "p"),
                        "the flag is rewritten before the guard — the free path "
                        "can still reach the use")

    def test_flag_set_inside_nested_branch_does_not_suppress(self):
        findings, _ = self._scan({
            "a.c": ("int f(int err, int q, int *p) {\n"
                    "    int rc = 0;\n"
                    "    if (err) { free(p); if (q) { rc = -1; } }\n"
                    "    if (rc == 0) { p[0] = 1; }\n"
                    "    return rc;\n}\n")})
        self.assertTrue(_ids(findings, "p"),
                        "q=0 leaves rc at 0 and still frees — the guard does reach "
                        "the use, so the write is not unconditional")

    def test_flag_guard_on_other_variable_does_not_suppress(self):
        findings, _ = self._scan({
            "a.c": ("int f(int err, int q, int *p) {\n"
                    "    int rc = 0;\n"
                    "    if (err) { free(p); rc = -1; }\n"
                    "    if (q == 0) { p[0] = 1; }\n"
                    "    return rc;\n}\n")})
        self.assertTrue(_ids(findings, "p"),
                        "a guard on `q` says nothing about the free path")

    def test_suppression_log_carries_location(self):
        _, suppressed = self._scan({
            "a.c": ("int f(int err, int *p) {\n"
                    "    if (err != 0) { free(p); return -1; }\n"
                    "    p[0] = 1;\n    return 0;\n}\n")})
        self.assertTrue(suppressed)
        entry = suppressed[0]
        self.assertEqual(entry["file"], "a.c")
        self.assertEqual(entry["function"], "f")
        self.assertEqual(entry["var"], "p")
        self.assertIn("reason", entry)


if __name__ == "__main__":
    unittest.main()
