"""Regression tests for the P6 indeterminate-local pass (2026-12-09, fourth round).

`struct K *node;` names a pointer nothing outside the function can have
written. Collapsing that with a member/global (whose constructor may have
filled it) is what made the scanner unable to tell an undefined read from an
ordinary "no contract" deref. Every case below is a shape read out of the
OpenHarmony trees: `drivers_peripheral`, `drivers_hdf_core`, `bundlemanager`.
"""
import tempfile
import unittest
from pathlib import Path

from ohvul.autopilot import _iter_functions, _p6_uninit_locals, scan_p6


def _findings(code: str, header: str = None):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "a.c").write_text(code, encoding="utf-8")
        if header:
            (root / "a.h").write_text(header, encoding="utf-8")
        return scan_p6(root)


def _severity(findings, var):
    for f in findings:
        if f.struct_type == var:
            return f.severity
    return None


class IndeterminateLocalTests(unittest.TestCase):
    def test_bare_local_declaration_is_a_certain_deref(self):
        # the bug shape itself: helper takes T* (by value), so its assignment
        # dies with its own stack frame and the caller is still NULL
        out = _findings(
            "struct K { int a; };\n"
            "static void Fill(struct K *node) { node = 0; }\n"
            "void f(void) {\n"
            "    struct K *node;\n"
            "    Fill(node);\n"
            "    int x = node->a;\n"
            "}\n")
        self.assertEqual(_severity(out, "node"), "high")
        self.assertEqual(out[0].provability, "T1")

    def test_assignment_before_use_is_not_indeterminate(self):
        out = _findings(
            "struct K { int a; };\n"
            "void f(void) {\n"
            "    struct K *node;\n"
            "    node = Get();\n"
            "    int x = node->a;\n"
            "}\n")
        self.assertNotEqual(_severity(out, "node"), "high")

    def test_reference_out_param_fills_the_local(self):
        out = _findings(
            "struct K { int a; };\n"
            "void f(void) {\n"
            "    struct K *node;\n"
            "    Make(&node);\n"
            "    int x = node->a;\n"
            "}\n")
        self.assertNotEqual(_severity(out, "node"), "high")

    def test_static_local_is_zero_initialised_not_indeterminate(self):
        out = _findings(
            "struct K { int a; };\n"
            "void f(void) {\n"
            "    static struct K *node;\n"
            "    int x = node->a;\n"
            "}\n")
        self.assertNotEqual(_severity(out, "node"), "high")

    def test_return_star_is_not_a_declaration(self):
        # drivers_peripheral gas_bme688_driver.c: `return *rc;` fits the
        # "type *name" shape, so the OUTPUT PARAMETER rc was collected as an
        # uninitialised local and every driver with an error-code out-param
        # lit up.
        code = ("struct K { int a; };\n"
                "int32_t f(struct K **out) {\n"
                "    uint8_t i = 0;\n"
                "    *out = 0;\n"
                "    return *out;\n"
                "}\n")
        bodies = [cl for _n, _ps, _l, _b, cl in _iter_functions(code)
                  if _n == "f"]
        self.assertTrue(bodies)
        for cl in bodies:
            self.assertEqual(_p6_uninit_locals(cl), set(),
                             "`*out = 0;` / `return *out;` name no local")
        out = _findings(code)
        self.assertNotEqual(_severity(out, "out"), "high")

    def test_initialiser_list_is_not_a_declarator_list(self):
        # security_deviceauth huks_adapter.c:
        #   const Uint8Buff *inParams[] = { key, message, outHmac };
        # splitting the initialiser on its commas harvested `message` — an
        # ARGUMENT — as an uninitialised local, and all fifteen hmac/kdf/aes
        # helpers lit up at T1.
        code = ("struct U { int len; };\n"
                "int32_t f(const struct U *key, const struct U *message) {\n"
                "    const struct U *inParams[] = { key, message };\n"
                "    return message->len;\n"
                "}\n")
        bodies = [cl for _n, _ps, _l, _b, cl in _iter_functions(code)
                  if _n == "f"]
        self.assertTrue(bodies)
        for cl in bodies:
            self.assertEqual(_p6_uninit_locals(cl), set())

    def test_callee_without_visible_signature_is_not_certain(self):
        # drivers_peripheral codec_component_service.cpp: the callee declares
        # `CodecOMXCore* &core` in another translation unit and does write
        # back — claiming a bug here would be a guess
        out = _findings(
            "struct K { int a; };\n"
            "struct M { int Get(struct K *c); };\n"
            "void f(M *m) {\n"
            "    struct K *core;\n"
            "    auto e = m->Get(core);\n"
            "    if (e) { return; }\n"
            "    int x = core->a;\n"
            "}\n")
        self.assertNotEqual(_severity(out, "core"), "high")


class HeaderContractTests(unittest.TestCase):
    def test_header_reference_parameter_withholds_the_report(self):
        # drivers_peripheral display/…/allocator_service_stub.cpp: the `T*&`
        # contract lives in a header, not in the .c that calls it
        out = _findings(
            "struct K { int a; };\n"
            "void f(M *m) {\n"
            "    struct K *buf = 0;\n"
            "    m->AllocMem(buf);\n"
            "    int x = buf->a;\n"
            "}\n",
            header="struct K;\n"
                   "struct M { int AllocMem(struct K *&handle); };\n")
        self.assertNotEqual(_severity(out, "buf"), "high")

    def test_same_file_by_value_wins_over_header(self):
        # a static definition in the .c is the one the linker resolves, so a
        # header decl of the same name must not mask the real bug
        out = _findings(
            "struct K { int a; };\n"
            "struct M { int Fill(struct K *node); };\n"
            "static int Fill(struct K *node) { node = 0; return 0; }\n"
            "void f(void) {\n"
            "    struct K *node = 0;\n"
            "    Fill(node);\n"
            "    int x = node->a;\n"
            "}\n",
            header="struct K;\n"
                   "struct M { int Fill(struct K *&node); };\n")
        self.assertEqual(_severity(out, "node"), "high")


class PreprocessorArmTests(unittest.TestCase):
    def test_null_in_the_dealloc_arm_does_not_reach_the_live_arm(self):
        # usb/ddk/host/src/linux_adapter.c:1469 — `request = NULL` sits in the
        # #ifdef arm, the dereference in the #else arm
        out = _findings(
            "struct R { int len; int n; };\n"
            "void f(struct R *request) {\n"
            "    request->len = 0;\n"
            "#ifdef ALT\n"
            "    Free(request);\n"
            "    request = 0;\n"
            "#else\n"
            "    int x = request->n;\n"
            "#endif\n"
            "}\n")
        self.assertNotEqual(_severity(out, "request"), "high")

    def test_null_inside_the_same_arm_still_reports(self):
        out = _findings(
            "struct R { int len; };\n"
            "void f(void) {\n"
            "#ifdef ALT\n"
            "    struct R *request = 0;\n"
            "    int x = request->len;\n"
            "#endif\n"
            "}\n")
        self.assertEqual(_severity(out, "request"), "high")

    def test_null_before_the_conditional_still_reports(self):
        out = _findings(
            "struct R { int len; };\n"
            "void f(void) {\n"
            "    struct R *request = 0;\n"
            "    int x = request->len;\n"
            "#ifdef ALT\n"
            "    Report();\n"
            "#endif\n"
            "}\n")
        self.assertEqual(_severity(out, "request"), "high")


if __name__ == "__main__":
    unittest.main()
