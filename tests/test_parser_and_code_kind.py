"""Regression tests for three v33 corrections (2026-12-09, fifth round).

1. `_FUNC_RE` rejected `T Foo::Bar(X *&a) const {` — the trailing `const`
   sits between the parameter list and the body, so every const-qualified
   out-of-line member definition parsed to ZERO functions. 315 of them in
   `drivers_peripheral` alone, all of them unscanned, and the `T *&` contract
   they carry was invisible to `_p6_ref_out_params`.

2. A fact born in one `#ifdef` arm was reaching the other arm: `enclosing()`
   returns the innermost braced block, and for a top-level statement that is
   the whole function body, so the preprocessor-arm refinement never fired.
   `linux_adapter.c:1469` assigned `request = NULL` in the deallocation arm
   and dereferenced it in the live arm.

3. Test-only sources are not shipped, so their defects are classified and
   demoted rather than either inflating the high count or being dropped.
"""
import tempfile
import unittest
from pathlib import Path

from ohvul.autopilot import (
    _FUNC_RE, _code_kind, _iter_functions, _p6_outparam_chunk, _p6_pp_arms,
    _platform_gate, scan_p6, run,
)


class PlatformGateTests(unittest.TestCase):
    """openssl keeps one implementation per OS; the whole file is guarded.

    `crypto/dso/dso_vms.c` opens with `#ifdef OPENSSL_SYS_VMS` at line 12 and
    closes at EOF, `apps/lib/vms_term_sock.c` with `__VMS`. Nothing in them is
    compiled for an ELF target, so their findings describe OpenVMS.
    """

    def test_whole_file_guard_is_detected(self):
        code = ('#include "dso_local.h"\n'
                '\n'
                '#ifdef OPENSSL_SYS_VMS\n'
                '# include <rms.h>\n'
                '# if __INITIAL_POINTER_SIZE == 64\n'
                'void f(char *s) { }\n'
                '# endif\n'
                '#endif\n')
        self.assertEqual(_platform_gate(code), "OPENSSL_SYS_VMS")

    def test_guard_around_one_function_is_not_a_file_gate(self):
        code = ('void f(char *s) { }\n'
                '#ifdef _WIN32\n'
                'void g(char *s) { }\n'
                '#endif\n'
                'void h(char *s) { }\n')
        self.assertIsNone(_platform_gate(code), "the file is built on this target")

    def test_include_guard_around_the_file_is_not_a_platform(self):
        code = ("#ifndef SOME_HEADER_H\n#define SOME_HEADER_H\nvoid f(void);\n#endif\n")
        self.assertIsNone(_platform_gate(code))

    def test_findings_are_demoted_and_reported(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "vms.c").write_text(
                "#ifdef __VMS\nvoid g(char *s){ char b[8]; strcpy(b, s); }\n#endif\n",
                encoding="utf-8")
            report = run(root, root / "out")
            md = (root / "out" / "findings.md").read_text(encoding="utf-8")
        self.assertEqual(report["summary"]["platform"]["high_demoted"], 2)
        self.assertEqual(report["summary"]["high"], 0)
        self.assertTrue(all(f["severity"] == "low" for f in report["findings"]))
        self.assertIn("平台宏", md)
        self.assertIn("__VMS", md)


class ConstQualifiedDefinitionTests(unittest.TestCase):
    def test_const_qualified_definition_is_parsed(self):
        names = [n for n, _p, _l, _b, _c in _iter_functions(
            "int Foo::Bar(int a) const\n{\n    return a;\n}\n")]
        self.assertIn("Bar", names)

    def test_noexcept_override_definition_is_parsed(self):
        names = [n for n, _p, _l, _b, _c in _iter_functions(
            "void Foo::Baz(int a) const noexcept override\n{\n    (void)a;\n}\n")]
        self.assertIn("Baz", names)

    def test_plain_definition_still_parsed(self):
        # the qualifier group must not make the regex greedy about bodies
        names = [n for n, _p, _l, _b, _c in _iter_functions(
            "int Qux(int a)\n{\n    return a;\n}\n")]
        self.assertIn("Qux", names)

    def test_brace_in_qualifier_position_is_not_a_body(self):
        # a `const` that ends a declaration without a body must not match
        self.assertIsNone(_FUNC_RE.search("int Foo::Bar(int a) const;\n"))


class PreprocessorArmScopeTests(unittest.TestCase):
    CODE = (
        "struct R { int a; int b; };\n"
        "static void FreeR(struct R *r);\n"
        "int f(struct R *r)\n"
        "{\n"
        "    if (r == 0) {\n"
        "        return -1;\n"
        "    }\n"
        "#ifdef USE_POOL\n"
        "    FreeR(r);\n"
        "    r = 0;\n"
        "#else\n"
        "    int n = r->a + r->b;\n"
        "    (void)n;\n"
        "#endif\n"
        "    return 0;\n"
        "}\n"
    )

    def test_arms_are_split(self):
        body = [c for n, _p, _l, _b, c in _iter_functions(self.CODE) if n == "f"][0]
        self.assertEqual(len(_p6_pp_arms(body)), 2)

    def test_assignment_in_dead_arm_does_not_taint_live_arm(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.c").write_text(self.CODE, encoding="utf-8")
            high = [f for f in scan_p6(root) if f.severity == "high"]
        self.assertEqual(high, [], [f.description for f in high])

    def test_live_arm_still_reports_a_real_null(self):
        # the mirror case: the *deref* sits in the deallocation arm
        code = (
            "struct R { int a; };\n"
            "int f(struct R *r)\n"
            "{\n"
            "    if (r == 0) {\n"
            "        return -1;\n"
            "    }\n"
            "#ifdef USE_POOL\n"
            "    r = 0;\n"
            "    return r->a;\n"
            "#else\n"
            "    return 0;\n"
            "#endif\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.c").write_text(code, encoding="utf-8")
            high = [f for f in scan_p6(root) if f.severity == "high"]
        self.assertTrue(high, "a null written and deref'd in ONE arm is still a bug")


class OutParamChunkTests(unittest.TestCase):
    """`const` disqualifies a reference only when the REFEREE is const."""

    def test_pointer_to_const_is_an_out_param(self):
        # BundleDataMgr::GetInnerBundleInfoForClone: the pointee is read-only,
        # the pointer is reassigned -> the caller's variable does get filled
        self.assertTrue(_p6_outparam_chunk("const InnerBundleInfo *&info"))
        self.assertTrue(_p6_outparam_chunk("const char *&name"))

    def test_plain_pointer_reference_is_an_out_param(self):
        self.assertTrue(_p6_outparam_chunk("struct AudioHwRender *&hwRender"))
        self.assertTrue(_p6_outparam_chunk("BufferHandle * &handle"))

    def test_const_object_reference_is_an_input(self):
        self.assertFalse(_p6_outparam_chunk("const AllocInfo &info"))
        self.assertFalse(_p6_outparam_chunk("const std::string &permissionName"))

    def test_non_const_object_reference_is_an_out_param(self):
        self.assertTrue(_p6_outparam_chunk("AllocInfo &info"))

    def test_const_pointer_reference_is_an_input(self):
        self.assertFalse(_p6_outparam_chunk("const char *const &name"))

    def test_pointer_to_pointer_by_value_is_an_out_param(self):
        self.assertTrue(_p6_outparam_chunk("struct K **out"))
        self.assertFalse(_p6_outparam_chunk("struct K *node"))


class SwitchArmScopeTests(unittest.TestCase):
    CODE = (
        "struct E { int a; int b; };\n"
        "int f(int step, struct E *e)\n"
        "{\n"
        "    if (e == 0) {\n"
        "        return -1;\n"
        "    }\n"
        "    switch (step) {\n"
        "        case 1:\n"
        "            e->a = 1;\n"
        "            break;\n"
        "        case 2:\n"
        "            e = 0;\n"
        "            break;\n"
        "        default:\n"
        "            e->b = 2;\n"
        "            break;\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )

    def test_assignment_in_one_arm_does_not_reach_the_next(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.c").write_text(self.CODE, encoding="utf-8")
            high = [f for f in scan_p6(root) if f.severity == "high"]
        self.assertEqual(high, [], [f.description for f in high])

    def test_deref_inside_the_same_arm_still_reports(self):
        code = self.CODE.replace("            e->a = 1;\n            break;",
                                 "            e = 0;\n            e->a = 1;\n            break;")
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.c").write_text(code, encoding="utf-8")
            high = [f for f in scan_p6(root) if f.severity == "high"]
        self.assertTrue(high, "null written and deref'd in ONE arm is still a bug")

    def test_fallthrough_arm_keeps_the_fact(self):
        # without `break` the next arm really does run, so no narrowing
        code = self.CODE.replace("            e = 0;\n            break;",
                                 "            e = 0;\n            [[fallthrough]];")
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.c").write_text(code, encoding="utf-8")
            high = [f for f in scan_p6(root) if f.severity == "high"]
        self.assertTrue(high, "a fallthrough arm reaches the next one")


    def test_origin_is_recorded_and_rendered(self):
        code = "void f(void) {\n    int x = 0;\n    (void)x;\n}\n"
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.c").write_text(code, encoding="utf-8")
            out = root / "out"
            report = run(root, out, origin="third_party")
            md = (out / "findings.md").read_text(encoding="utf-8")
        self.assertEqual(report["summary"]["origin"], "third_party")
        self.assertIn("第三方引入", md)

    def test_unknown_origin_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a.c").write_text("void f(void) {}\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                run(root, root / "out", origin="vendor")


class CodeKindTests(unittest.TestCase):
    def test_test_directories(self):
        for p in ("user_auth/test/unittest/co_auth/pool_test.cpp",
                  "camera\\test\\ut\\buffer_manager\\buffer_manager_utest.cpp",
                  "usb/test/fuzztest/x_fuzzer/x_fuzzer.cpp",
                  "audio/test/systemtest/supportlibs/a.cpp"):
            self.assertEqual(_code_kind(p), "test", p)

    def test_product_directories(self):
        for p in ("usb/ddk/device/src/usbfn_cfg_mgr.c",
                  "camera/hal_c/hdi_cif/src/buffer_producer_wrapper.cpp",
                  "contest/parser.c",          # 'test' as a substring
                  "src/latest_thing.c",        # 'test' as a substring
                  "module.c"):                 # tree root
            self.assertEqual(_code_kind(p), "product", p)

    def test_sample_directories(self):
        # applications_app_samples is teaching material and contains a
        # deliberate null deref to mock a child-process crash; the path is
        # what tells it apart from product code.
        self.assertEqual(
            _code_kind("entry/src/main/cpp/ChildProcess.cpp",
                       "applications/standard/app_samples"), "sample")
        self.assertEqual(
            _code_kind("code/DocsSample/Media/AVCodec/x/entry/src/main/cpp/a.cpp",
                       "applications/standard/app_samples"), "sample")
        self.assertEqual(_code_kind("sample/a.c"), "sample")

    def test_sample_word_inside_a_name_is_not_a_sample_dir(self):
        for p in ("framework/samplerate/resampler.c",
                  "media/samplebuffer_helper.cpp"):
            self.assertEqual(_code_kind(p), "product", p)

    def test_high_severity_is_demoted_for_test_sources(self):
        code = (
            "struct K { int a; };\n"
            "void f(void)\n"
            "{\n"
            "    struct K *k = 0;\n"
            "    k->a = 1;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "test").mkdir()
            (root / "test" / "a.c").write_text(code, encoding="utf-8")
            out = root / "out"
            report = run(root, out)
        self.assertEqual(report["summary"]["high"], 0)
        self.assertEqual(report["summary"]["code_kind"]["test_high_demoted"], 1)
        kept = [f for f in report["findings"] if f["severity"] == "low"]
        self.assertTrue(kept, "demoted, not deleted")
        self.assertIn("test-only source", kept[0]["description"])

    def test_high_severity_is_demoted_for_sample_sources(self):
        code = (
            "struct K { int a; };\n"
            "void f(void)\n"
            "{\n"
            "    struct K *k = 0;\n"
            "    k->a = 1;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "samples").mkdir()
            (root / "samples" / "a.c").write_text(code, encoding="utf-8")
            out = root / "out"
            report = run(root, out)
        self.assertEqual(report["summary"]["high"], 0)
        self.assertEqual(report["summary"]["code_kind"]["sample_high_demoted"], 1)
        kept = [f for f in report["findings"] if f["severity"] == "low"]
        self.assertTrue(kept, "demoted, not deleted")
        self.assertIn("sample code", kept[0]["description"])


if __name__ == "__main__":
    unittest.main()
