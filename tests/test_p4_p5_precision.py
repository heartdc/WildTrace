"""Regression tests for the P4/P5 precision pass (2026-12-09, third round).

Every case here is a real false positive read out of the openssl / curl /
cjson trees. They share one root cause family: the scanner compared text
where it should have compared meaning — a substring for a parameter name, a
source-character count for a byte count, a literal name for a capacity.
"""
import tempfile
import unittest
from pathlib import Path

from ohvul.autopilot import (
    _has_bound_check, _has_named_param, _p4_dest_sized_from,
    _p5_format_bound, _p5_literal_bytes, _p5_provably_bounded, _param_names,
    scan_p4, scan_p5,
)


def _write(root: Path, name: str, code: str) -> Path:
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(code, encoding="utf-8")
    return p


class ParamNameTests(unittest.TestCase):
    def test_array_dimensions_are_not_parameters(self):
        # openssl curve25519.c: `uint8_t out[32]` made `'32' in params` true,
        # so a literal size was reported as attacker-controlled input.
        params = "uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]"
        self.assertEqual(_param_names(params), {"out", "scalar", "point"})
        self.assertFalse(_has_named_param(params, "32"))

    def test_macro_array_dimension_is_not_a_parameter(self):
        # ml_kem.c: `entropy[ML_KEM_RANDOM_BYTES]` — the macro is the bound.
        params = ("uint8_t *ctext, uint8_t secret[ML_KEM_SHARED_SECRET_BYTES], "
                  "const uint8_t entropy[ML_KEM_RANDOM_BYTES], scalar *tmp")
        self.assertFalse(_has_named_param(params, "ML_KEM_RANDOM_BYTES"))
        self.assertTrue(_has_named_param(params, "entropy"))

    def test_comma_inside_template_or_function_pointer_does_not_split(self):
        self.assertEqual(_param_names("void (*cb)(int, int), void *arg"),
                         {"cb", "arg"})
        self.assertEqual(_param_names("std::map<int,int> m, int k"), {"m", "k"})


class BoundCheckTests(unittest.TestCase):
    def test_capacity_guard_on_the_right(self):
        # curl ws.c:721 guards ws.c:725 with `randlen >= sizeof(keyval)`.
        self.assertTrue(_has_bound_check(
            "    if(randlen >= sizeof(keyval)) {", "keyval"))

    def test_capacity_guard_on_the_left(self):
        # curl socks_gssapi.c guards each strcpy with `sizeof(buf) > len + ...`.
        self.assertTrue(_has_bound_check(
            "      if(sizeof(buf) > len + status_string.length + 1) {", "buf"))

    def test_member_sizeof_is_not_the_buffer_capacity(self):
        self.assertFalse(_has_bound_check("  if (sizeof(buf->hdr) > n) {", "buf"))


class DestSizedFromTests(unittest.TestCase):
    def test_strdup_idiom_is_safe(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _write(root, "a.c",
                   "char *dup(const char *str) {\n"
                   "    char *out = malloc(strlen(str) + 1);\n"
                   "    strcpy(out, str);\n"
                   "    return out;\n"
                   "}\n")
            self.assertEqual(scan_p4(root), [])

    def test_copy_with_a_caller_length_is_kept(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _write(root, "a.c",
                   "void cipher(unsigned char *out, const unsigned char *in,\n"
                   "            int inl) {\n"
                   "    memcpy(out, in, inl);\n"
                   "}\n")
            self.assertTrue(scan_p4(root))

    def test_assignment_test_is_not_an_allocation(self):
        # `ret == NULL` must not be read as `ret = <alloc>`; when it was, the
        # strdup-adjacent memdup lost its proof and stayed reported.
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _write(root, "a.c",
                   "void *memdup(const void *data, int siz) {\n"
                   "    void *ret = malloc(siz);\n"
                   "    if (ret == NULL) {\n"
                   "        return NULL;\n"
                   "    }\n"
                   "    return memcpy(ret, data, siz);\n"
                   "}\n")
            self.assertEqual(scan_p4(root), [])


class LiteralBoundTests(unittest.TestCase):
    def test_hex_escapes_count_as_one_byte(self):
        self.assertEqual(_p5_literal_bytes("\\x3D\\x0D\\x0A"), 3)

    def test_format_width_is_bounded(self):
        self.assertEqual(_p5_format_bound("rounds=%u"), 18)
        self.assertIsNone(_p5_format_bound("%s"))
        self.assertIsNone(_p5_format_bound("%*d"))

    def test_literal_write_fits_the_buffer(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _write(root, "a.c",
                   "void f(void) {\n"
                   "    char tmp_buf[80];\n"
                   "    unsigned rounds = 1;\n"
                   "    sprintf(tmp_buf, \"rounds=%u\", rounds);\n"
                   "}\n")
            self.assertEqual(scan_p5(root), [])

    def test_unbounded_write_keeps_the_finding(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _write(root, "a.c",
                   "void f(const char *src) {\n"
                   "    char buf[16];\n"
                   "    strcpy(buf, src);\n"
                   "}\n")
            self.assertTrue(scan_p5(root))

    def test_offset_destination_is_never_called_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _write(root, "a.c",
                   "void f(int len) {\n"
                   "    char buf[64];\n"
                   "    strcpy(buf + len, \".\\n\");\n"
                   "}\n")
            self.assertTrue(scan_p5(root))

    def test_provably_bounded_helper_agrees_with_the_scanner(self):
        cl = ("void f(void) {\n    char g[80];\n"
              "    strcpy(g, \"unknown group\");\n}\n")
        self.assertTrue(_p5_provably_bounded(cl, cl, "g", 80))


if __name__ == "__main__":
    unittest.main()
