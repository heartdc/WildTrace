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


class CapacityProofTests(unittest.TestCase):
    """`memcpy(dst, src, n)` is a defect only when nothing proves n <= cap(dst).

    Each case is a shape read out of openssl: the length still comes from a
    parameter, but the function itself establishes the bound.
    """

    def _scan(self, code):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _write(root, "a.c", code)
            return scan_p4(root)

    def test_ossl_assert_guard(self):
        # ssl/s3_cbc.c:364 — guard four lines above the copy.
        self.assertEqual(self._scan(
            "void f(const unsigned char *mac_secret, int mac_secret_length,\n"
            "       void *md_state) {\n"
            "    unsigned char hmac_pad[64];\n"
            "    memset(hmac_pad, 0, 64);\n"
            "    if (!ossl_assert(mac_secret_length <= sizeof(hmac_pad)))\n"
            "        return;\n"
            "    memcpy(hmac_pad, mac_secret, mac_secret_length);\n"
            "}\n"), [])

    def test_cast_and_minus_one_guard(self):
        # ssl/ssl_ciph.c:1308 — `if (len > (int)(sizeof(name) - 1)) return;`
        self.assertEqual(self._scan(
            "int f(const char *elem, int len) {\n"
            "    char name[80];\n"
            "    if (len > (int)(sizeof(name) - 1))\n"
            "        return 1;\n"
            "    memcpy(name, elem, len);\n"
            "    return 0;\n"
            "}\n"), [])

    def test_overflow_test_with_else_arm(self):
        # aes_cbc_hmac_sha1_hw.c:638 — the copy is the else arm.
        self.assertEqual(self._scan(
            "void f(const unsigned char *mac, int len, void *ctx) {\n"
            "    unsigned char hmac_key[64];\n"
            "    if (len > (int)sizeof(hmac_key)) {\n"
            "        sha1_update(&ctx, mac, len);\n"
            "    } else {\n"
            "        memcpy(hmac_key, mac, len);\n"
            "    }\n"
            "}\n"), [])

    def test_length_is_the_declared_capacity(self):
        # crypto/params.c:94 — `copy_integer(dest, dest_len, ...)` and
        # `memcpy(dest, src, dest_len)` fills the buffer without overrunning.
        self.assertEqual(self._scan(
            "void copy_integer(unsigned char *dest, int dest_len,\n"
            "                  const unsigned char *src, int src_len) {\n"
            "    memcpy(dest, src, dest_len);\n"
            "}\n"), [])

    def test_capacity_parameter_guard(self):
        # cipher_null.c:64 — `if (outsize < inl) return 0;`
        self.assertEqual(self._scan(
            "int null_cipher(void *ctx, unsigned char *out, int *outl,\n"
            "                unsigned int outsize, const unsigned char *in,\n"
            "                unsigned int inl) {\n"
            "    if (outsize < inl)\n"
            "        return 0;\n"
            "    memcpy(out, in, inl);\n"
            "    return 1;\n"
            "}\n"), [])

    def test_allocation_size_established_by_a_bail_guard(self):
        # crypto/mem.c:216 — `if (num < old_len) return str;` then malloc(num)
        self.assertEqual(self._scan(
            "void *clear_realloc(void *str, int old_len, int num) {\n"
            "    void *ret;\n"
            "    if (num < old_len) {\n"
            "        return str;\n"
            "    }\n"
            "    ret = malloc(num);\n"
            "    memcpy(ret, str, old_len);\n"
            "    return ret;\n"
            "}\n"), [])

    def test_string_capacity_through_local_definitions(self):
        # crypto/dso/dso_dl.c:155 — `len = a_len + b_len + 1` two levels up
        self.assertEqual(self._scan(
            "char *merge(const char *filespec1, const char *filespec2) {\n"
            "    int spec1len, spec2len, len;\n"
            "    char *merged;\n"
            "    spec1len = strlen(filespec1);\n"
            "    spec2len = strlen(filespec2);\n"
            "    len = spec1len + spec2len + 1;\n"
            "    merged = malloc(len + 2);\n"
            "    strcpy(merged, filespec2);\n"
            "    return merged;\n"
            "}\n"), [])

    # ---- the other direction: none of these prove anything -------------

    def test_guard_on_a_different_variable_does_not_prove(self):
        findings = self._scan(
            "void f(unsigned char *out, const unsigned char *in, int inl,\n"
            "       int other) {\n"
            "    unsigned char buf[16];\n"
            "    if (other > (int)sizeof(buf))\n"
            "        return;\n"
            "    memcpy(buf, in, inl);\n"
            "}\n")
        self.assertTrue(findings, "the guard says nothing about `inl`")

    def test_overflow_arm_that_only_logs_does_not_prove(self):
        findings = self._scan(
            "void f(const unsigned char *mac, int len, void *log) {\n"
            "    unsigned char hmac_key[64];\n"
            "    if (len > (int)sizeof(hmac_key)) {\n"
            "        report(log, len);\n"
            "    }\n"
            "    memcpy(hmac_key, mac, len);\n"
            "}\n")
        self.assertTrue(findings, "the overflow arm logs and falls through")

    def test_copy_inside_the_overflow_arm_still_fires(self):
        findings = self._scan(
            "void f(const unsigned char *mac, int len, void *ctx) {\n"
            "    unsigned char hmac_key[64];\n"
            "    if (len > (int)sizeof(hmac_key)) {\n"
            "        memcpy(hmac_key, mac, len);\n"
            "    }\n"
            "}\n")
        self.assertTrue(findings, "the copy is on the arm that overflows")

    def test_strdup_without_the_extra_byte_still_fires(self):
        findings = self._scan(
            "char *dup(const char *str) {\n"
            "    char *out = malloc(strlen(str));\n"
            "    strcpy(out, str);\n"
            "    return out;\n"
            "}\n")
        self.assertTrue(findings, "malloc(strlen(s)) is one byte short for strcpy")

    def test_allocation_that_ignores_the_length_still_fires(self):
        findings = self._scan(
            "void *dup2(const void *data, int siz) {\n"
            "    void *ret = malloc(64);\n"
            "    memcpy(ret, data, siz);\n"
            "    return ret;\n"
            "}\n")
        self.assertTrue(findings, "a fixed-size allocation proves nothing")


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
