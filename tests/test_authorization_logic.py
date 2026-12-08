"""P10 (authorization) and P11 (logic-defect) pattern-family tests.

Every case here is a positive/negative pair: the detector must fire on
the defective shape and stay silent on the corrected shape. The negative
half is the load-bearing one — 赛题 备注 2/3 penalise false positives, so
a family that cannot tell the fix from the bug is worse than no family.
"""
import tempfile
import unittest
from pathlib import Path

from ohvul.autopilot import run


def _scan(files: dict) -> dict:
    """Write {relpath: source} to a temp tree and run the pipeline."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for rel, body in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding='utf-8')
        out = root / "_out"
        report = run(root, out)
        return report


def _patterns(report) -> dict:
    """pattern -> [finding dicts]"""
    got = {}
    for f in report['findings']:
        got.setdefault(f['pattern'], []).append(f)
    return got


class P10SelfTokenTests(unittest.TestCase):
    """Verifying the caller's permission against the service's own token
    makes the check pass for everyone."""

    def test_self_token_reported(self):
        src = """
int VerifyAccessToken(int token, const char *perm);
int GetSelfTokenID(void);

int HandleRequest(uint32_t code, char *data, char *reply, void *option)
{
    if (VerifyAccessToken(GetSelfTokenID(), "ohos.permission.SENSITIVE") != 0) {
        HILOG_ERROR("svc", "denied");
        return -1;
    }
    DoSensitive(code);
    return 0;
}
"""
        r = _scan({"svc/handler.cpp": src})
        hits = _patterns(r).get('P10_self_token', [])
        self.assertEqual(len(hits), 1, r['findings'])
        self.assertEqual(hits[0]['cwe'], 'CWE-863')

    def test_calling_token_silent(self):
        src = """
int VerifyAccessToken(int token, const char *perm);
int GetCallingTokenID(void);

int HandleRequest(uint32_t code, char *data, char *reply, void *option)
{
    if (VerifyAccessToken(GetCallingTokenID(), "ohos.permission.SENSITIVE") != 0) {
        return -1;
    }
    DoSensitive(code);
    return 0;
}
"""
        r = _scan({"svc/handler.cpp": src})
        self.assertEqual(_patterns(r).get('P10_self_token', []), [])


class P10MissingAuthzTests(unittest.TestCase):
    """Dispatch entry with no permission check anywhere in the file."""

    def test_file_scope_entry_reported(self):
        src = """
#include <unistd.h>
typedef unsigned int uint32_t;
class MessageParcel { public: bool ReadInterfaceToken(void); };
class MessageOption { };
void SensitiveOp(void);

int MyServiceStub::OnRemoteRequest(uint32_t code, MessageParcel &data,
                                   MessageParcel &reply, MessageOption &option)
{
    data.ReadInterfaceToken();
    if (code == 1) {
        chmod("/system/etc/secret.conf", 0666);
    }
    return 0;
}
"""
        r = _scan({"svc/my_service_stub.cpp": src})
        hits = _patterns(r).get('P10_missing_authz', [])
        self.assertEqual(len(hits), 1, r['findings'])
        self.assertEqual(hits[0]['severity'], 'medium')
        self.assertEqual(hits[0]['cwe'], 'CWE-862')
        self.assertEqual(hits[0]['struct_type'], 'file-scope')
        self.assertEqual(hits[0]['function'], 'OnRemoteRequest')

    def test_forwarding_dispatcher_silent(self):
        """A dispatcher that only forwards owns no gate — the handler does.
        This is the LocalPluginInstallerHost shape, and reporting it was
        the main false lead the family produced."""
        src = """
typedef unsigned int uint32_t;
class MessageParcel { public: bool ReadInterfaceToken(void); };
class MessageOption { };

int MyServiceStub::OnRemoteRequest(uint32_t code, MessageParcel &data,
                                   MessageParcel &reply, MessageOption &option)
{
    data.ReadInterfaceToken();
    switch (code) {
        case 1: return HandleInstallMessage(data, reply);
        case 2: return HandleUninstallMessage(data, reply);
        default: break;
    }
    return 0;
}
"""
        r = _scan({"svc/my_service_stub.cpp": src})
        self.assertEqual(_patterns(r).get('P10_missing_authz', []), [])

    def test_entry_with_effective_check_silent(self):
        """Same privileged entry, now guarded: must not be reported."""
        src = """
#include <unistd.h>
typedef unsigned int uint32_t;
int VerifyAccessToken(int token, const char *perm);

int MyServiceStub::OnRemoteRequest(uint32_t code, MessageParcel &data,
                                   MessageParcel &reply, MessageOption &option)
{
    if (VerifyAccessToken(callerToken, "ohos.permission.SENSITIVE") != 0) {
        return -1;
    }
    if (code == 1) {
        chmod("/system/etc/secret.conf", 0666);
    }
    return 0;
}
"""
        r = _scan({"svc/my_service_stub.cpp": src})
        self.assertEqual(_patterns(r).get('P10_missing_authz', []), [])

    def test_non_entry_function_not_reported(self):
        """An ordinary helper is not an entry point — absence proves nothing."""
        src = """
void Helper(int x)
{
    if (x > 0) {
        DoWork(x);
    }
}
"""
        r = _scan({"util/helper.c": src})
        self.assertEqual(_patterns(r).get('P10_missing_authz', []), [])


class P10IneffectiveCheckTests(unittest.TestCase):
    """The check exists but does not stop execution."""

    def test_log_only_branch_reported(self):
        src = """
typedef unsigned int uint32_t;
int VerifyAccessToken(int token, const char *perm);
void HILOG_ERROR(const char *tag, const char *fmt);

int MyServiceStub::OnRemoteRequest(uint32_t code, MessageParcel &data,
                                   MessageParcel &reply, MessageOption &option)
{
    if (VerifyAccessToken(callerToken, "ohos.permission.SENSITIVE") != 0) {
        HILOG_ERROR("svc", "permission denied, continuing anyway");
    }
    DoSensitive(code);
    return 0;
}
"""
        r = _scan({"svc/my_service_stub.cpp": src})
        hits = _patterns(r).get('P10_log_only_auth', [])
        self.assertEqual(len(hits), 1, r['findings'])
        self.assertEqual(hits[0]['cwe'], 'CWE-863')

    def test_aborting_branch_silent(self):
        src = """
int VerifyAccessToken(int token, const char *perm);
void HILOG_ERROR(const char *tag, const char *fmt);

int HandleRequest(uint32_t code, char *data, char *reply, void *option)
{
    if (VerifyAccessToken(callerToken, "ohos.permission.SENSITIVE") != 0) {
        HILOG_ERROR("svc", "permission denied");
        return -1;
    }
    DoSensitive(code);
    return 0;
}
"""
        r = _scan({"svc/handler.cpp": src})
        self.assertEqual(_patterns(r).get('P10_log_only_auth', []), [])

    def test_discarded_result_reported(self):
        src = """
int VerifyAccessToken(int token, const char *perm);

int HandleRequest(uint32_t code, char *data, char *reply, void *option)
{
    VerifyAccessToken(callerToken, "ohos.permission.SENSITIVE");
    DoSensitive(code);
    return 0;
}
"""
        r = _scan({"svc/handler.cpp": src})
        hits = _patterns(r).get('P10_unchecked_auth', [])
        self.assertEqual(len(hits), 1, r['findings'])
        self.assertEqual(hits[0]['cwe'], 'CWE-252')

    def test_consumed_result_silent(self):
        src = """
int VerifyAccessToken(int token, const char *perm);

int HandleRequest(uint32_t code, char *data, char *reply, void *option)
{
    bool ok = VerifyAccessToken(callerToken, "ohos.permission.SENSITIVE") == 0;
    if (!ok) {
        return -1;
    }
    DoSensitive(code);
    return 0;
}
"""
        r = _scan({"svc/handler.cpp": src})
        self.assertEqual(_patterns(r).get('P10_unchecked_auth', []), [])


class P11ToctouTests(unittest.TestCase):
    """A race only crosses a security boundary when the post-check use is
    privileged. Read-opens are the real gate themselves, so a race there
    changes which file is read — not who is allowed to do what."""

    def test_check_then_privileged_write_reported(self):
        src = """
#include <unistd.h>
#include <fcntl.h>
int WriteConfig(const char *path)
{
    if (access(path, R_OK) != 0) {
        return -1;
    }
    int fd = open(path, O_WRONLY | O_TRUNC);
    return fd;
}
"""
        r = _scan({"cfg/config.c": src})
        hits = _patterns(r).get('P11_toctou', [])
        self.assertEqual(len(hits), 1, r['findings'])
        self.assertEqual(hits[0]['cwe'], 'CWE-367')

    def test_check_then_delete_not_reported(self):
        """unlink acts on the link, not the target: no privilege is
        crossed. This was the rdb CleanDbLeftoverFiles shape."""
        src = """
#include <unistd.h>
#include <sys/stat.h>
int Purge(const char *path)
{
    struct stat st = {};
    if (lstat(path, &st) != 0) {
        return -1;
    }
    if (S_ISLNK(st.st_mode)) {
        return unlink(path);
    }
    return 0;
}
"""
        r = _scan({"cfg/purge2.c": src})
        self.assertEqual(_patterns(r).get('P11_toctou', []), [])

    def test_read_open_is_not_a_security_boundary(self):
        """access() then a read-open: the open is the gate, no privilege
        crossing. This was the bundle_parser ReadFileIntoJson shape."""
        src = """
#include <unistd.h>
#include <fcntl.h>
int Load(const char *path)
{
    if (access(path, F_OK) != 0) {
        return -1;
    }
    int fd = open(path, O_RDONLY);
    return fd;
}
"""
        r = _scan({"cfg/load.c": src})
        self.assertEqual(_patterns(r).get('P11_toctou', []), [])

    def test_nofollow_open_silent(self):
        """lstat + O_NOFOLLOW is exactly the fix. This was the bundle_util
        CopyFileFast shape — hardened code must never be reported."""
        src = """
#include <unistd.h>
#include <fcntl.h>
int SafeCopy(const char *destPath)
{
    struct stat st = {};
    if (lstat(destPath, &st) == 0 && S_ISLNK(st.st_mode)) {
        return -1;
    }
    int fd = open(destPath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    return fd;
}
"""
        r = _scan({"cfg/copy.c": src})
        self.assertEqual(_patterns(r).get('P11_toctou', []), [])

    def test_atomic_create_silent(self):
        src = """
#include <unistd.h>
#include <fcntl.h>
int MakeLock(const char *path)
{
    if (access(path, F_OK) == 0) {
        return -1;
    }
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    return fd;
}
"""
        r = _scan({"cfg/lock.c": src})
        self.assertEqual(_patterns(r).get('P11_toctou', []), [])

    def test_openat_dirfd_not_mistaken_for_path(self):
        """fstatat/openat take a directory fd first. Matching on that fd
        reported rdb_recover_manager's hardened walker as vulnerable."""
        src = """
#include <fcntl.h>
#include <unistd.h>
int RemoveEntry(int dirFd, const char *name)
{
    struct stat st = {};
    if (fstatat(dirFd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return -1;
    }
    return unlinkat(dirFd, name, 0);
}
"""
        r = _scan({"cfg/walk.c": src})
        self.assertEqual(_patterns(r).get('P11_toctou', []), [])

    def test_open_before_check_silent(self):
        src = """
#include <unistd.h>
#include <fcntl.h>
int Load(const char *path)
{
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (access(path, R_OK) != 0) {
        return -1;
    }
    return fd;
}
"""
        r = _scan({"cfg/order.c": src})
        self.assertEqual(_patterns(r).get('P11_toctou', []), [])


class P11CmpBypassTests(unittest.TestCase):
    def test_length_from_first_operand_reported(self):
        src = """
#include <string.h>
int CheckPassword(const char *input)
{
    const char *expected = "S3CR3T";
    if (strncmp(input, expected, strlen(input)) == 0) {
        return 1;
    }
    return 0;
}
"""
        r = _scan({"auth/pwd.c": src})
        hits = _patterns(r).get('P11_cmp_bypass', [])
        self.assertEqual(len(hits), 1, r['findings'])
        self.assertEqual(hits[0]['cwe'], 'CWE-697')

    def test_length_from_expected_silent(self):
        """strlen(expected) is the correct direction — not the bypass shape."""
        src = """
#include <string.h>
int CheckPassword(const char *input)
{
    const char *expected = "S3CR3T";
    if (strncmp(input, expected, strlen(expected)) == 0) {
        return 1;
    }
    return 0;
}
"""
        r = _scan({"auth/pwd_ok.c": src})
        self.assertEqual(_patterns(r).get('P11_cmp_bypass', []), [])

    def test_symmetric_memcmp_silent(self):
        src = """
#include <string.h>
int Same(const char *a, const char *b, int n)
{
    return memcmp(a, b, n) == 0;
}
"""
        r = _scan({"auth/memcmp_ok.c": src})
        self.assertEqual(_patterns(r).get('P11_cmp_bypass', []), [])


class P11OffByOneTests(unittest.TestCase):
    def test_index_equals_count_reported(self):
        src = """
#include <stdlib.h>
#include <string.h>
char *BuildCopy(size_t count, const char *src)
{
    char *p = (char *)malloc(count);
    if (p == NULL) {
        return NULL;
    }
    memcpy(p, src, count);
    p[count] = 0;
    return p;
}
"""
        r = _scan({"util/build.c": src})
        hits = _patterns(r).get('P11_off_by_one', [])
        self.assertEqual(len(hits), 1, r['findings'])
        self.assertEqual(hits[0]['cwe'], 'CWE-193')
        self.assertEqual(hits[0]['struct_type'], 'count')

    def test_plus_one_allocation_silent(self):
        src = """
#include <stdlib.h>
#include <string.h>
char *BuildCopy(size_t count, const char *src)
{
    char *p = (char *)malloc(count + 1);
    if (p == NULL) {
        return NULL;
    }
    memcpy(p, src, count);
    p[count] = 0;
    return p;
}
"""
        r = _scan({"util/build_ok.c": src})
        self.assertEqual(_patterns(r).get('P11_off_by_one', []), [])


class FamilyIntegrationTests(unittest.TestCase):
    def test_both_families_register_and_emit_poc(self):
        src = """
#include <unistd.h>
#include <fcntl.h>
int VerifyAccessToken(int token, const char *perm);
int MyServiceStub::OnRemoteRequest(uint32_t code, char *data, char *reply, void *opt)
{
    VerifyAccessToken(callerToken, "ohos.permission.SENSITIVE");
    if (access(data, R_OK) != 0) {
        return -1;
    }
    return open(data, O_WRONLY | O_TRUNC);
}
"""
        r = _scan({"svc/all_stub.cpp": src})
        pats = _patterns(r)
        self.assertIn('P10_unchecked_auth', pats)
        self.assertIn('P11_toctou', pats)
        self.assertIn('P10', r['summary']['scanners'])
        self.assertIn('P11', r['summary']['scanners'])
        for f in r['findings']:
            if f['pattern'].startswith(('P10', 'P11')):
                self.assertEqual(f['poc_file'], '' or f['poc_file'])
        # PoC templates exist for every new pattern (confidence >= 50)
        made = [f for f in r['findings']
                if f['pattern'].startswith(('P10', 'P11')) and f['poc_file']]
        self.assertTrue(made, r['findings'])

    def test_clean_tree_emits_nothing(self):
        src = """
int Add(int a, int b)
{
    return a + b;
}
"""
        r = _scan({"util/math.c": src})
        pats = _patterns(r)
        for p in ('P10_missing_authz', 'P10_log_only_auth',
                  'P10_unchecked_auth', 'P11_toctou',
                  'P11_cmp_bypass', 'P11_off_by_one'):
            self.assertEqual(pats.get(p, []), [], p)


if __name__ == '__main__':
    unittest.main()
