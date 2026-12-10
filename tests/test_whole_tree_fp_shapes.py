"""Paired true/false baselines for the four false-positive shapes found on
the whole-tree OpenHarmony sweep (2026-12-10).

Every case here came out of a real repository, was read by hand, and was
proved to be a non-issue; the true-positive twin sits next to it so the fix
cannot be "suppress everything that looks like this".

    switch arm     communication_bluetooth_service, 7 findings
    out-param      multimedia_midi_framework, 2 findings
    `||` chain     multimedia_camera_framework, 1 finding
    deleter lambda telephony_core_service, 2 findings
    error-path     drivers_peripheral, 1 finding
"""
import tempfile
import unittest
from pathlib import Path

from ohvul.autopilot import scan_p3, scan_p4, scan_p5, scan_p6, scan_p8, scan_p9, scan_p10
from ohvul.cross_uaf import scan_cross_uaf


def _scan_tree(fn, sources):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, text in sources.items():
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        return fn(root)


def _hits(findings, needle):
    return [f for f in findings
            if f.severity == "high" and needle in f.file.replace("\\", "/")]


class SwitchArmFreeTests(unittest.TestCase):
    """A `free` in one case arm cannot reach the next arm's code."""

    SRC = """\
struct Ch { int dlci; int state; };
struct Sess { int id; };
void RfcommRemoveChannel(struct Ch *c) { free(c); }

void Recv(struct Ch *ch, struct Sess *s, int result)
{
    switch (ch->state) {
        case 1:
            if (result != 0) {
                RfcommRemoveChannel(ch);
                Touch(s);
                break;
            }
            ch->state = 2;
            break;
        case 2:
            ch->dlci = 4;
            break;
        default:
            break;
    }
}
"""

    def test_cross_arm_use_is_not_a_uaf(self):
        findings = _scan_tree(scan_cross_uaf, {"a.c": self.SRC})
        self.assertEqual(_hits(findings, "a.c"), [],
                         "the next case arm is a different execution")

    def test_arm_without_break_still_fires(self):
        src = self.SRC.replace("                Touch(s);\n                break;\n",
                               "                Touch(s);\n")
        findings = _scan_tree(scan_cross_uaf, {"a.c": src})
        self.assertTrue(_hits(findings, "a.c"),
                        "a falling-through arm DOES reach the next arm")


class OutParamOverloadTests(unittest.TestCase):
    """A same-named local overload must not hide the header's out-param."""

    HDR = """\
class Device {
public:
    int OpenInputPort(std::shared_ptr<Conn> &inputConnection, long deviceId, int idx);
};
"""
    CPP = """\
int Controller::OpenInputPort(unsigned id, std::shared_ptr<Ring> &buffer, long d, int i)
{
    return 0;
}

int Controller::Create(unsigned clientId, long deviceId, int portIndex)
{
    std::shared_ptr<Conn> inputConnection = nullptr;
    auto ret = deviceManager_->OpenInputPort(inputConnection, deviceId, portIndex);
    if (ret != 0) {
        return ret;
    }
    return inputConnection->AddClientConnection(clientId, deviceId);
}
"""

    def test_arity_mismatch_falls_back_to_header(self):
        findings = _scan_tree(scan_p6, {"inc/device.h": self.HDR,
                                        "src/controller.cpp": self.CPP})
        self.assertEqual(_hits(findings, "controller.cpp"), [],
                         "the header declares the out-param")

    def test_out_param_still_needs_a_guard_when_not_filled(self):
        src = self.CPP.replace(
            "    auto ret = deviceManager_->OpenInputPort(inputConnection, deviceId, portIndex);\n", "")
        findings = _scan_tree(scan_p6, {"inc/device.h": self.HDR,
                                        "src/controller.cpp": src})
        self.assertTrue(_hits(findings, "controller.cpp"),
                        "never filled -> the deref is real")


class OrChainGuardTests(unittest.TestCase):
    """`p == nullptr || p->x` evaluates the right side only when p is set."""

    def test_or_chain_in_an_initialiser_is_safe(self):
        src = """\
struct D { int width; };
void f(const struct D *d, struct D *best)
{
    std::shared_ptr<D> maxSizeProfile = nullptr;
    bool bigger = maxSizeProfile == nullptr || d->width > maxSizeProfile->width;
    (void)bigger;
}
"""
        findings = _scan_tree(scan_p6, {"a.cpp": src})
        self.assertEqual(_hits(findings, "a.cpp"), [])

    def test_plain_deref_after_null_init_still_fires(self):
        src = """\
struct D { int width; };
void f(struct D *d)
{
    struct D *best = NULL;
    int w = best->width;
    (void)w;
}
"""
        findings = _scan_tree(scan_p6, {"a.cpp": src})
        self.assertTrue(_hits(findings, "a.cpp"))


class DeleterLambdaTests(unittest.TestCase):
    """A custom deleter body runs at destruction, not at construction."""

    SRC = """\
std::shared_ptr<unsigned char> HexStringConvertToBytes(int outlen)
{
    unsigned char *cache = (unsigned char *)calloc(outlen + 1, sizeof(unsigned char));
    if (cache == nullptr) {
        return nullptr;
    }
    std::shared_ptr<unsigned char> ptr(cache, [](unsigned char *ptr) { free(ptr); });
    unsigned char *ret = ptr.get();
    ret[0] = 1;
    return ptr;
}
"""

    def test_deleter_is_not_an_immediate_free(self):
        findings = _scan_tree(scan_p8, {"a.cpp": self.SRC})
        self.assertEqual(_hits(findings, "a.cpp"), [])

    def test_immediately_invoked_lambda_still_fires(self):
        src = """\
void f(int *p)
{
    [&]() { free(p); }();
    p[0] = 1;
}
"""
        findings = _scan_tree(scan_p8, {"a.cpp": src})
        self.assertTrue(_hits(findings, "a.cpp"),
                        "a lambda that runs in place really does free")


class MemberNameCollisionTests(unittest.TestCase):
    """A local and a member may share a name; `.reset()` on the member
    is not a reset of the local."""

    SRC = """\
void ParseSheetStyle(JSObject *paramObj, SheetStyle &sheetStyle)
{
    auto placement = paramObj->GetProperty("placement");
    sheetStyle.placement.reset();
    if (placement->IsNumber()) {
        sheetStyle.placement = placement->ToNumber<int32_t>();
    }
}
"""

    def test_member_reset_does_not_null_the_local(self):
        findings = _scan_tree(scan_p6, {"a.cpp": self.SRC})
        self.assertEqual(_hits(findings, "a.cpp"), [])

    def test_reset_of_the_local_itself_still_fires(self):
        src = """\
void ParseSheetStyle(SheetStyle &sheetStyle)
{
    std::unique_ptr<int> placement = std::make_unique<int>(1);
    placement.reset();
    int v = placement->size();
    (void)v;
}
"""
        findings = _scan_tree(scan_p6, {"a.cpp": src})
        self.assertTrue(_hits(findings, "a.cpp"),
                        "reset() with no argument really does null the pointer")


class DeferredCallbackTests(unittest.TestCase):
    """A named lambda frees when it is called, not where it is written."""

    SRC = """\
struct CmdInfo { unsigned magic; char data[64]; };

std::string SendLeakCmdInfo(int fd)
{
    CmdInfo *cmdInfo = static_cast<CmdInfo *>(calloc(1, sizeof(CmdInfo)));
    if (cmdInfo == nullptr) {
        return "";
    }
    auto cleanup = [cmdInfo, fd]() {
        if (cmdInfo) {
            free(cmdInfo);
        }
        close(fd);
    };
    cmdInfo->magic = 1;
    std::string data = cmdInfo->data;
    cleanup();
    return data;
}
"""

    def test_callback_body_is_not_an_immediate_free(self):
        findings = _scan_tree(scan_p8, {"a.cpp": self.SRC})
        self.assertEqual(_hits(findings, "a.cpp"), [])


class CalleeFreesOnErrorTests(unittest.TestCase):
    """Callee frees on its error arm; caller returns before its own free."""

    SRC = """\
static int CheckTokenAndLog(char *token, char *buf)
{
    if (token == NULL) {
        free(buf);
        return -1;
    }
    return 0;
}

static int GetSignalInfo(void)
{
    char *buf = (char *)calloc(16, sizeof(char));
    char *token = strtok_r(buf, "=", NULL);
    while (token != NULL) {
        if (CheckTokenAndLog(token, buf) != 0) { return -1; }
        token = strtok_r(NULL, "=", NULL);
    }
    free(buf);
    return 0;
}
"""

    def test_caller_returns_before_its_own_free(self):
        findings = _scan_tree(scan_cross_uaf, {"a.c": self.SRC})
        self.assertEqual(_hits(findings, "a.c"), [])

    def test_caller_that_ignores_the_result_still_fires(self):
        src = self.SRC.replace("if (CheckTokenAndLog(token, buf) != 0) { return -1; }",
                               "CheckTokenAndLog(token, buf);")
        findings = _scan_tree(scan_cross_uaf, {"a.c": src})
        self.assertTrue(_hits(findings, "a.c"),
                        "the result is ignored, both frees run")


class DeferredStateOrderTests(unittest.TestCase):
    """Two positions whose state the definition-site order cannot describe."""

    def test_for_increment_runs_after_the_body(self):
        # developtools_profiler plugin_watcher.cpp:119 — the parser assigns
        # `event` as the first statement of the body, but `event->len` sits
        # in the increment clause, which runs after a whole iteration.
        src = """\
struct inotify_event { int wd; unsigned mask; unsigned len; char name[8]; };
static void OnPluginAdded(const char *p);
int MonitorIsSet(int fd, int maxbuf)
{
    const struct inotify_event *event = nullptr;
    char buffer[4096] = {0};
    char *ptr = nullptr;
    long readLength = read(fd, buffer, maxbuf);
    if (readLength == -1) {
        return 0;
    }
    for (ptr = buffer; ptr < buffer + readLength;
         ptr += sizeof(struct inotify_event) + event->len) {
        event = (const struct inotify_event *)ptr;
        if (event->mask & 1) {
            continue;
        }
        OnPluginAdded(event->name);
    }
    return 1;
}
"""
        findings = _scan_tree(scan_p6, {"a.c": src})
        self.assertEqual(_hits(findings, "a.c"), [],
                         "the increment clause sees the earlier body's assignment")

    def test_increment_still_flags_a_pointer_never_assigned(self):
        src = """\
struct inotify_event { int wd; unsigned len; char name[8]; };
int Walk(int fd, int maxbuf)
{
    const struct inotify_event *event = nullptr;
    char *ptr = (char *)0;
    for (ptr = 0; ptr < (char *)maxbuf;
         ptr += sizeof(struct inotify_event) + event->len) {
        (void)ptr;
    }
    return 0;
}
"""
        findings = _scan_tree(scan_p6, {"a.c": src})
        self.assertTrue(_hits(findings, "a.c"),
                        "nothing ever assigns event, so the deref is real")

    def test_reference_capture_assigned_before_invocation(self):
        # ability_form_fwk ets_form_host.cpp:3942 — `env` is a local captured
        # by reference, assigned and null-checked before doCallback() runs.
        src = """\
typedef struct EnvStub ani_env;
typedef int ani_status;
struct Mgr { void *vm_; bool Inner(); };
ani_env *GetEnvFromVm(void *vm);
bool Mgr::Inner()
{
    ani_env *env = nullptr;
    auto doCallback = [this, &env]() -> bool {
        ani_status status = env->FindClass(0);
        return status == 0;
    };
    env = GetEnvFromVm(vm_);
    if (env == nullptr) {
        return false;
    }
    return doCallback();
}
"""
        findings = _scan_tree(scan_p6, {"a.cpp": src})
        self.assertEqual(_hits(findings, "a.cpp"), [],
                         "the body runs after the assignment, not at the definition")

    def test_by_value_capture_still_fires(self):
        src = """\
typedef struct EnvStub ani_env;
struct Mgr { bool Inner(); };
bool Mgr::Inner()
{
    ani_env *env = nullptr;
    auto doCallback = [env]() -> bool {
        return env->FindClass(0) == 0;
    };
    return doCallback();
}
"""
        findings = _scan_tree(scan_p6, {"a.cpp": src})
        self.assertTrue(_hits(findings, "a.cpp"),
                        "a by-value capture copies the null at definition time")

    def test_reference_capture_never_assigned_still_fires(self):
        src = """\
typedef struct EnvStub ani_env;
struct Mgr { bool Inner(); };
bool Mgr::Inner()
{
    ani_env *env = nullptr;
    auto doCallback = [&env]() -> bool {
        return env->FindClass(0) == 0;
    };
    return doCallback();
}
"""
        findings = _scan_tree(scan_p6, {"a.cpp": src})
        self.assertTrue(_hits(findings, "a.cpp"),
                        "no assignment anywhere, so the deref is real")


class ParameterShadowTests(unittest.TestCase):
    """A nested declaration of a parameter's name must not poison the parameter.

    notification_eventhandler `ani_emitter.cpp:83` — `GetSharedSerializeData`
    takes `ani_env *env` and its shared_ptr deleter declares a fresh
    `ani_env *env;`. The declaration sets are name-based, so the shadow made
    the PARAMETER read as an indeterminate local for the whole body.
    """

    SRC = """\
typedef struct EnvStub ani_env;
typedef struct VmStub ani_vm;
struct Mgr { bool f(); };
bool Mgr::f(ani_env *env)
{
    int status = env->GetVM(0);
    if (status != 0) {
        return false;
    }
    auto cleanup = []() {
        ani_env *env;
        ani_vm *vm = GetVm();
        if (vm != nullptr) {
            ReleaseAniData(env, vm);
        }
    };
    cleanup();
    return true;
}
"""

    def test_shadowed_parameter_keeps_its_caller_supplied_value(self):
        findings = _scan_tree(scan_p6, {"a.cpp": self.SRC})
        self.assertEqual(_hits(findings, "a.cpp"), [],
                         "the deref uses the parameter, which the caller set")

    def test_a_real_indeterminate_local_still_fires(self):
        src = """\
typedef struct EnvStub ani_env;
struct Mgr { bool f(); };
bool Mgr::f(ani_env *env)
{
    ani_env *other;
    int status = other->GetVM(0);
    (void)env;
    return status == 0;
}
"""
        findings = _scan_tree(scan_p6, {"a.cpp": src})
        self.assertTrue(_hits(findings, "a.cpp"),
                        "nothing ever assigns other, so the deref is real")


class VoidReporterTests(unittest.TestCase):
    """A void callee has no verdict to discard.

    `pbap_pse_service_impl.cpp:214` calls `VerifyPermissionResult(addr,
    isAccess)` — the REPORTER of a decision its caller already took (it
    posts `PBAP_PSE_VERIFY_RESULT_EVT`). The `Verify*Permission` name alone
    read as a check whose verdict was being thrown away, and the suggested
    fix ("act on the return value") does not even compile.
    """

    SRC = """\
void VerifyPermissionResult(const std::string &address, bool isAccess)
{
    PbapPseMessage event(PBAP_PSE_VERIFY_RESULT_EVT);
    event.dev_ = address;
    PostEvent(event);
}

void SetPhoneBookAccessAuthorization(const std::string &address)
{
    bool isAccess = true;
    VerifyPermissionResult(address, isAccess);
}
"""

    def test_void_reporter_is_not_a_discarded_check(self):
        findings = _scan_tree(scan_p10, {"a.cpp": self.SRC})
        self.assertEqual(_hits(findings, "a.cpp"), [],
                         "a void callee cannot hand back a decision")

    def test_a_real_discarded_check_still_fires(self):
        src = """\
int CheckCallingPermission(const char *permission);

void GrantUriPermission(const std::string &uri)
{
    CheckCallingPermission("ohos.permission.MANAGE_URI");
    DoGrant(uri);
}
"""
        findings = _scan_tree(scan_p10, {"a.cpp": src})
        hits = _hits(findings, "a.cpp")
        self.assertTrue(hits, "the verdict really is dropped here")
        self.assertEqual(hits[0].pattern, "P10_unchecked_auth")


class CallFailureArmTests(unittest.TestCase):
    """The call that frees is the subject of `if (!Cal(..)) { <exit> }`.

    player_framework `cj_avplayer_ffi.cpp:1154`: `GetServerIpAddress` frees
    the `infos` array on its failure arm and the caller returns from that
    same arm, so every later use is on the success path.
    """

    FNS = """\
struct Fmt { int x; };
struct Info { void *value; int key; };
bool GetServerIpAddress(struct Fmt *f, struct Info *infos, long *idx)
{
    infos[*idx].key = 1;
    if (f->x < 0) {
        free(infos);
        return false;
    }
    return true;
}
"""

    def test_failure_arm_that_exits_is_exclusive(self):
        src = self.FNS + """
int ConvertPlaybackInfo(struct Fmt *f)
{
    struct Info *infos = (struct Info *)malloc(sizeof(struct Info) * 8);
    long index = 0;
    if (!GetServerIpAddress(f, infos, &index)) {
        return 0;
    }
    infos[index].key = 1;
    return 1;
}
"""
        self.assertEqual(_scan_tree(scan_cross_uaf, {"a.c": src}), [],
                         "the use only runs when the callee did not free")

    def test_inverted_polarity_still_fires(self):
        src = self.FNS + """
int BadConvert(struct Fmt *f)
{
    struct Info *infos = (struct Info *)malloc(sizeof(struct Info) * 8);
    long index = 0;
    if (GetServerIpAddress(f, infos, &index)) {
        return 0;
    }
    infos[index].key = 1;
    return 1;
}
"""
        self.assertTrue(_hits(_scan_tree(scan_cross_uaf, {"a.c": src}), "a.c"),
                        "the fall-through path IS the arm that freed")

    def test_arm_that_falls_through_still_fires(self):
        src = self.FNS + """
int FallsThrough(struct Fmt *f)
{
    struct Info *infos = (struct Info *)malloc(sizeof(struct Info) * 8);
    long index = 0;
    if (!GetServerIpAddress(f, infos, &index)) {
        LogAndContinue(1);
    }
    infos[index].key = 1;
    return 1;
}
"""
        self.assertTrue(_hits(_scan_tree(scan_cross_uaf, {"a.c": src}), "a.c"),
                        "an arm that does not jump keeps the freed pointer live")

    def test_conjunction_in_the_condition_still_fires(self):
        src = self.FNS + """
int AndCond(struct Fmt *f, int y)
{
    struct Info *infos = (struct Info *)malloc(sizeof(struct Info) * 8);
    long index = 0;
    if (y && !GetServerIpAddress(f, infos, &index)) {
        return 0;
    }
    infos[index].key = 1;
    return 1;
}
"""
        self.assertTrue(_hits(_scan_tree(scan_cross_uaf, {"a.c": src}), "a.c"),
                        "with && the arm can be missed while the call failed")


class DestinationCapacityTests(unittest.TestCase):
    """The destination's capacity can come from a house allocator or an
    out-parameter contract, not only from malloc/sizeof."""

    def test_house_allocator_sizes_the_destination(self):
        src = """\
void f(const char *s, unsigned n)
{
    char *buf = HmcMalloc(n + 1);
    if (buf == nullptr) { return; }
    memcpy(buf, s, n);
    buf[n] = 0;
}
"""
        self.assertEqual(_scan_tree(scan_p4, {"a.cpp": src}), [],
                         "capacity n+1 covers an n-byte fill")

    def test_outparam_allocator_sizes_the_destination(self):
        src = """\
void f(const void *data, int size)
{
    void *native = nullptr;
    napi_value box = nullptr;
    if (napi_create_arraybuffer(env, size, &native, &box) != 0) { return; }
    memcpy(native, data, size);
}
"""
        self.assertEqual(_scan_tree(scan_p4, {"a.cpp": src}), [],
                         "the callee allocated exactly `size` bytes")

    def test_fixed_buffer_still_fires(self):
        src = """\
void f(const char *s, unsigned n)
{
    char buf[16];
    memcpy(buf, s, n);
}
"""
        hits = _hits(_scan_tree(scan_p4, {"a.cpp": src}), "a.cpp")
        self.assertTrue(hits, "a 16-byte buffer cannot take an unbounded n")


class LogOnlyAuthPolarityTests(unittest.TestCase):
    """`if (check) { log }` on the ALLOWED path is not a swallowed denial."""

    def test_positive_check_that_logs_is_not_a_denial(self):
        src = """\
void TaskManager::TryCreateWorkerForPerformance()
{
    int32_t imageProcessType = GetImageProcessType();
    if (IsSystemApp() && imageProcessType == TEMPLATE_PROCESS_TYPE) {
        HILOG_INFO("taskpool:: skip pre create, processType:%{public}d.", imageProcessType);
    } else {
        CreateWorkers(hostEnv_);
    }
}
"""
        self.assertEqual(_scan_tree(scan_p10, {"a.cpp": src}), [],
                         "the log runs when the check PASSED")

    def test_negated_check_that_only_logs_still_fires(self):
        src = """\
void PrivilegedHandler()
{
    if (!CheckCallingPermission("ohos.permission.MANAGE")) {
        HILOGE("no permission");
    }
    DoPrivilegedWork();
}
"""
        hits = _hits(_scan_tree(scan_p10, {"a.cpp": src}), "a.cpp")
        self.assertTrue(hits, "execution continues past a logged denial")
        self.assertEqual(hits[0].pattern, "P10_log_only_auth")


class OutParamRebindTests(unittest.TestCase):
    """`SendCommand(…, &p)` rebinds `p`; the AT-command path does this."""

    FNS = """\
struct Response { int success; };
void FreeResponseInfo(struct Response *resp)
{
    if (resp == NULL) {
        return;
    }
    free(resp);
}
int SendCommandLock(const char *cmd, void *unused, int n, struct Response **out)
{
    *out = AllocateResponse();
    return 0;
}
"""

    def test_outparam_rebind_retires_the_pointer(self):
        src = self.FNS + """
int ModemInit(void)
{
    struct Response *pResponse = NULL;
    int err = SendCommandLock("ATE0Q0V1", NULL, 0, &pResponse);
    FreeResponseInfo(pResponse);
    err = SendCommandLock("AT+CREG=2", NULL, 0, &pResponse);
    if (err != 0 || !pResponse->success) {
        return -1;
    }
    return 0;
}
"""
        self.assertEqual(_scan_tree(scan_cross_uaf, {"a.c": src}), [],
                         "the second call writes a fresh pointer into p")

    def test_use_without_rebind_still_fires(self):
        src = self.FNS + """
int ModemInit(void)
{
    struct Response *pResponse = NULL;
    int err = SendCommandLock("ATE0Q0V1", NULL, 0, &pResponse);
    FreeResponseInfo(pResponse);
    if (err != 0 || !pResponse->success) {
        return -1;
    }
    return 0;
}
"""
        self.assertTrue(_hits(_scan_tree(scan_cross_uaf, {"a.c": src}), "a.c"),
                        "nothing wrote a new pointer, so the read is of the freed one")


class AliasBindingTests(unittest.TestCase):
    """`hvb_memcpy` IS memcpy — there is no capacity here to check."""

    def test_alias_binding_is_not_a_copy_site(self):
        src = """\
void *hvb_memcpy(void *dest, const void *src, size_t n)
{
    return memcpy(dest, src, n);
}
"""
        self.assertEqual(_scan_tree(scan_p4, {"a.c": src}), [],
                         "the destination belongs to the caller")

    def test_a_one_line_copy_with_its_own_contract_still_fires(self):
        src = """\
void cipher(unsigned char *out, const unsigned char *in, int inl)
{
    memcpy(out, in, inl);
}
"""
        self.assertTrue(_hits(_scan_tree(scan_p4, {"a.c": src}), "a.c"),
                        "this function invents an unbounded length")


class SeverityCalibrationTests(unittest.TestCase):
    """Two rules whose `high` was never earned by evidence."""

    def test_nested_head_is_a_shape_hint_not_a_verdict(self):
        src = """\
void f(CArrX arr)
{
    for (int i = 0; i < arr.size; i++) {
        free(arr.head[i].pssh.head);
    }
}
"""
        findings = _scan_tree(scan_p3, {"src/cj/a.cpp": src})
        self.assertTrue(findings, "the shape is still reported")
        self.assertEqual({f.severity for f in findings}, {"medium"},
                         "a regex match cannot claim a defect")

    def test_self_token_under_napi_is_the_caller_token(self):
        src = """\
int Check(const char *perm)
{
    return VerifyAccessToken(GetSelfTokenID(), perm);
}
"""
        self.assertEqual(
            _hits(_scan_tree(scan_p10, {"interfaces/kits/napi/a.cpp": src}),
                  "a.cpp"), [],
            "a NAPI module runs inside the calling app")

    def test_self_token_outside_napi_still_fires(self):
        src = """\
int Check(const char *perm)
{
    return VerifyAccessToken(GetSelfTokenID(), perm);
}
"""
        hits = _hits(_scan_tree(scan_p10, {"services/foo/src/a.cpp": src}),
                     "a.cpp")
        self.assertTrue(hits, "a system service must check the CALLER's token")
        self.assertEqual(hits[0].pattern, "P10_self_token")


class KernelIdiomTests(unittest.TestCase):
    """Rules tuned on OH userland read kernel-shaped C backwards.

    These are the four shapes behind most of the 2,917 findings the two
    kernel trees produced, plus the two that must keep firing.
    """

    def test_named_format_constant_is_not_user_data(self):
        src = """\
static const char fmt_serial[] =
    "S:  SerialNumber=%.100s\\n";

void show(char *start, const char *serial)
{
    sprintf(start, fmt_serial, serial);
}
"""
        self.assertEqual(_scan_tree(scan_p9, {"a.c": src}), [],
                         "the identifier names a literal, fixed at compile time")

    def test_a_mutable_format_variable_still_fires(self):
        src = """\
void show(char *start, const char *serial, const char *pattern)
{
    sprintf(start, pattern, serial);
}
"""
        self.assertTrue(_hits(_scan_tree(scan_p9, {"a.c": src}), "a.c"),
                        "`pattern` is not initialised from a literal here")

    def test_a_buffer_filled_from_data_still_fires(self):
        src = """\
void show(char *start, const char *serial, const char *src)
{
    char buf[64];
    strcpy(buf, src);
    sprintf(start, buf, serial);
}
"""
        self.assertTrue(_hits(_scan_tree(scan_p9, {"a.c": src}), "a.c"),
                        "the initialiser is data, not a literal")

    def test_format_parameter_of_a_variadic_helper_is_a_backend(self):
        src = """\
int wrap(const char *str, ...)
{
    va_list args;
    char buf[256];
    va_start(args, str);
    return vsnprintf(buf, sizeof(buf), str, args);
}
"""
        self.assertEqual(_scan_tree(scan_p9, {"a.c": src}), [],
                         "the signature is the print-backend contract")

    def test_non_variadic_passthrough_still_fires(self):
        src = """\
void log_msg(const char *msg)
{
    printf(msg);
}
"""
        self.assertTrue(_hits(_scan_tree(scan_p9, {"a.c": src}), "a.c"),
                        "no va_list, no variadic: this prints data as a format")

    def test_macro_sized_buffer_guarded_by_the_same_macro(self):
        src = """\
void f(const char *buf, unsigned count)
{
    char fw_name[NAME_MAX];
    if (count >= NAME_MAX) { return; }
    memcpy(fw_name, buf, count);
}
"""
        self.assertEqual(_scan_tree(scan_p4, {"a.c": src}), [],
                         "the guard names the buffer's own capacity macro")

    def test_same_macro_without_the_guard_still_fires(self):
        src = """\
void f(const char *buf, unsigned count)
{
    char fw_name[NAME_MAX];
    memcpy(fw_name, buf, count);
}
"""
        self.assertTrue(_hits(_scan_tree(scan_p4, {"a.c": src}), "a.c"))

    def test_lowercase_allocator_sizes_the_destination(self):
        src = """\
int f(const void *data, unsigned len)
{
    void *p = dma_alloc_coherent(dev, len + 32, &pa, GFP_KERNEL);
    if (!p) { return -1; }
    memcpy(p, data, len);
    return 0;
}
"""
        self.assertEqual(_scan_tree(scan_p4, {"a.c": src}), [],
                         "capacity is len+32, the copy is len")

    def test_fixed_size_allocation_still_fires(self):
        src = """\
int f(const void *data, unsigned len)
{
    void *p = kmalloc(16);
    if (!p) { return -1; }
    memcpy(p, data, len);
    return 0;
}
"""
        self.assertTrue(_hits(_scan_tree(scan_p4, {"a.c": src}), "a.c"),
                        "16 bytes says nothing about len")

    def test_numeric_only_overflow_drops_a_tier(self):
        src = """\
void f(unsigned irq)
{
    char name[10];
    sprintf(name, "%d", irq);
}
"""
        found = _scan_tree(scan_p5, {"a.c": src})
        self.assertTrue(found, "the write is still reported")
        self.assertEqual({f.severity for f in found}, {"medium"},
                         "the width is fixed by the conversion, not by a caller")

    def test_percent_s_overflow_stays_high(self):
        src = """\
void f(const char *s)
{
    char name[10];
    sprintf(name, "%s", s);
}
"""
        self.assertEqual(
            {f.severity for f in _hits(_scan_tree(scan_p5, {"a.c": src}), "a.c")},
            {"high"}, "the length here is caller-controlled")


if __name__ == "__main__":
    unittest.main()
