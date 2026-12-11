/* Stub shim for the three symbols this product does not build.
 *
 * Why it exists: musl's dlopen reads past its hash table when a lookup fails
 * (see docs/analysis section 9 — this is what made every earlier attempt crash
 * inside dlopen with a corrupt stack). Every undefined symbol must therefore
 * resolve, even ones the test path never executes.
 *
 * What is stubbed, and why that is acceptable here:
 *   - OHOS::NWeb::NWebHelper::Instance() / GetDataBase() — the NWeb engine is
 *     not part of this product's build at all.
 *   - OHOS::Webview::VectorToCArrString(...) — defined in webview_ffi.cpp,
 *     which pulls in the whole CJ surface; only GetAccessibleGeolocation uses it.
 *
 * None of them is on the trigger path: the defect fires at `std::string(origin)`
 * inside the FFI entry, before CjAllowGeolocation is called and long before the
 * engine is touched.
 *
 * Symbols are pinned with asm labels so the mangled names match exactly without
 * having to reproduce the real class declarations.
 */
#include <stddef.h>

void *wt_stub_nwebhelper_instance(void)
    __asm__("_ZN4OHOS4NWeb10NWebHelper8InstanceEv");
void *wt_stub_nwebhelper_instance(void) { return NULL; }

/* GetDataBase() 返回 std::shared_ptr<NWebDataBase>。libc++ 对这类非平凡类型
 * 走 sret：调用方在 RDI 传一个隐藏的返回缓冲。桩必须按同样约定写入该缓冲并
 * 把它返回，否则调用方拿到的是未初始化的 shared_ptr，析构时崩。 */
struct shared_ptr_stub { void *ptr; void *ctrl; };

struct shared_ptr_stub *wt_stub_nwebhelper_getdatabase(struct shared_ptr_stub *out)
    __asm__("_ZN4OHOS4NWeb10NWebHelper11GetDataBaseEv");
struct shared_ptr_stub *wt_stub_nwebhelper_getdatabase(struct shared_ptr_stub *out)
{
    out->ptr = NULL;
    out->ctrl = NULL;
    return out;
}

void wt_stub_vector_to_carr(void)
    __asm__("_ZN4OHOS7Webview18VectorToCArrStringERKNSt3__h6vectorINS1_12basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEENS6_IS8_EEEE");
void wt_stub_vector_to_carr(void) { }
