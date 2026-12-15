/* Compile-only stub for a build-generated (IDL) header.
 *
 * appaccount_common.h includes this header; the OH build generates it from IDL
 * and it is absent from the source snapshot and out/. Only the declarations
 * used by appaccount_common.h are provided, and the class is not instantiated
 * by the translation unit under test (appaccount_parameter_parse.cpp).
 */
#ifndef WT_STUB_APP_ACCOUNT_AUTHENTICATOR_CALLBACK_STUB_H
#define WT_STUB_APP_ACCOUNT_AUTHENTICATOR_CALLBACK_STUB_H

#include "iapp_account_authenticator_callback.h"

namespace OHOS {
namespace AccountSA {

class AppAccountAuthenticatorCallbackStub : public IAppAccountAuthenticatorCallback {
public:
    AppAccountAuthenticatorCallbackStub() = default;
    ~AppAccountAuthenticatorCallbackStub() override = default;
};

}  // namespace AccountSA
}  // namespace OHOS

#endif
