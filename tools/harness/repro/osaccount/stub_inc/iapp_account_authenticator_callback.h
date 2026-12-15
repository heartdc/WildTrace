/* Compile-only stub for a build-generated (IDL) header. See
 * app_account_authenticator_callback_stub.h in this directory for context. */
#ifndef WT_STUB_IAPP_ACCOUNT_AUTHENTICATOR_CALLBACK_H
#define WT_STUB_IAPP_ACCOUNT_AUTHENTICATOR_CALLBACK_H

#include <cstdint>
#include "iremote_broker.h"
#include "want.h"
#include "account_error_no.h"

namespace OHOS {
namespace AccountSA {

class IAppAccountAuthenticatorCallback : public IRemoteBroker {
public:
    DECLARE_INTERFACE_DESCRIPTOR(u"ohos.account.IAppAccountAuthenticatorCallback");
    virtual ErrCode OnResult(int32_t resultCode, const AAFwk::Want &result) = 0;
    virtual ErrCode OnRequestRedirected(const AAFwk::Want &request) = 0;
    virtual ErrCode OnRequestContinued() = 0;
    virtual ErrCode CallbackEnter(uint32_t code) = 0;
    virtual ErrCode CallbackExit(uint32_t code, int32_t result) = 0;
};

}  // namespace AccountSA
}  // namespace OHOS

#endif
