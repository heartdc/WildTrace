// C-linkage wrapper so the C probe (poc.c) can drive the rebuilt C++ path
// without knowing the mangled name. This is harness glue only: the body is a
// direct call into OH's own SetDataParameters (appaccount_parameter_parse.cpp).
#include "appaccount_parameter_parse.h"

extern "C" int wt_set_data_parameters(void *head, long long size)
{
    CArrParameters params;
    params.head = static_cast<CParameters *>(head);
    params.size = size;
    OHOS::AAFwk::WantParams wantP;
    OHOS::AccountSA::SetDataParameters(params, wantP);
    return 0;
}
