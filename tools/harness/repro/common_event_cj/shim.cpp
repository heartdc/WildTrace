// C-linkage wrapper so the C probe can drive the rebuilt C++ path.
// Body is a direct call into OH's own SetDataParameters (parameter_parse.cpp).
#include "parameter_parse.h"

extern "C" int wt_ce_set_data_parameters(void *head, long long size)
{
    CArrParameters params;
    params.head = static_cast<CParameters *>(head);
    params.size = size;
    OHOS::AAFwk::WantParams wantP;
    OHOS::CommonEventManager::SetDataParameters(params, wantP);
    return 0;
}
