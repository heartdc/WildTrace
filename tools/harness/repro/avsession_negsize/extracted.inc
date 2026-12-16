/* --- verbatim from frameworks/cj/src/cj_avsession_utils.cpp (166-181), gitee master == v6.0 == v7.0 --- */
bool InnerSetWantParamsArrayInt(CParameters* head, WantParams &wantParams)
{
    int *intArr = static_cast<int *>(head->value);
    std::vector<int> intVec(intArr, intArr + head->size);
    size_t size = intVec.size();
    sptr<AAFwk::IArray> ao = new (std::nothrow) AAFwk::Array(size, AAFwk::g_IID_IInteger);
    if (ao != nullptr) {
        for (size_t i = 0; i < size; i++) {
            ao->Set(i, AAFwk::Integer::Box(intVec[i]));
        }
        wantParams.SetParam(std::string(head->key), ao);
        return true;
    } else {
        return false;
    }
}
