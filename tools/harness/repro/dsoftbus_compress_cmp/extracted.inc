/* --- verbatim from communication_dsoftbus core/authentication/src/auth_session_json.c (2380-2398), master --- */
static void SetCompressFlag(const char *compressCapa, bool *sessionSupportFlag)
{
    const NodeInfo *node = LnnGetLocalNodeInfo();
    if (node == NULL) {
        return;
    }
    bool isRemoteSupportCompress = false;
    if (strncmp(compressCapa, TRUE_STRING_TAG, strlen(compressCapa)) == 0) {
        isRemoteSupportCompress = true;
    } else {
        isRemoteSupportCompress = false;
    }
    if (IsFeatureSupport(node->feature, BIT_INFO_COMPRESS) && isRemoteSupportCompress) {
        *sessionSupportFlag = true;
        AUTH_LOGD(AUTH_FSM, "local-remote all support deviceinfo compress");
    } else {
        *sessionSupportFlag = false;
    }
}
