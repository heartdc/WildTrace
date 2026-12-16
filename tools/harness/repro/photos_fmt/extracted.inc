/* --- verbatim from applications/standard/photos imageEditor/common/src/main/cpp/sdk/src/Base/file/HmcDir.cpp (78-114) --- */
INT32 HmcRemoveDirTree(const STRING &dir_path)
{
    DIR *dir_info = NULL;
    DIR *dir_temp = NULL;
    dir_info = opendir(dir_path.c_str());
    char dir_name[PATH_MAX];
    char absolutePath[PATH_MAX];
    strncpy(dir_name, dir_path.c_str(), sizeof(dir_name)); dir_name[sizeof(dir_name)-1] = '\0';
    strncat(dir_name, "/%s", sizeof(dir_name) - strlen(dir_name) - 1);

    if (!dir_info) {
        LOGW("Failed to open directory %s, errno %d.", dir_path.c_str(), errno);
        return HMC_ERR;
    }
    struct dirent *dirEntry;
    while ((dirEntry = readdir(dir_info))) {
        if (strcmp(dirEntry->d_name, ".") != 0 && strcmp(dirEntry->d_name, "..") != 0) {
            // 需要获取文件的完整路径
            snprintf(absolutePath, sizeof(absolutePath), dir_name, dirEntry->d_name);
            dir_temp = opendir(absolutePath);
            // 遍历文件夹，需要先删除子目录的全部文件，再删除父目录
            if (dir_temp != NULL) {
                closedir(dir_temp);
                dir_temp = NULL;
                HmcRemoveDirTree(absolutePath);
            } else if (remove(absolutePath)) {
                LOGW("Failed to delete file %s, errno %d.", absolutePath, errno);
                closedir(dir_info);
                return HMC_ERR;
            }
        }
    }
    rmdir(dir_path.c_str());
    closedir(dir_info);
    dirEntry = NULL;
    return HMC_OK;
}
