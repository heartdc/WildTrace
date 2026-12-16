/* Verbatim excerpt from foundation/distributeddatamgr/kv_store/frameworks/cj/src/
 * distributed_kv_store_impl.cpp L373-383 (CArrayEntryToEntries), L423-432 (CArrStrToVectorKey),
 * L532-541 (CArrStrToVectorString), 本地 2026-12-10 快照.
 */

static std::vector<Entry> CArrayEntryToEntries(const CArrEntry &cArrEntry)
{
    std::vector<Entry> entrys;
    int64_t arrSize = cArrEntry.size;

    for (int64_t i = 0; i < arrSize; i++) {
        Entry entry = CEntryToEntry(cArrEntry.head[i]);
        entrys.push_back(entry);
    }
    return entrys;
}

static std::vector<Key> CArrStrToVectorKey(const CArrStr &cArrStr)
{
    std::vector<Key> keys;
    int64_t size = cArrStr.size;
    for (int64_t i = 0; i < size; i++) {
        std::string str = cArrStr.head[i];
        keys.push_back(DistributedKv::Key(str));
    }
    return keys;
}

static std::vector<std::string> CArrStrToVectorString(const CArrStr &cArrStr)
{
    std::vector<std::string> strings;
    int64_t size = cArrStr.size;
    for (int64_t i = 0; i < size; i++) {
        std::string str = cArrStr.head[i];
        strings.push_back(str);
    }
    return strings;
}
