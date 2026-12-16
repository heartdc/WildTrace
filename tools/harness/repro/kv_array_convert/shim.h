/* Minimal stand-ins for the KV CJ array conversion harness.
 * extracted.inc: CArrayEntryToEntries / CArrStrToVectorKey / CArrStrToVectorString
 * copied verbatim from distributed_kv_store_impl.cpp (本地 2026-12-10 快照, 修复前形态).
 * Types mirror distributed_kv_store_impl.h:60-110 with minimal fields used by the copies.
 */
#ifndef WT_KV_ARRAY_CONVERT_SHIM_H
#define WT_KV_ARRAY_CONVERT_SHIM_H

#include <cstdint>
#include <string>
#include <vector>

struct CArrStr {
    char **head;
    int64_t size;
};

struct CEntry;
struct CArrEntry {
    CEntry *head;
    int64_t size;
};

struct ValueType {
    char *string;
    int32_t integer;
    float flo;
    CArrStr byteArray; /* opaque stand-in; not touched by the copied code */
    bool boolean;
    double dou;
    uint8_t tag;
};

struct CEntry {
    char *key;
    ValueType value;
};

namespace DistributedKv {
class Key {
public:
    explicit Key(const std::string &key = "") : key_(key) {}
    const std::string &ToString() const { return key_; }
private:
    std::string key_;
};
}  // namespace DistributedKv

struct Entry {
    DistributedKv::Key key;
};

using DistributedKv::Key;

/* CEntryToEntry is static in the same TU before CArrayEntryToEntries; the copy
 * below keeps its first field access (`std::string key = cEntry.key;`). */
static inline Entry CEntryToEntry(const CEntry &cEntry)
{
    std::string key = cEntry.key;
    return Entry{DistributedKv::Key(key)};
}

#endif
