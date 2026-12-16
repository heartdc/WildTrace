/* Verbatim excerpt from foundation/distributeddatamgr/relational_store/frameworks/cj/src/
 * relational_store_utils.cpp L74-81 (本地 2026-12-10 快照，修复前).
 * Contains ValueTypeToValueObjectBlob only.
 */

NativeRdb::ValueObject ValueTypeToValueObjectBlob(const ValueType& value)
{
    std::vector<uint8_t> blob = std::vector<uint8_t>();
    for (int64_t j = 0; j < value.Uint8Array.size; j++) {
        blob.push_back(value.Uint8Array.head[j]);
    }
    return NativeRdb::ValueObject(blob);
}
