#include "node.hpp"
#include "morphe_telos_shim.hpp"

namespace lite3cpp {

namespace detail {

size_t key_tag_byte_count_runtime(size_t klen_with_null) noexcept {
    return telos_shim::key_tag_byte_count(klen_with_null);
}

} // namespace detail

size_t encode_key_tag(uint8_t* dst, size_t key_len) noexcept {
    if (dst == nullptr || key_len > 0x3FFFFFFEu) [[unlikely]] {
        return 0u;
    }
    const size_t cap = detail::key_tag_byte_count_constexpr(key_len + 1u);
    const auto res = telos_shim::encode_key_tag(dst, cap, key_len);
    return (res.tag == 0) ? static_cast<size_t>(res.payload.ok) : 0u;
}

bool decode_key_tag(const uint8_t* base, size_t bound, size_t vo,
                    uint32_t& klen_with_null, size_t& tag_bytes) noexcept {
    return telos_shim::decode_key_tag(base, bound, vo, klen_with_null, tag_bytes);
}

} // namespace lite3cpp
