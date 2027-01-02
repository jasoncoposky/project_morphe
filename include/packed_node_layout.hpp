#ifndef LITE3CPP_PACKED_NODE_LAYOUT_HPP
#define LITE3CPP_PACKED_NODE_LAYOUT_HPP

#include <cstddef>
#include <cstdint>
#include <type_traits>
#include "config.hpp"

namespace lite3cpp {

#pragma pack(push, 1)
    struct PackedNodeLayout {
        uint32_t gen_type;
        uint32_t hashes[config::node_key_count];
        uint32_t size_kc;
        union {
            uint32_t kv_ofs[config::node_key_count];
            uint32_t kv_offsets[config::node_key_count];
        };
        union {
            uint32_t child_ofs[config::node_key_count + 1];
            uint32_t child_offsets[config::node_key_count + 1];
        };
    };
#pragma pack(pop)

    static_assert(sizeof(PackedNodeLayout) == config::node_size,
                  "PackedNodeLayout size mismatch");

    namespace detail {

    constexpr size_t key_tag_byte_count_constexpr(size_t klen_with_null) noexcept {
        if (klen_with_null < (1u << 6)) return 1;
        if (klen_with_null < (1u << 14)) return 2;
        if (klen_with_null < (1u << 22)) return 3;
        return 4;
    }

    size_t key_tag_byte_count_runtime(size_t klen_with_null) noexcept;

    } // namespace detail

    constexpr size_t key_tag_byte_count(size_t klen_with_null) noexcept {
        if (!std::is_constant_evaluated()) {
            return detail::key_tag_byte_count_runtime(klen_with_null);
        }
        return detail::key_tag_byte_count_constexpr(klen_with_null);
    }

    size_t encode_key_tag(uint8_t* dst, size_t key_len) noexcept;

    bool decode_key_tag(const uint8_t* base, size_t bound, size_t vo,
                        uint32_t& klen_with_null, size_t& tag_bytes) noexcept;

} // namespace lite3cpp

#endif // LITE3CPP_PACKED_NODE_LAYOUT_HPP
