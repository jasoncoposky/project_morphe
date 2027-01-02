// Test-only pure C++ reference oracle for differential testing against the
// mandatory Z3-verified Telos core. Kept strictly under test/ (not in src/ or include/).

#include "legacy_oracle.hpp"
#include "buffer.hpp"
#include "exception.hpp"
#include "node.hpp"
#include "observability.hpp"
#include "yyjson.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string_view>


namespace lite3cpp::legacy {

namespace {
constexpr std::array<char, 512> make_hex_pairs() noexcept {
  constexpr char digits[] = "0123456789abcdef";
  std::array<char, 512> lut{};
  for (size_t i = 0; i < 256; ++i) {
    lut[i * 2] = digits[(i >> 4) & 0x0Fu];
    lut[i * 2 + 1] = digits[i & 0x0Fu];
  }
  return lut;
}
constexpr std::array<char, 512> kHexPairs = make_hex_pairs();

unsigned char hex_char_to_int(char c) {
  if (c >= '0' && c <= '9') return static_cast<unsigned char>(c - '0');
  if (c >= 'a' && c <= 'f') return static_cast<unsigned char>(c - 'a' + 10);
  if (c >= 'A' && c <= 'F') return static_cast<unsigned char>(c - 'A' + 10);
  throw std::runtime_error("Invalid hex character");
}
} // namespace

std::vector<std::byte> hex_decode(std::string_view hex_string) {
  if (hex_string.length() % 2 != 0) {
    throw std::runtime_error("Hex string length must be even.");
  }

  std::vector<std::byte> bytes;
  bytes.reserve(hex_string.length() / 2);

  for (size_t i = 0; i < hex_string.length(); i += 2) {
    unsigned char high_nibble = hex_char_to_int(hex_string[i]);
    unsigned char low_nibble = hex_char_to_int(hex_string[i + 1]);
    bytes.push_back(static_cast<std::byte>((high_nibble << 4) | low_nibble));
  }
  return bytes;
}

std::string hex_encode(std::span<const std::byte> data) {
  if (data.size() > (std::string{}.max_size() / 2)) {
    throw std::length_error("hex_encode size overflow");
  }
  std::string out(data.size() * 2, '\0');
  char *dst = out.data();
  for (size_t i = 0; i < data.size(); ++i) {
    const auto idx =
        static_cast<size_t>(std::to_integer<unsigned char>(data[i])) * 2;
    std::memcpy(dst + i * 2, &kHexPairs[idx], 2);
  }
  return out;
}

} // namespace lite3cpp::legacy

namespace lite3cpp {
namespace {

// Early-exit scalar lower-bound over sorted hashes[0..count-1] (0 <= count <= 7).
// Avoids SSE2 auto-vectorization setup and XMM spills across memcmp calls.
static inline int find_hash_slot(const PackedNodeLayout *packed,
                                 int count,
                                 uint32_t target_hash) noexcept {
  int i = 0;
  while (i < count && packed->hashes[i] < target_hash) {
    ++i;
  }
  return i;
}

// Pure legacy C++ key comparison (uses legacy::decode_key_tag)
static inline int compare_key_only_legacy(const uint8_t *base, size_t data_size,
                                          const NodeView &node, int idx,
                                          std::string_view key,
                                          size_t &out_val_ofs,
                                          bool *corrupt_tag = nullptr) noexcept {
  const size_t vo = node.get_kv_offset(idx);
  uint32_t klen = 0;
  size_t tag_bytes = 0;
  if (!legacy::decode_key_tag(base, data_size, vo, klen, tag_bytes)) {
    if (corrupt_tag != nullptr) {
      *corrupt_tag = true;
    }
    return -1;
  }
  out_val_ofs = vo + tag_bytes + klen;
  const size_t ksz = klen - 1;

  std::string_view existing(
      reinterpret_cast<const char *>(base + vo + tag_bytes), ksz);
  return existing.compare(key);
}

// Helper for B-tree comparison (Hash -> Key) in legacy C++ writer
static int compare_node_key_legacy(const uint8_t *base, size_t data_size,
                                   const NodeView &node, int idx, uint32_t hash,
                                   std::string_view key, bool is_arr,
                                   bool *corrupt_tag = nullptr) noexcept {
  uint32_t nh = node.get_hash(idx);
  if (nh < hash) {
    return -1;
  }
  if (nh > hash) {
    return 1;
  }
  if (is_arr)
    return 0; // Arrays use unique index as hash

  size_t unused_val_ofs = 0;
  return compare_key_only_legacy(base, data_size, node, idx, key,
                                 unused_val_ofs, corrupt_tag);
}

struct ScopedMetric {
  [[maybe_unused]] std::string_view op;
#ifndef LITE3CPP_DISABLE_OBSERVABILITY
  IMetrics *metrics = nullptr;
  std::chrono::high_resolution_clock::time_point start{};
#endif
  ScopedMetric(std::string_view o) noexcept : op(o) {
#ifndef LITE3CPP_DISABLE_OBSERVABILITY
    IMetrics *m = g_metrics.load(std::memory_order_relaxed);
    if (m != nullptr) [[unlikely]] {
      std::atomic_thread_fence(std::memory_order_acquire);
      metrics = m;
      start = std::chrono::high_resolution_clock::now();
    }
#endif
  }
  ~ScopedMetric() noexcept {
#ifndef LITE3CPP_DISABLE_OBSERVABILITY
    if (metrics != nullptr) [[unlikely]] {
      try {
        auto end = std::chrono::high_resolution_clock::now();
        double dur = std::chrono::duration<double>(end - start).count();
        metrics->record_latency(op, dur);
        metrics->increment_operation_count(op, "ok");
      } catch (...) {
      }
    }
#endif
  }
};

static void ensure_capacity_core(std::vector<uint8_t> &m_data,
                                 const uint8_t *&m_ext_data,
                                 size_t &m_used_size,
                                 size_t required_bytes) {
  if (required_bytes > SIZE_MAX - m_used_size) {
    throw exception("Buffer size overflow");
  }
  const size_t needed = m_used_size + required_bytes;

  if (m_ext_data != nullptr) {
    size_t new_size = (m_used_size <= SIZE_MAX / 2)
                          ? std::max(m_used_size * 2, needed)
                          : needed;
    if (new_size < config::node_size) {
      new_size = config::node_size;
    }
    const uint8_t *ext = m_ext_data;
    const size_t used = m_used_size;
    m_data.resize(new_size);
    if (used > 0) {
      std::memcpy(m_data.data(), ext, used);
    }
    m_ext_data = nullptr;
    return;
  }

  if (needed > m_data.size()) {
    const size_t target_cap = m_data.capacity();
    const size_t doubled =
        (m_data.size() <= SIZE_MAX / 2) ? (m_data.size() * 2) : SIZE_MAX;
    size_t new_size = std::max(doubled, needed);
    if (new_size < target_cap && target_cap >= needed) {
      new_size = target_cap;
    }
    if (new_size < config::node_size)
      new_size = config::node_size;
    m_data.resize(new_size);
  }
}

static void legacy_init_structure_core(std::vector<uint8_t> &m_data,
                                       const uint8_t *&m_ext_data,
                                       size_t &m_used_size, Type type) {
  m_ext_data = nullptr;
  m_used_size = 0;
  ensure_capacity_core(m_data, m_ext_data, m_used_size, config::node_size);
  std::memset(m_data.data(), 0, config::node_size);

  MutableNodeView root(reinterpret_cast<PackedNodeLayout *>(m_data.data()));
  root.set_gen_type(1, type);

  m_used_size = config::node_size;
}

static inline size_t align_pad_pow2(size_t ofs, size_t alignment) noexcept {
  const size_t mask = alignment - 1;
  return (alignment - (ofs & mask)) & mask;
}

static inline constexpr uint32_t
pack_set_flags(Type type, bool is_append = false,
               size_t payload_alignment = 1,
               bool skip_bump_gen = false) noexcept {
  return static_cast<uint32_t>(static_cast<uint8_t>(type)) |
         (is_append ? (1u << 8) : 0u) |
         (skip_bump_gen ? (1u << 9) : 0u) |
         (static_cast<uint32_t>(payload_alignment) << 16);
}

// Pure legacy C++ iterative set implementation (shared by LITE3CPP_USE_TELOS=OFF
// and legacy::BufferLegacy differential oracle).
static size_t legacy_set_impl_core(std::vector<uint8_t> &m_data,
                                   const uint8_t *&m_ext_data,
                                   size_t &m_used_size, size_t ofs,
                                   const HashedKey &hk, size_t val_len,
                                   const void *val_ptr, uint32_t type_flags) {
  ScopedMetric sm("set");
  std::string_view key = hk.key;
  const uint32_t key_hash = hk.hash;
  const Type type = static_cast<Type>(type_flags & 0xFFu);
  const bool is_append = (type_flags & (1u << 8)) != 0;
  const size_t payload_alignment = static_cast<size_t>(type_flags >> 16);
  if (payload_alignment == 0 || payload_alignment > 16 ||
      (payload_alignment & (payload_alignment - 1)) != 0) [[unlikely]] {
    throw exception("Invalid alignment");
  }
  if (m_used_size < config::node_size || ofs > m_used_size - config::node_size) [[unlikely]] {
    throw exception("Invalid offset");
  }
  if (!is_append && key.size() >= (1u << 30) - 1u) [[unlikely]] {
    throw exception("Key size overflow");
  }
  if ((type == Type::String || type == Type::Bytes) && val_len > UINT32_MAX) [[unlikely]] {
    throw exception("Value size overflow");
  }

  auto rebase_and_grow = [&](size_t required_bytes, bool is_app,
                             std::string_view &k_ref, const void *&vp_ref,
                             size_t vlen)
#if defined(__GNUC__) || defined(__clang__)
      __attribute__((noinline, cold))
#endif
  {
    auto ptr_in_owned_buffer = [&](const void *p, size_t &out_ofs) noexcept -> bool {
      if (p == nullptr || m_ext_data != nullptr || m_data.empty()) {
        return false;
      }
      const auto base_addr = reinterpret_cast<std::uintptr_t>(m_data.data());
      const auto end_addr = base_addr + m_data.size();
      const auto p_addr = reinterpret_cast<std::uintptr_t>(p);
      if (p_addr >= base_addr && p_addr < end_addr) {
        out_ofs = static_cast<size_t>(p_addr - base_addr);
        return true;
      }
      return false;
    };
    size_t key_alias_ofs = 0;
    const bool key_aliases_owned =
        !is_app && !k_ref.empty() && ptr_in_owned_buffer(k_ref.data(), key_alias_ofs);
    size_t val_alias_ofs = 0;
    const bool val_aliases_owned =
        (vlen > 0 && vp_ref != nullptr) && ptr_in_owned_buffer(vp_ref, val_alias_ofs);

    ensure_capacity_core(m_data, m_ext_data, m_used_size, required_bytes);

    if (key_aliases_owned) {
      k_ref = std::string_view(
          reinterpret_cast<const char *>(m_data.data() + key_alias_ofs),
          k_ref.size());
    }
    if (val_aliases_owned) {
      vp_ref = m_data.data() + val_alias_ofs;
    }
  };

  if (m_ext_data != nullptr) [[unlikely]] {
    rebase_and_grow(0, is_append, key, val_ptr, val_len);
  }

  {
    auto *root0 = reinterpret_cast<PackedNodeLayout *>(m_data.data());
    MutableNodeView rv0(root0);
    rv0.set_gen_type(rv0.generation() + 1, rv0.type());
    if (ofs != 0) {
      auto *target0 = reinterpret_cast<PackedNodeLayout *>(m_data.data() + ofs);
      MutableNodeView tv0(target0);
      tv0.set_gen_type(tv0.generation() + 1, tv0.type());
    }
  }

  const size_t key_tag_size =
      is_append ? 0 : legacy::key_tag_byte_count(key.size() + 1);

  size_t parent_ofs = SIZE_MAX;
  int i_in_parent = 0;
  size_t node_ofs = ofs;
  int depth = 0;

  while (true) {
    if (node_ofs > m_used_size - config::node_size) [[unlikely]] {
      throw exception("Corrupt B-tree node offset");
    }
    if (depth > static_cast<int>(config::tree_height_max) + 2) [[unlikely]] {
      throw exception("Corrupt B-tree: max height exceeded");
    }

    auto *node_ptr =
        reinterpret_cast<PackedNodeLayout *>(m_data.data() + node_ofs);
    MutableNodeView node(node_ptr);

    int count = static_cast<int>(node.key_count());
    int i = 0;
    int cmp = 1;
    size_t matched_val_ofs = 0;

    // Check Split (single-pass root + normal split, no path[] stack array)
    if (count >= static_cast<int>(config::node_key_count_max)) [[unlikely]] {
      log_if_enabled(LogLevel::Info, "Node is full, splitting", "set_impl",
                     std::chrono::microseconds(0), 0, "");
      if (m_used_size > SIZE_MAX - config::node_alignment) {
        throw exception("Buffer size overflow");
      }
      const size_t next_aligned = (m_used_size + config::node_alignment - 1) &
                                  ~(config::node_alignment - 1);
      const size_t space_needed = (parent_ofs == SIZE_MAX)
                                      ? (2 * config::node_size)
                                      : config::node_size;
      const size_t split_req = space_needed + (next_aligned - m_used_size) + 128;
      if (split_req > m_data.size() - m_used_size) [[unlikely]] {
        rebase_and_grow(split_req, is_append, key, val_ptr, val_len);
      }

      if (next_aligned > m_used_size) {
        std::memset(m_data.data() + m_used_size, 0, next_aligned - m_used_size);
      }
      m_used_size = next_aligned;

      node_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + node_ofs);
      node = MutableNodeView(node_ptr);

      if (parent_ofs == SIZE_MAX) { // Root Split: move old root and fall through to normal split
        const size_t moves_to_ofs = m_used_size;
        m_used_size += config::node_size;
        std::memcpy(m_data.data() + moves_to_ofs, node_ptr, config::node_size);

        const auto root_type = node.type();
        const uint32_t root_gen = node.generation();
        const uint32_t root_sz = node.size();
        std::memset(node_ptr, 0, config::node_size);
        node.set_gen_type(root_gen, root_type);
        node.set_size_kc(root_sz, 0);
        node_ptr->child_ofs[0] = static_cast<uint32_t>(moves_to_ofs);

        parent_ofs = node_ofs;
        i_in_parent = 0;
        node_ofs = moves_to_ofs;
        node_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + node_ofs);
        node = MutableNodeView(node_ptr);
        ++depth;
      }

      auto *parent_ptr =
          reinterpret_cast<PackedNodeLayout *>(m_data.data() + parent_ofs);
      MutableNodeView parent(parent_ptr);
      const int parent_kc = static_cast<int>(parent.key_count());
      if (i_in_parent < 0 || i_in_parent > parent_kc ||
          parent_ptr->child_ofs[i_in_parent] != node_ofs ||
          parent_kc >= static_cast<int>(config::node_key_count_max)) [[unlikely]] {
        throw exception("Corrupt B-tree parent link");
      }

      const size_t sibling_ofs = m_used_size;
      m_used_size += config::node_size;
      auto *sib_ptr =
          reinterpret_cast<PackedNodeLayout *>(m_data.data() + sibling_ofs);
      std::memset(sib_ptr, 0, config::node_size);
      MutableNodeView sibling(sib_ptr);
      sibling.set_gen_type(node.generation(), node.type());

      constexpr int mid = static_cast<int>(config::node_key_count_min);
      const int move_count = count - (mid + 1);

      const bool is_leaf = (node_ptr->child_ofs[0] == 0);
      if (!is_leaf) {
        sib_ptr->child_ofs[0] = node_ptr->child_ofs[mid + 1];
      }
      for (int j = 0; j < move_count; ++j) {
        sib_ptr->hashes[j] = node_ptr->hashes[mid + 1 + j];
        sib_ptr->kv_ofs[j] = node_ptr->kv_ofs[mid + 1 + j];
        if (!is_leaf) {
          sib_ptr->child_ofs[j + 1] = node_ptr->child_ofs[mid + 2 + j];
        }
      }
      sibling.set_size_kc(0, static_cast<uint32_t>(move_count));

      // Insert median into parent at i_in_parent
      for (int j = parent_kc; j > i_in_parent; --j) {
        parent_ptr->hashes[j] = parent_ptr->hashes[j - 1];
        parent_ptr->kv_ofs[j] = parent_ptr->kv_ofs[j - 1];
        parent_ptr->child_ofs[j + 1] = parent_ptr->child_ofs[j];
      }
      const uint32_t med_hash = node_ptr->hashes[mid];
      parent_ptr->hashes[i_in_parent] = med_hash;
      parent_ptr->kv_ofs[i_in_parent] = node_ptr->kv_ofs[mid];
      parent_ptr->child_ofs[i_in_parent + 1] = static_cast<uint32_t>(sibling_ofs);
      parent.set_size_kc(parent.size(), static_cast<uint32_t>(parent_kc + 1));

      node.set_key_count(static_cast<uint32_t>(mid));

      if (key_hash > med_hash) {
        node_ofs = sibling_ofs;
        node_ptr = sib_ptr;
        node = sibling;
        ++i_in_parent;
        count = move_count;
      } else if (key_hash < med_hash) {
        count = mid;
      } else {
        // Rare: hash matches median; resolve exact key comparison against parent[i_in_parent]
        bool corrupt_med = false;
        int cmp_med = compare_node_key_legacy(m_data.data(), m_used_size, parent,
                                              i_in_parent, key_hash, key, is_append,
                                              &corrupt_med);
        if (corrupt_med) {
          throw exception("Corrupted key tag in buffer");
        }
        if (cmp_med < 0) {
          node_ofs = sibling_ofs;
          node_ptr = sib_ptr;
          node = sibling;
          ++i_in_parent;
          count = move_count;
        } else if (cmp_med == 0) {
          // Key IS the promoted median in parent[i_in_parent] — jump straight to overwrite!
          node_ofs = parent_ofs;
          node_ptr = parent_ptr;
          node = parent;
          i = i_in_parent;
          cmp = 0;
          if (is_append) {
            matched_val_ofs = parent_ptr->kv_ofs[i_in_parent];
          } else {
            uint32_t klen_m = 0;
            size_t tb_m = 0;
            const size_t vo_m = parent_ptr->kv_ofs[i_in_parent];
            if (!legacy::decode_key_tag(m_data.data(), m_used_size, vo_m, klen_m, tb_m)) [[unlikely]] {
              throw exception("Corrupted key tag in buffer");
            }
            matched_val_ofs = vo_m + tb_m + klen_m;
          }
          goto matched_existing_key;
        } else {
          count = mid;
        }
      }
    }

    // Early-exit lower-bound hash search; only decode key tag on hash match
    i = find_hash_slot(node_ptr, count, key_hash);
    if (i < count && node_ptr->hashes[i] == key_hash) {
      if (is_append) {
        cmp = 0;
        matched_val_ofs = node.get_kv_offset(i);
      } else {
        const uint8_t *base_ptr = m_data.data();
        const size_t bsz = m_used_size;
        const size_t vo0 = node_ptr->kv_ofs[i];
        uint32_t klen0 = 0;
        size_t tb0 = 0;
        if (!legacy::decode_key_tag(base_ptr, bsz, vo0, klen0, tb0)) [[unlikely]] {
          throw exception("Corrupted key tag in buffer");
        }
        if (static_cast<size_t>(klen0 - 1) == key.size() &&
            (key.empty() ||
             std::memcmp(base_ptr + vo0 + tb0, key.data(), key.size()) == 0)) [[likely]] {
          cmp = 0;
          matched_val_ofs = vo0 + tb0 + klen0;
        } else {
          bool corrupt_tag = false;
          while (i < count && node_ptr->hashes[i] == key_hash) {
            int kcmp = compare_key_only_legacy(base_ptr, bsz, node, i, key,
                                               matched_val_ofs, &corrupt_tag);
            if (corrupt_tag) {
              throw exception("Corrupted key tag in buffer");
            }
            if (kcmp < 0) {
              ++i;
            } else {
              cmp = kcmp;
              break;
            }
          }
        }
      }
    }

  matched_existing_key:
    if (cmp == 0) {
      size_t vo = matched_val_ofs;
      if (vo >= m_used_size) [[unlikely]] {
        throw exception("Corrupted value offset in buffer");
      }

      // Fast path for same-type fixed-size in-place overwrites (Int64/Float64/Bool/Null)
      Type existing_type = static_cast<Type>(m_data[vo]);
      if (existing_type == type) [[likely]] {
        if ((type == Type::Int64 || type == Type::Float64) &&
            m_used_size - vo >= 9) [[likely]] {
          std::memcpy(m_data.data() + vo + 1, val_ptr, 8);
          return vo;
        }
        if (type == Type::Bool && m_used_size - vo >= 2) {
          m_data[vo + 1] = *static_cast<const uint8_t *>(val_ptr);
          return vo;
        }
        if (type == Type::Null) {
          return vo;
        }
      }

      // Calculate new size requirements early for both paths
      size_t klen = is_append ? 0 : (key.size() + key_tag_size + 1);

      size_t val_total_len = 1 + val_len; // Type+Data
      if (type == Type::String || type == Type::Bytes)
        val_total_len += 4;
      if (type == Type::String)
        val_total_len++;

      // === OPTIMIZATION: Check for In-Place Update ===
      size_t existing_vlen = 0;
      size_t existing_total_len = 1; // Type

      if (existing_type == Type::String || existing_type == Type::Bytes) {
        if (m_used_size - vo < 5) {
          throw exception("Corrupted value length in buffer");
        }
        uint32_t raw_vlen = 0;
        std::memcpy(&raw_vlen, m_data.data() + vo + 1, 4);
        existing_vlen = raw_vlen;
        existing_total_len += 4 + existing_vlen; // Type + Size + Data
        if (existing_type == Type::String)
          existing_total_len++; // Null
      } else {
        // Fixed types
        if (existing_type == Type::Bool)
          existing_vlen = 1;
        else if (existing_type == Type::Int64 || existing_type == Type::Float64)
          existing_vlen = 8;
        else if (existing_type == Type::Null)
          existing_vlen = 0;
        existing_total_len += existing_vlen;
      }

      if (existing_type != Type::Object && existing_type != Type::Array &&
          existing_total_len > m_used_size - vo) {
        throw exception("Corrupted value in buffer");
      }

      const bool alignment_ok =
          !(type == Type::Bytes && payload_alignment > 1) ||
          (((vo + 1 + sizeof(uint32_t)) & (payload_alignment - 1)) == 0);
      if (type != Type::Object && type != Type::Array &&
          existing_type != Type::Object && existing_type != Type::Array &&
          existing_type != Type::Invalid &&
          existing_total_len == val_total_len &&
          alignment_ok) {
        // Overwrite in place!
        size_t vstart = vo + 1;                  // Skip Type
        m_data[vo] = static_cast<uint8_t>(type); // Update Type

        if (type == Type::String || type == Type::Bytes) {
          uint8_t *payload_dst = m_data.data() + vstart + 4;
          if (val_len && val_ptr != nullptr && payload_dst != val_ptr)
            std::memmove(payload_dst, val_ptr, val_len);
          uint32_t sz = static_cast<uint32_t>(val_len);
          std::memcpy(m_data.data() + vstart, &sz, 4);
          if (type == Type::String)
            payload_dst[val_len] = 0;
        } else {
          uint8_t *payload_dst = m_data.data() + vstart;
          if (val_len == 8) {
            std::memcpy(payload_dst, val_ptr, 8);
          } else if (val_len == 1) {
            *payload_dst = *static_cast<const uint8_t *>(val_ptr);
          } else if (val_len && val_ptr != nullptr && payload_dst != val_ptr) {
            std::memmove(payload_dst, val_ptr, val_len);
          }
        }
        return vo;
      }
      // ===============================================

      // Fallback: Append
      if (klen > SIZE_MAX - val_total_len) {
        throw exception("Buffer size overflow");
      }
      size_t pad = 0;
      if (type == Type::Bytes && payload_alignment > 1) [[unlikely]] {
        pad = align_pad_pow2(m_used_size + klen + 1 + sizeof(uint32_t),
                             payload_alignment);
      }
      if (pad > SIZE_MAX - (klen + val_total_len)) {
        throw exception("Buffer size overflow");
      }
      const size_t fb_req = pad + klen + val_total_len;
      if (fb_req > m_data.size() - m_used_size) [[unlikely]] {
        rebase_and_grow(fb_req, is_append, key, val_ptr, val_len);
      }
      if (pad > 0) {
        std::memset(m_data.data() + m_used_size, 0, pad);
        m_used_size += pad;
      }
      // Re-acquire pointers after resize
      node_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + node_ofs);
      MutableNodeView(node_ptr).set_kv_offset(i, static_cast<uint32_t>(m_used_size));

      size_t start = m_used_size;
      m_used_size += klen + val_total_len;

      // Write Key
      if (!is_append) {
        size_t tb = legacy::encode_key_tag(m_data.data() + start, key.size());
        std::memcpy(m_data.data() + start + tb, key.data(), key.size());
        m_data[start + tb + key.size()] = 0; // Null terminator
      }

      size_t vstart = start + klen;
      m_data[vstart++] = static_cast<uint8_t>(type);
      if (type == Type::String || type == Type::Bytes) {
        uint32_t sz = static_cast<uint32_t>(val_len);
        std::memcpy(m_data.data() + vstart, &sz, 4);
        vstart += 4;
        if (val_len && val_ptr != nullptr)
          std::memcpy(m_data.data() + vstart, val_ptr, val_len);
        if (type == Type::String)
          m_data[vstart + val_len] = 0;
      } else {
        if (val_len == 8 && val_ptr != nullptr)
          std::memcpy(m_data.data() + vstart, val_ptr, 8);
        else if (val_len == 1 && val_ptr != nullptr)
          m_data[vstart] = *static_cast<const uint8_t *>(val_ptr);
        else if (val_len && val_ptr != nullptr)
          std::memcpy(m_data.data() + vstart, val_ptr, val_len);
      }
      return m_used_size - val_total_len;
    }

    if (node_ptr->child_ofs[0] != 0) {
      const uint32_t next_child = node_ptr->child_ofs[i];
      if (next_child != 0) [[likely]] {
        parent_ofs = node_ofs;
        i_in_parent = i;
        node_ofs = next_child;
        ++depth;
        continue;
      }
    }
    {
      // Insert Leaf
      size_t klen = is_append ? 0 : (key.size() + key_tag_size + 1);
      size_t vlen = 1 + val_len;
      if (type == Type::String || type == Type::Bytes)
        vlen += 4;
      if (type == Type::String)
        vlen++;

      if (klen > SIZE_MAX - vlen) {
        throw exception("Buffer size overflow");
      }
      size_t pad = 0;
      if (type == Type::Bytes && payload_alignment > 1) [[unlikely]] {
        pad = align_pad_pow2(m_used_size + klen + 1 + sizeof(uint32_t),
                             payload_alignment);
      }
      if (pad > SIZE_MAX - (klen + vlen)) {
        throw exception("Buffer size overflow");
      }
      const size_t leaf_req = pad + klen + vlen;
      if (leaf_req > m_data.size() - m_used_size) [[unlikely]] {
        rebase_and_grow(leaf_req, is_append, key, val_ptr, val_len);
      }
      if (pad > 0) {
        std::memset(m_data.data() + m_used_size, 0, pad);
        m_used_size += pad;
      }
      node_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + node_ofs);
      MutableNodeView node_upd(node_ptr);

      size_t start = m_used_size;
      m_used_size += klen + vlen;

      // Write Key
      if (!is_append) {
        size_t tb = legacy::encode_key_tag(m_data.data() + start, key.size());
        std::memcpy(m_data.data() + start + tb, key.data(), key.size());
        m_data[start + tb + key.size()] = 0; // Null terminator
      }

      size_t vstart = start + klen;
      m_data[vstart++] = static_cast<uint8_t>(type);
      if (type == Type::String || type == Type::Bytes) {
        uint32_t sz = static_cast<uint32_t>(val_len);
        std::memcpy(m_data.data() + vstart, &sz, 4);
        vstart += 4;
        if (val_len && val_ptr != nullptr)
          std::memcpy(m_data.data() + vstart, val_ptr, val_len);
        if (type == Type::String)
          m_data[vstart + val_len] = 0;
      } else {
        if (val_len == 8 && val_ptr != nullptr)
          std::memcpy(m_data.data() + vstart, val_ptr, 8);
        else if (val_len == 1 && val_ptr != nullptr)
          m_data[vstart] = *static_cast<const uint8_t *>(val_ptr);
        else if (val_len && val_ptr != nullptr)
          std::memcpy(m_data.data() + vstart, val_ptr, val_len);
      }

      // Shift
      for (int j = count; j > i; j--) {
        node_upd.set_hash(j, node_upd.get_hash(j - 1));
        node_upd.set_kv_offset(j, node_upd.get_kv_offset(j - 1));
      }
      node_upd.set_hash(i, key_hash);
      node_upd.set_kv_offset(i, static_cast<uint32_t>(start));
      node_upd.set_key_count(static_cast<uint32_t>(count + 1));

      return start + klen;
    }
  }
}

struct LookupResult {
  const std::byte *ptr = nullptr;
  Type type = Type::Invalid;
  bool max_height = false;
};

template <bool IsArrayOp>
#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline))
#endif
static inline LookupResult
lookup_legacy_t(const uint8_t *base, size_t data_sz, size_t ofs,
                std::string_view key, uint32_t hash) noexcept {
  ScopedMetric sm("get");
  constexpr Type expected_type = IsArrayOp ? Type::Array : Type::Object;
  if (base == nullptr || data_sz < sizeof(PackedNodeLayout)) [[unlikely]] {
    return {};
  }
  const size_t max_node_ofs = data_sz - sizeof(PackedNodeLayout);
  if (ofs > max_node_ofs) [[unlikely]] {
    return {};
  }
  {
    const auto *entry_node =
        reinterpret_cast<const PackedNodeLayout *>(base + ofs);
    if (NodeView(entry_node).type() != expected_type) [[unlikely]] {
      return {};
    }
  }
  size_t node_ofs = ofs;
  size_t depth = 0;

  while (true) {
    const auto *packed =
        reinterpret_cast<const PackedNodeLayout *>(base + node_ofs);
    const int count = static_cast<int>(
        (packed->size_kc & NODE_KEY_COUNT_MASK) >> NODE_KEY_COUNT_SHIFT);
    int i = find_hash_slot(packed, count, hash);
    if (i < count && packed->hashes[i] == hash) {
      size_t matched_val_ofs = 0;
      bool found = false;
      if constexpr (IsArrayOp) {
        matched_val_ofs = packed->kv_ofs[i];
        found = true;
      } else {
        const size_t vo0 = packed->kv_ofs[i];
        uint32_t klen0 = 0;
        size_t tb0 = 0;
        if (!legacy::decode_key_tag(base, data_sz, vo0, klen0, tb0)) [[unlikely]] {
          return {};
        }
        if (static_cast<size_t>(klen0 - 1) == key.size() &&
            (key.empty() ||
             std::memcmp(base + vo0 + tb0, key.data(), key.size()) == 0)) [[likely]] {
          matched_val_ofs = vo0 + tb0 + klen0;
          found = true;
        } else {
          NodeView node(packed);
          bool corrupt_tag = false;
          while (i < count && packed->hashes[i] == hash) {
            int kcmp = compare_key_only_legacy(base, data_sz, node, i, key,
                                               matched_val_ofs, &corrupt_tag);
            if (corrupt_tag) [[unlikely]] {
              return {};
            }
            if (kcmp < 0) {
              ++i;
            } else {
              found = (kcmp == 0);
              break;
            }
          }
        }
      }

      if (found) [[likely]] {
        if (matched_val_ofs >= data_sz) [[unlikely]] {
          return {};
        }
        const uint8_t raw_type = base[matched_val_ofs];
        if (raw_type >= static_cast<uint8_t>(Type::Invalid)) [[unlikely]] {
          return {};
        }
        return {reinterpret_cast<const std::byte *>(base + matched_val_ofs + 1),
                static_cast<Type>(raw_type), false};
      }
    }

    if (packed->child_ofs[0] != 0) {
      const uint32_t next_ofs = packed->child_ofs[i];
      if (next_ofs != 0) [[likely]] {
        if (next_ofs > max_node_ofs) [[unlikely]] {
          return {};
        }
        if (++depth > config::tree_height_max) [[unlikely]] {
          return {nullptr, Type::Invalid, true};
        }
        node_ofs = next_ofs;
        continue;
      }
    }

    return {};
  }
}

static bool legacy_erase_core(std::vector<uint8_t> &m_data,
                              const uint8_t *&m_ext_data, size_t &m_used_size,
                              size_t ofs, const HashedKey &key) {
  ScopedMetric sm("erase");
  if (m_used_size < config::node_size || ofs > m_used_size - config::node_size) {
    throw exception("Invalid offset");
  }

  const uint8_t *base = m_ext_data ? m_ext_data : m_data.data();
  const size_t data_sz = m_used_size;
  if (base == nullptr) [[unlikely]] {
    return false;
  }
  const size_t max_node_ofs = data_sz - sizeof(PackedNodeLayout);
  size_t node_ofs = ofs;
  size_t depth = 0;

  while (true) {
    if (node_ofs > max_node_ofs) [[unlikely]] {
      return false;
    }
    if (depth > config::tree_height_max) [[unlikely]] {
      throw exception("Corrupt B-tree: max height exceeded");
    }

    const auto *packed =
        reinterpret_cast<const PackedNodeLayout *>(base + node_ofs);
    NodeView node(packed);
    if (node.type() != Type::Object) [[unlikely]] {
      return false;
    }

    const int count = static_cast<int>(node.key_count());
    int i = find_hash_slot(packed, count, key.hash);
    if (i < count && packed->hashes[i] == key.hash) {
      size_t matched_val_ofs = 0;
      bool found = false;
      const size_t vo0 = packed->kv_ofs[i];
      uint32_t klen0 = 0;
      size_t tb0 = 0;
      if (!legacy::decode_key_tag(base, data_sz, vo0, klen0, tb0)) [[unlikely]] {
        return false;
      }
      if (static_cast<size_t>(klen0 - 1) == key.key.size() &&
          (key.key.empty() ||
           std::memcmp(base + vo0 + tb0, key.key.data(), key.key.size()) == 0)) [[likely]] {
        matched_val_ofs = vo0 + tb0 + klen0;
        found = true;
      } else {
        bool corrupt_tag = false;
        while (i < count && packed->hashes[i] == key.hash) {
          int kcmp = compare_key_only_legacy(base, data_sz, node, i, key.key,
                                             matched_val_ofs, &corrupt_tag);
          if (corrupt_tag) [[unlikely]] {
            return false;
          }
          if (kcmp < 0) {
            ++i;
          } else {
            found = (kcmp == 0);
            break;
          }
        }
      }

      if (found) [[likely]] {
        if (matched_val_ofs < data_sz &&
            base[matched_val_ofs] < static_cast<uint8_t>(Type::Invalid)) {
          if (m_ext_data != nullptr) [[unlikely]] {
            m_data.assign(m_ext_data, m_ext_data + m_used_size);
            m_ext_data = nullptr;
          }
          m_data[matched_val_ofs] = static_cast<uint8_t>(Type::Invalid);
          MutableNodeView root_node(
              reinterpret_cast<PackedNodeLayout *>(m_data.data()));
          root_node.set_gen_type(root_node.generation() + 1, root_node.type());
          if (ofs != 0) {
            MutableNodeView target_node(
                reinterpret_cast<PackedNodeLayout *>(m_data.data() + ofs));
            target_node.set_gen_type(target_node.generation() + 1,
                                     target_node.type());
          }
          return true;
        }
        return false;
      }
    }

    if (packed->child_ofs[0] != 0 && packed->child_ofs[i] != 0) {
      node_ofs = packed->child_ofs[i];
      ++depth;
      continue;
    }

    return false;
  }
}

// Pure legacy C++ rightmost-descent array append (shared by LITE3CPP_USE_TELOS=OFF
// and legacy::BufferLegacy differential oracle).
static size_t legacy_arr_append_impl_core(std::vector<uint8_t> &m_data,
                                          const uint8_t *&m_ext_data,
                                          size_t &m_used_size, size_t ofs,
                                          size_t val_len, const void *val_ptr,
                                          Type type) {
  ScopedMetric sm("set");
  if (m_used_size < config::node_size || ofs > m_used_size - config::node_size) [[unlikely]] {
    throw exception("Invalid offset");
  }
  if ((type == Type::String || type == Type::Bytes) && val_len > UINT32_MAX) [[unlikely]] {
    throw exception("Value size overflow");
  }

  auto ensure_capacity_and_rebase = [&](size_t required_bytes) {
    if (m_ext_data == nullptr &&
        required_bytes <= m_data.size() - m_used_size) [[likely]] {
      return;
    }
    size_t val_alias_ofs = 0;
    bool val_aliases_owned = false;
    if (val_len > 0 && val_ptr != nullptr && m_ext_data == nullptr && !m_data.empty()) {
      const auto base_addr = reinterpret_cast<std::uintptr_t>(m_data.data());
      const auto p_addr = reinterpret_cast<std::uintptr_t>(val_ptr);
      if (p_addr >= base_addr && p_addr < base_addr + m_data.size()) {
        val_alias_ofs = static_cast<size_t>(p_addr - base_addr);
        val_aliases_owned = true;
      }
    }
    ensure_capacity_core(m_data, m_ext_data, m_used_size, required_bytes);
    if (val_aliases_owned) {
      val_ptr = m_data.data() + val_alias_ofs;
    }
  };

  {
    const uint8_t *cur_base = m_ext_data ? m_ext_data : m_data.data();
    const auto *check_root =
        reinterpret_cast<const PackedNodeLayout *>(cur_base + ofs);
    if (NodeView(check_root).type() != Type::Array) [[unlikely]] {
      throw exception("Not an array");
    }
  }

  if (m_ext_data != nullptr) [[unlikely]] {
    ensure_capacity_and_rebase(0);
  }

  auto *root_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + ofs);
  MutableNodeView root_view(root_ptr);
  const uint32_t new_index = root_view.size();

  size_t parent_ofs = SIZE_MAX;
  size_t node_ofs = ofs;
  int depth = 0;

  while (true) {
    if (node_ofs > m_used_size - config::node_size) [[unlikely]] {
      throw exception("Corrupt B-tree node offset");
    }
    if (depth > static_cast<int>(config::tree_height_max) + 2) [[unlikely]] {
      throw exception("Corrupt B-tree: max height exceeded");
    }

    auto *node_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + node_ofs);
    MutableNodeView node(node_ptr);
    node.set_gen_type(node.generation() + 1, node.type());

    const uint32_t kc = node.key_count();
    if (kc >= config::node_key_count_max) [[unlikely]] {
      if (m_used_size > SIZE_MAX - config::node_alignment) {
        throw exception("Buffer size overflow");
      }
      const size_t next_aligned = (m_used_size + config::node_alignment - 1) &
                                  ~(config::node_alignment - 1);
      const size_t space_needed = (parent_ofs == SIZE_MAX)
                                      ? (2 * config::node_size)
                                      : config::node_size;
      ensure_capacity_and_rebase(space_needed + (next_aligned - m_used_size) + 128);

      if (next_aligned > m_used_size) {
        std::memset(m_data.data() + m_used_size, 0, next_aligned - m_used_size);
      }
      m_used_size = next_aligned;

      node_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + node_ofs);
      node = MutableNodeView(node_ptr);

      if (parent_ofs == SIZE_MAX) {
        const size_t moves_to_ofs = m_used_size;
        m_used_size += config::node_size;
        std::memcpy(m_data.data() + moves_to_ofs, node_ptr, config::node_size);

        const auto root_type = node.type();
        const uint32_t old_size = node.size();
        std::memset(node_ptr, 0, config::node_size);
        node.set_gen_type(1, root_type);
        node.set_size_kc(old_size, 0);
        node_ptr->child_ofs[0] = static_cast<uint32_t>(moves_to_ofs);

        parent_ofs = node_ofs;
        node_ofs = moves_to_ofs;
        ++depth;
        continue;
      }

      auto *parent_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + parent_ofs);
      MutableNodeView parent(parent_ptr);
      const int parent_kc = static_cast<int>(parent.key_count());
      if (parent_kc >= static_cast<int>(config::node_key_count_max) ||
          parent_ptr->child_ofs[parent_kc] != node_ofs) [[unlikely]] {
        throw exception("Corrupt B-tree parent link");
      }

      const size_t sibling_ofs = m_used_size;
      m_used_size += config::node_size;
      auto *sib_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + sibling_ofs);
      std::memset(sib_ptr, 0, config::node_size);
      MutableNodeView sibling(sib_ptr);
      sibling.set_gen_type(node.generation(), node.type());

      constexpr int mid = static_cast<int>(config::node_key_count_min);
      const int move_count = static_cast<int>(kc) - (mid + 1);
      const bool is_leaf = (node_ptr->child_ofs[0] == 0);
      if (!is_leaf) {
        sib_ptr->child_ofs[0] = node_ptr->child_ofs[mid + 1];
      }
      for (int j = 0; j < move_count; ++j) {
        sib_ptr->hashes[j] = node_ptr->hashes[mid + 1 + j];
        sib_ptr->kv_ofs[j] = node_ptr->kv_ofs[mid + 1 + j];
        if (!is_leaf) {
          sib_ptr->child_ofs[j + 1] = node_ptr->child_ofs[mid + 2 + j];
        }
      }
      sibling.set_size_kc(0, static_cast<uint32_t>(move_count));

      // Append median directly to end of parent (i_in_parent == parent_kc)
      parent_ptr->hashes[parent_kc] = node_ptr->hashes[mid];
      parent_ptr->kv_ofs[parent_kc] = node_ptr->kv_ofs[mid];
      parent_ptr->child_ofs[parent_kc + 1] = static_cast<uint32_t>(sibling_ofs);
      parent.set_size_kc(parent.size(), static_cast<uint32_t>(parent_kc + 1));

      node.set_key_count(static_cast<uint32_t>(mid));

      // New append index is strictly > median, so always continue in sibling
      node_ofs = sibling_ofs;
      continue;
    }

    if (node_ptr->child_ofs[0] != 0) {
      const uint32_t next_child = node_ptr->child_ofs[kc];
      if (next_child != 0) [[likely]] {
        parent_ofs = node_ofs;
        node_ofs = next_child;
        ++depth;
        continue;
      }
    }

    // Leaf append at slot kc
    size_t vlen = 1 + val_len;
    if (type == Type::String || type == Type::Bytes)
      vlen += 4;
    if (type == Type::String)
      vlen++;

    ensure_capacity_and_rebase(vlen);
    node_ptr = reinterpret_cast<PackedNodeLayout *>(m_data.data() + node_ofs);
    MutableNodeView node_upd(node_ptr);

    const size_t start = m_used_size;
    m_used_size += vlen;

    uint8_t *dst = m_data.data() + start;
    *dst++ = static_cast<uint8_t>(type);
    if (type == Type::String || type == Type::Bytes) {
      uint32_t sz = static_cast<uint32_t>(val_len);
      std::memcpy(dst, &sz, 4);
      dst += 4;
      if (val_len && val_ptr != nullptr)
        std::memcpy(dst, val_ptr, val_len);
      if (type == Type::String)
        dst[val_len] = 0;
    } else if (val_len == 8 && val_ptr != nullptr) {
      std::memcpy(dst, val_ptr, 8);
    } else if (val_len == 1 && val_ptr != nullptr) {
      *dst = *static_cast<const uint8_t *>(val_ptr);
    } else if (val_len && val_ptr != nullptr) {
      std::memcpy(dst, val_ptr, val_len);
    }

    node_ptr->hashes[kc] = new_index;
    node_ptr->kv_ofs[kc] = static_cast<uint32_t>(start);
    node_upd.set_key_count(kc + 1);

    MutableNodeView arr(
        reinterpret_cast<PackedNodeLayout *>(m_data.data() + ofs));
    arr.set_size(new_index + 1);
    return start;
  }
}

std::optional<bool> decode_bool_legacy(const uint8_t *base, size_t bound,
                                       const std::byte *p,
                                       Type t) noexcept {
  if (!p || t != Type::Bool)
    return std::nullopt;
  const size_t rem =
      bound - static_cast<size_t>(reinterpret_cast<const uint8_t *>(p) - base);
  if (rem < 1)
    return std::nullopt;
  uint8_t raw = 0;
  std::memcpy(&raw, p, 1);
  return raw != 0;
}

std::optional<int64_t> decode_i64_legacy(const uint8_t *base, size_t bound,
                                         const std::byte *p,
                                         Type t) noexcept {
  if (!p || t != Type::Int64)
    return std::nullopt;
  const size_t rem =
      bound - static_cast<size_t>(reinterpret_cast<const uint8_t *>(p) - base);
  if (rem < 8)
    return std::nullopt;
  int64_t v;
  std::memcpy(&v, p, 8);
  return v;
}

std::optional<double> decode_f64_legacy(const uint8_t *base, size_t bound,
                                        const std::byte *p,
                                        Type t) noexcept {
  if (!p || t != Type::Float64)
    return std::nullopt;
  const size_t rem =
      bound - static_cast<size_t>(reinterpret_cast<const uint8_t *>(p) - base);
  if (rem < 8)
    return std::nullopt;
  double v;
  std::memcpy(&v, p, 8);
  return v;
}

std::optional<std::string_view> decode_str_legacy(const uint8_t *base,
                                                  size_t bound,
                                                  const std::byte *p,
                                                  Type t) noexcept {
  if (!p || t != Type::String)
    return std::nullopt;
  const size_t rem =
      bound - static_cast<size_t>(reinterpret_cast<const uint8_t *>(p) - base);
  if (rem < 4)
    return std::nullopt;
  uint32_t sz;
  std::memcpy(&sz, p, 4);
  if (sz > rem - 4)
    return std::nullopt;
  return std::string_view(reinterpret_cast<const char *>(p + 4), sz);
}

std::optional<std::span<const std::byte>>
decode_bytes_legacy(const uint8_t *base, size_t bound, const std::byte *p,
                    Type t) noexcept {
  if (!p || t != Type::Bytes)
    return std::nullopt;
  const size_t rem =
      bound - static_cast<size_t>(reinterpret_cast<const uint8_t *>(p) - base);
  if (rem < sizeof(uint32_t))
    return std::nullopt;
  uint32_t sz;
  std::memcpy(&sz, p, sizeof(uint32_t));
  if (sz > rem - sizeof(uint32_t))
    return std::nullopt;
  return std::span<const std::byte>{p + sizeof(uint32_t), sz};
}

std::optional<size_t> decode_node_ofs_noexcept(const uint8_t *base,
                                               size_t bound,
                                               const std::byte *p, Type t,
                                               Type expected) noexcept {
  if (!p || t != expected)
    return std::nullopt;
  const size_t node_ofs =
      static_cast<size_t>(reinterpret_cast<const uint8_t *>(p) - base);
  if (bound - node_ofs < config::node_size)
    return std::nullopt;
  return node_ofs;
}

inline const std::byte *view_get_throwing_legacy(const uint8_t *base,
                                                 size_t bound, size_t ofs,
                                                 std::string_view key,
                                                 uint32_t hash, Type &type) {
  const LookupResult r = lookup_legacy_t<false>(base, bound, ofs, key, hash);
  type = r.type;
  if (r.max_height) [[unlikely]] {
    throw exception("Corrupt B-tree: max height exceeded");
  }
  return r.ptr;
}

inline const std::byte *view_arr_get_throwing_legacy(const uint8_t *base,
                                                     size_t bound, size_t ofs,
                                                     uint32_t index,
                                                     Type &type) {
  const LookupResult r = lookup_legacy_t<true>(base, bound, ofs, {}, index);
  type = r.type;
  if (r.max_height) [[unlikely]] {
    throw exception("Corrupt B-tree: max height exceeded");
  }
  return r.ptr;
}

} // namespace

namespace legacy {

std::optional<bool>
BufferViewLegacy::try_get_bool(size_t ofs, const HashedKey &key) const noexcept {
  const LookupResult r =
      lookup_legacy_t<false>(m_data, m_size, ofs, key.key, key.hash);
  return decode_bool_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<int64_t>
BufferViewLegacy::try_get_i64(size_t ofs, const HashedKey &key) const noexcept {
  const LookupResult r =
      lookup_legacy_t<false>(m_data, m_size, ofs, key.key, key.hash);
  return decode_i64_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<double>
BufferViewLegacy::try_get_f64(size_t ofs, const HashedKey &key) const noexcept {
  const LookupResult r =
      lookup_legacy_t<false>(m_data, m_size, ofs, key.key, key.hash);
  return decode_f64_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<std::string_view>
BufferViewLegacy::try_get_str(size_t ofs, const HashedKey &key) const noexcept {
  const LookupResult r =
      lookup_legacy_t<false>(m_data, m_size, ofs, key.key, key.hash);
  return decode_str_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<std::span<const std::byte>>
BufferViewLegacy::try_get_bytes(size_t ofs,
                                const HashedKey &key) const noexcept {
  const LookupResult r =
      lookup_legacy_t<false>(m_data, m_size, ofs, key.key, key.hash);
  return decode_bytes_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<size_t>
BufferViewLegacy::try_get_obj(size_t ofs, const HashedKey &key) const noexcept {
  const LookupResult r =
      lookup_legacy_t<false>(m_data, m_size, ofs, key.key, key.hash);
  return decode_node_ofs_noexcept(m_data, m_size, r.ptr, r.type, Type::Object);
}

std::optional<size_t>
BufferViewLegacy::try_get_arr(size_t ofs, const HashedKey &key) const noexcept {
  const LookupResult r =
      lookup_legacy_t<false>(m_data, m_size, ofs, key.key, key.hash);
  return decode_node_ofs_noexcept(m_data, m_size, r.ptr, r.type, Type::Array);
}

std::optional<bool>
BufferViewLegacy::arr_try_get_bool(size_t ofs, uint32_t index) const noexcept {
  const LookupResult r = lookup_legacy_t<true>(m_data, m_size, ofs, {}, index);
  return decode_bool_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<int64_t>
BufferViewLegacy::arr_try_get_i64(size_t ofs, uint32_t index) const noexcept {
  const LookupResult r = lookup_legacy_t<true>(m_data, m_size, ofs, {}, index);
  return decode_i64_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<double>
BufferViewLegacy::arr_try_get_f64(size_t ofs, uint32_t index) const noexcept {
  const LookupResult r = lookup_legacy_t<true>(m_data, m_size, ofs, {}, index);
  return decode_f64_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<std::string_view>
BufferViewLegacy::arr_try_get_str(size_t ofs, uint32_t index) const noexcept {
  const LookupResult r = lookup_legacy_t<true>(m_data, m_size, ofs, {}, index);
  return decode_str_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<std::span<const std::byte>>
BufferViewLegacy::arr_try_get_bytes(size_t ofs, uint32_t index) const noexcept {
  const LookupResult r = lookup_legacy_t<true>(m_data, m_size, ofs, {}, index);
  return decode_bytes_legacy(m_data, m_size, r.ptr, r.type);
}

std::optional<size_t>
BufferViewLegacy::arr_try_get_obj(size_t ofs, uint32_t index) const noexcept {
  const LookupResult r = lookup_legacy_t<true>(m_data, m_size, ofs, {}, index);
  return decode_node_ofs_noexcept(m_data, m_size, r.ptr, r.type, Type::Object);
}

std::optional<size_t>
BufferViewLegacy::arr_try_get_arr(size_t ofs, uint32_t index) const noexcept {
  const LookupResult r = lookup_legacy_t<true>(m_data, m_size, ofs, {}, index);
  return decode_node_ofs_noexcept(m_data, m_size, r.ptr, r.type, Type::Array);
}

Type BufferViewLegacy::get_type(size_t ofs, const HashedKey &key) const {
  Type t = Type::Invalid;
  view_get_throwing_legacy(m_data, m_size, ofs, key.key, key.hash, t);
  return t;
}

Type BufferViewLegacy::get_type_noexcept(size_t ofs,
                                         const HashedKey &key) const noexcept {
  const LookupResult r =
      lookup_legacy_t<false>(m_data, m_size, ofs, key.key, key.hash);
  return r.type;
}

ViewValue BufferViewLegacy::try_get_value(size_t ofs,
                                          const HashedKey &key) const noexcept {
  ViewValue out;
  const LookupResult r =
      lookup_legacy_t<false>(m_data, m_size, ofs, key.key, key.hash);
  if (r.type == Type::Invalid) {
    return out;
  }
  switch (r.type) {
  case Type::Null:
    out.type = Type::Null;
    return out;
  case Type::Bool:
    if (auto v = decode_bool_legacy(m_data, m_size, r.ptr, r.type)) {
      out.type = Type::Bool;
      out.scalar.b = *v;
    }
    return out;
  case Type::Int64:
    if (auto v = decode_i64_legacy(m_data, m_size, r.ptr, r.type)) {
      out.type = Type::Int64;
      out.scalar.i64 = *v;
    }
    return out;
  case Type::Float64:
    if (auto v = decode_f64_legacy(m_data, m_size, r.ptr, r.type)) {
      out.type = Type::Float64;
      out.scalar.f64 = *v;
    }
    return out;
  case Type::String:
    if (auto v = decode_str_legacy(m_data, m_size, r.ptr, r.type)) {
      out.type = Type::String;
      out.str = *v;
    }
    return out;
  case Type::Bytes:
    if (auto v = decode_bytes_legacy(m_data, m_size, r.ptr, r.type)) {
      out.type = Type::Bytes;
      out.bytes = *v;
    }
    return out;
  case Type::Object:
    if (auto v = decode_node_ofs_noexcept(m_data, m_size, r.ptr, r.type,
                                          Type::Object)) {
      out.type = Type::Object;
      out.scalar.node_ofs = *v;
    }
    return out;
  case Type::Array:
    if (auto v = decode_node_ofs_noexcept(m_data, m_size, r.ptr, r.type,
                                          Type::Array)) {
      out.type = Type::Array;
      out.scalar.node_ofs = *v;
    }
    return out;
  default:
    return out;
  }
}

Type BufferViewLegacy::arr_get_type(size_t ofs, uint32_t index) const {
  Type t = Type::Invalid;
  view_arr_get_throwing_legacy(m_data, m_size, ofs, index, t);
  return t;
}

bool BufferViewLegacy::get_bool(size_t ofs, const HashedKey &key) const {
  Type t = Type::Invalid;
  auto *p = view_get_throwing_legacy(m_data, m_size, ofs, key.key, key.hash, t);
  if (!p || t != Type::Bool)
    throw exception("Type mismatch or not found");
  auto v = decode_bool_legacy(m_data, m_size, p, t);
  if (!v)
    throw exception("Corrupt value");
  return *v;
}

int64_t BufferViewLegacy::get_i64(size_t ofs, const HashedKey &key) const {
  Type t = Type::Invalid;
  auto *p = view_get_throwing_legacy(m_data, m_size, ofs, key.key, key.hash, t);
  if (!p)
    return 0;
  if (t != Type::Int64)
    throw exception("Type mismatch");
  auto v = decode_i64_legacy(m_data, m_size, p, t);
  if (!v)
    throw exception("Corrupt value");
  return *v;
}

double BufferViewLegacy::get_f64(size_t ofs, const HashedKey &key) const {
  Type t = Type::Invalid;
  auto *p = view_get_throwing_legacy(m_data, m_size, ofs, key.key, key.hash, t);
  if (!p || t != Type::Float64)
    throw exception("Type mismatch or not found");
  auto v = decode_f64_legacy(m_data, m_size, p, t);
  if (!v)
    throw exception("Corrupt value");
  return *v;
}

std::string_view BufferViewLegacy::get_str(size_t ofs,
                                           const HashedKey &key) const {
  Type t = Type::Invalid;
  auto *p = view_get_throwing_legacy(m_data, m_size, ofs, key.key, key.hash, t);
  if (!p || t != Type::String)
    return "";
  auto v = decode_str_legacy(m_data, m_size, p, t);
  if (!v)
    throw exception("Corrupt string length");
  return *v;
}

std::span<const std::byte>
BufferViewLegacy::get_bytes(size_t ofs, const HashedKey &key) const {
  Type t = Type::Invalid;
  auto *p = view_get_throwing_legacy(m_data, m_size, ofs, key.key, key.hash, t);
  if (p && t == Type::Bytes) {
    auto v = decode_bytes_legacy(m_data, m_size, p, t);
    if (!v)
      throw exception("Corrupt bytes length");
    return *v;
  }
  return {};
}

size_t BufferViewLegacy::get_obj(size_t ofs, const HashedKey &key) const {
  Type t = Type::Invalid;
  auto *p = view_get_throwing_legacy(m_data, m_size, ofs, key.key, key.hash, t);
  if (!p || t != Type::Object)
    throw exception("Type mismatch");
  auto v = decode_node_ofs_noexcept(m_data, m_size, p, t, Type::Object);
  if (!v)
    throw exception("Corrupt nested node");
  return *v;
}

size_t BufferViewLegacy::get_arr(size_t ofs, const HashedKey &key) const {
  Type t = Type::Invalid;
  auto *p = view_get_throwing_legacy(m_data, m_size, ofs, key.key, key.hash, t);
  if (!p || t != Type::Array)
    throw exception("Type mismatch");
  auto v = decode_node_ofs_noexcept(m_data, m_size, p, t, Type::Array);
  if (!v)
    throw exception("Corrupt nested node");
  return *v;
}

bool BufferViewLegacy::arr_get_bool(size_t ofs, uint32_t index) const {
  Type t = Type::Invalid;
  auto *p = view_arr_get_throwing_legacy(m_data, m_size, ofs, index, t);
  if (!p || t != Type::Bool)
    throw exception("Type mismatch or index out of bounds");
  auto v = decode_bool_legacy(m_data, m_size, p, t);
  if (!v)
    throw exception("Corrupt value");
  return *v;
}

int64_t BufferViewLegacy::arr_get_i64(size_t ofs, uint32_t index) const {
  Type t = Type::Invalid;
  auto *p = view_arr_get_throwing_legacy(m_data, m_size, ofs, index, t);
  if (!p || t != Type::Int64)
    throw exception("Type mismatch or index out of bounds");
  auto v = decode_i64_legacy(m_data, m_size, p, t);
  if (!v)
    throw exception("Corrupt value");
  return *v;
}

double BufferViewLegacy::arr_get_f64(size_t ofs, uint32_t index) const {
  Type t = Type::Invalid;
  auto *p = view_arr_get_throwing_legacy(m_data, m_size, ofs, index, t);
  if (!p || t != Type::Float64)
    throw exception("Type mismatch or index out of bounds");
  auto v = decode_f64_legacy(m_data, m_size, p, t);
  if (!v)
    throw exception("Corrupt value");
  return *v;
}

std::string_view BufferViewLegacy::arr_get_str(size_t ofs,
                                               uint32_t index) const {
  Type t = Type::Invalid;
  auto *p = view_arr_get_throwing_legacy(m_data, m_size, ofs, index, t);
  if (!p || t != Type::String)
    throw exception("Type mismatch or index out of bounds");
  auto v = decode_str_legacy(m_data, m_size, p, t);
  if (!v)
    throw exception("Corrupt string length");
  return *v;
}

std::span<const std::byte>
BufferViewLegacy::arr_get_bytes(size_t ofs, uint32_t index) const {
  Type t = Type::Invalid;
  auto *p = view_arr_get_throwing_legacy(m_data, m_size, ofs, index, t);
  if (!p || t != Type::Bytes)
    throw exception("Type mismatch");
  auto v = decode_bytes_legacy(m_data, m_size, p, t);
  if (!v)
    throw exception("Corrupt bytes length");
  return *v;
}

size_t BufferViewLegacy::arr_get_obj(size_t ofs, uint32_t index) const {
  Type t = Type::Invalid;
  auto *p = view_arr_get_throwing_legacy(m_data, m_size, ofs, index, t);
  if (!p || t != Type::Object)
    throw exception("Type mismatch");
  auto v = decode_node_ofs_noexcept(m_data, m_size, p, t, Type::Object);
  if (!v)
    throw exception("Corrupt nested node");
  return *v;
}

size_t BufferViewLegacy::arr_get_arr(size_t ofs, uint32_t index) const {
  Type t = Type::Invalid;
  auto *p = view_arr_get_throwing_legacy(m_data, m_size, ofs, index, t);
  if (!p || t != Type::Array)
    throw exception("Type mismatch");
  auto v = decode_node_ofs_noexcept(m_data, m_size, p, t, Type::Array);
  if (!v)
    throw exception("Corrupt nested node");
  return *v;
}

uint32_t BufferViewLegacy::arr_size(size_t ofs) const noexcept {
  if (m_data == nullptr || m_size < sizeof(PackedNodeLayout) ||
      ofs > m_size - sizeof(PackedNodeLayout)) {
    return 0;
  }
  NodeView node(reinterpret_cast<const PackedNodeLayout *>(m_data + ofs));
  if (node.type() != Type::Array) {
    return 0;
  }
  return node.size();
}

} // namespace legacy

namespace legacy {

BufferLegacy::BufferLegacy(size_t initial_size) : m_used_size(0) {
  m_data.resize(initial_size);
}

BufferLegacy::BufferLegacy(std::vector<uint8_t> raw)
    : m_data(std::move(raw)), m_used_size(m_data.size()) {}

void BufferLegacy::ensure_capacity(size_t required_bytes) {
  const uint8_t *no_ext = nullptr;
  ensure_capacity_core(m_data, no_ext, m_used_size, required_bytes);
}

void BufferLegacy::init_structure(Type type) {
  const uint8_t *no_ext = nullptr;
  legacy_init_structure_core(m_data, no_ext, m_used_size, type);
}

void BufferLegacy::init_object() { init_structure(Type::Object); }
void BufferLegacy::init_array() { init_structure(Type::Array); }

size_t BufferLegacy::set_impl(size_t ofs, const HashedKey &hk, size_t val_len,
                              const void *val_ptr, uint32_t type_flags) {
  const uint8_t *no_ext = nullptr;
  return legacy_set_impl_core(m_data, no_ext, m_used_size, ofs, hk, val_len,
                              val_ptr, type_flags);
}

size_t BufferLegacy::arr_append_impl(size_t ofs, size_t val_len,
                                     const void *val_ptr, Type type) {
  const uint8_t *no_ext = nullptr;
  return legacy_arr_append_impl_core(m_data, no_ext, m_used_size, ofs, val_len,
                                     val_ptr, type);
}

void BufferLegacy::set_null(size_t ofs, const HashedKey &key) {
  set_impl(ofs, key, 0, nullptr, pack_set_flags(Type::Null));
}
void BufferLegacy::set_bool(size_t ofs, const HashedKey &key, bool value) {
  set_impl(ofs, key, sizeof(value), &value, pack_set_flags(Type::Bool));
}
void BufferLegacy::set_i64(size_t ofs, const HashedKey &key, int64_t value) {
  set_impl(ofs, key, sizeof(value), &value, pack_set_flags(Type::Int64));
}
void BufferLegacy::set_f64(size_t ofs, const HashedKey &key, double value) {
  set_impl(ofs, key, sizeof(value), &value, pack_set_flags(Type::Float64));
}
void BufferLegacy::set_str(size_t ofs, const HashedKey &key,
                           std::string_view value) {
  set_impl(ofs, key, value.size(), value.data(), pack_set_flags(Type::String));
}
void BufferLegacy::set_bytes(size_t ofs, const HashedKey &key,
                             std::span<const std::byte> value) {
  set_impl(ofs, key, value.size(), value.data(), pack_set_flags(Type::Bytes));
}
std::span<std::byte>
BufferLegacy::set_bytes_uninitialized(size_t ofs, const HashedKey &key,
                                      size_t len) {
  size_t vo = set_impl(ofs, key, len, nullptr, pack_set_flags(Type::Bytes));
  return {reinterpret_cast<std::byte *>(m_data.data() + vo + 1 +
                                        sizeof(uint32_t)),
          len};
}
std::span<std::byte> BufferLegacy::set_bytes_aligned_uninitialized(
    size_t ofs, const HashedKey &key, size_t len, size_t alignment) {
  if (alignment == 0 || alignment > 16 || (alignment & (alignment - 1)) != 0) {
    throw exception("Invalid alignment");
  }
  size_t vo = set_impl(ofs, key, len, nullptr,
                       pack_set_flags(Type::Bytes, false, alignment));
  return {reinterpret_cast<std::byte *>(m_data.data() + vo + 1 +
                                        sizeof(uint32_t)),
          len};
}
size_t BufferLegacy::set_obj(size_t ofs, const HashedKey &key) {
  size_t o = set_impl(ofs, key, 0, nullptr, pack_set_flags(Type::Object));
  size_t pos = o + 1;
  ensure_capacity(config::node_size);
  std::memset(m_data.data() + pos, 0, config::node_size);
  MutableNodeView n(reinterpret_cast<PackedNodeLayout *>(m_data.data() + pos));
  n.set_gen_type(1, Type::Object);
  m_used_size += config::node_size;
  return pos;
}
size_t BufferLegacy::set_arr(size_t ofs, const HashedKey &key) {
  size_t o = set_impl(ofs, key, 0, nullptr, pack_set_flags(Type::Array));
  size_t pos = o + 1;
  ensure_capacity(config::node_size);
  std::memset(m_data.data() + pos, 0, config::node_size);
  MutableNodeView n(reinterpret_cast<PackedNodeLayout *>(m_data.data() + pos));
  n.set_gen_type(1, Type::Array);
  m_used_size += config::node_size;
  return pos;
}

bool BufferLegacy::erase(size_t ofs, const HashedKey &key) {
  const uint8_t *no_ext = nullptr;
  return legacy_erase_core(m_data, no_ext, m_used_size, ofs, key);
}

void BufferLegacy::arr_append_null(size_t ofs) {
  arr_append_impl(ofs, 0, nullptr, Type::Null);
}
void BufferLegacy::arr_append_bool(size_t ofs, bool v) {
  arr_append_impl(ofs, sizeof(v), &v, Type::Bool);
}
void BufferLegacy::arr_append_i64(size_t ofs, int64_t v) {
  arr_append_impl(ofs, sizeof(v), &v, Type::Int64);
}
void BufferLegacy::arr_append_f64(size_t ofs, double v) {
  arr_append_impl(ofs, sizeof(v), &v, Type::Float64);
}
void BufferLegacy::arr_append_str(size_t ofs, std::string_view v) {
  arr_append_impl(ofs, v.size(), v.data(), Type::String);
}
void BufferLegacy::arr_append_bytes(size_t ofs, std::span<const std::byte> v) {
  arr_append_impl(ofs, v.size(), v.data(), Type::Bytes);
}
std::span<std::byte>
BufferLegacy::arr_append_bytes_uninitialized(size_t ofs, size_t len) {
  size_t vo = arr_append_impl(ofs, len, nullptr, Type::Bytes);
  return {reinterpret_cast<std::byte *>(m_data.data() + vo + 1 +
                                        sizeof(uint32_t)),
          len};
}
size_t BufferLegacy::arr_append_obj(size_t ofs) {
  if (m_used_size < config::node_size || ofs > m_used_size - config::node_size) {
    throw exception("Invalid offset");
  }
  NodeView arr_view(reinterpret_cast<const PackedNodeLayout *>(m_data.data() + ofs));
  if (arr_view.type() != Type::Array) {
    throw exception("Not an array");
  }
  size_t idx = arr_view.size();
  const HashedKey idx_hk({}, static_cast<uint32_t>(idx));
  size_t o = set_impl(ofs, idx_hk, 0, nullptr, pack_set_flags(Type::Object, true));
  size_t pos = o + 1;

  ensure_capacity(config::node_size);
  std::memset(m_data.data() + pos, 0, config::node_size);
  MutableNodeView n(reinterpret_cast<PackedNodeLayout *>(m_data.data() + pos));
  n.set_gen_type(1, Type::Object);
  m_used_size += config::node_size;

  MutableNodeView arr(
      reinterpret_cast<PackedNodeLayout *>(m_data.data() + ofs));
  arr.set_size(static_cast<uint32_t>(idx + 1));

  return pos;
}
size_t BufferLegacy::arr_append_arr(size_t ofs) {
  if (m_used_size < config::node_size || ofs > m_used_size - config::node_size) {
    throw exception("Invalid offset");
  }
  NodeView arr_view(reinterpret_cast<const PackedNodeLayout *>(m_data.data() + ofs));
  if (arr_view.type() != Type::Array) {
    throw exception("Not an array");
  }
  size_t idx = arr_view.size();
  const HashedKey idx_hk({}, static_cast<uint32_t>(idx));
  size_t o = set_impl(ofs, idx_hk, 0, nullptr, pack_set_flags(Type::Array, true));
  size_t pos = o + 1;

  ensure_capacity(config::node_size);
  std::memset(m_data.data() + pos, 0, config::node_size);
  MutableNodeView n(reinterpret_cast<PackedNodeLayout *>(m_data.data() + pos));
  n.set_gen_type(1, Type::Array);
  m_used_size += config::node_size;

  MutableNodeView arr(
      reinterpret_cast<PackedNodeLayout *>(m_data.data() + ofs));
  arr.set_size(static_cast<uint32_t>(idx + 1));

  return pos;
}

} // namespace legacy

namespace legacy {

bool collect_entries_legacy(const uint8_t *base, size_t bound,
                            size_t node_offset,
                            std::vector<LegacyIterEntry> &out,
                            bool *max_height_exceeded) noexcept {
  out.clear();
  if (max_height_exceeded != nullptr) {
    *max_height_exceeded = false;
  }
  if (base == nullptr || bound < sizeof(PackedNodeLayout) ||
      node_offset > bound - sizeof(PackedNodeLayout)) {
    return true;
  }
  const size_t max_node_ofs = bound - sizeof(PackedNodeLayout);
  NodeView start_node(
      reinterpret_cast<const PackedNodeLayout *>(base + node_offset));
  if (start_node.type() != Type::Object && start_node.type() != Type::Array) {
    return true;
  }
  const bool is_array = (start_node.type() == Type::Array);
  struct Frame {
    size_t offset = 0;
    int key_index = 0;
  };
  Frame stack[config::tree_height_max + 1]{};
  int depth = 0;
  stack[0] = {node_offset, 0};

  // Initial leftmost descent
  {
    const auto *packed =
        reinterpret_cast<const PackedNodeLayout *>(base + node_offset);
    while (packed->child_ofs[0] != 0) {
      if (depth >= static_cast<int>(config::tree_height_max)) {
        if (max_height_exceeded != nullptr) {
          *max_height_exceeded = true;
        }
        return false;
      }
      const size_t child_ofs = packed->child_ofs[0];
      if (child_ofs > max_node_ofs) {
        return false;
      }
      depth++;
      stack[depth] = {child_ofs, 0};
      packed = reinterpret_cast<const PackedNodeLayout *>(base + child_ofs);
    }
  }

  const size_t max_steps =
      (bound < 390000000u) ? (bound * 11u + 16u) : 47244640272ull;
  size_t steps = 0;

  while (depth >= 0) {
    if (++steps > max_steps) {
      return false;
    }
    const size_t cur_ofs = stack[depth].offset;
    if (cur_ofs > max_node_ofs) {
      return false;
    }
    const auto *packed =
        reinterpret_cast<const PackedNodeLayout *>(base + cur_ofs);
    const int kc = static_cast<int>((packed->size_kc & NODE_KEY_COUNT_MASK) >>
                                    NODE_KEY_COUNT_SHIFT);
    if (kc > static_cast<int>(config::node_key_count_max)) {
      return false;
    }
    const int kidx = stack[depth].key_index;
    if (kidx >= kc) {
      depth--;
      continue;
    }

    const size_t kv_offset = packed->kv_ofs[kidx];
    LegacyIterEntry entry{};
    if (is_array) {
      entry.key = {};
      entry.value_offset = kv_offset;
    } else {
      uint32_t key_size = 0;
      size_t tag_size = 0;
      if (!legacy::decode_key_tag(base, bound, kv_offset, key_size, tag_size)) {
        return false;
      }
      entry.key = std::string_view(
          reinterpret_cast<const char *>(base + kv_offset + tag_size),
          key_size - 1);
      entry.value_offset = kv_offset + tag_size + key_size;
    }
    if (entry.value_offset >= bound) {
      return false;
    }
    entry.value_type = static_cast<Type>(base[entry.value_offset]);

    const int next_idx = kidx + 1;
    stack[depth].key_index = next_idx;
    size_t child_ofs = packed->child_ofs[next_idx];
    if (child_ofs != 0) {
      while (true) {
        if (depth >= static_cast<int>(config::tree_height_max)) {
          if (max_height_exceeded != nullptr) {
            *max_height_exceeded = true;
          }
          return false;
        }
        if (child_ofs > max_node_ofs) {
          return false;
        }
        depth++;
        stack[depth] = {child_ofs, 0};
        const auto *child_packed =
            reinterpret_cast<const PackedNodeLayout *>(base + child_ofs);
        child_ofs = child_packed->child_ofs[0];
        if (child_ofs == 0) {
          break;
        }
      }
    } else if (next_idx >= kc) {
      depth--;
    }

    if (entry.value_type != Type::Invalid) {
      try {
        out.push_back(entry);
      } catch (...) {
        return false;
      }
    }
  }
  return true;
}

} // namespace legacy

namespace lite3_json {

// Pure legacy C++ recursive in-order B-tree traversal.
template <bool IsArray, typename Fn>
static void walk_btree_node_legacy(const uint8_t *base, size_t bound,
                                   size_t node_ofs, Fn &&fn,
                                   size_t btree_depth = 0) {
  if (btree_depth > config::tree_height_max) {
    throw lite3cpp::exception("Corrupt B-tree: max height exceeded");
  }
  if (bound < sizeof(PackedNodeLayout) ||
      node_ofs > bound - sizeof(PackedNodeLayout)) {
    throw lite3cpp::exception("Corrupt B-tree node offset");
  }
  const auto *packed =
      reinterpret_cast<const PackedNodeLayout *>(base + node_ofs);
  NodeView node(packed);
  const uint32_t kc = node.key_count();
  const bool has_children = (packed->child_ofs[0] != 0);

  for (uint32_t i = 0; i < kc; ++i) {
    if (has_children) {
      const uint32_t child = packed->child_ofs[i];
      if (child != 0) {
        walk_btree_node_legacy<IsArray>(base, bound, child, fn,
                                        btree_depth + 1);
      }
    }
    const size_t kv_ofs = packed->kv_ofs[i];
    if constexpr (IsArray) {
      fn(std::string_view{}, kv_ofs);
    } else {
      uint32_t klen = 0;
      size_t tag_bytes = 0;
      if (!legacy::decode_key_tag(base, bound, kv_ofs, klen, tag_bytes)) {
        throw lite3cpp::exception("Corrupted key tag in buffer");
      }
      std::string_view key_sv(
          reinterpret_cast<const char *>(base + kv_ofs + tag_bytes), klen - 1);
      fn(key_sv, kv_ofs + tag_bytes + klen);
    }
  }
  if (has_children) {
    const uint32_t last_child = packed->child_ofs[kc];
    if (last_child != 0) {
      walk_btree_node_legacy<IsArray>(base, bound, last_child, fn,
                                      btree_depth + 1);
    }
  }
}

static yyjson_mut_val *to_yyjson_val_legacy(const uint8_t *base, size_t bound,
                                            size_t ofs, yyjson_mut_doc *doc,
                                            size_t depth) {
  if (depth > 64) {
    throw lite3cpp::exception("JSON nesting depth exceeded");
  }
  if (ofs >= bound) {
    throw lite3cpp::exception("Corrupt value offset");
  }
  const size_t rem = bound - (ofs + 1);
  Type type = static_cast<Type>(base[ofs]);
  switch (type) {
  case Type::Null:
    return yyjson_mut_null(doc);
  case Type::Bool: {
    if (rem < 1) {
      throw lite3cpp::exception("Corrupt value");
    }
    uint8_t raw = 0;
    std::memcpy(&raw, base + ofs + 1, 1);
    return yyjson_mut_bool(doc, raw != 0);
  }
  case Type::Int64: {
    if (rem < sizeof(int64_t)) {
      throw lite3cpp::exception("Corrupt value");
    }
    int64_t val;
    std::memcpy(&val, base + ofs + 1, sizeof(val));
    return yyjson_mut_int(doc, val);
  }
  case Type::Float64: {
    if (rem < sizeof(double)) {
      throw lite3cpp::exception("Corrupt value");
    }
    double val;
    std::memcpy(&val, base + ofs + 1, sizeof(val));
    return yyjson_mut_real(doc, val);
  }
  case Type::String: {
    if (rem < sizeof(uint32_t)) {
      throw lite3cpp::exception("Corrupt string length");
    }
    uint32_t size;
    std::memcpy(&size, base + ofs + 1, sizeof(size));
    if (size > rem - sizeof(uint32_t)) {
      throw lite3cpp::exception("Corrupt string length");
    }
    const char *str_data =
        reinterpret_cast<const char *>(base + ofs + 1 + sizeof(size));
    return yyjson_mut_strn(doc, str_data, size);
  }
  case Type::Bytes: {
    if (rem < sizeof(uint32_t)) {
      throw lite3cpp::exception("Corrupt bytes length");
    }
    uint32_t size;
    std::memcpy(&size, base + ofs + 1, sizeof(size));
    if (size > rem - sizeof(uint32_t)) {
      throw lite3cpp::exception("Corrupt bytes length");
    }
    const auto *bytes = reinterpret_cast<const std::byte *>(
        base + ofs + 1 + sizeof(size));
    std::string hex_str = legacy::hex_encode({bytes, size});
    return yyjson_mut_strncpy(doc, hex_str.data(), hex_str.size());
  }
  case Type::Object: {
    if (rem < config::node_size) {
      throw lite3cpp::exception("Corrupt nested node");
    }
    NodeView nested_node(
        reinterpret_cast<const PackedNodeLayout *>(base + ofs + 1));
    if (nested_node.type() != Type::Object) {
      throw lite3cpp::exception("Corrupt nested node");
    }
    yyjson_mut_val *obj = yyjson_mut_obj(doc);
    walk_btree_node_legacy<false>(
        base, bound, ofs + 1, [&](std::string_view key, size_t val_ofs) {
          if (val_ofs < bound &&
              static_cast<Type>(base[val_ofs]) == Type::Invalid) {
            return;
          }
          yyjson_mut_val *kval = yyjson_mut_strn(doc, key.data(), key.size());
          yyjson_mut_obj_add(
              obj, kval,
              to_yyjson_val_legacy(base, bound, val_ofs, doc, depth + 1));
        });
    return obj;
  }
  case Type::Array: {
    if (rem < config::node_size) {
      throw lite3cpp::exception("Corrupt nested node");
    }
    NodeView nested_node(
        reinterpret_cast<const PackedNodeLayout *>(base + ofs + 1));
    if (nested_node.type() != Type::Array) {
      throw lite3cpp::exception("Corrupt nested node");
    }
    yyjson_mut_val *arr = yyjson_mut_arr(doc);
    walk_btree_node_legacy<true>(
        base, bound, ofs + 1, [&](std::string_view, size_t val_ofs) {
          if (val_ofs < bound &&
              static_cast<Type>(base[val_ofs]) == Type::Invalid) {
            return;
          }
          yyjson_mut_arr_add_val(
              arr, to_yyjson_val_legacy(base, bound, val_ofs, doc, depth + 1));
        });
    return arr;
  }
  default:
    return yyjson_mut_null(doc);
  }
}

} // namespace lite3_json

namespace legacy {

std::string to_json_string_legacy(const uint8_t *base, size_t bound,
                                  size_t ofs) {
  if (base == nullptr || bound == 0 || ofs >= bound ||
      (ofs == 0 && bound < config::node_size)) {
    return "{}";
  }
  yyjson_mut_doc *doc = yyjson_mut_doc_new(nullptr);
  std::unique_ptr<yyjson_mut_doc, decltype(&yyjson_mut_doc_free)> doc_guard(
      doc, &yyjson_mut_doc_free);

  yyjson_mut_val *root = nullptr;
  if (ofs == 0 && bound >= config::node_size) {
    NodeView node(reinterpret_cast<const PackedNodeLayout *>(base));
    Type root_type = node.type();
    if (root_type == Type::Object) {
      root = yyjson_mut_obj(doc);
      lite3_json::walk_btree_node_legacy<false>(
          base, bound, 0, [&](std::string_view key, size_t val_ofs) {
            if (val_ofs < bound &&
                static_cast<Type>(base[val_ofs]) == Type::Invalid) {
              return;
            }
            yyjson_mut_val *kval = yyjson_mut_strn(doc, key.data(), key.size());
            yyjson_mut_obj_add(
                root, kval,
                lite3_json::to_yyjson_val_legacy(base, bound, val_ofs, doc, 1));
          });
    } else if (root_type == Type::Array) {
      root = yyjson_mut_arr(doc);
      lite3_json::walk_btree_node_legacy<true>(
          base, bound, 0, [&](std::string_view, size_t val_ofs) {
            if (val_ofs < bound &&
                static_cast<Type>(base[val_ofs]) == Type::Invalid) {
              return;
            }
            yyjson_mut_arr_add_val(
                root,
                lite3_json::to_yyjson_val_legacy(base, bound, val_ofs, doc, 1));
          });
    } else {
      root = yyjson_mut_null(doc);
    }
  } else {
    root = lite3_json::to_yyjson_val_legacy(base, bound, ofs, doc, 0);
  }

  yyjson_mut_doc_set_root(doc, root);
  size_t out_len = 0;
  char *json_str = yyjson_mut_write(doc, 0, &out_len);
  std::string result =
      json_str ? std::string(json_str, out_len) : std::string("{}");
  if (json_str)
    free(json_str);
  return result;
}

} // namespace legacy

} // namespace lite3cpp
