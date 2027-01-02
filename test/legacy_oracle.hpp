#ifndef MORPHE_TEST_LEGACY_ORACLE_HPP
#define MORPHE_TEST_LEGACY_ORACLE_HPP

#include "buffer_view.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace lite3cpp::legacy {

constexpr uint32_t djb2_hash(std::string_view key) noexcept {
  uint32_t hash = 5381;
  for (char c : key) {
    hash = ((hash << 5) + hash) +
           static_cast<uint32_t>(static_cast<int>(static_cast<signed char>(c)));
  }
  return hash;
}

std::vector<std::byte> hex_decode(std::string_view hex_string);
std::string hex_encode(std::span<const std::byte> data);

constexpr size_t key_tag_byte_count(size_t klen_with_null) noexcept {
  if (klen_with_null < (1u << 6))
    return 1;
  if (klen_with_null < (1u << 14))
    return 2;
  if (klen_with_null < (1u << 22))
    return 3;
  return 4;
}

inline size_t encode_key_tag(uint8_t *dst, size_t key_len) noexcept {
  const uint32_t klen = static_cast<uint32_t>(key_len + 1);
  if (klen < (1u << 6)) [[likely]] {
    dst[0] = static_cast<uint8_t>(klen << 2);
    return 1;
  }
  const size_t tb = key_tag_byte_count(klen);
  const uint32_t raw = (klen << 2) | static_cast<uint32_t>(tb - 1);
  for (size_t b = 0; b < tb; ++b) {
    dst[b] = static_cast<uint8_t>((raw >> (b * 8)) & 0xFFu);
  }
  return tb;
}

inline bool decode_key_tag(const uint8_t *base, size_t bound, size_t vo,
                           uint32_t &klen_with_null,
                           size_t &tag_bytes) noexcept {
  if (base == nullptr || vo >= bound) [[unlikely]]
    return false;
  const uint8_t first = base[vo];
  const size_t tb = static_cast<size_t>(first & 0x03u) + 1u;
  uint32_t klen;
  if (tb == 1) [[likely]] {
    klen = static_cast<uint32_t>(first >> 2);
  } else {
    if (vo + tb > bound) [[unlikely]]
      return false;
    uint32_t raw = first;
    for (size_t b = 1; b < tb; ++b) {
      raw |= static_cast<uint32_t>(base[vo + b]) << (b * 8);
    }
    klen = raw >> 2;
  }
  if (klen == 0 || vo + tb + klen > bound) [[unlikely]]
    return false;
  klen_with_null = klen;
  tag_bytes = tb;
  return true;
}

// Pure legacy C++ B-tree lookup & value-decoding test-only reference oracle.
class BufferViewLegacy {
public:
  constexpr BufferViewLegacy() noexcept = default;
  constexpr BufferViewLegacy(const uint8_t *ptr, size_t len) noexcept
      : m_data((ptr != nullptr && len > 0) ? ptr : nullptr),
        m_size((ptr != nullptr && len > 0) ? len : 0) {}
  constexpr explicit BufferViewLegacy(std::span<const std::byte> bytes) noexcept
      : m_data((bytes.data() != nullptr && !bytes.empty())
                   ? reinterpret_cast<const uint8_t *>(bytes.data())
                   : nullptr),
        m_size((bytes.data() != nullptr && !bytes.empty()) ? bytes.size() : 0) {
  }

  constexpr const uint8_t *data() const noexcept { return m_data; }
  constexpr size_t size() const noexcept { return m_size; }
  constexpr bool empty() const noexcept { return m_size == 0; }

  bool get_bool(size_t ofs, const HashedKey &key) const;
  int64_t get_i64(size_t ofs, const HashedKey &key) const;
  double get_f64(size_t ofs, const HashedKey &key) const;
  std::string_view get_str(size_t ofs, const HashedKey &key) const;
  std::span<const std::byte> get_bytes(size_t ofs, const HashedKey &key) const;
  size_t get_obj(size_t ofs, const HashedKey &key) const;
  size_t get_arr(size_t ofs, const HashedKey &key) const;

  std::optional<bool> try_get_bool(size_t ofs,
                                   const HashedKey &key) const noexcept;
  std::optional<int64_t> try_get_i64(size_t ofs,
                                     const HashedKey &key) const noexcept;
  std::optional<double> try_get_f64(size_t ofs,
                                    const HashedKey &key) const noexcept;
  std::optional<std::string_view>
  try_get_str(size_t ofs, const HashedKey &key) const noexcept;
  std::optional<std::span<const std::byte>>
  try_get_bytes(size_t ofs, const HashedKey &key) const noexcept;
  std::optional<size_t> try_get_obj(size_t ofs,
                                    const HashedKey &key) const noexcept;
  std::optional<size_t> try_get_arr(size_t ofs,
                                    const HashedKey &key) const noexcept;

  bool arr_get_bool(size_t ofs, uint32_t index) const;
  int64_t arr_get_i64(size_t ofs, uint32_t index) const;
  double arr_get_f64(size_t ofs, uint32_t index) const;
  std::string_view arr_get_str(size_t ofs, uint32_t index) const;
  std::span<const std::byte> arr_get_bytes(size_t ofs, uint32_t index) const;
  size_t arr_get_obj(size_t ofs, uint32_t index) const;
  size_t arr_get_arr(size_t ofs, uint32_t index) const;

  std::optional<bool> arr_try_get_bool(size_t ofs,
                                       uint32_t index) const noexcept;
  std::optional<int64_t> arr_try_get_i64(size_t ofs,
                                         uint32_t index) const noexcept;
  std::optional<double> arr_try_get_f64(size_t ofs,
                                        uint32_t index) const noexcept;
  std::optional<std::string_view>
  arr_try_get_str(size_t ofs, uint32_t index) const noexcept;
  std::optional<std::span<const std::byte>>
  arr_try_get_bytes(size_t ofs, uint32_t index) const noexcept;
  std::optional<size_t> arr_try_get_obj(size_t ofs,
                                        uint32_t index) const noexcept;
  std::optional<size_t> arr_try_get_arr(size_t ofs,
                                        uint32_t index) const noexcept;

  Type get_type(size_t ofs, const HashedKey &key) const;
  Type get_type_noexcept(size_t ofs, const HashedKey &key) const noexcept;
  ViewValue try_get_value(size_t ofs, const HashedKey &key) const noexcept;
  Type arr_get_type(size_t ofs, uint32_t index) const;
  uint32_t arr_size(size_t ofs = 0) const noexcept;

private:
  const uint8_t *m_data = nullptr;
  size_t m_size = 0;
};

// Pure legacy C++ B-tree writer test-only reference oracle.
class BufferLegacy {
public:
  BufferLegacy() noexcept = default;
  explicit BufferLegacy(size_t initial_size);
  explicit BufferLegacy(std::vector<uint8_t> raw);

  void init_object();
  void init_array();

  void set_null(size_t ofs, const HashedKey &key);
  void set_bool(size_t ofs, const HashedKey &key, bool value);
  void set_i64(size_t ofs, const HashedKey &key, int64_t value);
  void set_f64(size_t ofs, const HashedKey &key, double value);
  void set_str(size_t ofs, const HashedKey &key, std::string_view value);
  void set_bytes(size_t ofs, const HashedKey &key,
                 std::span<const std::byte> value);
  std::span<std::byte> set_bytes_uninitialized(size_t ofs, const HashedKey &key,
                                               size_t len);
  std::span<std::byte> set_bytes_aligned_uninitialized(size_t ofs,
                                                       const HashedKey &key,
                                                       size_t len,
                                                       size_t alignment);
  size_t set_obj(size_t ofs, const HashedKey &key);
  size_t set_arr(size_t ofs, const HashedKey &key);

  bool erase(size_t ofs, const HashedKey &key);

  void arr_append_null(size_t ofs);
  void arr_append_bool(size_t ofs, bool value);
  void arr_append_i64(size_t ofs, int64_t value);
  void arr_append_f64(size_t ofs, double value);
  void arr_append_str(size_t ofs, std::string_view value);
  void arr_append_bytes(size_t ofs, std::span<const std::byte> value);
  std::span<std::byte> arr_append_bytes_uninitialized(size_t ofs, size_t len);
  size_t arr_append_obj(size_t ofs);
  size_t arr_append_arr(size_t ofs);

  const uint8_t *data() const noexcept { return m_data.data(); }
  size_t size() const noexcept { return m_used_size; }
  BufferViewLegacy view() const noexcept {
    return BufferViewLegacy(m_data.data(), m_used_size);
  }

private:
  void ensure_capacity(size_t required_bytes);
  void init_structure(Type type);
  size_t set_impl(size_t ofs, const HashedKey &hk, size_t val_len,
                  const void *val_ptr, uint32_t type_flags);
  size_t arr_append_impl(size_t ofs, size_t val_len, const void *val_ptr,
                         Type type);

  std::vector<uint8_t> m_data;
  size_t m_used_size = 0;
};

struct LegacyIterEntry {
  std::string_view key;
  size_t value_offset = 0;
  Type value_type = Type::Invalid;
};

bool collect_entries_legacy(const uint8_t *base, size_t bound,
                            size_t node_offset,
                            std::vector<LegacyIterEntry> &out,
                            bool *max_height_exceeded = nullptr) noexcept;

std::string to_json_string_legacy(const uint8_t *base, size_t bound,
                                  size_t ofs = 0);

} // namespace lite3cpp::legacy

#endif // MORPHE_TEST_LEGACY_ORACLE_HPP
