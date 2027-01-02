#include "iterator.hpp"
#include "buffer.hpp"
#include "buffer_view.hpp"
#include "exception.hpp"
#include "morphe_telos_shim.hpp"
#include "observability.hpp"
#include <chrono>
#include <cstring>

namespace lite3cpp {

namespace {
#if defined(__GNUC__) || defined(__clang__)
[[noreturn]] __attribute__((noinline, cold))
#else
[[noreturn]]
#endif
void throw_iter_error(const char *msg) {
  throw lite3cpp::exception(msg);
}
} // namespace

Iterator::Iterator(const Buffer *buffer, size_t /*ofs*/, size_t node_offset,
                   uint32_t initial_buffer_generation)
    : m_buffer(buffer),
      m_initial_data(buffer ? buffer->data() : nullptr),
      m_initial_bound_size(buffer ? buffer->bound_size() : 0),
      m_initial_buffer_generation(initial_buffer_generation),
      m_initial_node_generation(0),
      m_depth(-1),
      m_is_array(false) {
  if (!m_buffer || m_initial_data == nullptr ||
      m_initial_bound_size < sizeof(PackedNodeLayout) ||
      node_offset > m_initial_bound_size - sizeof(PackedNodeLayout)) {
    m_buffer = nullptr;
    return;
  }
  uint8_t *stack_ptr = reinterpret_cast<uint8_t *>(m_stack);
  const auto step = telos_shim::iter_init(m_initial_data, m_initial_bound_size,
                                          node_offset, stack_ptr);
  if (!step.ok) [[unlikely]] {
    m_buffer = nullptr;
    return;
  }
  if (step.status == -4) [[unlikely]] {
    throw_iter_error("Corrupt B-tree: max height exceeded");
  }
  if (step.status != 1) {
    m_buffer = nullptr;
    return;
  }
  m_initial_node_generation = step.node_gen;
  m_is_array = step.is_array;
  m_depth = step.new_depth;
  m_batch_pos = 0;
  m_batch_len = 0;
  m_batch_status = (m_depth >= 0) ? 1 : 0;
  m_current_value.key =
      m_is_array ? std::string_view{}
                 : std::string_view(reinterpret_cast<const char *>(
                                        m_initial_data + step.key_ofs),
                                    step.key_len);
  m_current_value.value_offset = step.val_ofs;
  m_current_value.value_type = static_cast<Type>(step.val_type);
}

Iterator &Iterator::operator++() {
  if (m_buffer) [[likely]] {
    if (is_modified()) [[unlikely]] {
      throw_iter_error(
          "Iterator invalidated: Buffer modified during iteration.");
    }
    find_next();
  }
  return *this;
}

bool Iterator::equals_non_end(const Iterator &other) const {
  if (is_modified() || other.is_modified()) {
    return false;
  }
  return m_current_value.value_offset == other.m_current_value.value_offset;
}

void Iterator::find_next() {
  lite3cpp::log_if_enabled(lite3cpp::LogLevel::Debug,
                           "Iterator::find_next called.", "IteratorNext",
                           std::chrono::microseconds(0), 0);

  if (m_batch_pos < m_batch_len) [[likely]] {
    const auto &e = m_batch[m_batch_pos++];
    m_current_value.key =
        m_is_array ? std::string_view{}
                   : std::string_view(reinterpret_cast<const char *>(
                                          m_initial_data + e.key_ofs),
                                      static_cast<size_t>(e.key_len));
    m_current_value.value_offset =
        static_cast<size_t>(e.packed_val & 0x00FFFFFFFFFFFFFFULL);
    m_current_value.value_type = static_cast<Type>(e.packed_val >> 56);
    return;
  }
  if (m_batch_status == -4) [[unlikely]] {
    m_buffer = nullptr;
    throw_iter_error("Corrupt B-tree: max height exceeded");
  }
  if (m_batch_status != 1 || m_depth < 0 || m_initial_data == nullptr) {
    m_buffer = nullptr;
    return;
  }
  const auto res = telos_shim::iter_next_batch(
      m_initial_data, m_initial_bound_size, m_is_array, m_depth,
      reinterpret_cast<uint8_t *>(m_stack),
      reinterpret_cast<telos_shim::IterBatchEntry *>(m_batch), kBatchCap);
  m_depth = res.new_depth;
  m_batch_pos = 0;
  m_batch_len = res.count;
  m_batch_status = res.status;
  if (m_batch_len > 0) [[likely]] {
    const auto &e = m_batch[m_batch_pos++];
    m_current_value.key =
        m_is_array ? std::string_view{}
                   : std::string_view(reinterpret_cast<const char *>(
                                          m_initial_data + e.key_ofs),
                                      static_cast<size_t>(e.key_len));
    m_current_value.value_offset =
        static_cast<size_t>(e.packed_val & 0x00FFFFFFFFFFFFFFULL);
    m_current_value.value_type = static_cast<Type>(e.packed_val >> 56);
    return;
  }
  m_buffer = nullptr;
  if (res.status == -4) [[unlikely]] {
    throw_iter_error("Corrupt B-tree: max height exceeded");
  }
}

ViewIterator::ViewIterator(const uint8_t *base, size_t bound,
                           size_t node_offset) noexcept
    : m_base(base), m_bound(bound) {
  if (m_base == nullptr || m_bound < sizeof(PackedNodeLayout) ||
      node_offset > m_bound - sizeof(PackedNodeLayout)) {
    m_base = nullptr;
    return;
  }
  const auto step = telos_shim::iter_init(
      m_base, m_bound, node_offset, reinterpret_cast<uint8_t *>(m_stack));
  if (!step.ok || step.status != 1) {
    m_base = nullptr;
    return;
  }
  m_is_array = step.is_array;
  m_depth = step.new_depth;
  m_batch_pos = 0;
  m_batch_len = 0;
  m_batch_status = (m_depth >= 0) ? 1 : 0;
  m_current_value.key =
      m_is_array ? std::string_view{}
                 : std::string_view(
                       reinterpret_cast<const char *>(m_base + step.key_ofs),
                       step.key_len);
  m_current_value.value_offset = step.val_ofs;
  m_current_value.value_type = static_cast<Type>(step.val_type);
}

ViewIterator &ViewIterator::operator++() noexcept {
  if (m_base != nullptr) [[likely]] {
    find_next();
  }
  return *this;
}

void ViewIterator::find_next() noexcept {
  if (m_batch_pos < m_batch_len) [[likely]] {
    const auto &e = m_batch[m_batch_pos++];
    m_current_value.key =
        m_is_array ? std::string_view{}
                   : std::string_view(
                         reinterpret_cast<const char *>(m_base + e.key_ofs),
                         static_cast<size_t>(e.key_len));
    m_current_value.value_offset =
        static_cast<size_t>(e.packed_val & 0x00FFFFFFFFFFFFFFULL);
    m_current_value.value_type = static_cast<Type>(e.packed_val >> 56);
    return;
  }
  if (m_batch_status != 1 || m_depth < 0 || m_base == nullptr) {
    m_base = nullptr;
    return;
  }
  const auto res = telos_shim::iter_next_batch(
      m_base, m_bound, m_is_array, m_depth,
      reinterpret_cast<uint8_t *>(m_stack),
      reinterpret_cast<telos_shim::IterBatchEntry *>(m_batch), kBatchCap);
  m_depth = res.new_depth;
  m_batch_pos = 0;
  m_batch_len = res.count;
  m_batch_status = res.status;
  if (m_batch_len > 0) [[likely]] {
    const auto &e = m_batch[m_batch_pos++];
    m_current_value.key =
        m_is_array ? std::string_view{}
                   : std::string_view(
                         reinterpret_cast<const char *>(m_base + e.key_ofs),
                         static_cast<size_t>(e.key_len));
    m_current_value.value_offset =
        static_cast<size_t>(e.packed_val & 0x00FFFFFFFFFFFFFFULL);
    m_current_value.value_type = static_cast<Type>(e.packed_val >> 56);
    return;
  }
  m_base = nullptr;
}

} // namespace lite3cpp
