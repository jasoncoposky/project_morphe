#include "json.hpp"
#include "buffer.hpp"
#include "exception.hpp"
#include "morphe_telos_shim.hpp"
#include "observability.hpp"
#include "utils/hex.hpp"
#include "yyjson.h"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string_view>

namespace lite3cpp {
namespace lite3_json {

// Forward declarations for helper functions
static void from_yyjson_val(yyjson_val *val, Buffer &buffer, size_t ofs);
static void from_yyjson_val(yyjson_val *val, Buffer &buffer, size_t ofs,
                            std::string_view key);
static yyjson_mut_val *to_yyjson_val(const Buffer &buffer, size_t ofs,
                                     yyjson_mut_doc *doc, size_t depth = 0);

struct ScopedMetric {
  [[maybe_unused]] std::string_view op;
#ifndef LITE3CPP_DISABLE_OBSERVABILITY
  IMetrics *metrics = nullptr;
  std::chrono::high_resolution_clock::time_point start{};
#endif
  ScopedMetric(std::string_view o) : op(o) {
#ifndef LITE3CPP_DISABLE_OBSERVABILITY
    IMetrics *m = lite3cpp::g_metrics.load(std::memory_order_relaxed);
    if (m != nullptr) [[unlikely]] {
      std::atomic_thread_fence(std::memory_order_acquire);
      metrics = m;
      start = std::chrono::high_resolution_clock::now();
    }
#endif
  }
  ~ScopedMetric() {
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

static yyjson_mut_val *to_yyjson_val_decoded(const Buffer &buffer,
                                             size_t val_ofs,
                                             Type type,
                                             uint64_t payload,
                                             yyjson_mut_doc *doc,
                                             size_t depth) {
  if (depth > 64) {
    throw lite3cpp::exception("JSON nesting depth exceeded");
  }
  const uint8_t *base = buffer.data();
  switch (type) {
  case Type::Null:
    return yyjson_mut_null(doc);
  case Type::Bool:
    return yyjson_mut_bool(doc, payload != 0);
  case Type::Int64:
    return yyjson_mut_int(doc, static_cast<int64_t>(payload));
  case Type::Float64: {
    double val = 0.0;
    std::memcpy(&val, &payload, sizeof(val));
    return yyjson_mut_real(doc, val);
  }
  case Type::String:
    return yyjson_mut_strn(
        doc, reinterpret_cast<const char *>(base + val_ofs + 5),
        static_cast<size_t>(payload));
  case Type::Bytes: {
    const auto *bytes =
        reinterpret_cast<const std::byte *>(base + val_ofs + 5);
    std::string hex_str =
        utils::hex_encode({bytes, static_cast<size_t>(payload)});
    return yyjson_mut_strncpy(doc, hex_str.data(), hex_str.size());
  }
  case Type::Object:
  case Type::Array:
    return to_yyjson_val(buffer, val_ofs, doc, depth);
  default:
    return yyjson_mut_null(doc);
  }
}

template <bool IsArray, typename Fn>
static void walk_btree_node_typed(const uint8_t *base, size_t bound,
                                  size_t node_ofs, Fn &&fn) {
  if (bound < sizeof(PackedNodeLayout) ||
      node_ofs > bound - sizeof(PackedNodeLayout)) {
    throw lite3cpp::exception("Corrupt B-tree node offset");
  }
  alignas(8) uint8_t stack_buf[telos_shim::kIterStackBytes];
  auto step = telos_shim::iter_init(base, bound, node_ofs, stack_buf);
  auto check_status = [](int32_t st) {
    if (st == -4) {
      throw lite3cpp::exception("Corrupt B-tree: max height exceeded");
    }
    if (st == -3) {
      throw lite3cpp::exception("Corrupted key tag in buffer");
    }
    if (st == -5) {
      throw lite3cpp::exception("Corrupt value offset");
    }
    if (st == -8) {
      throw lite3cpp::exception("Corrupt value");
    }
    if (st == -6) {
      throw lite3cpp::exception("Corrupt string length");
    }
    if (st == -7) {
      throw lite3cpp::exception("Corrupt bytes length");
    }
    if (st != 0 && st != 1) {
      throw lite3cpp::exception("Corrupt B-tree node offset");
    }
  };
  if (!step.ok) {
    throw lite3cpp::exception("Corrupt B-tree node offset");
  }
  if (step.status == 0) {
    return;
  }
  check_status(step.status);
  if constexpr (IsArray) {
    fn(std::string_view{}, step.val_ofs, Type::Invalid, 0ULL, false);
  } else {
    std::string_view key_sv(
        reinterpret_cast<const char *>(base + step.key_ofs), step.key_len);
    fn(key_sv, step.val_ofs, Type::Invalid, 0ULL, false);
  }
  int32_t depth = step.new_depth;
  telos_shim::IterTypedBatchEntry batch[32];
  while (depth >= 0) {
    const auto bres = telos_shim::iter_next_typed_batch(
        base, bound, IsArray, depth, stack_buf, batch, 32);
    for (int32_t i = 0; i < bres.count; ++i) {
      const size_t vo = batch[i].val_ofs();
      const Type vt = static_cast<Type>(batch[i].val_type());
      if constexpr (IsArray) {
        fn(std::string_view{}, vo, vt, batch[i].payload, true);
      } else {
        std::string_view key_sv(
            reinterpret_cast<const char *>(base + batch[i].key_ofs),
            static_cast<size_t>(batch[i].key_len));
        fn(key_sv, vo, vt, batch[i].payload, true);
      }
    }
    depth = bres.new_depth;
    if (bres.status != 1) {
      check_status(bres.status);
      break;
    }
  }
}

std::string to_json_string(const Buffer &buffer, size_t ofs) {
  if (buffer.size() == 0 || ofs >= buffer.size() ||
      (ofs == 0 && buffer.size() < config::node_size)) {
    return "{}";
  }
  ScopedMetric sm("json_serialize");
  lite3cpp::log_if_enabled(lite3cpp::LogLevel::Info, "JSON stringify started.",
                           "JsonStringify", std::chrono::microseconds(0), ofs);
  yyjson_mut_doc *doc = yyjson_mut_doc_new(nullptr);
  std::unique_ptr<yyjson_mut_doc, decltype(&yyjson_mut_doc_free)> doc_guard(
      doc, &yyjson_mut_doc_free);

  const uint8_t *base = buffer.data();
  const size_t bound = buffer.size();

  yyjson_mut_val *root = nullptr;
  if (ofs == 0 && bound >= config::node_size) {
    NodeView node(reinterpret_cast<const PackedNodeLayout *>(base));
    Type root_type = node.type();
    if (root_type == Type::Object) {
      root = yyjson_mut_obj(doc);
      walk_btree_node_typed<false>(
          base, bound, 0,
          [&](std::string_view key, size_t val_ofs, Type vt, uint64_t payload,
              bool has_decoded) {
            if (!has_decoded) {
              if (val_ofs < bound &&
                  static_cast<Type>(base[val_ofs]) == Type::Invalid) {
                return;
              }
              yyjson_mut_val *kval =
                  yyjson_mut_strn(doc, key.data(), key.size());
              yyjson_mut_obj_add(root, kval,
                                 to_yyjson_val(buffer, val_ofs, doc, 1));
              return;
            }
            if (vt == Type::Invalid) {
              return;
            }
            yyjson_mut_val *kval = yyjson_mut_strn(doc, key.data(), key.size());
            yyjson_mut_obj_add(
                root, kval,
                to_yyjson_val_decoded(buffer, val_ofs, vt, payload, doc, 1));
          });
    } else if (root_type == Type::Array) {
      root = yyjson_mut_arr(doc);
      walk_btree_node_typed<true>(
          base, bound, 0,
          [&](std::string_view, size_t val_ofs, Type vt, uint64_t payload,
              bool has_decoded) {
            if (!has_decoded) {
              if (val_ofs < bound &&
                  static_cast<Type>(base[val_ofs]) == Type::Invalid) {
                return;
              }
              yyjson_mut_arr_add_val(root,
                                     to_yyjson_val(buffer, val_ofs, doc, 1));
              return;
            }
            if (vt == Type::Invalid) {
              return;
            }
            yyjson_mut_arr_add_val(
                root,
                to_yyjson_val_decoded(buffer, val_ofs, vt, payload, doc, 1));
          });
    } else {
      root = yyjson_mut_null(doc);
    }
  } else {
    root = to_yyjson_val(buffer, ofs, doc, 0);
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

void from_json_into(std::string_view json_str, Buffer &out) {
  ScopedMetric sm("json_parse");
  lite3cpp::log_if_enabled(lite3cpp::LogLevel::Info, "JSON parse started.",
                           "JsonParse", std::chrono::microseconds(0), 0);
  if (json_str.empty()) {
    throw lite3cpp::exception("Invalid JSON string provided.");
  }
  yyjson_doc *doc = yyjson_read(json_str.data(), json_str.size(), 0);
  if (!doc) {
    throw lite3cpp::exception("Invalid JSON string provided.");
  }
  std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)> doc_guard(
      doc, &yyjson_doc_free);
  yyjson_val *root = yyjson_doc_get_root(doc);
  out.clear();
  const size_t val_count = yyjson_doc_get_val_count(doc);
  const size_t est_bytes =
      std::max<size_t>(config::node_size, val_count * 24 + json_str.size());
  if (out.capacity() < est_bytes) {
    out.reserve(est_bytes);
  }
  from_yyjson_val(root, out, 0);
}

Buffer from_json_string(std::string_view json_str) {
  Buffer buffer;
  from_json_into(json_str, buffer);
  return buffer;
}

static void from_yyjson_val(yyjson_val *val, Buffer &buffer, size_t ofs,
                            std::string_view key) {
  HashedKey hk(key);
  yyjson_type type = yyjson_get_type(val);
  switch (type) {
  case YYJSON_TYPE_NULL:
    buffer.set_null(ofs, hk);
    break;
  case YYJSON_TYPE_BOOL:
    buffer.set_bool(ofs, hk, yyjson_get_bool(val));
    break;
  case YYJSON_TYPE_NUM:
    if (yyjson_is_uint(val)) {
      buffer.set_i64(ofs, hk, static_cast<int64_t>(yyjson_get_uint(val)));
    } else if (yyjson_is_sint(val)) {
      buffer.set_i64(ofs, hk, yyjson_get_sint(val));
    } else {
      buffer.set_f64(ofs, hk, yyjson_get_real(val));
    }
    break;
  case YYJSON_TYPE_STR: {
    std::string_view str_val(yyjson_get_str(val), yyjson_get_len(val));
    buffer.set_str(ofs, hk, str_val);
    break;
  }
  case YYJSON_TYPE_ARR: {
    size_t new_ofs = buffer.set_arr(ofs, hk);
    from_yyjson_val(val, buffer, new_ofs);
    break;
  }
  case YYJSON_TYPE_OBJ: {
    size_t new_ofs = buffer.set_obj(ofs, hk);
    from_yyjson_val(val, buffer, new_ofs);
    break;
  }
  default:
    break;
  }
}

static void from_yyjson_val(yyjson_val *val, Buffer &buffer, size_t ofs) {
  yyjson_type type = yyjson_get_type(val);
  switch (type) {
  case YYJSON_TYPE_NULL:
  case YYJSON_TYPE_BOOL:
  case YYJSON_TYPE_NUM:
  case YYJSON_TYPE_STR:
    break;
  case YYJSON_TYPE_ARR: {
    if (ofs == 0 && buffer.size() == 0) {
      buffer.init_array();
    }
    yyjson_arr_iter iter;
    yyjson_arr_iter_init(val, &iter);
    yyjson_val *item;
    while ((item = yyjson_arr_iter_next(&iter))) {
      yyjson_type item_type = yyjson_get_type(item);
      switch (item_type) {
      case YYJSON_TYPE_NULL:
        buffer.arr_append_null(ofs);
        break;
      case YYJSON_TYPE_BOOL:
        buffer.arr_append_bool(ofs, yyjson_get_bool(item));
        break;
      case YYJSON_TYPE_NUM:
        if (yyjson_is_uint(item)) {
          buffer.arr_append_i64(ofs,
                                static_cast<int64_t>(yyjson_get_uint(item)));
        } else if (yyjson_is_sint(item)) {
          buffer.arr_append_i64(ofs, yyjson_get_sint(item));
        } else {
          buffer.arr_append_f64(ofs, yyjson_get_real(item));
        }
        break;
      case YYJSON_TYPE_STR: {
        std::string_view str_val(yyjson_get_str(item), yyjson_get_len(item));
        buffer.arr_append_str(ofs, str_val);
        break;
      }
      case YYJSON_TYPE_OBJ: {
        size_t new_ofs = buffer.arr_append_obj(ofs);
        from_yyjson_val(item, buffer, new_ofs);
        break;
      }
      case YYJSON_TYPE_ARR: {
        size_t new_ofs = buffer.arr_append_arr(ofs);
        from_yyjson_val(item, buffer, new_ofs);
        break;
      }
      default:
        break;
      }
    }
    break;
  }
  case YYJSON_TYPE_OBJ: {
    if (ofs == 0 && buffer.size() == 0) {
      buffer.init_object();
    }
    yyjson_obj_iter iter;
    yyjson_obj_iter_init(val, &iter);
    yyjson_val *key, *item;
    while ((key = yyjson_obj_iter_next(&iter))) {
      item = yyjson_obj_iter_get_val(key);
      std::string_view key_sv(yyjson_get_str(key), yyjson_get_len(key));
      from_yyjson_val(item, buffer, ofs, key_sv);
    }
    break;
  }
  default:
    break;
  }
}

static yyjson_mut_val *to_yyjson_val(const Buffer &buffer, size_t ofs,
                                     yyjson_mut_doc *doc, size_t depth) {
  if (depth > 64) {
    throw lite3cpp::exception("JSON nesting depth exceeded");
  }
  const uint8_t *base = buffer.data();
  const size_t bound = buffer.size();
  if (ofs >= bound) {
    throw lite3cpp::exception("Corrupt value offset");
  }
  const size_t rem = bound - (ofs + 1);
  Type type = static_cast<Type>(base[ofs]);
  switch (type) {
  case Type::Null:
    return yyjson_mut_null(doc);
  case Type::Bool: {
    auto v = telos_shim::read_bool(base, bound, ofs);
    if (!v) {
      throw lite3cpp::exception("Corrupt value");
    }
    return yyjson_mut_bool(doc, *v);
  }
  case Type::Int64: {
    auto v = telos_shim::read_i64(base, bound, ofs);
    if (!v) {
      throw lite3cpp::exception("Corrupt value");
    }
    return yyjson_mut_int(doc, *v);
  }
  case Type::Float64: {
    auto v = telos_shim::read_f64(base, bound, ofs);
    if (!v) {
      throw lite3cpp::exception("Corrupt value");
    }
    return yyjson_mut_real(doc, *v);
  }
  case Type::String: {
    auto v = telos_shim::read_str(base, bound, ofs);
    if (!v) {
      throw lite3cpp::exception("Corrupt string length");
    }
    return yyjson_mut_strn(doc, v->data(), v->size());
  }
  case Type::Bytes: {
    auto v = telos_shim::read_bytes(base, bound, ofs);
    if (!v) {
      throw lite3cpp::exception("Corrupt bytes length");
    }
    std::string hex_str = utils::hex_encode(*v);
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
    walk_btree_node_typed<false>(
        base, bound, ofs + 1,
        [&](std::string_view key, size_t val_ofs, Type vt, uint64_t payload,
            bool has_decoded) {
          if (!has_decoded) {
            if (val_ofs < bound &&
                static_cast<Type>(base[val_ofs]) == Type::Invalid) {
              return;
            }
            yyjson_mut_val *kval = yyjson_mut_strn(doc, key.data(), key.size());
            yyjson_mut_obj_add(obj, kval,
                               to_yyjson_val(buffer, val_ofs, doc, depth + 1));
            return;
          }
          if (vt == Type::Invalid) {
            return;
          }
          yyjson_mut_val *kval = yyjson_mut_strn(doc, key.data(), key.size());
          yyjson_mut_obj_add(
              obj, kval,
              to_yyjson_val_decoded(buffer, val_ofs, vt, payload, doc,
                                    depth + 1));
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
    walk_btree_node_typed<true>(
        base, bound, ofs + 1,
        [&](std::string_view, size_t val_ofs, Type vt, uint64_t payload,
            bool has_decoded) {
          if (!has_decoded) {
            if (val_ofs < bound &&
                static_cast<Type>(base[val_ofs]) == Type::Invalid) {
              return;
            }
            yyjson_mut_arr_add_val(
                arr, to_yyjson_val(buffer, val_ofs, doc, depth + 1));
            return;
          }
          if (vt == Type::Invalid) {
            return;
          }
          yyjson_mut_arr_add_val(
              arr, to_yyjson_val_decoded(buffer, val_ofs, vt, payload, doc,
                                         depth + 1));
        });
    return arr;
  }
  default:
    return yyjson_mut_null(doc);
  }
}

} // namespace lite3_json

Buffer::operator std::string() const {
  if (m_used_size < config::node_size) {
    return "";
  }
  return lite3_json::to_json_string(*this, 0);
}

} // namespace lite3cpp
