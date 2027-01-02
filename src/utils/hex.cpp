#include "utils/hex.hpp"
#include "morphe_telos_shim.hpp"
#include <limits>
#include <stdexcept>

namespace lite3cpp::utils {

std::vector<std::byte> hex_decode(std::string_view hex_string) {
  if (hex_string.size() > static_cast<size_t>(std::numeric_limits<int64_t>::max())) {
    throw std::length_error("hex_decode size overflow");
  }
  if (hex_string.length() % 2 != 0) {
    throw std::runtime_error("Hex string length must be even.");
  }
  std::vector<std::byte> bytes(hex_string.length() / 2);
  const auto res = telos_shim::hex_decode(hex_string, bytes.data(), bytes.size());
  if (res.tag != 0) {
    if (res.payload.err == -1) {
      throw std::runtime_error("Hex string length must be even.");
    }
    if (res.payload.err == -2) {
      throw std::runtime_error("Invalid hex character");
    }
    throw std::runtime_error("Hex decode output buffer too small");
  }
  return bytes;
}

std::string hex_encode(std::span<const std::byte> data) {
  if (data.size() > (std::string{}.max_size() / 2) ||
      data.size() > static_cast<size_t>(std::numeric_limits<int64_t>::max() / 2)) {
    throw std::length_error("hex_encode size overflow");
  }
  std::string out(data.size() * 2, '\0');
  const auto res = telos_shim::hex_encode(data, out.data(), out.size());
  if (res.tag != 0) {
    throw std::length_error("hex_encode size overflow");
  }
  return out;
}

} // namespace lite3cpp::utils
