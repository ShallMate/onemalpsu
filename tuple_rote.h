#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "cryptoTools/Crypto/AES.h"
#include "cryptoTools/Common/Defines.h"
#include "yacl/base/int128.h"

namespace examples::onemalpsu::ote::tuple_rote {

using Block = osuCrypto::block;

inline size_t PackedBitBytes(size_t bit_count) {
  return (bit_count + 7) / 8;
}

inline bool GetPackedBit(const std::vector<uint8_t>& bits, size_t index) {
  return ((bits[index >> 3] >> (index & 7U)) & 1U) != 0U;
}

inline void SetPackedBit(std::vector<uint8_t>& bits, size_t index,
                         bool value) {
  const uint8_t mask = static_cast<uint8_t>(1U << (index & 7U));
  if (value) {
    bits[index >> 3] |= mask;
  } else {
    bits[index >> 3] &= static_cast<uint8_t>(~mask);
  }
}

// Each random-OT key expands to independent pads for the three tuple lanes.
// The global item index prevents pad reuse if a caller changes batching.
inline Block ExpandPad(const Block& key, size_t global_item_index,
                       size_t lane) {
  constexpr uint64_t kTupleRoteDomain = 0x4f4e454d414c5053ULL;
  const Block tweak(static_cast<uint64_t>(global_item_index),
                    kTupleRoteDomain ^ static_cast<uint64_t>(lane));
  return osuCrypto::mAesFixedKey.TmmoHashBlock(key, tweak);
}

inline uint128_t ValueValidityMarker() {
  return (static_cast<uint128_t>(0x56414c49445f4551ULL) << 64) |
         static_cast<uint128_t>(0x4f54455f5455504cULL);
}

inline std::array<Block, 3> MaskTuple(const Block& key,
                                     size_t global_item_index,
                                     const std::array<Block, 3>& tuple) {
  std::array<Block, 3> masked;
  for (size_t lane = 0; lane < masked.size(); ++lane) {
    masked[lane] = tuple[lane] ^ ExpandPad(key, global_item_index, lane);
  }
  return masked;
}

}  // namespace examples::onemalpsu::ote::tuple_rote
