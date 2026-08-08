#pragma once

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <type_traits>
#include <vector>

#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Crypto/AES.h>

#include "examples/onemalpsu/checked_aprr24/f3.h"
#include "examples/onemalpsu/checked_aprr24/f64t.h"

namespace examples::onemalpsu::checked_aprr24 {

struct F64tCoeffCtx {
  template <typename F>
  using Vec = std::vector<F>;

  template <typename R, typename A, typename B>
  void plus(R&& result, A&& lhs, B&& rhs) const {
    result = lhs + rhs;
  }

  template <typename R, typename A, typename B>
  void minus(R&& result, A&& lhs, B&& rhs) const {
    result = lhs - rhs;
  }

  template <typename R, typename A, typename B>
  void mul(R&& result, A&& lhs, B&& rhs) const {
    using L = std::remove_cvref_t<A>;
    using T = std::remove_cvref_t<B>;
    if constexpr (std::is_same_v<L, F64t> && std::is_same_v<T, F3>) {
      result = rhs.value == 0 ? F64t::Zero()
               : rhs.value == 1 ? lhs
                                : -lhs;
    } else if constexpr (std::is_same_v<L, F3> &&
                         std::is_same_v<T, F64t>) {
      result = lhs.value == 0 ? F64t::Zero()
               : lhs.value == 1 ? rhs
                                : -rhs;
    } else {
      result = lhs * rhs;
    }
  }

  template <typename F>
  bool eq(const F& lhs, const F& rhs) const {
    return lhs == rhs;
  }

  template <typename F>
  bool isField() const {
    return std::is_same_v<F, F64t> || std::is_same_v<F, F3>;
  }

  template <typename F>
  void mulConst(F& result, const F& value) const {
    if constexpr (std::is_same_v<F, F64t>) {
      result = -value;
    } else if constexpr (std::is_same_v<F, F3>) {
      result = -value;
    } else {
      result = value;
    }
  }

  template <typename F>
  std::uint64_t bitSize() const {
    if constexpr (std::is_same_v<F, F64t>) {
      return 128;
    } else if constexpr (std::is_same_v<F, F3>) {
      return 2;
    }
    return sizeof(F) * 8;
  }

  template <typename F>
  oc::BitVector binaryDecomposition(const F& value) const {
    if constexpr (std::is_same_v<F, F64t>) {
      oc::BitVector bits(128);
      for (std::size_t i = 0; i < 64; ++i) {
        bits[i] = ((value.lsb >> i) & 1U) != 0;
        bits[64 + i] = ((value.msb >> i) & 1U) != 0;
      }
      return bits;
    } else if constexpr (std::is_same_v<F, F3>) {
      oc::BitVector bits(2);
      bits[0] = (value.value & 1U) != 0;
      bits[1] = (value.value & 2U) != 0;
      return bits;
    }
  }

  template <typename F>
  void fromBlock(F& result, const oc::block& seed) const {
    if constexpr (std::is_same_v<F, F64t>) {
      std::array<oc::block, 4> expanded{};
      oc::mAesFixedKey.ecbEncCounterMode(seed, expanded);
      result = F64t::Zero();
      std::size_t used = 0;
      const auto* bytes = reinterpret_cast<const std::uint8_t*>(
          expanded.data());
      for (std::size_t i = 0; i < sizeof(expanded) && used < 64; ++i) {
        for (std::size_t shift = 0; shift < 8 && used < 64; shift += 2) {
          const std::uint8_t trit = (bytes[i] >> shift) & 3U;
          if (trit < 3) {
            result.lsb |= static_cast<std::uint64_t>(trit & 1U) << used;
            result.msb |= static_cast<std::uint64_t>(trit >> 1) << used;
            ++used;
          }
        }
      }
      if (used != 64) {
        throw std::runtime_error("F64t rejection sampler exhausted");
      }
    } else if constexpr (std::is_same_v<F, F3>) {
      const auto* bytes = reinterpret_cast<const std::uint8_t*>(&seed);
      for (std::size_t i = 0; i < sizeof(seed); ++i) {
        if (bytes[i] < 255) {
          result = F3{static_cast<std::uint8_t>(bytes[i] % 3)};
          return;
        }
      }
      throw std::runtime_error("F3 rejection sampler exhausted");
    }
  }

  template <typename F>
  void mask(F& result, const F& value, const oc::block& mask_value) const {
    if constexpr (std::is_same_v<F, F64t>) {
      const std::uint64_t mask = mask_value.get<std::uint64_t>(0);
      result = F64t{value.msb & mask, value.lsb & mask};
    } else if constexpr (std::is_same_v<F, F3>) {
      result = (mask_value.get<std::uint8_t>(0) & 1U) ? value : F3::Zero();
    }
  }

  template <typename F>
  void powerOfTwo(F& result, std::uint64_t power) const {
    if constexpr (std::is_same_v<F, F64t>) {
      if (power >= 128) {
        throw std::runtime_error("bad F64t binary basis position");
      }
      const std::uint64_t bit = std::uint64_t{1} << (power % 64);
      result = power < 64 ? F64t{0, bit} : F64t{bit, 0};
    } else if constexpr (std::is_same_v<F, F3>) {
      if (power >= 2) {
        throw std::runtime_error("bad F3 binary basis position");
      }
      result = power == 0 ? F3{1} : F3{2};
    }
  }

  template <typename VecF>
  void resize(VecF& values, std::uint64_t size) const {
    values.resize(size);
  }

  template <typename F>
  std::uint64_t byteSize() const {
    return sizeof(F);
  }

  template <typename F>
  void copy(F& destination, const F& source) const {
    destination = source;
  }

  template <typename Src, typename Dst>
  void copy(Src begin, Src end, Dst destination) const {
    std::copy(begin, end, destination);
  }

  template <typename Src, typename Dst>
  void deserialize(Src begin, Src end, Dst destination) const {
    using T = std::remove_reference_t<decltype(*begin)>;
    const auto count = std::distance(begin, end);
    if (count != 0) {
      std::memcpy(&*destination, &*begin,
                  static_cast<std::size_t>(count) * sizeof(T));
    }
  }

  template <typename Src, typename Dst>
  void serialize(Src begin, Src end, Dst destination) const {
    using T = std::remove_reference_t<decltype(*begin)>;
    const auto count = std::distance(begin, end);
    if (count != 0) {
      std::memcpy(&*destination, &*begin,
                  static_cast<std::size_t>(count) * sizeof(T));
    }
  }

  template <typename F, typename Iter>
  F* restrictPtr(Iter iter) const {
    return &*iter;
  }

  template <typename Iter>
  void zero(Iter begin, Iter end) const {
    using F = std::remove_cvref_t<decltype(*begin)>;
    std::fill(begin, end, F::Zero());
  }

  template <typename Iter>
  void one(Iter begin, Iter end) const {
    using F = std::remove_cvref_t<decltype(*begin)>;
    std::fill(begin, end, F::One());
  }

  template <typename F>
  std::string str(const F&) const {
    return "F64t";
  }
};

}  // namespace examples::onemalpsu::checked_aprr24
