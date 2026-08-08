#pragma once

#include <algorithm>
#include <array>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <type_traits>
#include <vector>

#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Crypto/AES.h>

#include "examples/onemalpsu/checked_aprr24/f82t.h"
#include "examples/onemalpsu/checked_aprr24/f3.h"

namespace examples::onemalpsu::checked_aprr24 {

// Arithmetic adapter required by libOTe's generic Silent VOLE.  The binary
// decomposition has 164 positions: the first 82 represent +X^i and the next
// 82 represent 2X^i.  This exactly reconstructs every canonical F82t value.
struct F82tCoeffCtx {
  template <typename F>
  using Vec = std::vector<F>;

  template <typename R, typename F1, typename F2>
  void plus(R&& ret, F1&& lhs, F2&& rhs) const {
    ret = lhs + rhs;
  }

  template <typename R, typename F1, typename F2>
  void minus(R&& ret, F1&& lhs, F2&& rhs) const {
    ret = lhs - rhs;
  }

  template <typename R, typename F1, typename F2>
  void mul(R&& ret, F1&& lhs, F2&& rhs) const {
    using L = std::remove_cvref_t<F1>;
    using T = std::remove_cvref_t<F2>;
    if constexpr (std::is_same_v<L, F82t> && std::is_same_v<T, F3>) {
      ret = lhs * F82t::FromTrit(rhs.value);
    } else if constexpr (std::is_same_v<L, F3> &&
                         std::is_same_v<T, F82t>) {
      ret = F82t::FromTrit(lhs.value) * rhs;
    } else {
      ret = lhs * rhs;
    }
  }

  template <typename F>
  bool eq(const F& lhs, const F& rhs) const {
    return lhs == rhs;
  }

  template <typename F>
  bool isField() const {
    return std::is_same_v<F, F82t> || std::is_same_v<F, F3>;
  }

  template <typename F>
  void mulConst(F& ret, const F& value) const {
    // Tungsten applies the same public non-zero F3 coefficient to both sides
    // of the VOLE relation.  Two is the only non-trivial choice in F3.
    if constexpr (std::is_same_v<F, F82t>) {
      ret = value * F82t::FromTrit(2);
    } else if constexpr (std::is_same_v<F, F3>) {
      ret = value * F3{2};
    } else {
      ret = value;
    }
  }

  template <typename F>
  std::uint64_t bitSize() const {
    if constexpr (std::is_same_v<F, F82t>) {
      return 2 * F82t::kDegree;
    } else if constexpr (std::is_same_v<F, F3>) {
      return 2;
    }
    return sizeof(F) * 8;
  }

  template <typename F>
  oc::BitVector binaryDecomposition(const F& value) const {
    if constexpr (std::is_same_v<F, F82t>) {
      oc::BitVector bits(bitSize<F>());
      for (std::size_t i = 0; i < F82t::kDegree; ++i) {
        bits[i] = static_cast<bool>((value.lsb >> i) & 1);
        bits[F82t::kDegree + i] =
            static_cast<bool>((value.msb >> i) & 1);
      }
      return bits;
    } else if constexpr (std::is_same_v<F, F3>) {
      oc::BitVector bits(2);
      bits[0] = static_cast<bool>(value.value & 1U);
      bits[1] = static_cast<bool>((value.value >> 1) & 1U);
      return bits;
    } else {
      return oc::BitVector(
          reinterpret_cast<const oc::u8*>(const_cast<F*>(&value)),
          bitSize<F>());
    }
  }

  template <typename F>
  void fromBlock(F& ret, const oc::block& seed) const {
    if constexpr (std::is_same_v<F, F82t>) {
      std::array<oc::block, 8> expanded{};
      oc::mAesFixedKey.ecbEncCounterMode(seed, expanded);
      std::array<std::uint8_t, F82t::kDegree> trits{};
      std::size_t used = 0;
      const auto* bytes = reinterpret_cast<const std::uint8_t*>(
          expanded.data());
      for (std::size_t i = 0; i < sizeof(expanded) && used < trits.size();
           ++i) {
        for (std::size_t shift = 0; shift < 8 && used < trits.size();
             shift += 2) {
          const std::uint8_t candidate = (bytes[i] >> shift) & 3U;
          if (candidate < 3) {
            trits[used++] = candidate;
          }
        }
      }
      // Eight AES blocks provide 512 candidates; falling short of 82 valid
      // trits has probability below 2^-200.  Keep the failure explicit.
      if (used != trits.size()) {
        throw std::runtime_error("F82t rejection sampler exhausted");
      }
      ret = *F82t::FromTrits(trits);
    } else if constexpr (std::is_same_v<F, F3>) {
      const auto* bytes = reinterpret_cast<const std::uint8_t*>(&seed);
      for (std::size_t i = 0; i < sizeof(seed); ++i) {
        if (bytes[i] < 255) {
          ret = F3{static_cast<std::uint8_t>(bytes[i] % 3)};
          return;
        }
      }
      // All 16 bytes being 255 has probability 2^-128.  Avoid biased
      // reduction and make this cryptographic failure explicit.
      throw std::runtime_error("F3 rejection sampler exhausted");
    } else {
      static_assert(std::is_trivially_copyable_v<F>);
      std::memcpy(&ret, &seed, std::min(sizeof(F), sizeof(seed)));
    }
  }

  template <typename F>
  void mask(F& ret, const F& value, const oc::block& mask_value) const {
    static_assert(std::is_trivially_copyable_v<F>);
    if constexpr (std::is_same_v<F, F82t>) {
      const auto mask64 = mask_value.get<std::uint64_t>(0);
      const auto mask128 =
          (static_cast<F82t::Plane>(mask64) << 64) | mask64;
      ret = F82t{value.msb & mask128, value.lsb & mask128};
    } else if constexpr (std::is_same_v<F, F3>) {
      ret = (mask_value.get<std::uint8_t>(0) & 1U) ? value : F3::Zero();
    } else if constexpr (sizeof(F) <= sizeof(oc::block)) {
      ret = value & mask_value.get<F>(0);
    }
  }

  template <typename F>
  void powerOfTwo(F& ret, std::uint64_t power) const {
    if constexpr (std::is_same_v<F, F82t>) {
      if (power >= 2 * F82t::kDegree) {
        throw std::runtime_error("bad F82t binary basis position");
      }
      const auto coefficient = power < F82t::kDegree ? 1U : 2U;
      const auto position = power % F82t::kDegree;
      ret = coefficient == 1
                ? F82t{0, F82t::Plane{1} << position}
                : F82t{F82t::Plane{1} << position, 0};
    } else if constexpr (std::is_same_v<F, F3>) {
      if (power >= 2) {
        throw std::runtime_error("bad F3 binary basis position");
      }
      ret = power == 0 ? F3{1} : F3{2};
    } else {
      ret = F{1} << power;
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
  void copy(F& dst, const F& src) const {
    dst = src;
  }

  template <typename SrcIter, typename DstIter>
  void copy(SrcIter begin, SrcIter end, DstIter dst) const {
    std::copy(begin, end, dst);
  }

  template <typename SrcIter, typename DstIter>
  void deserialize(SrcIter begin, SrcIter end, DstIter dst) const {
    using Src = std::remove_reference_t<decltype(*begin)>;
    const auto count = std::distance(begin, end);
    if (count != 0) {
      std::memcpy(&*dst, &*begin,
                  static_cast<std::size_t>(count) * sizeof(Src));
    }
  }

  template <typename SrcIter, typename DstIter>
  void serialize(SrcIter begin, SrcIter end, DstIter dst) const {
    using Src = std::remove_reference_t<decltype(*begin)>;
    const auto count = std::distance(begin, end);
    if (count != 0) {
      std::memcpy(&*dst, &*begin,
                  static_cast<std::size_t>(count) * sizeof(Src));
    }
  }

  template <typename F, typename Iter>
  F* restrictPtr(Iter iter) const {
    return &*iter;
  }

  template <typename Iter>
  void zero(Iter begin, Iter end) const {
    using F = std::remove_cvref_t<decltype(*begin)>;
    if constexpr (std::is_same_v<F, F82t>) {
      std::fill(begin, end, F82t::Zero());
    } else if constexpr (std::is_same_v<F, F3>) {
      std::fill(begin, end, F3::Zero());
    } else {
      std::fill(begin, end, F{});
    }
  }

  template <typename Iter>
  void one(Iter begin, Iter end) const {
    using F = std::remove_cvref_t<decltype(*begin)>;
    if constexpr (std::is_same_v<F, F82t>) {
      std::fill(begin, end, F82t::One());
    } else if constexpr (std::is_same_v<F, F3>) {
      std::fill(begin, end, F3::One());
    } else {
      std::fill(begin, end, F{1});
    }
  }

  template <typename F>
  std::string str(const F& value) const {
    if constexpr (std::is_same_v<F, F82t>) {
      const auto bytes = value.Encode();
      std::ostringstream stream;
      stream << "0x";
      for (auto it = bytes.rbegin(); it != bytes.rend(); ++it) {
        stream << std::hex << std::setw(2) << std::setfill('0')
               << static_cast<int>(*it);
      }
      return stream.str();
    } else if constexpr (std::is_same_v<F, F3>) {
      return std::to_string(value.value);
    } else {
      std::ostringstream stream;
      stream << value;
      return stream.str();
    }
  }
};

static_assert(std::is_trivial_v<F82t>);
static_assert(std::is_trivially_copyable_v<F82t>);

}  // namespace examples::onemalpsu::checked_aprr24
