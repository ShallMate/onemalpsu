#include "examples/onemalpsu/checked_aprr24/f64t.h"

#include <immintrin.h>

namespace examples::onemalpsu::checked_aprr24 {
namespace {

// If a coefficient one crosses X^64, add -(X^3+2)=2X^3+1.
// The opposite sign is used for coefficient two.
constexpr F64t kReductionBase{std::uint64_t{1}, std::uint64_t{1} << 3};

std::uint64_t ReplicateMask(std::uint64_t bit) {
  return std::uint64_t{0} - (bit & 1U);
}

F64t Select(const F64t& value, std::uint64_t mask) {
  return F64t{value.msb & mask, value.lsb & mask};
}

F64t MulX(const F64t& value) {
  F64t result{value.msb << 1, value.lsb << 1};
  result += Select(kReductionBase, ReplicateMask(value.msb >> 63));
  result += Select(-kReductionBase, ReplicateMask(value.lsb >> 63));
  return result;
}

inline void AddPlanes(__m512i& lhs_msb, __m512i& lhs_lsb,
                      __m512i rhs_msb, __m512i rhs_lsb) {
  const __m512i t = _mm512_xor_si512(
      _mm512_or_si512(lhs_lsb, rhs_msb),
      _mm512_or_si512(lhs_msb, rhs_lsb));
  const __m512i sum_msb = _mm512_xor_si512(
      _mm512_or_si512(lhs_lsb, rhs_lsb), t);
  const __m512i sum_lsb = _mm512_xor_si512(
      _mm512_or_si512(lhs_msb, rhs_msb), t);
  lhs_msb = sum_msb;
  lhs_lsb = sum_lsb;
}

}  // namespace

F64t F64t::FromTrit(std::uint8_t trit) {
  if (trit > 2) {
    return F64t{1, 1};
  }
  return F64t{static_cast<std::uint64_t>((trit >> 1) & 1U),
              static_cast<std::uint64_t>(trit & 1U)};
}

F64t& F64t::operator+=(const F64t& rhs) {
  const std::uint64_t t = (lsb | rhs.msb) ^ (msb | rhs.lsb);
  const std::uint64_t sum_msb = (lsb | rhs.lsb) ^ t;
  const std::uint64_t sum_lsb = (msb | rhs.msb) ^ t;
  msb = sum_msb;
  lsb = sum_lsb;
  return *this;
}

F64t& F64t::operator-=(const F64t& rhs) { return *this += -rhs; }

F64t& F64t::operator*=(const F64t& rhs) {
  F64t result = Zero();
  F64t shifted = *this;
  for (std::size_t i = 0; i < kDegree; ++i) {
    const std::uint64_t one_mask = ReplicateMask(rhs.lsb >> i);
    const std::uint64_t two_mask = ReplicateMask(rhs.msb >> i);
    result += Select(shifted, one_mask) + Select(-shifted, two_mask);
    shifted = MulX(shifted);
  }
  *this = result;
  return *this;
}

F64t F64t::MulByX() const { return MulX(*this); }

std::array<std::uint8_t, F64t::kWireBytes> F64t::Encode() const {
  std::array<std::uint8_t, kWireBytes> bytes{};
  for (std::size_t group = 0; group < 12; ++group) {
    std::uint8_t radix = 1;
    for (std::size_t lane = 0; lane < 5; ++lane) {
      const std::size_t bit = 5 * group + lane;
      const std::uint8_t trit = static_cast<std::uint8_t>(
          ((msb >> bit) & 1U) * 2 + ((lsb >> bit) & 1U));
      bytes[group] = static_cast<std::uint8_t>(bytes[group] + trit * radix);
      radix = static_cast<std::uint8_t>(radix * 3);
    }
  }
  std::uint8_t radix = 1;
  for (std::size_t bit = 60; bit < 64; ++bit) {
    const std::uint8_t trit = static_cast<std::uint8_t>(
        ((msb >> bit) & 1U) * 2 + ((lsb >> bit) & 1U));
    bytes[12] = static_cast<std::uint8_t>(bytes[12] + trit * radix);
    radix = static_cast<std::uint8_t>(radix * 3);
  }
  return bytes;
}

std::optional<F64t> F64t::Decode(
    const std::array<std::uint8_t, kWireBytes>& bytes) {
  F64t result = Zero();
  for (std::size_t group = 0; group < 12; ++group) {
    if (bytes[group] >= 243) {
      return std::nullopt;
    }
    std::uint8_t packed = bytes[group];
    for (std::size_t lane = 0; lane < 5; ++lane) {
      const std::uint8_t trit = packed % 3;
      const std::size_t bit = 5 * group + lane;
      result.lsb |= static_cast<std::uint64_t>(trit & 1U) << bit;
      result.msb |= static_cast<std::uint64_t>(trit >> 1) << bit;
      packed /= 3;
    }
  }
  if (bytes[12] >= 81) {
    return std::nullopt;
  }
  std::uint8_t packed = bytes[12];
  for (std::size_t bit = 60; bit < 64; ++bit) {
    const std::uint8_t trit = packed % 3;
    result.lsb |= static_cast<std::uint64_t>(trit & 1U) << bit;
    result.msb |= static_cast<std::uint64_t>(trit >> 1) << bit;
    packed /= 3;
  }
  return result;
}

F64tMulConst::F64tMulConst(const F64t& constant) {
  F64t shifted = constant;
  for (std::size_t i = 0; i < powers_.size(); ++i) {
    powers_[i][0] = shifted;
    powers_[i][1] = -shifted;
    shifted = MulX(shifted);
  }
}

F64t F64tMulConst::Mul(const F64t& value) const {
  F64t result = F64t::Zero();
  for (std::size_t i = 0; i < powers_.size(); ++i) {
    result += Select(powers_[i][0], ReplicateMask(value.lsb >> i)) +
              Select(powers_[i][1], ReplicateMask(value.msb >> i));
  }
  return result;
}

void F64tMulConst::MulBatch8(const F64t* values, F64t* products) const {
  const __m512i value_msb = _mm512_set_epi64(
      values[7].msb, values[6].msb, values[5].msb, values[4].msb,
      values[3].msb, values[2].msb, values[1].msb, values[0].msb);
  const __m512i value_lsb = _mm512_set_epi64(
      values[7].lsb, values[6].lsb, values[5].lsb, values[4].lsb,
      values[3].lsb, values[2].lsb, values[1].lsb, values[0].lsb);
  __m512i result_msb = _mm512_setzero_si512();
  __m512i result_lsb = _mm512_setzero_si512();
  for (std::size_t i = 0; i < powers_.size(); ++i) {
    const __m512i bit = _mm512_set1_epi64(static_cast<long long>(
        std::uint64_t{1} << i));
    const __mmask8 one = _mm512_test_epi64_mask(value_lsb, bit);
    const __mmask8 two = _mm512_test_epi64_mask(value_msb, bit);
    __m512i term_msb = _mm512_maskz_set1_epi64(
        one, static_cast<long long>(powers_[i][0].msb));
    __m512i term_lsb = _mm512_maskz_set1_epi64(
        one, static_cast<long long>(powers_[i][0].lsb));
    term_msb = _mm512_mask_set1_epi64(
        term_msb, two, static_cast<long long>(powers_[i][1].msb));
    term_lsb = _mm512_mask_set1_epi64(
        term_lsb, two, static_cast<long long>(powers_[i][1].lsb));
    AddPlanes(result_msb, result_lsb, term_msb, term_lsb);
  }
  alignas(64) std::uint64_t msb[8];
  alignas(64) std::uint64_t lsb[8];
  _mm512_store_si512(msb, result_msb);
  _mm512_store_si512(lsb, result_lsb);
  for (std::size_t i = 0; i < 8; ++i) {
    products[i] = F64t{msb[i], lsb[i]};
  }
}

namespace {

F64t ChallengePower8(const F64t& challenge) {
  F64t power = F64t::One();
  for (std::size_t i = 0; i < 8; ++i) {
    power *= challenge;
  }
  return power;
}

F64t CombineResidues(const std::array<F64t, 8>& residues,
                     const F64t& challenge) {
  F64t result = F64t::Zero();
  F64t power = F64t::One();
  for (const auto& residue : residues) {
    result += residue * power;
    power *= challenge;
  }
  return result;
}

}  // namespace

F64t CompressF64(std::span<const F64t> values, const F64t& challenge) {
  const F64tMulConst multiply(ChallengePower8(challenge));
  std::array<F64t, 8> residues{};
  std::array<F64t, 8> products{};
  const std::size_t blocks = (values.size() + 7) / 8;
  for (std::size_t block = blocks; block != 0; --block) {
    multiply.MulBatch8(residues.data(), products.data());
    for (std::size_t lane = 0; lane < 8; ++lane) {
      residues[lane] = products[lane];
      const std::size_t index = (block - 1) * 8 + lane;
      if (index < values.size()) {
        residues[lane] += values[index];
      }
    }
  }
  return CombineResidues(residues, challenge);
}

F64t CompressF3(std::span<const F3> values, const F64t& challenge) {
  const F64tMulConst multiply(ChallengePower8(challenge));
  std::array<F64t, 8> residues{};
  std::array<F64t, 8> products{};
  const std::size_t blocks = (values.size() + 7) / 8;
  for (std::size_t block = blocks; block != 0; --block) {
    multiply.MulBatch8(residues.data(), products.data());
    for (std::size_t lane = 0; lane < 8; ++lane) {
      residues[lane] = products[lane];
      const std::size_t index = (block - 1) * 8 + lane;
      if (index < values.size()) {
        residues[lane] += F64t::FromTrit(values[index].value);
      }
    }
  }
  return CombineResidues(residues, challenge);
}

}  // namespace examples::onemalpsu::checked_aprr24
