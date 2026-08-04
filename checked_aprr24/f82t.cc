#include "examples/onemalpsu/checked_aprr24/f82t.h"

#include <limits>

namespace examples::onemalpsu::checked_aprr24 {
namespace {

using Plane = F82t::Plane;

constexpr F82t kReductionBase{static_cast<Plane>(1) << 2, 1};

Plane ReplicateMask(std::uint64_t bit) {
  const auto word = static_cast<std::uint64_t>(0) - (bit & 1U);
  return (static_cast<Plane>(word) << 64) | word;
}

Plane EqualMask(std::uint32_t lhs, std::uint32_t rhs) {
  const std::uint32_t difference = lhs ^ rhs;
  const std::uint32_t nonzero =
      (difference | (static_cast<std::uint32_t>(0) - difference)) >> 31;
  return ReplicateMask(nonzero ^ 1U);
}

F82t Select(const F82t& value, Plane mask) {
  return F82t{value.msb & mask, value.lsb & mask};
}

F82t ScaleTrit(const F82t& value, std::uint32_t trit) {
  return Select(value, EqualMask(trit, 1)) +
         Select(-value, EqualMask(trit, 2));
}

F82t MulX(const F82t& value) {
  F82t result{(value.msb << 1) & F82t::kPlaneMask,
              (value.lsb << 1) & F82t::kPlaneMask};
  const auto coefficient_two =
      static_cast<std::uint64_t>((value.msb >> 81) & 1);
  const auto coefficient_one =
      static_cast<std::uint64_t>((value.lsb >> 81) & 1);
  result += Select(kReductionBase, ReplicateMask(coefficient_two));
  result += Select(-kReductionBase, ReplicateMask(coefficient_one));
  return result;
}

std::array<F82t, 9> WindowTable(const F82t& constant) {
  const F82t constant_x = MulX(constant);
  std::array<F82t, 9> table{};
  for (std::uint32_t high = 0; high < 3; ++high) {
    for (std::uint32_t low = 0; low < 3; ++low) {
      table[low + 3 * high] =
          ScaleTrit(constant, low) + ScaleTrit(constant_x, high);
    }
  }
  return table;
}

F82t SelectWindow(const std::array<F82t, 9>& table, std::uint32_t digit) {
  F82t selected = F82t::Zero();
  for (std::size_t candidate = 0; candidate < table.size(); ++candidate) {
    const Plane mask = EqualMask(digit, static_cast<std::uint32_t>(candidate));
    selected.msb |= table[candidate].msb & mask;
    selected.lsb |= table[candidate].lsb & mask;
  }
  return selected;
}

std::uint32_t TritAt(const F82t& value, std::size_t index) {
  return static_cast<std::uint32_t>((value.lsb >> index) & 1) +
         2 * static_cast<std::uint32_t>((value.msb >> index) & 1);
}

constexpr std::uint32_t PackFiveBinaryDigits(std::uint32_t bits) {
  return (bits & 1U) + 3U * ((bits >> 1) & 1U) +
         9U * ((bits >> 2) & 1U) + 27U * ((bits >> 3) & 1U) +
         81U * ((bits >> 4) & 1U);
}

}  // namespace

F82t F82t::FromTrit(std::uint8_t trit) {
  if (trit > 2) {
    return F82t{Plane{1}, Plane{1}};
  }
  return F82t{static_cast<Plane>((trit >> 1) & 1U),
              static_cast<Plane>(trit & 1U)};
}

std::optional<F82t> F82t::FromTrits(
    const std::array<std::uint8_t, kDegree>& trits) {
  F82t result;
  for (std::size_t i = 0; i < trits.size(); ++i) {
    if (trits[i] > 2) {
      return std::nullopt;
    }
    result.lsb |= static_cast<Plane>(trits[i] & 1U) << i;
    result.msb |= static_cast<Plane>((trits[i] >> 1) & 1U) << i;
  }
  return result;
}

std::array<std::uint8_t, F82t::kDegree> F82t::ToTrits() const {
  std::array<std::uint8_t, kDegree> trits{};
  for (std::size_t i = 0; i < trits.size(); ++i) {
    trits[i] = static_cast<std::uint8_t>(((msb >> i) & 1) * 2 +
                                         ((lsb >> i) & 1));
  }
  return trits;
}

bool F82t::IsCanonical() const {
  return ((msb | lsb) & ~kPlaneMask) == 0 && (msb & lsb) == 0;
}

std::uint8_t F82t::BaseTrit() const {
  if (!IsCanonical() || !IsBaseTrit()) {
    return std::numeric_limits<std::uint8_t>::max();
  }
  return static_cast<std::uint8_t>((msb & 1) * 2 + (lsb & 1));
}

F82t& F82t::operator+=(const F82t& rhs) {
  const Plane t = (lsb | rhs.msb) ^ (msb | rhs.lsb);
  const Plane sum_msb = (lsb | rhs.lsb) ^ t;
  const Plane sum_lsb = (msb | rhs.msb) ^ t;
  msb = sum_msb;
  lsb = sum_lsb;
  return *this;
}

F82t& F82t::operator-=(const F82t& rhs) { return *this += -rhs; }

F82t& F82t::operator*=(const F82t& rhs) {
  F82t result = Zero();
  F82t shifted = *this;
  for (std::size_t window = 0; window < 41; ++window) {
    const std::uint32_t digit =
        TritAt(rhs, 2 * window) + 3 * TritAt(rhs, 2 * window + 1);
    result += SelectWindow(WindowTable(shifted), digit);
    shifted = MulX(MulX(shifted));
  }
  *this = result;
  return *this;
}

F82t F82t::MulByX() const { return MulX(*this); }

std::array<std::uint8_t, F82t::kWireBytes> F82t::Encode() const {
  std::array<std::uint8_t, kWireBytes> bytes{};
  for (std::size_t group = 0; group < 16; ++group) {
    const std::size_t shift = 5 * group;
    const std::uint32_t low = static_cast<std::uint32_t>(lsb >> shift) & 31U;
    const std::uint32_t high =
        static_cast<std::uint32_t>(msb >> shift) & 31U;
    bytes[group] = static_cast<std::uint8_t>(
        PackFiveBinaryDigits(low) + 2U * PackFiveBinaryDigits(high));
  }
  bytes[16] = static_cast<std::uint8_t>(TritAt(*this, 80) +
                                         3 * TritAt(*this, 81));
  return bytes;
}

std::optional<F82t> F82t::Decode(
    const std::array<std::uint8_t, kWireBytes>& bytes) {
  F82t result;
  for (std::size_t group = 0; group < 16; ++group) {
    if (bytes[group] >= 243) {
      return std::nullopt;
    }
    std::uint32_t packed = bytes[group];
    for (std::size_t offset = 0; offset < 5; ++offset) {
      const std::uint32_t quotient = packed / 3;
      const std::uint32_t trit = packed - 3 * quotient;
      const std::size_t bit = 5 * group + offset;
      result.lsb |= static_cast<Plane>(trit & 1U) << bit;
      result.msb |= static_cast<Plane>(trit >> 1) << bit;
      packed = quotient;
    }
  }
  if (bytes[16] >= 9) {
    return std::nullopt;
  }
  const std::uint32_t trit80 = bytes[16] % 3;
  const std::uint32_t trit81 = bytes[16] / 3;
  result.lsb |= static_cast<Plane>(trit80 & 1U) << 80;
  result.msb |= static_cast<Plane>(trit80 >> 1) << 80;
  result.lsb |= static_cast<Plane>(trit81 & 1U) << 81;
  result.msb |= static_cast<Plane>(trit81 >> 1) << 81;
  return result;
}

F82tMulConst::F82tMulConst(const F82t& constant) {
  F82t shifted = constant;
  for (std::size_t i = 0; i < powers_.size(); ++i) {
    powers_[i][0] = shifted;
    powers_[i][1] = -shifted;
    shifted = MulX(shifted);
  }
}

F82t F82tMulConst::Mul(const F82t& value) const {
  F82t result = F82t::Zero();
  for (std::size_t i = 0; i < powers_.size(); ++i) {
    const Plane one_mask =
        ReplicateMask(static_cast<std::uint64_t>((value.lsb >> i) & 1));
    const Plane two_mask =
        ReplicateMask(static_cast<std::uint64_t>((value.msb >> i) & 1));
    result += F82t{
        (powers_[i][0].msb & one_mask) |
            (powers_[i][1].msb & two_mask),
        (powers_[i][0].lsb & one_mask) |
            (powers_[i][1].lsb & two_mask)};
  }
  return result;
}

}  // namespace examples::onemalpsu::checked_aprr24
