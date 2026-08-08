#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "examples/onemalpsu/checked_aprr24/f3.h"

namespace examples::onemalpsu::checked_aprr24 {

// GF(3^64) = GF(3)[X] / (X^64 + X^3 + 2).  The two bit planes encode
// 00=0, 01=1, 10=2.  This field gives about 101.4 raw statistical bits;
// after the n=2^20 protocol-wide residual union bound it still exceeds the
// required lambda=40 by more than 30 bits.
struct alignas(16) F64t {
  static constexpr std::size_t kDegree = 64;
  static constexpr std::size_t kWireBytes = 13;

  std::uint64_t msb;
  std::uint64_t lsb;

  static constexpr F64t Zero() { return F64t{0, 0}; }
  static constexpr F64t One() { return F64t{0, 1}; }
  static F64t FromTrit(std::uint8_t trit);

  bool IsCanonical() const { return (msb & lsb) == 0; }
  bool IsZero() const { return (msb | lsb) == 0; }

  F64t& operator+=(const F64t& rhs);
  F64t& operator-=(const F64t& rhs);
  F64t& operator*=(const F64t& rhs);
  F64t MulByX() const;

  friend F64t operator+(F64t lhs, const F64t& rhs) { return lhs += rhs; }
  friend F64t operator-(F64t lhs, const F64t& rhs) { return lhs -= rhs; }
  friend F64t operator*(F64t lhs, const F64t& rhs) { return lhs *= rhs; }
  friend F64t operator-(const F64t& value) {
    return F64t{value.lsb, value.msb};
  }
  friend bool operator==(const F64t& lhs, const F64t& rhs) {
    return lhs.msb == rhs.msb && lhs.lsb == rhs.lsb;
  }
  friend bool operator!=(const F64t& lhs, const F64t& rhs) {
    return !(lhs == rhs);
  }

  std::array<std::uint8_t, kWireBytes> Encode() const;
  static std::optional<F64t> Decode(
      const std::array<std::uint8_t, kWireBytes>& bytes);
};

// Multiplication by one fixed field element. MulBatch8 uses AVX-512 to
// evaluate eight independent products without secret-dependent lookup.
class F64tMulConst {
 public:
  explicit F64tMulConst(const F64t& constant);

  F64t Mul(const F64t& value) const;
  void MulBatch8(const F64t* values, F64t* products) const;

 private:
  std::array<std::array<F64t, 2>, F64t::kDegree> powers_{};
};

// Evaluate sum(values[i] * challenge^i).  The eight residue classes are
// evaluated in parallel with MulBatch8.
F64t CompressF64(std::span<const F64t> values, const F64t& challenge);
F64t CompressF3(std::span<const F3> values, const F64t& challenge);

}  // namespace examples::onemalpsu::checked_aprr24
