#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace examples::onemalpsu::checked_aprr24 {

// GF(3^82) = GF(3)[X] / (X^82 + 2 X^2 + 1).  A coefficient is stored in
// two bit planes: 00=0, 01=1, 10=2.  11 is never canonical.
struct alignas(32) F82t {
  using Plane = unsigned __int128;

  static constexpr std::size_t kDegree = 82;
  static constexpr std::size_t kWireBytes = 17;
  static constexpr Plane kPlaneMask =
      (static_cast<Plane>(1) << kDegree) - 1;

  Plane msb;
  Plane lsb;

  static constexpr F82t Zero() { return F82t{0, 0}; }
  static constexpr F82t One() { return F82t{0, 1}; }
  static F82t FromTrit(std::uint8_t trit);
  static std::optional<F82t> FromTrits(
      const std::array<std::uint8_t, kDegree>& trits);
  std::array<std::uint8_t, kDegree> ToTrits() const;

  bool IsCanonical() const;
  bool IsZero() const { return (msb | lsb) == 0; }
  bool IsBaseTrit() const { return ((msb | lsb) & ~Plane{1}) == 0; }
  std::uint8_t BaseTrit() const;

  F82t& operator+=(const F82t& rhs);
  F82t& operator-=(const F82t& rhs);
  F82t& operator*=(const F82t& rhs);
  F82t MulByX() const;

  friend F82t operator+(F82t lhs, const F82t& rhs) { return lhs += rhs; }
  friend F82t operator-(F82t lhs, const F82t& rhs) { return lhs -= rhs; }
  friend F82t operator*(F82t lhs, const F82t& rhs) { return lhs *= rhs; }
  friend F82t operator-(const F82t& value) {
    return F82t{value.lsb, value.msb};
  }
  friend bool operator==(const F82t& lhs, const F82t& rhs) {
    return lhs.msb == rhs.msb && lhs.lsb == rhs.lsb;
  }
  friend bool operator!=(const F82t& lhs, const F82t& rhs) {
    return !(lhs == rhs);
  }

  std::array<std::uint8_t, kWireBytes> Encode() const;
  static std::optional<F82t> Decode(
      const std::array<std::uint8_t, kWireBytes>& bytes);
};

// Constant-time multiplication by one fixed field element.  This is the hot
// operation for a fixed FCom authentication delta.
class F82tMulConst {
 public:
  explicit F82tMulConst(const F82t& constant);
  F82t Mul(const F82t& value) const;

 private:
  std::array<std::array<F82t, 2>, F82t::kDegree> powers_{};
};

}  // namespace examples::onemalpsu::checked_aprr24
