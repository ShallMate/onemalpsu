#pragma once

#include <cstdint>
#include <type_traits>

namespace examples::onemalpsu::checked_aprr24 {

// Canonical base-field element used by the checked APRR24 correlations.
// Keeping it one byte makes Silent VOLE's coefficient vector compact while
// still preventing accidental integer arithmetic outside F3.
struct F3 {
  std::uint8_t value;

  static constexpr F3 Zero() { return F3{0}; }
  static constexpr F3 One() { return F3{1}; }

  constexpr bool IsCanonical() const { return value < 3; }

  constexpr F3& operator+=(F3 rhs) {
    value = static_cast<std::uint8_t>((value + rhs.value) % 3);
    return *this;
  }
  constexpr F3& operator-=(F3 rhs) {
    value = static_cast<std::uint8_t>((value + 3 - rhs.value) % 3);
    return *this;
  }
  constexpr F3& operator*=(F3 rhs) {
    value = static_cast<std::uint8_t>((value * rhs.value) % 3);
    return *this;
  }

  friend constexpr F3 operator+(F3 lhs, F3 rhs) { return lhs += rhs; }
  friend constexpr F3 operator-(F3 lhs, F3 rhs) { return lhs -= rhs; }
  friend constexpr F3 operator*(F3 lhs, F3 rhs) { return lhs *= rhs; }
  friend constexpr F3 operator-(F3 value) {
    return value.value == 0 ? value
                            : F3{static_cast<std::uint8_t>(3 - value.value)};
  }
  friend constexpr bool operator==(F3 lhs, F3 rhs) {
    return lhs.value == rhs.value;
  }
  friend constexpr bool operator!=(F3 lhs, F3 rhs) { return !(lhs == rhs); }
};

static_assert(std::is_trivial_v<F3>);
static_assert(std::is_trivially_copyable_v<F3>);

}  // namespace examples::onemalpsu::checked_aprr24
