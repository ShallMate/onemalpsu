#include "examples/onemalpsu/checked_aprr24/checked_mod3_ot.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <vector>

#include <cryptoTools/Crypto/AES.h>

#include "examples/onemalpsu/checked_aprr24/packed_f3_matrix.h"
#include "examples/onemalpsu/checked_aprr24/subfield_vole.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

std::size_t MatrixColumns(std::size_t item_count) {
  return (item_count + 127) / 128;
}

bool GetBit(const oc::block& value, std::size_t bit) {
  return ((value.get<std::uint64_t>(bit >> 6) >> (bit & 63U)) & 1U) != 0;
}

void SetBit(oc::block& value, std::size_t bit, bool set) {
  auto words = value.get<std::uint64_t>();
  const std::uint64_t mask = std::uint64_t{1} << (bit & 63U);
  if (set) {
    words[bit >> 6] |= mask;
  } else {
    words[bit >> 6] &= ~mask;
  }
  value = oc::block(words);
}

std::uint8_t GetTrit(oc::MatrixView<const oc::block> lsb,
                     oc::MatrixView<const oc::block> msb, std::size_t row,
                     std::size_t item) {
  const std::size_t column = item / 128;
  const std::size_t bit = item % 128;
  const std::uint8_t low = static_cast<std::uint8_t>(GetBit(lsb(row, column), bit));
  const std::uint8_t high =
      static_cast<std::uint8_t>(GetBit(msb(row, column), bit));
  if (low && high) {
    throw std::runtime_error("non-canonical APRR24 trit share");
  }
  return static_cast<std::uint8_t>(low + 2 * high);
}

oc::block HashTweak(const oc::block& session_id, std::size_t coordinate,
                    std::uint8_t branch, std::uint8_t half) {
  constexpr std::uint64_t kDomain = 0x43484b4d4f44334fULL;
  return session_id ^
         oc::block(static_cast<std::uint64_t>(coordinate),
                   kDomain ^ (static_cast<std::uint64_t>(branch) << 8) ^ half);
}

bool RotPadBit(const F82t& value, const oc::block& session_id,
               std::size_t coordinate, std::uint8_t branch) {
  const auto encoded = value.Encode();
  oc::block low = oc::ZeroBlock;
  oc::block high = oc::ZeroBlock;
  std::memcpy(&low, encoded.data(), 16);
  std::memcpy(&high, encoded.data() + 16, 1);
  const oc::block h0 = oc::mAesFixedKey.TmmoHashBlock(
      low, HashTweak(session_id, coordinate, branch, 0));
  const oc::block h1 = oc::mAesFixedKey.TmmoHashBlock(
      high, HashTweak(session_id, coordinate, branch, 1));
  return ((h0 ^ h1).get<std::uint8_t>(0) & 1U) != 0;
}

constexpr std::size_t kCorrelationChunk = 1 << 18;

struct CoordinatePosition {
  std::size_t flat;
  std::size_t packed;
  std::size_t lane;
};

// Silent OT is generated in descending-lane order inside each packed group.
// This lets the authentication tag/key be accumulated with one MulByX and one
// addition per trit, without retaining per-coordinate F82t values.
CoordinatePosition PositionForSequence(std::size_t sequence,
                                       std::size_t item_count,
                                       std::size_t groups) {
  const std::size_t row = sequence / item_count;
  const std::size_t within_row = sequence % item_count;
  const std::size_t group = within_row / F82t::kDegree;
  const std::size_t position = within_row % F82t::kDegree;
  const std::size_t group_begin = group * F82t::kDegree;
  const std::size_t lane_count =
      std::min(F82t::kDegree, item_count - group_begin);
  const std::size_t lane = lane_count - 1 - position;
  const std::size_t item = group_begin + lane;
  return CoordinatePosition{row * item_count + item, row * groups + group,
                            lane};
}

void SetPackedTritCoefficient(F82t& packed, std::size_t lane,
                              std::uint8_t trit) {
  if (trit >= 3 || lane >= F82t::kDegree) {
    throw std::runtime_error("bad packed authenticated trit coefficient");
  }
  const F82t::Plane mask = F82t::Plane{1} << lane;
  packed.lsb = (packed.lsb & ~mask) |
               (static_cast<F82t::Plane>(trit & 1U) << lane);
  packed.msb = (packed.msb & ~mask) |
               (static_cast<F82t::Plane>((trit >> 1) & 1U) << lane);
}

std::uint8_t PackedTritAt(const std::vector<F82t>& packed,
                          std::size_t groups, std::size_t row,
                          std::size_t item) {
  const F82t& group = packed[row * groups + item / F82t::kDegree];
  const std::size_t lane = item % F82t::kDegree;
  const std::uint8_t low =
      static_cast<std::uint8_t>((group.lsb >> lane) & 1U);
  const std::uint8_t high =
      static_cast<std::uint8_t>((group.msb >> lane) & 1U);
  if (low && high) {
    throw std::runtime_error("non-canonical packed trit");
  }
  return static_cast<std::uint8_t>(low + 2 * high);
}

bool MuOfSum(std::uint8_t lhs, std::uint8_t rhs) {
  return ((lhs + rhs) % 3) == 1;
}

std::size_t BitBytes(std::size_t bit_count) {
  return (bit_count + 7) / 8;
}

void SetPackedBit(std::vector<std::uint8_t>& bits, std::size_t index,
                  bool value) {
  const std::uint8_t mask =
      static_cast<std::uint8_t>(1U << (index & 7U));
  if (value) {
    bits[index >> 3] |= mask;
  } else {
    bits[index >> 3] &= static_cast<std::uint8_t>(~mask);
  }
}

bool GetPackedBit(const std::vector<std::uint8_t>& bits,
                  std::size_t index) {
  return ((bits[index >> 3] >> (index & 7U)) & 1U) != 0;
}

void SetPackedTrit(std::vector<std::uint8_t>& trits, std::size_t index,
                   std::uint8_t value) {
  if (value >= 3) {
    throw std::runtime_error("attempted to pack a non-canonical trit");
  }
  const std::size_t shift = (index & 3U) * 2;
  const std::uint8_t mask = static_cast<std::uint8_t>(3U << shift);
  trits[index >> 2] = static_cast<std::uint8_t>(
      (trits[index >> 2] & ~mask) | (value << shift));
}

std::uint8_t GetPackedTrit(const std::vector<std::uint8_t>& trits,
                           std::size_t index) {
  return static_cast<std::uint8_t>(
      (trits[index >> 2] >> ((index & 3U) * 2)) & 3U);
}

}  // namespace

struct CheckedMod3OtReceiverSession::Impl {
  explicit Impl(const oc::block& id) : session_id(id) {}

  oc::block session_id;
  AuthenticatedTritReceiverSession vole;
  std::size_t coordinate_offset = 0;
};

CheckedMod3OtReceiverSession::CheckedMod3OtReceiverSession(
    const oc::block& session_id)
    : impl_(std::make_unique<Impl>(session_id)) {}
CheckedMod3OtReceiverSession::~CheckedMod3OtReceiverSession() = default;
CheckedMod3OtReceiverSession::CheckedMod3OtReceiverSession(
    CheckedMod3OtReceiverSession&&) noexcept = default;
CheckedMod3OtReceiverSession& CheckedMod3OtReceiverSession::operator=(
    CheckedMod3OtReceiverSession&&) noexcept = default;

macoro::task<> CheckedMod3OtReceiverSession::Convert(
    PackedFComProver authenticated_u1, std::size_t rows,
    std::size_t item_count, oc::MatrixView<oc::block> out1,
    osuCrypto::PRNG& prng, coproto::Socket& socket) {
  const std::size_t groups = PackedF3Groups(item_count);
  const std::size_t cols = MatrixColumns(item_count);
  if (authenticated_u1.value.size() != rows * groups ||
      authenticated_u1.tag.size() != rows * groups || out1.rows() != rows ||
      out1.cols() != cols) {
    throw std::runtime_error("bad checked modulus receiver shape");
  }
  std::fill(out1.data(), out1.data() + rows * cols, oc::ZeroBlock);

  const std::size_t coordinate_count = rows * item_count;
  PackedFComProver rho;
  rho.value.assign(rows * groups, F82t::Zero());
  rho.tag.assign(rows * groups, F82t::Zero());
  std::vector<std::uint8_t> selected_pads(BitBytes(coordinate_count), 0);
  std::vector<std::uint8_t> choices((coordinate_count + 3) / 4, 0);
  for (std::size_t begin = 0; begin < coordinate_count;
       begin += kCorrelationChunk) {
    const std::size_t count =
        std::min(kCorrelationChunk, coordinate_count - begin);
    auto correlation = co_await impl_->vole.Generate(count, prng, socket);
    for (std::size_t local = 0; local < count; ++local) {
      const CoordinatePosition position =
          PositionForSequence(begin + local, item_count, groups);
      const std::uint8_t choice = correlation.value[local].value;
      SetPackedTritCoefficient(rho.value[position.packed], position.lane,
                               choice);
      rho.tag[position.packed] =
          rho.tag[position.packed].MulByX() + correlation.tag[local];
      SetPackedTrit(choices, position.flat, choice);
      SetPackedBit(
          selected_pads, position.flat,
          RotPadBit(correlation.tag[local], impl_->session_id,
                    impl_->coordinate_offset + position.flat, choice));
    }
  }
  SubtractInPlace(authenticated_u1, rho);
  rho = {};
  co_await OpenPackedF3Prover(authenticated_u1, prng, socket);

  std::vector<oc::block> tables(2 * rows * cols);
  co_await socket.recv(tables);
  for (std::size_t row = 0; row < rows; ++row) {
    for (std::size_t item = 0; item < item_count; ++item) {
      const std::size_t coordinate = row * item_count + item;
      const std::uint8_t choice = GetPackedTrit(choices, coordinate);
      bool output = GetPackedBit(selected_pads, coordinate);
      const std::size_t column = item / 128;
      const std::size_t bit = item % 128;
      if (choice == 1) {
        output ^= GetBit(tables[row * cols + column], bit);
      } else if (choice == 2) {
        output ^= GetBit(tables[rows * cols + row * cols + column], bit);
      }
      SetBit(out1(row, column), bit, output);
    }
  }
  impl_->coordinate_offset += coordinate_count;
}

struct CheckedMod3OtSenderSession::Impl {
  Impl(const F82t& delta, const oc::block& id)
      : session_id(id), vole(delta) {}

  oc::block session_id;
  AuthenticatedTritSenderSession vole;
  std::size_t coordinate_offset = 0;
};

CheckedMod3OtSenderSession::CheckedMod3OtSenderSession(
    const F82t& delta, const oc::block& session_id)
    : impl_(std::make_unique<Impl>(delta, session_id)) {}
CheckedMod3OtSenderSession::~CheckedMod3OtSenderSession() = default;
CheckedMod3OtSenderSession::CheckedMod3OtSenderSession(
    CheckedMod3OtSenderSession&&) noexcept = default;
CheckedMod3OtSenderSession& CheckedMod3OtSenderSession::operator=(
    CheckedMod3OtSenderSession&&) noexcept = default;

macoro::task<> CheckedMod3OtSenderSession::Convert(
    PackedFComVerifier authenticated_u1,
    oc::MatrixView<const oc::block> u2_lsb,
    oc::MatrixView<const oc::block> u2_msb, std::size_t item_count,
    oc::MatrixView<oc::block> out2, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  const std::size_t rows = u2_lsb.rows();
  const std::size_t cols = MatrixColumns(item_count);
  const std::size_t groups = PackedF3Groups(item_count);
  if (u2_msb.rows() != rows || u2_lsb.cols() != cols ||
      u2_msb.cols() != cols || out2.rows() != rows || out2.cols() != cols ||
      authenticated_u1.key.size() != rows * groups ||
      authenticated_u1.delta != impl_->vole.delta()) {
    throw std::runtime_error("bad checked modulus sender shape/domain");
  }
  std::fill(out2.data(), out2.data() + rows * cols, oc::ZeroBlock);

  const std::size_t coordinate_count = rows * item_count;
  PackedFComVerifier rho;
  rho.delta = impl_->vole.delta();
  rho.key.assign(rows * groups, F82t::Zero());
  std::array<std::vector<std::uint8_t>, 3> pads{
      std::vector<std::uint8_t>(BitBytes(coordinate_count), 0),
      std::vector<std::uint8_t>(BitBytes(coordinate_count), 0),
      std::vector<std::uint8_t>(BitBytes(coordinate_count), 0)};
  const F82t delta = impl_->vole.delta();
  const F82t twice_delta = delta + delta;
  for (std::size_t begin = 0; begin < coordinate_count;
       begin += kCorrelationChunk) {
    const std::size_t count =
        std::min(kCorrelationChunk, coordinate_count - begin);
    auto correlation = co_await impl_->vole.Generate(count, prng, socket);
    for (std::size_t local = 0; local < count; ++local) {
      const CoordinatePosition position =
          PositionForSequence(begin + local, item_count, groups);
      rho.key[position.packed] =
          rho.key[position.packed].MulByX() + correlation.key[local];
      const std::array<F82t, 3> candidates{
          correlation.key[local], correlation.key[local] + delta,
          correlation.key[local] + twice_delta};
      for (std::uint8_t branch = 0; branch < 3; ++branch) {
        SetPackedBit(
            pads[branch], position.flat,
            RotPadBit(candidates[branch], impl_->session_id,
                      impl_->coordinate_offset + position.flat, branch));
      }
    }
  }
  SubtractInPlace(authenticated_u1, rho);
  rho = {};
  const auto opened_eta =
      co_await OpenPackedF3Verifier(authenticated_u1, prng, socket);

  std::vector<oc::block> tables(2 * rows * cols, oc::ZeroBlock);
  for (std::size_t row = 0; row < rows; ++row) {
    for (std::size_t item = 0; item < item_count; ++item) {
      const std::size_t coordinate = row * item_count + item;
      const std::uint8_t eta_value =
          PackedTritAt(opened_eta, groups, row, item);
      const std::uint8_t peer = GetTrit(u2_lsb, u2_msb, row, item);
      const std::array<bool, 3> pad{GetPackedBit(pads[0], coordinate),
                                    GetPackedBit(pads[1], coordinate),
                                    GetPackedBit(pads[2], coordinate)};
      const bool truth0 = MuOfSum(peer, eta_value);
      const bool truth1 =
          MuOfSum(peer, static_cast<std::uint8_t>((eta_value + 1) % 3));
      const bool truth2 =
          MuOfSum(peer, static_cast<std::uint8_t>((eta_value + 2) % 3));
      const bool sender_share = truth0 ^ pad[0];
      const bool table1 = truth1 ^ sender_share ^ pad[1];
      const bool table2 = truth2 ^ sender_share ^ pad[2];
      const std::size_t column = item / 128;
      const std::size_t bit = item % 128;
      SetBit(out2(row, column), bit, sender_share);
      SetBit(tables[row * cols + column], bit, table1);
      SetBit(tables[rows * cols + row * cols + column], bit, table2);
    }
  }
  co_await socket.send(std::move(tables));
  impl_->coordinate_offset += coordinate_count;
}

}  // namespace examples::onemalpsu::checked_aprr24
