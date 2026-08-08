#include "examples/onemalpsu/checked_aprr24/f3_fcom.h"

#include <array>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>

#include <libOTe/Vole/Silent/SilentVoleReceiver.h>
#include <libOTe/Vole/Silent/SilentVoleSender.h>

#include "examples/onemalpsu/checked_aprr24/f64t_context.h"
#include "examples/onemalpsu/silent_code.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

using SilentF3Receiver =
    osuCrypto::SilentVoleReceiver<F64t, F3, F64tCoeffCtx>;
using SilentF3Sender = osuCrypto::SilentVoleSender<F64t, F3, F64tCoeffCtx>;

constexpr std::size_t kTritsPerByte = 5;

F64t SampleField(osuCrypto::PRNG& prng) {
  F64t value;
  F64tCoeffCtx{}.fromBlock(value, prng.get<osuCrypto::block>());
  return value;
}

F64t ChallengeFromBlock(const osuCrypto::block& seed) {
  F64t challenge;
  F64tCoeffCtx{}.fromBlock(challenge, seed);
  return challenge.IsZero() ? F64t::One() : challenge;
}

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

F64t CompressF3Prefix(const std::vector<F3>& values, std::size_t count,
                      const F64t& challenge) {
  if (values.size() < count) {
    throw std::runtime_error("checked F3 VOLE compression overflow");
  }
  const F64tMulConst multiply(ChallengePower8(challenge));
  std::array<F64t, 8> residues{};
  std::array<F64t, 8> products{};
  const std::size_t blocks = (count + 7) / 8;
  for (std::size_t block = blocks; block != 0; --block) {
    multiply.MulBatch8(residues.data(), products.data());
    for (std::size_t lane = 0; lane < 8; ++lane) {
      residues[lane] = products[lane];
      const std::size_t index = (block - 1) * 8 + lane;
      if (index < count) {
        residues[lane] += F64t::FromTrit(values[index].value);
      }
    }
  }
  return CombineResidues(residues, challenge);
}

F64t CompressF64Prefix(const std::vector<F64t>& values,
                       std::size_t count, const F64t& challenge) {
  if (values.size() < count) {
    throw std::runtime_error("checked F3 VOLE MAC compression overflow");
  }
  const F64tMulConst multiply(ChallengePower8(challenge));
  std::array<F64t, 8> residues{};
  std::array<F64t, 8> products{};
  const std::size_t blocks = (count + 7) / 8;
  for (std::size_t block = blocks; block != 0; --block) {
    multiply.MulBatch8(residues.data(), products.data());
    for (std::size_t lane = 0; lane < 8; ++lane) {
      residues[lane] = products[lane];
      const std::size_t index = (block - 1) * 8 + lane;
      if (index < count) {
        residues[lane] += values[index];
      }
    }
  }
  return CombineResidues(residues, challenge);
}

std::vector<std::uint8_t> EncodePair(const F64t& first,
                                     const F64t& second) {
  const auto first_bytes = first.Encode();
  const auto second_bytes = second.Encode();
  std::vector<std::uint8_t> payload(2 * F64t::kWireBytes);
  std::memcpy(payload.data(), first_bytes.data(), first_bytes.size());
  std::memcpy(payload.data() + first_bytes.size(), second_bytes.data(),
              second_bytes.size());
  return payload;
}

std::pair<F64t, F64t> DecodePair(const std::vector<std::uint8_t>& payload) {
  if (payload.size() != 2 * F64t::kWireBytes) {
    throw std::runtime_error("bad checked F3 VOLE opening size");
  }
  std::array<std::uint8_t, F64t::kWireBytes> first_bytes{};
  std::array<std::uint8_t, F64t::kWireBytes> second_bytes{};
  std::memcpy(first_bytes.data(), payload.data(), first_bytes.size());
  std::memcpy(second_bytes.data(), payload.data() + first_bytes.size(),
              second_bytes.size());
  auto first = F64t::Decode(first_bytes);
  auto second = F64t::Decode(second_bytes);
  if (!first || !second) {
    throw std::runtime_error("non-canonical checked F3 VOLE opening");
  }
  return {*first, *second};
}

std::vector<std::uint8_t> PackTrits(const std::vector<F3>& values) {
  std::vector<std::uint8_t> packed(
      (values.size() + kTritsPerByte - 1) / kTritsPerByte, 0);
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (!values[i].IsCanonical()) {
      throw std::runtime_error("attempted to pack non-canonical F3 value");
    }
    static constexpr std::array<std::uint8_t, kTritsPerByte> kPowers{
        1, 3, 9, 27, 81};
    packed[i / kTritsPerByte] +=
        static_cast<std::uint8_t>(values[i].value *
                                  kPowers[i % kTritsPerByte]);
  }
  return packed;
}

F3 UnpackTrit(const std::vector<std::uint8_t>& packed,
              std::size_t count, std::size_t index) {
  if (index >= count || packed.size() !=
                            (count + kTritsPerByte - 1) / kTritsPerByte) {
    throw std::runtime_error("bad packed F3 correction length");
  }
  const std::size_t byte_index = index / kTritsPerByte;
  std::size_t lanes = kTritsPerByte;
  if (byte_index + 1 == packed.size() && count % kTritsPerByte != 0) {
    lanes = count % kTritsPerByte;
  }
  std::uint16_t limit = 1;
  for (std::size_t i = 0; i < lanes; ++i) {
    limit *= 3;
  }
  if (packed[byte_index] >= limit) {
    throw std::runtime_error("non-canonical packed F3 correction");
  }
  std::uint8_t value = packed[byte_index];
  for (std::size_t i = 0; i < index % kTritsPerByte; ++i) {
    value /= 3;
  }
  return F3{static_cast<std::uint8_t>(value % 3)};
}

macoro::task<std::pair<std::vector<F3>, std::vector<F64t>>>
ReceiveCheckedF3VoleWithState(SilentF3Receiver& receiver,
                              std::size_t& configured_capacity,
                              std::size_t count, osuCrypto::PRNG& prng,
                              coproto::Socket& socket) {
  if (count == 0) {
    co_return std::pair<std::vector<F3>, std::vector<F64t>>{};
  }
  if (count == std::numeric_limits<std::size_t>::max()) {
    throw std::overflow_error("checked F3 VOLE request is too large");
  }
  const std::size_t expanded_count = count + 1;
  if (configured_capacity < expanded_count) {
    receiver.configure(expanded_count, osuCrypto::SilentSecType::SemiHonest,
                       SilentCompressionCode(),
                       osuCrypto::SilentBaseType::BaseExtend,
                       osuCrypto::SdNoiseDistribution::Stationary, 128,
                       F64tCoeffCtx{});
    configured_capacity = expanded_count;
  }
  co_await receiver.silentReceiveInplace(expanded_count, prng, socket);
  auto values = std::move(receiver.mC);
  auto tags = std::move(receiver.mA);

  osuCrypto::block challenge_seed;
  co_await socket.recv(challenge_seed);
  const F64t challenge = ChallengeFromBlock(challenge_seed);
  const F64t compressed_value =
      CompressF3Prefix(values, count, challenge) +
      F64t::FromTrit(values[count].value);
  const F64t compressed_tag =
      CompressF64Prefix(tags, count, challenge) + tags[count];
  co_await socket.send(EncodePair(compressed_value, compressed_tag));
  values.resize(count);
  tags.resize(count);
  co_return std::make_pair(std::move(values), std::move(tags));
}

macoro::task<std::vector<F64t>> SendCheckedF3VoleWithState(
    SilentF3Sender& sender, std::size_t& configured_capacity,
    const F64t& delta, std::size_t count, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  if (count == 0) {
    co_return std::vector<F64t>{};
  }
  if (count == std::numeric_limits<std::size_t>::max()) {
    throw std::overflow_error("checked F3 VOLE request is too large");
  }
  const std::size_t expanded_count = count + 1;
  if (configured_capacity < expanded_count) {
    sender.configure(expanded_count, osuCrypto::SilentSecType::SemiHonest,
                     SilentCompressionCode(),
                     osuCrypto::SilentBaseType::BaseExtend,
                     osuCrypto::SdNoiseDistribution::Stationary, 128,
                     F64tCoeffCtx{});
    configured_capacity = expanded_count;
  }
  co_await sender.silentSendInplace(delta, expanded_count, prng, socket);
  auto keys = std::move(sender.mB);

  const auto challenge_seed = prng.get<osuCrypto::block>();
  co_await socket.send(challenge_seed);
  std::vector<std::uint8_t> opening(2 * F64t::kWireBytes);
  co_await socket.recv(opening);
  const auto [compressed_value, compressed_tag] = DecodePair(opening);
  const F64t challenge = ChallengeFromBlock(challenge_seed);
  const F64t compressed_key =
      CompressF64Prefix(keys, count, challenge) + keys[count];
  if (compressed_tag != compressed_key + compressed_value * delta) {
    throw std::runtime_error("checked F3 VOLE correlation failed");
  }
  keys.resize(count);
  co_return keys;
}

}  // namespace

struct F3FComProverSession::Impl {
  Impl(osuCrypto::PRNG& session_prng, coproto::Socket& session_socket)
      : prng(session_prng), socket(session_socket) {}

  osuCrypto::PRNG& prng;
  coproto::Socket& socket;
  SilentF3Receiver vole;
  std::size_t configured_capacity = 0;
};

F3FComProverSession::F3FComProverSession(osuCrypto::PRNG& prng,
                                         coproto::Socket& socket)
    : impl_(std::make_unique<Impl>(prng, socket)) {}
F3FComProverSession::~F3FComProverSession() = default;
F3FComProverSession::F3FComProverSession(F3FComProverSession&&) noexcept =
    default;
F3FComProverSession& F3FComProverSession::operator=(
    F3FComProverSession&&) noexcept = default;

macoro::task<F3FComProver> F3FComProverSession::Commit(
    std::vector<F3> values) {
  auto [random_values, tags] = co_await ReceiveCheckedF3VoleWithState(
      impl_->vole, impl_->configured_capacity, values.size(), impl_->prng,
      impl_->socket);
  std::vector<F3> corrections(values.size());
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (!values[i].IsCanonical()) {
      throw std::runtime_error("F3 FCom input is not canonical");
    }
    corrections[i] = values[i] - random_values[i];
  }
  co_await impl_->socket.send(PackTrits(corrections));
  co_return F3FComProver{std::move(values), std::move(tags)};
}

struct F3FComVerifierSession::Impl {
  Impl(osuCrypto::PRNG& session_prng, coproto::Socket& session_socket)
      : prng(session_prng), socket(session_socket) {
    do {
      delta = SampleField(prng);
    } while (delta.IsZero());
  }

  Impl(osuCrypto::PRNG& session_prng, coproto::Socket& session_socket,
       const F64t& session_delta)
      : prng(session_prng), socket(session_socket), delta(session_delta) {
    if (delta.IsZero()) {
      throw std::runtime_error("F3 FCom delta must be nonzero");
    }
  }

  osuCrypto::PRNG& prng;
  coproto::Socket& socket;
  F64t delta;
  SilentF3Sender vole;
  std::size_t configured_capacity = 0;
};

F3FComVerifierSession::F3FComVerifierSession(osuCrypto::PRNG& prng,
                                             coproto::Socket& socket)
    : impl_(std::make_unique<Impl>(prng, socket)) {}
F3FComVerifierSession::F3FComVerifierSession(osuCrypto::PRNG& prng,
                                             coproto::Socket& socket,
                                             const F64t& delta)
    : impl_(std::make_unique<Impl>(prng, socket, delta)) {}
F3FComVerifierSession::~F3FComVerifierSession() = default;
F3FComVerifierSession::F3FComVerifierSession(
    F3FComVerifierSession&&) noexcept = default;
F3FComVerifierSession& F3FComVerifierSession::operator=(
    F3FComVerifierSession&&) noexcept = default;

const F64t& F3FComVerifierSession::delta() const { return impl_->delta; }

macoro::task<F3FComVerifier> F3FComVerifierSession::Commit(
    std::size_t count) {
  auto keys = co_await SendCheckedF3VoleWithState(
      impl_->vole, impl_->configured_capacity, impl_->delta, count,
      impl_->prng, impl_->socket);
  std::vector<std::uint8_t> packed(
      (count + kTritsPerByte - 1) / kTritsPerByte);
  co_await impl_->socket.recv(packed);
  for (std::size_t i = 0; i < count; ++i) {
    const F3 correction = UnpackTrit(packed, count, i);
    if (correction.value == 1) {
      keys[i] -= impl_->delta;
    } else if (correction.value == 2) {
      keys[i] += impl_->delta;
    }
  }
  co_return F3FComVerifier{impl_->delta, std::move(keys)};
}

}  // namespace examples::onemalpsu::checked_aprr24
