#include "examples/onemalpsu/checked_aprr24/active_vole.h"

#include <array>
#include <cstring>
#include <stdexcept>
#include <utility>

#include <libOTe/Vole/Silent/SilentVoleReceiver.h>
#include <libOTe/Vole/Silent/SilentVoleSender.h>

#include "examples/onemalpsu/checked_aprr24/f82t_context.h"
#include "examples/onemalpsu/silent_code.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

using SilentF82tReceiver =
    osuCrypto::SilentVoleReceiver<F82t, F82t, F82tCoeffCtx>;
using SilentF82tSender =
    osuCrypto::SilentVoleSender<F82t, F82t, F82tCoeffCtx>;

F82t SampleField(osuCrypto::PRNG& prng) {
  F82t value;
  F82tCoeffCtx{}.fromBlock(value, prng.get<osuCrypto::block>());
  return value;
}

F82t CompressPrefix(const std::vector<F82t>& values, std::size_t count,
                    const F82t& challenge) {
  if (values.size() < count) {
    throw std::runtime_error("checked F82t VOLE compression overflow");
  }
  const F82tMulConst multiply(challenge);
  F82t accumulator = F82t::Zero();
  for (std::size_t i = count; i != 0; --i) {
    accumulator = multiply.Mul(accumulator) + values[i - 1];
  }
  return accumulator;
}

std::vector<std::uint8_t> EncodePair(const F82t& first,
                                     const F82t& second) {
  const auto first_bytes = first.Encode();
  const auto second_bytes = second.Encode();
  std::vector<std::uint8_t> payload(2 * F82t::kWireBytes);
  std::memcpy(payload.data(), first_bytes.data(), first_bytes.size());
  std::memcpy(payload.data() + first_bytes.size(), second_bytes.data(),
              second_bytes.size());
  return payload;
}

std::pair<F82t, F82t> DecodePair(const std::vector<std::uint8_t>& payload) {
  if (payload.size() != 2 * F82t::kWireBytes) {
    throw std::runtime_error("bad checked F82t VOLE opening size");
  }
  std::array<std::uint8_t, F82t::kWireBytes> first_bytes{};
  std::array<std::uint8_t, F82t::kWireBytes> second_bytes{};
  std::memcpy(first_bytes.data(), payload.data(), first_bytes.size());
  std::memcpy(second_bytes.data(), payload.data() + first_bytes.size(),
              second_bytes.size());
  auto first = F82t::Decode(first_bytes);
  auto second = F82t::Decode(second_bytes);
  if (!first || !second) {
    throw std::runtime_error("non-canonical checked F82t VOLE opening");
  }
  return {*first, *second};
}

macoro::task<F82tVoleReceiverOutput> ReceiveCheckedF82tVoleWithState(
    SilentF82tReceiver& receiver, std::size_t& configured_capacity,
    std::size_t count,
    osuCrypto::PRNG& prng, coproto::Socket& socket) {
  F82tVoleReceiverOutput output;
  if (count == 0) {
    co_return output;
  }

  // The last VOLE is sacrificed.  It one-time-pads the random linear
  // combination opened by the receiver, so the check does not disclose a
  // linear equation in the correlations later corrected to committed data.
  const std::size_t expanded_count = count + 1;
  if (configured_capacity < expanded_count) {
    receiver.configure(expanded_count, osuCrypto::SilentSecType::SemiHonest,
                       SilentCompressionCode(),
                       osuCrypto::SilentBaseType::BaseExtend,
                       osuCrypto::SdNoiseDistribution::Stationary, 128,
                       F82tCoeffCtx{});
    configured_capacity = expanded_count;
  }
  co_await receiver.silentReceiveInplace(expanded_count, prng, socket);
  output.value = std::move(receiver.mC);
  output.tag = std::move(receiver.mA);

  osuCrypto::block challenge_seed;
  co_await socket.recv(challenge_seed);
  F82t challenge;
  F82tCoeffCtx{}.fromBlock(challenge, challenge_seed);
  if (challenge.IsZero()) {
    challenge = F82t::One();
  }
  const auto compressed_value =
      CompressPrefix(output.value, count, challenge) + output.value[count];
  const auto compressed_tag =
      CompressPrefix(output.tag, count, challenge) + output.tag[count];
  auto opening = EncodePair(compressed_value, compressed_tag);
  co_await socket.send(std::move(opening));
  output.value.resize(count);
  output.tag.resize(count);
  co_return output;
}

macoro::task<F82tVoleSenderOutput> SendCheckedF82tVoleWithState(
    SilentF82tSender& sender, std::size_t& configured_capacity,
    const F82t& delta, std::size_t count,
    osuCrypto::PRNG& prng, coproto::Socket& socket) {
  F82tVoleSenderOutput output;
  output.delta = delta;
  if (count == 0) {
    co_return output;
  }

  const std::size_t expanded_count = count + 1;
  if (configured_capacity < expanded_count) {
    sender.configure(expanded_count, osuCrypto::SilentSecType::SemiHonest,
                     SilentCompressionCode(),
                     osuCrypto::SilentBaseType::BaseExtend,
                     osuCrypto::SdNoiseDistribution::Stationary, 128,
                     F82tCoeffCtx{});
    configured_capacity = expanded_count;
  }
  co_await sender.silentSendInplace(output.delta, expanded_count, prng,
                                    socket);
  output.key = std::move(sender.mB);

  const auto challenge_seed = prng.get<osuCrypto::block>();
  co_await socket.send(challenge_seed);
  F82t challenge;
  F82tCoeffCtx{}.fromBlock(challenge, challenge_seed);
  if (challenge.IsZero()) {
    challenge = F82t::One();
  }
  std::vector<std::uint8_t> opening(2 * F82t::kWireBytes);
  co_await socket.recv(opening);
  const auto [compressed_value, compressed_tag] = DecodePair(opening);
  const F82t compressed_key =
      CompressPrefix(output.key, count, challenge) + output.key[count];
  const F82t expected = compressed_key + compressed_value * output.delta;
  if (expected != compressed_tag) {
    throw std::runtime_error("checked F82t VOLE correlation failed");
  }
  output.key.resize(count);
  co_return output;
}

}  // namespace

macoro::task<F82tVoleReceiverOutput> ReceiveCheckedF82tVole(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket) {
  SilentF82tReceiver receiver;
  std::size_t configured_capacity = 0;
  co_return co_await ReceiveCheckedF82tVoleWithState(
      receiver, configured_capacity, count, prng, socket);
}

macoro::task<F82tVoleSenderOutput> SendCheckedF82tVole(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket) {
  F82t delta;
  do {
    delta = SampleField(prng);
  } while (delta.IsZero());
  SilentF82tSender sender;
  std::size_t configured_capacity = 0;
  co_return co_await SendCheckedF82tVoleWithState(
      sender, configured_capacity, delta, count, prng, socket);
}

struct F82tVoleReceiverSession::Impl {
  SilentF82tReceiver receiver;
  std::size_t configured_capacity = 0;
};

F82tVoleReceiverSession::F82tVoleReceiverSession()
    : impl_(std::make_unique<Impl>()) {}
F82tVoleReceiverSession::~F82tVoleReceiverSession() = default;
F82tVoleReceiverSession::F82tVoleReceiverSession(
    F82tVoleReceiverSession&&) noexcept = default;
F82tVoleReceiverSession& F82tVoleReceiverSession::operator=(
    F82tVoleReceiverSession&&) noexcept = default;

macoro::task<F82tVoleReceiverOutput> F82tVoleReceiverSession::Generate(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket) {
  co_return co_await ReceiveCheckedF82tVoleWithState(
      impl_->receiver, impl_->configured_capacity, count, prng, socket);
}

struct F82tVoleSenderSession::Impl {
  explicit Impl(osuCrypto::PRNG& prng) {
    do {
      delta = SampleField(prng);
    } while (delta.IsZero());
  }

  explicit Impl(const F82t& session_delta) : delta(session_delta) {
    if (delta.IsZero()) {
      throw std::runtime_error("checked F82t VOLE delta must be nonzero");
    }
  }

  F82t delta;
  SilentF82tSender sender;
  std::size_t configured_capacity = 0;
};

F82tVoleSenderSession::F82tVoleSenderSession(osuCrypto::PRNG& prng)
    : impl_(std::make_unique<Impl>(prng)) {}
F82tVoleSenderSession::F82tVoleSenderSession(const F82t& delta)
    : impl_(std::make_unique<Impl>(delta)) {}
F82tVoleSenderSession::~F82tVoleSenderSession() = default;
F82tVoleSenderSession::F82tVoleSenderSession(
    F82tVoleSenderSession&&) noexcept = default;
F82tVoleSenderSession& F82tVoleSenderSession::operator=(
    F82tVoleSenderSession&&) noexcept = default;

const F82t& F82tVoleSenderSession::delta() const { return impl_->delta; }

macoro::task<F82tVoleSenderOutput> F82tVoleSenderSession::Generate(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket) {
  co_return co_await SendCheckedF82tVoleWithState(
      impl_->sender, impl_->configured_capacity, impl_->delta, count, prng,
      socket);
}

}  // namespace examples::onemalpsu::checked_aprr24
