#include "examples/onemalpsu/checked_aprr24/active_vole.h"

#include <array>
#include <cstring>
#include <stdexcept>

#include <libOTe/Vole/Silent/SilentVoleReceiver.h>
#include <libOTe/Vole/Silent/SilentVoleSender.h>

#include "examples/onemalpsu/checked_aprr24/f82t_context.h"
#include "examples/onemalpsu/silent_code.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

F82t SampleField(osuCrypto::PRNG& prng) {
  F82t value;
  F82tCoeffCtx{}.fromBlock(value, prng.get<osuCrypto::block>());
  return value;
}

F82t Compress(const std::vector<F82t>& values, const F82t& challenge) {
  const F82tMulConst multiply(challenge);
  F82t accumulator = F82t::Zero();
  for (auto it = values.rbegin(); it != values.rend(); ++it) {
    accumulator = multiply.Mul(accumulator) + *it;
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

}  // namespace

macoro::task<F82tVoleReceiverOutput> ReceiveCheckedF82tVole(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket) {
  F82tVoleReceiverOutput output;
  if (count == 0) {
    co_return output;
  }

  osuCrypto::SilentVoleReceiver<F82t, F82t, F82tCoeffCtx> receiver;
  receiver.configure(count, osuCrypto::SilentSecType::SemiHonest,
                     SilentCompressionCode(),
                     osuCrypto::SilentBaseType::BaseExtend,
                     osuCrypto::SdNoiseDistribution::Stationary, 128,
                     F82tCoeffCtx{});
  co_await receiver.silentReceive(output.value, output.tag, prng, socket);

  osuCrypto::block challenge_seed;
  co_await socket.recv(challenge_seed);
  F82t challenge;
  F82tCoeffCtx{}.fromBlock(challenge, challenge_seed);
  if (challenge.IsZero()) {
    challenge = F82t::One();
  }
  const auto compressed_value = Compress(output.value, challenge);
  const auto compressed_tag = Compress(output.tag, challenge);
  co_await socket.send(EncodePair(compressed_value, compressed_tag));
  co_return output;
}

macoro::task<F82tVoleSenderOutput> SendCheckedF82tVole(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket) {
  F82tVoleSenderOutput output;
  if (count == 0) {
    co_return output;
  }
  do {
    output.delta = SampleField(prng);
  } while (output.delta.IsZero());

  osuCrypto::SilentVoleSender<F82t, F82t, F82tCoeffCtx> sender;
  sender.configure(count, osuCrypto::SilentSecType::SemiHonest,
                   SilentCompressionCode(),
                   osuCrypto::SilentBaseType::BaseExtend,
                   osuCrypto::SdNoiseDistribution::Stationary, 128,
                   F82tCoeffCtx{});
  co_await sender.silentSend(output.delta, output.key, prng, socket);

  const auto challenge_seed = prng.get<osuCrypto::block>();
  co_await socket.send(challenge_seed);
  F82t challenge;
  F82tCoeffCtx{}.fromBlock(challenge, challenge_seed);
  if (challenge.IsZero()) {
    challenge = F82t::One();
  }
  std::vector<std::uint8_t> opening;
  co_await socket.recv(opening);
  const auto [compressed_value, compressed_tag] = DecodePair(opening);
  const F82t expected =
      Compress(output.key, challenge) + compressed_value * output.delta;
  if (expected != compressed_tag) {
    throw std::runtime_error("checked F82t VOLE correlation failed");
  }
  co_return output;
}

}  // namespace examples::onemalpsu::checked_aprr24
