#include "examples/onemalpsu/checked_aprr24/packed_f64_fcom.h"

#include <array>
#include <cstring>
#include <utility>

#include <libOTe/Vole/Silent/SilentVoleReceiver.h>
#include <libOTe/Vole/Silent/SilentVoleSender.h>

#include "examples/onemalpsu/checked_aprr24/f64t_context.h"
#include "examples/onemalpsu/silent_code.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

using Receiver = osuCrypto::SilentVoleReceiver<F64t, F64t, F64tCoeffCtx>;
using Sender = osuCrypto::SilentVoleSender<F64t, F64t, F64tCoeffCtx>;

F64t SampleField(osuCrypto::PRNG& prng) {
  F64t value;
  F64tCoeffCtx{}.fromBlock(value, prng.get<osuCrypto::block>());
  return value;
}

F64t Challenge(const osuCrypto::block& seed) {
  F64t value;
  F64tCoeffCtx{}.fromBlock(value, seed);
  return value.IsZero() ? F64t::One() : value;
}

std::vector<std::uint8_t> Encode(std::span<const F64t> values) {
  std::vector<std::uint8_t> output(values.size() * F64t::kWireBytes);
  for (std::size_t i = 0; i < values.size(); ++i) {
    const auto encoded = values[i].Encode();
    std::memcpy(output.data() + i * F64t::kWireBytes, encoded.data(),
                encoded.size());
  }
  return output;
}

std::vector<F64t> Decode(const std::vector<std::uint8_t>& payload,
                         std::size_t count) {
  std::vector<F64t> output(count);
  for (std::size_t i = 0; i < count; ++i) {
    std::array<std::uint8_t, F64t::kWireBytes> encoded{};
    std::memcpy(encoded.data(), payload.data() + i * F64t::kWireBytes,
                encoded.size());
    output[i] = *F64t::Decode(encoded);
  }
  return output;
}

F64t CompressPrefix(std::span<const F64t> values, std::size_t count,
                    const F64t& challenge) {
  return CompressF64(values.first(count), challenge);
}

}  // namespace

struct PackedF64ProverSession::Impl {
  Impl(osuCrypto::PRNG& p, coproto::Socket& s) : prng(p), socket(s) {}
  osuCrypto::PRNG& prng;
  coproto::Socket& socket;
  Receiver vole;
  std::size_t capacity = 0;
};

PackedF64ProverSession::PackedF64ProverSession(osuCrypto::PRNG& prng,
                                               coproto::Socket& socket)
    : impl_(std::make_unique<Impl>(prng, socket)) {}
PackedF64ProverSession::~PackedF64ProverSession() = default;
PackedF64ProverSession::PackedF64ProverSession(
    PackedF64ProverSession&&) noexcept = default;
PackedF64ProverSession& PackedF64ProverSession::operator=(
    PackedF64ProverSession&&) noexcept = default;

macoro::task<PackedF64Prover> PackedF64ProverSession::Commit(
    std::vector<F64t> values) {
  const std::size_t count = values.size();
  const std::size_t expanded = count + 1;
  if (impl_->capacity < expanded) {
    impl_->vole.configure(expanded, osuCrypto::SilentSecType::SemiHonest,
                          SilentCompressionCode(),
                          osuCrypto::SilentBaseType::BaseExtend,
                          osuCrypto::SdNoiseDistribution::Stationary, 128,
                          F64tCoeffCtx{});
    impl_->capacity = expanded;
  }
  co_await impl_->vole.silentReceiveInplace(expanded, impl_->prng,
                                            impl_->socket);
  auto random = std::move(impl_->vole.mC);
  auto tag = std::move(impl_->vole.mA);

  osuCrypto::block seed;
  co_await impl_->socket.recv(seed);
  const F64t challenge = Challenge(seed);
  const F64t opened_value =
      CompressPrefix(random, count, challenge) + random[count];
  const F64t opened_tag =
      CompressPrefix(tag, count, challenge) + tag[count];
  std::array<F64t, 2> sacrifice{opened_value, opened_tag};
  co_await impl_->socket.send(Encode(sacrifice));
  random.resize(count);
  tag.resize(count);

  std::vector<F64t> correction(count);
  for (std::size_t i = 0; i < count; ++i) {
    correction[i] = values[i] - random[i];
  }
  co_await impl_->socket.send(Encode(correction));
  co_return PackedF64Prover{std::move(values), std::move(tag)};
}

struct PackedF64VerifierSession::Impl {
  Impl(osuCrypto::PRNG& p, coproto::Socket& s)
      : prng(p), socket(s), delta(SampleField(p)) {
    if (delta.IsZero()) {
      delta = F64t::One();
    }
  }
  osuCrypto::PRNG& prng;
  coproto::Socket& socket;
  F64t delta;
  Sender vole;
  std::size_t capacity = 0;
};

PackedF64VerifierSession::PackedF64VerifierSession(osuCrypto::PRNG& prng,
                                                   coproto::Socket& socket)
    : impl_(std::make_unique<Impl>(prng, socket)) {}
PackedF64VerifierSession::~PackedF64VerifierSession() = default;
PackedF64VerifierSession::PackedF64VerifierSession(
    PackedF64VerifierSession&&) noexcept = default;
PackedF64VerifierSession& PackedF64VerifierSession::operator=(
    PackedF64VerifierSession&&) noexcept = default;
const F64t& PackedF64VerifierSession::delta() const { return impl_->delta; }

macoro::task<PackedF64Verifier> PackedF64VerifierSession::Commit(
    std::size_t count) {
  const std::size_t expanded = count + 1;
  if (impl_->capacity < expanded) {
    impl_->vole.configure(expanded, osuCrypto::SilentSecType::SemiHonest,
                          SilentCompressionCode(),
                          osuCrypto::SilentBaseType::BaseExtend,
                          osuCrypto::SdNoiseDistribution::Stationary, 128,
                          F64tCoeffCtx{});
    impl_->capacity = expanded;
  }
  co_await impl_->vole.silentSendInplace(impl_->delta, expanded, impl_->prng,
                                         impl_->socket);
  auto key = std::move(impl_->vole.mB);

  const auto seed = impl_->prng.get<osuCrypto::block>();
  co_await impl_->socket.send(seed);
  std::vector<std::uint8_t> sacrifice_payload(2 * F64t::kWireBytes);
  co_await impl_->socket.recv(sacrifice_payload);
  const auto sacrifice = Decode(sacrifice_payload, 2);
  const F64t challenge = Challenge(seed);
  const F64t expected = CompressPrefix(key, count, challenge) + key[count] +
                        sacrifice[0] * impl_->delta;
  if (sacrifice[1] != expected) {
    throw std::runtime_error("packed F64 VOLE sacrifice failed");
  }
  key.resize(count);

  std::vector<std::uint8_t> correction_payload(count * F64t::kWireBytes);
  co_await impl_->socket.recv(correction_payload);
  const auto correction = Decode(correction_payload, count);
  const F64tMulConst multiply_delta(impl_->delta);
  std::size_t i = 0;
  for (; i + 8 <= count; i += 8) {
    std::array<F64t, 8> product{};
    multiply_delta.MulBatch8(correction.data() + i, product.data());
    for (std::size_t lane = 0; lane < 8; ++lane) {
      key[i + lane] -= product[lane];
    }
  }
  for (; i < count; ++i) {
    key[i] -= multiply_delta.Mul(correction[i]);
  }
  co_return PackedF64Verifier{impl_->delta, std::move(key)};
}

void SubtractInPlace(PackedF64Prover& lhs,
                     const PackedF64Prover& rhs) {
  for (std::size_t i = 0; i < lhs.value.size(); ++i) {
    lhs.value[i] -= rhs.value[i];
    lhs.tag[i] -= rhs.tag[i];
  }
}

void SubtractInPlace(PackedF64Verifier& lhs,
                     const PackedF64Verifier& rhs) {
  for (std::size_t i = 0; i < lhs.key.size(); ++i) {
    lhs.key[i] -= rhs.key[i];
  }
}

macoro::task<> OpenPackedF64Prover(const PackedF64Prover& input,
                                   coproto::Socket& socket) {
  co_await socket.send(Encode(input.value));
  osuCrypto::block seed;
  co_await socket.recv(seed);
  const F64t compressed = CompressF64(input.tag, Challenge(seed));
  std::array<F64t, 1> tag{compressed};
  co_await socket.send(Encode(tag));
}

macoro::task<std::vector<F64t>> OpenPackedF64Verifier(
    const PackedF64Verifier& input, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  std::vector<std::uint8_t> value_payload(input.key.size() *
                                          F64t::kWireBytes);
  co_await socket.recv(value_payload);
  auto values = Decode(value_payload, input.key.size());
  const auto seed = prng.get<osuCrypto::block>();
  co_await socket.send(seed);
  std::vector<std::uint8_t> tag_payload(F64t::kWireBytes);
  co_await socket.recv(tag_payload);
  const F64t tag = Decode(tag_payload, 1)[0];
  const F64t challenge = Challenge(seed);
  const F64t expected = CompressF64(input.key, challenge) +
                        CompressF64(values, challenge) * input.delta;
  if (tag != expected) {
    throw std::runtime_error("packed F64 opening failed");
  }
  co_return values;
}

}  // namespace examples::onemalpsu::checked_aprr24
