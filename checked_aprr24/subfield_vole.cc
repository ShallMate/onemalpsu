#include "examples/onemalpsu/checked_aprr24/subfield_vole.h"

#include <array>
#include <cstring>
#include <stdexcept>
#include <utility>
#include <vector>

#include <cryptoTools/Crypto/AES.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtSender.h>

#include "examples/onemalpsu/checked_aprr24/f82t_context.h"
#include "examples/onemalpsu/silent_code.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

constexpr std::uint64_t kTritDomain = 0x43484b5452495430ULL;
constexpr std::uint64_t kTagDomain = 0x43484b5452495441ULL;

F82t SampleField(osuCrypto::PRNG& prng) {
  F82t value;
  F82tCoeffCtx{}.fromBlock(value, prng.get<osuCrypto::block>());
  return value;
}

osuCrypto::block Tweak(const osuCrypto::block& session_id,
                       std::size_t coordinate, std::uint8_t branch,
                       std::uint64_t domain) {
  return session_id ^
         osuCrypto::block(static_cast<std::uint64_t>(coordinate),
                          domain ^ static_cast<std::uint64_t>(branch));
}

F3 DeriveTrit(const osuCrypto::block& seed,
              const osuCrypto::block& session_id, std::size_t coordinate,
              std::uint8_t branch) {
  const osuCrypto::block hashed = osuCrypto::mAesFixedKey.TmmoHashBlock(
      seed, Tweak(session_id, coordinate, branch, kTritDomain));
  F3 output;
  F82tCoeffCtx{}.fromBlock(output, hashed);
  return output;
}

F82t DeriveTagSeed(const osuCrypto::block& seed,
                   const osuCrypto::block& session_id,
                   std::size_t coordinate, std::uint8_t branch) {
  const osuCrypto::block hashed = osuCrypto::mAesFixedKey.TmmoHashBlock(
      seed, Tweak(session_id, coordinate, branch, kTagDomain));
  F82t output;
  F82tCoeffCtx{}.fromBlock(output, hashed);
  return output;
}

std::vector<std::uint8_t> EncodeCorrections(
    const std::vector<F82t>& corrections) {
  std::vector<std::uint8_t> payload(corrections.size() * F82t::kWireBytes);
  for (std::size_t i = 0; i < corrections.size(); ++i) {
    const auto encoded = corrections[i].Encode();
    std::memcpy(payload.data() + i * F82t::kWireBytes, encoded.data(),
                encoded.size());
  }
  return payload;
}

F82t DecodeCorrection(const std::vector<std::uint8_t>& payload,
                       std::size_t index) {
  std::array<std::uint8_t, F82t::kWireBytes> encoded{};
  std::memcpy(encoded.data(), payload.data() + index * F82t::kWireBytes,
              encoded.size());
  auto decoded = F82t::Decode(encoded);
  if (!decoded) {
    throw std::runtime_error(
        "non-canonical authenticated-trit OT correction");
  }
  return *decoded;
}

macoro::task<AuthenticatedTritReceiverOutput> ReceiveWithState(
    osuCrypto::SilentOtExtReceiver& receiver,
    std::size_t& configured_capacity, bool& initialized,
    osuCrypto::block& session_id, std::size_t& coordinate_offset,
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket) {
  AuthenticatedTritReceiverOutput output;
  if (!initialized) {
    co_await socket.recv(session_id);
    initialized = true;
  }
  if (count == 0) {
    co_return output;
  }

  if (configured_capacity != count) {
    receiver.configure(count, 2, 1, osuCrypto::SilentSecType::Malicious,
                       osuCrypto::SdNoiseDistribution::Stationary,
                       SilentCompressionCode());
    configured_capacity = count;
  }
  co_await receiver.silentReceiveInplace(
      count, prng, socket, osuCrypto::ChoiceBitPacking::False);
  if (receiver.mA.size() != count || receiver.mC.size() != count) {
    throw std::runtime_error("bad authenticated-trit Silent OT output");
  }

  std::vector<std::uint8_t> corrections(count * F82t::kWireBytes);
  co_await socket.recv(corrections);
  output.value.resize(count);
  output.tag.resize(count);
  for (std::size_t i = 0; i < count; ++i) {
    const bool branch = receiver.mC[i] != 0;
    output.value[i] =
        DeriveTrit(receiver.mA[i], session_id, coordinate_offset + i,
                   static_cast<std::uint8_t>(branch));
    output.tag[i] =
        DeriveTagSeed(receiver.mA[i], session_id, coordinate_offset + i,
                      static_cast<std::uint8_t>(branch));
    if (branch) {
      output.tag[i] += DecodeCorrection(corrections, i);
    }
  }
  receiver.mC.clear();
  coordinate_offset += count;
  co_return output;
}

macoro::task<AuthenticatedTritSenderOutput> SendWithState(
    osuCrypto::SilentOtExtSender& sender, std::size_t& configured_capacity,
    bool& initialized, const osuCrypto::block& session_id,
    const osuCrypto::block& cot_delta, const F82t& delta,
    std::size_t& coordinate_offset, std::size_t count,
    osuCrypto::PRNG& prng, coproto::Socket& socket) {
  AuthenticatedTritSenderOutput output;
  output.delta = delta;
  if (!initialized) {
    co_await socket.send(session_id);
    initialized = true;
  }
  if (count == 0) {
    co_return output;
  }

  if (configured_capacity != count) {
    sender.configure(count, 2, 1, osuCrypto::SilentSecType::Malicious,
                     osuCrypto::SdNoiseDistribution::Stationary,
                     SilentCompressionCode());
    configured_capacity = count;
  }
  co_await sender.silentSendInplace(cot_delta, count, prng, socket);
  if (sender.mB.size() != count) {
    throw std::runtime_error("bad authenticated-trit Silent OT output");
  }

  output.key.resize(count);
  std::vector<F82t> corrections(count);
  const F82tMulConst multiply_delta(delta);
  for (std::size_t i = 0; i < count; ++i) {
    const std::size_t coordinate = coordinate_offset + i;
    const osuCrypto::block seed0 = sender.mB[i];
    const osuCrypto::block seed1 = seed0 ^ cot_delta;
    const F3 rho0 = DeriveTrit(seed0, session_id, coordinate, 0);
    const F3 rho1 = DeriveTrit(seed1, session_id, coordinate, 1);
    const F82t tag0 = DeriveTagSeed(seed0, session_id, coordinate, 0);
    const F82t tag1 = DeriveTagSeed(seed1, session_id, coordinate, 1);
    output.key[i] =
        tag0 - multiply_delta.Mul(F82t::FromTrit(rho0.value));
    corrections[i] =
        output.key[i] + multiply_delta.Mul(F82t::FromTrit(rho1.value)) -
        tag1;
  }
  auto correction_payload = EncodeCorrections(corrections);
  co_await socket.send(std::move(correction_payload));
  coordinate_offset += count;
  co_return output;
}

}  // namespace

struct AuthenticatedTritReceiverSession::Impl {
  osuCrypto::SilentOtExtReceiver receiver;
  std::size_t configured_capacity = 0;
  bool initialized = false;
  osuCrypto::block session_id = osuCrypto::ZeroBlock;
  std::size_t coordinate_offset = 0;
};

AuthenticatedTritReceiverSession::AuthenticatedTritReceiverSession()
    : impl_(std::make_unique<Impl>()) {}
AuthenticatedTritReceiverSession::~AuthenticatedTritReceiverSession() =
    default;
AuthenticatedTritReceiverSession::AuthenticatedTritReceiverSession(
    AuthenticatedTritReceiverSession&&) noexcept = default;
AuthenticatedTritReceiverSession& AuthenticatedTritReceiverSession::operator=(
    AuthenticatedTritReceiverSession&&) noexcept = default;

macoro::task<AuthenticatedTritReceiverOutput>
AuthenticatedTritReceiverSession::Generate(std::size_t count,
                                           osuCrypto::PRNG& prng,
                                           coproto::Socket& socket) {
  co_return co_await ReceiveWithState(
      impl_->receiver, impl_->configured_capacity, impl_->initialized,
      impl_->session_id, impl_->coordinate_offset, count, prng, socket);
}

struct AuthenticatedTritSenderSession::Impl {
  explicit Impl(osuCrypto::PRNG& prng) {
    do {
      delta = SampleField(prng);
    } while (delta.IsZero());
    do {
      cot_delta = prng.get<osuCrypto::block>();
    } while (cot_delta == osuCrypto::ZeroBlock);
    session_id = prng.get<osuCrypto::block>();
    randomized = true;
  }

  explicit Impl(const F82t& session_delta) : delta(session_delta) {
    if (delta.IsZero()) {
      throw std::runtime_error("authenticated-trit delta must be nonzero");
    }
  }

  F82t delta;
  osuCrypto::block cot_delta = osuCrypto::ZeroBlock;
  osuCrypto::block session_id = osuCrypto::ZeroBlock;
  osuCrypto::SilentOtExtSender sender;
  std::size_t configured_capacity = 0;
  bool initialized = false;
  bool randomized = false;
  std::size_t coordinate_offset = 0;
};

AuthenticatedTritSenderSession::AuthenticatedTritSenderSession(
    osuCrypto::PRNG& prng)
    : impl_(std::make_unique<Impl>(prng)) {}
AuthenticatedTritSenderSession::AuthenticatedTritSenderSession(
    const F82t& delta)
    : impl_(std::make_unique<Impl>(delta)) {}
AuthenticatedTritSenderSession::~AuthenticatedTritSenderSession() = default;
AuthenticatedTritSenderSession::AuthenticatedTritSenderSession(
    AuthenticatedTritSenderSession&&) noexcept = default;
AuthenticatedTritSenderSession& AuthenticatedTritSenderSession::operator=(
    AuthenticatedTritSenderSession&&) noexcept = default;

const F82t& AuthenticatedTritSenderSession::delta() const {
  return impl_->delta;
}

macoro::task<AuthenticatedTritSenderOutput>
AuthenticatedTritSenderSession::Generate(std::size_t count,
                                         osuCrypto::PRNG& prng,
                                         coproto::Socket& socket) {
  if (!impl_->randomized) {
    do {
      impl_->cot_delta = prng.get<osuCrypto::block>();
    } while (impl_->cot_delta == osuCrypto::ZeroBlock);
    impl_->session_id = prng.get<osuCrypto::block>();
    impl_->randomized = true;
  }
  co_return co_await SendWithState(
      impl_->sender, impl_->configured_capacity, impl_->initialized,
      impl_->session_id, impl_->cot_delta, impl_->delta,
      impl_->coordinate_offset, count, prng, socket);
}

}  // namespace examples::onemalpsu::checked_aprr24
