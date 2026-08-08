#include "examples/onemalpsu/checked_aprr24/packed_fcom.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

#include <secure-join/Prf/AltModPrf.h>

#include "examples/onemalpsu/checked_aprr24/active_vole.h"
#include "examples/onemalpsu/checked_aprr24/f82t_context.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

std::vector<std::uint8_t> EncodeVector(const std::vector<F82t>& values) {
  std::vector<std::uint8_t> payload(values.size() * F82t::kWireBytes);
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (!values[i].IsCanonical()) {
      throw std::runtime_error("attempted to encode non-canonical F82t");
    }
    const auto encoded = values[i].Encode();
    std::memcpy(payload.data() + i * F82t::kWireBytes, encoded.data(),
                encoded.size());
  }
  return payload;
}

std::vector<F82t> DecodeVector(const std::vector<std::uint8_t>& payload,
                               std::size_t count) {
  if (payload.size() != count * F82t::kWireBytes) {
    throw std::runtime_error("bad packed FCom payload length");
  }
  std::vector<F82t> values(count);
  for (std::size_t i = 0; i < count; ++i) {
    std::array<std::uint8_t, F82t::kWireBytes> encoded{};
    std::memcpy(encoded.data(), payload.data() + i * F82t::kWireBytes,
                encoded.size());
    auto decoded = F82t::Decode(encoded);
    if (!decoded) {
      throw std::runtime_error("non-canonical packed FCom payload");
    }
    values[i] = *decoded;
  }
  return values;
}

F82t DecodeElement(const std::vector<std::uint8_t>& payload,
                   std::size_t index) {
  std::array<std::uint8_t, F82t::kWireBytes> encoded{};
  std::memcpy(encoded.data(), payload.data() + index * F82t::kWireBytes,
              encoded.size());
  auto decoded = F82t::Decode(encoded);
  if (!decoded) {
    throw std::runtime_error("non-canonical packed FCom payload");
  }
  return *decoded;
}

F82t ChallengeFromBlock(const osuCrypto::block& seed) {
  F82t challenge;
  F82tCoeffCtx{}.fromBlock(challenge, seed);
  return challenge.IsZero() ? F82t::One() : challenge;
}

F82t Compress(const std::vector<F82t>& values, const F82t& challenge) {
  const F82tMulConst multiply(challenge);
  F82t accumulator = F82t::Zero();
  for (auto it = values.rbegin(); it != values.rend(); ++it) {
    accumulator = multiply.Mul(accumulator) + *it;
  }
  return accumulator;
}

void AddSpan(F82t* destination, const F82t* source, std::size_t count) {
  for (std::size_t i = 0; i < count; ++i) {
    destination[i] += source[i];
  }
}

void EncodeARows(std::vector<F82t>& first, std::vector<F82t>* second,
                 std::size_t groups) {
  constexpr std::size_t kInputRows = secJoin::AltModPrf::KeySize;
  if (first.size() != kInputRows * groups) {
    throw std::runtime_error("packed APRR24 A input length mismatch");
  }
  if (second != nullptr && second->size() != first.size()) {
    throw std::runtime_error("packed APRR24 prover auth length mismatch");
  }

  for (std::size_t row = 1; row < kInputRows; ++row) {
    AddSpan(first.data() + row * groups,
            first.data() + (row - 1) * groups, groups);
    if (second != nullptr) {
      AddSpan(second->data() + row * groups,
              second->data() + (row - 1) * groups, groups);
    }
  }
  const auto& code = secJoin::AltModPrf::mACode;
  for (std::size_t pass = 0; pass + 1 < code.mPerms.size(); ++pass) {
    for (std::size_t row = 1; row < kInputRows; ++row) {
      const auto destination = code.mPerms[pass][row];
      const auto source = code.mPerms[pass][row - 1];
      AddSpan(first.data() + destination * groups,
              first.data() + source * groups, groups);
      if (second != nullptr) {
        AddSpan(second->data() + destination * groups,
                second->data() + source * groups, groups);
      }
    }
  }
}

std::vector<F82t> GatherAOutput(std::vector<F82t> input,
                               std::size_t groups) {
  constexpr std::size_t kOutputRows = secJoin::AltModPrf::MidSize;
  std::vector<F82t> output(kOutputRows * groups);
  const auto& final_permutation = secJoin::AltModPrf::mACode.mPerms.back();
  for (std::size_t row = 0; row < kOutputRows; ++row) {
    std::copy_n(input.data() + final_permutation[row] * groups, groups,
                output.data() + row * groups);
  }
  return output;
}

PackedFComProver EncodeAProverImpl(PackedFComProver input,
                                    std::size_t groups) {
  EncodeARows(input.value, &input.tag, groups);
  input.value = GatherAOutput(std::move(input.value), groups);
  input.tag = GatherAOutput(std::move(input.tag), groups);
  return input;
}

PackedFComVerifier EncodeAVerifierImpl(PackedFComVerifier input,
                                       std::size_t groups) {
  EncodeARows(input.key, nullptr, groups);
  input.key = GatherAOutput(std::move(input.key), groups);
  return input;
}

}  // namespace

struct PackedFComProverSession::Impl {
  Impl(osuCrypto::PRNG& session_prng, coproto::Socket& session_socket)
      : prng(session_prng), socket(session_socket) {}

  osuCrypto::PRNG& prng;
  coproto::Socket& socket;
  F82tVoleReceiverSession vole;
};

PackedFComProverSession::PackedFComProverSession(
    osuCrypto::PRNG& prng, coproto::Socket& socket)
    : impl_(std::make_unique<Impl>(prng, socket)) {}
PackedFComProverSession::~PackedFComProverSession() = default;
PackedFComProverSession::PackedFComProverSession(
    PackedFComProverSession&&) noexcept = default;
PackedFComProverSession& PackedFComProverSession::operator=(
    PackedFComProverSession&&) noexcept = default;

macoro::task<PackedFComProver> PackedFComProverSession::Commit(
    std::vector<F82t> values) {
  auto vole = co_await impl_->vole.Generate(values.size(), impl_->prng,
                                            impl_->socket);
  std::vector<F82t> correction(values.size());
  for (std::size_t i = 0; i < values.size(); ++i) {
    correction[i] = values[i] - vole.value[i];
  }
  auto encoded_correction = EncodeVector(correction);
  co_await impl_->socket.send(std::move(encoded_correction));
  co_return PackedFComProver{std::move(values), std::move(vole.tag)};
}

struct PackedFComVerifierSession::Impl {
  Impl(osuCrypto::PRNG& session_prng, coproto::Socket& session_socket)
      : prng(session_prng), socket(session_socket), vole(session_prng) {}

  Impl(osuCrypto::PRNG& session_prng, coproto::Socket& session_socket,
       const F82t& session_delta)
      : prng(session_prng), socket(session_socket), vole(session_delta) {}

  osuCrypto::PRNG& prng;
  coproto::Socket& socket;
  F82tVoleSenderSession vole;
};

PackedFComVerifierSession::PackedFComVerifierSession(
    osuCrypto::PRNG& prng, coproto::Socket& socket)
    : impl_(std::make_unique<Impl>(prng, socket)) {}
PackedFComVerifierSession::PackedFComVerifierSession(
    osuCrypto::PRNG& prng, coproto::Socket& socket, const F82t& delta)
    : impl_(std::make_unique<Impl>(prng, socket, delta)) {}
PackedFComVerifierSession::~PackedFComVerifierSession() = default;
PackedFComVerifierSession::PackedFComVerifierSession(
    PackedFComVerifierSession&&) noexcept = default;
PackedFComVerifierSession& PackedFComVerifierSession::operator=(
    PackedFComVerifierSession&&) noexcept = default;

const F82t& PackedFComVerifierSession::delta() const {
  return impl_->vole.delta();
}

macoro::task<PackedFComVerifier> PackedFComVerifierSession::Commit(
    std::size_t count) {
  auto vole =
      co_await impl_->vole.Generate(count, impl_->prng, impl_->socket);
  std::vector<std::uint8_t> payload(count * F82t::kWireBytes);
  co_await impl_->socket.recv(payload);
  if (payload.size() != count * F82t::kWireBytes) {
    throw std::runtime_error("bad packed FCom payload length");
  }
  const F82tMulConst multiply_delta(vole.delta);
  for (std::size_t i = 0; i < count; ++i) {
    vole.key[i] -= multiply_delta.Mul(DecodeElement(payload, i));
  }
  co_return PackedFComVerifier{vole.delta, std::move(vole.key)};
}

macoro::task<PackedFComProver> CommitPackedF3Prover(
    std::vector<F82t> values, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  PackedFComProverSession session(prng, socket);
  co_return co_await session.Commit(std::move(values));
}

macoro::task<PackedFComVerifier> CommitPackedF3Verifier(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket) {
  PackedFComVerifierSession session(prng, socket);
  co_return co_await session.Commit(count);
}

PackedFComProver EncodeA(PackedFComProver input, std::size_t groups) {
  return EncodeAProverImpl(std::move(input), groups);
}

PackedFComVerifier EncodeA(PackedFComVerifier input, std::size_t groups) {
  return EncodeAVerifierImpl(std::move(input), groups);
}

PackedFComProver Add(const PackedFComProver& lhs,
                     const PackedFComProver& rhs) {
  PackedFComProver output = lhs;
  AddInPlace(output, rhs);
  return output;
}

PackedFComVerifier Add(const PackedFComVerifier& lhs,
                       const PackedFComVerifier& rhs) {
  PackedFComVerifier output = lhs;
  AddInPlace(output, rhs);
  return output;
}

PackedFComProver Subtract(const PackedFComProver& lhs,
                          const PackedFComProver& rhs) {
  PackedFComProver output = lhs;
  SubtractInPlace(output, rhs);
  return output;
}

PackedFComVerifier Subtract(const PackedFComVerifier& lhs,
                            const PackedFComVerifier& rhs) {
  PackedFComVerifier output = lhs;
  SubtractInPlace(output, rhs);
  return output;
}

void AddInPlace(PackedFComProver& lhs, const PackedFComProver& rhs) {
  if (lhs.value.size() != rhs.value.size() ||
      lhs.tag.size() != rhs.tag.size() || lhs.value.size() != lhs.tag.size()) {
    throw std::runtime_error("packed FCom prover add length mismatch");
  }
  for (std::size_t i = 0; i < lhs.value.size(); ++i) {
    lhs.value[i] += rhs.value[i];
    lhs.tag[i] += rhs.tag[i];
  }
}

void AddInPlace(PackedFComVerifier& lhs, const PackedFComVerifier& rhs) {
  if (lhs.delta != rhs.delta || lhs.key.size() != rhs.key.size()) {
    throw std::runtime_error("packed FCom verifier add domain mismatch");
  }
  for (std::size_t i = 0; i < lhs.key.size(); ++i) {
    lhs.key[i] += rhs.key[i];
  }
}

void SubtractInPlace(PackedFComProver& lhs,
                     const PackedFComProver& rhs) {
  if (lhs.value.size() != rhs.value.size() ||
      lhs.tag.size() != rhs.tag.size() || lhs.value.size() != lhs.tag.size()) {
    throw std::runtime_error("packed FCom prover subtract length mismatch");
  }
  for (std::size_t i = 0; i < lhs.value.size(); ++i) {
    lhs.value[i] -= rhs.value[i];
    lhs.tag[i] -= rhs.tag[i];
  }
}

void SubtractInPlace(PackedFComVerifier& lhs,
                     const PackedFComVerifier& rhs) {
  if (lhs.delta != rhs.delta || lhs.key.size() != rhs.key.size()) {
    throw std::runtime_error("packed FCom verifier subtract domain mismatch");
  }
  for (std::size_t i = 0; i < lhs.key.size(); ++i) {
    lhs.key[i] -= rhs.key[i];
  }
}

PackedFComProver ScaleTrit(const PackedFComProver& input,
                          std::uint8_t trit) {
  PackedFComProver output = input;
  ScaleTritInPlace(output, trit);
  return output;
}

PackedFComVerifier ScaleTrit(const PackedFComVerifier& input,
                            std::uint8_t trit) {
  PackedFComVerifier output = input;
  ScaleTritInPlace(output, trit);
  return output;
}

void ScaleTritInPlace(PackedFComProver& input, std::uint8_t trit) {
  if (trit > 2 || input.value.size() != input.tag.size()) {
    throw std::runtime_error("bad packed FCom prover trit scaling");
  }
  for (std::size_t i = 0; i < input.value.size(); ++i) {
    if (trit == 0) {
      input.value[i] = F82t::Zero();
      input.tag[i] = F82t::Zero();
    } else if (trit == 2) {
      input.value[i] = -input.value[i];
      input.tag[i] = -input.tag[i];
    }
  }
}

void ScaleTritInPlace(PackedFComVerifier& input, std::uint8_t trit) {
  if (trit > 2) {
    throw std::runtime_error("bad packed FCom verifier trit scaling");
  }
  for (auto& key : input.key) {
    if (trit == 0) {
      key = F82t::Zero();
    } else if (trit == 2) {
      key = -key;
    }
  }
}

macoro::task<> OpenPackedF3Prover(const PackedFComProver& input,
                                 osuCrypto::PRNG&,
                                 coproto::Socket& socket) {
  auto encoded_values = EncodeVector(input.value);
  co_await socket.send(std::move(encoded_values));
  osuCrypto::block seed;
  co_await socket.recv(seed);
  const auto compressed_tag = Compress(input.tag, ChallengeFromBlock(seed));
  auto encoded_tag = EncodeVector({compressed_tag});
  co_await socket.send(std::move(encoded_tag));
}

macoro::task<std::vector<F82t>> OpenPackedF3Verifier(
    const PackedFComVerifier& input, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  std::vector<std::uint8_t> payload(input.key.size() * F82t::kWireBytes);
  co_await socket.recv(payload);
  auto values = DecodeVector(payload, input.key.size());
  const auto seed = prng.get<osuCrypto::block>();
  co_await socket.send(seed);
  std::vector<std::uint8_t> tag_payload(F82t::kWireBytes);
  co_await socket.recv(tag_payload);
  const auto tag = DecodeVector(tag_payload, 1)[0];
  const auto challenge = ChallengeFromBlock(seed);
  const auto expected = Compress(input.key, challenge) +
                        Compress(values, challenge) * input.delta;
  if (tag != expected) {
    throw std::runtime_error("packed FCom opening failed");
  }
  co_return values;
}

macoro::task<> CheckZeroProver(const PackedFComProver& residual,
                              osuCrypto::PRNG&,
                              coproto::Socket& socket) {
  if (residual.value.size() != residual.tag.size()) {
    throw std::runtime_error("packed FCom zero-check length mismatch");
  }
  osuCrypto::block seed;
  co_await socket.recv(seed);
  const auto challenge = ChallengeFromBlock(seed);
  const F82t value = Compress(residual.value, challenge);
  const F82t tag = Compress(residual.tag, challenge);
  auto encoded_opening = EncodeVector({value, tag});
  co_await socket.send(std::move(encoded_opening));
}

macoro::task<> CheckZeroVerifier(const PackedFComVerifier& residual,
                                osuCrypto::PRNG& prng,
                                coproto::Socket& socket) {
  const auto seed = prng.get<osuCrypto::block>();
  co_await socket.send(seed);
  std::vector<std::uint8_t> payload(2 * F82t::kWireBytes);
  co_await socket.recv(payload);
  const auto opening = DecodeVector(payload, 2);
  const auto challenge = ChallengeFromBlock(seed);
  const F82t expected = Compress(residual.key, challenge) +
                        opening[0] * residual.delta;
  if (!opening[0].IsZero() || opening[1] != expected) {
    throw std::runtime_error("checked APRR24 residual zero-check failed");
  }
}

}  // namespace examples::onemalpsu::checked_aprr24
