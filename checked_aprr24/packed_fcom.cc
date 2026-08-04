#include "examples/onemalpsu/checked_aprr24/packed_fcom.h"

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

template <typename State>
State EncodeAImpl(State input, std::size_t groups) {
  constexpr std::size_t kInputRows = secJoin::AltModPrf::KeySize;
  constexpr std::size_t kOutputRows = secJoin::AltModPrf::MidSize;
  if (input.value.size() != kInputRows * groups) {
    throw std::runtime_error("packed APRR24 A input length mismatch");
  }
  if constexpr (requires { input.tag; }) {
    if (input.tag.size() != input.value.size()) {
      throw std::runtime_error("packed APRR24 prover auth length mismatch");
    }
  }

  const auto encode_one = [&](std::vector<F82t> values) {
    std::vector<F82t> output(kOutputRows * groups, F82t::Zero());
    const auto& code = secJoin::AltModPrf::mACode;
    for (std::size_t group = 0; group < groups; ++group) {
      for (std::size_t row = 1; row < kInputRows; ++row) {
        values[row * groups + group] +=
            values[(row - 1) * groups + group];
      }
      for (std::size_t pass = 0; pass + 1 < code.mPerms.size(); ++pass) {
        for (std::size_t row = 1; row < kInputRows; ++row) {
          const auto dst = code.mPerms[pass][row];
          const auto src = code.mPerms[pass][row - 1];
          values[dst * groups + group] += values[src * groups + group];
        }
      }
      for (std::size_t row = 0; row < kOutputRows; ++row) {
        output[row * groups + group] =
            values[code.mPerms.back()[row] * groups + group];
      }
    }
    return output;
  };

  input.value = encode_one(std::move(input.value));
  if constexpr (requires { input.tag; }) {
    input.tag = encode_one(std::move(input.tag));
  }
  return input;
}

PackedFComVerifier EncodeAVerifierImpl(PackedFComVerifier input,
                                       std::size_t groups) {
  struct KeyState {
    std::vector<F82t> value;
  } state{std::move(input.key)};
  state = EncodeAImpl(std::move(state), groups);
  input.key = std::move(state.value);
  return input;
}

}  // namespace

macoro::task<PackedFComProver> CommitPackedF3Prover(
    const std::vector<F82t>& values, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  auto vole = co_await ReceiveCheckedF82tVole(values.size(), prng, socket);
  std::vector<F82t> correction(values.size());
  for (std::size_t i = 0; i < values.size(); ++i) {
    correction[i] = values[i] - vole.value[i];
  }
  co_await socket.send(EncodeVector(correction));
  co_return PackedFComProver{values, std::move(vole.tag)};
}

macoro::task<PackedFComVerifier> CommitPackedF3Verifier(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket) {
  auto vole = co_await SendCheckedF82tVole(count, prng, socket);
  std::vector<std::uint8_t> payload;
  co_await socket.recv(payload);
  const auto correction = DecodeVector(payload, count);
  const F82tMulConst multiply_delta(vole.delta);
  for (std::size_t i = 0; i < count; ++i) {
    vole.key[i] -= multiply_delta.Mul(correction[i]);
  }
  co_return PackedFComVerifier{vole.delta, std::move(vole.key)};
}

PackedFComProver EncodeA(PackedFComProver input, std::size_t groups) {
  return EncodeAImpl(std::move(input), groups);
}

PackedFComVerifier EncodeA(PackedFComVerifier input, std::size_t groups) {
  return EncodeAVerifierImpl(std::move(input), groups);
}

PackedFComProver Add(const PackedFComProver& lhs,
                     const PackedFComProver& rhs) {
  if (lhs.value.size() != rhs.value.size() ||
      lhs.tag.size() != rhs.tag.size() || lhs.value.size() != lhs.tag.size()) {
    throw std::runtime_error("packed FCom prover add length mismatch");
  }
  PackedFComProver output;
  output.value.resize(lhs.value.size());
  output.tag.resize(lhs.tag.size());
  for (std::size_t i = 0; i < output.value.size(); ++i) {
    output.value[i] = lhs.value[i] + rhs.value[i];
    output.tag[i] = lhs.tag[i] + rhs.tag[i];
  }
  return output;
}

PackedFComVerifier Add(const PackedFComVerifier& lhs,
                       const PackedFComVerifier& rhs) {
  if (lhs.delta != rhs.delta || lhs.key.size() != rhs.key.size()) {
    throw std::runtime_error("packed FCom verifier add domain mismatch");
  }
  PackedFComVerifier output{lhs.delta, std::vector<F82t>(lhs.key.size())};
  for (std::size_t i = 0; i < output.key.size(); ++i) {
    output.key[i] = lhs.key[i] + rhs.key[i];
  }
  return output;
}

PackedFComProver Subtract(const PackedFComProver& lhs,
                          const PackedFComProver& rhs) {
  if (lhs.value.size() != rhs.value.size() ||
      lhs.tag.size() != rhs.tag.size() || lhs.value.size() != lhs.tag.size()) {
    throw std::runtime_error("packed FCom prover subtract length mismatch");
  }
  PackedFComProver output;
  output.value.resize(lhs.value.size());
  output.tag.resize(lhs.tag.size());
  for (std::size_t i = 0; i < output.value.size(); ++i) {
    output.value[i] = lhs.value[i] - rhs.value[i];
    output.tag[i] = lhs.tag[i] - rhs.tag[i];
  }
  return output;
}

PackedFComVerifier Subtract(const PackedFComVerifier& lhs,
                            const PackedFComVerifier& rhs) {
  if (lhs.delta != rhs.delta || lhs.key.size() != rhs.key.size()) {
    throw std::runtime_error("packed FCom verifier subtract domain mismatch");
  }
  PackedFComVerifier output{lhs.delta, std::vector<F82t>(lhs.key.size())};
  for (std::size_t i = 0; i < output.key.size(); ++i) {
    output.key[i] = lhs.key[i] - rhs.key[i];
  }
  return output;
}

PackedFComProver ScaleTrit(const PackedFComProver& input,
                          std::uint8_t trit) {
  if (trit > 2 || input.value.size() != input.tag.size()) {
    throw std::runtime_error("bad packed FCom prover trit scaling");
  }
  PackedFComProver output;
  output.value.resize(input.value.size());
  output.tag.resize(input.tag.size());
  for (std::size_t i = 0; i < output.value.size(); ++i) {
    if (trit == 0) {
      output.value[i] = F82t::Zero();
      output.tag[i] = F82t::Zero();
    } else if (trit == 1) {
      output.value[i] = input.value[i];
      output.tag[i] = input.tag[i];
    } else {
      output.value[i] = -input.value[i];
      output.tag[i] = -input.tag[i];
    }
  }
  return output;
}

PackedFComVerifier ScaleTrit(const PackedFComVerifier& input,
                            std::uint8_t trit) {
  if (trit > 2) {
    throw std::runtime_error("bad packed FCom verifier trit scaling");
  }
  PackedFComVerifier output{input.delta,
                            std::vector<F82t>(input.key.size())};
  for (std::size_t i = 0; i < output.key.size(); ++i) {
    output.key[i] = trit == 0 ? F82t::Zero()
                    : trit == 1 ? input.key[i]
                                : -input.key[i];
  }
  return output;
}

macoro::task<> OpenPackedF3Prover(const PackedFComProver& input,
                                 osuCrypto::PRNG&,
                                 coproto::Socket& socket) {
  co_await socket.send(EncodeVector(input.value));
  osuCrypto::block seed;
  co_await socket.recv(seed);
  const auto compressed_tag = Compress(input.tag, ChallengeFromBlock(seed));
  co_await socket.send(EncodeVector({compressed_tag}));
}

macoro::task<std::vector<F82t>> OpenPackedF3Verifier(
    const PackedFComVerifier& input, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  std::vector<std::uint8_t> payload;
  co_await socket.recv(payload);
  auto values = DecodeVector(payload, input.key.size());
  const auto seed = prng.get<osuCrypto::block>();
  co_await socket.send(seed);
  std::vector<std::uint8_t> tag_payload;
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
                              osuCrypto::PRNG& prng,
                              coproto::Socket& socket) {
  co_await OpenPackedF3Prover(residual, prng, socket);
}

macoro::task<> CheckZeroVerifier(const PackedFComVerifier& residual,
                                osuCrypto::PRNG& prng,
                                coproto::Socket& socket) {
  const auto values = co_await OpenPackedF3Verifier(residual, prng, socket);
  for (const auto& value : values) {
    if (!value.IsZero()) {
      throw std::runtime_error("checked APRR24 residual is nonzero");
    }
  }
}

}  // namespace examples::onemalpsu::checked_aprr24
