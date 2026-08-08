#include "examples/onemalpsu/checked_aprr24/f2_f3_consistency.h"

#include <array>
#include <bit>
#include <cstring>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <utility>

#include <cryptoTools/Crypto/AES.h>

#include "examples/onemalpsu/checked_aprr24/f3_fcom.h"
#include "examples/onemalpsu/checked_aprr24/f64t_context.h"
#include "examples/onemalpsu/checked_aprr24/stationary_dbit.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

constexpr std::size_t kBucketSize = 5;
constexpr std::size_t kSacrificeCount = 40;
constexpr std::size_t kF2MacRows = 128;
constexpr std::size_t kTritsPerByte = 5;
constexpr std::uint64_t kF2ChallengeDomain = 0x463246334d414330ULL;

std::size_t CandidateCount(std::size_t output_count) {
  if (output_count >
      (std::numeric_limits<std::size_t>::max() - kSacrificeCount) /
          kBucketSize) {
    throw std::overflow_error("F2/F3 consistency request is too large");
  }
  return kBucketSize * output_count + kSacrificeCount;
}

std::vector<std::uint8_t> PackBits(const osuCrypto::BitVector& bits) {
  std::vector<std::uint8_t> packed((bits.size() + 7) / 8, 0);
  for (std::size_t i = 0; i < bits.size(); ++i) {
    packed[i >> 3] |= static_cast<std::uint8_t>(
        static_cast<std::uint8_t>(bits[i]) << (i & 7));
  }
  return packed;
}

bool PackedBit(const std::vector<std::uint8_t>& bits, std::size_t index) {
  return ((bits[index >> 3] >> (index & 7)) & 1U) != 0;
}

std::vector<std::uint8_t> PackTrits(const std::vector<F3>& trits) {
  static constexpr std::array<std::uint8_t, kTritsPerByte> kPowers{
      1, 3, 9, 27, 81};
  std::vector<std::uint8_t> packed(
      (trits.size() + kTritsPerByte - 1) / kTritsPerByte, 0);
  for (std::size_t i = 0; i < trits.size(); ++i) {
    if (!trits[i].IsCanonical()) {
      throw std::runtime_error("non-canonical F2/F3 consistency trit");
    }
    packed[i / kTritsPerByte] += static_cast<std::uint8_t>(
        trits[i].value * kPowers[i % kTritsPerByte]);
  }
  return packed;
}

F3 PackedTrit(const std::vector<std::uint8_t>& packed, std::size_t count,
              std::size_t index) {
  if (index >= count || packed.size() !=
                            (count + kTritsPerByte - 1) / kTritsPerByte) {
    throw std::runtime_error("bad packed consistency trit length");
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
    throw std::runtime_error("non-canonical packed consistency trit");
  }
  std::uint8_t value = packed[byte_index];
  for (std::size_t i = 0; i < index % kTritsPerByte; ++i) {
    value /= 3;
  }
  return F3{static_cast<std::uint8_t>(value % 3)};
}

F64t ChallengeFromSeed(const osuCrypto::block& seed) {
  F64t challenge;
  F64tCoeffCtx{}.fromBlock(challenge, seed);
  return challenge.IsZero() ? F64t::One() : challenge;
}

std::vector<std::uint8_t> EncodeF64Pair(const F64t& first,
                                        const F64t& second) {
  const auto first_bytes = first.Encode();
  const auto second_bytes = second.Encode();
  std::vector<std::uint8_t> payload(2 * F64t::kWireBytes);
  std::memcpy(payload.data(), first_bytes.data(), first_bytes.size());
  std::memcpy(payload.data() + first_bytes.size(), second_bytes.data(),
              second_bytes.size());
  return payload;
}

std::pair<F64t, F64t> DecodeF64Pair(
    const std::vector<std::uint8_t>& payload) {
  if (payload.size() != 2 * F64t::kWireBytes) {
    throw std::runtime_error("bad F2/F3 consistency opening length");
  }
  std::array<std::uint8_t, F64t::kWireBytes> first_bytes{};
  std::array<std::uint8_t, F64t::kWireBytes> second_bytes{};
  std::memcpy(first_bytes.data(), payload.data(), first_bytes.size());
  std::memcpy(second_bytes.data(), payload.data() + first_bytes.size(),
              second_bytes.size());
  auto first = F64t::Decode(first_bytes);
  auto second = F64t::Decode(second_bytes);
  if (!first || !second) {
    throw std::runtime_error("non-canonical F2/F3 consistency opening");
  }
  return {*first, *second};
}

std::vector<std::size_t> Permutation(std::size_t count,
                                     const osuCrypto::block& seed) {
  std::vector<std::size_t> permutation(count);
  std::iota(permutation.begin(), permutation.end(), 0);
  osuCrypto::PRNG prng(seed);
  for (std::size_t i = count; i > 1; --i) {
    const std::uint64_t bound = static_cast<std::uint64_t>(i);
    const std::uint64_t threshold = (std::uint64_t{0} - bound) % bound;
    std::uint64_t sample;
    do {
      sample = prng.get<std::uint64_t>();
    } while (sample < threshold);
    std::swap(permutation[i - 1], permutation[sample % bound]);
  }
  return permutation;
}

std::array<osuCrypto::block, kF2MacRows> AggregateF2Tags(
    const std::vector<osuCrypto::block>& tags,
    const osuCrypto::block& seed) {
  std::array<osuCrypto::block, kF2MacRows> aggregate{};
  aggregate.fill(osuCrypto::ZeroBlock);
  for (std::size_t i = 0; i < tags.size(); ++i) {
    const osuCrypto::block coefficients =
        osuCrypto::mAesFixedKey.TmmoHashBlock(
            seed, osuCrypto::block(static_cast<std::uint64_t>(i),
                                   kF2ChallengeDomain));
    for (std::size_t word = 0; word < 2; ++word) {
      std::uint64_t mask = coefficients.get<std::uint64_t>(word);
      while (mask != 0) {
        const std::size_t bit = std::countr_zero(mask);
        aggregate[64 * word + bit] ^= tags[i];
        mask &= mask - 1;
      }
    }
  }
  return aggregate;
}

F64t ScaleByTrit(const F64t& value, const F3& trit) {
  if (trit.value == 0) {
    return F64t::Zero();
  }
  return trit.value == 1 ? value : -value;
}

std::vector<std::uint8_t> EncodeSacrifice(
    const StationaryDbitReceiverOutput& raw, const F3FComProver& auth,
    const std::vector<std::size_t>& permutation) {
  osuCrypto::BitVector bits(kSacrificeCount);
  std::vector<osuCrypto::block> bit_tags(kSacrificeCount);
  std::vector<F3> trits(kSacrificeCount);
  std::vector<F64t> trit_tags(kSacrificeCount);
  for (std::size_t i = 0; i < kSacrificeCount; ++i) {
    const std::size_t index = permutation[i];
    bits[i] = raw.bit[index];
    bit_tags[i] = raw.bit_tag[index];
    trits[i] = raw.trit[index];
    trit_tags[i] = auth.tag[index];
  }
  const auto packed_bits = PackBits(bits);
  const auto packed_trits = PackTrits(trits);
  const std::size_t size = packed_bits.size() +
                           bit_tags.size() * sizeof(osuCrypto::block) +
                           packed_trits.size() +
                           trit_tags.size() * F64t::kWireBytes;
  std::vector<std::uint8_t> payload(size);
  std::size_t offset = 0;
  std::memcpy(payload.data() + offset, packed_bits.data(), packed_bits.size());
  offset += packed_bits.size();
  std::memcpy(payload.data() + offset, bit_tags.data(),
              bit_tags.size() * sizeof(osuCrypto::block));
  offset += bit_tags.size() * sizeof(osuCrypto::block);
  std::memcpy(payload.data() + offset, packed_trits.data(),
              packed_trits.size());
  offset += packed_trits.size();
  for (const auto& tag : trit_tags) {
    const auto encoded = tag.Encode();
    std::memcpy(payload.data() + offset, encoded.data(), encoded.size());
    offset += encoded.size();
  }
  return payload;
}

void VerifySacrifice(const std::vector<std::uint8_t>& payload,
                      const StationaryDbitSenderOutput& raw,
                      const F3FComVerifier& auth,
                      const std::vector<std::size_t>& permutation) {
  const std::size_t bit_bytes = (kSacrificeCount + 7) / 8;
  const std::size_t trit_bytes =
      (kSacrificeCount + kTritsPerByte - 1) / kTritsPerByte;
  const std::size_t expected_size =
      bit_bytes + kSacrificeCount * sizeof(osuCrypto::block) + trit_bytes +
      kSacrificeCount * F64t::kWireBytes;
  if (payload.size() != expected_size) {
    throw std::runtime_error("bad F2/F3 sacrifice payload length");
  }
  const std::size_t bit_tag_offset = bit_bytes;
  const std::size_t trit_offset =
      bit_tag_offset + kSacrificeCount * sizeof(osuCrypto::block);
  const std::size_t trit_tag_offset = trit_offset + trit_bytes;
  std::vector<std::uint8_t> packed_bits(payload.begin(),
                                        payload.begin() + bit_bytes);
  std::vector<std::uint8_t> packed_trits(
      payload.begin() + trit_offset,
      payload.begin() + trit_offset + trit_bytes);
  for (std::size_t i = 0; i < kSacrificeCount; ++i) {
    const std::size_t index = permutation[i];
    const bool bit_share = PackedBit(packed_bits, i);
    osuCrypto::block bit_tag;
    std::memcpy(&bit_tag,
                payload.data() + bit_tag_offset +
                    i * sizeof(osuCrypto::block),
                sizeof(bit_tag));
    const osuCrypto::block expected_bit_tag =
        raw.bit_key[index] ^
        (bit_share ? raw.bit_delta : osuCrypto::ZeroBlock);
    if (bit_tag != expected_bit_tag) {
      throw std::runtime_error("F2/F3 sacrificed F2 MAC failed");
    }
    const F3 trit_share = PackedTrit(packed_trits, kSacrificeCount, i);
    std::array<std::uint8_t, F64t::kWireBytes> encoded_tag{};
    std::memcpy(encoded_tag.data(),
                payload.data() + trit_tag_offset + i * F64t::kWireBytes,
                encoded_tag.size());
    const auto trit_tag = F64t::Decode(encoded_tag);
    if (!trit_tag ||
        *trit_tag != auth.key[index] +
                         ScaleByTrit(auth.delta, trit_share)) {
      throw std::runtime_error("F2/F3 sacrificed F3 MAC failed");
    }
    const bool bit = bit_share ^ static_cast<bool>(raw.bit[index]);
    const F3 trit = trit_share + raw.trit[index];
    if (trit.value != static_cast<std::uint8_t>(bit)) {
      throw std::runtime_error("F2/F3 sacrificed value mismatch");
    }
  }
}

std::size_t CandidateIndex(const std::vector<std::size_t>& permutation,
                           std::size_t output, std::size_t position) {
  return permutation[kSacrificeCount + output * kBucketSize + position];
}

}  // namespace

struct F2F3ConsistencyReceiverSession::Impl {
  Impl(osuCrypto::PRNG& session_prng, coproto::Socket& session_socket)
      : prng(session_prng),
        socket(session_socket),
        f3_fcom(session_prng, session_socket) {}

  osuCrypto::PRNG& prng;
  coproto::Socket& socket;
  StationaryDbitReceiverSession dbit;
  F3FComProverSession f3_fcom;
};

F2F3ConsistencyReceiverSession::F2F3ConsistencyReceiverSession(
    osuCrypto::PRNG& prng, coproto::Socket& socket)
    : impl_(std::make_unique<Impl>(prng, socket)) {}
F2F3ConsistencyReceiverSession::~F2F3ConsistencyReceiverSession() = default;
F2F3ConsistencyReceiverSession::F2F3ConsistencyReceiverSession(
    F2F3ConsistencyReceiverSession&&) noexcept = default;
F2F3ConsistencyReceiverSession& F2F3ConsistencyReceiverSession::operator=(
    F2F3ConsistencyReceiverSession&&) noexcept = default;

macoro::task<F2F3ConsistencyReceiverOutput>
F2F3ConsistencyReceiverSession::Generate(std::size_t output_count) {
  const std::size_t candidates = CandidateCount(output_count);
  auto raw = co_await impl_->dbit.Generate(candidates, impl_->prng,
                                           impl_->socket);
  auto auth = co_await impl_->f3_fcom.Commit(raw.trit);

  osuCrypto::block permutation_seed;
  co_await impl_->socket.recv(permutation_seed);
  const auto permutation = Permutation(candidates, permutation_seed);
  co_await impl_->socket.send(EncodeSacrifice(raw, auth, permutation));

  const std::size_t comparisons = output_count * (kBucketSize - 1);
  osuCrypto::BitVector difference_share(comparisons);
  std::vector<osuCrypto::block> difference_tags(comparisons);
  std::size_t comparison = 0;
  for (std::size_t output = 0; output < output_count; ++output) {
    const std::size_t reference = CandidateIndex(permutation, output, 0);
    for (std::size_t position = 1; position < kBucketSize; ++position) {
      const std::size_t other =
          CandidateIndex(permutation, output, position);
      difference_share[comparison] =
          static_cast<bool>(raw.bit[reference]) ^
          static_cast<bool>(raw.bit[other]);
      difference_tags[comparison] =
          raw.bit_tag[reference] ^ raw.bit_tag[other];
      ++comparison;
    }
  }
  co_await impl_->socket.send(PackBits(difference_share));

  osuCrypto::block f2_challenge_seed;
  co_await impl_->socket.recv(f2_challenge_seed);
  const auto aggregate = AggregateF2Tags(difference_tags,
                                         f2_challenge_seed);
  co_await impl_->socket.send(
      std::vector<osuCrypto::block>(aggregate.begin(), aggregate.end()));

  const std::size_t difference_bytes = (comparisons + 7) / 8;
  std::vector<std::uint8_t> response(difference_bytes +
                                     sizeof(osuCrypto::block));
  co_await impl_->socket.recv(response);
  std::vector<std::uint8_t> public_difference(
      response.begin(), response.begin() + difference_bytes);
  osuCrypto::block f3_challenge_seed;
  std::memcpy(&f3_challenge_seed, response.data() + difference_bytes,
              sizeof(f3_challenge_seed));

  std::vector<F3> residual_value(comparisons);
  std::vector<F64t> residual_tag(comparisons);
  comparison = 0;
  for (std::size_t output = 0; output < output_count; ++output) {
    const std::size_t reference = CandidateIndex(permutation, output, 0);
    for (std::size_t position = 1; position < kBucketSize; ++position) {
      const std::size_t other =
          CandidateIndex(permutation, output, position);
      if (PackedBit(public_difference, comparison)) {
        residual_value[comparison] =
            raw.trit[other] + raw.trit[reference];
        residual_tag[comparison] =
            auth.tag[other] + auth.tag[reference];
      } else {
        residual_value[comparison] =
            raw.trit[other] - raw.trit[reference];
        residual_tag[comparison] =
            auth.tag[other] - auth.tag[reference];
      }
      ++comparison;
    }
  }
  const F64t f3_challenge = ChallengeFromSeed(f3_challenge_seed);
  co_await impl_->socket.send(EncodeF64Pair(
      CompressF3(residual_value, f3_challenge),
      CompressF64(residual_tag, f3_challenge)));

  F2F3ConsistencyReceiverOutput output;
  output.bit.resize(output_count);
  output.bit_tag.resize(output_count);
  output.trit.resize(output_count);
  output.trit_tag.resize(output_count);
  for (std::size_t i = 0; i < output_count; ++i) {
    const std::size_t index = CandidateIndex(permutation, i, 0);
    output.bit[i] = raw.bit[index];
    output.bit_tag[i] = raw.bit_tag[index];
    output.trit[i] = raw.trit[index];
    output.trit_tag[i] = auth.tag[index];
  }
  co_return output;
}

struct F2F3ConsistencySenderSession::Impl {
  Impl(osuCrypto::PRNG& session_prng, coproto::Socket& session_socket)
      : prng(session_prng),
        socket(session_socket),
        dbit(session_prng),
        f3_fcom(session_prng, session_socket) {}

  osuCrypto::PRNG& prng;
  coproto::Socket& socket;
  StationaryDbitSenderSession dbit;
  F3FComVerifierSession f3_fcom;
};

F2F3ConsistencySenderSession::F2F3ConsistencySenderSession(
    osuCrypto::PRNG& prng, coproto::Socket& socket)
    : impl_(std::make_unique<Impl>(prng, socket)) {}
F2F3ConsistencySenderSession::~F2F3ConsistencySenderSession() = default;
F2F3ConsistencySenderSession::F2F3ConsistencySenderSession(
    F2F3ConsistencySenderSession&&) noexcept = default;
F2F3ConsistencySenderSession& F2F3ConsistencySenderSession::operator=(
    F2F3ConsistencySenderSession&&) noexcept = default;

macoro::task<F2F3ConsistencySenderOutput>
F2F3ConsistencySenderSession::Generate(std::size_t output_count) {
  const std::size_t candidates = CandidateCount(output_count);
  auto raw = co_await impl_->dbit.Generate(candidates, impl_->prng,
                                           impl_->socket);
  auto auth = co_await impl_->f3_fcom.Commit(candidates);

  const osuCrypto::block permutation_seed =
      impl_->prng.get<osuCrypto::block>();
  co_await impl_->socket.send(permutation_seed);
  const auto permutation = Permutation(candidates, permutation_seed);
  const std::size_t sacrifice_size =
      (kSacrificeCount + 7) / 8 +
      kSacrificeCount * sizeof(osuCrypto::block) +
      (kSacrificeCount + kTritsPerByte - 1) / kTritsPerByte +
      kSacrificeCount * F64t::kWireBytes;
  std::vector<std::uint8_t> sacrifice(sacrifice_size);
  co_await impl_->socket.recv(sacrifice);
  VerifySacrifice(sacrifice, raw, auth, permutation);

  const std::size_t comparisons = output_count * (kBucketSize - 1);
  const std::size_t difference_bytes = (comparisons + 7) / 8;
  std::vector<std::uint8_t> difference_share(difference_bytes);
  co_await impl_->socket.recv(difference_share);
  const osuCrypto::block f2_challenge_seed =
      impl_->prng.get<osuCrypto::block>();
  co_await impl_->socket.send(f2_challenge_seed);
  std::vector<osuCrypto::block> received_aggregate(kF2MacRows);
  co_await impl_->socket.recv(received_aggregate);

  osuCrypto::BitVector public_difference(comparisons);
  std::vector<osuCrypto::block> expected_tags(comparisons);
  std::size_t comparison = 0;
  for (std::size_t output = 0; output < output_count; ++output) {
    const std::size_t reference = CandidateIndex(permutation, output, 0);
    for (std::size_t position = 1; position < kBucketSize; ++position) {
      const std::size_t other =
          CandidateIndex(permutation, output, position);
      const bool claimed_share = PackedBit(difference_share, comparison);
      const bool verifier_share =
          static_cast<bool>(raw.bit[reference]) ^
          static_cast<bool>(raw.bit[other]);
      public_difference[comparison] = claimed_share ^ verifier_share;
      expected_tags[comparison] =
          raw.bit_key[reference] ^ raw.bit_key[other] ^
          (claimed_share ? raw.bit_delta : osuCrypto::ZeroBlock);
      ++comparison;
    }
  }
  const auto expected_aggregate =
      AggregateF2Tags(expected_tags, f2_challenge_seed);
  for (std::size_t i = 0; i < kF2MacRows; ++i) {
    if (received_aggregate[i] != expected_aggregate[i]) {
      throw std::runtime_error("F2/F3 batched F2 opening failed");
    }
  }

  const auto packed_public_difference = PackBits(public_difference);
  const osuCrypto::block f3_challenge_seed =
      impl_->prng.get<osuCrypto::block>();
  std::vector<std::uint8_t> response(difference_bytes +
                                     sizeof(osuCrypto::block));
  std::memcpy(response.data(), packed_public_difference.data(),
              packed_public_difference.size());
  std::memcpy(response.data() + difference_bytes, &f3_challenge_seed,
              sizeof(f3_challenge_seed));
  co_await impl_->socket.send(std::move(response));

  std::vector<F3> residual_share(comparisons);
  std::vector<F64t> residual_key(comparisons);
  comparison = 0;
  for (std::size_t output = 0; output < output_count; ++output) {
    const std::size_t reference = CandidateIndex(permutation, output, 0);
    for (std::size_t position = 1; position < kBucketSize; ++position) {
      const std::size_t other =
          CandidateIndex(permutation, output, position);
      if (static_cast<bool>(public_difference[comparison])) {
        residual_share[comparison] =
            raw.trit[other] + raw.trit[reference] - F3::One();
        residual_key[comparison] =
            auth.key[other] + auth.key[reference];
      } else {
        residual_share[comparison] =
            raw.trit[other] - raw.trit[reference];
        residual_key[comparison] =
            auth.key[other] - auth.key[reference];
      }
      ++comparison;
    }
  }
  const F64t f3_challenge = ChallengeFromSeed(f3_challenge_seed);
  std::vector<std::uint8_t> opening(2 * F64t::kWireBytes);
  co_await impl_->socket.recv(opening);
  const auto [compressed_value, compressed_tag] = DecodeF64Pair(opening);
  const F64t compressed_share =
      CompressF3(residual_share, f3_challenge);
  const F64t compressed_key =
      CompressF64(residual_key, f3_challenge);
  if (!(compressed_value + compressed_share).IsZero() ||
      compressed_tag !=
          compressed_key + compressed_value * auth.delta) {
    throw std::runtime_error("F2/F3 batched F3 consistency failed");
  }

  F2F3ConsistencySenderOutput output;
  output.bit.resize(output_count);
  output.bit_delta = raw.bit_delta;
  output.bit_key.resize(output_count);
  output.trit.resize(output_count);
  output.trit_delta = auth.delta;
  output.trit_key.resize(output_count);
  for (std::size_t i = 0; i < output_count; ++i) {
    const std::size_t index = CandidateIndex(permutation, i, 0);
    output.bit[i] = raw.bit[index];
    output.bit_key[i] = raw.bit_key[index];
    output.trit[i] = raw.trit[index];
    output.trit_key[i] = auth.key[index];
  }
  co_return output;
}

}  // namespace examples::onemalpsu::checked_aprr24
