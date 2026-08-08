#include "examples/onemalpsu/checked_aprr24/stationary_dbit.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

#include <cryptoTools/Crypto/AES.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtSender.h>

#include "examples/onemalpsu/silent_code.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

constexpr std::uint64_t kDbitHashDomain = 0x444249545f46335fULL;

std::size_t CandidateCount(std::size_t count) {
  if (count >
      (std::numeric_limits<std::size_t>::max() - 256) / 3 * 2) {
    throw std::overflow_error("stationary dBit request is too large");
  }
  // A candidate is retained with probability 2/3.  The 3/2 leading term is
  // optimal; the square-root margin makes a shortage negligible without the
  // 33% waste of a fixed 2x pool at the target scale.
  if (count == 0) {
    return 0;
  }
  const std::size_t margin = static_cast<std::size_t>(
      std::ceil(12.0 * std::sqrt(static_cast<double>(count))));
  return count + (count + 1) / 2 + margin + 128;
}

osuCrypto::block HashTweak(const osuCrypto::block& session_id,
                           std::size_t coordinate) {
  return session_id ^
         osuCrypto::block(static_cast<std::uint64_t>(coordinate),
                          kDbitHashDomain);
}

F3 HashToF3(const osuCrypto::block& seed,
            const osuCrypto::block& session_id, std::size_t coordinate) {
  osuCrypto::block block = osuCrypto::mAesFixedKey.TmmoHashBlock(
      seed, HashTweak(session_id, coordinate));
  const auto bytes = block.get<std::uint8_t>();
  for (std::size_t i = 0; i < sizeof(block); ++i) {
    if (bytes[i] < 255) {
      return F3{static_cast<std::uint8_t>(bytes[i] % 3)};
    }
  }
  throw std::runtime_error("stationary dBit F3 rejection sampler exhausted");
}

std::vector<std::uint8_t> PackRetained(
    const std::vector<std::uint8_t>& retained) {
  std::vector<std::uint8_t> packed((retained.size() + 7) / 8, 0);
  for (std::size_t i = 0; i < retained.size(); ++i) {
    packed[i >> 3] |= static_cast<std::uint8_t>(retained[i] << (i & 7));
  }
  return packed;
}

bool IsRetained(const std::vector<std::uint8_t>& packed,
                std::size_t index) {
  return ((packed[index >> 3] >> (index & 7)) & 1U) != 0;
}

}  // namespace

struct StationaryDbitReceiverSession::Impl {
  osuCrypto::SilentOtExtReceiver cot;
  std::size_t configured_capacity = 0;
  bool initialized = false;
  osuCrypto::block session_id = osuCrypto::ZeroBlock;
  std::size_t candidate_offset = 0;
};

StationaryDbitReceiverSession::StationaryDbitReceiverSession()
    : impl_(std::make_unique<Impl>()) {}
StationaryDbitReceiverSession::~StationaryDbitReceiverSession() = default;
StationaryDbitReceiverSession::StationaryDbitReceiverSession(
    StationaryDbitReceiverSession&&) noexcept = default;
StationaryDbitReceiverSession& StationaryDbitReceiverSession::operator=(
    StationaryDbitReceiverSession&&) noexcept = default;

macoro::task<StationaryDbitReceiverOutput>
StationaryDbitReceiverSession::Generate(std::size_t count,
                                        osuCrypto::PRNG& prng,
                                        coproto::Socket& socket) {
  StationaryDbitReceiverOutput output;
  if (!impl_->initialized) {
    co_await socket.recv(impl_->session_id);
    impl_->initialized = true;
  }
  if (count == 0) {
    co_return output;
  }

  const std::size_t candidates = CandidateCount(count);
  if (impl_->configured_capacity != candidates) {
    impl_->cot.configure(candidates, 2, 1,
                         osuCrypto::SilentSecType::Malicious,
                         osuCrypto::SdNoiseDistribution::Stationary,
                         SilentCompressionCode());
    impl_->configured_capacity = candidates;
  }
  co_await impl_->cot.silentReceiveInplace(
      candidates, prng, socket, osuCrypto::ChoiceBitPacking::False);
  if (impl_->cot.mA.size() != candidates ||
      impl_->cot.mC.size() != candidates) {
    throw std::runtime_error("bad Stationary-COT receiver output for dBits");
  }

  std::vector<std::uint8_t> retained((candidates + 7) / 8);
  co_await socket.recv(retained);
  if (retained.size() != (candidates + 7) / 8) {
    throw std::runtime_error("bad stationary dBit retained bitmap");
  }

  output.bit.resize(count);
  output.bit_tag.reserve(count);
  output.trit.reserve(count);
  std::size_t out = 0;
  for (std::size_t i = 0; i < candidates && out < count; ++i) {
    if (!IsRetained(retained, i)) {
      continue;
    }
    const bool choice = impl_->cot.mC[i] != 0;
    output.bit[out] = choice;
    output.bit_tag.push_back(impl_->cot.mA[i]);
    output.trit.push_back(
        -HashToF3(impl_->cot.mA[i], impl_->session_id,
                  impl_->candidate_offset + i));
    ++out;
  }
  if (out != count) {
    throw std::runtime_error("stationary dBit candidate pool exhausted");
  }
  impl_->cot.mC.clear();
  impl_->cot.mA.clear();
  impl_->candidate_offset += candidates;
  co_return output;
}

struct StationaryDbitSenderSession::Impl {
  explicit Impl(osuCrypto::PRNG& prng) {
    do {
      delta = prng.get<osuCrypto::block>();
    } while (delta == osuCrypto::ZeroBlock);
    session_id = prng.get<osuCrypto::block>();
  }

  osuCrypto::SilentOtExtSender cot;
  std::size_t configured_capacity = 0;
  bool initialized = false;
  osuCrypto::block session_id = osuCrypto::ZeroBlock;
  osuCrypto::block delta = osuCrypto::ZeroBlock;
  std::size_t candidate_offset = 0;
};

StationaryDbitSenderSession::StationaryDbitSenderSession(
    osuCrypto::PRNG& prng)
    : impl_(std::make_unique<Impl>(prng)) {}
StationaryDbitSenderSession::~StationaryDbitSenderSession() = default;
StationaryDbitSenderSession::StationaryDbitSenderSession(
    StationaryDbitSenderSession&&) noexcept = default;
StationaryDbitSenderSession& StationaryDbitSenderSession::operator=(
    StationaryDbitSenderSession&&) noexcept = default;

macoro::task<StationaryDbitSenderOutput>
StationaryDbitSenderSession::Generate(std::size_t count,
                                      osuCrypto::PRNG& prng,
                                      coproto::Socket& socket) {
  StationaryDbitSenderOutput output;
  output.bit_delta = impl_->delta;
  if (!impl_->initialized) {
    co_await socket.send(impl_->session_id);
    impl_->initialized = true;
  }
  if (count == 0) {
    co_return output;
  }

  const std::size_t candidates = CandidateCount(count);
  if (impl_->configured_capacity != candidates) {
    impl_->cot.configure(candidates, 2, 1,
                         osuCrypto::SilentSecType::Malicious,
                         osuCrypto::SdNoiseDistribution::Stationary,
                         SilentCompressionCode());
    impl_->configured_capacity = candidates;
  }
  co_await impl_->cot.silentSendInplace(impl_->delta, candidates, prng,
                                       socket);
  if (impl_->cot.mB.size() != candidates) {
    throw std::runtime_error("bad Stationary-COT sender output for dBits");
  }

  std::vector<std::uint8_t> keep(candidates, 0);
  output.bit.resize(count);
  output.bit_key.reserve(count);
  output.trit.reserve(count);
  std::size_t out = 0;
  for (std::size_t i = 0; i < candidates; ++i) {
    const F3 m0 = HashToF3(impl_->cot.mB[i], impl_->session_id,
                           impl_->candidate_offset + i);
    const F3 m1 = HashToF3(impl_->cot.mB[i] ^ impl_->delta,
                           impl_->session_id,
                           impl_->candidate_offset + i);
    if (m0 == m1) {
      continue;
    }
    keep[i] = 1;
    if (out < count) {
      const bool orientation = m1 == m0 + F3::One();
      output.bit[out] = orientation;
      output.bit_key.push_back(impl_->cot.mB[i]);
      output.trit.push_back(orientation ? m1 : m0);
      ++out;
    }
  }
  if (out != count) {
    throw std::runtime_error("stationary dBit candidate pool exhausted");
  }
  co_await socket.send(PackRetained(keep));
  impl_->cot.mB.clear();
  impl_->candidate_offset += candidates;
  co_return output;
}

}  // namespace examples::onemalpsu::checked_aprr24
