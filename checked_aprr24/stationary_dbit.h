#pragma once

#include <cstddef>
#include <memory>
#include <vector>

#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <libOTe/Tools/Coproto.h>

#include "examples/onemalpsu/checked_aprr24/f3.h"

namespace examples::onemalpsu::checked_aprr24 {

// A random value shared consistently in F2 and F3.  P1 is the potentially
// malicious COT receiver.  Its F2 share is authenticated by the selected COT
// seed; P2 holds the corresponding key and the global COT delta.
//
//   p1.bit[i] XOR p2.bit[i] ==
//       p1.trit[i] + p2.trit[i] (mod 3) in {0, 1}
//   p1.bit_tag[i] == p2.bit_key[i] XOR p1.bit[i] * p2.bit_delta
//
// The F3 shares are derived from the same COT seeds using the ABHNS OT-dBit
// orientation rule.  No extension-field correction is sent per output.
struct StationaryDbitReceiverOutput {
  osuCrypto::BitVector bit;
  std::vector<osuCrypto::block> bit_tag;
  std::vector<F3> trit;
};

struct StationaryDbitSenderOutput {
  osuCrypto::BitVector bit;
  osuCrypto::block bit_delta = osuCrypto::ZeroBlock;
  std::vector<osuCrypto::block> bit_key;
  std::vector<F3> trit;
};

class StationaryDbitReceiverSession {
 public:
  StationaryDbitReceiverSession();
  ~StationaryDbitReceiverSession();
  StationaryDbitReceiverSession(StationaryDbitReceiverSession&&) noexcept;
  StationaryDbitReceiverSession& operator=(
      StationaryDbitReceiverSession&&) noexcept;
  StationaryDbitReceiverSession(const StationaryDbitReceiverSession&) =
      delete;
  StationaryDbitReceiverSession& operator=(
      const StationaryDbitReceiverSession&) = delete;

  macoro::task<StationaryDbitReceiverOutput> Generate(
      std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class StationaryDbitSenderSession {
 public:
  explicit StationaryDbitSenderSession(osuCrypto::PRNG& prng);
  ~StationaryDbitSenderSession();
  StationaryDbitSenderSession(StationaryDbitSenderSession&&) noexcept;
  StationaryDbitSenderSession& operator=(
      StationaryDbitSenderSession&&) noexcept;
  StationaryDbitSenderSession(const StationaryDbitSenderSession&) = delete;
  StationaryDbitSenderSession& operator=(
      const StationaryDbitSenderSession&) = delete;

  macoro::task<StationaryDbitSenderOutput> Generate(
      std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace examples::onemalpsu::checked_aprr24
