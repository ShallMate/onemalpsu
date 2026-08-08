#pragma once

#include <cstddef>
#include <memory>
#include <vector>

#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <libOTe/Tools/Coproto.h>

#include "examples/onemalpsu/checked_aprr24/f3.h"
#include "examples/onemalpsu/checked_aprr24/f64t.h"

namespace examples::onemalpsu::checked_aprr24 {

// Authenticated shares of random bits represented consistently in F2 and F3.
// P1 is the potentially malicious receiver/prover; P2 holds both MAC keys.
struct F2F3ConsistencyReceiverOutput {
  osuCrypto::BitVector bit;
  std::vector<osuCrypto::block> bit_tag;
  std::vector<F3> trit;
  std::vector<F64t> trit_tag;
};

struct F2F3ConsistencySenderOutput {
  osuCrypto::BitVector bit;
  osuCrypto::block bit_delta = osuCrypto::ZeroBlock;
  std::vector<osuCrypto::block> bit_key;
  std::vector<F3> trit;
  F64t trit_delta = F64t::Zero();
  std::vector<F64t> trit_key;
};

// B=5 cut-and-choose consistency with 40 sacrificed candidates.  Each output
// consumes five Stationary OT-dBit candidates.  F2 openings use a 128-row
// random binary MAC check; all F3 residuals use one GF(3^64) polynomial check.
class F2F3ConsistencyReceiverSession {
 public:
  F2F3ConsistencyReceiverSession(osuCrypto::PRNG& prng,
                                 coproto::Socket& socket);
  ~F2F3ConsistencyReceiverSession();
  F2F3ConsistencyReceiverSession(
      F2F3ConsistencyReceiverSession&&) noexcept;
  F2F3ConsistencyReceiverSession& operator=(
      F2F3ConsistencyReceiverSession&&) noexcept;
  F2F3ConsistencyReceiverSession(
      const F2F3ConsistencyReceiverSession&) = delete;
  F2F3ConsistencyReceiverSession& operator=(
      const F2F3ConsistencyReceiverSession&) = delete;

  macoro::task<F2F3ConsistencyReceiverOutput> Generate(
      std::size_t output_count);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class F2F3ConsistencySenderSession {
 public:
  F2F3ConsistencySenderSession(osuCrypto::PRNG& prng,
                               coproto::Socket& socket);
  ~F2F3ConsistencySenderSession();
  F2F3ConsistencySenderSession(F2F3ConsistencySenderSession&&) noexcept;
  F2F3ConsistencySenderSession& operator=(
      F2F3ConsistencySenderSession&&) noexcept;
  F2F3ConsistencySenderSession(const F2F3ConsistencySenderSession&) = delete;
  F2F3ConsistencySenderSession& operator=(
      const F2F3ConsistencySenderSession&) = delete;

  macoro::task<F2F3ConsistencySenderOutput> Generate(
      std::size_t output_count);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace examples::onemalpsu::checked_aprr24
