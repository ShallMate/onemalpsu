#pragma once

#include <cstddef>
#include <memory>
#include <vector>

#include <cryptoTools/Crypto/PRNG.h>
#include <coproto/Socket/Socket.h>
#include <macoro/task.h>

#include "examples/onemalpsu/checked_aprr24/f64t.h"

namespace examples::onemalpsu::checked_aprr24 {

struct PackedF64Prover {
  std::vector<F64t> value;
  std::vector<F64t> tag;
};

struct PackedF64Verifier {
  F64t delta = F64t::Zero();
  std::vector<F64t> key;
};

class PackedF64ProverSession {
 public:
  PackedF64ProverSession(osuCrypto::PRNG& prng, coproto::Socket& socket);
  ~PackedF64ProverSession();
  PackedF64ProverSession(PackedF64ProverSession&&) noexcept;
  PackedF64ProverSession& operator=(PackedF64ProverSession&&) noexcept;

  macoro::task<PackedF64Prover> Commit(std::vector<F64t> values);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class PackedF64VerifierSession {
 public:
  PackedF64VerifierSession(osuCrypto::PRNG& prng, coproto::Socket& socket);
  ~PackedF64VerifierSession();
  PackedF64VerifierSession(PackedF64VerifierSession&&) noexcept;
  PackedF64VerifierSession& operator=(PackedF64VerifierSession&&) noexcept;

  const F64t& delta() const;
  macoro::task<PackedF64Verifier> Commit(std::size_t count);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

void SubtractInPlace(PackedF64Prover& lhs,
                     const PackedF64Prover& rhs);
void SubtractInPlace(PackedF64Verifier& lhs,
                     const PackedF64Verifier& rhs);

macoro::task<> OpenPackedF64Prover(const PackedF64Prover& input,
                                   coproto::Socket& socket);
macoro::task<std::vector<F64t>> OpenPackedF64Verifier(
    const PackedF64Verifier& input, osuCrypto::PRNG& prng,
    coproto::Socket& socket);

}  // namespace examples::onemalpsu::checked_aprr24
