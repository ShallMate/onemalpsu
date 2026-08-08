#pragma once

#include <cstddef>
#include <memory>
#include <vector>

#include <cryptoTools/Crypto/PRNG.h>
#include <coproto/Socket/Socket.h>
#include <macoro/task.h>

#include "examples/onemalpsu/checked_aprr24/f3.h"
#include "examples/onemalpsu/checked_aprr24/f64t.h"

namespace examples::onemalpsu::checked_aprr24 {

// Base-field FCom used by the packed F2/F3 consistency compiler.  Unlike
// PackedFCom, this class authenticates one F3 element per VOLE coordinate.
// Corrections are radix-3 packed (five trits per byte).
struct F3FComProver {
  std::vector<F3> value;
  std::vector<F64t> tag;
};

struct F3FComVerifier {
  F64t delta;
  std::vector<F64t> key;
};

class F3FComProverSession {
 public:
  F3FComProverSession(osuCrypto::PRNG& prng, coproto::Socket& socket);
  ~F3FComProverSession();
  F3FComProverSession(F3FComProverSession&&) noexcept;
  F3FComProverSession& operator=(F3FComProverSession&&) noexcept;
  F3FComProverSession(const F3FComProverSession&) = delete;
  F3FComProverSession& operator=(const F3FComProverSession&) = delete;

  macoro::task<F3FComProver> Commit(std::vector<F3> values);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class F3FComVerifierSession {
 public:
  F3FComVerifierSession(osuCrypto::PRNG& prng, coproto::Socket& socket);
  F3FComVerifierSession(osuCrypto::PRNG& prng, coproto::Socket& socket,
                        const F64t& delta);
  ~F3FComVerifierSession();
  F3FComVerifierSession(F3FComVerifierSession&&) noexcept;
  F3FComVerifierSession& operator=(F3FComVerifierSession&&) noexcept;
  F3FComVerifierSession(const F3FComVerifierSession&) = delete;
  F3FComVerifierSession& operator=(const F3FComVerifierSession&) = delete;

  const F64t& delta() const;
  macoro::task<F3FComVerifier> Commit(std::size_t count);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace examples::onemalpsu::checked_aprr24
