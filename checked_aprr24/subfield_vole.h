#pragma once

#include <cstddef>
#include <memory>
#include <vector>

#include <cryptoTools/Crypto/PRNG.h>
#include <libOTe/Tools/Coproto.h>

#include "examples/onemalpsu/checked_aprr24/f3.h"
#include "examples/onemalpsu/checked_aprr24/f82t.h"

namespace examples::onemalpsu::checked_aprr24 {

// P1 receives (rho, tag), P2 receives (key, Delta), with
//   tag_i = key_i + rho_i * Delta, rho_i in F3.
// rho and its tag are derived from the same malicious Stationary Silent-COT
// seed.  One 17-byte correction maps the choice-1 seed into the persistent
// F82t authentication domain.  Sessions retain base correlations across
// chunks, which is critical at n=2^20.
struct AuthenticatedTritReceiverOutput {
  std::vector<F3> value;
  std::vector<F82t> tag;
};

struct AuthenticatedTritSenderOutput {
  F82t delta;
  std::vector<F82t> key;
};

class AuthenticatedTritReceiverSession {
 public:
  AuthenticatedTritReceiverSession();
  ~AuthenticatedTritReceiverSession();
  AuthenticatedTritReceiverSession(AuthenticatedTritReceiverSession&&) noexcept;
  AuthenticatedTritReceiverSession& operator=(
      AuthenticatedTritReceiverSession&&) noexcept;
  AuthenticatedTritReceiverSession(const AuthenticatedTritReceiverSession&) =
      delete;
  AuthenticatedTritReceiverSession& operator=(
      const AuthenticatedTritReceiverSession&) = delete;

  macoro::task<AuthenticatedTritReceiverOutput> Generate(
      std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class AuthenticatedTritSenderSession {
 public:
  explicit AuthenticatedTritSenderSession(osuCrypto::PRNG& prng);
  explicit AuthenticatedTritSenderSession(const F82t& delta);
  ~AuthenticatedTritSenderSession();
  AuthenticatedTritSenderSession(AuthenticatedTritSenderSession&&) noexcept;
  AuthenticatedTritSenderSession& operator=(
      AuthenticatedTritSenderSession&&) noexcept;
  AuthenticatedTritSenderSession(const AuthenticatedTritSenderSession&) =
      delete;
  AuthenticatedTritSenderSession& operator=(
      const AuthenticatedTritSenderSession&) = delete;

  const F82t& delta() const;
  macoro::task<AuthenticatedTritSenderOutput> Generate(
      std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace examples::onemalpsu::checked_aprr24
