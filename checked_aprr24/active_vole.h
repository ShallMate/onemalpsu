#pragma once

#include <cstddef>
#include <memory>
#include <vector>

#include <cryptoTools/Crypto/PRNG.h>
#include <coproto/Socket/Socket.h>
#include <macoro/task.h>

#include "examples/onemalpsu/checked_aprr24/f82t.h"

namespace examples::onemalpsu::checked_aprr24 {

struct F82tVoleReceiverOutput {
  // Random value and its authentication tag.
  std::vector<F82t> value;
  std::vector<F82t> tag;
};

struct F82tVoleSenderOutput {
  // tag[i] = key[i] + value[i] * delta.
  F82t delta;
  std::vector<F82t> key;
};

// One-sided checked Stationary Silent VOLE.  The potentially malicious party
// is Receiver; Sender is honest.  A post-extension field check binds the full
// vector before it can be used as FCom material.
macoro::task<F82tVoleReceiverOutput> ReceiveCheckedF82tVole(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket);

macoro::task<F82tVoleSenderOutput> SendCheckedF82tVole(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket);

class F82tVoleReceiverSession {
 public:
  F82tVoleReceiverSession();
  ~F82tVoleReceiverSession();
  F82tVoleReceiverSession(F82tVoleReceiverSession&&) noexcept;
  F82tVoleReceiverSession& operator=(F82tVoleReceiverSession&&) noexcept;
  F82tVoleReceiverSession(const F82tVoleReceiverSession&) = delete;
  F82tVoleReceiverSession& operator=(const F82tVoleReceiverSession&) = delete;

  macoro::task<F82tVoleReceiverOutput> Generate(
      std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class F82tVoleSenderSession {
 public:
  explicit F82tVoleSenderSession(osuCrypto::PRNG& prng);
  explicit F82tVoleSenderSession(const F82t& delta);
  ~F82tVoleSenderSession();
  F82tVoleSenderSession(F82tVoleSenderSession&&) noexcept;
  F82tVoleSenderSession& operator=(F82tVoleSenderSession&&) noexcept;
  F82tVoleSenderSession(const F82tVoleSenderSession&) = delete;
  F82tVoleSenderSession& operator=(const F82tVoleSenderSession&) = delete;

  const F82t& delta() const;
  macoro::task<F82tVoleSenderOutput> Generate(
      std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace examples::onemalpsu::checked_aprr24
