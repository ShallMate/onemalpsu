#pragma once

#include <cstddef>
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

}  // namespace examples::onemalpsu::checked_aprr24
