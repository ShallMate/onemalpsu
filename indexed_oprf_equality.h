#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "examples/onemalpsu/oprf.h"
#include "yacl/base/int128.h"
#include "yacl/link/context.h"

namespace examples::onemalpsu::indexed_oprf_equality {

struct Result {
  // Empty on P1. On P2, bit i is one exactly when the received indexed tag
  // matches P2's locally evaluated indexed OPRF value.
  std::vector<uint8_t> equality;
  // Populated by the shared-output entry points. Each tag occupies the low
  // tag_bits of one uint128_t and is compared by the following SSPEQT layer.
  std::vector<uint128_t> local_tags;
  size_t oprf_bytes = 0;
  double time_s = 0;
};

// P1: malicious RsOPRF receiver. local_values are the full 128-bit a_i.
Result RunP1(const std::shared_ptr<yacl::link::Context>& ctx,
             const std::vector<uint128_t>& local_values,
             const std::string& address, size_t tag_bits,
             oprf::OkvsBackend okvs_backend);

// P2: RsOPRF sender. local_values are the full 128-bit b_i. Equality is
// recovered locally and is never returned to P1.
Result RunP2(const std::shared_ptr<yacl::link::Context>& ctx,
             const std::vector<uint128_t>& local_values,
             const std::string& address, size_t tag_bits,
             oprf::OkvsBackend okvs_backend);

// Shared-output mode: hash the full local value together with the fresh
// equality session and global coordinate. The tags stay inside SSPEQT, so no
// equality RsOPRF is needed.
Result RunSharedP1(const std::shared_ptr<yacl::link::Context>& ctx,
                   const std::vector<uint128_t>& local_values,
                   size_t tag_bits);

Result RunSharedP2(const std::shared_ptr<yacl::link::Context>& ctx,
                   const std::vector<uint128_t>& local_values,
                   size_t tag_bits);

}  // namespace examples::onemalpsu::indexed_oprf_equality
