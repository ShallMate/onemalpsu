#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "coproto/Socket/Socket.h"
#include "cryptoTools/Common/Defines.h"
#include "yacl/base/int128.h"

namespace examples::onemalpsu::active_gmw {

enum class EqualityOutputMode {
  kOpenToP2,
  kXorShared,
};

struct EqualityResult {
  // Set on both parties for kXorShared. Set only on P2 for kOpenToP2.
  std::vector<uint8_t> bits;
};

// A persistent active-equality lane.  The socket, global MAC key and the
// SoftSpoken base-OT state behind Stationary Silent COT are reused across
// batches, while every expanded COT output remains fresh.
class EqualitySession {
 public:
  EqualitySession(int rank, size_t num_threads, coproto::Socket& socket);
  ~EqualitySession();

  EqualitySession(const EqualitySession&) = delete;
  EqualitySession& operator=(const EqualitySession&) = delete;

  EqualityResult Run(const uint128_t* local_input, size_t item_count,
                     size_t bit_width, EqualityOutputMode output_mode,
                     uint64_t batch_id, const std::string& trace_label);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// One-sided actively secure equality for a malicious P1 (rank 0) and an
// honest/semi-honest P2 (rank 1). P1 shares are authenticated with a global
// GF(2^128) MAC key held by P2. Authenticated triples are generated directly
// from malicious Stationary Silent COT; the SSPEQT root is authenticated by
// opening only its difference from a fresh, jointly shared random wire.
EqualityResult RunEquality(int rank, const std::vector<uint128_t>& local_input,
                           size_t bit_width, size_t num_threads,
                           EqualityOutputMode output_mode,
                           coproto::Socket& socket,
                           const std::string& trace_label);

}  // namespace examples::onemalpsu::active_gmw
