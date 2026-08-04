#pragma once

#include <cstddef>
#include <vector>

#include <cryptoTools/Crypto/PRNG.h>
#include <coproto/Socket/Socket.h>
#include <macoro/task.h>

#include "examples/onemalpsu/checked_aprr24/f82t.h"

namespace examples::onemalpsu::checked_aprr24 {

// Prover (malicious-query party) representation of authenticated packed F3
// values.  Each F82t coefficient is one independent SIMD trit lane.
struct PackedFComProver {
  std::vector<F82t> value;
  std::vector<F82t> tag;
};

// Verifier (key-holder party) representation.  For every coordinate:
//   prover.tag[i] = verifier.key[i] + prover.value[i] * delta.
struct PackedFComVerifier {
  F82t delta;
  std::vector<F82t> key;
};

macoro::task<PackedFComProver> CommitPackedF3Prover(
    const std::vector<F82t>& values, osuCrypto::PRNG& prng,
    coproto::Socket& socket);

macoro::task<PackedFComVerifier> CommitPackedF3Verifier(
    std::size_t count, osuCrypto::PRNG& prng, coproto::Socket& socket);

// Apply SecureJoin's public APRR24 A code to values and authentication state.
// Input vectors are row-major: [row][packed SIMD group].
PackedFComProver EncodeA(PackedFComProver input, std::size_t groups);
PackedFComVerifier EncodeA(PackedFComVerifier input, std::size_t groups);

PackedFComProver Add(const PackedFComProver& lhs,
                     const PackedFComProver& rhs);
PackedFComVerifier Add(const PackedFComVerifier& lhs,
                       const PackedFComVerifier& rhs);
PackedFComProver Subtract(const PackedFComProver& lhs,
                          const PackedFComProver& rhs);
PackedFComVerifier Subtract(const PackedFComVerifier& lhs,
                            const PackedFComVerifier& rhs);

// Multiply every packed value by a public base-field trit (0, 1, or 2).
PackedFComProver ScaleTrit(const PackedFComProver& input,
                          std::uint8_t trit);
PackedFComVerifier ScaleTrit(const PackedFComVerifier& input,
                            std::uint8_t trit);

// Open all packed values and verify them with one F82t random-linear MAC
// check.  Used for eta=u1-rho.
macoro::task<> OpenPackedF3Prover(const PackedFComProver& input,
                                 osuCrypto::PRNG& prng,
                                 coproto::Socket& socket);
macoro::task<std::vector<F82t>> OpenPackedF3Verifier(
    const PackedFComVerifier& input, osuCrypto::PRNG& prng,
    coproto::Socket& socket);

// Verify that the authenticated vector is identically zero without opening
// any nonzero honest value.  Used for role-OT residual audits.
macoro::task<> CheckZeroProver(const PackedFComProver& residual,
                              osuCrypto::PRNG& prng,
                              coproto::Socket& socket);
macoro::task<> CheckZeroVerifier(const PackedFComVerifier& residual,
                                osuCrypto::PRNG& prng,
                                coproto::Socket& socket);

}  // namespace examples::onemalpsu::checked_aprr24
