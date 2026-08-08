#pragma once

#include <cstddef>
#include <memory>

#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Common/block.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <coproto/Socket/Socket.h>
#include <macoro/task.h>

#include "examples/onemalpsu/checked_aprr24/packed_fcom.h"

namespace examples::onemalpsu::checked_aprr24 {

// Checked APRR24 modulus conversion over a physical random 1-out-of-3 OT.
// P1 owns authenticated u1 and receives out1; P2 owns u2 and receives out2.
// The result satisfies out1 XOR out2 = mu(u1 + u2), coordinate-wise.
class CheckedMod3OtReceiverSession {
 public:
  explicit CheckedMod3OtReceiverSession(const oc::block& session_id);
  ~CheckedMod3OtReceiverSession();
  CheckedMod3OtReceiverSession(CheckedMod3OtReceiverSession&&) noexcept;
  CheckedMod3OtReceiverSession& operator=(
      CheckedMod3OtReceiverSession&&) noexcept;
  CheckedMod3OtReceiverSession(const CheckedMod3OtReceiverSession&) = delete;
  CheckedMod3OtReceiverSession& operator=(
      const CheckedMod3OtReceiverSession&) = delete;

  macoro::task<> Convert(PackedFComProver authenticated_u1,
                         std::size_t rows, std::size_t item_count,
                         oc::MatrixView<oc::block> out1,
                         osuCrypto::PRNG& prng, coproto::Socket& socket);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

class CheckedMod3OtSenderSession {
 public:
  CheckedMod3OtSenderSession(const F82t& delta,
                             const oc::block& session_id);
  ~CheckedMod3OtSenderSession();
  CheckedMod3OtSenderSession(CheckedMod3OtSenderSession&&) noexcept;
  CheckedMod3OtSenderSession& operator=(
      CheckedMod3OtSenderSession&&) noexcept;
  CheckedMod3OtSenderSession(const CheckedMod3OtSenderSession&) = delete;
  CheckedMod3OtSenderSession& operator=(const CheckedMod3OtSenderSession&) =
      delete;

  macoro::task<> Convert(PackedFComVerifier authenticated_u1,
                         oc::MatrixView<const oc::block> u2_lsb,
                         oc::MatrixView<const oc::block> u2_msb,
                         std::size_t item_count,
                         oc::MatrixView<oc::block> out2,
                         osuCrypto::PRNG& prng, coproto::Socket& socket);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace examples::onemalpsu::checked_aprr24
