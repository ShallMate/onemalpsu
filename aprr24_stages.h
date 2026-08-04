#pragma once

#include <functional>
#include <stdexcept>

#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Common/block.h>
#include <secure-join/Prf/AltModPrf.h>
#include <secure-join/Prf/AltModPrfProto.h>

#include "macoro/task.h"

namespace examples::onemalpsu::aprr24 {

using F3ShareMatrix = oc::Matrix<oc::block>;

// The checked protocol keeps the APRR24 evaluator intact.  These overrides
// replace exactly the two correlations which paper.md strengthens:
//
//   G(x) * k sharing --[random-input audit]--> A
//   A output         --[committed-choice audit]--> mu / F4 OT
//
// The raw semi-honest path is still allowed to pass empty hooks.
struct ReceiverCorrelationOverrides {
  // Receives G(x) only on the receiver side and returns the local F3 share of
  // G(x)*k.  The checked implementation uses omega/delta internally and
  // completes its role-OT audit before returning.
  std::function<macoro::task<>(const F3ShareMatrix&, F3ShareMatrix&,
                               F3ShareMatrix&, coproto::Socket&)>
      input_correlation;

  // Receives the local F3 share u_1=A*a' and returns the local Boolean share
  // of mu(u_1+u_2).  The checked implementation binds its physical 1-out-of-4
  // choice, rejects choice 3, opens eta, and verifies it before returning.
  std::function<macoro::task<>(const F3ShareMatrix&, const F3ShareMatrix&,
                               oc::Matrix<oc::block>&, coproto::Socket&)>
      modulus_conversion;
};

struct SenderCorrelationOverrides {
  std::function<macoro::task<>(size_t, F3ShareMatrix&, F3ShareMatrix&,
                               coproto::Socket&)>
      input_correlation;
  std::function<macoro::task<>(const F3ShareMatrix&, const F3ShareMatrix&,
                               oc::Matrix<oc::block>&, coproto::Socket&)>
      modulus_conversion;
};

inline macoro::task<> EvaluateReceiverOnlyInputStages(
    secJoin::AltModWPrfReceiver& receiver, oc::span<const oc::block> x,
    oc::span<oc::block> y, coproto::Socket& sock,
    const ReceiverCorrelationOverrides& overrides = {}) {
  if (receiver.mInputMode != secJoin::AltModPrfInputMode::ReceiverOnly ||
      (receiver.mKeyMode != secJoin::AltModPrfKeyMode::SenderOnly &&
       receiver.mKeyMode != secJoin::AltModPrfKeyMode::Shared)) {
    throw std::runtime_error(
        "staged APRR24 currently requires receiver-only input");
  }
  if (x.size() != receiver.mInputSize || y.size() != receiver.mInputSize) {
    throw std::runtime_error("staged APRR24 receiver input length mismatch");
  }

  F3ShareMatrix expanded(secJoin::AltModPrf::KeySize,
                         oc::divCeil(x.size(), 128),
                         oc::AllocType::Uninitialized);
  secJoin::AltModPrf::expandInput(x, expanded);

  F3ShareMatrix ek_lsb;
  F3ShareMatrix ek_msb;
  if (overrides.input_correlation) {
    co_await overrides.input_correlation(expanded, ek_lsb, ek_msb, sock);
  } else {
    co_await receiver.mKeyMultSender.mult(expanded, {}, ek_lsb, ek_msb, sock);
  }

  F3ShareMatrix u_lsb(secJoin::AltModPrf::MidSize,
                      oc::divCeil(x.size(), 128),
                      oc::AllocType::Uninitialized);
  F3ShareMatrix u_msb(secJoin::AltModPrf::MidSize,
                      oc::divCeil(x.size(), 128),
                      oc::AllocType::Uninitialized);
  secJoin::AltModPrf::mACode.encode(ek_msb, ek_lsb, u_msb, u_lsb);

  oc::Matrix<oc::block> v(secJoin::AltModPrf::MidSize, u_lsb.cols());
  if (overrides.modulus_conversion) {
    co_await overrides.modulus_conversion(u_lsb, u_msb, v, sock);
  } else if (receiver.mUseMod2F4Ot) {
    co_await receiver.mod2OtF4(u_lsb, u_msb, v, sock);
  } else {
    co_await receiver.mod2Ole(u_lsb, u_msb, v, sock);
  }
  secJoin::AltModPrf::compressB(v, y);
  receiver.mInputSize = 0;
}

inline macoro::task<> EvaluateSenderOnlyKeyStages(
    secJoin::AltModWPrfSender& sender, oc::span<oc::block> y,
    coproto::Socket& sock,
    const SenderCorrelationOverrides& overrides = {}) {
  if (sender.mInputMode != secJoin::AltModPrfInputMode::ReceiverOnly ||
      (sender.mKeyMode != secJoin::AltModPrfKeyMode::SenderOnly &&
       sender.mKeyMode != secJoin::AltModPrfKeyMode::Shared)) {
    throw std::runtime_error(
        "staged APRR24 currently requires sender-only key");
  }
  if (y.size() != sender.mInputSize) {
    throw std::runtime_error("staged APRR24 sender output length mismatch");
  }

  F3ShareMatrix ek_lsb;
  F3ShareMatrix ek_msb;
  if (overrides.input_correlation) {
    co_await overrides.input_correlation(y.size(), ek_lsb, ek_msb, sock);
  } else {
    co_await sender.mKeyMultRecver.mult(y.size(), ek_lsb, ek_msb, sock);
  }

  F3ShareMatrix u_lsb(secJoin::AltModPrf::MidSize,
                      oc::divCeil(y.size(), 128),
                      oc::AllocType::Uninitialized);
  F3ShareMatrix u_msb(secJoin::AltModPrf::MidSize,
                      oc::divCeil(y.size(), 128),
                      oc::AllocType::Uninitialized);
  secJoin::AltModPrf::mACode.encode(ek_msb, ek_lsb, u_msb, u_lsb);

  oc::Matrix<oc::block> v(secJoin::AltModPrf::MidSize, u_lsb.cols());
  if (overrides.modulus_conversion) {
    co_await overrides.modulus_conversion(u_lsb, u_msb, v, sock);
  } else if (sender.mUseMod2F4Ot) {
    co_await sender.mod2OtF4(u_lsb, u_msb, v, sock);
  } else {
    co_await sender.mod2Ole(u_lsb, u_msb, v, sock);
  }
  secJoin::AltModPrf::compressB(v, y);
  sender.mInputSize = 0;
}

}  // namespace examples::onemalpsu::aprr24
