#include "examples/onemalpsu/checked_aprr24/checked_backend.h"

#include <algorithm>
#include <stdexcept>
#include <vector>

#include <cryptoTools/Common/BitIterator.h>
#include <secure-join/Prf/AltModPrf.h>
#include <secure-join/Prf/mod3.h>

#include "examples/onemalpsu/checked_aprr24/checked_mod3_ot_f64.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

void NegateWhere(oc::Matrix<oc::block>& lsb,
                 oc::Matrix<oc::block>& msb,
                 const oc::Matrix<oc::block>& selector) {
  for (std::size_t row = 0; row < lsb.rows(); ++row) {
    for (std::size_t column = 0; column < lsb.cols(); ++column) {
      const oc::block mask = selector(row, column);
      const oc::block low = lsb(row, column);
      const oc::block high = msb(row, column);
      lsb(row, column) = (low & ~mask) | (high & mask);
      msb(row, column) = (high & ~mask) | (low & mask);
    }
  }
}

void ApplySenderAffineCorrection(
    oc::Matrix<oc::block>& lsb, oc::Matrix<oc::block>& msb,
    const oc::Matrix<oc::block>& expanded_delta,
    const secJoin::AltModPrf::KeyType& key) {
  NegateWhere(lsb, msb, expanded_delta);
  const auto* key_bytes = reinterpret_cast<const oc::u8*>(key.data());
  for (std::size_t row = 0; row < lsb.rows(); ++row) {
    if (((key_bytes[row >> 3] >> (row & 7U)) & 1U) == 0) {
      continue;
    }
    for (std::size_t column = 0; column < lsb.cols(); ++column) {
      secJoin::mod3Add(msb(row, column), lsb(row, column),
                       expanded_delta(row, column));
    }
  }
}

}  // namespace

macoro::task<> ReceiverInputCorrection(
    secJoin::AltModWPrfReceiver& receiver,
    oc::span<const oc::block> inputs,
    const oc::Matrix<oc::block>& expanded_inputs,
    oc::Matrix<oc::block>& output_lsb,
    oc::Matrix<oc::block>& output_msb, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  std::vector<oc::block> omega(inputs.size());
  prng.get(reinterpret_cast<oc::u8*>(omega.data()),
           omega.size() * sizeof(oc::block));

  oc::Matrix<oc::block> expanded_omega(
      secJoin::AltModPrf::KeySize, oc::divCeil(inputs.size(), 128),
      oc::AllocType::Uninitialized);
  secJoin::AltModPrf::expandInput(omega, expanded_omega);

  co_await receiver.mKeyMultSender.mult(expanded_omega, {}, output_lsb,
                                        output_msb, socket);

  std::vector<oc::block> delta(inputs.size());
  for (std::size_t i = 0; i < inputs.size(); ++i) {
    delta[i] = inputs[i] ^ omega[i];
  }
  co_await socket.send(std::move(delta));

  oc::Matrix<oc::block> expanded_delta(
      expanded_inputs.rows(), expanded_inputs.cols(),
      oc::AllocType::Uninitialized);
  for (std::size_t i = 0; i < expanded_inputs.size(); ++i) {
    expanded_delta.data()[i] =
        expanded_inputs.data()[i] ^ expanded_omega.data()[i];
  }
  NegateWhere(output_lsb, output_msb, expanded_delta);
}

macoro::task<> SenderInputCorrection(
    secJoin::AltModWPrfSender& sender, std::size_t item_count,
    oc::Matrix<oc::block>& output_lsb,
    oc::Matrix<oc::block>& output_msb, coproto::Socket& socket) {
  co_await sender.mKeyMultRecver.mult(item_count, output_lsb, output_msb,
                                      socket);

  std::vector<oc::block> delta(item_count);
  co_await socket.recv(delta);
  oc::Matrix<oc::block> expanded_delta(
      secJoin::AltModPrf::KeySize, oc::divCeil(item_count, 128),
      oc::AllocType::Uninitialized);
  secJoin::AltModPrf::expandInput(delta, expanded_delta);
  ApplySenderAffineCorrection(output_lsb, output_msb, expanded_delta,
                              sender.getKey());
}

macoro::task<> ReceiverCommittedModulusConversion(
    secJoin::AltModWPrfReceiver& receiver,
    const oc::Matrix<oc::block>& input_lsb,
    const oc::Matrix<oc::block>& input_msb, std::size_t item_count,
    oc::Matrix<oc::block>& output, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  co_await ConvertMod3F64Receiver(receiver, input_lsb, input_msb, item_count,
                                  output, prng, socket);
}

macoro::task<> SenderCommittedModulusConversion(
    secJoin::AltModWPrfSender& sender,
    const oc::Matrix<oc::block>& input_lsb,
    const oc::Matrix<oc::block>& input_msb, std::size_t item_count,
    oc::Matrix<oc::block>& output, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  co_await ConvertMod3F64Sender(sender, input_lsb, input_msb, item_count,
                                output, prng, socket);
}

}  // namespace examples::onemalpsu::checked_aprr24
