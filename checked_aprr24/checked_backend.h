#pragma once

#include <cstddef>

#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Common/block.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <coproto/Socket/Socket.h>
#include <macoro/task.h>
#include <secure-join/Prf/AltModPrfProto.h>

namespace examples::onemalpsu::checked_aprr24 {

macoro::task<> ReceiverInputCorrection(
    secJoin::AltModWPrfReceiver& receiver,
    oc::span<const oc::block> inputs,
    const oc::Matrix<oc::block>& expanded_inputs,
    oc::Matrix<oc::block>& output_lsb,
    oc::Matrix<oc::block>& output_msb, osuCrypto::PRNG& prng,
    coproto::Socket& socket);

macoro::task<> SenderInputCorrection(
    secJoin::AltModWPrfSender& sender, std::size_t item_count,
    oc::Matrix<oc::block>& output_lsb,
    oc::Matrix<oc::block>& output_msb, coproto::Socket& socket);

macoro::task<> ReceiverCommittedModulusConversion(
    secJoin::AltModWPrfReceiver& receiver,
    const oc::Matrix<oc::block>& input_lsb,
    const oc::Matrix<oc::block>& input_msb, std::size_t item_count,
    oc::Matrix<oc::block>& output, osuCrypto::PRNG& prng,
    coproto::Socket& socket);

macoro::task<> SenderCommittedModulusConversion(
    secJoin::AltModWPrfSender& sender,
    const oc::Matrix<oc::block>& input_lsb,
    const oc::Matrix<oc::block>& input_msb, std::size_t item_count,
    oc::Matrix<oc::block>& output, osuCrypto::PRNG& prng,
    coproto::Socket& socket);

}  // namespace examples::onemalpsu::checked_aprr24
