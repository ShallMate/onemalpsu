#pragma once

#include <cstddef>

#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <coproto/Socket/Socket.h>
#include <macoro/task.h>
#include <secure-join/Prf/AltModPrfProto.h>

namespace examples::onemalpsu::checked_aprr24 {

macoro::task<> ConvertMod3F64Receiver(
    secJoin::AltModWPrfReceiver& receiver,
    const oc::Matrix<oc::block>& input_lsb,
    const oc::Matrix<oc::block>& input_msb, std::size_t item_count,
    oc::Matrix<oc::block>& output, osuCrypto::PRNG& prng,
    coproto::Socket& socket);

macoro::task<> ConvertMod3F64Sender(
    secJoin::AltModWPrfSender& sender,
    const oc::Matrix<oc::block>& input_lsb,
    const oc::Matrix<oc::block>& input_msb, std::size_t item_count,
    oc::Matrix<oc::block>& output, osuCrypto::PRNG& prng,
    coproto::Socket& socket);

}  // namespace examples::onemalpsu::checked_aprr24
