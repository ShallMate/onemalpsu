#include <chrono>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>

#include <coproto/Socket/LocalAsyncSock.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <macoro/sync_wait.h>
#include <macoro/when_all.h>

#include "examples/onemalpsu/checked_aprr24/active_vole.h"
#include "examples/onemalpsu/checked_aprr24/checked_mod3_ot.h"
#include "examples/onemalpsu/checked_aprr24/f2_f3_consistency.h"
#include "examples/onemalpsu/checked_aprr24/f3_fcom.h"
#include "examples/onemalpsu/checked_aprr24/packed_fcom.h"
#include "examples/onemalpsu/checked_aprr24/packed_f3_matrix.h"
#include "examples/onemalpsu/checked_aprr24/stationary_dbit.h"
#include "examples/onemalpsu/checked_aprr24/subfield_vole.h"

namespace checked = examples::onemalpsu::checked_aprr24;

namespace {

std::size_t EnvSize(const char* name, std::size_t fallback) {
  const char* value = std::getenv(name);
  if (value == nullptr || *value == '\0') {
    return fallback;
  }
  const auto parsed = std::stoull(value);
  if (parsed == 0) {
    throw std::runtime_error(std::string(name) + " must be positive");
  }
  return static_cast<std::size_t>(parsed);
}

void CheckBatch(const checked::F82tVoleReceiverOutput& receiver,
                const checked::F82tVoleSenderOutput& sender,
                std::size_t expected_size) {
  if (receiver.value.size() != expected_size ||
      receiver.tag.size() != expected_size ||
      sender.key.size() != expected_size || sender.delta.IsZero()) {
    throw std::runtime_error("checked F82t VOLE output size mismatch");
  }
  for (std::size_t i = 0; i < expected_size; ++i) {
    if (receiver.tag[i] != sender.key[i] + receiver.value[i] * sender.delta) {
      throw std::runtime_error("checked F82t VOLE relation mismatch");
    }
  }
}

checked::F64t RandomF64(osuCrypto::PRNG& prng) {
  const std::uint64_t lsb = prng.get<std::uint64_t>();
  const std::uint64_t msb = prng.get<std::uint64_t>() & ~lsb;
  return checked::F64t{msb, lsb};
}

checked::F64t ReferenceF64Multiply(const checked::F64t& lhs,
                                   const checked::F64t& rhs) {
  std::array<std::uint8_t, 127> coefficients{};
  for (std::size_t i = 0; i < 64; ++i) {
    const std::uint8_t a = static_cast<std::uint8_t>(
        ((lhs.msb >> i) & 1U) * 2 + ((lhs.lsb >> i) & 1U));
    for (std::size_t j = 0; j < 64; ++j) {
      const std::uint8_t b = static_cast<std::uint8_t>(
          ((rhs.msb >> j) & 1U) * 2 + ((rhs.lsb >> j) & 1U));
      coefficients[i + j] = static_cast<std::uint8_t>(
          (coefficients[i + j] + a * b) % 3);
    }
  }
  for (std::size_t degree = coefficients.size(); degree-- > 64;) {
    const std::uint8_t coefficient = coefficients[degree];
    coefficients[degree] = 0;
    coefficients[degree - 64] = static_cast<std::uint8_t>(
        (coefficients[degree - 64] + coefficient) % 3);
    coefficients[degree - 61] = static_cast<std::uint8_t>(
        (coefficients[degree - 61] + 2 * coefficient) % 3);
  }
  checked::F64t result = checked::F64t::Zero();
  for (std::size_t i = 0; i < 64; ++i) {
    result.lsb |= static_cast<std::uint64_t>(coefficients[i] & 1U) << i;
    result.msb |= static_cast<std::uint64_t>(coefficients[i] >> 1) << i;
  }
  return result;
}

void CheckF64Arithmetic() {
  osuCrypto::PRNG prng(osuCrypto::block(0x6636345f61726974ULL, 40));
  for (std::size_t batch = 0; batch < 128; ++batch) {
    const checked::F64t constant = RandomF64(prng);
    const checked::F64tMulConst multiply(constant);
    std::array<checked::F64t, 8> values{};
    std::array<checked::F64t, 8> products{};
    for (auto& value : values) {
      value = RandomF64(prng);
    }
    multiply.MulBatch8(values.data(), products.data());
    for (std::size_t lane = 0; lane < values.size(); ++lane) {
      const checked::F64t expected =
          ReferenceF64Multiply(values[lane], constant);
      if (values[lane] * constant != expected ||
          multiply.Mul(values[lane]) != expected ||
          products[lane] != expected) {
        throw std::runtime_error("F64t scalar/AVX-512 mismatch");
      }
      const auto decoded = checked::F64t::Decode(values[lane].Encode());
      if (!decoded || *decoded != values[lane]) {
        throw std::runtime_error("F64t canonical encoding mismatch");
      }
    }
  }
}

}  // namespace

int main() {
  CheckF64Arithmetic();
  {
    const std::size_t count =
        EnvSize("ONEMALPSU_CONSISTENCY_SMOKE_COUNT", 1 << 12);
    const std::size_t repeats =
        EnvSize("ONEMALPSU_CONSISTENCY_SMOKE_REPEATS", 1);
    auto sockets = coproto::LocalAsyncSocket::makePair();
    osuCrypto::PRNG receiver_prng(
        osuCrypto::block(0x663266335f726563ULL, 51));
    osuCrypto::PRNG sender_prng(
        osuCrypto::block(0x663266335f73656eULL, 52));
    checked::F2F3ConsistencyReceiverSession receiver(receiver_prng,
                                                       sockets[0]);
    checked::F2F3ConsistencySenderSession sender(sender_prng, sockets[1]);
    for (std::size_t repeat = 0; repeat < repeats; ++repeat) {
      const auto begin = std::chrono::steady_clock::now();
      auto generated = macoro::sync_wait(macoro::when_all_ready(
          receiver.Generate(count), sender.Generate(count)));
      const auto receiver_output = std::get<0>(generated).result();
      const auto sender_output = std::get<1>(generated).result();
      if (receiver_output.bit.size() != count ||
          receiver_output.bit_tag.size() != count ||
          receiver_output.trit.size() != count ||
          receiver_output.trit_tag.size() != count ||
          sender_output.bit.size() != count ||
          sender_output.bit_key.size() != count ||
          sender_output.trit.size() != count ||
          sender_output.trit_key.size() != count) {
        throw std::runtime_error("F2/F3 consistency output size mismatch");
      }
      for (std::size_t i = 0; i < count; ++i) {
        const bool bit = static_cast<bool>(receiver_output.bit[i]) ^
                         static_cast<bool>(sender_output.bit[i]);
        const checked::F3 trit =
            receiver_output.trit[i] + sender_output.trit[i];
        if (trit.value != static_cast<std::uint8_t>(bit) ||
            receiver_output.bit_tag[i] !=
                (sender_output.bit_key[i] ^
                 (receiver_output.bit[i] ? sender_output.bit_delta
                                         : osuCrypto::ZeroBlock)) ||
            receiver_output.trit_tag[i] !=
                sender_output.trit_key[i] +
                    (receiver_output.trit[i].value == 0
                         ? checked::F64t::Zero()
                         : receiver_output.trit[i].value == 1
                               ? sender_output.trit_delta
                               : -sender_output.trit_delta)) {
          throw std::runtime_error("F2/F3 consistency relation mismatch");
        }
      }
      const double seconds =
          std::chrono::duration<double>(std::chrono::steady_clock::now() -
                                       begin)
              .count();
      std::cout << "packed F2/F3 consistency count=" << count
                << ", repeat=" << repeat
                << ", candidates=" << (5 * count + 40)
                << ", seconds=" << seconds << "\n";
    }
  }
  {
    const std::size_t count =
        EnvSize("ONEMALPSU_F3_FCOM_SMOKE_COUNT", 1 << 15);
    const std::size_t repeats =
        EnvSize("ONEMALPSU_F3_FCOM_SMOKE_REPEATS", 1);
    std::vector<checked::F3> values(count);
    for (std::size_t i = 0; i < count; ++i) {
      values[i] = checked::F3{static_cast<std::uint8_t>(i % 3)};
    }
    auto sockets = coproto::LocalAsyncSocket::makePair();
    osuCrypto::PRNG prover_prng(
        osuCrypto::block(0x66335f66636f6d70ULL, 41));
    osuCrypto::PRNG verifier_prng(
        osuCrypto::block(0x66335f66636f6d76ULL, 42));
    checked::F3FComProverSession prover(prover_prng, sockets[0]);
    checked::F3FComVerifierSession verifier(verifier_prng, sockets[1]);
    for (std::size_t repeat = 0; repeat < repeats; ++repeat) {
      const auto begin = std::chrono::steady_clock::now();
      auto committed = macoro::sync_wait(macoro::when_all_ready(
          prover.Commit(values), verifier.Commit(values.size())));
      const auto prover_output = std::get<0>(committed).result();
      const auto verifier_output = std::get<1>(committed).result();
      for (std::size_t i = 0; i < count; ++i) {
        if (prover_output.value[i] != values[i] ||
            prover_output.tag[i] !=
                verifier_output.key[i] +
                    checked::F64t::FromTrit(values[i].value) *
                        verifier_output.delta) {
          throw std::runtime_error("base-F3 FCom commitment mismatch");
        }
      }
      const double seconds =
          std::chrono::duration<double>(std::chrono::steady_clock::now() -
                                       begin)
              .count();
      std::cout << "base-F3 FCom count=" << count
                << ", repeat=" << repeat
                << ", correction_bytes=" << ((count + 4) / 5)
                << ", seconds=" << seconds << "\n";
    }
  }
  {
    const std::size_t count =
        EnvSize("ONEMALPSU_DBIT_SMOKE_COUNT", 1 << 15);
    const auto begin = std::chrono::steady_clock::now();
    auto sockets = coproto::LocalAsyncSocket::makePair();
    osuCrypto::PRNG receiver_prng(
        osuCrypto::block(0x646269745f726563ULL, 31));
    osuCrypto::PRNG sender_prng(
        osuCrypto::block(0x646269745f73656eULL, 32));
    checked::StationaryDbitReceiverSession receiver;
    checked::StationaryDbitSenderSession sender(sender_prng);
    auto correlated = macoro::sync_wait(macoro::when_all_ready(
        receiver.Generate(count, receiver_prng, sockets[0]),
        sender.Generate(count, sender_prng, sockets[1])));
    const auto receiver_output = std::get<0>(correlated).result();
    const auto sender_output = std::get<1>(correlated).result();
    if (receiver_output.bit.size() != count ||
        receiver_output.bit_tag.size() != count ||
        receiver_output.trit.size() != count ||
        sender_output.bit.size() != count ||
        sender_output.bit_key.size() != count ||
        sender_output.trit.size() != count ||
        sender_output.bit_delta == osuCrypto::ZeroBlock) {
      throw std::runtime_error("stationary dBit output size mismatch");
    }
    for (std::size_t i = 0; i < count; ++i) {
      const bool bit = static_cast<bool>(receiver_output.bit[i]) ^
                       static_cast<bool>(sender_output.bit[i]);
      const checked::F3 trit =
          receiver_output.trit[i] + sender_output.trit[i];
      if (trit.value != static_cast<std::uint8_t>(bit) ||
          receiver_output.bit_tag[i] !=
              (sender_output.bit_key[i] ^
               (receiver_output.bit[i] ? sender_output.bit_delta
                                       : osuCrypto::ZeroBlock))) {
        throw std::runtime_error("stationary dBit relation mismatch");
      }
    }
    const double seconds =
        std::chrono::duration<double>(std::chrono::steady_clock::now() -
                                     begin)
            .count();
    std::cout << "stationary dBit count=" << count
              << ", seconds=" << seconds << "\n";
  }
  {
    const std::size_t kRows = EnvSize("ONEMALPSU_MOD3_SMOKE_ROWS", 4);
    const std::size_t kItems = EnvSize("ONEMALPSU_MOD3_SMOKE_ITEMS", 257);
    const auto mod3_begin = std::chrono::steady_clock::now();
    const std::size_t groups = checked::PackedF3Groups(kItems);
    std::vector<checked::F82t> u1(kRows * groups);
    std::vector<checked::F82t> u2(kRows * groups);
    for (std::size_t row = 0; row < kRows; ++row) {
      for (std::size_t group = 0; group < groups; ++group) {
        std::array<std::uint8_t, checked::F82t::kDegree> trits1{};
        std::array<std::uint8_t, checked::F82t::kDegree> trits2{};
        for (std::size_t lane = 0; lane < trits1.size(); ++lane) {
          const std::size_t item = group * trits1.size() + lane;
          if (item < kItems) {
            trits1[lane] = static_cast<std::uint8_t>((row + item) % 3);
            trits2[lane] =
                static_cast<std::uint8_t>((2 * row + item + 1) % 3);
          }
        }
        u1[row * groups + group] = *checked::F82t::FromTrits(trits1);
        u2[row * groups + group] = *checked::F82t::FromTrits(trits2);
      }
    }

    auto sockets = coproto::LocalAsyncSocket::makePair();
    osuCrypto::PRNG receiver_prng(
        osuCrypto::block(0x6d6f64335f726563ULL, 21));
    osuCrypto::PRNG sender_prng(
        osuCrypto::block(0x6d6f64335f73656eULL, 22));
    checked::PackedFComProverSession fcom_receiver(receiver_prng, sockets[0]);
    checked::PackedFComVerifierSession fcom_sender(sender_prng, sockets[1]);
    auto committed = macoro::sync_wait(macoro::when_all_ready(
        fcom_receiver.Commit(u1), fcom_sender.Commit(u1.size())));
    auto auth_u1 = std::get<0>(committed).result();
    auto auth_u1_key = std::get<1>(committed).result();

    oc::Matrix<oc::block> u2_lsb(kRows, (kItems + 127) / 128);
    oc::Matrix<oc::block> u2_msb(kRows, (kItems + 127) / 128);
    checked::UnpackF3Matrix(u2, kRows, kItems, u2_lsb, u2_msb);
    oc::Matrix<oc::block> out1(kRows, (kItems + 127) / 128);
    oc::Matrix<oc::block> out2(kRows, (kItems + 127) / 128);
    const osuCrypto::block session_id(0x6d6f64335f736964ULL, 23);
    checked::CheckedMod3OtReceiverSession mod_receiver(session_id);
    checked::CheckedMod3OtSenderSession mod_sender(auth_u1_key.delta,
                                                   session_id);
    auto converted = macoro::sync_wait(macoro::when_all_ready(
        mod_receiver.Convert(std::move(auth_u1), kRows, kItems, out1,
                             receiver_prng, sockets[0]),
        mod_sender.Convert(std::move(auth_u1_key), u2_lsb, u2_msb, kItems,
                           out2, sender_prng, sockets[1])));
    std::get<0>(converted).result();
    std::get<1>(converted).result();

    const auto u1_trits = [&] {
      std::vector<std::array<std::uint8_t, checked::F82t::kDegree>> unpacked;
      unpacked.reserve(u1.size());
      for (const auto& value : u1) {
        unpacked.push_back(value.ToTrits());
      }
      return unpacked;
    }();
    const auto u2_trits = [&] {
      std::vector<std::array<std::uint8_t, checked::F82t::kDegree>> unpacked;
      unpacked.reserve(u2.size());
      for (const auto& value : u2) {
        unpacked.push_back(value.ToTrits());
      }
      return unpacked;
    }();
    for (std::size_t row = 0; row < kRows; ++row) {
      for (std::size_t item = 0; item < kItems; ++item) {
        const std::size_t group = item / checked::F82t::kDegree;
        const std::size_t lane = item % checked::F82t::kDegree;
        const bool expected =
            ((u1_trits[row * groups + group][lane] +
              u2_trits[row * groups + group][lane]) %
             3) == 1;
        const std::size_t column = item / 128;
        const std::size_t bit = item % 128;
        const bool actual =
            (((out1(row, column) ^ out2(row, column))
                  .get<std::uint64_t>(bit >> 6) >>
              (bit & 63U)) &
             1U) != 0;
        if (actual != expected) {
          throw std::runtime_error("checked modulus conversion mismatch");
        }
      }
    }
    const double mod3_seconds =
        std::chrono::duration<double>(std::chrono::steady_clock::now() -
                                     mod3_begin)
            .count();
    std::cout << "checked mod3 OT rows=" << kRows << ", items=" << kItems
              << ", coordinates=" << (kRows * kItems)
              << ", seconds=" << mod3_seconds << "\n";
  }
  {
    constexpr std::size_t kRows = 3;
    constexpr std::size_t kItems = 257;
    const std::size_t groups = checked::PackedF3Groups(kItems);
    std::vector<checked::F82t> expected(kRows * groups);
    for (std::size_t row = 0; row < kRows; ++row) {
      for (std::size_t group = 0; group < groups; ++group) {
        std::array<std::uint8_t, checked::F82t::kDegree> trits{};
        for (std::size_t lane = 0; lane < trits.size(); ++lane) {
          const std::size_t item = group * trits.size() + lane;
          if (item < kItems) {
            trits[lane] = static_cast<std::uint8_t>((row + item) % 3);
          }
        }
        expected[row * groups + group] =
            *checked::F82t::FromTrits(trits);
      }
    }
    oc::Matrix<oc::block> lsb(kRows, (kItems + 127) / 128);
    oc::Matrix<oc::block> msb(kRows, (kItems + 127) / 128);
    checked::UnpackF3Matrix(expected, kRows, kItems, lsb, msb);
    const auto actual = checked::PackF3Matrix(lsb, msb, kItems);
    if (actual != expected) {
      throw std::runtime_error("packed F3 matrix round trip mismatch");
    }
  }
  {
    auto sockets = coproto::LocalAsyncSocket::makePair();
    osuCrypto::PRNG receiver_prng(
        osuCrypto::block(0x747269745f726563ULL, 11));
    osuCrypto::PRNG sender_prng(
        osuCrypto::block(0x747269745f73656eULL, 12));
    checked::AuthenticatedTritReceiverSession receiver;
    checked::AuthenticatedTritSenderSession sender(sender_prng);
    for (const std::size_t count : {std::size_t{1024}, std::size_t{257}}) {
      auto results = macoro::sync_wait(macoro::when_all_ready(
          receiver.Generate(count, receiver_prng, sockets[0]),
          sender.Generate(count, sender_prng, sockets[1])));
      const auto receiver_output = std::get<0>(results).result();
      const auto sender_output = std::get<1>(results).result();
      if (receiver_output.value.size() != count ||
          receiver_output.tag.size() != count ||
          sender_output.key.size() != count || sender_output.delta.IsZero()) {
        throw std::runtime_error("authenticated-trit VOLE size mismatch");
      }
      for (std::size_t i = 0; i < count; ++i) {
        if (!receiver_output.value[i].IsCanonical() ||
            receiver_output.tag[i] !=
                sender_output.key[i] +
                    checked::F82t::FromTrit(receiver_output.value[i].value) *
                        sender_output.delta) {
          throw std::runtime_error("authenticated-trit VOLE mismatch");
        }
      }
    }
  }
  {
    auto sockets = coproto::LocalAsyncSocket::makePair();
    osuCrypto::PRNG receiver_prng(
        osuCrypto::block(0x7265636569766572ULL, 1));
    osuCrypto::PRNG sender_prng(osuCrypto::block(0x73656e6465720000ULL, 2));
    checked::F82tVoleReceiverSession receiver;
    checked::F82tVoleSenderSession sender(sender_prng);

    for (const std::size_t count : {std::size_t{1024}, std::size_t{257}}) {
      auto results = macoro::sync_wait(macoro::when_all_ready(
          receiver.Generate(count, receiver_prng, sockets[0]),
          sender.Generate(count, sender_prng, sockets[1])));
      const auto receiver_output = std::get<0>(results).result();
      const auto sender_output = std::get<1>(results).result();
      CheckBatch(receiver_output, sender_output, count);
      if (sender_output.delta != sender.delta()) {
        throw std::runtime_error("checked F82t VOLE session delta changed");
      }
    }
  }
  {
    auto sockets = coproto::LocalAsyncSocket::makePair();
    osuCrypto::PRNG prover_prng(osuCrypto::block(0x70726f7665720000ULL, 3));
    osuCrypto::PRNG verifier_prng(
        osuCrypto::block(0x7665726966696572ULL, 4));
    checked::PackedFComProverSession prover(prover_prng, sockets[0]);
    checked::PackedFComVerifierSession verifier(verifier_prng, sockets[1]);
    std::vector<checked::F82t> values(257);
    for (std::size_t i = 0; i < values.size(); ++i) {
      values[i] = checked::F82t::FromTrit(static_cast<std::uint8_t>(i % 3));
    }
    const auto expected = values;
    auto committed = macoro::sync_wait(macoro::when_all_ready(
        prover.Commit(std::move(values)), verifier.Commit(expected.size())));
    auto prover_state = std::get<0>(committed).result();
    auto verifier_state = std::get<1>(committed).result();
    for (std::size_t i = 0; i < expected.size(); ++i) {
      if (!prover_state.value[i].IsCanonical() ||
          !prover_state.tag[i].IsCanonical() ||
          !verifier_state.key[i].IsCanonical() ||
          prover_state.value[i] != expected[i] ||
          prover_state.tag[i] !=
              verifier_state.key[i] + expected[i] * verifier_state.delta) {
        throw std::runtime_error("packed FCom commitment mismatch");
      }
    }

    auto prover_zero = checked::Subtract(prover_state, prover_state);
    auto verifier_zero = checked::Subtract(verifier_state, verifier_state);
    auto checked_zero = macoro::sync_wait(macoro::when_all_ready(
        checked::CheckZeroProver(prover_zero, prover_prng, sockets[0]),
        checked::CheckZeroVerifier(verifier_zero, verifier_prng, sockets[1])));
    std::get<0>(checked_zero).result();
    std::get<1>(checked_zero).result();
    auto opened = macoro::sync_wait(macoro::when_all_ready(
        checked::OpenPackedF3Prover(prover_state, prover_prng, sockets[0]),
        checked::OpenPackedF3Verifier(verifier_state, verifier_prng,
                                      sockets[1])));
    std::get<0>(opened).result();
    if (std::get<1>(opened).result() != expected) {
      throw std::runtime_error("packed FCom opening mismatch");
    }
  }

  std::cout << "checked F82t VOLE/FCom/subfield VOLE smoke passed\n";
  return 0;
}
