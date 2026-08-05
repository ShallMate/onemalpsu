#include <cstddef>
#include <iostream>
#include <stdexcept>

#include <coproto/Socket/LocalAsyncSock.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <macoro/sync_wait.h>
#include <macoro/when_all.h>

#include "examples/onemalpsu/checked_aprr24/active_vole.h"
#include "examples/onemalpsu/checked_aprr24/packed_fcom.h"

namespace checked = examples::onemalpsu::checked_aprr24;

namespace {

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

}  // namespace

int main() {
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

  std::cout << "checked F82t VOLE/FCom persistent smoke passed\n";
  return 0;
}
