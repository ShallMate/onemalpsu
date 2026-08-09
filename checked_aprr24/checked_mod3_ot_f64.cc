#include "examples/onemalpsu/checked_aprr24/checked_mod3_ot_f64.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

#include <secure-join/CorGenerator/Correlations.h>
#include <secure-join/Prf/mod3.h>

#include "examples/onemalpsu/checked_aprr24/packed_f64_fcom.h"

namespace examples::onemalpsu::checked_aprr24 {
namespace {

std::size_t Columns(std::size_t item_count) {
  return (item_count + 127) / 128;
}

std::size_t Groups(std::size_t item_count) {
  return (item_count + 63) / 64;
}

std::uint64_t Word(const oc::block& value, std::size_t half) {
  return value.get<std::uint64_t>(half);
}

std::vector<F64t> PackMatrix(const oc::Matrix<oc::block>& lsb,
                             const oc::Matrix<oc::block>& msb,
                             std::size_t item_count) {
  const std::size_t groups = Groups(item_count);
  std::vector<F64t> packed(lsb.rows() * groups);
  for (std::size_t row = 0; row < lsb.rows(); ++row) {
    for (std::size_t group = 0; group < groups; ++group) {
      const std::size_t column = group >> 1;
      const std::size_t half = group & 1U;
      packed[row * groups + group] =
          F64t{Word(msb(row, column), half), Word(lsb(row, column), half)};
    }
  }
  return packed;
}

std::vector<F64t> PackPhysicalTrits(
    const std::vector<oc::block>& choice_lsb,
    const std::vector<oc::block>& choice_msb, std::size_t rows,
    std::size_t item_count) {
  const std::size_t cols = Columns(item_count);
  const std::size_t groups = Groups(item_count);
  std::vector<F64t> packed(rows * groups);
  for (std::size_t row = 0; row < rows; ++row) {
    for (std::size_t group = 0; group < groups; ++group) {
      const std::size_t column = group >> 1;
      const std::size_t half = group & 1U;
      const std::uint64_t low =
          Word(choice_lsb[row * cols + column], half);
      const std::uint64_t high =
          Word(choice_msb[row * cols + column], half);
      packed[row * groups + group] = F64t{high & ~low, low & ~high};
    }
  }
  return packed;
}

void UnpackMatrix(const std::vector<F64t>& packed, std::size_t rows,
                  std::size_t item_count, oc::Matrix<oc::block>& lsb,
                  oc::Matrix<oc::block>& msb) {
  const std::size_t cols = Columns(item_count);
  const std::size_t groups = Groups(item_count);
  lsb.resize(rows, cols);
  msb.resize(rows, cols);
  std::fill(lsb.data(), lsb.data() + lsb.size(), oc::ZeroBlock);
  std::fill(msb.data(), msb.data() + msb.size(), oc::ZeroBlock);
  for (std::size_t row = 0; row < rows; ++row) {
    for (std::size_t group = 0; group < groups; ++group) {
      const std::size_t column = group >> 1;
      const std::size_t half = group & 1U;
      auto low_words = lsb(row, column).get<std::uint64_t>();
      auto high_words = msb(row, column).get<std::uint64_t>();
      low_words[half] = packed[row * groups + group].lsb;
      high_words[half] = packed[row * groups + group].msb;
      lsb(row, column) = oc::block(low_words);
      msb(row, column) = oc::block(high_words);
    }
  }
}

macoro::task<> ReceiveF4Correlations(
    secJoin::Request<secJoin::F4BitOtRecv>& request,
    std::size_t block_count, std::vector<oc::block>& selected,
    std::vector<oc::block>& choice_lsb,
    std::vector<oc::block>& choice_msb) {
  selected.resize(block_count);
  choice_lsb.resize(block_count);
  choice_msb.resize(block_count);
  std::size_t offset = 0;
  while (offset < block_count) {
    secJoin::F4BitOtRecv batch;
    co_await request.get(batch);
    const std::size_t count =
        std::min<std::size_t>(batch.mOts.size(), block_count - offset);
    std::memcpy(selected.data() + offset, batch.mOts.data(),
                count * sizeof(oc::block));
    std::memcpy(choice_lsb.data() + offset, batch.mChoiceLsb.data(),
                count * sizeof(oc::block));
    std::memcpy(choice_msb.data() + offset, batch.mChoiceMsb.data(),
                count * sizeof(oc::block));
    offset += count;
  }
}

macoro::task<> SendF4Correlations(
    secJoin::Request<secJoin::F4BitOtSend>& request,
    std::size_t block_count,
    std::array<std::vector<oc::block>, 4>& pads) {
  for (auto& branch : pads) {
    branch.resize(block_count);
  }
  std::size_t offset = 0;
  while (offset < block_count) {
    secJoin::F4BitOtSend batch;
    co_await request.get(batch);
    const std::size_t count =
        std::min<std::size_t>(batch.mOts[0].size(), block_count - offset);
    for (std::size_t branch = 0; branch < 4; ++branch) {
      std::memcpy(pads[branch].data() + offset,
                  batch.mOts[branch].data(), count * sizeof(oc::block));
    }
    offset += count;
  }
}

oc::block Truth(const oc::block& lhs_lsb, const oc::block& lhs_msb,
                const oc::block& rhs_lsb, const oc::block& rhs_msb) {
  oc::block sum_lsb;
  oc::block sum_msb;
  secJoin::mod3Add(sum_msb, sum_lsb, lhs_msb, lhs_lsb, rhs_msb,
                   rhs_lsb);
  return sum_lsb & ~sum_msb;
}

}  // namespace

macoro::task<> ConvertMod3F64Receiver(
    secJoin::AltModWPrfReceiver& receiver,
    const oc::Matrix<oc::block>& input_lsb,
    const oc::Matrix<oc::block>& input_msb, std::size_t item_count,
    oc::Matrix<oc::block>& output, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  const std::size_t rows = input_lsb.rows();
  const std::size_t cols = Columns(item_count);
  const std::size_t block_count = rows * cols;

  std::vector<oc::block> selected;
  std::vector<oc::block> choice_lsb;
  std::vector<oc::block> choice_msb;
  co_await ReceiveF4Correlations(receiver.mMod2F4Req, block_count, selected,
                                 choice_lsb, choice_msb);

  PackedF64ProverSession fcom(prng, socket);
  auto authenticated_u1 =
      co_await fcom.Commit(PackMatrix(input_lsb, input_msb, item_count));
  auto authenticated_rho = co_await fcom.Commit(
      PackPhysicalTrits(choice_lsb, choice_msb, rows, item_count));
  SubtractInPlace(authenticated_u1, authenticated_rho);
  co_await OpenPackedF64Prover(authenticated_u1, socket);

  std::vector<oc::block> tables(3 * block_count);
  co_await socket.recv(tables);
  output.resize(rows, cols);
  for (std::size_t i = 0; i < block_count; ++i) {
    const oc::block low = choice_lsb[i];
    const oc::block high = choice_msb[i];
    const oc::block branch1 = low & ~high;
    const oc::block branch2 = high & ~low;
    const oc::block branch3 = low & high;
    output.data()[i] = selected[i] ^ (tables[i] & branch1) ^
                       (tables[block_count + i] & branch2) ^
                       (tables[2 * block_count + i] & branch3);
  }
}

macoro::task<> ConvertMod3F64Sender(
    secJoin::AltModWPrfSender& sender,
    const oc::Matrix<oc::block>& input_lsb,
    const oc::Matrix<oc::block>& input_msb, std::size_t item_count,
    oc::Matrix<oc::block>& output, osuCrypto::PRNG& prng,
    coproto::Socket& socket) {
  const std::size_t rows = input_lsb.rows();
  const std::size_t cols = Columns(item_count);
  const std::size_t block_count = rows * cols;
  const std::size_t group_count = rows * Groups(item_count);

  std::array<std::vector<oc::block>, 4> pads;
  co_await SendF4Correlations(sender.mMod2F4Req, block_count, pads);

  PackedF64VerifierSession fcom(prng, socket);
  auto authenticated_u1 = co_await fcom.Commit(group_count);
  auto authenticated_rho = co_await fcom.Commit(group_count);
  SubtractInPlace(authenticated_u1, authenticated_rho);
  const auto eta =
      co_await OpenPackedF64Verifier(authenticated_u1, prng, socket);

  oc::Matrix<oc::block> eta_lsb;
  oc::Matrix<oc::block> eta_msb;
  UnpackMatrix(eta, rows, item_count, eta_lsb, eta_msb);

  output.resize(rows, cols);
  std::vector<oc::block> tables(3 * block_count);
  for (std::size_t i = 0; i < block_count; ++i) {
    const oc::block e0 = eta_lsb.data()[i];
    const oc::block e1 = eta_msb.data()[i];
    const oc::block peer0 = input_lsb.data()[i];
    const oc::block peer1 = input_msb.data()[i];

    const oc::block truth0 = Truth(e0, e1, peer0, peer1);
    oc::block plus1_lsb;
    oc::block plus1_msb;
    secJoin::mod3Add(plus1_msb, plus1_lsb, e1, e0, oc::OneBlock);
    const oc::block truth1 = Truth(plus1_lsb, plus1_msb, peer0, peer1);
    oc::block plus2_lsb;
    oc::block plus2_msb;
    secJoin::mod3Add(plus2_msb, plus2_lsb, e1, e0, oc::OneBlock,
                     oc::ZeroBlock);
    const oc::block truth2 = Truth(plus2_lsb, plus2_msb, peer0, peer1);

    const oc::block sender_share = truth0 ^ pads[0][i];
    output.data()[i] = sender_share;
    tables[i] = truth1 ^ sender_share ^ pads[1][i];
    tables[block_count + i] = truth2 ^ sender_share ^ pads[2][i];
    tables[2 * block_count + i] = truth0 ^ sender_share ^ pads[3][i];
  }
  co_await socket.send(std::move(tables));
}

}  // namespace examples::onemalpsu::checked_aprr24
