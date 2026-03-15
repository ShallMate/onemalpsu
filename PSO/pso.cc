#include "examples/onemalpsu/PSO/pso.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

#include "examples/onemalpsu/ote.h"
#include "yacl/base/byte_container_view.h"
#include "yacl/base/exception.h"
#include "yacl/crypto/rand/rand.h"

namespace examples::onemalpsu::pso {

namespace {

constexpr char kIntersectionOteLabel[] = "onemalpsu_pso_intersection";
constexpr char kCardSumOteLabel[] = "onemalpsu_pso_cardsum";
constexpr char kSecretShareOteLabel[] = "onemalpsu_pso_secret_share";
constexpr char kCardSumFeedbackTag[] = "onemalpsu_pso_cardsum_feedback";
constexpr size_t kCardSumValueBits = 32;
constexpr size_t kCardSumModulusBits = 128;
constexpr uint128_t kCardSumValueMax =
    static_cast<uint128_t>(std::numeric_limits<uint32_t>::max());

struct U128Hash {
  size_t operator()(uint128_t value) const {
    return static_cast<size_t>(value >> 64) ^ static_cast<size_t>(value);
  }
};

struct LinkStatsSnapshot {
  size_t sent_bytes = 0;
  size_t recv_bytes = 0;
};

LinkStatsSnapshot TakeStatsSnapshot(
    const std::shared_ptr<yacl::link::Context>& ctx) {
  auto stats = ctx->GetStats();
  return LinkStatsSnapshot{
      .sent_bytes = stats->sent_bytes.load(),
      .recv_bytes = stats->recv_bytes.load(),
  };
}

size_t TotalBytesDelta(const LinkStatsSnapshot& begin,
                       const LinkStatsSnapshot& end) {
  return (end.sent_bytes - begin.sent_bytes) +
         (end.recv_bytes - begin.recv_bytes);
}

size_t CountOnes(const std::vector<uint8_t>& bits) {
  size_t count = 0;
  for (uint8_t bit : bits) {
    count += (bit & 1U) != 0U;
  }
  return count;
}

PsoExecutionStats MakeStats(const ProtocolResult& mqrpmt_result,
                            size_t ote_bytes, double ote_time_s,
                            double total_time_s) {
  return PsoExecutionStats{
      .mqrpmt_bytes = mqrpmt_result.total_bytes,
      .ote_bytes = ote_bytes,
      .total_bytes = mqrpmt_result.total_bytes + ote_bytes,
      .mqrpmt_time_s = mqrpmt_result.total_time_s,
      .ote_time_s = ote_time_s,
      .total_time_s = total_time_s,
      .party_threads = mqrpmt_result.party_threads,
      .peqt_width_bits = mqrpmt_result.peqt_width_bits,
      .okvs_backend = mqrpmt_result.okvs_backend,
  };
}

uint128_t AddMod(uint128_t lhs, uint128_t rhs, uint128_t modulus) {
  YACL_ENFORCE(modulus != 0, "modulus must be positive");
  lhs %= modulus;
  rhs %= modulus;
  return lhs >= modulus - rhs ? lhs - (modulus - rhs) : lhs + rhs;
}

uint128_t SubMod(uint128_t lhs, uint128_t rhs, uint128_t modulus) {
  YACL_ENFORCE(modulus != 0, "modulus must be positive");
  lhs %= modulus;
  rhs %= modulus;
  return lhs >= rhs ? lhs - rhs : modulus - (rhs - lhs);
}

uint128_t SumMod(const std::vector<uint128_t>& values, uint128_t modulus) {
  uint128_t acc = 0;
  for (uint128_t value : values) {
    acc = AddMod(acc, value, modulus);
  }
  return acc;
}

uint128_t RandomMod(uint128_t modulus) {
  YACL_ENFORCE(modulus != 0, "modulus must be positive");
  return yacl::crypto::FastRandU128() % modulus;
}

void SendUint128Pair(const std::shared_ptr<yacl::link::Context>& ctx,
                     uint128_t first, uint128_t second,
                     const std::string& tag) {
  std::array<uint128_t, 2> payload{first, second};
  ctx->Send(ctx->NextRank(),
            yacl::ByteContainerView(payload.data(),
                                    payload.size() * sizeof(uint128_t)),
            tag);
}

std::array<uint128_t, 2> RecvUint128Pair(
    const std::shared_ptr<yacl::link::Context>& ctx, const std::string& tag) {
  auto buf = ctx->Recv(ctx->PrevRank(), tag);
  YACL_ENFORCE(static_cast<size_t>(buf.size()) == 2 * sizeof(uint128_t),
               "uint128 pair size mismatch, got={}, expect={}", buf.size(),
               2 * sizeof(uint128_t));
  std::array<uint128_t, 2> payload{0, 0};
  std::memcpy(payload.data(), buf.data(), 2 * sizeof(uint128_t));
  return payload;
}

size_t ToSizeTChecked(uint128_t value) {
  const auto max_value = static_cast<uint128_t>(~size_t{0});
  YACL_ENFORCE(value <= max_value, "value does not fit into size_t");
  return static_cast<size_t>(value);
}

std::vector<uint128_t> BuildExpectedIntersection(
    const std::vector<uint128_t>& sender_set,
    const std::vector<uint128_t>& receiver_set) {
  std::unordered_set<uint128_t, U128Hash> receiver_lookup(receiver_set.begin(),
                                                          receiver_set.end());
  std::vector<uint128_t> intersection;
  intersection.reserve(std::min(sender_set.size(), receiver_set.size()));
  for (uint128_t item : sender_set) {
    if (receiver_lookup.contains(item)) {
      intersection.push_back(item);
    }
  }
  return intersection;
}

}  // namespace

uint128_t DefaultCardSumModulus() {
  return (uint128_t{1} << 127) + 1;
}

size_t CardSumValueBits() {
  return kCardSumValueBits;
}

size_t CardSumModulusBits() {
  return kCardSumModulusBits;
}

std::optional<CardinalitySenderResult> RunIntersectionCardinalitySender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options) {
  const auto total_begin = std::chrono::steady_clock::now();
  auto mqrpmt_result =
      RunLinearMqrpmtSender(ctx, sender_set, receiver_size, options);
  if (!mqrpmt_result.has_value()) {
    return std::nullopt;
  }

  const auto total_end = std::chrono::steady_clock::now();
  CardinalitySenderResult result;
  result.stats = MakeStats(*mqrpmt_result, 0, 0,
                           std::chrono::duration<double>(total_end -
                                                         total_begin)
                               .count());
  return result;
}

std::optional<CardinalityReceiverResult> RunIntersectionCardinalityReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options) {
  const auto total_begin = std::chrono::steady_clock::now();
  auto mqrpmt_result =
      RunLinearMqrpmtReceiver(ctx, sender_size, receiver_set, options);
  if (!mqrpmt_result.has_value()) {
    return std::nullopt;
  }

  const auto total_end = std::chrono::steady_clock::now();
  CardinalityReceiverResult result;
  result.intersection_cardinality = CountOnes(mqrpmt_result->membership);
  result.stats = MakeStats(*mqrpmt_result, 0, 0,
                           std::chrono::duration<double>(total_end -
                                                         total_begin)
                               .count());
  return result;
}

std::optional<IntersectionSenderResult> RunIntersectionSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options) {
  const auto total_begin = std::chrono::steady_clock::now();
  auto mqrpmt_result =
      RunLinearMqrpmtSender(ctx, sender_set, receiver_size, options);
  if (!mqrpmt_result.has_value()) {
    return std::nullopt;
  }

  std::vector<std::array<uint128_t, 2>> messages(sender_set.size());
  for (size_t i = 0; i < sender_set.size(); ++i) {
    messages[i] = {0, sender_set[i]};
  }
  auto ote_result =
      ote::RunChosenSenderRole(ctx, messages, kIntersectionOteLabel);

  const auto total_end = std::chrono::steady_clock::now();
  IntersectionSenderResult result;
  result.stats = MakeStats(*mqrpmt_result, ote_result.bytes, ote_result.time_s,
                           std::chrono::duration<double>(total_end -
                                                         total_begin)
                               .count());
  return result;
}

std::optional<IntersectionReceiverResult> RunIntersectionReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options) {
  const auto total_begin = std::chrono::steady_clock::now();
  auto mqrpmt_result =
      RunLinearMqrpmtReceiver(ctx, sender_size, receiver_set, options);
  if (!mqrpmt_result.has_value()) {
    return std::nullopt;
  }

  auto ote_result = ote::RunChosenReceiverRole(ctx, mqrpmt_result->membership,
                                               kIntersectionOteLabel);

  std::vector<uint128_t> intersection;
  intersection.reserve(CountOnes(mqrpmt_result->membership));
  for (size_t i = 0; i < ote_result.values.size(); ++i) {
    if ((mqrpmt_result->membership[i] & 1U) != 0U) {
      intersection.push_back(ote_result.values[i]);
    }
  }

  const auto total_end = std::chrono::steady_clock::now();
  IntersectionReceiverResult result;
  result.intersection = std::move(intersection);
  result.intersection_cardinality = CountOnes(mqrpmt_result->membership);
  result.stats = MakeStats(*mqrpmt_result, ote_result.bytes, ote_result.time_s,
                           std::chrono::duration<double>(total_end -
                                                         total_begin)
                               .count());
  return result;
}

std::optional<CardSumSenderResult> RunCardSumSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set,
    const std::vector<uint128_t>& sender_values, size_t receiver_size,
    uint128_t modulus, const ProtocolOptions& options) {
  YACL_ENFORCE(sender_set.size() == sender_values.size(),
               "sender_set/sender_values size mismatch");
  YACL_ENFORCE(modulus != 0, "modulus must be positive");

  const auto total_begin = std::chrono::steady_clock::now();
  auto mqrpmt_result =
      RunLinearMqrpmtSender(ctx, sender_set, receiver_size, options);
  if (!mqrpmt_result.has_value()) {
    return std::nullopt;
  }

  std::vector<uint128_t> masks(sender_set.size(), 0);
  std::vector<std::array<uint128_t, 2>> messages(sender_set.size());
  for (size_t i = 0; i < sender_set.size(); ++i) {
    YACL_ENFORCE(sender_values[i] <= kCardSumValueMax,
                 "card-sum sender value at index {} exceeds {} bits", i,
                 kCardSumValueBits);
    masks[i] = RandomMod(modulus);
    messages[i][0] = masks[i];
    messages[i][1] = AddMod(masks[i], sender_values[i], modulus);
  }
  const uint128_t mask_sum = SumMod(masks, modulus);

  const auto ote_begin = std::chrono::steady_clock::now();
  auto ote_result = ote::RunChosenSenderRole(ctx, messages, kCardSumOteLabel);
  const auto feedback_begin = TakeStatsSnapshot(ctx);
  const auto feedback = RecvUint128Pair(ctx, kCardSumFeedbackTag);
  const auto feedback_end = TakeStatsSnapshot(ctx);
  const auto ote_end = std::chrono::steady_clock::now();

  const size_t feedback_bytes = TotalBytesDelta(feedback_begin, feedback_end);
  const auto total_end = std::chrono::steady_clock::now();

  CardSumSenderResult result;
  result.intersection_sum = SubMod(feedback[0], mask_sum, modulus);
  result.modulus = modulus;
  result.intersection_cardinality = ToSizeTChecked(feedback[1]);
  result.stats = MakeStats(
      *mqrpmt_result, ote_result.bytes + feedback_bytes,
      std::chrono::duration<double>(ote_end - ote_begin).count(),
      std::chrono::duration<double>(total_end - total_begin).count());
  return result;
}

std::optional<CardSumReceiverResult> RunCardSumReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, uint128_t modulus,
    const ProtocolOptions& options) {
  YACL_ENFORCE(modulus != 0, "modulus must be positive");

  const auto total_begin = std::chrono::steady_clock::now();
  auto mqrpmt_result =
      RunLinearMqrpmtReceiver(ctx, sender_size, receiver_set, options);
  if (!mqrpmt_result.has_value()) {
    return std::nullopt;
  }

  const auto ote_begin = std::chrono::steady_clock::now();
  auto ote_result =
      ote::RunChosenReceiverRole(ctx, mqrpmt_result->membership,
                                 kCardSumOteLabel);
  const uint128_t masked_sum = SumMod(ote_result.values, modulus);
  const size_t intersection_cardinality = CountOnes(mqrpmt_result->membership);
  const auto feedback_begin = TakeStatsSnapshot(ctx);
  SendUint128Pair(ctx, masked_sum, static_cast<uint128_t>(intersection_cardinality),
                  kCardSumFeedbackTag);
  const auto feedback_end = TakeStatsSnapshot(ctx);
  const auto ote_end = std::chrono::steady_clock::now();

  const size_t feedback_bytes = TotalBytesDelta(feedback_begin, feedback_end);
  const auto total_end = std::chrono::steady_clock::now();

  CardSumReceiverResult result;
  result.masked_sum = masked_sum;
  result.modulus = modulus;
  result.intersection_cardinality = intersection_cardinality;
  result.stats = MakeStats(
      *mqrpmt_result, ote_result.bytes + feedback_bytes,
      std::chrono::duration<double>(ote_end - ote_begin).count(),
      std::chrono::duration<double>(total_end - total_begin).count());
  return result;
}

std::optional<SecretShareSenderResult> RunSecretShareSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options) {
  const auto total_begin = std::chrono::steady_clock::now();
  auto mqrpmt_result =
      RunLinearMqrpmtSender(ctx, sender_set, receiver_size, options);
  if (!mqrpmt_result.has_value()) {
    return std::nullopt;
  }

  std::vector<uint128_t> sender_shares(sender_set.size(), 0);
  std::vector<std::array<uint128_t, 2>> messages(sender_set.size());
  for (size_t i = 0; i < sender_set.size(); ++i) {
    sender_shares[i] = yacl::crypto::FastRandU128();
    messages[i][0] = sender_shares[i];
    messages[i][1] = sender_shares[i] ^ sender_set[i];
  }
  auto ote_result =
      ote::RunChosenSenderRole(ctx, messages, kSecretShareOteLabel);

  const auto total_end = std::chrono::steady_clock::now();
  SecretShareSenderResult result;
  result.shares = std::move(sender_shares);
  result.stats = MakeStats(*mqrpmt_result, ote_result.bytes, ote_result.time_s,
                           std::chrono::duration<double>(total_end -
                                                         total_begin)
                               .count());
  return result;
}

std::optional<SecretShareReceiverResult> RunSecretShareReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options) {
  const auto total_begin = std::chrono::steady_clock::now();
  auto mqrpmt_result =
      RunLinearMqrpmtReceiver(ctx, sender_size, receiver_set, options);
  if (!mqrpmt_result.has_value()) {
    return std::nullopt;
  }

  auto ote_result = ote::RunChosenReceiverRole(ctx, mqrpmt_result->membership,
                                               kSecretShareOteLabel);

  const auto total_end = std::chrono::steady_clock::now();
  SecretShareReceiverResult result;
  result.shares = std::move(ote_result.values);
  result.intersection_cardinality = CountOnes(mqrpmt_result->membership);
  result.stats = MakeStats(*mqrpmt_result, ote_result.bytes, ote_result.time_s,
                           std::chrono::duration<double>(total_end -
                                                         total_begin)
                               .count());
  return result;
}

bool CheckIntersection(const std::vector<uint128_t>& sender_set,
                       const std::vector<uint128_t>& receiver_set,
                       const std::vector<uint128_t>& intersection) {
  return intersection == BuildExpectedIntersection(sender_set, receiver_set);
}

bool CheckCardSum(const std::vector<uint128_t>& sender_set,
                  const std::vector<uint128_t>& sender_values,
                  const std::vector<uint128_t>& receiver_set,
                  uint128_t intersection_sum, size_t intersection_cardinality,
                  uint128_t modulus) {
  if (sender_set.size() != sender_values.size() || modulus == 0) {
    return false;
  }

  std::unordered_set<uint128_t, U128Hash> receiver_lookup(receiver_set.begin(),
                                                          receiver_set.end());
  size_t expected_cardinality = 0;
  uint128_t expected_sum = 0;
  for (size_t i = 0; i < sender_set.size(); ++i) {
    if (receiver_lookup.contains(sender_set[i])) {
      ++expected_cardinality;
      expected_sum = AddMod(expected_sum, sender_values[i], modulus);
    }
  }
  return expected_cardinality == intersection_cardinality &&
         expected_sum == (intersection_sum % modulus);
}

bool CheckSecretShares(const std::vector<uint128_t>& sender_set,
                       const std::vector<uint128_t>& receiver_set,
                       const std::vector<uint128_t>& sender_shares,
                       const std::vector<uint128_t>& receiver_shares) {
  if (sender_set.size() != sender_shares.size() ||
      sender_set.size() != receiver_shares.size()) {
    return false;
  }

  std::unordered_set<uint128_t, U128Hash> receiver_lookup(receiver_set.begin(),
                                                          receiver_set.end());
  for (size_t i = 0; i < sender_set.size(); ++i) {
    const uint128_t expected =
        receiver_lookup.contains(sender_set[i]) ? sender_set[i] : 0;
    if ((sender_shares[i] ^ receiver_shares[i]) != expected) {
      return false;
    }
  }
  return true;
}

}  // namespace examples::onemalpsu::pso
