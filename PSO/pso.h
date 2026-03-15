#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

#include "examples/onemalpsu/protocol.h"
#include "yacl/base/int128.h"
#include "yacl/link/context.h"

namespace examples::onemalpsu::pso {

struct PsoExecutionStats {
  size_t mqrpmt_bytes = 0;
  size_t ote_bytes = 0;
  size_t total_bytes = 0;
  double mqrpmt_time_s = 0;
  double ote_time_s = 0;
  double total_time_s = 0;
  size_t party_threads = 1;
  size_t peqt_width_bits = 0;
  OkvsBackend okvs_backend = OkvsBackend::kBaxos;
};

struct CardinalitySenderResult {
  PsoExecutionStats stats;
};

struct CardinalityReceiverResult {
  size_t intersection_cardinality = 0;
  PsoExecutionStats stats;
};

struct IntersectionSenderResult {
  PsoExecutionStats stats;
};

struct IntersectionReceiverResult {
  std::vector<uint128_t> intersection;
  size_t intersection_cardinality = 0;
  PsoExecutionStats stats;
};

struct CardSumSenderResult {
  uint128_t intersection_sum = 0;
  uint128_t modulus = 0;
  size_t intersection_cardinality = 0;
  PsoExecutionStats stats;
};

struct CardSumReceiverResult {
  uint128_t masked_sum = 0;
  uint128_t modulus = 0;
  size_t intersection_cardinality = 0;
  PsoExecutionStats stats;
};

struct SecretShareSenderResult {
  std::vector<uint128_t> shares;
  PsoExecutionStats stats;
};

struct SecretShareReceiverResult {
  std::vector<uint128_t> shares;
  size_t intersection_cardinality = 0;
  PsoExecutionStats stats;
};

uint128_t DefaultCardSumModulus();

size_t CardSumValueBits();

size_t CardSumModulusBits();

std::optional<CardinalitySenderResult> RunIntersectionCardinalitySender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options);

std::optional<CardinalityReceiverResult> RunIntersectionCardinalityReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options);

std::optional<IntersectionSenderResult> RunIntersectionSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options);

std::optional<IntersectionReceiverResult> RunIntersectionReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options);

std::optional<CardSumSenderResult> RunCardSumSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set,
    const std::vector<uint128_t>& sender_values, size_t receiver_size,
    uint128_t modulus, const ProtocolOptions& options);

std::optional<CardSumReceiverResult> RunCardSumReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, uint128_t modulus,
    const ProtocolOptions& options);

std::optional<SecretShareSenderResult> RunSecretShareSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options);

std::optional<SecretShareReceiverResult> RunSecretShareReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options);

bool CheckIntersection(const std::vector<uint128_t>& sender_set,
                       const std::vector<uint128_t>& receiver_set,
                       const std::vector<uint128_t>& intersection);

bool CheckCardSum(const std::vector<uint128_t>& sender_set,
                  const std::vector<uint128_t>& sender_values,
                  const std::vector<uint128_t>& receiver_set,
                  uint128_t intersection_sum, size_t intersection_cardinality,
                  uint128_t modulus);

bool CheckSecretShares(const std::vector<uint128_t>& sender_set,
                       const std::vector<uint128_t>& receiver_set,
                       const std::vector<uint128_t>& sender_shares,
                       const std::vector<uint128_t>& receiver_shares);

}  // namespace examples::onemalpsu::pso
