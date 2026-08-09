#include "examples/onemalpsu/indexed_oprf_equality.h"

#include <array>
#include <chrono>
#include <cstring>
#include <limits>
#include <span>
#include <utility>
#include <vector>

#include "examples/onemalpsu/debug_logging.h"
#include "examples/onemalpsu/local_comm_stats.h"
#include "examples/onemalpsu/oprf.h"
#include "yacl/base/buffer.h"
#include "yacl/base/byte_container_view.h"
#include "yacl/base/exception.h"
#include "yacl/crypto/hash/hash_utils.h"
#include "yacl/crypto/rand/rand.h"

namespace examples::onemalpsu::indexed_oprf_equality {
namespace {

constexpr std::array<uint8_t, 8> kInputDomain = {
    'I', 'd', 'x', 'E', 'q', 'I', 'n', '1'};
constexpr std::array<uint8_t, 8> kTagDomain = {
    'I', 'd', 'x', 'E', 'q', 'T', 'g', '1'};
constexpr std::array<uint8_t, 8> kSharedTagDomain = {
    'I', 'd', 'x', 'E', 'q', 'S', 'h', '1'};
constexpr char kSessionTag[] = "onemalpsu_indexed_eq_session";
constexpr char kEqualityTag[] = "onemalpsu_indexed_eq_tags";
constexpr size_t kRecordBytes = 8 + 16 + 8 + 8 + 16;

void StoreLe64(uint8_t* output, uint64_t value) {
  for (size_t byte = 0; byte < 8; ++byte) {
    output[byte] = static_cast<uint8_t>(value >> (8 * byte));
  }
}

void StoreLe128(uint8_t* output, uint128_t value) {
  StoreLe64(output, static_cast<uint64_t>(value));
  StoreLe64(output + 8, static_cast<uint64_t>(value >> 64));
}

std::array<uint8_t, kRecordBytes> EncodeRecord(
    const std::array<uint8_t, 8>& domain, uint128_t session_id,
    uint64_t item_count, uint64_t index, uint128_t value) {
  std::array<uint8_t, kRecordBytes> encoded{};
  std::memcpy(encoded.data(), domain.data(), domain.size());
  StoreLe128(encoded.data() + 8, session_id);
  StoreLe64(encoded.data() + 24, item_count);
  StoreLe64(encoded.data() + 32, index);
  StoreLe128(encoded.data() + 40, value);
  return encoded;
}

uint128_t HashInput(uint128_t session_id, uint64_t item_count,
                    uint64_t index, uint128_t value) {
  const auto encoded =
      EncodeRecord(kInputDomain, session_id, item_count, index, value);
  return yacl::crypto::Blake3_128(
      yacl::ByteContainerView(encoded.data(), encoded.size()));
}

void WriteTag(uint8_t* output, size_t tag_bytes, uint128_t session_id,
              uint64_t item_count, uint64_t index, uint128_t value) {
  const auto encoded =
      EncodeRecord(kTagDomain, session_id, item_count, index, value);
  const auto digest = yacl::crypto::Blake3(
      yacl::ByteContainerView(encoded.data(), encoded.size()));
  std::memcpy(output, digest.data(), tag_bytes);
}

std::vector<uint128_t> EncodeInputs(const std::vector<uint128_t>& values,
                                    uint128_t session_id) {
  YACL_ENFORCE(values.size() <= std::numeric_limits<uint64_t>::max(),
               "indexed equality input is too large");
  const uint64_t n = static_cast<uint64_t>(values.size());
  std::vector<uint128_t> encoded(values.size());
  for (size_t i = 0; i < values.size(); ++i) {
    encoded[i] = HashInput(session_id, n, static_cast<uint64_t>(i), values[i]);
  }
  return encoded;
}

std::vector<uint8_t> MakeTags(const std::vector<uint128_t>& values,
                              uint128_t session_id, size_t tag_bytes) {
  const uint64_t n = static_cast<uint64_t>(values.size());
  std::vector<uint8_t> tags(values.size() * tag_bytes);
  for (size_t i = 0; i < values.size(); ++i) {
    WriteTag(tags.data() + i * tag_bytes, tag_bytes, session_id, n,
             static_cast<uint64_t>(i), values[i]);
  }
  return tags;
}

std::vector<uint8_t> MakeSharedTags(
    const std::vector<uint128_t>& values, uint128_t session_id,
    size_t tag_bytes) {
  const uint64_t n = static_cast<uint64_t>(values.size());
  std::vector<uint8_t> tags(values.size() * tag_bytes);
  for (size_t i = 0; i < values.size(); ++i) {
    const auto encoded =
        EncodeRecord(kSharedTagDomain, session_id, n,
                     static_cast<uint64_t>(i), values[i]);
    const auto digest = yacl::crypto::Blake3(
        yacl::ByteContainerView(encoded.data(), encoded.size()));
    std::memcpy(tags.data() + i * tag_bytes, digest.data(), tag_bytes);
  }
  return tags;
}

std::vector<uint128_t> PackTags(std::span<const uint8_t> tags,
                                size_t tag_bytes) {
  YACL_ENFORCE(tags.size() % tag_bytes == 0,
               "indexed equality tag vector size mismatch");
  std::vector<uint128_t> packed(tags.size() / tag_bytes, 0);
  for (size_t i = 0; i < packed.size(); ++i) {
    std::memcpy(&packed[i], tags.data() + i * tag_bytes, tag_bytes);
  }
  return packed;
}

size_t TagBytes(size_t tag_bits) {
  YACL_ENFORCE(tag_bits == 64 || tag_bits == 80,
               "indexed equality tag_bits must be 64 or 80");
  return tag_bits / 8;
}

void SendSessionId(const std::shared_ptr<yacl::link::Context>& ctx,
                   uint128_t session_id) {
  yacl::Buffer payload(sizeof(session_id));
  std::memcpy(payload.data(), &session_id, sizeof(session_id));
  ctx->SendAsync(ctx->NextRank(), std::move(payload), kSessionTag);
}

uint128_t ReceiveSessionId(
    const std::shared_ptr<yacl::link::Context>& ctx) {
  auto payload = ctx->Recv(ctx->PrevRank(), kSessionTag);
  YACL_ENFORCE(static_cast<size_t>(payload.size()) == sizeof(uint128_t),
               "indexed equality session id size mismatch");
  uint128_t session_id = 0;
  std::memcpy(&session_id, payload.data(), sizeof(session_id));
  return session_id;
}

void SendTags(const std::shared_ptr<yacl::link::Context>& ctx,
              std::vector<uint8_t> tags) {
  ctx->Send(ctx->NextRank(),
            yacl::ByteContainerView(tags.data(), tags.size()), kEqualityTag);
}

std::vector<uint8_t> MatchTags(
    const std::shared_ptr<yacl::link::Context>& ctx,
    std::span<const uint8_t> expected, size_t item_count, size_t tag_bytes) {
  auto payload = ctx->Recv(ctx->PrevRank(), kEqualityTag);
  std::vector<uint8_t> equality(item_count, 0);
  if (static_cast<size_t>(payload.size()) != expected.size()) {
    // A malformed sender vector suppresses every slot. It is not turned into
    // a selective abort and the caller still executes the full OTE.
    return equality;
  }
  const auto* received = reinterpret_cast<const uint8_t*>(payload.data());
  for (size_t i = 0; i < item_count; ++i) {
    uint8_t difference = 0;
    for (size_t byte = 0; byte < tag_bytes; ++byte) {
      difference |= received[i * tag_bytes + byte] ^
                    expected[i * tag_bytes + byte];
    }
    equality[i] = static_cast<uint8_t>(difference == 0);
  }
  return equality;
}

void Log(const std::string& message) {
  debug::LogKv("indexed_eq", message);
}

}  // namespace

Result RunP1(const std::shared_ptr<yacl::link::Context>& ctx,
             const std::vector<uint128_t>& local_values,
             const std::string& address, size_t tag_bits,
             oprf::OkvsBackend okvs_backend) {
  YACL_ENFORCE(ctx != nullptr && ctx->Rank() == 0,
               "indexed equality P1 must run at rank 0");
  const size_t tag_bytes = TagBytes(tag_bits);
  const auto begin = std::chrono::steady_clock::now();
  const uint128_t session_id = ReceiveSessionId(ctx);
  auto indexed_inputs = EncodeInputs(local_values, session_id);
  Log("P1 RsOPRF start n=" + std::to_string(local_values.size()) +
      " tag_bits=" + std::to_string(tag_bits));
  auto oprf_result =
      oprf::RunReceiverRole(indexed_inputs, address, false, okvs_backend);
  local_comm_stats::Record(ctx->Rank(), oprf_result.bytes, 0);
  SendTags(ctx, MakeTags(oprf_result.outputs, session_id, tag_bytes));
  const auto end = std::chrono::steady_clock::now();
  Result result;
  result.oprf_bytes = oprf_result.bytes;
  result.time_s = std::chrono::duration<double>(end - begin).count();
  Log("P1 done elapsed_s=" + std::to_string(result.time_s) +
      " oprf_bytes=" + std::to_string(result.oprf_bytes));
  return result;
}

Result RunP2(const std::shared_ptr<yacl::link::Context>& ctx,
             const std::vector<uint128_t>& local_values,
             const std::string& address, size_t tag_bits,
             oprf::OkvsBackend okvs_backend) {
  YACL_ENFORCE(ctx != nullptr && ctx->Rank() == 1,
               "indexed equality P2 must run at rank 1");
  const size_t tag_bytes = TagBytes(tag_bits);
  const auto begin = std::chrono::steady_clock::now();
  const uint128_t session_id = yacl::crypto::FastRandU128();
  SendSessionId(ctx, session_id);
  auto indexed_inputs = EncodeInputs(local_values, session_id);
  Log("P2 RsOPRF start n=" + std::to_string(local_values.size()) +
      " tag_bits=" + std::to_string(tag_bits));
  auto oprf_state = oprf::RunSenderRole(local_values.size(), indexed_inputs,
                                        address, true, okvs_backend);
  local_comm_stats::Record(ctx->Rank(), oprf_state.bytes, 0);
  auto expected = MakeTags(oprf_state.outputs, session_id, tag_bytes);

  Result result;
  result.equality = MatchTags(ctx, expected, local_values.size(), tag_bytes);
  result.oprf_bytes = oprf_state.bytes;
  const auto end = std::chrono::steady_clock::now();
  result.time_s = std::chrono::duration<double>(end - begin).count();
  Log("P2 done elapsed_s=" + std::to_string(result.time_s) +
      " oprf_bytes=" + std::to_string(result.oprf_bytes));
  return result;
}

Result RunSharedP1(const std::shared_ptr<yacl::link::Context>& ctx,
                   const std::vector<uint128_t>& local_values,
                   size_t tag_bits) {
  YACL_ENFORCE(ctx != nullptr && ctx->Rank() == 0,
               "indexed equality P1 must run at rank 0");
  const size_t tag_bytes = TagBytes(tag_bits);
  const auto begin = std::chrono::steady_clock::now();
  const uint128_t session_id = ReceiveSessionId(ctx);

  Result result;
  result.local_tags = PackTags(
      MakeSharedTags(local_values, session_id, tag_bytes), tag_bytes);
  const auto end = std::chrono::steady_clock::now();
  result.time_s = std::chrono::duration<double>(end - begin).count();
  Log("shared P1 indexed hash done elapsed_s=" +
      std::to_string(result.time_s));
  return result;
}

Result RunSharedP2(const std::shared_ptr<yacl::link::Context>& ctx,
                   const std::vector<uint128_t>& local_values,
                   size_t tag_bits) {
  YACL_ENFORCE(ctx != nullptr && ctx->Rank() == 1,
               "indexed equality P2 must run at rank 1");
  const size_t tag_bytes = TagBytes(tag_bits);
  const auto begin = std::chrono::steady_clock::now();
  const uint128_t session_id = yacl::crypto::FastRandU128();
  SendSessionId(ctx, session_id);

  Result result;
  result.local_tags = PackTags(
      MakeSharedTags(local_values, session_id, tag_bytes), tag_bytes);
  const auto end = std::chrono::steady_clock::now();
  result.time_s = std::chrono::duration<double>(end - begin).count();
  Log("shared P2 indexed hash done elapsed_s=" +
      std::to_string(result.time_s));
  return result;
}

}  // namespace examples::onemalpsu::indexed_oprf_equality
