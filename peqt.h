#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <future>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "coproto/Socket/AsioSocket.h"
#include "coproto/coproto.h"
#include "examples/onemalpsu/GMW/Circuit.h"
#include "examples/onemalpsu/GMW/Gmw.h"
#include "examples/onemalpsu/GMW/OneSidedActiveGmw.h"
#include "examples/onemalpsu/coproto_asio_globals.h"
#include "examples/onemalpsu/debug_logging.h"
#include "examples/onemalpsu/local_comm_stats.h"
#include "yacl/base/byte_container_view.h"
#include "yacl/base/exception.h"
#include "yacl/base/int128.h"
#include "yacl/crypto/rand/rand.h"
#include "yacl/link/context.h"
#include "yacl/utils/parallel.h"

namespace examples::onemalpsu::peqt {

using Block = uint128_t;

enum class EqualityOutputMode {
  kOpenToP2,
  kXorShared,
};

inline void PeqtDebugLog(const std::string& message) {
  debug::LogKv("peqt", message);
}

inline void SendAsyncBytes(const std::shared_ptr<yacl::link::Context>& ctx,
                           int dst_rank, const std::string& tag,
                           const void* data, size_t nbytes) {
  ctx->SendAsync(dst_rank, yacl::ByteContainerView(data, nbytes), tag);
}

inline std::vector<uint8_t> RecvBytes(
    const std::shared_ptr<yacl::link::Context>& ctx, int src_rank,
    const std::string& tag) {
  auto buf = ctx->Recv(src_rank, tag);
  std::vector<uint8_t> out(buf.size());
  if (!out.empty()) {
    std::memcpy(out.data(), buf.data(), buf.size());
  }
  return out;
}

inline void SendU64(const std::shared_ptr<yacl::link::Context>& ctx,
                    int dst_rank, const std::string& tag, uint64_t v) {
  SendAsyncBytes(ctx, dst_rank, tag, &v, sizeof(v));
}

inline uint64_t RecvU64(const std::shared_ptr<yacl::link::Context>& ctx,
                        int src_rank, const std::string& tag) {
  auto bytes = RecvBytes(ctx, src_rank, tag);
  YACL_ENFORCE(bytes.size() == sizeof(uint64_t), "RecvU64 size mismatch");
  uint64_t v = 0;
  std::memcpy(&v, bytes.data(), sizeof(v));
  return v;
}

struct ParsedPeqtAddress {
  std::string host;
  uint16_t port = 0;
};

inline ParsedPeqtAddress ParsePeqtAddress(const std::string& address) {
  const auto pos = address.rfind(':');
  YACL_ENFORCE(pos != std::string::npos,
               "peqt address must be host:port, got={}", address);
  ParsedPeqtAddress parsed;
  parsed.host = address.substr(0, pos);
  const auto port_str = address.substr(pos + 1);
  int port = 0;
  try {
    port = std::stoi(port_str);
  } catch (const std::exception&) {
    YACL_THROW("invalid peqt port in address: {}", address);
  }
  YACL_ENFORCE(port > 0 && port <= 65535, "invalid peqt port={}", port);
  parsed.port = static_cast<uint16_t>(port);
  return parsed;
}

inline std::string PeqtBaseAddress() {
  if (const char* env = std::getenv("ONEMALPSU_PEQT_ADDRESS")) {
    return std::string(env);
  }
  return "127.0.0.1:13005";
}

inline std::string MakePeqtBatchAddress(size_t batch_idx) {
  auto parsed = ParsePeqtAddress(PeqtBaseAddress());
  const uint32_t port =
      static_cast<uint32_t>(parsed.port) + static_cast<uint32_t>(batch_idx);
  YACL_ENFORCE(port <= 65535,
               "peqt batch port overflow, base={}, batch_idx={}",
               PeqtBaseAddress(), batch_idx);
  std::ostringstream oss;
  oss << parsed.host << ":" << port;
  return oss.str();
}

inline coproto::AsioSocket ConnectPeqtSocket(const std::string& address,
                                             bool server) {
  {
    std::ostringstream oss;
    oss << "connect socket start address=" << address << ", server=" << server;
    PeqtDebugLog(oss.str());
  }
  if (server) {
    auto sock = coproto::asioConnect(address, true);
    PeqtDebugLog("connect socket done address=" + address + ", server=1");
    return sock;
  }

  constexpr int kMaxRetry = 200;
  for (int attempt = 0; attempt < kMaxRetry; ++attempt) {
    try {
      auto sock = coproto::asioConnect(address, false);
      std::ostringstream oss;
      oss << "connect socket done address=" << address << ", server=0"
          << ", attempts=" << (attempt + 1);
      PeqtDebugLog(oss.str());
      return sock;
    } catch (const std::exception& e) {
      if (attempt == 0 || (attempt + 1) % 20 == 0) {
        std::ostringstream oss;
        oss << "connect socket retry address=" << address
            << ", next_attempt=" << (attempt + 2)
            << ", error=" << e.what();
        PeqtDebugLog(oss.str());
      }
      if (attempt + 1 == kMaxRetry) {
        throw;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
  YACL_THROW("failed to connect peqt socket: {}", address);
}

inline size_t GmwThreadCount(size_t thread_budget,
                             size_t parallel_batches) {
  const size_t max_per_batch =
      std::max<size_t>(1, thread_budget / parallel_batches);
  static const size_t requested = [] {
    if (const char* env = std::getenv("ONEMALPSU_PEQT_GMW_THREADS")) {
      char* end = nullptr;
      auto parsed = std::strtoull(env, &end, 10);
      if (end != env && *end == '\0' && parsed > 0) {
        return static_cast<size_t>(parsed);
      }
    }
    return static_cast<size_t>(0);
  }();
  return requested == 0 ? max_per_batch
                        : std::min(requested, max_per_batch);
}

inline size_t PeqtBatchItemCount() {
  static const size_t batch_items = [] {
    if (const char* env = std::getenv("ONEMALPSU_PEQT_BATCH_ITEMS")) {
      char* end = nullptr;
      auto parsed = std::strtoull(env, &end, 10);
      if (end != env && *end == '\0' && parsed > 0) {
        return static_cast<size_t>(parsed);
      }
    }
    return static_cast<size_t>(1) << 15;
  }();
  return batch_items;
}

inline size_t ActivePeqtBatchItemCount() {
  static const size_t batch_items = [] {
    if (const char* env = std::getenv("ONEMALPSU_ACTIVE_PEQT_BATCH_ITEMS")) {
      char* end = nullptr;
      auto parsed = std::strtoull(env, &end, 10);
      if (end != env && *end == '\0' && parsed > 0) {
        return static_cast<size_t>(parsed);
      }
    }
    return static_cast<size_t>(1) << 15;
  }();
  return batch_items;
}

inline size_t PeqtParallelBatchCount(size_t thread_budget) {
  static const size_t requested = [] {
    if (const char* env = std::getenv("ONEMALPSU_PEQT_PARALLEL_BATCHES")) {
      char* end = nullptr;
      auto parsed = std::strtoull(env, &end, 10);
      if (end != env && *end == '\0' && parsed > 0) {
        return static_cast<size_t>(parsed);
      }
    }
    return static_cast<size_t>(0);
  }();
  return requested == 0 ? std::max<size_t>(1, thread_budget)
                        : std::min(requested,
                                   std::max<size_t>(1, thread_budget));
}

inline size_t GmwTripleBatchSize() {
  static const size_t batch_size = [] {
    if (const char* env = std::getenv("ONEMALPSU_PEQT_GMW_TRIPLE_BATCH")) {
      char* end = nullptr;
      auto parsed = std::strtoull(env, &end, 10);
      if (end != env && *end == '\0' && parsed > 0) {
        return static_cast<size_t>(parsed);
      }
    }
    return static_cast<size_t>(1) << 20;
  }();
  return batch_size;
}

inline volePSI::Matrix<volePSI::u8> MakeInputMatrix(const uint128_t* my_vec,
                                                    size_t n,
                                                    size_t bit_width) {
  const size_t num_bytes = (bit_width + 7) / 8;
  volePSI::Matrix<volePSI::u8> input;
  input.resize(n, num_bytes);

  yacl::parallel_for(0, n, [&](int64_t begin, int64_t end) {
    for (int64_t idx = begin; idx < end; ++idx) {
      auto row = input[static_cast<size_t>(idx)];
      std::memcpy(row.data(), &my_vec[idx], num_bytes);
      if ((bit_width & 7U) != 0U) {
        row[num_bytes - 1] &=
            static_cast<uint8_t>((1U << (bit_width & 7U)) - 1U);
      }
    }
  });
  return input;
}

inline void FlushLocalSocket(coproto::Socket& sock) {
  coproto::sync_wait(sock.flush());
}

inline void EqU128BatchGmw(int rank, const uint128_t* my_vec, size_t n,
                           size_t bit_width, const std::string& tag_prefix,
                           size_t batch_idx, size_t gmw_threads,
                           uint8_t* eq_share_out) {
  if (n == 0) {
    return;
  }
  YACL_ENFORCE(bit_width > 0 && bit_width <= 128,
               "bit_width must be in [1, 128], got={}", bit_width);
  const std::string address = MakePeqtBatchAddress(batch_idx);

  {
    std::ostringstream oss;
    oss << "batch start tag=" << tag_prefix << ", rank=" << rank << ", n=" << n
        << ", bit_width=" << bit_width
        << ", address=" << address
        << ", gmw_threads=" << gmw_threads
        << ", triple_batch=" << GmwTripleBatchSize();
    PeqtDebugLog(oss.str());
  }

  auto sock = ConnectPeqtSocket(address, rank == 1);
  auto input = MakeInputMatrix(my_vec, n, bit_width);
  auto cir = volePSI::isZeroCircuit(bit_width);

  volePSI::Gmw gmw;
  const uint128_t seed = yacl::crypto::FastRandU128();
  gmw.init(n, cir, gmw_threads, rank,
           oc::block(static_cast<uint64_t>(seed),
                     static_cast<uint64_t>(seed >> 64)),
           oc::SilentSecType::SemiHonest);
  gmw.setInput(0, input);

  PeqtDebugLog("batch generateTriple start tag=" + tag_prefix);
  coproto::sync_wait(
      gmw.generateTriple(GmwTripleBatchSize(), gmw_threads, sock));
  PeqtDebugLog("batch generateTriple done tag=" + tag_prefix);
  FlushLocalSocket(sock);

  PeqtDebugLog("batch run start tag=" + tag_prefix);
  coproto::sync_wait(gmw.run(sock));
  PeqtDebugLog("batch run done tag=" + tag_prefix);
  FlushLocalSocket(sock);
  local_comm_stats::Record(rank, sock);

  volePSI::Matrix<volePSI::u8> out;
  out.resize(n, 1);
  gmw.getOutput(0, out);

  for (size_t i = 0; i < n; ++i) {
    eq_share_out[i] = static_cast<uint8_t>(out[i][0] & 1U);
  }
  {
    std::ostringstream oss;
    oss << "batch done tag=" << tag_prefix << ", rank=" << rank << ", n=" << n;
    PeqtDebugLog(oss.str());
  }
}

inline std::vector<uint8_t> EqU128Vec2PCSingleSession(
    int rank, const std::vector<uint128_t>& my_vec, size_t bit_width,
    size_t batch_items, size_t gmw_threads, const std::string& tag_prefix) {
  const size_t n = my_vec.size();
  auto cir = volePSI::isZeroCircuit(bit_width);

  size_t total_triple_blocks = 0;
  for (size_t offset = 0; offset < n; offset += batch_items) {
    const size_t batch_n = std::min(batch_items, n - offset);
    total_triple_blocks +=
        oc::divCeil(batch_n, static_cast<size_t>(128)) *
        cir.mNonlinearGateCount;
  }

  const std::string address = MakePeqtBatchAddress(0);
  auto socket = ConnectPeqtSocket(address, rank == 1);
  const uint128_t pool_seed_u128 = yacl::crypto::FastRandU128();
  const oc::block pool_seed(static_cast<uint64_t>(pool_seed_u128),
                            static_cast<uint64_t>(pool_seed_u128 >> 64));
  oc::PRNG pool_prng(pool_seed);
  volePSI::SilentTripleGen triple_pool;
  triple_pool.init(total_triple_blocks * 2 * 128, GmwTripleBatchSize(),
                   gmw_threads,
                   rank == 1 ? volePSI::Mode::Receiver
                             : volePSI::Mode::Sender,
                   pool_prng.get(), oc::SilentSecType::SemiHonest);

  PeqtDebugLog("single-session triple pool start tag=" + tag_prefix);
  coproto::sync_wait(triple_pool.generateBaseOts(rank, pool_prng, socket));
  coproto::sync_wait(triple_pool.expand(socket));
  FlushLocalSocket(socket);
  PeqtDebugLog("single-session triple pool done tag=" + tag_prefix);

  auto mult_first = triple_pool.mMult.subspan(0, total_triple_blocks);
  auto mult_second =
      triple_pool.mMult.subspan(total_triple_blocks, total_triple_blocks);
  auto add_first = triple_pool.mAdd.subspan(0, total_triple_blocks);
  auto add_second =
      triple_pool.mAdd.subspan(total_triple_blocks, total_triple_blocks);
  auto triple_a = rank == 1 ? mult_first : mult_second;
  auto triple_b = rank == 1 ? add_first : add_second;
  auto triple_c = rank == 1 ? mult_second : mult_first;
  auto triple_d = rank == 1 ? add_second : add_first;

  std::vector<uint8_t> eq_share(n, 0);
  size_t triple_offset = 0;
  for (size_t batch_idx = 0, offset = 0; offset < n;
       ++batch_idx, offset += batch_items) {
    const size_t batch_n = std::min(batch_items, n - offset);
    const size_t batch_triple_blocks =
        oc::divCeil(batch_n, static_cast<size_t>(128)) *
        cir.mNonlinearGateCount;
    auto input = MakeInputMatrix(my_vec.data() + offset, batch_n, bit_width);

    volePSI::Gmw gmw;
    const uint128_t seed_u128 = yacl::crypto::FastRandU128();
    gmw.init(batch_n, cir, gmw_threads, rank,
             oc::block(static_cast<uint64_t>(seed_u128),
                       static_cast<uint64_t>(seed_u128 >> 64)),
             oc::SilentSecType::SemiHonest);
    gmw.setInput(0, input);
    gmw.setTriples(
        triple_a.subspan(triple_offset, batch_triple_blocks),
        triple_b.subspan(triple_offset, batch_triple_blocks),
        triple_c.subspan(triple_offset, batch_triple_blocks),
        triple_d.subspan(triple_offset, batch_triple_blocks));

    PeqtDebugLog("single-session batch run start tag=" + tag_prefix +
                 ", batch_idx=" + std::to_string(batch_idx));
    coproto::sync_wait(gmw.run(socket));

    volePSI::Matrix<volePSI::u8> out;
    out.resize(batch_n, 1);
    gmw.getOutput(0, out);
    for (size_t i = 0; i < batch_n; ++i) {
      eq_share[offset + i] = static_cast<uint8_t>(out[i][0] & 1U);
    }
    triple_offset += batch_triple_blocks;
    PeqtDebugLog("single-session batch run done tag=" + tag_prefix +
                 ", batch_idx=" + std::to_string(batch_idx));
  }

  FlushLocalSocket(socket);
  local_comm_stats::Record(rank, socket);
  return eq_share;
}

inline std::vector<uint8_t> EqU128Vec2PCPreRot(
    const std::shared_ptr<yacl::link::Context>& ctx, int rank,
    const std::vector<uint128_t>& my_vec, size_t bit_width,
    const std::string& tag_prefix, size_t thread_budget) {
  const uint64_t my_n = static_cast<uint64_t>(my_vec.size());
  const int peer = 1 - rank;
  {
    std::ostringstream oss;
    oss << "party start tag=" << tag_prefix << ", rank=" << rank
        << ", n=" << my_vec.size() << ", bit_width=" << bit_width;
    PeqtDebugLog(oss.str());
  }
  if (rank == 0) {
    PeqtDebugLog("party size sync send tag=" + tag_prefix + ", dir=0->1");
    SendU64(ctx, peer, tag_prefix + "_n01", my_n);
    YACL_ENFORCE(RecvU64(ctx, peer, tag_prefix + "_n10") == my_n,
                 "Size mismatch");
  } else {
    PeqtDebugLog("party size sync send tag=" + tag_prefix + ", dir=1->0");
    SendU64(ctx, peer, tag_prefix + "_n10", my_n);
    YACL_ENFORCE(RecvU64(ctx, peer, tag_prefix + "_n01") == my_n,
                 "Size mismatch");
  }
  PeqtDebugLog("party size sync done tag=" + tag_prefix);

  const size_t n = my_vec.size();
  if (n == 0) {
    return {};
  }
  YACL_ENFORCE(bit_width > 0 && bit_width <= 128,
               "bit_width must be in [1, 128], got={}", bit_width);

  const size_t batch_items = std::max<size_t>(1, PeqtBatchItemCount());
  const size_t batch_count = (n + batch_items - 1) / batch_items;
  const size_t parallel_batches =
      std::min(batch_count, PeqtParallelBatchCount(thread_budget));
  const size_t gmw_threads =
      GmwThreadCount(std::max<size_t>(1, thread_budget), parallel_batches);

  {
    std::ostringstream oss;
    oss << "party batches tag=" << tag_prefix << ", batch_items="
        << batch_items << ", batch_count=" << batch_count
        << ", parallel_batches=" << parallel_batches
        << ", gmw_threads=" << gmw_threads;
    PeqtDebugLog(oss.str());
  }

  if (parallel_batches == 1) {
    auto eq_share = EqU128Vec2PCSingleSession(
        rank, my_vec, bit_width, batch_items, gmw_threads, tag_prefix);
    PeqtDebugLog("party done tag=" + tag_prefix);
    return eq_share;
  }

  std::vector<uint8_t> eq_share(n, 0);
  std::vector<std::future<void>> inflight(batch_count);
  size_t launched = 0;
  size_t completed = 0;

  while (completed < batch_count) {
    while (launched < batch_count &&
           (launched - completed) < parallel_batches) {
      const size_t batch_idx = launched++;
      const size_t offset = batch_idx * batch_items;
      const size_t batch_n = std::min(batch_items, n - offset);
      {
        std::ostringstream oss;
        oss << "party launch batch_idx=" << batch_idx << ", offset=" << offset
            << ", batch_n=" << batch_n;
        PeqtDebugLog(oss.str());
      }
      inflight[batch_idx] = std::async(std::launch::async,
                                       [&, batch_idx, offset, batch_n]() {
                                         EqU128BatchGmw(
                                             rank, my_vec.data() + offset, batch_n,
                                             bit_width,
                                             tag_prefix + "_GMW_B" +
                                                 std::to_string(batch_idx),
                                             batch_idx, gmw_threads,
                                             eq_share.data() + offset);
                                       });
    }

    const size_t batch_idx = completed++;
    inflight[batch_idx].get();
    {
      std::ostringstream oss;
      oss << "party complete batch_idx=" << batch_idx
          << ", batch_share="
          << std::min(batch_items, n - batch_idx * batch_items);
      PeqtDebugLog(oss.str());
    }
  }

  PeqtDebugLog("party done tag=" + tag_prefix);
  return eq_share;
}

inline std::vector<uint8_t> RunSemiHonestGmw(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& a_vec, size_t bit_width,
    size_t thread_budget) {
  return EqU128Vec2PCPreRot(ctx, ctx->Rank(), a_vec, bit_width,
                            "ONEMALPSU_PEQT", thread_budget);
}

inline void RunOneSidedActiveLane(
    int rank, const std::vector<uint128_t>& local_input, size_t bit_width,
    size_t batch_items, size_t lane_idx, size_t lane_count,
    size_t gmw_threads, EqualityOutputMode output_mode,
    std::vector<uint8_t>& output) {
  if (local_input.empty()) {
    return;
  }
  const std::string address = MakePeqtBatchAddress(lane_idx);
  auto socket = ConnectPeqtSocket(address, rank == 1);
  active_gmw::EqualitySession session(rank, gmw_threads, socket);
  const auto active_mode =
      output_mode == EqualityOutputMode::kOpenToP2
          ? active_gmw::EqualityOutputMode::kOpenToP2
          : active_gmw::EqualityOutputMode::kXorShared;
  const size_t batch_count =
      (local_input.size() + batch_items - 1) / batch_items;
  for (size_t batch_idx = lane_idx; batch_idx < batch_count;
       batch_idx += lane_count) {
    const size_t offset = batch_idx * batch_items;
    const size_t batch_n =
        std::min(batch_items, local_input.size() - offset);
    auto result = session.Run(
        local_input.data() + offset, batch_n, bit_width, active_mode,
        batch_idx, "ONEMALPSU_ACTIVE_PEQT_B" + std::to_string(batch_idx));
    if (!result.bits.empty()) {
      YACL_ENFORCE(result.bits.size() == batch_n,
                   "active PEQT output size mismatch");
      std::copy(result.bits.begin(), result.bits.end(),
                output.data() + offset);
    } else {
      std::fill(output.data() + offset, output.data() + offset + batch_n, 0);
    }
  }
  FlushLocalSocket(socket);
  local_comm_stats::Record(rank, socket);
}

inline std::vector<uint8_t> RunOneSidedAuthenticatedGmw(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& local_input, size_t bit_width,
    size_t thread_budget, EqualityOutputMode output_mode) {
  const int rank = ctx->Rank();
  const uint64_t my_n = static_cast<uint64_t>(local_input.size());
  const int peer = 1 - rank;
  if (rank == 0) {
    SendU64(ctx, peer, "ONEMALPSU_ACTIVE_PEQT_n01", my_n);
    YACL_ENFORCE(
        RecvU64(ctx, peer, "ONEMALPSU_ACTIVE_PEQT_n10") == my_n,
        "active PEQT size mismatch");
  } else {
    SendU64(ctx, peer, "ONEMALPSU_ACTIVE_PEQT_n10", my_n);
    YACL_ENFORCE(
        RecvU64(ctx, peer, "ONEMALPSU_ACTIVE_PEQT_n01") == my_n,
        "active PEQT size mismatch");
  }
  if (local_input.empty()) {
    return {};
  }

  const size_t batch_items = ActivePeqtBatchItemCount();
  const size_t batch_count =
      (local_input.size() + batch_items - 1) / batch_items;
  const size_t parallel_batches =
      std::min(batch_count, PeqtParallelBatchCount(thread_budget));
  const size_t gmw_threads =
      GmwThreadCount(std::max<size_t>(1, thread_budget), parallel_batches);
  std::vector<uint8_t> output(local_input.size(), 0);
  if (parallel_batches == 1) {
    RunOneSidedActiveLane(rank, local_input, bit_width, batch_items, 0, 1,
                          gmw_threads, output_mode, output);
    return output;
  }

  std::vector<std::future<void>> lanes;
  lanes.reserve(parallel_batches);
  for (size_t lane_idx = 0; lane_idx < parallel_batches; ++lane_idx) {
    lanes.emplace_back(std::async(
        std::launch::async,
        [&, lane_idx]() {
          RunOneSidedActiveLane(rank, local_input, bit_width, batch_items,
                                lane_idx, parallel_batches, gmw_threads,
                                output_mode, output);
        }));
  }
  for (auto& lane : lanes) {
    lane.get();
  }
  return output;
}

}  
