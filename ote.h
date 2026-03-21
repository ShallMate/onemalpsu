#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "absl/types/span.h"
#include "coproto/Socket/AsioSocket.h"
#include "coproto/coproto.h"
#include "cryptoTools/Common/BitVector.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "examples/onemalpsu/coproto_asio_globals.h"
#include "examples/onemalpsu/debug_logging.h"
#include "examples/onemalpsu/protocol.h"
#include "libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h"
#include "libOTe/TwoChooseOne/Silent/SilentOtExtSender.h"
#include "yacl/base/byte_container_view.h"
#include "yacl/base/dynamic_bitset.h"
#include "yacl/base/exception.h"
#include "yacl/base/int128.h"
#include "yacl/crypto/rand/rand.h"
#include "yacl/kernel/algorithms/base_ot.h"
#include "yacl/kernel/algorithms/kos_ote.h"
#include "yacl/kernel/algorithms/softspoken_ote.h"
#include "yacl/link/context.h"

namespace examples::onemalpsu::ote {

namespace {

constexpr char kOteCipherTag[] = "onemalpsu_psu_ote_cipher";
constexpr char kEqOteCipherTag[] = "onemalpsu_psu_eqote_cipher";
constexpr char kEqOteValueCipherTag[] = "onemalpsu_sh_psu_eqote_cipher";

inline void OteDebugLog(const std::string& message) {
  debug::LogKv("ote", message);
}

inline void EqOteDebugLog(const std::string& message) {
  debug::LogKv("eqote", message);
}

inline void ChosenOteDebugLog(const std::string& message) {
  debug::LogKv("chosen_ote", message);
}

inline size_t ParseBatchItemCountEnv(const char* env_name) {
  if (const char* env = std::getenv(env_name)) {
    char* end = nullptr;
    const auto parsed = std::strtoull(env, &end, 10);
    if (end != env && *end == '\0' && parsed > 0) {
      return static_cast<size_t>(parsed);
    }
  }
  return 0;
}

inline size_t OteBatchItemCount() {
  static const size_t batch_items = [] {
    if (const size_t parsed = ParseBatchItemCountEnv("ONEMALPSU_OTE_BATCH_ITEMS")) {
      return parsed;
    }
    return static_cast<size_t>(1) << 16;
  }();
  return batch_items;
}

inline size_t SilentOteBatchItemCount() {
  static const size_t batch_items = [] {
    if (const size_t parsed =
            ParseBatchItemCountEnv("ONEMALPSU_SILENT_OTE_BATCH_ITEMS")) {
      return parsed;
    }
    if (const size_t parsed = ParseBatchItemCountEnv("ONEMALPSU_OTE_BATCH_ITEMS")) {
      return parsed;
    }
    return static_cast<size_t>(1) << 15;
  }();
  return batch_items;
}

struct LinkStatsSnapshot {
  size_t sent_bytes = 0;
  size_t recv_bytes = 0;
};

inline LinkStatsSnapshot TakeStatsSnapshot(
    const std::shared_ptr<yacl::link::Context>& ctx) {
  auto stats = ctx->GetStats();
  return LinkStatsSnapshot{
      .sent_bytes = stats->sent_bytes.load(),
      .recv_bytes = stats->recv_bytes.load(),
  };
}

inline size_t TotalBytesDelta(const LinkStatsSnapshot& begin,
                              const LinkStatsSnapshot& end) {
  return (end.sent_bytes - begin.sent_bytes) +
         (end.recv_bytes - begin.recv_bytes);
}

inline std::shared_ptr<yacl::link::Context> SpawnOteContext(
    const std::shared_ptr<yacl::link::Context>& parent,
    const std::string& suffix) {
  YACL_ENFORCE(parent != nullptr, "ote parent ctx is null");
  return std::shared_ptr<yacl::link::Context>(parent->Spawn(suffix).release());
}

inline yacl::dynamic_bitset<uint128_t> ToChoiceBits(
    const std::vector<bool>& choices) {
  yacl::dynamic_bitset<uint128_t> bits(choices.size());
  for (size_t i = 0; i < choices.size(); ++i) {
    bits[i] = choices[i];
  }
  return bits;
}


using OteSocket = coproto::AsioSocket;
using SilentBitVector = osuCrypto::BitVector;
using SilentBlock = osuCrypto::block;
using SilentPRNG = osuCrypto::PRNG;

inline void FlushOteSocket(coproto::Socket& sock,
                           const std::string& address,
                           std::string_view role) {
  OteDebugLog(std::string(role) + " flush start address=" + address);
  coproto::sync_wait(sock.flush());
  OteDebugLog(std::string(role) + " flush done address=" + address);
}

inline SilentBlock U128ToSilentBlock(uint128_t value) {
  SilentBlock block;
  static_assert(sizeof(block) == sizeof(value));
  std::memcpy(&block, &value, sizeof(value));
  return block;
}

inline uint128_t SilentBlockToU128(const SilentBlock& block) {
  uint128_t value = 0;
  static_assert(sizeof(value) == sizeof(block));
  std::memcpy(&value, &block, sizeof(block));
  return value;
}

struct ParsedOteAddress {
  std::string host;
  uint16_t port = 0;
};

inline ParsedOteAddress ParseOteAddress(const std::string& address) {
  const auto pos = address.rfind(':');
  YACL_ENFORCE(pos != std::string::npos,
               "ote address must be host:port, got={}", address);
  ParsedOteAddress parsed;
  parsed.host = address.substr(0, pos);
  const auto port_str = address.substr(pos + 1);
  int port = 0;
  try {
    port = std::stoi(port_str);
  } catch (const std::exception&) {
    YACL_THROW("invalid ote port in address: {}", address);
  }
  YACL_ENFORCE(port > 0 && port <= 65535, "invalid ote port={}", port);
  parsed.port = static_cast<uint16_t>(port);
  return parsed;
}

inline std::string MakeOteBatchAddress(const std::string& base_address,
                                       size_t batch_idx) {
  auto parsed = ParseOteAddress(base_address);
  const uint32_t port =
      static_cast<uint32_t>(parsed.port) + static_cast<uint32_t>(batch_idx);
  YACL_ENFORCE(port <= 65535,
               "ote batch port overflow, base={}, batch_idx={}",
               base_address, batch_idx);
  std::ostringstream oss;
  oss << parsed.host << ":" << port;
  return oss.str();
}

inline OteSocket ConnectOteSocket(const std::string& address, bool server) {
  {
    std::ostringstream oss;
    oss << "connect socket start address=" << address
        << ", server=" << server;
    OteDebugLog(oss.str());
  }
  if (server) {
    auto sock = coproto::asioConnect(address, true);
    OteDebugLog("connect socket done address=" + address + ", server=1");
    return sock;
  }

  constexpr int kMaxRetry = 200;
  for (int attempt = 0; attempt < kMaxRetry; ++attempt) {
    try {
      auto sock = coproto::asioConnect(address, false);
      std::ostringstream oss;
      oss << "connect socket done address=" << address
          << ", server=0, attempts=" << (attempt + 1);
      OteDebugLog(oss.str());
      return sock;
    } catch (const std::exception& e) {
      if (attempt == 0 || (attempt + 1) % 20 == 0) {
        std::ostringstream oss;
        oss << "connect socket retry address=" << address
            << ", next_attempt=" << (attempt + 2)
            << ", error=" << e.what();
        OteDebugLog(oss.str());
      }
      if (attempt + 1 == kMaxRetry) {
        throw;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
  YACL_THROW("failed to connect ote socket: {}", address);
}

inline SilentBitVector ToSilentChoiceBits(const std::vector<bool>& choices) {
  SilentBitVector bits(choices.size());
  for (size_t i = 0; i < choices.size(); ++i) {
    bits[i] = choices[i] ? 1 : 0;
  }
  return bits;
}

inline osuCrypto::u64 SilentOteThreadCount(const ProtocolOptions& options) {
  return static_cast<osuCrypto::u64>(std::max<size_t>(1, options.party_threads));
}

class ChosenOtKosSender {
 public:
  explicit ChosenOtKosSender(
      const std::shared_ptr<yacl::link::Context>& base_ot_ctx)
      : base_ot_(128) {
    auto base_choice = yacl::crypto::RandBits(128);
    base_ot_ = yacl::crypto::BaseOtRecv(base_ot_ctx, base_choice, 128);
  }

  void SendOn(const std::shared_ptr<yacl::link::Context>& io_ctx,
              absl::Span<const std::array<uint128_t, 2>> msgs,
              std::string_view tag) const {
    std::vector<std::array<uint128_t, 2>> pads(msgs.size());
    yacl::crypto::KosOtExtSend(io_ctx, base_ot_, absl::MakeSpan(pads), false);

    std::vector<uint128_t> cipher(msgs.size() * 2);
    for (size_t i = 0; i < msgs.size(); ++i) {
      cipher[2 * i] = pads[i][0] ^ msgs[i][0];
      cipher[2 * i + 1] = pads[i][1] ^ msgs[i][1];
    }
    io_ctx->Send(io_ctx->NextRank(),
                 yacl::ByteContainerView(cipher.data(),
                                         cipher.size() * sizeof(uint128_t)),
                 tag);
  }

 private:
  yacl::crypto::OtRecvStore base_ot_;
};

class ChosenOtKosReceiver {
 public:
  explicit ChosenOtKosReceiver(
      const std::shared_ptr<yacl::link::Context>& base_ot_ctx)
      : base_ot_(128) {
    base_ot_ = yacl::crypto::BaseOtSend(base_ot_ctx, 128);
  }

  std::vector<uint128_t> RecvOn(
      const std::shared_ptr<yacl::link::Context>& io_ctx,
      const std::vector<bool>& choices, std::string_view tag) const {
    auto choice_bits = ToChoiceBits(choices);
    std::vector<uint128_t> pads(choices.size());
    yacl::crypto::KosOtExtRecv(io_ctx, base_ot_, choice_bits,
                               absl::MakeSpan(pads), false);

    auto buf = io_ctx->Recv(io_ctx->NextRank(), tag);
    const size_t expect_bytes = choices.size() * 2 * sizeof(uint128_t);
    YACL_ENFORCE(static_cast<size_t>(buf.size()) == expect_bytes,
                 "kos chosen-ot payload size mismatch, got={}, expect={}",
                 buf.size(), expect_bytes);

    std::vector<uint128_t> cipher(choices.size() * 2);
    std::memcpy(cipher.data(), buf.data(), expect_bytes);

    std::vector<uint128_t> out(choices.size(), 0);
    for (size_t i = 0; i < choices.size(); ++i) {
      const size_t idx = choices[i] ? 1 : 0;
      out[i] = pads[i] ^ cipher[2 * i + idx];
    }
    return out;
  }

 private:
 yacl::crypto::OtSendStore base_ot_;
};

class ChosenOtSoftspokenSender {
 public:
  explicit ChosenOtSoftspokenSender(
      const std::shared_ptr<yacl::link::Context>& base_ot_ctx)
      : sender_(2, 0, false, false) {
    sender_.OneTimeSetup(base_ot_ctx);
  }

  void SendOn(const std::shared_ptr<yacl::link::Context>& io_ctx,
              absl::Span<const std::array<uint128_t, 2>> msgs,
              std::string_view tag) {
    std::vector<std::array<uint128_t, 2>> pads(msgs.size());
    sender_.Send(io_ctx, absl::MakeSpan(pads), false);

    std::vector<uint128_t> cipher(msgs.size() * 2);
    for (size_t i = 0; i < msgs.size(); ++i) {
      cipher[2 * i] = pads[i][0] ^ msgs[i][0];
      cipher[2 * i + 1] = pads[i][1] ^ msgs[i][1];
    }
    io_ctx->Send(io_ctx->NextRank(),
                 yacl::ByteContainerView(cipher.data(),
                                         cipher.size() * sizeof(uint128_t)),
                 tag);
  }

 private:
  yacl::crypto::SoftspokenOtExtSender sender_;
};

class ChosenOtSoftspokenReceiver {
 public:
  explicit ChosenOtSoftspokenReceiver(
      const std::shared_ptr<yacl::link::Context>& base_ot_ctx)
      : receiver_(2, 0, false, false) {
    receiver_.OneTimeSetup(base_ot_ctx);
  }

  std::vector<uint128_t> RecvOn(
      const std::shared_ptr<yacl::link::Context>& io_ctx,
      const std::vector<bool>& choices, std::string_view tag) {
    auto choice_bits = ToChoiceBits(choices);
    std::vector<uint128_t> pads(choices.size(), 0);
    receiver_.Recv(io_ctx, choice_bits, absl::MakeSpan(pads), false);

    auto buf = io_ctx->Recv(io_ctx->NextRank(), tag);
    const size_t expect_bytes = choices.size() * 2 * sizeof(uint128_t);
    YACL_ENFORCE(static_cast<size_t>(buf.size()) == expect_bytes,
                 "softspoken chosen-ot payload size mismatch, got={}, expect={}",
                 buf.size(), expect_bytes);

    std::vector<uint128_t> cipher(choices.size() * 2);
    std::memcpy(cipher.data(), buf.data(), expect_bytes);

    std::vector<uint128_t> out(choices.size(), 0);
    for (size_t i = 0; i < choices.size(); ++i) {
      const size_t idx = choices[i] ? 1 : 0;
      out[i] = pads[i] ^ cipher[2 * i + idx];
    }
    return out;
  }

 private:
  yacl::crypto::SoftspokenOtExtReceiver receiver_;
};

}  

struct SenderResult {
  size_t bytes = 0;
  double time_s = 0;
};

struct ReceiverResult {
  std::vector<uint128_t> values;
  std::vector<uint128_t> tags;
  std::vector<uint128_t> aux_shares;
  size_t bytes = 0;
  double time_s = 0;
};

struct ValueReceiverResult {
  std::vector<uint128_t> values;
  size_t bytes = 0;
  double time_s = 0;
};


inline SenderResult RunSilentSenderRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& values, const std::vector<uint128_t>& tags,
    const std::vector<uint128_t>& aux_shares, const ProtocolOptions& options) {
  YACL_ENFORCE(ctx != nullptr, "silent ote sender ctx is null");
  YACL_ENFORCE(!options.ote_address.empty(),
               "silent ote_address must not be empty");

  SenderResult result;
  if (values.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "sender start n=" << values.size()
        << ", batch_items=" << SilentOteBatchItemCount()
        << ", impl=" << examples::onemalpsu::OteBackendName(options.ote_backend)
        << ", address=" << options.ote_address;
    OteDebugLog(oss.str());
  }

  const auto begin = std::chrono::steady_clock::now();
  const size_t batch_items = SilentOteBatchItemCount();
  size_t batch_idx = 0;
  for (size_t offset = 0; offset < values.size();
       offset += batch_items, ++batch_idx) {
    const size_t batch_n = std::min(batch_items, values.size() - offset);
    const std::string address =
        MakeOteBatchAddress(options.ote_address, batch_idx);
    {
      std::ostringstream oss;
      oss << "sender silent batch start offset=" << offset
          << ", batch_n=" << batch_n << ", address=" << address;
      OteDebugLog(oss.str());
    }

    auto sock = ConnectOteSocket(address, true);
    osuCrypto::SilentOtExtSender sender;
    sender.configure(batch_n * 3, 2, SilentOteThreadCount(options),
                     osuCrypto::SilentSecType::Malicious);
    std::vector<std::array<SilentBlock, 2>> msgs(batch_n * 3);
    for (size_t i = 0; i < batch_n; ++i) {
      msgs[3 * i][0] = U128ToSilentBlock(values[offset + i]);
      msgs[3 * i][1] = osuCrypto::ZeroBlock;
      msgs[3 * i + 1][0] = U128ToSilentBlock(tags[offset + i]);
      msgs[3 * i + 1][1] = osuCrypto::ZeroBlock;
      msgs[3 * i + 2][0] = U128ToSilentBlock(aux_shares[offset + i]);
      msgs[3 * i + 2][1] = osuCrypto::ZeroBlock;
    }

    SilentPRNG prng(U128ToSilentBlock(yacl::crypto::FastRandU128()));
    coproto::sync_wait(sender.sendChosen(
        osuCrypto::span<std::array<SilentBlock, 2>>(msgs.data(), msgs.size()),
        prng, sock));
    FlushOteSocket(sock, address, "sender");
    result.bytes +=
        static_cast<size_t>(sock.bytesSent() + sock.bytesReceived());

    {
      std::ostringstream oss;
      oss << "sender silent batch done offset=" << offset
          << ", batch_n=" << batch_n;
      OteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "sender done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    OteDebugLog(oss.str());
  }
  return result;
}

inline ReceiverResult RunSilentReceiverRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint8_t>& choices, const ProtocolOptions& options) {
  YACL_ENFORCE(ctx != nullptr, "silent ote receiver ctx is null");
  YACL_ENFORCE(!options.ote_address.empty(),
               "silent ote_address must not be empty");

  ReceiverResult result;
  result.values.assign(choices.size(), 0);
  result.tags.assign(choices.size(), 0);
  result.aux_shares.assign(choices.size(), 0);
  if (choices.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "receiver start n=" << choices.size()
        << ", batch_items=" << SilentOteBatchItemCount()
        << ", impl=" << examples::onemalpsu::OteBackendName(options.ote_backend)
        << ", address=" << options.ote_address;
    OteDebugLog(oss.str());
  }

  const auto begin = std::chrono::steady_clock::now();
  const size_t batch_items = SilentOteBatchItemCount();
  size_t batch_idx = 0;
  for (size_t offset = 0; offset < choices.size();
       offset += batch_items, ++batch_idx) {
    const size_t batch_n = std::min(batch_items, choices.size() - offset);
    const std::string address =
        MakeOteBatchAddress(options.ote_address, batch_idx);
    {
      std::ostringstream oss;
      oss << "receiver silent batch start offset=" << offset
          << ", batch_n=" << batch_n << ", address=" << address;
      OteDebugLog(oss.str());
    }

    std::vector<bool> batch_choices(batch_n * 3, false);
    for (size_t i = 0; i < batch_n; ++i) {
      const bool choice = (choices[offset + i] & 1U) != 0U;
      batch_choices[3 * i] = choice;
      batch_choices[3 * i + 1] = choice;
      batch_choices[3 * i + 2] = choice;
    }

    auto sock = ConnectOteSocket(address, false);
    osuCrypto::SilentOtExtReceiver receiver;
    receiver.configure(batch_n * 3, 2, SilentOteThreadCount(options),
                       osuCrypto::SilentSecType::Malicious);
    auto choice_bits = ToSilentChoiceBits(batch_choices);
    std::vector<SilentBlock> recv_blocks(batch_n * 3, osuCrypto::ZeroBlock);
    SilentPRNG prng(U128ToSilentBlock(yacl::crypto::FastRandU128()));
    coproto::sync_wait(receiver.receiveChosen(
        choice_bits,
        osuCrypto::span<SilentBlock>(recv_blocks.data(), recv_blocks.size()),
        prng, sock));
    FlushOteSocket(sock, address, "receiver");
    result.bytes +=
        static_cast<size_t>(sock.bytesSent() + sock.bytesReceived());

    for (size_t i = 0; i < batch_n; ++i) {
      result.values[offset + i] = SilentBlockToU128(recv_blocks[3 * i]);
      result.tags[offset + i] = SilentBlockToU128(recv_blocks[3 * i + 1]);
      result.aux_shares[offset + i] =
          SilentBlockToU128(recv_blocks[3 * i + 2]);
    }

    {
      std::ostringstream oss;
      oss << "receiver silent batch done offset=" << offset
          << ", batch_n=" << batch_n;
      OteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "receiver done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    OteDebugLog(oss.str());
  }
  return result;
}

inline SenderResult RunSilentEqSenderRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& values, const std::vector<uint128_t>& tags,
    const std::vector<uint128_t>& aux_shares,
    const std::vector<uint8_t>& sender_share, const ProtocolOptions& options) {
  YACL_ENFORCE(ctx != nullptr, "silent eqote sender ctx is null");
  YACL_ENFORCE(!options.ote_address.empty(),
               "silent ote_address must not be empty");

  SenderResult result;
  if (values.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "sender start n=" << values.size()
        << ", batch_items=" << SilentOteBatchItemCount()
        << ", impl=" << examples::onemalpsu::OteBackendName(options.ote_backend)
        << "_eqote, address=" << options.ote_address;
    EqOteDebugLog(oss.str());
  }

  const auto begin = std::chrono::steady_clock::now();
  const size_t batch_items = SilentOteBatchItemCount();
  size_t batch_idx = 0;
  for (size_t offset = 0; offset < values.size();
       offset += batch_items, ++batch_idx) {
    const size_t batch_n = std::min(batch_items, values.size() - offset);
    const std::string address =
        MakeOteBatchAddress(options.ote_address, batch_idx);
    {
      std::ostringstream oss;
      oss << "sender silent batch start offset=" << offset
          << ", batch_n=" << batch_n << ", address=" << address;
      EqOteDebugLog(oss.str());
    }

    auto sock = ConnectOteSocket(address, true);
    osuCrypto::SilentOtExtSender sender;
    sender.configure(batch_n * 3, 2, SilentOteThreadCount(options),
                     osuCrypto::SilentSecType::Malicious);
    std::vector<std::array<SilentBlock, 2>> msgs(batch_n * 3);
    for (size_t i = 0; i < batch_n; ++i) {
      const size_t share_bit =
          static_cast<size_t>(sender_share[offset + i] & 1U);
      msgs[3 * i][0] = osuCrypto::ZeroBlock;
      msgs[3 * i][1] = osuCrypto::ZeroBlock;
      msgs[3 * i][share_bit] = U128ToSilentBlock(values[offset + i]);
      msgs[3 * i + 1][0] = osuCrypto::ZeroBlock;
      msgs[3 * i + 1][1] = osuCrypto::ZeroBlock;
      msgs[3 * i + 1][share_bit] = U128ToSilentBlock(tags[offset + i]);
      msgs[3 * i + 2][0] = osuCrypto::ZeroBlock;
      msgs[3 * i + 2][1] = osuCrypto::ZeroBlock;
      msgs[3 * i + 2][share_bit] = U128ToSilentBlock(aux_shares[offset + i]);
    }

    SilentPRNG prng(U128ToSilentBlock(yacl::crypto::FastRandU128()));
    coproto::sync_wait(sender.sendChosen(
        osuCrypto::span<std::array<SilentBlock, 2>>(msgs.data(), msgs.size()),
        prng, sock));
    FlushOteSocket(sock, address, "sender");
    result.bytes +=
        static_cast<size_t>(sock.bytesSent() + sock.bytesReceived());

    {
      std::ostringstream oss;
      oss << "sender silent batch done offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "sender done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    EqOteDebugLog(oss.str());
  }
  return result;
}

inline ReceiverResult RunSilentEqReceiverRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint8_t>& receiver_share,
    const ProtocolOptions& options) {
  YACL_ENFORCE(ctx != nullptr, "silent eqote receiver ctx is null");
  YACL_ENFORCE(!options.ote_address.empty(),
               "silent ote_address must not be empty");

  ReceiverResult result;
  result.values.assign(receiver_share.size(), 0);
  result.tags.assign(receiver_share.size(), 0);
  result.aux_shares.assign(receiver_share.size(), 0);
  if (receiver_share.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "receiver start n=" << receiver_share.size()
        << ", batch_items=" << SilentOteBatchItemCount()
        << ", impl=" << examples::onemalpsu::OteBackendName(options.ote_backend)
        << "_eqote, address=" << options.ote_address;
    EqOteDebugLog(oss.str());
  }

  const auto begin = std::chrono::steady_clock::now();
  const size_t batch_items = SilentOteBatchItemCount();
  size_t batch_idx = 0;
  for (size_t offset = 0; offset < receiver_share.size();
       offset += batch_items, ++batch_idx) {
    const size_t batch_n =
        std::min(batch_items, receiver_share.size() - offset);
    const std::string address =
        MakeOteBatchAddress(options.ote_address, batch_idx);
    {
      std::ostringstream oss;
      oss << "receiver silent batch start offset=" << offset
          << ", batch_n=" << batch_n << ", address=" << address;
      EqOteDebugLog(oss.str());
    }

    std::vector<bool> batch_choices(batch_n * 3, false);
    for (size_t i = 0; i < batch_n; ++i) {
      const bool choice = (receiver_share[offset + i] & 1U) != 0U;
      batch_choices[3 * i] = choice;
      batch_choices[3 * i + 1] = choice;
      batch_choices[3 * i + 2] = choice;
    }

    auto sock = ConnectOteSocket(address, false);
    osuCrypto::SilentOtExtReceiver receiver;
    receiver.configure(batch_n * 3, 2, SilentOteThreadCount(options),
                       osuCrypto::SilentSecType::Malicious);
    auto choice_bits = ToSilentChoiceBits(batch_choices);
    std::vector<SilentBlock> recv_blocks(batch_n * 3, osuCrypto::ZeroBlock);
    SilentPRNG prng(U128ToSilentBlock(yacl::crypto::FastRandU128()));
    coproto::sync_wait(receiver.receiveChosen(
        choice_bits,
        osuCrypto::span<SilentBlock>(recv_blocks.data(), recv_blocks.size()),
        prng, sock));
    FlushOteSocket(sock, address, "receiver");
    result.bytes +=
        static_cast<size_t>(sock.bytesSent() + sock.bytesReceived());

    for (size_t i = 0; i < batch_n; ++i) {
      result.values[offset + i] = SilentBlockToU128(recv_blocks[3 * i]);
      result.tags[offset + i] = SilentBlockToU128(recv_blocks[3 * i + 1]);
      result.aux_shares[offset + i] =
          SilentBlockToU128(recv_blocks[3 * i + 2]);
    }

    {
      std::ostringstream oss;
      oss << "receiver silent batch done offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "receiver done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    EqOteDebugLog(oss.str());
  }
  return result;
}

inline SenderResult RunSenderRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& values, const std::vector<uint128_t>& tags,
    const std::vector<uint128_t>& aux_shares, const ProtocolOptions& options) {
  YACL_ENFORCE(ctx != nullptr, "ote sender ctx is null");
  YACL_ENFORCE(values.size() == tags.size(),
               "ote sender values/tags size mismatch");
  YACL_ENFORCE(values.size() == aux_shares.size(),
               "ote sender values/aux_shares size mismatch");
  if (options.ote_backend == OteBackend::kSilent) {
    return RunSilentSenderRole(ctx, values, tags, aux_shares, options);
  }

  SenderResult result;
  if (values.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "sender start n=" << values.size()
        << ", batch_items=" << OteBatchItemCount() << ", impl=kos";
    OteDebugLog(oss.str());
  }

  const auto stats_begin = TakeStatsSnapshot(ctx);
  const auto begin = std::chrono::steady_clock::now();

  auto base_ctx = SpawnOteContext(ctx, "psu_ote_base");
  OteDebugLog("sender base_ot start");
  ChosenOtKosSender sender(base_ctx);
  OteDebugLog("sender base_ot done");

  const size_t batch_items = OteBatchItemCount();
  for (size_t offset = 0; offset < values.size(); offset += batch_items) {
    const size_t batch_n = std::min(batch_items, values.size() - offset);
    {
      std::ostringstream oss;
      oss << "sender kos batch start offset=" << offset
          << ", batch_n=" << batch_n;
      OteDebugLog(oss.str());
    }

    std::vector<std::array<uint128_t, 2>> msgs(batch_n * 3);
    for (size_t i = 0; i < batch_n; ++i) {
      msgs[3 * i][0] = values[offset + i];
      msgs[3 * i][1] = 0;
      msgs[3 * i + 1][0] = tags[offset + i];
      msgs[3 * i + 1][1] = 0;
      msgs[3 * i + 2][0] = aux_shares[offset + i];
      msgs[3 * i + 2][1] = 0;
    }

    auto io_ctx =
        SpawnOteContext(ctx, "psu_ote_batch_" + std::to_string(offset));
    sender.SendOn(io_ctx, absl::MakeSpan(msgs), kOteCipherTag);

    {
      std::ostringstream oss;
      oss << "sender kos batch done offset=" << offset
          << ", batch_n=" << batch_n;
      OteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  const auto stats_end = TakeStatsSnapshot(ctx);
  result.bytes = TotalBytesDelta(stats_begin, stats_end);
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "sender done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    OteDebugLog(oss.str());
  }
  return result;
}
inline ReceiverResult RunReceiverRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint8_t>& choices, const ProtocolOptions& options) {
  YACL_ENFORCE(ctx != nullptr, "ote receiver ctx is null");
  if (options.ote_backend == OteBackend::kSilent) {
    return RunSilentReceiverRole(ctx, choices, options);
  }

  ReceiverResult result;
  result.values.assign(choices.size(), 0);
  result.tags.assign(choices.size(), 0);
  result.aux_shares.assign(choices.size(), 0);
  if (choices.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "receiver start n=" << choices.size()
        << ", batch_items=" << OteBatchItemCount() << ", impl=kos";
    OteDebugLog(oss.str());
  }

  const auto stats_begin = TakeStatsSnapshot(ctx);
  const auto begin = std::chrono::steady_clock::now();

  auto base_ctx = SpawnOteContext(ctx, "psu_ote_base");
  OteDebugLog("receiver base_ot start");
  ChosenOtKosReceiver receiver(base_ctx);
  OteDebugLog("receiver base_ot done");

  const size_t batch_items = OteBatchItemCount();
  for (size_t offset = 0; offset < choices.size(); offset += batch_items) {
    const size_t batch_n = std::min(batch_items, choices.size() - offset);
    {
      std::ostringstream oss;
      oss << "receiver kos batch start offset=" << offset
          << ", batch_n=" << batch_n;
      OteDebugLog(oss.str());
    }

    std::vector<bool> batch_choices(batch_n * 3, false);
    for (size_t i = 0; i < batch_n; ++i) {
      const bool choice = (choices[offset + i] & 1U) != 0U;
      batch_choices[3 * i] = choice;
      batch_choices[3 * i + 1] = choice;
      batch_choices[3 * i + 2] = choice;
    }

    auto io_ctx =
        SpawnOteContext(ctx, "psu_ote_batch_" + std::to_string(offset));
    auto recv_blocks = receiver.RecvOn(io_ctx, batch_choices, kOteCipherTag);
    YACL_ENFORCE(recv_blocks.size() == batch_n * 3,
                 "ote recv block count mismatch, got={}, expect={}",
                 recv_blocks.size(), batch_n * 3);

    for (size_t i = 0; i < batch_n; ++i) {
      result.values[offset + i] = recv_blocks[3 * i];
      result.tags[offset + i] = recv_blocks[3 * i + 1];
      result.aux_shares[offset + i] = recv_blocks[3 * i + 2];
    }

    {
      std::ostringstream oss;
      oss << "receiver kos batch done offset=" << offset
          << ", batch_n=" << batch_n;
      OteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  const auto stats_end = TakeStatsSnapshot(ctx);
  result.bytes = TotalBytesDelta(stats_begin, stats_end);
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "receiver done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    OteDebugLog(oss.str());
  }
  return result;
}
inline SenderResult RunEqSenderRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& values, const std::vector<uint128_t>& tags,
    const std::vector<uint128_t>& aux_shares,
    const std::vector<uint8_t>& sender_share, const ProtocolOptions& options) {
  YACL_ENFORCE(ctx != nullptr, "eqote sender ctx is null");
  YACL_ENFORCE(values.size() == tags.size(),
               "eqote sender values/tags size mismatch");
  YACL_ENFORCE(values.size() == aux_shares.size(),
               "eqote sender values/aux_shares size mismatch");
  YACL_ENFORCE(values.size() == sender_share.size(),
               "eqote sender values/share size mismatch");
  if (options.ote_backend == OteBackend::kSilent) {
    return RunSilentEqSenderRole(ctx, values, tags, aux_shares, sender_share,
                                 options);
  }

  SenderResult result;
  if (values.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "sender start n=" << values.size()
        << ", batch_items=" << OteBatchItemCount() << ", impl=kos_eqote";
    EqOteDebugLog(oss.str());
  }

  const auto stats_begin = TakeStatsSnapshot(ctx);
  const auto begin = std::chrono::steady_clock::now();

  auto base_ctx = SpawnOteContext(ctx, "psu_eqote_base");
  EqOteDebugLog("sender base_ot start");
  ChosenOtKosSender sender(base_ctx);
  EqOteDebugLog("sender base_ot done");

  const size_t batch_items = OteBatchItemCount();
  for (size_t offset = 0; offset < values.size(); offset += batch_items) {
    const size_t batch_n = std::min(batch_items, values.size() - offset);
    {
      std::ostringstream oss;
      oss << "sender kos batch start offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }

    std::vector<std::array<uint128_t, 2>> msgs(batch_n * 3);
    for (size_t i = 0; i < batch_n; ++i) {
      const size_t share_bit =
          static_cast<size_t>(sender_share[offset + i] & 1U);
      msgs[3 * i][0] = 0;
      msgs[3 * i][1] = 0;
      msgs[3 * i][share_bit] = values[offset + i];
      msgs[3 * i + 1][0] = 0;
      msgs[3 * i + 1][1] = 0;
      msgs[3 * i + 1][share_bit] = tags[offset + i];
      msgs[3 * i + 2][0] = 0;
      msgs[3 * i + 2][1] = 0;
      msgs[3 * i + 2][share_bit] = aux_shares[offset + i];
    }

    auto io_ctx =
        SpawnOteContext(ctx, "psu_eqote_batch_" + std::to_string(offset));
    sender.SendOn(io_ctx, absl::MakeSpan(msgs), kEqOteCipherTag);

    {
      std::ostringstream oss;
      oss << "sender kos batch done offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  const auto stats_end = TakeStatsSnapshot(ctx);
  result.bytes = TotalBytesDelta(stats_begin, stats_end);
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "sender done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    EqOteDebugLog(oss.str());
  }
  return result;
}
inline ReceiverResult RunEqReceiverRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint8_t>& receiver_share,
    const ProtocolOptions& options) {
  YACL_ENFORCE(ctx != nullptr, "eqote receiver ctx is null");
  if (options.ote_backend == OteBackend::kSilent) {
    return RunSilentEqReceiverRole(ctx, receiver_share, options);
  }

  ReceiverResult result;
  result.values.assign(receiver_share.size(), 0);
  result.tags.assign(receiver_share.size(), 0);
  result.aux_shares.assign(receiver_share.size(), 0);
  if (receiver_share.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "receiver start n=" << receiver_share.size()
        << ", batch_items=" << OteBatchItemCount() << ", impl=kos_eqote";
    EqOteDebugLog(oss.str());
  }

  const auto stats_begin = TakeStatsSnapshot(ctx);
  const auto begin = std::chrono::steady_clock::now();

  auto base_ctx = SpawnOteContext(ctx, "psu_eqote_base");
  EqOteDebugLog("receiver base_ot start");
  ChosenOtKosReceiver receiver(base_ctx);
  EqOteDebugLog("receiver base_ot done");

  const size_t batch_items = OteBatchItemCount();
  for (size_t offset = 0; offset < receiver_share.size();
       offset += batch_items) {
    const size_t batch_n =
        std::min(batch_items, receiver_share.size() - offset);
    {
      std::ostringstream oss;
      oss << "receiver kos batch start offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }

    std::vector<bool> batch_choices(batch_n * 3, false);
    for (size_t i = 0; i < batch_n; ++i) {
      const bool choice = (receiver_share[offset + i] & 1U) != 0U;
      batch_choices[3 * i] = choice;
      batch_choices[3 * i + 1] = choice;
      batch_choices[3 * i + 2] = choice;
    }

    auto io_ctx =
        SpawnOteContext(ctx, "psu_eqote_batch_" + std::to_string(offset));
    auto recv_blocks =
        receiver.RecvOn(io_ctx, batch_choices, kEqOteCipherTag);
    YACL_ENFORCE(recv_blocks.size() == batch_n * 3,
                 "eqote recv block count mismatch, got={}, expect={}",
                 recv_blocks.size(), batch_n * 3);

    for (size_t i = 0; i < batch_n; ++i) {
      result.values[offset + i] = recv_blocks[3 * i];
      result.tags[offset + i] = recv_blocks[3 * i + 1];
      result.aux_shares[offset + i] = recv_blocks[3 * i + 2];
    }

    {
      std::ostringstream oss;
      oss << "receiver kos batch done offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  const auto stats_end = TakeStatsSnapshot(ctx);
  result.bytes = TotalBytesDelta(stats_begin, stats_end);
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "receiver done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    EqOteDebugLog(oss.str());
  }
  return result;
}
inline SenderResult RunEqValueSenderRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& values,
    const std::vector<uint8_t>& sender_share) {
  YACL_ENFORCE(ctx != nullptr, "eqote sender ctx is null");
  YACL_ENFORCE(values.size() == sender_share.size(),
               "eqote sender values/share size mismatch");

  SenderResult result;
  if (values.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "sender start n=" << values.size()
        << ", batch_items=" << OteBatchItemCount()
        << ", impl=softspoken_eqote_single";
    EqOteDebugLog(oss.str());
  }

  const auto stats_begin = TakeStatsSnapshot(ctx);
  const auto begin = std::chrono::steady_clock::now();

  auto base_ctx = SpawnOteContext(ctx, "sh_psu_eqote_base");
  EqOteDebugLog("sender value setup start");
  ChosenOtSoftspokenSender sender(base_ctx);
  EqOteDebugLog("sender value setup done");

  const size_t batch_items = OteBatchItemCount();
  for (size_t offset = 0; offset < values.size(); offset += batch_items) {
    const size_t batch_n = std::min(batch_items, values.size() - offset);
    {
      std::ostringstream oss;
      oss << "sender value batch start offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }

    std::vector<std::array<uint128_t, 2>> msgs(batch_n);
    for (size_t i = 0; i < batch_n; ++i) {
      const size_t share_bit =
          static_cast<size_t>(sender_share[offset + i] & 1U);
      msgs[i][0] = 0;
      msgs[i][1] = 0;
      msgs[i][share_bit] = values[offset + i];
    }

    auto io_ctx =
        SpawnOteContext(ctx, "sh_psu_eqote_batch_" + std::to_string(offset));
    sender.SendOn(io_ctx, absl::MakeSpan(msgs), kEqOteValueCipherTag);

    {
      std::ostringstream oss;
      oss << "sender value batch done offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  const auto stats_end = TakeStatsSnapshot(ctx);
  result.bytes = TotalBytesDelta(stats_begin, stats_end);
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "sender value done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    EqOteDebugLog(oss.str());
  }
  return result;
}

inline ValueReceiverResult RunEqValueReceiverRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint8_t>& receiver_share) {
  YACL_ENFORCE(ctx != nullptr, "eqote receiver ctx is null");

  ValueReceiverResult result;
  result.values.assign(receiver_share.size(), 0);
  if (receiver_share.empty()) {
    return result;
  }

  {
    std::ostringstream oss;
    oss << "receiver start n=" << receiver_share.size()
        << ", batch_items=" << OteBatchItemCount()
        << ", impl=softspoken_eqote_single";
    EqOteDebugLog(oss.str());
  }

  const auto stats_begin = TakeStatsSnapshot(ctx);
  const auto begin = std::chrono::steady_clock::now();

  auto base_ctx = SpawnOteContext(ctx, "sh_psu_eqote_base");
  EqOteDebugLog("receiver value setup start");
  ChosenOtSoftspokenReceiver receiver(base_ctx);
  EqOteDebugLog("receiver value setup done");

  const size_t batch_items = OteBatchItemCount();
  for (size_t offset = 0; offset < receiver_share.size();
       offset += batch_items) {
    const size_t batch_n =
        std::min(batch_items, receiver_share.size() - offset);
    {
      std::ostringstream oss;
      oss << "receiver value batch start offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }

    std::vector<bool> batch_choices(batch_n, false);
    for (size_t i = 0; i < batch_n; ++i) {
      batch_choices[i] = (receiver_share[offset + i] & 1U) != 0U;
    }

    auto io_ctx =
        SpawnOteContext(ctx, "sh_psu_eqote_batch_" + std::to_string(offset));
    auto recv_blocks =
        receiver.RecvOn(io_ctx, batch_choices, kEqOteValueCipherTag);
    YACL_ENFORCE(recv_blocks.size() == batch_n,
                 "eqote value recv block count mismatch, got={}, expect={}",
                 recv_blocks.size(), batch_n);

    for (size_t i = 0; i < batch_n; ++i) {
      result.values[offset + i] = recv_blocks[i];
    }

    {
      std::ostringstream oss;
      oss << "receiver value batch done offset=" << offset
          << ", batch_n=" << batch_n;
      EqOteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  const auto stats_end = TakeStatsSnapshot(ctx);
  result.bytes = TotalBytesDelta(stats_begin, stats_end);
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "receiver value done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    EqOteDebugLog(oss.str());
  }
  return result;
}

inline SenderResult RunChosenSenderRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<std::array<uint128_t, 2>>& messages,
    std::string_view label) {
  YACL_ENFORCE(ctx != nullptr, "chosen-ot sender ctx is null");

  SenderResult result;
  if (messages.empty()) {
    return result;
  }

  const std::string label_str =
      label.empty() ? "onemalpsu_chosen_ote" : std::string(label);
  const std::string cipher_tag = label_str + "_cipher";

  {
    std::ostringstream oss;
    oss << "sender start n=" << messages.size()
        << ", batch_items=" << OteBatchItemCount()
        << ", label=" << label_str << ", impl=softspoken";
    ChosenOteDebugLog(oss.str());
  }

  const auto stats_begin = TakeStatsSnapshot(ctx);
  const auto begin = std::chrono::steady_clock::now();

  auto base_ctx = SpawnOteContext(ctx, label_str + "_base");
  ChosenOteDebugLog("sender setup start");
  ChosenOtSoftspokenSender sender(base_ctx);
  ChosenOteDebugLog("sender setup done");

  const size_t batch_items = OteBatchItemCount();
  for (size_t offset = 0; offset < messages.size(); offset += batch_items) {
    const size_t batch_n = std::min(batch_items, messages.size() - offset);
    {
      std::ostringstream oss;
      oss << "sender batch start offset=" << offset << ", batch_n=" << batch_n
          << ", label=" << label_str;
      ChosenOteDebugLog(oss.str());
    }

    auto io_ctx =
        SpawnOteContext(ctx, label_str + "_batch_" + std::to_string(offset));
    sender.SendOn(io_ctx,
                  absl::Span<const std::array<uint128_t, 2>>(
                      messages.data() + offset, batch_n),
                  cipher_tag);

    {
      std::ostringstream oss;
      oss << "sender batch done offset=" << offset << ", batch_n=" << batch_n
          << ", label=" << label_str;
      ChosenOteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  const auto stats_end = TakeStatsSnapshot(ctx);
  result.bytes = TotalBytesDelta(stats_begin, stats_end);
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "sender done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s << ", label=" << label_str;
    ChosenOteDebugLog(oss.str());
  }
  return result;
}

inline ValueReceiverResult RunChosenReceiverRole(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint8_t>& choices, std::string_view label) {
  YACL_ENFORCE(ctx != nullptr, "chosen-ot receiver ctx is null");

  ValueReceiverResult result;
  result.values.assign(choices.size(), 0);
  if (choices.empty()) {
    return result;
  }

  const std::string label_str =
      label.empty() ? "onemalpsu_chosen_ote" : std::string(label);
  const std::string cipher_tag = label_str + "_cipher";

  {
    std::ostringstream oss;
    oss << "receiver start n=" << choices.size()
        << ", batch_items=" << OteBatchItemCount()
        << ", label=" << label_str << ", impl=softspoken";
    ChosenOteDebugLog(oss.str());
  }

  const auto stats_begin = TakeStatsSnapshot(ctx);
  const auto begin = std::chrono::steady_clock::now();

  auto base_ctx = SpawnOteContext(ctx, label_str + "_base");
  ChosenOteDebugLog("receiver setup start");
  ChosenOtSoftspokenReceiver receiver(base_ctx);
  ChosenOteDebugLog("receiver setup done");

  const size_t batch_items = OteBatchItemCount();
  for (size_t offset = 0; offset < choices.size(); offset += batch_items) {
    const size_t batch_n = std::min(batch_items, choices.size() - offset);
    {
      std::ostringstream oss;
      oss << "receiver batch start offset=" << offset
          << ", batch_n=" << batch_n << ", label=" << label_str;
      ChosenOteDebugLog(oss.str());
    }

    std::vector<bool> batch_choices(batch_n, false);
    for (size_t i = 0; i < batch_n; ++i) {
      batch_choices[i] = (choices[offset + i] & 1U) != 0U;
    }

    auto io_ctx =
        SpawnOteContext(ctx, label_str + "_batch_" + std::to_string(offset));
    auto recv_blocks = receiver.RecvOn(io_ctx, batch_choices, cipher_tag);
    YACL_ENFORCE(recv_blocks.size() == batch_n,
                 "chosen-ot recv block count mismatch, got={}, expect={}",
                 recv_blocks.size(), batch_n);

    for (size_t i = 0; i < batch_n; ++i) {
      result.values[offset + i] = recv_blocks[i];
    }

    {
      std::ostringstream oss;
      oss << "receiver batch done offset=" << offset
          << ", batch_n=" << batch_n << ", label=" << label_str;
      ChosenOteDebugLog(oss.str());
    }
  }

  const auto end = std::chrono::steady_clock::now();
  const auto stats_end = TakeStatsSnapshot(ctx);
  result.bytes = TotalBytesDelta(stats_begin, stats_end);
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "receiver done bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s << ", label=" << label_str;
    ChosenOteDebugLog(oss.str());
  }
  return result;
}

}  
