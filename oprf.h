#pragma once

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

#include "coproto/Socket/AsioSocket.h"
#include "coproto/coproto.h"
#include "examples/onemalpsu/coproto_asio_globals.h"
#include "examples/onemalpsu/debug_logging.h"
#include "examples/onemalpsu/volePSI/RsOprf.h"
#include "yacl/base/exception.h"
#include "yacl/base/int128.h"
#include "yacl/crypto/rand/rand.h"

namespace examples::onemalpsu::oprf {

using OkvsBackend = volePSI::RsOprfOkvsBackend;

namespace {

inline void OprfDebugLog(const std::string& message) {
  debug::LogKv("oprf", message);
}

inline void FlushOprfSocket(coproto::Socket& sock,
                            const std::string& address,
                            std::string_view role) {
  OprfDebugLog(std::string(role) + " flush start address=" + address);
  coproto::sync_wait(sock.flush());
  OprfDebugLog(std::string(role) + " flush done address=" + address);
}

inline oc::block U128ToBlock(uint128_t v) {
  oc::block b;
  static_assert(sizeof(b) == sizeof(v));
  std::memcpy(&b, &v, sizeof(v));
  return b;
}

inline uint128_t BlockToU128(const oc::block& b) {
  uint128_t v = 0;
  static_assert(sizeof(v) == sizeof(b));
  std::memcpy(&v, &b, sizeof(b));
  return v;
}

inline std::vector<oc::block> ToBlocks(const std::vector<uint128_t>& values) {
  static_assert(sizeof(oc::block) == sizeof(uint128_t));
  std::vector<oc::block> out(values.size());
  if (!values.empty()) {
    std::memcpy(out.data(), values.data(), values.size() * sizeof(uint128_t));
  }
  return out;
}

inline std::vector<uint128_t> ToU128(const std::vector<oc::block>& values) {
  static_assert(sizeof(oc::block) == sizeof(uint128_t));
  std::vector<uint128_t> out(values.size(), 0);
  if (!values.empty()) {
    std::memcpy(out.data(), values.data(), values.size() * sizeof(oc::block));
  }
  return out;
}

struct ParsedOprfAddress {
  std::string host;
  uint16_t port = 0;
};

inline ParsedOprfAddress ParseOprfAddress(const std::string& address) {
  const auto pos = address.rfind(':');
  YACL_ENFORCE(pos != std::string::npos,
               "oprf address must be host:port, got={}", address);
  ParsedOprfAddress parsed;
  parsed.host = address.substr(0, pos);
  const auto port_str = address.substr(pos + 1);
  int port = 0;
  try {
    port = std::stoi(port_str);
  } catch (const std::exception&) {
    YACL_THROW("invalid oprf port in address: {}", address);
  }
  YACL_ENFORCE(port > 0 && port <= 65535, "invalid oprf port={}", port);
  parsed.port = static_cast<uint16_t>(port);
  return parsed;
}

inline size_t OprfThreadCount() {
  static const size_t thread_count = [] {
    if (const char* env = std::getenv("ONEMALPSU_OPRF_THREADS")) {
      char* end = nullptr;
      const auto parsed = std::strtoull(env, &end, 10);
      if (end != env && *end == '\0' && parsed > 0) {
        return static_cast<size_t>(parsed);
      }
    }
    return static_cast<size_t>(1);
  }();
  return thread_count;
}

inline bool OprfReducedRounds() {
  static const bool enabled = [] {
    const char* env = std::getenv("ONEMALPSU_OPRF_REDUCED_ROUNDS");
    if (env == nullptr) {
      return false;
    }
    const std::string value(env);
    return value == "1" || value == "true" || value == "TRUE" ||
           value == "on" || value == "ON";
  }();
  return enabled;
}

inline coproto::AsioSocket ConnectOprfSocket(const std::string& address,
                                             bool server) {
  {
    std::ostringstream oss;
    oss << "connect start address=" << address << ", server=" << server;
    OprfDebugLog(oss.str());
  }
  if (server) {
    auto sock = coproto::asioConnect(address, true);
    OprfDebugLog("connect done address=" + address + ", server=1");
    return sock;
  }

  constexpr int kMaxRetry = 200;
  for (int attempt = 0; attempt < kMaxRetry; ++attempt) {
    try {
      auto sock = coproto::asioConnect(address, false);
      std::ostringstream oss;
      oss << "connect done address=" << address << ", server=0"
          << ", attempts=" << (attempt + 1);
      OprfDebugLog(oss.str());
      return sock;
    } catch (const std::exception& e) {
      if (attempt == 0 || (attempt + 1) % 20 == 0) {
        std::ostringstream oss;
        oss << "connect retry address=" << address
            << ", next_attempt=" << (attempt + 2)
            << ", error=" << e.what();
        OprfDebugLog(oss.str());
      }
      if (attempt + 1 == kMaxRetry) {
        throw;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
  YACL_THROW("failed to connect oprf socket: {}", address);
}

}  

struct ReceiverResult {
  std::vector<uint128_t> outputs;
  size_t bytes = 0;
  double time_s = 0;
};

struct SenderState {
  std::unique_ptr<volePSI::RsOprfSender> sender;
  std::vector<uint128_t> outputs;
  size_t bytes = 0;
  double time_s = 0;
};

inline ReceiverResult RunReceiverRole(const std::vector<uint128_t>& inputs,
                                      const std::string& address,
                                      bool server = false,
                                      OkvsBackend okvs_backend =
                                          OkvsBackend::Rr22Baxos) {
  ReceiverResult result;
  result.outputs.assign(inputs.size(), 0);
  if (inputs.empty()) {
    return result;
  }

  auto sock = ConnectOprfSocket(address, server);
  auto input_blocks = ToBlocks(inputs);
  std::vector<oc::block> output_blocks(inputs.size());
  oc::PRNG prng(U128ToBlock(yacl::crypto::FastRandU128()));
  volePSI::RsOprfReceiver receiver;
  receiver.mMalicious = true;
  receiver.mOkvsBackend = okvs_backend;

  {
    std::ostringstream oss;
    oss << "receiver start address=" << address << ", n=" << inputs.size()
        << ", threads=" << OprfThreadCount()
        << ", reduced_rounds=" << OprfReducedRounds();
    OprfDebugLog(oss.str());
  }

  const auto begin = std::chrono::steady_clock::now();
  coproto::sync_wait(receiver.receive(
      oc::span<const oc::block>(input_blocks.data(), input_blocks.size()),
      oc::span<oc::block>(output_blocks.data(), output_blocks.size()), prng,
      sock, OprfThreadCount(), OprfReducedRounds()));
  FlushOprfSocket(sock, address, "receiver");
  const auto end = std::chrono::steady_clock::now();

  result.outputs = ToU128(output_blocks);
  result.bytes =
      static_cast<size_t>(sock.bytesSent() + sock.bytesReceived());
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "receiver done address=" << address << ", bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    OprfDebugLog(oss.str());
  }
  return result;
}

inline SenderState RunSenderRole(size_t receiver_input_count,
                                 const std::vector<uint128_t>& eval_inputs,
                                 const std::string& address,
                                 bool server = true,
                                 OkvsBackend okvs_backend =
                                     OkvsBackend::Rr22Baxos) {
  SenderState result;
  result.sender = std::make_unique<volePSI::RsOprfSender>();
  result.outputs.assign(eval_inputs.size(), 0);
  if (receiver_input_count == 0 && eval_inputs.empty()) {
    return result;
  }

  auto sock = ConnectOprfSocket(address, server);
  oc::PRNG prng(U128ToBlock(yacl::crypto::FastRandU128()));
  result.sender->mMalicious = true;
  result.sender->mOkvsBackend = okvs_backend;

  {
    std::ostringstream oss;
    oss << "sender start address=" << address
        << ", receiver_inputs=" << receiver_input_count
        << ", local_eval_inputs=" << eval_inputs.size()
        << ", threads=" << OprfThreadCount()
        << ", reduced_rounds=" << OprfReducedRounds();
    OprfDebugLog(oss.str());
  }

  const auto begin = std::chrono::steady_clock::now();
  if (receiver_input_count != 0) {
    coproto::sync_wait(result.sender->send(receiver_input_count, prng, sock,
                                           OprfThreadCount(),
                                           OprfReducedRounds()));
  }

  auto eval_blocks = ToBlocks(eval_inputs);
  std::vector<oc::block> output_blocks(eval_inputs.size());
  if (!eval_inputs.empty()) {
    result.sender->eval(oc::span<const oc::block>(eval_blocks.data(),
                                                  eval_blocks.size()),
                        oc::span<oc::block>(output_blocks.data(),
                                            output_blocks.size()),
                        OprfThreadCount());
  }
  FlushOprfSocket(sock, address, "sender");
  const auto end = std::chrono::steady_clock::now();

  result.outputs = ToU128(output_blocks);
  result.bytes =
      static_cast<size_t>(sock.bytesSent() + sock.bytesReceived());
  result.time_s = std::chrono::duration<double>(end - begin).count();
  {
    std::ostringstream oss;
    oss << "sender done address=" << address << ", bytes=" << result.bytes
        << ", elapsed_s=" << result.time_s;
    OprfDebugLog(oss.str());
  }
  return result;
}

inline std::vector<uint128_t> Eval(SenderState& state,
                                   const std::vector<uint128_t>& inputs) {
  if (inputs.empty()) {
    return {};
  }
  auto input_blocks = ToBlocks(inputs);
  std::vector<oc::block> output_blocks(inputs.size());
  YACL_ENFORCE(state.sender != nullptr, "oprf sender state is not initialized");
  state.sender->eval(oc::span<const oc::block>(input_blocks.data(),
                                               input_blocks.size()),
                     oc::span<oc::block>(output_blocks.data(),
                                         output_blocks.size()),
                     OprfThreadCount());
  return ToU128(output_blocks);
}

}  
