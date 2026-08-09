#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "examples/onemalpsu/PSO/pso.h"
#include "examples/onemalpsu/protocol.h"
#include "examples/onemalpsu/silent_code.h"
#include "yacl/base/byte_container_view.h"
#include "yacl/base/int128.h"
#include "yacl/crypto/hash/hash_utils.h"
#include "yacl/link/factory.h"

namespace {

constexpr size_t kDefaultSenderSize = 1 << 12;
constexpr size_t kDefaultReceiverSize = 1 << 12;
constexpr size_t kDefaultPartyThreads = 1;
constexpr size_t kDefaultIntersection = 700;
constexpr size_t kSizeBits = sizeof(size_t) * 8;
constexpr char kRank0Address[] = "127.0.0.1:13001";
constexpr char kRank1Address[] = "127.0.0.1:13002";
constexpr char kSsoprfAddress[] = "127.0.0.1:13003";
constexpr char kOprfAddress[] = "127.0.0.1:13004";
constexpr char kEqualityOprfAddress[] = "127.0.0.1:13005";
constexpr char kOteAddress[] = "127.0.0.1:13006";
constexpr char kDemoSsmqrpmtShareTag[] = "onemalpsu_demo_ssmqrpmt_share";
constexpr char kDemoPsoSecretShareTag[] = "onemalpsu_demo_pso_secret_share";

enum class DemoProtocol {
  kMqrpmt = 0,
  kSsmqrpmt = 1,
  kPsu = 2,
  kPsuEqote = 3,
  kShPsu = 4,
  kPsoCardinality = 5,
  kPsoIntersection = 6,
  kPsoCardSum = 7,
  kPsoSecretShare = 8,
};

struct DemoConfig {
  DemoProtocol protocol = DemoProtocol::kMqrpmt;
  size_t sender_size = kDefaultSenderSize;
  size_t receiver_size = kDefaultReceiverSize;
  size_t party_threads = kDefaultPartyThreads;
  size_t intersection = kDefaultIntersection;
  size_t indexed_equality_tag_bits = 64;
  examples::onemalpsu::OteBackend ote_backend =
      examples::onemalpsu::OteBackend::kSilent;
  examples::onemalpsu::OkvsBackend okvs_backend =
      examples::onemalpsu::OkvsBackend::kBaxos;
  bool security_profile_explicit = false;
  examples::onemalpsu::SecurityProfile security_profile =
      examples::onemalpsu::SecurityProfile::kSemiHonest;
};

DemoConfig gConfig;

double BytesToMB(size_t bytes) {
  return static_cast<double>(bytes) / (1024.0 * 1024.0);
}

std::string U128ToString(uint128_t value) {
  if (value == 0) {
    return "0";
  }

  std::string out;
  while (value != 0) {
    const auto digit = static_cast<unsigned>(value % 10);
    out.push_back(static_cast<char>('0' + digit));
    value /= 10;
  }
  std::reverse(out.begin(), out.end());
  return out;
}

size_t CountOnes(const std::vector<uint8_t>& bits) {
  size_t count = 0;
  for (uint8_t bit : bits) {
    count += (bit & 1U) != 0U;
  }
  return count;
}

size_t CountXorOnes(const std::vector<uint8_t>& lhs,
                    const std::vector<uint8_t>& rhs) {
  if (lhs.size() != rhs.size()) {
    throw std::invalid_argument("share size mismatch");
  }
  size_t count = 0;
  for (size_t i = 0; i < lhs.size(); ++i) {
    count += ((lhs[i] ^ rhs[i]) & 1U) != 0U;
  }
  return count;
}

const char* DemoProtocolName(DemoProtocol protocol) {
  switch (protocol) {
    case DemoProtocol::kMqrpmt:
      return "mqrpmt";
    case DemoProtocol::kSsmqrpmt:
      return "ssmqrpmt";
    case DemoProtocol::kPsu:
      return "psu";
    case DemoProtocol::kPsuEqote:
      return "psu_eqote";
    case DemoProtocol::kShPsu:
      return "sh_psu";
    case DemoProtocol::kPsoCardinality:
      return "pso_cardinality";
    case DemoProtocol::kPsoIntersection:
      return "pso_intersection";
    case DemoProtocol::kPsoCardSum:
      return "pso_cardsum";
    case DemoProtocol::kPsoSecretShare:
      return "pso_secret_share";
  }
  return "unknown";
}

examples::onemalpsu::OteBackend ParseOteBackendValue(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(),
                 [](unsigned char ch) {
                   return static_cast<char>(std::tolower(ch));
                 });
  if (value == "kos") {
    return examples::onemalpsu::OteBackend::kKos;
  }
  if (value == "silent") {
    return examples::onemalpsu::OteBackend::kSilent;
  }
  throw std::invalid_argument("invalid --ote-backend value: " + value);
}

examples::onemalpsu::OkvsBackend ParseOkvsBackendValue(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(),
                 [](unsigned char ch) {
                   return static_cast<char>(std::tolower(ch));
                 });
  if (value == "baxos" || value == "rr22") {
    return examples::onemalpsu::OkvsBackend::kBaxos;
  }
  if (value == "bandokvs" || value == "bpsy23") {
    return examples::onemalpsu::OkvsBackend::kBandOkvs;
  }
  throw std::invalid_argument("invalid --okvs-backend value: " + value);
}

examples::onemalpsu::SecurityProfile ParseSecurityProfileValue(
    std::string value) {
  std::transform(value.begin(), value.end(), value.begin(),
                 [](unsigned char ch) {
                   return static_cast<char>(std::tolower(ch));
                 });
  if (value == "semi-honest" || value == "semi_honest") {
    return examples::onemalpsu::SecurityProfile::kSemiHonest;
  }
  if (value == "malicious-sender-prototype" ||
      value == "malicious_sender_prototype") {
    return examples::onemalpsu::SecurityProfile::kMaliciousSenderPrototype;
  }
  if (value == "malicious-sender" || value == "malicious_sender") {
    return examples::onemalpsu::SecurityProfile::kMaliciousSender;
  }
  throw std::invalid_argument("invalid --security value: " + value);
}

size_t ParseSizeValue(const std::string& arg, const std::string& prefix) {
  const auto value = arg.substr(prefix.size());
  if (value.empty()) {
    throw std::invalid_argument("missing numeric value for " + prefix);
  }
  size_t parsed = 0;
  try {
    parsed = static_cast<size_t>(std::stoull(value));
  } catch (const std::exception&) {
    throw std::invalid_argument("invalid numeric value: " + arg);
  }
  return parsed;
}

bool IsUnsignedDecimal(const std::string& value) {
  return !value.empty() &&
         std::all_of(value.begin(), value.end(),
                     [](unsigned char ch) { return std::isdigit(ch) != 0; });
}

size_t ParseSizeFromLog2(const std::string& value, const std::string& name) {
  const auto bits = ParseSizeValue(name + "=" + value, name + "=");
  if (bits >= kSizeBits) {
    throw std::invalid_argument(name + " is too large: " + value);
  }
  return size_t{1} << bits;
}

DemoConfig ParseDemoConfig(int argc, char** argv) {
  DemoConfig config;
  size_t positional_count = 0;
  for (int i = 1; i < argc; ++i) {
    std::string arg(argv[i]);
    std::string value;
    if (arg.rfind("--protocol=", 0) == 0) {
      value = arg.substr(std::string("--protocol=").size());
    } else if (arg == "--protocol") {
      if (i + 1 >= argc) {
        throw std::invalid_argument("missing value for --protocol");
      }
      value = argv[++i];
    } else if (arg.rfind("--sender-size=", 0) == 0) {
      config.sender_size = ParseSizeValue(arg, "--sender-size=");
      continue;
    } else if (arg == "--sender-size") {
      if (i + 1 >= argc) {
        throw std::invalid_argument("missing value for --sender-size");
      }
      config.sender_size = ParseSizeValue(
          std::string("--sender-size=") + argv[++i], "--sender-size=");
      continue;
    } else if (arg.rfind("--receiver-size=", 0) == 0) {
      config.receiver_size = ParseSizeValue(arg, "--receiver-size=");
      continue;
    } else if (arg == "--receiver-size") {
      if (i + 1 >= argc) {
        throw std::invalid_argument("missing value for --receiver-size");
      }
      config.receiver_size = ParseSizeValue(
          std::string("--receiver-size=") + argv[++i], "--receiver-size=");
      continue;
    } else if (arg.rfind("--ote-backend=", 0) == 0) {
      config.ote_backend =
          ParseOteBackendValue(arg.substr(std::string("--ote-backend=").size()));
      continue;
    } else if (arg == "--ote-backend") {
      if (i + 1 >= argc) {
        throw std::invalid_argument("missing value for --ote-backend");
      }
      config.ote_backend = ParseOteBackendValue(argv[++i]);
      continue;
    } else if (arg.rfind("--okvs-backend=", 0) == 0) {
      config.okvs_backend = ParseOkvsBackendValue(
          arg.substr(std::string("--okvs-backend=").size()));
      continue;
    } else if (arg == "--okvs-backend") {
      if (i + 1 >= argc) {
        throw std::invalid_argument("missing value for --okvs-backend");
      }
      config.okvs_backend = ParseOkvsBackendValue(argv[++i]);
      continue;
    } else if (arg.rfind("--security=", 0) == 0) {
      config.security_profile = ParseSecurityProfileValue(
          arg.substr(std::string("--security=").size()));
      config.security_profile_explicit = true;
      continue;
    } else if (arg == "--security") {
      if (i + 1 >= argc) {
        throw std::invalid_argument("missing value for --security");
      }
      config.security_profile = ParseSecurityProfileValue(argv[++i]);
      config.security_profile_explicit = true;
      continue;
    } else if (arg.rfind("--party-threads=", 0) == 0) {
      config.party_threads = ParseSizeValue(arg, "--party-threads=");
      continue;
    } else if (arg == "--party-threads") {
      if (i + 1 >= argc) {
        throw std::invalid_argument("missing value for --party-threads");
      }
      config.party_threads = ParseSizeValue(
          std::string("--party-threads=") + argv[++i], "--party-threads=");
      continue;
    } else if (arg.rfind("--equality-tag-bits=", 0) == 0) {
      config.indexed_equality_tag_bits =
          ParseSizeValue(arg, "--equality-tag-bits=");
      continue;
    } else if (arg == "--equality-tag-bits") {
      if (i + 1 >= argc) {
        throw std::invalid_argument("missing value for --equality-tag-bits");
      }
      config.indexed_equality_tag_bits = ParseSizeValue(
          std::string("--equality-tag-bits=") + argv[++i],
          "--equality-tag-bits=");
      continue;
    } else {
      value = arg;
    }

    if (value == "mqrpmt") {
      config.protocol = DemoProtocol::kMqrpmt;
      continue;
    }
    if (value == "ssmqrpmt") {
      config.protocol = DemoProtocol::kSsmqrpmt;
      continue;
    }
    if (value == "psu") {
      config.protocol = DemoProtocol::kPsu;
      continue;
    }
    if (value == "psu_eqote") {
      config.protocol = DemoProtocol::kPsuEqote;
      continue;
    }
    if (value == "sh_psu" || value == "semi_psu") {
      config.protocol = DemoProtocol::kShPsu;
      continue;
    }
    if (value == "pso_cardinality") {
      config.protocol = DemoProtocol::kPsoCardinality;
      continue;
    }
    if (value == "pso_intersection") {
      config.protocol = DemoProtocol::kPsoIntersection;
      continue;
    }
    if (value == "pso_cardsum") {
      config.protocol = DemoProtocol::kPsoCardSum;
      continue;
    }
    if (value == "pso_secret_share") {
      config.protocol = DemoProtocol::kPsoSecretShare;
      continue;
    }
    if (IsUnsignedDecimal(value)) {
      if (positional_count == 0) {
        config.sender_size = ParseSizeFromLog2(value, "sender-size-log2");
      } else if (positional_count == 1) {
        config.receiver_size = ParseSizeFromLog2(value, "receiver-size-log2");
      } else if (positional_count == 2) {
        config.party_threads = ParseSizeValue("party-threads=" + value,
                                             "party-threads=");
      } else {
        throw std::invalid_argument("too many positional numeric arguments");
      }
      ++positional_count;
      continue;
    }
    throw std::invalid_argument("unknown protocol argument: " + arg);
  }

  if (positional_count != 0 && positional_count != 3) {
    throw std::invalid_argument(
        "positional form requires sender_log2 receiver_log2 party_threads");
  }
  if (config.party_threads == 0) {
    throw std::invalid_argument("party_threads must be positive");
  }
  if (config.indexed_equality_tag_bits != 64 &&
      config.indexed_equality_tag_bits != 80) {
    throw std::invalid_argument("equality tag width must be 64 or 80 bits");
  }
  config.intersection = std::min(
      kDefaultIntersection, std::min(config.sender_size, config.receiver_size));
  return config;
}

std::vector<uint128_t> CreateRangeItems(size_t begin, size_t size) {
  std::vector<uint128_t> ret;
  ret.reserve(size);
  for (size_t i = 0; i < size; ++i) {
    ret.push_back(yacl::crypto::Blake3_128(std::to_string(begin + i)));
  }
  return ret;
}

std::vector<uint128_t> MakeSenderSet() {
  auto sender_only =
      CreateRangeItems(0, gConfig.sender_size - gConfig.intersection);
  auto common = CreateRangeItems(gConfig.sender_size, gConfig.intersection);
  std::vector<uint128_t> sender_set = std::move(sender_only);
  sender_set.insert(sender_set.end(), common.begin(), common.end());
  const char* include_zero = std::getenv("ONEMALPSU_DEMO_INCLUDE_ZERO");
  if (include_zero != nullptr && std::string(include_zero) != "0" &&
      gConfig.sender_size > gConfig.intersection && !sender_set.empty()) {
    sender_set.front() = 0;
  }
  return sender_set;
}

std::vector<uint128_t> MakeReceiverSet() {
  auto common = CreateRangeItems(gConfig.sender_size, gConfig.intersection);
  auto receiver_only =
      CreateRangeItems(gConfig.sender_size + gConfig.intersection,
                       gConfig.receiver_size - gConfig.intersection);
  std::vector<uint128_t> receiver_set = std::move(common);
  receiver_set.insert(receiver_set.end(), receiver_only.begin(),
                      receiver_only.end());
  return receiver_set;
}

std::vector<uint128_t> MakeSenderValues() {
  std::vector<uint128_t> values;
  values.reserve(gConfig.sender_size);
  for (size_t i = 0; i < gConfig.sender_size; ++i) {
    values.push_back(static_cast<uint128_t>(static_cast<uint32_t>(i + 1)));
  }
  return values;
}

std::shared_ptr<yacl::link::Context> CreateLinkContext(size_t rank) {
  yacl::link::ContextDesc desc;
  desc.id = "onemalpsu-demo";
  desc.connect_retry_times = 180;
  desc.connect_retry_interval_ms = 200;
  desc.recv_timeout_ms = 600000;
  desc.throttle_window_size = 0;
  desc.parties.emplace_back("party-0", kRank0Address);
  desc.parties.emplace_back("party-1", kRank1Address);

  auto ctx = yacl::link::FactoryBrpc().CreateContext(desc, rank);
  ctx->SetRecvTimeout(desc.recv_timeout_ms);
  ctx->SetThrottleWindowSize(0);
  ctx->ConnectToMesh();
  return ctx;
}

void PrintSenderSummary(const examples::onemalpsu::ProtocolResult& result) {
  std::cout << "Linear MQRPMT sender finished"
            << ", |X|=" << gConfig.sender_size
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.okvs_backend)
            << ", party_threads=" << result.party_threads
            << ", total_time_s=" << result.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.total_bytes)
            << ", ssoprf_time_s=" << result.ssoprf_time_s
            << ", ssoprf_comm_mb=" << BytesToMB(result.ssoprf_bytes)
            << std::endl;
}

void PrintSharedSenderSummary(
    const examples::onemalpsu::SharedMembershipResult& result,
    size_t local_share_ones) {
  std::cout << "Linear SSMQRPMT sender finished"
            << ", |X|=" << gConfig.sender_size
            << ", local_share_ones=" << local_share_ones
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.okvs_backend)
            << ", party_threads=" << result.party_threads
            << ", peqt_bits=" << result.peqt_width_bits
            << ", total_time_s=" << result.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.total_bytes)
            << ", ssoprf_time_s=" << result.ssoprf_time_s
            << ", ssoprf_comm_mb=" << BytesToMB(result.ssoprf_bytes)
            << std::endl;
}

void PrintReceiverSummary(const examples::onemalpsu::ProtocolResult& result,
                          size_t hits) {
  std::cout << "Linear MQRPMT receiver finished"
            << ", |X|=" << gConfig.sender_size
            << ", |Y|=" << gConfig.receiver_size
            << ", |X∩Y|=" << hits
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.okvs_backend)
            << ", party_threads=" << result.party_threads
            << ", peqt_bits=" << result.peqt_width_bits
            << ", total_time_s=" << result.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.total_bytes)
            << ", ssoprf_time_s=" << result.ssoprf_time_s
            << ", ssoprf_comm_mb=" << BytesToMB(result.ssoprf_bytes)
            << std::endl;
}

void PrintSharedReceiverSummary(
    const examples::onemalpsu::SharedMembershipResult& result, size_t hits,
    size_t local_share_ones) {
  std::cout << "Linear SSMQRPMT receiver finished"
            << ", |X|=" << gConfig.sender_size
            << ", |Y|=" << gConfig.receiver_size
            << ", |X∩Y|=" << hits
            << ", local_share_ones=" << local_share_ones
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.okvs_backend)
            << ", party_threads=" << result.party_threads
            << ", peqt_bits=" << result.peqt_width_bits
            << ", total_time_s=" << result.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.total_bytes)
            << ", ssoprf_time_s=" << result.ssoprf_time_s
            << ", ssoprf_comm_mb=" << BytesToMB(result.ssoprf_bytes)
            << std::endl;
}

void PrintPsuSenderSummary(const examples::onemalpsu::PsuResult& result) {
  const bool uses_oprf =
      result.variant != examples::onemalpsu::PsuVariant::kSemiHonestEqote;
  const std::string final_ot_label =
      result.variant == examples::onemalpsu::PsuVariant::kClassic ? "ote"
                                                                  : "eqote";
  const bool is_semi_honest =
      result.security_profile ==
      examples::onemalpsu::SecurityProfile::kSemiHonest;
  const bool is_prototype =
      result.security_profile ==
      examples::onemalpsu::SecurityProfile::kMaliciousSenderPrototype;
  std::cout
      << (is_semi_honest ? "Semi-honest PSU sender finished"
          : is_prototype ? "Malicious-sender PSU prototype finished"
                         : "Malicious-sender PSU sender finished")
            << ", total_time_s=" << result.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.total_bytes)
            << ", |X|=" << gConfig.sender_size
            << ", psu_variant="
            << examples::onemalpsu::PsuVariantName(result.variant)
            << ", security_profile="
            << examples::onemalpsu::SecurityProfileName(
                   result.security_profile)
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.okvs_backend)
            << ", party_threads=" << result.party_threads
            << ", peqt_bits=" << result.peqt_width_bits
            << ", breakdown_step2_time_s=" << result.mqrpmt_time_s
            << ", breakdown_step2_comm_mb=" << BytesToMB(result.mqrpmt_bytes)
            << ", breakdown_step2_ssoprf_comm_mb="
            << BytesToMB(result.mqrpmt_ssoprf_bytes)
            << ", breakdown_step2_link_comm_mb="
            << BytesToMB(result.mqrpmt_link_bytes)
            << ", breakdown_step2_peqt_comm_mb="
            << BytesToMB(result.peqt_bytes);
  if (uses_oprf) {
    std::cout << ", final_ot_backend="
              << examples::onemalpsu::OteBackendName(result.ote_backend);
  }
  if (uses_oprf) {
    std::cout << ", breakdown_oprf_time_s=" << result.oprf_time_s
              << ", breakdown_oprf_comm_mb=" << BytesToMB(result.oprf_bytes);
  }
  std::cout << ", breakdown_" << final_ot_label
            << "_time_s=" << result.final_ot_time_s
            << ", breakdown_" << final_ot_label
            << "_comm_mb=" << BytesToMB(result.final_ot_bytes) << std::endl;
}

void PrintPsuReceiverSummary(const examples::onemalpsu::PsuResult& result) {
  const bool uses_oprf =
      result.variant != examples::onemalpsu::PsuVariant::kSemiHonestEqote;
  const std::string final_ot_label =
      result.variant == examples::onemalpsu::PsuVariant::kClassic ? "ote"
                                                                  : "eqote";
  const bool is_semi_honest =
      result.security_profile ==
      examples::onemalpsu::SecurityProfile::kSemiHonest;
  const bool is_prototype =
      result.security_profile ==
      examples::onemalpsu::SecurityProfile::kMaliciousSenderPrototype;
  std::cout
      << (is_semi_honest ? "Semi-honest PSU receiver finished"
          : is_prototype ? "Malicious-sender PSU prototype finished"
                         : "Malicious-sender PSU receiver finished")
            << ", total_time_s=" << result.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.total_bytes)
            << ", |X|=" << gConfig.sender_size
            << ", |Y|=" << gConfig.receiver_size
            << ", |X∪Y|=" << result.union_set.size()
            << ", psu_variant="
            << examples::onemalpsu::PsuVariantName(result.variant)
            << ", security_profile="
            << examples::onemalpsu::SecurityProfileName(
                   result.security_profile)
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.okvs_backend)
            << ", party_threads=" << result.party_threads
            << ", peqt_bits=" << result.peqt_width_bits
            << ", breakdown_step2_time_s=" << result.mqrpmt_time_s
            << ", breakdown_step2_comm_mb=" << BytesToMB(result.mqrpmt_bytes)
            << ", breakdown_step2_ssoprf_comm_mb="
            << BytesToMB(result.mqrpmt_ssoprf_bytes)
            << ", breakdown_step2_link_comm_mb="
            << BytesToMB(result.mqrpmt_link_bytes)
            << ", breakdown_step2_peqt_comm_mb="
            << BytesToMB(result.peqt_bytes);
  if (uses_oprf) {
    std::cout << ", final_ot_backend="
              << examples::onemalpsu::OteBackendName(result.ote_backend);
  }
  if (uses_oprf) {
    std::cout << ", breakdown_oprf_time_s=" << result.oprf_time_s
              << ", breakdown_oprf_comm_mb=" << BytesToMB(result.oprf_bytes);
  }
  std::cout << ", breakdown_" << final_ot_label
            << "_time_s=" << result.final_ot_time_s
            << ", breakdown_" << final_ot_label
            << "_comm_mb=" << BytesToMB(result.final_ot_bytes) << std::endl;
}

void PrintPsoCardinalitySenderSummary(
    const examples::onemalpsu::pso::CardinalitySenderResult& result) {
  std::cout << "PSO cardinality sender finished"
            << ", |X|=" << gConfig.sender_size
            << ", party_threads=" << result.stats.party_threads
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.stats.okvs_backend)
            << ", peqt_bits=" << result.stats.peqt_width_bits
            << ", total_time_s=" << result.stats.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.stats.total_bytes)
            << ", mqrpmt_time_s=" << result.stats.mqrpmt_time_s
            << ", mqrpmt_comm_mb=" << BytesToMB(result.stats.mqrpmt_bytes)
            << std::endl;
}

void PrintPsoCardinalityReceiverSummary(
    const examples::onemalpsu::pso::CardinalityReceiverResult& result) {
  std::cout << "PSO cardinality receiver finished"
            << ", |X|=" << gConfig.sender_size
            << ", |Y|=" << gConfig.receiver_size
            << ", |X∩Y|=" << result.intersection_cardinality
            << ", party_threads=" << result.stats.party_threads
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.stats.okvs_backend)
            << ", peqt_bits=" << result.stats.peqt_width_bits
            << ", total_time_s=" << result.stats.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.stats.total_bytes)
            << ", mqrpmt_time_s=" << result.stats.mqrpmt_time_s
            << ", mqrpmt_comm_mb=" << BytesToMB(result.stats.mqrpmt_bytes)
            << std::endl;
}

void PrintPsoIntersectionSenderSummary(
    const examples::onemalpsu::pso::IntersectionSenderResult& result) {
  std::cout << "PSO intersection sender finished"
            << ", |X|=" << gConfig.sender_size
            << ", party_threads=" << result.stats.party_threads
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.stats.okvs_backend)
            << ", peqt_bits=" << result.stats.peqt_width_bits
            << ", total_time_s=" << result.stats.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.stats.total_bytes)
            << ", breakdown_mqrpmt_time_s=" << result.stats.mqrpmt_time_s
            << ", breakdown_mqrpmt_comm_mb="
            << BytesToMB(result.stats.mqrpmt_bytes)
            << ", breakdown_ote_time_s=" << result.stats.ote_time_s
            << ", breakdown_ote_comm_mb=" << BytesToMB(result.stats.ote_bytes)
            << std::endl;
}

void PrintPsoIntersectionReceiverSummary(
    const examples::onemalpsu::pso::IntersectionReceiverResult& result) {
  std::cout << "PSO intersection receiver finished"
            << ", |X|=" << gConfig.sender_size
            << ", |Y|=" << gConfig.receiver_size
            << ", |X∩Y|=" << result.intersection_cardinality
            << ", party_threads=" << result.stats.party_threads
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.stats.okvs_backend)
            << ", peqt_bits=" << result.stats.peqt_width_bits
            << ", total_time_s=" << result.stats.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.stats.total_bytes)
            << ", breakdown_mqrpmt_time_s=" << result.stats.mqrpmt_time_s
            << ", breakdown_mqrpmt_comm_mb="
            << BytesToMB(result.stats.mqrpmt_bytes)
            << ", breakdown_ote_time_s=" << result.stats.ote_time_s
            << ", breakdown_ote_comm_mb=" << BytesToMB(result.stats.ote_bytes)
            << std::endl;
}

void PrintPsoCardSumSenderSummary(
    const examples::onemalpsu::pso::CardSumSenderResult& result) {
  std::cout << "PSO cardsum sender finished"
            << ", |X|=" << gConfig.sender_size
            << ", |X∩Y|=" << result.intersection_cardinality
            << ", value_bits="
            << examples::onemalpsu::pso::CardSumValueBits()
            << ", modulus_bits="
            << examples::onemalpsu::pso::CardSumModulusBits()
            << ", sum=" << U128ToString(result.intersection_sum)
            << ", modulus=" << U128ToString(result.modulus)
            << ", party_threads=" << result.stats.party_threads
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.stats.okvs_backend)
            << ", peqt_bits=" << result.stats.peqt_width_bits
            << ", total_time_s=" << result.stats.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.stats.total_bytes)
            << ", breakdown_mqrpmt_time_s=" << result.stats.mqrpmt_time_s
            << ", breakdown_mqrpmt_comm_mb="
            << BytesToMB(result.stats.mqrpmt_bytes)
            << ", breakdown_cardsum_time_s=" << result.stats.ote_time_s
            << ", breakdown_cardsum_comm_mb="
            << BytesToMB(result.stats.ote_bytes) << std::endl;
}

void PrintPsoCardSumReceiverSummary(
    const examples::onemalpsu::pso::CardSumReceiverResult& result) {
  std::cout << "PSO cardsum receiver finished"
            << ", |X|=" << gConfig.sender_size
            << ", |Y|=" << gConfig.receiver_size
            << ", |X∩Y|=" << result.intersection_cardinality
            << ", value_bits="
            << examples::onemalpsu::pso::CardSumValueBits()
            << ", modulus_bits="
            << examples::onemalpsu::pso::CardSumModulusBits()
            << ", masked_sum=" << U128ToString(result.masked_sum)
            << ", modulus=" << U128ToString(result.modulus)
            << ", party_threads=" << result.stats.party_threads
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.stats.okvs_backend)
            << ", peqt_bits=" << result.stats.peqt_width_bits
            << ", total_time_s=" << result.stats.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.stats.total_bytes)
            << ", breakdown_mqrpmt_time_s=" << result.stats.mqrpmt_time_s
            << ", breakdown_mqrpmt_comm_mb="
            << BytesToMB(result.stats.mqrpmt_bytes)
            << ", breakdown_cardsum_time_s=" << result.stats.ote_time_s
            << ", breakdown_cardsum_comm_mb="
            << BytesToMB(result.stats.ote_bytes) << std::endl;
}

void PrintPsoSecretShareSenderSummary(
    const examples::onemalpsu::pso::SecretShareSenderResult& result) {
  std::cout << "PSO secret-share sender finished"
            << ", |X|=" << gConfig.sender_size
            << ", share_count=" << result.shares.size()
            << ", party_threads=" << result.stats.party_threads
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.stats.okvs_backend)
            << ", peqt_bits=" << result.stats.peqt_width_bits
            << ", total_time_s=" << result.stats.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.stats.total_bytes)
            << ", breakdown_mqrpmt_time_s=" << result.stats.mqrpmt_time_s
            << ", breakdown_mqrpmt_comm_mb="
            << BytesToMB(result.stats.mqrpmt_bytes)
            << ", breakdown_ote_time_s=" << result.stats.ote_time_s
            << ", breakdown_ote_comm_mb=" << BytesToMB(result.stats.ote_bytes)
            << std::endl;
}

void PrintPsoSecretShareReceiverSummary(
    const examples::onemalpsu::pso::SecretShareReceiverResult& result) {
  std::cout << "PSO secret-share receiver finished"
            << ", |X|=" << gConfig.sender_size
            << ", |Y|=" << gConfig.receiver_size
            << ", |X∩Y|=" << result.intersection_cardinality
            << ", share_count=" << result.shares.size()
            << ", party_threads=" << result.stats.party_threads
            << ", okvs_backend="
            << examples::onemalpsu::OkvsBackendName(result.stats.okvs_backend)
            << ", peqt_bits=" << result.stats.peqt_width_bits
            << ", total_time_s=" << result.stats.total_time_s
            << ", total_comm_mb=" << BytesToMB(result.stats.total_bytes)
            << ", breakdown_mqrpmt_time_s=" << result.stats.mqrpmt_time_s
            << ", breakdown_mqrpmt_comm_mb="
            << BytesToMB(result.stats.mqrpmt_bytes)
            << ", breakdown_ote_time_s=" << result.stats.ote_time_s
            << ", breakdown_ote_comm_mb=" << BytesToMB(result.stats.ote_bytes)
            << std::endl;
}

void SendDemoShare(const std::shared_ptr<yacl::link::Context>& ctx,
                   const std::vector<uint8_t>& share) {
  ctx->SendAsync(ctx->NextRank(),
                 yacl::ByteContainerView(share.data(), share.size()),
                 kDemoSsmqrpmtShareTag);
}

std::vector<uint8_t> RecvDemoShare(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t expected_size) {
  auto buf = ctx->Recv(ctx->PrevRank(), kDemoSsmqrpmtShareTag);
  if (static_cast<size_t>(buf.size()) != expected_size) {
    throw std::runtime_error("demo share size mismatch");
  }
  std::vector<uint8_t> share(expected_size, 0);
  if (expected_size != 0) {
    std::memcpy(share.data(), buf.data(), expected_size);
  }
  return share;
}

void SendDemoU128Vector(const std::shared_ptr<yacl::link::Context>& ctx,
                        const std::vector<uint128_t>& values,
                        const char* tag) {
  ctx->Send(ctx->NextRank(),
            yacl::ByteContainerView(values.data(),
                                    values.size() * sizeof(uint128_t)),
            tag);
}

std::vector<uint128_t> RecvDemoU128Vector(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t expected_size,
    const char* tag) {
  auto buf = ctx->Recv(ctx->PrevRank(), tag);
  if (static_cast<size_t>(buf.size()) != expected_size * sizeof(uint128_t)) {
    throw std::runtime_error("demo uint128 vector size mismatch");
  }
  std::vector<uint128_t> values(expected_size, 0);
  if (expected_size != 0) {
    std::memcpy(values.data(), buf.data(), expected_size * sizeof(uint128_t));
  }
  return values;
}

#if !defined(ONEMALPSU_ROLE)
#error "ONEMALPSU_ROLE must be defined as 0(sender) or 1(receiver)"
#endif

#if ONEMALPSU_ROLE == 0
constexpr size_t kRoleRank = 0;
constexpr char kRoleName[] = "sender";
#elif ONEMALPSU_ROLE == 1
constexpr size_t kRoleRank = 1;
constexpr char kRoleName[] = "receiver";
#else
#error "ONEMALPSU_ROLE must be 0(sender) or 1(receiver)"
#endif

}  

int main(int argc, char** argv) {
  try {
    gConfig = ParseDemoConfig(argc, argv);
    const DemoProtocol protocol = gConfig.protocol;
    auto ctx = CreateLinkContext(kRoleRank);

    examples::onemalpsu::ProtocolOptions options;
    options.okvs_backend = gConfig.okvs_backend;
    options.party_threads = gConfig.party_threads;
    options.ote_backend = gConfig.ote_backend;
    options.indexed_equality_tag_bits = gConfig.indexed_equality_tag_bits;
    if (gConfig.security_profile_explicit) {
      options.security_profile = gConfig.security_profile;
    } else if (protocol == DemoProtocol::kPsu ||
               protocol == DemoProtocol::kPsuEqote) {
      options.security_profile =
          examples::onemalpsu::SecurityProfile::kMaliciousSenderPrototype;
    }
    if (options.security_profile ==
        examples::onemalpsu::SecurityProfile::kMaliciousSender) {
      options.ssoprf_backend =
          examples::onemalpsu::SsoprfBackend::kAprr24OneSidedChecked;
      options.peqt_backend =
          examples::onemalpsu::PeqtBackend::kOneSidedAuthenticatedGmw;
    } else if (options.security_profile ==
               examples::onemalpsu::SecurityProfile::kMaliciousSenderPrototype) {
      options.ssoprf_backend =
          examples::onemalpsu::SsoprfBackend::kAprr24Raw;
      options.peqt_backend =
          examples::onemalpsu::PeqtBackend::kOneSidedAuthenticatedGmw;
    }
    options.ssoprf_address = kSsoprfAddress;
    options.oprf_address = kOprfAddress;
    options.equality_oprf_address = kEqualityOprfAddress;
    options.ote_address = kOteAddress;

    std::cout << "onemalpsu role=" << kRoleName << ", rank=" << kRoleRank
              << ", protocol=" << DemoProtocolName(protocol)
              << ", peer="
              << (kRoleRank == 0 ? "receiver" : "sender")
              << ", sender_size=" << gConfig.sender_size
              << ", receiver_size=" << gConfig.receiver_size
              << ", intersection=" << gConfig.intersection
              << ", party_threads=" << gConfig.party_threads
              << ", okvs_backend="
              << examples::onemalpsu::OkvsBackendName(
                     gConfig.okvs_backend)
              << ", security_profile="
              << examples::onemalpsu::SecurityProfileName(
                     options.security_profile)
              << ", silent_code="
              << examples::onemalpsu::SilentCompressionCodeName()
              << ", equality_tag_bits="
              << options.indexed_equality_tag_bits;
    if (protocol == DemoProtocol::kPsu || protocol == DemoProtocol::kPsuEqote) {
      std::cout << ", ote_backend="
                << examples::onemalpsu::OteBackendName(gConfig.ote_backend);
    }
    std::cout << std::endl;

    if (protocol == DemoProtocol::kMqrpmt && kRoleRank == 0) {
      auto sender_set = MakeSenderSet();
      auto result = examples::onemalpsu::RunLinearMqrpmtSender(
          ctx, sender_set, gConfig.receiver_size, options);
      if (!result.has_value()) {
        std::cerr << "linear MQRPMT sender failed" << std::endl;
        return 1;
      }
      PrintSenderSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kMqrpmt) {
      auto receiver_set = MakeReceiverSet();
      auto result = examples::onemalpsu::RunLinearMqrpmtReceiver(
          ctx, gConfig.sender_size, receiver_set, options);
      if (!result.has_value()) {
        std::cerr << "linear MQRPMT receiver failed" << std::endl;
        return 1;
      }

      auto sender_set = MakeSenderSet();
      if (!examples::onemalpsu::CheckMembershipVector(sender_set, receiver_set,
                                                      result->membership)) {
        std::cerr << "membership vector check failed" << std::endl;
        return 1;
      }

      size_t hits = 0;
      for (uint8_t bit : result->membership) {
        hits += bit != 0U;
      }
      PrintReceiverSummary(*result, hits);
      return 0;
    }

    if (protocol == DemoProtocol::kPsoCardinality && kRoleRank == 0) {
      auto sender_set = MakeSenderSet();
      auto result = examples::onemalpsu::pso::RunIntersectionCardinalitySender(
          ctx, sender_set, gConfig.receiver_size, options);
      if (!result.has_value()) {
        std::cerr << "PSO cardinality sender failed" << std::endl;
        return 1;
      }
      PrintPsoCardinalitySenderSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsoCardinality) {
      auto receiver_set = MakeReceiverSet();
      auto result =
          examples::onemalpsu::pso::RunIntersectionCardinalityReceiver(
              ctx, gConfig.sender_size, receiver_set, options);
      if (!result.has_value()) {
        std::cerr << "PSO cardinality receiver failed" << std::endl;
        return 1;
      }
      if (result->intersection_cardinality != gConfig.intersection) {
        std::cerr << "PSO cardinality check failed" << std::endl;
        return 1;
      }
      PrintPsoCardinalityReceiverSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsoIntersection && kRoleRank == 0) {
      auto sender_set = MakeSenderSet();
      auto result = examples::onemalpsu::pso::RunIntersectionSender(
          ctx, sender_set, gConfig.receiver_size, options);
      if (!result.has_value()) {
        std::cerr << "PSO intersection sender failed" << std::endl;
        return 1;
      }
      PrintPsoIntersectionSenderSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsoIntersection) {
      auto receiver_set = MakeReceiverSet();
      auto result = examples::onemalpsu::pso::RunIntersectionReceiver(
          ctx, gConfig.sender_size, receiver_set, options);
      if (!result.has_value()) {
        std::cerr << "PSO intersection receiver failed" << std::endl;
        return 1;
      }

      auto sender_set = MakeSenderSet();
      if (!examples::onemalpsu::pso::CheckIntersection(
              sender_set, receiver_set, result->intersection)) {
        std::cerr << "PSO intersection check failed" << std::endl;
        return 1;
      }

      PrintPsoIntersectionReceiverSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsoCardSum && kRoleRank == 0) {
      auto sender_set = MakeSenderSet();
      auto sender_values = MakeSenderValues();
      const auto modulus = examples::onemalpsu::pso::DefaultCardSumModulus();
      auto result = examples::onemalpsu::pso::RunCardSumSender(
          ctx, sender_set, sender_values, gConfig.receiver_size, modulus,
          options);
      if (!result.has_value()) {
        std::cerr << "PSO cardsum sender failed" << std::endl;
        return 1;
      }

      auto receiver_set = MakeReceiverSet();
      if (!examples::onemalpsu::pso::CheckCardSum(
              sender_set, sender_values, receiver_set,
              result->intersection_sum, result->intersection_cardinality,
              result->modulus)) {
        std::cerr << "PSO cardsum check failed" << std::endl;
        return 1;
      }

      PrintPsoCardSumSenderSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsoCardSum) {
      auto receiver_set = MakeReceiverSet();
      const auto modulus = examples::onemalpsu::pso::DefaultCardSumModulus();
      auto result = examples::onemalpsu::pso::RunCardSumReceiver(
          ctx, gConfig.sender_size, receiver_set, modulus, options);
      if (!result.has_value()) {
        std::cerr << "PSO cardsum receiver failed" << std::endl;
        return 1;
      }
      if (result->intersection_cardinality != gConfig.intersection) {
        std::cerr << "PSO cardsum cardinality check failed" << std::endl;
        return 1;
      }
      PrintPsoCardSumReceiverSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsoSecretShare && kRoleRank == 0) {
      auto sender_set = MakeSenderSet();
      auto result = examples::onemalpsu::pso::RunSecretShareSender(
          ctx, sender_set, gConfig.receiver_size, options);
      if (!result.has_value()) {
        std::cerr << "PSO secret-share sender failed" << std::endl;
        return 1;
      }

      SendDemoU128Vector(ctx, result->shares, kDemoPsoSecretShareTag);
      PrintPsoSecretShareSenderSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsoSecretShare) {
      auto receiver_set = MakeReceiverSet();
      auto result = examples::onemalpsu::pso::RunSecretShareReceiver(
          ctx, gConfig.sender_size, receiver_set, options);
      if (!result.has_value()) {
        std::cerr << "PSO secret-share receiver failed" << std::endl;
        return 1;
      }

      auto sender_shares =
          RecvDemoU128Vector(ctx, result->shares.size(), kDemoPsoSecretShareTag);
      auto sender_set = MakeSenderSet();
      if (!examples::onemalpsu::pso::CheckSecretShares(
              sender_set, receiver_set, sender_shares, result->shares)) {
        std::cerr << "PSO secret-share check failed" << std::endl;
        return 1;
      }

      PrintPsoSecretShareReceiverSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsu && kRoleRank == 0) {
      auto sender_set = MakeSenderSet();
      auto result = examples::onemalpsu::RunMaliciousPsuSender(
          ctx, sender_set, gConfig.receiver_size, options);
      if (!result.has_value()) {
        std::cerr << "malicious PSU sender failed" << std::endl;
        return 1;
      }
      PrintPsuSenderSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsu) {
      auto receiver_set = MakeReceiverSet();
      auto result = examples::onemalpsu::RunMaliciousPsuReceiver(
          ctx, gConfig.sender_size, receiver_set, options);
      if (!result.has_value()) {
        std::cerr << "malicious PSU receiver failed" << std::endl;
        return 1;
      }

      auto sender_set = MakeSenderSet();
      if (!examples::onemalpsu::CheckUnionVector(sender_set, receiver_set,
                                                 result->union_set)) {
        std::cerr << "union vector check failed" << std::endl;
        return 1;
      }

      PrintPsuReceiverSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsuEqote && kRoleRank == 0) {
      auto sender_set = MakeSenderSet();
      auto result = examples::onemalpsu::RunMaliciousPsuEqoteSender(
          ctx, sender_set, gConfig.receiver_size, options);
      if (!result.has_value()) {
        std::cerr << "malicious PSU eqote sender failed" << std::endl;
        return 1;
      }
      PrintPsuSenderSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kPsuEqote) {
      auto receiver_set = MakeReceiverSet();
      auto result = examples::onemalpsu::RunMaliciousPsuEqoteReceiver(
          ctx, gConfig.sender_size, receiver_set, options);
      if (!result.has_value()) {
        std::cerr << "malicious PSU eqote receiver failed" << std::endl;
        return 1;
      }

      auto sender_set = MakeSenderSet();
      if (!examples::onemalpsu::CheckUnionVector(sender_set, receiver_set,
                                                 result->union_set)) {
        std::cerr << "union vector check failed" << std::endl;
        return 1;
      }

      PrintPsuReceiverSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kShPsu && kRoleRank == 0) {
      auto sender_set = MakeSenderSet();
      auto result = examples::onemalpsu::RunSemiHonestPsuSender(
          ctx, sender_set, gConfig.receiver_size, options);
      if (!result.has_value()) {
        std::cerr << "semi-honest PSU sender failed" << std::endl;
        return 1;
      }
      PrintPsuSenderSummary(*result);
      return 0;
    }

    if (protocol == DemoProtocol::kShPsu) {
      auto receiver_set = MakeReceiverSet();
      auto result = examples::onemalpsu::RunSemiHonestPsuReceiver(
          ctx, gConfig.sender_size, receiver_set, options);
      if (!result.has_value()) {
        std::cerr << "semi-honest PSU receiver failed" << std::endl;
        return 1;
      }

      auto sender_set = MakeSenderSet();
      if (!examples::onemalpsu::CheckUnionVector(sender_set, receiver_set,
                                                 result->union_set)) {
        std::cerr << "union vector check failed" << std::endl;
        return 1;
      }

      PrintPsuReceiverSummary(*result);
      return 0;
    }

    if (kRoleRank == 0) {
      auto sender_set = MakeSenderSet();
      auto result = examples::onemalpsu::RunLinearSsmqrpmtSender(
          ctx, sender_set, gConfig.receiver_size, options);
      if (!result.has_value()) {
        std::cerr << "linear SSMQRPMT sender failed" << std::endl;
        return 1;
      }

      SendDemoShare(ctx, result->membership_share);
      PrintSharedSenderSummary(*result, CountOnes(result->membership_share));
      return 0;
    }

    auto receiver_set = MakeReceiverSet();
    auto result = examples::onemalpsu::RunLinearSsmqrpmtReceiver(
        ctx, gConfig.sender_size, receiver_set, options);
    if (!result.has_value()) {
      std::cerr << "linear SSMQRPMT receiver failed" << std::endl;
      return 1;
    }

    auto sender_share = RecvDemoShare(ctx, result->membership_share.size());
    auto sender_set = MakeSenderSet();
    if (!examples::onemalpsu::CheckSharedMembershipVector(
            sender_set, receiver_set, sender_share, result->membership_share)) {
      std::cerr << "shared membership vector check failed" << std::endl;
      return 1;
    }

    PrintSharedReceiverSummary(*result,
                               CountXorOnes(sender_share,
                                            result->membership_share),
                               CountOnes(result->membership_share));
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "onemalpsu failed: " << e.what() << std::endl;
    return 1;
  }
}
