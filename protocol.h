#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "yacl/base/int128.h"
#include "yacl/link/context.h"

namespace examples::onemalpsu {

enum class OkvsBackend {
  kBaxos = 0,
  kBandOkvs = 1,
};

enum class PsuVariant {
  kClassic = 0,
  kEqote = 1,
  kSemiHonestEqote = 2,
};

enum class OteBackend {
  kKos = 0,
  kSilent = 1,
};

enum class SecurityProfile {
  kSemiHonest = 0,
  kMaliciousSenderPrototype = 1,
  kMaliciousSender = 2,
};

enum class SsoprfBackend {
  kAprr24Raw = 0,
  kAprr24OneSidedChecked = 1,
};

enum class PeqtBackend {
  kSemiHonestGmw = 0,
  kOneSidedAuthenticatedGmw = 1,
};

struct ProtocolOptions {
  OkvsBackend okvs_backend = OkvsBackend::kBaxos;
  size_t party_threads = 1;
  size_t statistical_security = 40;
  OteBackend ote_backend = OteBackend::kKos;
  SecurityProfile security_profile = SecurityProfile::kSemiHonest;
  SsoprfBackend ssoprf_backend = SsoprfBackend::kAprr24Raw;
  PeqtBackend peqt_backend = PeqtBackend::kSemiHonestGmw;
  size_t indexed_equality_tag_bits = 64;
  std::string ssoprf_address;
  std::string oprf_address;
  std::string equality_oprf_address;
  std::string ote_address;
};

struct ProtocolResult {
  std::vector<uint8_t> membership;
  size_t ssoprf_bytes = 0;
  size_t total_bytes = 0;
  double ssoprf_time_s = 0;
  double total_time_s = 0;
  size_t party_threads = 1;
  size_t peqt_width_bits = 0;
  OkvsBackend okvs_backend = OkvsBackend::kBaxos;
};

struct SharedMembershipResult {
  std::vector<uint8_t> membership_share;
  size_t ssoprf_bytes = 0;
  size_t total_bytes = 0;
  double ssoprf_time_s = 0;
  double total_time_s = 0;
  size_t party_threads = 1;
  size_t peqt_width_bits = 0;
  OkvsBackend okvs_backend = OkvsBackend::kBaxos;
};

struct PsuResult {
  std::vector<uint128_t> union_set;
  size_t oprf_bytes = 0;
  size_t mqrpmt_bytes = 0;
  size_t mqrpmt_ssoprf_bytes = 0;
  size_t mqrpmt_link_bytes = 0;
  size_t peqt_bytes = 0;
  size_t final_ot_bytes = 0;
  size_t total_bytes = 0;
  double oprf_time_s = 0;
  double mqrpmt_time_s = 0;
  double final_ot_time_s = 0;
  double total_time_s = 0;
  size_t party_threads = 1;
  size_t peqt_width_bits = 0;
  OkvsBackend okvs_backend = OkvsBackend::kBaxos;
  OteBackend ote_backend = OteBackend::kKos;
  SecurityProfile security_profile = SecurityProfile::kSemiHonest;
  PsuVariant variant = PsuVariant::kClassic;
};

std::optional<ProtocolResult> RunLinearMqrpmtSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options);

std::optional<ProtocolResult> RunLinearMqrpmtReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options);

std::optional<SharedMembershipResult> RunLinearSsmqrpmtSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options);

std::optional<SharedMembershipResult> RunLinearSsmqrpmtReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options);

std::optional<PsuResult> RunMaliciousPsuSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options);

std::optional<PsuResult> RunMaliciousPsuReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options);

std::optional<PsuResult> RunMaliciousPsuEqoteSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options);

std::optional<PsuResult> RunMaliciousPsuEqoteReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options);

std::optional<PsuResult> RunSemiHonestPsuSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options);

std::optional<PsuResult> RunSemiHonestPsuReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set, const ProtocolOptions& options);

const char* OkvsBackendName(OkvsBackend okvs_backend);

const char* OteBackendName(OteBackend ote_backend);

const char* PsuVariantName(PsuVariant variant);

const char* SecurityProfileName(SecurityProfile security_profile);

bool CheckMembershipVector(const std::vector<uint128_t>& sender_set,
                           const std::vector<uint128_t>& receiver_set,
                           const std::vector<uint8_t>& membership);

bool CheckSharedMembershipVector(
    const std::vector<uint128_t>& sender_set,
    const std::vector<uint128_t>& receiver_set,
    const std::vector<uint8_t>& sender_membership_share,
    const std::vector<uint8_t>& receiver_membership_share);

bool CheckUnionVector(const std::vector<uint128_t>& sender_set,
                      const std::vector<uint128_t>& receiver_set,
                      const std::vector<uint128_t>& union_set);

}  
