#include "examples/onemalpsu/protocol.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#ifdef _OPENMP
#include <omp.h>
#endif

#include "absl/types/span.h"
#include "examples/onemalpsu/okvs/baxos.h"
#include "examples/onemalpsu/bandokvs/band_okvs.h"
#include "examples/onemalpsu/debug_logging.h"
#include "examples/onemalpsu/indexed_oprf_equality.h"
#include "examples/onemalpsu/local_comm_stats.h"
#include "examples/onemalpsu/oprf.h"
#include "examples/onemalpsu/ote.h"
#include "examples/onemalpsu/peqt.h"
#include "examples/onemalpsu/ssoprf.h"
#include "yacl/base/buffer.h"
#include "yacl/base/byte_container_view.h"
#include "yacl/base/exception.h"
#include "yacl/crypto/rand/rand.h"
#include "yacl/utils/parallel.h"

namespace examples::onemalpsu {

namespace {

bool BandOkvsDebugEnabled() {
  static const bool enabled = []() {
    const char* v = std::getenv("ONEMALPSU_BANDOKVS_DEBUG");
    return v != nullptr && std::string(v) != "0";
  }();
  return enabled;
}

void BandOkvsDebugLog(const std::string& msg) {
  if (BandOkvsDebugEnabled()) {
    std::cerr << "[onemalpsu][bandokvs] " << msg << std::endl;
  }
}

void ProtocolDebugLog(const std::shared_ptr<yacl::link::Context>& ctx,
                      const std::string& scope, const std::string& msg) {
  if (!debug::Enabled()) {
    return;
  }
  std::ostringstream oss;
  oss << scope;
  if (ctx != nullptr) {
    oss << " rank=" << ctx->Rank();
  }
  if (!msg.empty()) {
    oss << " " << msg;
  }
  debug::Log(oss.str());
}

bool CpuSupportsAvx512F() {
#if defined(__x86_64__) || defined(__i386__)
  __builtin_cpu_init();
  return __builtin_cpu_supports("avx512f");
#else
  return false;
#endif
}

std::string U128ToHex(uint128_t v) {
  std::ostringstream oss;
  oss << "0x" << std::hex << static_cast<uint64_t>(v >> 64) << std::setw(16)
      << std::setfill('0') << static_cast<uint64_t>(v);
  return oss.str();
}

size_t PeqtWidthBits(size_t sender_size, size_t statistical_security) {
  if (sender_size <= 1) {
    return std::min<size_t>(128, statistical_security + 2);
  }
  size_t v = sender_size - 1;
  size_t ceil_log2 = 0;
  while (v > 0) {
    ++ceil_log2;
    v >>= 1;
  }
  return std::min<size_t>(128,
                          statistical_security + ceil_log2 + 2);
}

constexpr char kPsuEqShareTag[] = "onemalpsu_psu_eq_share";

[[maybe_unused]] void SendPackedBits(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<bool>& bits, const std::string& tag) {
  std::vector<uint8_t> packed((bits.size() + 7) / 8, 0);
  for (size_t i = 0; i < bits.size(); ++i) {
    if (bits[i]) {
      packed[i >> 3] |= static_cast<uint8_t>(1U << (i & 7));
    }
  }
  ctx->SendAsync(ctx->NextRank(), yacl::ByteContainerView(packed.data(),
                                                          packed.size()),
                 tag);
}

void SendPackedBits(const std::shared_ptr<yacl::link::Context>& ctx,
                    const std::vector<uint8_t>& bits,
                    const std::string& tag) {
  std::vector<uint8_t> packed((bits.size() + 7) / 8, 0);
  for (size_t i = 0; i < bits.size(); ++i) {
    if ((bits[i] & 1U) != 0U) {
      packed[i >> 3] |= static_cast<uint8_t>(1U << (i & 7));
    }
  }
  ctx->SendAsync(ctx->NextRank(), yacl::ByteContainerView(packed.data(),
                                                          packed.size()),
                 tag);
}

std::vector<uint8_t> RecvPackedBits(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t n,
    const std::string& tag) {
  auto buf = ctx->Recv(ctx->PrevRank(), tag);
  const size_t expect = (n + 7) / 8;
  YACL_ENFORCE(static_cast<size_t>(buf.size()) == expect,
               "packed bool size mismatch, got={}, expect={}", buf.size(),
               expect);

  std::vector<uint8_t> out(n, 0);
  const auto* data = reinterpret_cast<const uint8_t*>(buf.data());
  for (size_t i = 0; i < n; ++i) {
    out[i] = static_cast<uint8_t>((data[i >> 3] >> (i & 7)) & 1U);
  }
  return out;
}

size_t RoundUpPowerOfTwo(size_t value) {
  if (value <= 1) {
    return 1;
  }
  --value;
  for (size_t shift = 1; shift < sizeof(size_t) * 8; shift <<= 1) {
    value |= value >> shift;
  }
  return value + 1;
}

size_t BaxosBinSize(size_t n, size_t thread_budget) {
  if (const char* configured = std::getenv("ONEMALPSU_BAXOS_BIN_SIZE")) {
    try {
      const auto parsed = std::stoull(configured);
      YACL_ENFORCE(parsed > 0 && parsed <= n,
                   "ONEMALPSU_BAXOS_BIN_SIZE must be in [1,{}], got={}", n,
                   parsed);
      return static_cast<size_t>(parsed);
    } catch (const std::invalid_argument&) {
      YACL_THROW("invalid ONEMALPSU_BAXOS_BIN_SIZE={}", configured);
    } catch (const std::out_of_range&) {
      YACL_THROW("out-of-range ONEMALPSU_BAXOS_BIN_SIZE={}", configured);
    }
  }
  const size_t target = std::max<size_t>(
      1, n / (8 * std::max<size_t>(size_t{1}, thread_budget)));
  return std::min(n, std::clamp(RoundUpPowerOfTwo(target), size_t{1} << 12,
                                size_t{1} << 15));
}

okvs::Baxos MakeBaxos(size_t n, uint128_t seed, size_t thread_budget) {
  okvs::Baxos baxos;
  const uint64_t num_items = static_cast<uint64_t>(std::max<size_t>(1, n));
  const uint64_t bin_size = static_cast<uint64_t>(
      BaxosBinSize(static_cast<size_t>(num_items), thread_budget));
  baxos.Init(num_items, bin_size, 3, 40, okvs::PaxosParam::DenseType::GF128,
             seed);
  return baxos;
}

struct BandOkvsState {
  band_okvs::BandOkvs okvs;
  int num_items = 0;
  int num_vars = 0;
  int band_length = 0;
};

BandOkvsState MakeBandOkvs(size_t n, uint128_t public_seed) {
  BandOkvsState state;
  const int num_items = static_cast<int>(std::max<size_t>(1, n));
  const int num_vars = static_cast<int>(
      (103ULL * static_cast<uint64_t>(num_items) + 99ULL) / 100ULL);
  const int band_length = 180;
  state.okvs.Init(num_items, num_vars, band_length,
                  U128ToBlock(public_seed));
  state.num_items = num_items;
  state.num_vars = num_vars;
  state.band_length = band_length;
  return state;
}

void DebugBandOkvsSelfCheck(BandOkvsState& state,
                            const std::vector<uint128_t>& keys,
                            const std::vector<uint128_t>& values,
                            const uint128_t* encoded) {
  if (!BandOkvsDebugEnabled()) {
    return;
  }
  std::vector<uint128_t> decoded(keys.size(), 0);
  state.okvs.Decode(reinterpret_cast<const oc::block*>(keys.data()),
                    reinterpret_cast<const oc::block*>(encoded),
                    reinterpret_cast<oc::block*>(decoded.data()));

  size_t mismatch_count = 0;
  size_t first_bad = keys.size();
  for (size_t i = 0; i < keys.size(); ++i) {
    if (decoded[i] != values[i]) {
      ++mismatch_count;
      if (first_bad == keys.size()) {
        first_bad = i;
      }
    }
  }

  std::ostringstream oss;
  oss << "self-check mismatch_count=" << mismatch_count;
  if (first_bad != keys.size()) {
    oss << ", first_bad_idx=" << first_bad
        << ", expect=" << U128ToHex(values[first_bad])
        << ", got=" << U128ToHex(decoded[first_bad]);
  }
  BandOkvsDebugLog(oss.str());
}

std::vector<uint8_t> ZeroMembership(size_t n) {
  return std::vector<uint8_t>(n, 0);
}

size_t NormalizePartyThreads(size_t party_threads) {
  return std::max<size_t>(1, party_threads);
}

ProtocolOptions NormalizeOptions(ProtocolOptions options) {
  options.party_threads = NormalizePartyThreads(options.party_threads);
  if (options.security_profile == SecurityProfile::kMaliciousSender) {
    YACL_ENFORCE(
        options.ssoprf_backend == SsoprfBackend::kAprr24OneSidedChecked &&
            options.peqt_backend ==
                PeqtBackend::kOneSidedAuthenticatedGmw,
        "malicious-sender profile requires checked APRR24 SSOPRF and "
        "one-sided authenticated GMW");
    return options;
  }
  YACL_ENFORCE(options.ssoprf_backend == SsoprfBackend::kAprr24Raw,
               "non-formal profiles use the raw APRR24 SSOPRF backend");
  if (options.security_profile == SecurityProfile::kSemiHonest) {
    YACL_ENFORCE(options.peqt_backend == PeqtBackend::kSemiHonestGmw,
                 "semi-honest profile requires the semi-honest GMW backend");
  }
  return options;
}

ProtocolOptions NormalizeSsoprfOptions(ProtocolOptions options) {
  options = NormalizeOptions(std::move(options));
  YACL_ENFORCE(!options.ssoprf_address.empty(),
               "ssoprf_address must not be empty");
  return options;
}

ProtocolOptions NormalizePsuOptions(ProtocolOptions options) {
  options = NormalizeOptions(std::move(options));
  YACL_ENFORCE(!options.ssoprf_address.empty(),
               "ssoprf_address must not be empty");
  YACL_ENFORCE(!options.oprf_address.empty(),
               "oprf_address must not be empty");
  YACL_ENFORCE(options.indexed_equality_tag_bits == 64 ||
                   options.indexed_equality_tag_bits == 80,
               "indexed equality tags must be 64 or 80 bits");
  if (options.ote_backend == OteBackend::kSilent) {
    YACL_ENFORCE(!options.ote_address.empty(),
                 "ote_address must not be empty when silent OTE is enabled");
  }
  return options;
}

bool UseIndexedPsuEquality(const ProtocolOptions& options,
                           peqt::EqualityOutputMode output_mode) {
  static_cast<void>(options);
  static_cast<void>(output_mode);
  return true;
}

oprf::OkvsBackend ToOprfOkvsBackend(OkvsBackend backend) {
  return backend == OkvsBackend::kBandOkvs
             ? oprf::OkvsBackend::Bpsy23BandOkvs
             : oprf::OkvsBackend::Rr22Baxos;
}

void EnforceMaliciousProfile(const ProtocolOptions& options) {
  YACL_ENFORCE(
      options.security_profile == SecurityProfile::kMaliciousSenderPrototype ||
          options.security_profile == SecurityProfile::kMaliciousSender,
      "psu/psu_eqote require a malicious-sender security profile");
}

void EnforceSemiHonestProfile(const ProtocolOptions& options) {
  YACL_ENFORCE(options.security_profile == SecurityProfile::kSemiHonest,
               "sh_psu requires the semi-honest security profile");
}

void ConfigurePartyThreads(size_t party_threads) {
  const int threads = static_cast<int>(NormalizePartyThreads(party_threads));
  yacl::set_num_threads(threads);
#ifdef _OPENMP
  omp_set_dynamic(0);
  omp_set_num_threads(threads);
#else
  static_cast<void>(threads);
#endif
}

ProtocolResult MakeEmptyResult(size_t membership_size,
                               const ProtocolOptions& options) {
  return ProtocolResult{ZeroMembership(membership_size), 0, 0, 0, 0,
                        options.party_threads, 0, options.okvs_backend};
}

SharedMembershipResult MakeEmptySharedResult(size_t membership_size,
                                             const ProtocolOptions& options) {
  return SharedMembershipResult{ZeroMembership(membership_size), 0, 0, 0, 0,
                                options.party_threads, 0,
                                options.okvs_backend};
}

size_t LinkBytes(const std::shared_ptr<yacl::link::Context>& ctx) {
  auto stats = ctx->GetStats();
  const auto local_stats = local_comm_stats::Snapshot();
  const size_t rank = static_cast<size_t>(ctx->Rank());
  const size_t local_bytes =
      static_cast<size_t>(local_stats.sent[rank] + local_stats.recv[rank]);
  return stats->sent_bytes.load() + stats->recv_bytes.load() + local_bytes;
}

struct CommSnapshot {
  size_t link_sent_bytes = 0;
  size_t link_recv_bytes = 0;
  size_t local_sent_bytes = 0;
  size_t local_recv_bytes = 0;
};

CommSnapshot TakeCommSnapshot(const std::shared_ptr<yacl::link::Context>& ctx) {
  auto stats = ctx->GetStats();
  const auto local_stats = local_comm_stats::Snapshot();
  const size_t rank = static_cast<size_t>(ctx->Rank());
  return CommSnapshot{
      .link_sent_bytes = stats->sent_bytes.load(),
      .link_recv_bytes = stats->recv_bytes.load(),
      .local_sent_bytes = static_cast<size_t>(local_stats.sent[rank]),
      .local_recv_bytes = static_cast<size_t>(local_stats.recv[rank]),
  };
}

CommSnapshot DiffCommSnapshot(const CommSnapshot& begin,
                              const CommSnapshot& end) {
  return CommSnapshot{
      .link_sent_bytes = end.link_sent_bytes - begin.link_sent_bytes,
      .link_recv_bytes = end.link_recv_bytes - begin.link_recv_bytes,
      .local_sent_bytes = end.local_sent_bytes - begin.local_sent_bytes,
      .local_recv_bytes = end.local_recv_bytes - begin.local_recv_bytes,
  };
}

size_t LinkBytes(const CommSnapshot& snapshot) {
  return snapshot.link_sent_bytes + snapshot.link_recv_bytes;
}

size_t LocalBytes(const CommSnapshot& snapshot) {
  return snapshot.local_sent_bytes + snapshot.local_recv_bytes;
}

size_t TotalBytes(const CommSnapshot& snapshot) {
  return LinkBytes(snapshot) + LocalBytes(snapshot);
}

struct LocalMembershipShareState {
  std::vector<uint8_t> membership_share;
  std::vector<uint128_t> ssoprf_share;
  AltModPrf::KeyType ssoprf_key{};
  bool has_ssoprf_key = false;
  size_t ssoprf_bytes = 0;
  double ssoprf_time_s = 0;
  size_t party_threads = 1;
  size_t peqt_width_bits = 0;
  OkvsBackend okvs_backend = OkvsBackend::kBaxos;
  bool membership_open_to_p2 = false;
};

SharedMembershipResult MakeSharedMembershipResult(
    std::vector<uint8_t> membership_share,
    const LocalMembershipShareState& local_state, size_t total_bytes,
    double total_time_s) {
  return SharedMembershipResult{std::move(membership_share),
                                local_state.ssoprf_bytes,
                                total_bytes,
                                local_state.ssoprf_time_s,
                                total_time_s,
                                local_state.party_threads,
                                local_state.peqt_width_bits,
                                local_state.okvs_backend};
}

PsuResult MakeEmptyPsuResult(std::vector<uint128_t> union_set,
                             const ProtocolOptions& options) {
  PsuResult result;
  result.union_set = std::move(union_set);
  result.party_threads = options.party_threads;
  result.okvs_backend = options.okvs_backend;
  result.ote_backend = options.ote_backend;
  result.security_profile = options.security_profile;
  return result;
}

std::vector<uint128_t> BuildUnionSet(
    const std::vector<uint128_t>& receiver_set,
    const std::vector<uint128_t>& sender_candidates) {
  std::vector<uint128_t> union_set = receiver_set;
  union_set.reserve(receiver_set.size() + sender_candidates.size());
  union_set.insert(union_set.end(), sender_candidates.begin(),
                   sender_candidates.end());
  std::sort(union_set.begin(), union_set.end());
  union_set.erase(std::unique(union_set.begin(), union_set.end()),
                  union_set.end());
  return union_set;
}

uint64_t UniformBelow(oc::PRNG& prng, uint64_t bound) {
  YACL_ENFORCE(bound > 0, "uniform bound must be positive");
  const uint64_t threshold = (uint64_t{0} - bound) % bound;
  uint64_t sample = 0;
  do {
    sample = prng.get<uint64_t>();
  } while (sample < threshold);
  return sample % bound;
}

std::vector<uint128_t> RandomlyPermuteSenderSet(
    const std::vector<uint128_t>& sender_set) {
  std::vector<uint128_t> ordered = sender_set;
  oc::PRNG prng(U128ToBlock(yacl::crypto::FastRandU128()));
  for (size_t remaining = ordered.size(); remaining > 1; --remaining) {
    const size_t swap_index = static_cast<size_t>(
        UniformBelow(prng, static_cast<uint64_t>(remaining)));
    std::swap(ordered[remaining - 1], ordered[swap_index]);
  }
  return ordered;
}

}  

const char* OkvsBackendName(OkvsBackend okvs_backend) {
  switch (okvs_backend) {
    case OkvsBackend::kBaxos:
      return "baxos";
    case OkvsBackend::kBandOkvs:
      return "bandokvs";
  }
  return "unknown";
}

const char* OteBackendName(OteBackend ote_backend) {
  switch (ote_backend) {
    case OteBackend::kKos:
      return "kos";
    case OteBackend::kSilent:
      return "silent";
  }
  return "unknown";
}

const char* PsuVariantName(PsuVariant variant) {
  switch (variant) {
    case PsuVariant::kClassic:
      return "psu";
    case PsuVariant::kEqote:
      return "psu_eqote";
    case PsuVariant::kSemiHonestEqote:
      return "sh_psu";
  }
  return "unknown";
}

const char* SecurityProfileName(SecurityProfile security_profile) {
  switch (security_profile) {
    case SecurityProfile::kSemiHonest:
      return "semi-honest";
    case SecurityProfile::kMaliciousSenderPrototype:
      return "malicious-sender-prototype";
    case SecurityProfile::kMaliciousSender:
      return "malicious-sender";
  }
  return "unknown";
}

LocalMembershipShareState RunLinearSsmqrpmtSenderCore(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& options,
    peqt::EqualityOutputMode output_mode =
        peqt::EqualityOutputMode::kXorShared) {
  {
    std::ostringstream oss;
    oss << "sender core start sender_size=" << sender_set.size()
        << ", receiver_size=" << receiver_size
        << ", party_threads=" << options.party_threads
        << ", okvs=" << OkvsBackendName(options.okvs_backend)
        << ", ssoprf_address=" << options.ssoprf_address;
    ProtocolDebugLog(ctx, "protocol", oss.str());
  }

  ProtocolDebugLog(ctx, "protocol", "sender ssoprf start");
  const auto ssoprf_begin = std::chrono::steady_clock::now();
  auto ssoprf = RunSsoprfReceiverRole(sender_set, options.ssoprf_address,
                                      options.party_threads, false,
                                      options.ssoprf_backend ==
                                          SsoprfBackend::kAprr24OneSidedChecked);
  const auto ssoprf_end = std::chrono::steady_clock::now();
  const double ssoprf_time_s =
      std::chrono::duration<double>(ssoprf_end - ssoprf_begin).count();
  {
    std::ostringstream oss;
    oss << "sender ssoprf done elapsed_s=" << ssoprf_time_s
        << ", bytes=" << ssoprf.bytes;
    ProtocolDebugLog(ctx, "protocol", oss.str());
  }

  const bool indexed_equality = UseIndexedPsuEquality(options, output_mode);
  const size_t peqt_width_bits =
      indexed_equality
          ? options.indexed_equality_tag_bits
          : PeqtWidthBits(sender_set.size(), options.statistical_security);
  if (receiver_size == 0) {
    ProtocolDebugLog(ctx, "protocol",
                     "sender skip okvs/peqt for empty receiver set");
    return LocalMembershipShareState{
        ZeroMembership(sender_set.size()), std::move(ssoprf.share), {}, false,
        ssoprf.bytes, ssoprf_time_s, options.party_threads, peqt_width_bits,
        options.okvs_backend,
        indexed_equality &&
            output_mode == peqt::EqualityOutputMode::kOpenToP2};
  }

  std::vector<uint128_t> decoded(sender_set.size(), 0);
  ProtocolDebugLog(ctx, "protocol", "sender wait okvs payload");
  {
    auto pbuf = ctx->Recv(ctx->PrevRank(), "onemalpsu_okvs");
    ProtocolDebugLog(ctx, "protocol",
                     "sender recv okvs payload bytes=" +
                         std::to_string(pbuf.size()));
    YACL_ENFORCE(static_cast<size_t>(pbuf.size()) >= sizeof(uint128_t),
                 "OKVS payload is missing its public session seed");
    auto* payload = pbuf.data<uint128_t>();
    const uint128_t okvs_seed = payload[0];
    uint128_t* encoded = payload + 1;
    if (options.okvs_backend == OkvsBackend::kBaxos) {
      auto baxos = MakeBaxos(receiver_size, okvs_seed, options.party_threads);
      ProtocolDebugLog(ctx, "protocol", "sender baxos decode start");
      YACL_ENFORCE(static_cast<size_t>(pbuf.size()) ==
                       (baxos.size() + 1) * sizeof(uint128_t),
                   "OKVS payload size mismatch");
      baxos.Decode(absl::MakeSpan(sender_set), absl::MakeSpan(decoded),
                   absl::Span<uint128_t>(encoded, baxos.size()));
      ProtocolDebugLog(ctx, "protocol", "sender baxos decode done");
    } else {
      auto bandokvs = MakeBandOkvs(receiver_size, okvs_seed);
      YACL_ENFORCE(
          CpuSupportsAvx512F(),
          "bandokvs backend requires AVX-512F support on this machine");
      {
        std::ostringstream oss;
        oss << "sender init sender_size=" << sender_set.size()
            << ", receiver_size=" << receiver_size
            << ", party_threads=" << options.party_threads
            << ", peqt_bits=" << peqt_width_bits
            << ", num_items=" << bandokvs.num_items
            << ", num_vars=" << bandokvs.num_vars
            << ", size=" << bandokvs.okvs.Size()
            << ", band_length=" << bandokvs.band_length;
        BandOkvsDebugLog(oss.str());
      }
      BandOkvsDebugLog("sender received bandokvs payload bytes=" +
                       std::to_string(pbuf.size()));
      YACL_ENFORCE(static_cast<size_t>(pbuf.size()) ==
                       (bandokvs.okvs.Size() + 1) * sizeof(uint128_t),
                   "bandokvs payload size mismatch");
      bandokvs.okvs.Decode(
          reinterpret_cast<const oc::block*>(sender_set.data()),
          reinterpret_cast<const oc::block*>(encoded),
          reinterpret_cast<oc::block*>(decoded.data()));
      BandOkvsDebugLog("sender finished bandokvs decode");
    }
  }

  for (size_t i = 0; i < sender_set.size(); ++i) {
    decoded[i] ^= ssoprf.share[i];
  }

  ProtocolDebugLog(ctx, "protocol", "sender peqt start");
  std::vector<uint8_t> membership_share;
  if (indexed_equality) {
    if (output_mode == peqt::EqualityOutputMode::kOpenToP2) {
      YACL_ENFORCE(!options.equality_oprf_address.empty(),
                   "equality_oprf_address must not be empty for open PEQT");
      indexed_oprf_equality::RunP1(
          ctx, decoded, options.equality_oprf_address,
          options.indexed_equality_tag_bits,
          ToOprfOkvsBackend(options.okvs_backend));
      membership_share.assign(decoded.size(), 0);
    } else {
      auto equality = indexed_oprf_equality::RunSharedP1(
          ctx, decoded, options.indexed_equality_tag_bits);
      membership_share =
          options.peqt_backend == PeqtBackend::kOneSidedAuthenticatedGmw
              ? peqt::RunOneSidedAuthenticatedGmw(
                    ctx, equality.local_tags,
                    options.indexed_equality_tag_bits, options.party_threads,
                    peqt::EqualityOutputMode::kXorShared)
              : peqt::RunSemiHonestGmw(
                    ctx, equality.local_tags,
                    options.indexed_equality_tag_bits, options.party_threads);
    }
  } else {
    membership_share =
        options.peqt_backend == PeqtBackend::kOneSidedAuthenticatedGmw
            ? peqt::RunOneSidedAuthenticatedGmw(
                  ctx, decoded, peqt_width_bits, options.party_threads,
                  output_mode)
            : peqt::RunSemiHonestGmw(ctx, decoded, peqt_width_bits,
                                     options.party_threads);
  }
  ProtocolDebugLog(ctx, "protocol", "sender peqt done");

  return LocalMembershipShareState{std::move(membership_share),
                                   std::move(ssoprf.share),
                                   {},
                                   false,
                                   ssoprf.bytes,
                                   ssoprf_time_s,
                                   options.party_threads,
                                   peqt_width_bits,
                                   options.okvs_backend,
                                   (indexed_equality &&
                                    output_mode ==
                                        peqt::EqualityOutputMode::kOpenToP2) ||
                                       (options.peqt_backend ==
                                            PeqtBackend::kOneSidedAuthenticatedGmw &&
                                        output_mode ==
                                            peqt::EqualityOutputMode::kOpenToP2)};
}
LocalMembershipShareState RunLinearSsmqrpmtReceiverCore(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set,
    const ProtocolOptions& options,
    peqt::EqualityOutputMode output_mode =
        peqt::EqualityOutputMode::kXorShared) {
  {
    std::ostringstream oss;
    oss << "receiver core start sender_size=" << sender_size
        << ", receiver_size=" << receiver_set.size()
        << ", party_threads=" << options.party_threads
        << ", okvs=" << OkvsBackendName(options.okvs_backend)
        << ", ssoprf_address=" << options.ssoprf_address;
    ProtocolDebugLog(ctx, "protocol", oss.str());
  }
  const AltModPrf::KeyType ssoprf_key = SampleAltModPrfKey();
  ProtocolDebugLog(ctx, "protocol", "receiver ssoprf start");
  const auto ssoprf_begin = std::chrono::steady_clock::now();
  auto ssoprf = RunSsoprfSenderRole(sender_size, ssoprf_key,
                                    options.ssoprf_address,
                                    options.party_threads, true,
                                    options.ssoprf_backend ==
                                        SsoprfBackend::kAprr24OneSidedChecked);
  const auto ssoprf_end = std::chrono::steady_clock::now();
  const double ssoprf_time_s =
      std::chrono::duration<double>(ssoprf_end - ssoprf_begin).count();
  {
    std::ostringstream oss;
    oss << "receiver ssoprf done elapsed_s=" << ssoprf_time_s
        << ", bytes=" << ssoprf.bytes;
    ProtocolDebugLog(ctx, "protocol", oss.str());
  }

  const bool indexed_equality = UseIndexedPsuEquality(options, output_mode);
  const size_t peqt_width_bits =
      indexed_equality
          ? options.indexed_equality_tag_bits
          : PeqtWidthBits(sender_size, options.statistical_security);
  if (receiver_set.empty()) {
    ProtocolDebugLog(ctx, "protocol",
                     "receiver skip okvs/peqt for empty receiver set");
    return LocalMembershipShareState{
        ZeroMembership(sender_size), std::move(ssoprf.share), ssoprf_key,
        true, ssoprf.bytes, ssoprf_time_s, options.party_threads,
        peqt_width_bits, options.okvs_backend,
        indexed_equality &&
            output_mode == peqt::EqualityOutputMode::kOpenToP2};
  }

  {
    ProtocolDebugLog(ctx, "protocol", "receiver prf eval start");
    auto receiver_prf = EvalAltModPrf(ssoprf_key, receiver_set);
    ProtocolDebugLog(ctx, "protocol", "receiver prf eval done");

    uint128_t okvs_seed = yacl::crypto::FastRandU128();
    yacl::Buffer okvs_payload;
    if (options.okvs_backend == OkvsBackend::kBaxos) {
      auto baxos =
          MakeBaxos(receiver_set.size(), okvs_seed, options.party_threads);
      const size_t payload_blocks = baxos.size() + 1;
      okvs_payload.resize(payload_blocks * sizeof(uint128_t));
      auto* blocks = okvs_payload.data<uint128_t>();
      std::fill(blocks, blocks + payload_blocks, uint128_t{0});
      blocks[0] = okvs_seed;
      ProtocolDebugLog(ctx, "protocol", "receiver baxos encode start");
      baxos.Solve(absl::MakeSpan(receiver_set), absl::MakeSpan(receiver_prf),
                  absl::Span<uint128_t>(blocks + 1, baxos.size()));
      ProtocolDebugLog(ctx, "protocol", "receiver baxos encode done");
    } else {
      YACL_ENFORCE(
          CpuSupportsAvx512F(),
          "bandokvs backend requires AVX-512F support on this machine");
      constexpr size_t kMaxBandOkvsAttempts = 32;
      bool encoded = false;
      for (size_t attempt = 0; attempt < kMaxBandOkvsAttempts; ++attempt) {
        if (attempt != 0) {
          okvs_seed = yacl::crypto::FastRandU128();
        }
        auto bandokvs = MakeBandOkvs(receiver_set.size(), okvs_seed);
        {
          std::ostringstream oss;
          oss << "receiver init sender_size=" << sender_size
              << ", receiver_size=" << receiver_set.size()
              << ", party_threads=" << options.party_threads
              << ", peqt_bits=" << peqt_width_bits
              << ", num_items=" << bandokvs.num_items
              << ", num_vars=" << bandokvs.num_vars
              << ", size=" << bandokvs.okvs.Size()
              << ", band_length=" << bandokvs.band_length
              << ", attempt=" << (attempt + 1);
          BandOkvsDebugLog(oss.str());
        }
        BandOkvsDebugLog("receiver starts bandokvs encode");
        const size_t payload_blocks = bandokvs.okvs.Size() + 1;
        okvs_payload.resize(payload_blocks * sizeof(uint128_t));
        auto* blocks = okvs_payload.data<uint128_t>();
        std::fill(blocks, blocks + payload_blocks, uint128_t{0});
        blocks[0] = okvs_seed;
        const auto encode_begin = std::chrono::steady_clock::now();
        encoded = bandokvs.okvs.Encode(
            reinterpret_cast<const oc::block*>(receiver_set.data()),
            reinterpret_cast<const oc::block*>(receiver_prf.data()),
            reinterpret_cast<oc::block*>(blocks + 1));
        const auto encode_end = std::chrono::steady_clock::now();
        {
          const double elapsed_s =
              std::chrono::duration<double>(encode_end - encode_begin).count();
          std::ostringstream oss;
          oss << "receiver finished bandokvs encode"
              << ", elapsed_s=" << elapsed_s
              << ", encoded=" << (encoded ? "true" : "false");
          BandOkvsDebugLog(oss.str());
        }
        if (encoded) {
          DebugBandOkvsSelfCheck(bandokvs, receiver_set, receiver_prf,
                                 blocks + 1);
          break;
        }
      }
      YACL_ENFORCE(
          encoded,
          "bandokvs Encode failed after {} independent layout seeds",
          kMaxBandOkvsAttempts);
    }

    ProtocolDebugLog(ctx, "protocol",
                     "receiver send okvs payload bytes=" +
                         std::to_string(okvs_payload.size()));
    ctx->SendAsync(ctx->NextRank(), std::move(okvs_payload),
                   "onemalpsu_okvs");
  }

  ProtocolDebugLog(ctx, "protocol", "receiver peqt start");
  std::vector<uint8_t> membership_share;
  if (indexed_equality) {
    if (output_mode == peqt::EqualityOutputMode::kOpenToP2) {
      YACL_ENFORCE(!options.equality_oprf_address.empty(),
                   "equality_oprf_address must not be empty for open PEQT");
      auto equality = indexed_oprf_equality::RunP2(
          ctx, ssoprf.share, options.equality_oprf_address,
          options.indexed_equality_tag_bits,
          ToOprfOkvsBackend(options.okvs_backend));
      membership_share = std::move(equality.equality);
    } else {
      auto equality = indexed_oprf_equality::RunSharedP2(
          ctx, ssoprf.share, options.indexed_equality_tag_bits);
      membership_share =
          options.peqt_backend == PeqtBackend::kOneSidedAuthenticatedGmw
              ? peqt::RunOneSidedAuthenticatedGmw(
                    ctx, equality.local_tags,
                    options.indexed_equality_tag_bits, options.party_threads,
                    peqt::EqualityOutputMode::kXorShared)
              : peqt::RunSemiHonestGmw(
                    ctx, equality.local_tags,
                    options.indexed_equality_tag_bits, options.party_threads);
    }
  } else {
    membership_share =
        options.peqt_backend == PeqtBackend::kOneSidedAuthenticatedGmw
            ? peqt::RunOneSidedAuthenticatedGmw(
                  ctx, ssoprf.share, peqt_width_bits, options.party_threads,
                  output_mode)
            : peqt::RunSemiHonestGmw(ctx, ssoprf.share, peqt_width_bits,
                                     options.party_threads);
  }
  ProtocolDebugLog(ctx, "protocol", "receiver peqt done");

  return LocalMembershipShareState{std::move(membership_share),
                                   std::move(ssoprf.share),
                                   ssoprf_key,
                                   true,
                                   ssoprf.bytes,
                                   ssoprf_time_s,
                                   options.party_threads,
                                   peqt_width_bits,
                                   options.okvs_backend,
                                   (indexed_equality &&
                                    output_mode ==
                                        peqt::EqualityOutputMode::kOpenToP2) ||
                                       (options.peqt_backend ==
                                            PeqtBackend::kOneSidedAuthenticatedGmw &&
                                        output_mode ==
                                            peqt::EqualityOutputMode::kOpenToP2)};
}
std::optional<ProtocolResult> RunLinearMqrpmtSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizeSsoprfOptions(raw_options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "mqrpmt sender entry");

  if (sender_set.empty() || receiver_size == 0) {
    ProtocolDebugLog(ctx, "protocol", "mqrpmt sender empty input");
    return MakeEmptyResult(0, options);
  }

  const auto total_begin = std::chrono::steady_clock::now();
  auto local_state =
      RunLinearSsmqrpmtSenderCore(ctx, sender_set, receiver_size, options,
                                 peqt::EqualityOutputMode::kOpenToP2);
  if (!local_state.membership_open_to_p2) {
    ProtocolDebugLog(ctx, "protocol", "mqrpmt sender send eq share");
    SendPackedBits(ctx, local_state.membership_share, "onemalpsu_eq_share");
  }

  const size_t total_bytes = local_state.ssoprf_bytes + LinkBytes(ctx);
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();
  {
    std::ostringstream oss;
    oss << "mqrpmt sender done total_bytes=" << total_bytes
        << ", total_time_s=" << total_time_s;
    ProtocolDebugLog(ctx, "protocol", oss.str());
  }

  return ProtocolResult{{},
                        local_state.ssoprf_bytes,
                        total_bytes,
                        local_state.ssoprf_time_s,
                        total_time_s,
                        local_state.party_threads,
                        local_state.peqt_width_bits,
                        local_state.okvs_backend};
}

std::optional<ProtocolResult> RunLinearMqrpmtReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizeSsoprfOptions(raw_options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "mqrpmt receiver entry");

  if (sender_size == 0 || receiver_set.empty()) {
    ProtocolDebugLog(ctx, "protocol", "mqrpmt receiver empty input");
    return MakeEmptyResult(sender_size, options);
  }

  const auto total_begin = std::chrono::steady_clock::now();
  auto local_state =
      RunLinearSsmqrpmtReceiverCore(ctx, sender_size, receiver_set, options,
                                   peqt::EqualityOutputMode::kOpenToP2);
  std::vector<uint8_t> membership;
  if (local_state.membership_open_to_p2) {
    membership = local_state.membership_share;
  } else {
    ProtocolDebugLog(ctx, "protocol", "mqrpmt receiver wait eq share");
    membership = RecvPackedBits(ctx, sender_size, "onemalpsu_eq_share");
    ProtocolDebugLog(ctx, "protocol", "mqrpmt receiver recv eq share done");
    for (size_t i = 0; i < sender_size; ++i) {
      membership[i] = static_cast<uint8_t>(
          membership[i] ^ local_state.membership_share[i]);
    }
  }

  const size_t total_bytes = local_state.ssoprf_bytes + LinkBytes(ctx);
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();
  {
    std::ostringstream oss;
    oss << "mqrpmt receiver done total_bytes=" << total_bytes
        << ", total_time_s=" << total_time_s;
    ProtocolDebugLog(ctx, "protocol", oss.str());
  }

  return ProtocolResult{std::move(membership),
                        local_state.ssoprf_bytes,
                        total_bytes,
                        local_state.ssoprf_time_s,
                        total_time_s,
                        local_state.party_threads,
                        local_state.peqt_width_bits,
                        local_state.okvs_backend};
}

std::optional<SharedMembershipResult> RunLinearSsmqrpmtSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizeSsoprfOptions(raw_options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "ssmqrpmt sender entry");

  if (sender_set.empty()) {
    ProtocolDebugLog(ctx, "protocol", "ssmqrpmt sender empty sender set");
    return MakeEmptySharedResult(0, options);
  }
  if (receiver_size == 0) {
    ProtocolDebugLog(ctx, "protocol", "ssmqrpmt sender empty receiver size");
    return MakeEmptySharedResult(sender_set.size(), options);
  }

  const auto total_begin = std::chrono::steady_clock::now();
  auto local_state =
      RunLinearSsmqrpmtSenderCore(ctx, sender_set, receiver_size, options);
  const size_t total_bytes = local_state.ssoprf_bytes + LinkBytes(ctx);
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();
  {
    std::ostringstream oss;
    oss << "ssmqrpmt sender done total_bytes=" << total_bytes
        << ", total_time_s=" << total_time_s;
    ProtocolDebugLog(ctx, "protocol", oss.str());
  }

  return MakeSharedMembershipResult(std::move(local_state.membership_share),
                                    local_state, total_bytes, total_time_s);
}

std::optional<SharedMembershipResult> RunLinearSsmqrpmtReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizeSsoprfOptions(raw_options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "ssmqrpmt receiver entry");

  if (sender_size == 0 || receiver_set.empty()) {
    ProtocolDebugLog(ctx, "protocol", "ssmqrpmt receiver empty input");
    return MakeEmptySharedResult(sender_size, options);
  }

  const auto total_begin = std::chrono::steady_clock::now();
  auto local_state =
      RunLinearSsmqrpmtReceiverCore(ctx, sender_size, receiver_set, options);
  const size_t total_bytes = local_state.ssoprf_bytes + LinkBytes(ctx);
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();
  {
    std::ostringstream oss;
    oss << "ssmqrpmt receiver done total_bytes=" << total_bytes
        << ", total_time_s=" << total_time_s;
    ProtocolDebugLog(ctx, "protocol", oss.str());
  }

  return MakeSharedMembershipResult(std::move(local_state.membership_share),
                                    local_state, total_bytes, total_time_s);
}

std::optional<PsuResult> RunMaliciousPsuSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizePsuOptions(raw_options);
  EnforceMaliciousProfile(options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "psu sender entry");

  if (sender_set.empty()) {
    ProtocolDebugLog(ctx, "protocol", "psu sender empty sender set");
    auto result = MakeEmptyPsuResult({}, options);
    result.variant = PsuVariant::kClassic;
    return result;
  }

  auto ordered_sender_set = RandomlyPermuteSenderSet(sender_set);

  const auto total_begin = std::chrono::steady_clock::now();

  ProtocolDebugLog(ctx, "protocol", "psu sender oprf start");
  auto oprf_begin = std::chrono::steady_clock::now();
  auto oprf_result =
      oprf::RunReceiverRole(ordered_sender_set, options.oprf_address, false,
                            ToOprfOkvsBackend(options.okvs_backend));
  auto oprf_end = std::chrono::steady_clock::now();
  const double oprf_time_s =
      std::chrono::duration<double>(oprf_end - oprf_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "psu sender oprf done elapsed_s=" +
                       std::to_string(oprf_time_s) + ", bytes=" +
                       std::to_string(oprf_result.bytes));

  size_t peqt_width_bits =
      PeqtWidthBits(ordered_sender_set.size(), options.statistical_security);
  std::vector<uint128_t> ssoprf_share(ordered_sender_set.size(), 0);
  double mqrpmt_time_s = 0;
  size_t mqrpmt_bytes = 0;
  size_t mqrpmt_ssoprf_bytes = 0;
  size_t mqrpmt_link_bytes = 0;
  size_t peqt_bytes = 0;
  ProtocolDebugLog(ctx, "protocol", "psu sender mqrpmt start");
  local_comm_stats::Reset();
  const auto mqrpmt_comm_begin = TakeCommSnapshot(ctx);
  auto mqrpmt_begin = std::chrono::steady_clock::now();
  auto mqrpmt_state = RunLinearSsmqrpmtSenderCore(
      ctx, oprf_result.outputs, receiver_size, options,
      peqt::EqualityOutputMode::kOpenToP2);
  ssoprf_share = std::move(mqrpmt_state.ssoprf_share);
  if (!mqrpmt_state.membership_open_to_p2) {
    SendPackedBits(ctx, mqrpmt_state.membership_share, kPsuEqShareTag);
  }
  const auto mqrpmt_comm_end = TakeCommSnapshot(ctx);
  auto mqrpmt_end = std::chrono::steady_clock::now();
  const auto mqrpmt_comm =
      DiffCommSnapshot(mqrpmt_comm_begin, mqrpmt_comm_end);
  mqrpmt_time_s =
      std::chrono::duration<double>(mqrpmt_end - mqrpmt_begin).count();
  peqt_width_bits = mqrpmt_state.peqt_width_bits;
  mqrpmt_ssoprf_bytes = mqrpmt_state.ssoprf_bytes;
  mqrpmt_link_bytes = LinkBytes(mqrpmt_comm);
  peqt_bytes = LocalBytes(mqrpmt_comm);
  mqrpmt_bytes = mqrpmt_ssoprf_bytes + TotalBytes(mqrpmt_comm);
  ProtocolDebugLog(ctx, "protocol",
                   "psu sender mqrpmt done elapsed_s=" +
                       std::to_string(mqrpmt_time_s) + ", total_bytes=" +
                       std::to_string(mqrpmt_bytes) + ", ssoprf_bytes=" +
                       std::to_string(mqrpmt_ssoprf_bytes) +
                       ", link_bytes=" +
                       std::to_string(mqrpmt_link_bytes) +
                       ", peqt_bytes=" + std::to_string(peqt_bytes));

  ProtocolDebugLog(ctx, "protocol", "psu sender ote start");
  auto final_ot_begin = std::chrono::steady_clock::now();
  auto final_ot_result = ote::RunSenderRole(
      ctx, ordered_sender_set, oprf_result.outputs, ssoprf_share, options);
  auto final_ot_end = std::chrono::steady_clock::now();
  const double final_ot_time_s =
      std::chrono::duration<double>(final_ot_end - final_ot_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "psu sender ote done elapsed_s=" +
                       std::to_string(final_ot_time_s) + ", bytes=" +
                       std::to_string(final_ot_result.bytes));

  const size_t total_bytes =
      oprf_result.bytes + mqrpmt_bytes + final_ot_result.bytes;
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();

  PsuResult result;
  result.oprf_bytes = oprf_result.bytes;
  result.mqrpmt_bytes = mqrpmt_bytes;
  result.mqrpmt_ssoprf_bytes = mqrpmt_ssoprf_bytes;
  result.mqrpmt_link_bytes = mqrpmt_link_bytes;
  result.peqt_bytes = peqt_bytes;
  result.final_ot_bytes = final_ot_result.bytes;
  result.total_bytes = total_bytes;
  result.oprf_time_s = oprf_time_s;
  result.mqrpmt_time_s = mqrpmt_time_s;
  result.final_ot_time_s = final_ot_time_s;
  result.total_time_s = total_time_s;
  result.party_threads = options.party_threads;
  result.peqt_width_bits = peqt_width_bits;
  result.okvs_backend = options.okvs_backend;
  result.ote_backend = options.ote_backend;
  result.security_profile = options.security_profile;
  result.variant = PsuVariant::kClassic;
  ProtocolDebugLog(ctx, "protocol",
                   "psu sender done total_bytes=" +
                       std::to_string(total_bytes) + ", total_time_s=" +
                       std::to_string(total_time_s));
  return result;
}
std::optional<PsuResult> RunMaliciousPsuReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizePsuOptions(raw_options);
  EnforceMaliciousProfile(options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "psu receiver entry");

  if (sender_size == 0) {
    ProtocolDebugLog(ctx, "protocol", "psu receiver empty sender size");
    auto result = MakeEmptyPsuResult(
        BuildUnionSet(receiver_set, std::vector<uint128_t>{}), options);
    result.variant = PsuVariant::kClassic;
    return result;
  }

  const auto total_begin = std::chrono::steady_clock::now();

  ProtocolDebugLog(ctx, "protocol", "psu receiver oprf start");
  auto oprf_begin = std::chrono::steady_clock::now();
  auto oprf_state =
      oprf::RunSenderRole(sender_size, receiver_set, options.oprf_address,
                          true, ToOprfOkvsBackend(options.okvs_backend));
  auto oprf_end = std::chrono::steady_clock::now();
  const double oprf_time_s =
      std::chrono::duration<double>(oprf_end - oprf_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver oprf done elapsed_s=" +
                       std::to_string(oprf_time_s) + ", bytes=" +
                       std::to_string(oprf_state.bytes));

  std::vector<uint8_t> membership(sender_size, 0);
  std::vector<uint128_t> ssoprf_share(sender_size, 0);
  AltModPrf::KeyType ssoprf_key{};
  size_t peqt_width_bits =
      PeqtWidthBits(sender_size, options.statistical_security);
  double mqrpmt_time_s = 0;
  size_t mqrpmt_bytes = 0;
  size_t mqrpmt_ssoprf_bytes = 0;
  size_t mqrpmt_link_bytes = 0;
  size_t peqt_bytes = 0;
  ProtocolDebugLog(ctx, "protocol", "psu receiver mqrpmt start");
  local_comm_stats::Reset();
  const auto mqrpmt_comm_begin = TakeCommSnapshot(ctx);
  auto mqrpmt_begin = std::chrono::steady_clock::now();
  auto mqrpmt_state = RunLinearSsmqrpmtReceiverCore(
      ctx, sender_size, oprf_state.outputs, options,
      peqt::EqualityOutputMode::kOpenToP2);
  YACL_ENFORCE(mqrpmt_state.has_ssoprf_key,
               "receiver missing ssoprf verification key");
  ssoprf_share = std::move(mqrpmt_state.ssoprf_share);
  ssoprf_key = mqrpmt_state.ssoprf_key;
  std::vector<uint8_t> other_share;
  if (!mqrpmt_state.membership_open_to_p2) {
    other_share = RecvPackedBits(ctx, sender_size, kPsuEqShareTag);
  }
  const auto mqrpmt_comm_end = TakeCommSnapshot(ctx);
  auto mqrpmt_end = std::chrono::steady_clock::now();
  const auto mqrpmt_comm =
      DiffCommSnapshot(mqrpmt_comm_begin, mqrpmt_comm_end);
  mqrpmt_time_s =
      std::chrono::duration<double>(mqrpmt_end - mqrpmt_begin).count();
  peqt_width_bits = mqrpmt_state.peqt_width_bits;
  mqrpmt_ssoprf_bytes = mqrpmt_state.ssoprf_bytes;
  mqrpmt_link_bytes = LinkBytes(mqrpmt_comm);
  peqt_bytes = LocalBytes(mqrpmt_comm);
  mqrpmt_bytes = mqrpmt_ssoprf_bytes + TotalBytes(mqrpmt_comm);
  if (mqrpmt_state.membership_open_to_p2) {
    membership = mqrpmt_state.membership_share;
  } else {
    for (size_t i = 0; i < sender_size; ++i) {
      membership[i] = static_cast<uint8_t>(
          other_share[i] ^ mqrpmt_state.membership_share[i]);
    }
  }
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver mqrpmt done elapsed_s=" +
                       std::to_string(mqrpmt_time_s) + ", total_bytes=" +
                       std::to_string(mqrpmt_bytes) + ", ssoprf_bytes=" +
                       std::to_string(mqrpmt_ssoprf_bytes) +
                       ", link_bytes=" +
                       std::to_string(mqrpmt_link_bytes) +
                       ", peqt_bytes=" + std::to_string(peqt_bytes));

  ProtocolDebugLog(ctx, "protocol", "psu receiver ote start");
  auto final_ot_begin = std::chrono::steady_clock::now();
  auto final_ot_result = ote::RunReceiverRole(ctx, membership, options);
  auto final_ot_end = std::chrono::steady_clock::now();
  const double final_ot_time_s =
      std::chrono::duration<double>(final_ot_end - final_ot_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver ote done elapsed_s=" +
                       std::to_string(final_ot_time_s) + ", bytes=" +
                       std::to_string(final_ot_result.bytes));

  ProtocolDebugLog(ctx, "protocol", "psu receiver verify start");
  auto verified_tags = oprf::Eval(oprf_state, final_ot_result.values);
  auto verified_ssoprf_tags =
      EvalAltModPrf(ssoprf_key, final_ot_result.tags);
  std::vector<uint128_t> sender_candidates;
  sender_candidates.reserve(sender_size);
  for (size_t i = 0; i < sender_size; ++i) {
    if ((membership[i] & 1U) == 0U &&
        verified_tags[i] == final_ot_result.tags[i] &&
        (final_ot_result.aux_shares[i] ^ ssoprf_share[i]) ==
            verified_ssoprf_tags[i]) {
      sender_candidates.push_back(final_ot_result.values[i]);
    }
  }
  auto union_set = BuildUnionSet(receiver_set, sender_candidates);
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver verify done union_size=" +
                       std::to_string(union_set.size()));

  const size_t total_bytes =
      oprf_state.bytes + mqrpmt_bytes + final_ot_result.bytes;
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();

  PsuResult result;
  result.union_set = std::move(union_set);
  result.oprf_bytes = oprf_state.bytes;
  result.mqrpmt_bytes = mqrpmt_bytes;
  result.mqrpmt_ssoprf_bytes = mqrpmt_ssoprf_bytes;
  result.mqrpmt_link_bytes = mqrpmt_link_bytes;
  result.peqt_bytes = peqt_bytes;
  result.final_ot_bytes = final_ot_result.bytes;
  result.total_bytes = total_bytes;
  result.oprf_time_s = oprf_time_s;
  result.mqrpmt_time_s = mqrpmt_time_s;
  result.final_ot_time_s = final_ot_time_s;
  result.total_time_s = total_time_s;
  result.party_threads = options.party_threads;
  result.peqt_width_bits = peqt_width_bits;
  result.okvs_backend = options.okvs_backend;
  result.ote_backend = options.ote_backend;
  result.security_profile = options.security_profile;
  result.variant = PsuVariant::kClassic;
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver done total_bytes=" +
                       std::to_string(total_bytes) + ", total_time_s=" +
                       std::to_string(total_time_s));
  return result;
}
std::optional<PsuResult> RunMaliciousPsuEqoteSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizePsuOptions(raw_options);
  EnforceMaliciousProfile(options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "psu sender entry");

  if (sender_set.empty()) {
    ProtocolDebugLog(ctx, "protocol", "psu sender empty sender set");
    auto result = MakeEmptyPsuResult({}, options);
    result.variant = PsuVariant::kEqote;
    return result;
  }

  auto ordered_sender_set = RandomlyPermuteSenderSet(sender_set);

  const auto total_begin = std::chrono::steady_clock::now();

  ProtocolDebugLog(ctx, "protocol", "psu sender oprf start");
  auto oprf_begin = std::chrono::steady_clock::now();
  auto oprf_result =
      oprf::RunReceiverRole(ordered_sender_set, options.oprf_address, false,
                            ToOprfOkvsBackend(options.okvs_backend));
  auto oprf_end = std::chrono::steady_clock::now();
  const double oprf_time_s =
      std::chrono::duration<double>(oprf_end - oprf_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "psu sender oprf done elapsed_s=" +
                       std::to_string(oprf_time_s) + ", bytes=" +
                       std::to_string(oprf_result.bytes));

  size_t peqt_width_bits =
      PeqtWidthBits(ordered_sender_set.size(), options.statistical_security);
  std::vector<uint8_t> membership_share(ordered_sender_set.size(), 0);
  std::vector<uint128_t> ssoprf_share(ordered_sender_set.size(), 0);
  double mqrpmt_time_s = 0;
  size_t mqrpmt_bytes = 0;
  size_t mqrpmt_ssoprf_bytes = 0;
  size_t mqrpmt_link_bytes = 0;
  size_t peqt_bytes = 0;
  ProtocolDebugLog(ctx, "protocol", "psu sender mqrpmt start");
  local_comm_stats::Reset();
  const auto mqrpmt_comm_begin = TakeCommSnapshot(ctx);
  auto mqrpmt_begin = std::chrono::steady_clock::now();
  auto mqrpmt_state = RunLinearSsmqrpmtSenderCore(ctx, oprf_result.outputs,
                                                  receiver_size, options);
  membership_share = std::move(mqrpmt_state.membership_share);
  ssoprf_share = std::move(mqrpmt_state.ssoprf_share);
  const auto mqrpmt_comm_end = TakeCommSnapshot(ctx);
  auto mqrpmt_end = std::chrono::steady_clock::now();
  const auto mqrpmt_comm =
      DiffCommSnapshot(mqrpmt_comm_begin, mqrpmt_comm_end);
  mqrpmt_time_s =
      std::chrono::duration<double>(mqrpmt_end - mqrpmt_begin).count();
  peqt_width_bits = mqrpmt_state.peqt_width_bits;
  mqrpmt_ssoprf_bytes = mqrpmt_state.ssoprf_bytes;
  mqrpmt_link_bytes = LinkBytes(mqrpmt_comm);
  peqt_bytes = LocalBytes(mqrpmt_comm);
  mqrpmt_bytes = mqrpmt_ssoprf_bytes + TotalBytes(mqrpmt_comm);
  ProtocolDebugLog(ctx, "protocol",
                   "psu sender mqrpmt done elapsed_s=" +
                       std::to_string(mqrpmt_time_s) + ", total_bytes=" +
                       std::to_string(mqrpmt_bytes) + ", ssoprf_bytes=" +
                       std::to_string(mqrpmt_ssoprf_bytes) +
                       ", link_bytes=" +
                       std::to_string(mqrpmt_link_bytes) +
                       ", peqt_bytes=" + std::to_string(peqt_bytes));

  ProtocolDebugLog(ctx, "protocol", "psu sender eqote start");
  auto eqote_begin = std::chrono::steady_clock::now();
  auto eqote_result = ote::RunEqSenderRole(
      ctx, ordered_sender_set, oprf_result.outputs, ssoprf_share,
      membership_share, options);
  auto eqote_end = std::chrono::steady_clock::now();
  const double eqote_time_s =
      std::chrono::duration<double>(eqote_end - eqote_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "psu sender eqote done elapsed_s=" +
                       std::to_string(eqote_time_s) + ", bytes=" +
                       std::to_string(eqote_result.bytes));

  const size_t total_bytes =
      oprf_result.bytes + mqrpmt_bytes + eqote_result.bytes;
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();

  PsuResult result;
  result.oprf_bytes = oprf_result.bytes;
  result.mqrpmt_bytes = mqrpmt_bytes;
  result.mqrpmt_ssoprf_bytes = mqrpmt_ssoprf_bytes;
  result.mqrpmt_link_bytes = mqrpmt_link_bytes;
  result.peqt_bytes = peqt_bytes;
  result.final_ot_bytes = eqote_result.bytes;
  result.total_bytes = total_bytes;
  result.oprf_time_s = oprf_time_s;
  result.mqrpmt_time_s = mqrpmt_time_s;
  result.final_ot_time_s = eqote_time_s;
  result.total_time_s = total_time_s;
  result.party_threads = options.party_threads;
  result.peqt_width_bits = peqt_width_bits;
  result.okvs_backend = options.okvs_backend;
  result.ote_backend = options.ote_backend;
  result.security_profile = options.security_profile;
  result.variant = PsuVariant::kEqote;
  ProtocolDebugLog(ctx, "protocol",
                   "psu sender done total_bytes=" +
                       std::to_string(total_bytes) + ", total_time_s=" +
                       std::to_string(total_time_s));
  return result;
}
std::optional<PsuResult> RunMaliciousPsuEqoteReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizePsuOptions(raw_options);
  EnforceMaliciousProfile(options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "psu receiver entry");

  if (sender_size == 0) {
    ProtocolDebugLog(ctx, "protocol", "psu receiver empty sender size");
    auto result = MakeEmptyPsuResult(
        BuildUnionSet(receiver_set, std::vector<uint128_t>{}), options);
    result.variant = PsuVariant::kEqote;
    return result;
  }

  const auto total_begin = std::chrono::steady_clock::now();

  ProtocolDebugLog(ctx, "protocol", "psu receiver oprf start");
  auto oprf_begin = std::chrono::steady_clock::now();
  auto oprf_state =
      oprf::RunSenderRole(sender_size, receiver_set, options.oprf_address,
                          true, ToOprfOkvsBackend(options.okvs_backend));
  auto oprf_end = std::chrono::steady_clock::now();
  const double oprf_time_s =
      std::chrono::duration<double>(oprf_end - oprf_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver oprf done elapsed_s=" +
                       std::to_string(oprf_time_s) + ", bytes=" +
                       std::to_string(oprf_state.bytes));

  std::vector<uint8_t> membership_share(sender_size, 0);
  std::vector<uint128_t> ssoprf_share(sender_size, 0);
  AltModPrf::KeyType ssoprf_key{};
  size_t peqt_width_bits =
      PeqtWidthBits(sender_size, options.statistical_security);
  double mqrpmt_time_s = 0;
  size_t mqrpmt_bytes = 0;
  size_t mqrpmt_ssoprf_bytes = 0;
  size_t mqrpmt_link_bytes = 0;
  size_t peqt_bytes = 0;
  ProtocolDebugLog(ctx, "protocol", "psu receiver mqrpmt start");
  local_comm_stats::Reset();
  const auto mqrpmt_comm_begin = TakeCommSnapshot(ctx);
  auto mqrpmt_begin = std::chrono::steady_clock::now();
  auto mqrpmt_state = RunLinearSsmqrpmtReceiverCore(
      ctx, sender_size, oprf_state.outputs, options);
  YACL_ENFORCE(mqrpmt_state.has_ssoprf_key,
               "receiver missing ssoprf verification key");
  membership_share = std::move(mqrpmt_state.membership_share);
  ssoprf_share = std::move(mqrpmt_state.ssoprf_share);
  ssoprf_key = mqrpmt_state.ssoprf_key;
  const auto mqrpmt_comm_end = TakeCommSnapshot(ctx);
  auto mqrpmt_end = std::chrono::steady_clock::now();
  const auto mqrpmt_comm =
      DiffCommSnapshot(mqrpmt_comm_begin, mqrpmt_comm_end);
  mqrpmt_time_s =
      std::chrono::duration<double>(mqrpmt_end - mqrpmt_begin).count();
  peqt_width_bits = mqrpmt_state.peqt_width_bits;
  mqrpmt_ssoprf_bytes = mqrpmt_state.ssoprf_bytes;
  mqrpmt_link_bytes = LinkBytes(mqrpmt_comm);
  peqt_bytes = LocalBytes(mqrpmt_comm);
  mqrpmt_bytes = mqrpmt_ssoprf_bytes + TotalBytes(mqrpmt_comm);
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver mqrpmt done elapsed_s=" +
                       std::to_string(mqrpmt_time_s) + ", total_bytes=" +
                       std::to_string(mqrpmt_bytes) + ", ssoprf_bytes=" +
                       std::to_string(mqrpmt_ssoprf_bytes) +
                       ", link_bytes=" +
                       std::to_string(mqrpmt_link_bytes) +
                       ", peqt_bytes=" + std::to_string(peqt_bytes));

  ProtocolDebugLog(ctx, "protocol", "psu receiver eqote start");
  auto eqote_begin = std::chrono::steady_clock::now();
  auto eqote_result =
      ote::RunEqReceiverRole(ctx, membership_share, options);
  auto eqote_end = std::chrono::steady_clock::now();
  const double eqote_time_s =
      std::chrono::duration<double>(eqote_end - eqote_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver eqote done elapsed_s=" +
                       std::to_string(eqote_time_s) + ", bytes=" +
                       std::to_string(eqote_result.bytes));

  ProtocolDebugLog(ctx, "protocol", "psu receiver verify start");
  auto verified_tags = oprf::Eval(oprf_state, eqote_result.values);
  auto verified_ssoprf_tags = EvalAltModPrf(ssoprf_key, eqote_result.tags);
  std::vector<uint128_t> sender_candidates;
  sender_candidates.reserve(sender_size);
  for (size_t i = 0; i < sender_size; ++i) {
    if (verified_tags[i] == eqote_result.tags[i] &&
        (eqote_result.aux_shares[i] ^ ssoprf_share[i]) ==
            verified_ssoprf_tags[i]) {
      sender_candidates.push_back(eqote_result.values[i]);
    }
  }
  auto union_set = BuildUnionSet(receiver_set, sender_candidates);
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver verify done union_size=" +
                       std::to_string(union_set.size()));

  const size_t total_bytes =
      oprf_state.bytes + mqrpmt_bytes + eqote_result.bytes;
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();

  PsuResult result;
  result.union_set = std::move(union_set);
  result.oprf_bytes = oprf_state.bytes;
  result.mqrpmt_bytes = mqrpmt_bytes;
  result.mqrpmt_ssoprf_bytes = mqrpmt_ssoprf_bytes;
  result.mqrpmt_link_bytes = mqrpmt_link_bytes;
  result.peqt_bytes = peqt_bytes;
  result.final_ot_bytes = eqote_result.bytes;
  result.total_bytes = total_bytes;
  result.oprf_time_s = oprf_time_s;
  result.mqrpmt_time_s = mqrpmt_time_s;
  result.final_ot_time_s = eqote_time_s;
  result.total_time_s = total_time_s;
  result.party_threads = options.party_threads;
  result.peqt_width_bits = peqt_width_bits;
  result.okvs_backend = options.okvs_backend;
  result.ote_backend = options.ote_backend;
  result.security_profile = options.security_profile;
  result.variant = PsuVariant::kEqote;
  ProtocolDebugLog(ctx, "protocol",
                   "psu receiver done total_bytes=" +
                       std::to_string(total_bytes) + ", total_time_s=" +
                       std::to_string(total_time_s));
  return result;
}
std::optional<PsuResult> RunSemiHonestPsuSender(
    const std::shared_ptr<yacl::link::Context>& ctx,
    const std::vector<uint128_t>& sender_set, size_t receiver_size,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizeSsoprfOptions(raw_options);
  EnforceSemiHonestProfile(options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "sh_psu sender entry");

  if (sender_set.empty()) {
    ProtocolDebugLog(ctx, "protocol", "sh_psu sender empty sender set");
    auto result = MakeEmptyPsuResult({}, options);
    result.variant = PsuVariant::kSemiHonestEqote;
    return result;
  }

  auto ordered_sender_set = RandomlyPermuteSenderSet(sender_set);

  const auto total_begin = std::chrono::steady_clock::now();

  size_t peqt_width_bits =
      PeqtWidthBits(ordered_sender_set.size(), options.statistical_security);
  std::vector<uint8_t> membership_share(ordered_sender_set.size(), 0);
  double mqrpmt_time_s = 0;
  size_t mqrpmt_bytes = 0;
  size_t mqrpmt_ssoprf_bytes = 0;
  size_t mqrpmt_link_bytes = 0;
  size_t peqt_bytes = 0;
  if (receiver_size != 0) {
    ProtocolDebugLog(ctx, "protocol", "sh_psu sender ssmqrpmt start");
    local_comm_stats::Reset();
    const auto mqrpmt_comm_begin = TakeCommSnapshot(ctx);
    auto mqrpmt_begin = std::chrono::steady_clock::now();
    auto mqrpmt_state =
        RunLinearSsmqrpmtSenderCore(ctx, ordered_sender_set, receiver_size,
                                   options);
    membership_share = std::move(mqrpmt_state.membership_share);
    const auto mqrpmt_comm_end = TakeCommSnapshot(ctx);
    auto mqrpmt_end = std::chrono::steady_clock::now();
    const auto mqrpmt_comm =
        DiffCommSnapshot(mqrpmt_comm_begin, mqrpmt_comm_end);
    mqrpmt_time_s =
        std::chrono::duration<double>(mqrpmt_end - mqrpmt_begin).count();
    peqt_width_bits = mqrpmt_state.peqt_width_bits;
    mqrpmt_ssoprf_bytes = mqrpmt_state.ssoprf_bytes;
    mqrpmt_link_bytes = LinkBytes(mqrpmt_comm);
    peqt_bytes = LocalBytes(mqrpmt_comm);
    mqrpmt_bytes = mqrpmt_ssoprf_bytes + TotalBytes(mqrpmt_comm);
    ProtocolDebugLog(ctx, "protocol",
                     "sh_psu sender ssmqrpmt done elapsed_s=" +
                         std::to_string(mqrpmt_time_s) + ", total_bytes=" +
                         std::to_string(mqrpmt_bytes) + ", ssoprf_bytes=" +
                         std::to_string(mqrpmt_ssoprf_bytes) +
                         ", link_bytes=" +
                         std::to_string(mqrpmt_link_bytes) +
                         ", peqt_bytes=" + std::to_string(peqt_bytes));
  } else {
    ProtocolDebugLog(ctx, "protocol",
                     "sh_psu sender skip ssmqrpmt for empty Y");
  }

  ProtocolDebugLog(ctx, "protocol", "sh_psu sender eqote start");
  auto eqote_begin = std::chrono::steady_clock::now();
  auto eqote_result =
      ote::RunEqValueSenderRole(ctx, ordered_sender_set, membership_share);
  auto eqote_end = std::chrono::steady_clock::now();
  const double eqote_time_s =
      std::chrono::duration<double>(eqote_end - eqote_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "sh_psu sender eqote done elapsed_s=" +
                       std::to_string(eqote_time_s) + ", bytes=" +
                       std::to_string(eqote_result.bytes));

  const size_t total_bytes = mqrpmt_bytes + eqote_result.bytes;
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();

  PsuResult result;
  result.mqrpmt_bytes = mqrpmt_bytes;
  result.mqrpmt_ssoprf_bytes = mqrpmt_ssoprf_bytes;
  result.mqrpmt_link_bytes = mqrpmt_link_bytes;
  result.peqt_bytes = peqt_bytes;
  result.final_ot_bytes = eqote_result.bytes;
  result.total_bytes = total_bytes;
  result.mqrpmt_time_s = mqrpmt_time_s;
  result.final_ot_time_s = eqote_time_s;
  result.total_time_s = total_time_s;
  result.party_threads = options.party_threads;
  result.peqt_width_bits = peqt_width_bits;
  result.okvs_backend = options.okvs_backend;
  result.security_profile = options.security_profile;
  result.variant = PsuVariant::kSemiHonestEqote;
  ProtocolDebugLog(ctx, "protocol",
                   "sh_psu sender done total_bytes=" +
                       std::to_string(total_bytes) + ", total_time_s=" +
                       std::to_string(total_time_s));
  return result;
}

std::optional<PsuResult> RunSemiHonestPsuReceiver(
    const std::shared_ptr<yacl::link::Context>& ctx, size_t sender_size,
    const std::vector<uint128_t>& receiver_set,
    const ProtocolOptions& raw_options) {
  YACL_ENFORCE(ctx != nullptr, "link context must not be null");
  local_comm_stats::Reset();
  auto options = NormalizeSsoprfOptions(raw_options);
  EnforceSemiHonestProfile(options);
  ConfigurePartyThreads(options.party_threads);
  ProtocolDebugLog(ctx, "protocol", "sh_psu receiver entry");

  if (sender_size == 0) {
    ProtocolDebugLog(ctx, "protocol", "sh_psu receiver empty sender size");
    auto result = MakeEmptyPsuResult(
        BuildUnionSet(receiver_set, std::vector<uint128_t>{}), options);
    result.variant = PsuVariant::kSemiHonestEqote;
    return result;
  }

  const auto total_begin = std::chrono::steady_clock::now();

  std::vector<uint8_t> membership_share(sender_size, 0);
  size_t peqt_width_bits =
      PeqtWidthBits(sender_size, options.statistical_security);
  double mqrpmt_time_s = 0;
  size_t mqrpmt_bytes = 0;
  size_t mqrpmt_ssoprf_bytes = 0;
  size_t mqrpmt_link_bytes = 0;
  size_t peqt_bytes = 0;
  if (!receiver_set.empty()) {
    ProtocolDebugLog(ctx, "protocol", "sh_psu receiver ssmqrpmt start");
    local_comm_stats::Reset();
    const auto mqrpmt_comm_begin = TakeCommSnapshot(ctx);
    auto mqrpmt_begin = std::chrono::steady_clock::now();
    auto mqrpmt_state =
        RunLinearSsmqrpmtReceiverCore(ctx, sender_size, receiver_set, options);
    membership_share = std::move(mqrpmt_state.membership_share);
    const auto mqrpmt_comm_end = TakeCommSnapshot(ctx);
    auto mqrpmt_end = std::chrono::steady_clock::now();
    const auto mqrpmt_comm =
        DiffCommSnapshot(mqrpmt_comm_begin, mqrpmt_comm_end);
    mqrpmt_time_s =
        std::chrono::duration<double>(mqrpmt_end - mqrpmt_begin).count();
    peqt_width_bits = mqrpmt_state.peqt_width_bits;
    mqrpmt_ssoprf_bytes = mqrpmt_state.ssoprf_bytes;
    mqrpmt_link_bytes = LinkBytes(mqrpmt_comm);
    peqt_bytes = LocalBytes(mqrpmt_comm);
    mqrpmt_bytes = mqrpmt_ssoprf_bytes + TotalBytes(mqrpmt_comm);
    ProtocolDebugLog(ctx, "protocol",
                     "sh_psu receiver ssmqrpmt done elapsed_s=" +
                         std::to_string(mqrpmt_time_s) + ", total_bytes=" +
                         std::to_string(mqrpmt_bytes) + ", ssoprf_bytes=" +
                         std::to_string(mqrpmt_ssoprf_bytes) +
                         ", link_bytes=" +
                         std::to_string(mqrpmt_link_bytes) +
                         ", peqt_bytes=" + std::to_string(peqt_bytes));
  } else {
    ProtocolDebugLog(ctx, "protocol",
                     "sh_psu receiver skip ssmqrpmt for empty Y");
  }

  ProtocolDebugLog(ctx, "protocol", "sh_psu receiver eqote start");
  auto eqote_begin = std::chrono::steady_clock::now();
  auto eqote_result = ote::RunEqValueReceiverRole(ctx, membership_share);
  auto eqote_end = std::chrono::steady_clock::now();
  const double eqote_time_s =
      std::chrono::duration<double>(eqote_end - eqote_begin).count();
  ProtocolDebugLog(ctx, "protocol",
                   "sh_psu receiver eqote done elapsed_s=" +
                       std::to_string(eqote_time_s) + ", bytes=" +
                       std::to_string(eqote_result.bytes));

  std::vector<uint128_t> sender_candidates;
  sender_candidates.reserve(sender_size);
  YACL_ENFORCE(eqote_result.valid.size() == sender_size,
               "semi-honest EQOTE validity size mismatch");
  for (size_t i = 0; i < sender_size; ++i) {
    if ((eqote_result.valid[i] & 1U) != 0U) {
      sender_candidates.push_back(eqote_result.values[i]);
    }
  }
  auto union_set = BuildUnionSet(receiver_set, sender_candidates);
  ProtocolDebugLog(ctx, "protocol",
                   "sh_psu receiver union done union_size=" +
                       std::to_string(union_set.size()));

  const size_t total_bytes = mqrpmt_bytes + eqote_result.bytes;
  const auto total_end = std::chrono::steady_clock::now();
  const double total_time_s =
      std::chrono::duration<double>(total_end - total_begin).count();

  PsuResult result;
  result.union_set = std::move(union_set);
  result.mqrpmt_bytes = mqrpmt_bytes;
  result.mqrpmt_ssoprf_bytes = mqrpmt_ssoprf_bytes;
  result.mqrpmt_link_bytes = mqrpmt_link_bytes;
  result.peqt_bytes = peqt_bytes;
  result.final_ot_bytes = eqote_result.bytes;
  result.total_bytes = total_bytes;
  result.mqrpmt_time_s = mqrpmt_time_s;
  result.final_ot_time_s = eqote_time_s;
  result.total_time_s = total_time_s;
  result.party_threads = options.party_threads;
  result.peqt_width_bits = peqt_width_bits;
  result.okvs_backend = options.okvs_backend;
  result.security_profile = options.security_profile;
  result.variant = PsuVariant::kSemiHonestEqote;
  ProtocolDebugLog(ctx, "protocol",
                   "sh_psu receiver done total_bytes=" +
                       std::to_string(total_bytes) + ", total_time_s=" +
                       std::to_string(total_time_s));
  return result;
}

bool CheckMembershipVector(const std::vector<uint128_t>& sender_set,
                           const std::vector<uint128_t>& receiver_set,
                           const std::vector<uint8_t>& membership) {
  if (sender_set.size() != membership.size()) {
    return false;
  }

  std::vector<uint128_t> receiver_lookup = receiver_set;
  std::sort(receiver_lookup.begin(), receiver_lookup.end());
  receiver_lookup.erase(
      std::unique(receiver_lookup.begin(), receiver_lookup.end()),
      receiver_lookup.end());
  for (size_t i = 0; i < sender_set.size(); ++i) {
    const uint8_t expect = static_cast<uint8_t>(std::binary_search(
        receiver_lookup.begin(), receiver_lookup.end(), sender_set[i]));
    if (membership[i] != expect) {
      return false;
    }
  }
  return true;
}

bool CheckSharedMembershipVector(
    const std::vector<uint128_t>& sender_set,
    const std::vector<uint128_t>& receiver_set,
    const std::vector<uint8_t>& sender_membership_share,
    const std::vector<uint8_t>& receiver_membership_share) {
  if (sender_membership_share.size() != sender_set.size() ||
      receiver_membership_share.size() != sender_set.size()) {
    return false;
  }

  std::vector<uint8_t> membership(sender_set.size(), 0);
  for (size_t i = 0; i < sender_set.size(); ++i) {
    membership[i] = static_cast<uint8_t>(sender_membership_share[i] ^
                                         receiver_membership_share[i]);
  }
  return CheckMembershipVector(sender_set, receiver_set, membership);
}

bool CheckUnionVector(const std::vector<uint128_t>& sender_set,
                      const std::vector<uint128_t>& receiver_set,
  const std::vector<uint128_t>& union_set) {
  auto expected = BuildUnionSet(receiver_set, sender_set);
  std::vector<uint128_t> got = union_set;
  std::sort(got.begin(), got.end());
  return std::adjacent_find(got.begin(), got.end()) == got.end() &&
         got == expected;
}

}  
