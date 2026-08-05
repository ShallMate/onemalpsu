#include "examples/onemalpsu/GMW/OneSidedActiveGmw.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <utility>

#include "coproto/coproto.h"
#include "cryptoTools/Common/Aligned.h"
#include "cryptoTools/Common/BitVector.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "examples/onemalpsu/debug_logging.h"
#include "examples/onemalpsu/silent_code.h"
#include "libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h"
#include "libOTe/TwoChooseOne/Silent/SilentOtExtSender.h"
#include "yacl/base/exception.h"
#include "yacl/crypto/rand/rand.h"

namespace examples::onemalpsu::active_gmw {
namespace {

using oc::BitVector;
using oc::block;
using oc::u64;

block FreshBlock() {
  const uint128_t seed = yacl::crypto::FastRandU128();
  return block(static_cast<uint64_t>(seed),
               static_cast<uint64_t>(seed >> 64));
}

void SendBytes(coproto::Socket& socket, const void* data, size_t size) {
  std::vector<uint8_t> bytes(size);
  if (size != 0) {
    std::memcpy(bytes.data(), data, size);
  }
  coproto::sync_wait(socket.send(std::move(bytes)));
}

std::vector<uint8_t> RecvBytes(coproto::Socket& socket, size_t size) {
  std::vector<uint8_t> bytes(size);
  coproto::sync_wait(socket.recv(bytes));
  YACL_ENFORCE(bytes.size() == size, "active GMW frame size mismatch");
  return bytes;
}

size_t BitBytes(size_t bits) { return (bits + 7) / 8; }

std::vector<uint8_t> PackBits(const BitVector& bits) {
  std::vector<uint8_t> out(BitBytes(bits.size()), 0);
  if (!out.empty()) {
    std::memcpy(out.data(), bits.data(), out.size());
  }
  return out;
}

BitVector UnpackBits(const std::vector<uint8_t>& bytes, size_t bits) {
  YACL_ENFORCE(bytes.size() == BitBytes(bits),
               "active GMW packed-bit size mismatch");
  BitVector out(bits);
  if (!bytes.empty()) {
    std::memcpy(out.data(), bytes.data(), bytes.size());
  }
  return out;
}

bool GetBit(const BitVector& bits, size_t index) {
  return static_cast<bool>(bits[index]);
}

void SetBit(BitVector& bits, size_t index, bool value) {
  bits[index] = value;
}

struct AuthVector {
  BitVector share;
  // P1: MAC tags. P2: verification keys for P1's shares.
  std::vector<block> auth;

  size_t size() const { return share.size(); }
};

struct AuthView {
  const BitVector* share = nullptr;
  size_t share_offset = 0;
  const block* auth = nullptr;
  size_t count = 0;

  size_t size() const { return count; }
};

bool GetShare(const AuthView& view, size_t index) {
  YACL_ENFORCE(index < view.count, "active GMW share view overflow");
  return GetBit(*view.share, view.share_offset + index);
}

AuthView View(const AuthVector& source, size_t offset, size_t size) {
  YACL_ENFORCE(offset + size <= source.size(), "active GMW view overflow");
  return AuthView{&source.share, offset, source.auth.data() + offset, size};
}

struct GateBatch {
  // Random physical choices for the two cross-term OTs and a fresh
  // authenticated mask used to commit the resulting P1 output share.
  AuthVector choice_x;
  AuthVector choice_y;
  AuthVector output_mask;

  size_t size() const { return choice_x.size(); }
};

AuthVector Materialize(const AuthView& source) {
  AuthVector output;
  output.share.resize(source.size());
  output.auth.resize(source.size());
  for (size_t i = 0; i < source.size(); ++i) {
    SetBit(output.share, i, GetShare(source, i));
    output.auth[i] = source.auth[i];
  }
  return output;
}

void Resize(AuthVector& vector, size_t size) {
  vector.share.resize(size);
  vector.auth.resize(size);
}

void Resize(GateBatch& gates, size_t size) {
  Resize(gates.choice_x, size);
  Resize(gates.choice_y, size);
  Resize(gates.output_mask, size);
}

block AggregateTagsOnly(const std::vector<block>& tags, block seed) {
  oc::PRNG prng(seed);
  std::array<block, 1024> coefficients;
  std::array<block, 4> accumulators{oc::ZeroBlock, oc::ZeroBlock,
                                    oc::ZeroBlock, oc::ZeroBlock};
  size_t offset = 0;
  while (offset < tags.size()) {
    const size_t count = std::min(coefficients.size(), tags.size() - offset);
    prng.get(oc::span<block>(coefficients.data(), count));
    size_t i = 0;
    for (; i + 4 <= count; i += 4) {
      for (size_t lane = 0; lane < 4; ++lane) {
        accumulators[lane] ^=
            coefficients[i + lane].gf128Mul(tags[offset + i + lane]);
      }
    }
    for (; i < count; ++i) {
      accumulators[i & 3U] ^=
          coefficients[i].gf128Mul(tags[offset + i]);
    }
    offset += count;
  }
  return accumulators[0] ^ accumulators[1] ^ accumulators[2] ^
         accumulators[3];
}

std::pair<block, block> AggregateKeysAndSelected(
    const BitVector& values, const std::vector<block>& keys, block seed) {
  YACL_ENFORCE(values.size() == keys.size(),
               "active GMW aggregate size mismatch");
  oc::PRNG prng(seed);
  std::array<block, 1024> coefficients;
  std::array<block, 4> key_acc{oc::ZeroBlock, oc::ZeroBlock,
                               oc::ZeroBlock, oc::ZeroBlock};
  std::array<block, 4> selected_acc{oc::ZeroBlock, oc::ZeroBlock,
                                    oc::ZeroBlock, oc::ZeroBlock};
  size_t offset = 0;
  while (offset < keys.size()) {
    const size_t count = std::min(coefficients.size(), keys.size() - offset);
    prng.get(oc::span<block>(coefficients.data(), count));
    size_t i = 0;
    for (; i + 4 <= count; i += 4) {
      for (size_t lane = 0; lane < 4; ++lane) {
        const block coefficient = coefficients[i + lane];
        key_acc[lane] ^=
            coefficient.gf128Mul(keys[offset + i + lane]);
        selected_acc[lane] ^=
            coefficient & block::allSame(GetBit(values, offset + i + lane));
      }
    }
    for (; i < count; ++i) {
      const size_t lane = i & 3U;
      const block coefficient = coefficients[i];
      key_acc[lane] ^= coefficient.gf128Mul(keys[offset + i]);
      selected_acc[lane] ^=
          coefficient & block::allSame(GetBit(values, offset + i));
    }
    offset += count;
  }
  block key = key_acc[0] ^ key_acc[1] ^ key_acc[2] ^ key_acc[3];
  block selected = oc::ZeroBlock;
  selected = selected_acc[0] ^ selected_acc[1] ^ selected_acc[2] ^
             selected_acc[3];
  return {key, selected};
}

block AggregateChoiceDifferenceTags(
    const std::vector<AuthView>& current, const GateBatch& gates,
    size_t gate_offset, size_t pair_count, size_t items, block seed) {
  oc::PRNG prng(seed);
  std::array<block, 1024> coefficients;
  std::array<block, 4> accumulators{oc::ZeroBlock, oc::ZeroBlock,
                                    oc::ZeroBlock, oc::ZeroBlock};
  const size_t flat_count = 2 * pair_count * items;
  size_t offset = 0;
  while (offset < flat_count) {
    const size_t count =
        std::min(coefficients.size(), flat_count - offset);
    prng.get(oc::span<block>(coefficients.data(), count));
    for (size_t i = 0; i < count; ++i) {
      const size_t flat = offset + i;
      const size_t gate = flat >> 1;
      const size_t lane = flat & 1U;
      const size_t pair = gate / items;
      const size_t item = gate - pair * items;
      const auto& wire = current[2 * pair + lane];
      const auto& choice = lane == 0 ? gates.choice_x : gates.choice_y;
      const block tag =
          wire.auth[item] ^ choice.auth[gate_offset + gate];
      accumulators[i & 3U] ^= coefficients[i].gf128Mul(tag);
    }
    offset += count;
  }
  return accumulators[0] ^ accumulators[1] ^ accumulators[2] ^
         accumulators[3];
}

std::pair<block, block> AggregateChoiceDifferenceKeysAndSelected(
    const BitVector& eta, const std::vector<AuthView>& current,
    const GateBatch& gates, size_t gate_offset, size_t pair_count,
    size_t items, block seed) {
  const size_t flat_count = 2 * pair_count * items;
  YACL_ENFORCE(eta.size() == flat_count,
               "active GMW choice-difference size mismatch");
  oc::PRNG prng(seed);
  std::array<block, 1024> coefficients;
  std::array<block, 4> key_acc{oc::ZeroBlock, oc::ZeroBlock,
                               oc::ZeroBlock, oc::ZeroBlock};
  std::array<block, 4> selected_acc{oc::ZeroBlock, oc::ZeroBlock,
                                    oc::ZeroBlock, oc::ZeroBlock};
  size_t offset = 0;
  while (offset < flat_count) {
    const size_t count =
        std::min(coefficients.size(), flat_count - offset);
    prng.get(oc::span<block>(coefficients.data(), count));
    for (size_t i = 0; i < count; ++i) {
      const size_t flat = offset + i;
      const size_t gate = flat >> 1;
      const size_t lane = flat & 1U;
      const size_t pair = gate / items;
      const size_t item = gate - pair * items;
      const auto& wire = current[2 * pair + lane];
      const auto& choice = lane == 0 ? gates.choice_x : gates.choice_y;
      const block key =
          wire.auth[item] ^ choice.auth[gate_offset + gate];
      const size_t accumulator = i & 3U;
      key_acc[accumulator] ^= coefficients[i].gf128Mul(key);
      selected_acc[accumulator] ^=
          coefficients[i] & block::allSame(GetBit(eta, flat));
    }
    offset += count;
  }
  const block key = key_acc[0] ^ key_acc[1] ^ key_acc[2] ^ key_acc[3];
  const block selected = selected_acc[0] ^ selected_acc[1] ^
                         selected_acc[2] ^ selected_acc[3];
  return {key, selected};
}

// Authenticated opening of P1's share. P1 fixes and sends all opening shares
// before P2 supplies the random batch-check challenge. If reveal_to_p1 is
// false, only P2 learns the reconstructed value (used for the PEQT root).
BitVector OpenToP2(int rank, const AuthVector& local, const block& delta,
                   const BitVector& p2_share, bool reveal_to_p1,
                   coproto::Socket& socket) {
  YACL_ENFORCE(local.share.size() == local.auth.size(),
               "active GMW opening size mismatch");
  YACL_ENFORCE(rank == 0 || p2_share.size() == local.size(),
               "active GMW P2 opening-share size mismatch");

  if (rank == 0) {
    const auto packed = PackBits(local.share);
    SendBytes(socket, packed.data(), packed.size());

    block challenge;
    coproto::sync_wait(socket.recv(challenge));
    const block aggregate = AggregateTagsOnly(local.auth, challenge);
    coproto::sync_wait(socket.send(aggregate));

    if (!reveal_to_p1) {
      return {};
    }
    const auto peer_bytes = RecvBytes(socket, BitBytes(local.size()));
    BitVector opened = UnpackBits(peer_bytes, local.size());
    opened ^= local.share;
    return opened;
  }

  const auto p1_bytes = RecvBytes(socket, BitBytes(local.size()));
  const BitVector p1_share = UnpackBits(p1_bytes, local.size());
  const block challenge = FreshBlock();
  coproto::sync_wait(socket.send(challenge));

  block supplied;
  coproto::sync_wait(socket.recv(supplied));
  const auto [key_aggregate, selected] =
      AggregateKeysAndSelected(p1_share, local.auth, challenge);
  const block expected = key_aggregate ^ delta.gf128Mul(selected);
  YACL_ENFORCE(supplied == expected,
               "one-sided authenticated GMW MAC verification failed");

  if (reveal_to_p1) {
    const auto packed = PackBits(p2_share);
    SendBytes(socket, packed.data(), packed.size());
  }
  BitVector opened = p1_share;
  opened ^= p2_share;
  return opened;
}

BitVector OpenChoiceDifferencesToP2(
    int rank, const std::vector<AuthView>& current, const GateBatch& gates,
    size_t gate_offset, size_t pair_count, size_t items, const block& delta,
    coproto::Socket& socket) {
  const size_t gate_count = pair_count * items;
  BitVector eta(2 * gate_count);
  if (rank == 0) {
    for (size_t pair = 0; pair < pair_count; ++pair) {
      const auto& x = current[2 * pair];
      const auto& y = current[2 * pair + 1];
      for (size_t item = 0; item < items; ++item) {
        const size_t gate = pair * items + item;
        const size_t material_gate = gate_offset + gate;
        SetBit(eta, 2 * gate,
               GetShare(x, item) ^
                   GetBit(gates.choice_x.share, material_gate));
        SetBit(eta, 2 * gate + 1,
               GetShare(y, item) ^
                   GetBit(gates.choice_y.share, material_gate));
      }
    }
    const auto packed = PackBits(eta);
    SendBytes(socket, packed.data(), packed.size());
    block challenge;
    coproto::sync_wait(socket.recv(challenge));
    const block aggregate = AggregateChoiceDifferenceTags(
        current, gates, gate_offset, pair_count, items, challenge);
    coproto::sync_wait(socket.send(aggregate));
    return eta;
  }

  const auto packed = RecvBytes(socket, BitBytes(eta.size()));
  eta = UnpackBits(packed, eta.size());
  const block challenge = FreshBlock();
  coproto::sync_wait(socket.send(challenge));
  block supplied;
  coproto::sync_wait(socket.recv(supplied));
  const auto [key_aggregate, selected] =
      AggregateChoiceDifferenceKeysAndSelected(
          eta, current, gates, gate_offset, pair_count, items, challenge);
  const block expected = key_aggregate ^ delta.gf128Mul(selected);
  YACL_ENFORCE(supplied == expected,
               "one-sided authenticated GMW choice opening failed");
  return eta;
}

struct AuthMaterial {
  AuthVector input_masks;
  AuthVector output_masks;
  GateBatch gates;
  block delta = oc::ZeroBlock;
};

struct ActiveCotSessionState {
  ActiveCotSessionState(int session_rank, size_t session_threads,
                        coproto::Socket& session_socket)
      : rank(session_rank),
        num_threads(std::max<size_t>(1, session_threads)),
        socket(session_socket),
        prng(FreshBlock()) {
    YACL_ENFORCE(rank == 0 || rank == 1,
                 "active COT session rank must be 0 or 1");
    if (rank == 1) {
      do {
        delta = prng.get<block>();
      } while (delta == oc::ZeroBlock);
      session_id = FreshBlock();
      coproto::sync_wait(socket.send(session_id));
    } else {
      coproto::sync_wait(socket.recv(session_id));
    }
  }

  int rank;
  size_t num_threads;
  coproto::Socket& socket;
  oc::PRNG prng;
  block session_id = oc::ZeroBlock;
  block delta = oc::ZeroBlock;
  oc::SilentOtExtReceiver receiver;
  oc::SilentOtExtSender sender;
};

block CotPadTweak(const block& session_id, size_t global_gate_id,
                  uint8_t lane, uint8_t branch) {
  constexpr uint64_t kActiveGmwCotDomain = 0x414354474d57434fULL;
  return session_id ^
         block(static_cast<uint64_t>(global_gate_id),
               kActiveGmwCotDomain ^ (static_cast<uint64_t>(lane) << 8) ^
                   static_cast<uint64_t>(branch));
}

bool CotPadFromHash(const block& hashed) {
  return (hashed.get<uint8_t>(0) & 1U) != 0U;
}

// Keep the eight-way AES working set in registers/L1. Materializing a full
// layer of TMMO inputs and outputs added more memory traffic than it saved.
template <typename KeyFn, typename BranchFn, typename PadFn>
void ForEachCotPad(size_t gate_count, size_t global_gate_offset,
                   uint8_t cot_lane, const block& session_id,
                   KeyFn&& key_fn, BranchFn&& branch_fn, PadFn&& pad_fn) {
  constexpr size_t kAesLanes = 8;
  size_t gate = 0;
  for (; gate + kAesLanes <= gate_count; gate += kAesLanes) {
    oc::AlignedArray<block, kAesLanes> input;
    oc::AlignedArray<block, kAesLanes> output;
    for (size_t aes_lane = 0; aes_lane < kAesLanes; ++aes_lane) {
      input[aes_lane] = key_fn(gate + aes_lane);
    }
    size_t tweak_gate = gate;
    oc::mAesFixedKey.TmmoHashBlocks<kAesLanes>(
        input.data(), output.data(), [&]() {
          const size_t current = tweak_gate++;
          return CotPadTweak(session_id, global_gate_offset + current,
                             cot_lane, branch_fn(current));
        });
    for (size_t aes_lane = 0; aes_lane < kAesLanes; ++aes_lane) {
      pad_fn(gate + aes_lane, CotPadFromHash(output[aes_lane]));
    }
  }
  for (; gate < gate_count; ++gate) {
    const block hash = oc::mAesFixedKey.TmmoHashBlock(
        key_fn(gate),
        CotPadTweak(session_id, global_gate_offset + gate, cot_lane,
                    branch_fn(gate)));
    pad_fn(gate, CotPadFromHash(hash));
  }
}

AuthMaterial GenerateAuthenticatedMaterial(ActiveCotSessionState& state,
                                            size_t input_bits,
                                            size_t output_bits,
                                            size_t gate_count) {
  const int rank = state.rank;
  const size_t mask_bits = input_bits + output_bits;
  const size_t total = mask_bits + 3 * gate_count;
  AuthMaterial material;
  material.input_masks.share.resize(input_bits);
  material.input_masks.auth.resize(input_bits);
  material.output_masks.share.resize(output_bits);
  material.output_masks.auth.resize(output_bits);
  Resize(material.gates, gate_count);

  if (rank == 0) {
    auto& receiver = state.receiver;
    receiver.configure(total, 2, state.num_threads,
                       oc::SilentSecType::Malicious,
                       oc::SdNoiseDistribution::Stationary,
                       SilentCompressionCode());
    coproto::sync_wait(receiver.silentReceiveInplace(
        total, state.prng, state.socket, oc::ChoiceBitPacking::False));

    for (size_t i = 0; i < input_bits; ++i) {
      SetBit(material.input_masks.share, i, receiver.mC[i] != 0);
      material.input_masks.auth[i] = receiver.mA[i];
    }
    for (size_t i = 0; i < output_bits; ++i) {
      SetBit(material.output_masks.share, i,
             receiver.mC[input_bits + i] != 0);
      material.output_masks.auth[i] = receiver.mA[input_bits + i];
    }

    for (size_t i = 0; i < gate_count; ++i) {
      const size_t x_index = mask_bits + i;
      const size_t y_index = mask_bits + gate_count + i;
      const size_t z_index = mask_bits + 2 * gate_count + i;
      SetBit(material.gates.choice_x.share, i,
             receiver.mC[x_index] != 0);
      SetBit(material.gates.choice_y.share, i,
             receiver.mC[y_index] != 0);
      SetBit(material.gates.output_mask.share, i,
             receiver.mC[z_index] != 0);
      material.gates.choice_x.auth[i] = receiver.mA[x_index];
      material.gates.choice_y.auth[i] = receiver.mA[y_index];
      material.gates.output_mask.auth[i] = receiver.mA[z_index];
    }
    return material;
  }

  auto& sender = state.sender;
  material.delta = state.delta;
  sender.configure(total, 2, state.num_threads,
                   oc::SilentSecType::Malicious,
                   oc::SdNoiseDistribution::Stationary,
                   SilentCompressionCode());
  coproto::sync_wait(
      sender.silentSendInplace(material.delta, total, state.prng,
                               state.socket));

  for (size_t i = 0; i < input_bits; ++i) {
    material.input_masks.auth[i] = sender.mB[i];
  }
  for (size_t i = 0; i < output_bits; ++i) {
    // P2's independent share makes the final SSPEQT re-randomization mask
    // unknown to both parties while only P1's share needs authentication.
    SetBit(material.output_masks.share, i, state.prng.getBit());
    material.output_masks.auth[i] = sender.mB[input_bits + i];
  }
  for (size_t i = 0; i < gate_count; ++i) {
    const size_t x_index = mask_bits + i;
    const size_t y_index = mask_bits + gate_count + i;
    const size_t z_index = mask_bits + 2 * gate_count + i;
    material.gates.choice_x.auth[i] = sender.mB[x_index];
    material.gates.choice_y.auth[i] = sender.mB[y_index];
    material.gates.output_mask.auth[i] = sender.mB[z_index];
  }
  return material;
}

AuthVector MakeInputWires(int rank, const uint128_t* input, size_t n,
                          size_t bit_width, AuthVector masks,
                          coproto::Socket& socket) {
  YACL_ENFORCE(masks.size() == n * bit_width,
               "active GMW input-mask count mismatch");
  if (rank == 0) {
    BitVector correction(masks.size());
    for (size_t bit = 0; bit < bit_width; ++bit) {
      for (size_t item = 0; item < n; ++item) {
        const size_t index = bit * n + item;
        const bool value = static_cast<bool>((input[item] >> bit) & 1);
        SetBit(correction, index,
               value ^ GetBit(masks.share, index));
      }
    }
    const auto packed = PackBits(correction);
    SendBytes(socket, packed.data(), packed.size());
    return masks;
  }

  const auto packed = RecvBytes(socket, BitBytes(masks.size()));
  const BitVector correction = UnpackBits(packed, masks.size());
  masks.share.resize(masks.size());
  for (size_t bit = 0; bit < bit_width; ++bit) {
    for (size_t item = 0; item < n; ++item) {
      const size_t index = bit * n + item;
      const bool value = static_cast<bool>((input[item] >> bit) & 1);
      // The public one is placed in P2's share. P1's authenticated share is
      // unchanged, so its MAC needs no public-constant adjustment.
      SetBit(masks.share, index, value ^ GetBit(correction, index) ^ true);
    }
  }
  return masks;
}

std::vector<AuthView> MakeWireViews(const AuthVector& flat, size_t width,
                                    size_t items) {
  YACL_ENFORCE(flat.size() == width * items,
               "active GMW wire matrix size mismatch");
  std::vector<AuthView> wires;
  wires.reserve(width);
  for (size_t bit = 0; bit < width; ++bit) {
    wires.push_back(View(flat, bit * items, items));
  }
  return wires;
}

AuthVector AndLayer(int rank, const std::vector<AuthView>& current,
                    size_t pair_count, const GateBatch& gates,
                    size_t gate_offset, const block& delta,
                    const block& session_id, coproto::Socket& socket) {
  const size_t items = current.front().size();
  const size_t gate_count = pair_count * items;
  YACL_ENFORCE(gate_offset + gate_count <= gates.size(),
               "active GMW gate view overflow");

  // Bind the two physical random-OT choices to the already authenticated
  // logical input shares. The specialized opening aggregates x.auth^rho.auth
  // directly and never materializes a temporary block vector.
  const BitVector eta = OpenChoiceDifferencesToP2(
      rank, current, gates, gate_offset, pair_count, items, delta, socket);

  // Convert the full COT blocks to ROT pads with a correlation-robust TMMO
  // hash.  One correlated-message correction bit per cross OT is sufficient:
  // t1 = p_rho ^ rho*d, t2 = p0 ^ eta*y2 and t1^t2 = x1*y2.
  BitVector cross_correction(2 * gate_count);
  BitVector local_cross(2 * gate_count);
  if (rank == 1) {
    ForEachCotPad(
        gate_count, gate_offset, 0, session_id,
        [&](size_t gate) { return gates.choice_x.auth[gate_offset + gate]; },
        [](size_t) { return uint8_t{0}; }, [&](size_t gate, bool pad_x0) {
      const size_t pair = gate / items;
      const size_t item = gate - pair * items;
      const bool eta_x = GetBit(eta, 2 * gate);
      const bool peer_y = GetShare(current[2 * pair + 1], item);
      SetBit(cross_correction, 2 * gate, pad_x0 ^ peer_y);
      SetBit(local_cross, 2 * gate, pad_x0 ^ (eta_x & peer_y));
        });
    ForEachCotPad(
        gate_count, gate_offset, 0, session_id,
        [&](size_t gate) {
          return gates.choice_x.auth[gate_offset + gate] ^ delta;
        },
        [](size_t) { return uint8_t{1}; }, [&](size_t gate, bool pad_x1) {
      SetBit(cross_correction, 2 * gate,
             GetBit(cross_correction, 2 * gate) ^ pad_x1);
        });

    ForEachCotPad(
        gate_count, gate_offset, 1, session_id,
        [&](size_t gate) { return gates.choice_y.auth[gate_offset + gate]; },
        [](size_t) { return uint8_t{0}; }, [&](size_t gate, bool pad_y0) {
      const size_t pair = gate / items;
      const size_t item = gate - pair * items;
      const bool eta_y = GetBit(eta, 2 * gate + 1);
      const bool peer_x = GetShare(current[2 * pair], item);
      SetBit(cross_correction, 2 * gate + 1, pad_y0 ^ peer_x);
      SetBit(local_cross, 2 * gate + 1, pad_y0 ^ (eta_y & peer_x));
        });
    ForEachCotPad(
        gate_count, gate_offset, 1, session_id,
        [&](size_t gate) {
          return gates.choice_y.auth[gate_offset + gate] ^ delta;
        },
        [](size_t) { return uint8_t{1}; }, [&](size_t gate, bool pad_y1) {
      SetBit(cross_correction, 2 * gate + 1,
             GetBit(cross_correction, 2 * gate + 1) ^ pad_y1);
        });

    const auto packed = PackBits(cross_correction);
    SendBytes(socket, packed.data(), packed.size());
  } else {
    const auto packed = RecvBytes(socket, BitBytes(2 * gate_count));
    cross_correction = UnpackBits(packed, 2 * gate_count);
  }

  AuthVector output;
  Resize(output, gate_count);
  BitVector output_correction(gate_count);
  if (rank == 0) {
    BitVector selected_x(gate_count);
    ForEachCotPad(
        gate_count, gate_offset, 0, session_id,
        [&](size_t gate) { return gates.choice_x.auth[gate_offset + gate]; },
        [&](size_t gate) {
          return static_cast<uint8_t>(
              GetBit(gates.choice_x.share, gate_offset + gate));
        },
        [&](size_t gate, bool pad_x) { SetBit(selected_x, gate, pad_x); });
    BitVector selected_y(gate_count);
    ForEachCotPad(
        gate_count, gate_offset, 1, session_id,
        [&](size_t gate) { return gates.choice_y.auth[gate_offset + gate]; },
        [&](size_t gate) {
          return static_cast<uint8_t>(
              GetBit(gates.choice_y.share, gate_offset + gate));
        },
        [&](size_t gate, bool pad_y) { SetBit(selected_y, gate, pad_y); });
    for (size_t pair = 0; pair < pair_count; ++pair) {
      const AuthView& x = current[2 * pair];
      const AuthView& y = current[2 * pair + 1];
      for (size_t item = 0; item < items; ++item) {
        const size_t gate = pair * items + item;
        const size_t global_gate = gate_offset + gate;
        const bool rho_x = GetBit(gates.choice_x.share, global_gate);
        const bool rho_y = GetBit(gates.choice_y.share, global_gate);
        const bool pad_x = GetBit(selected_x, gate);
        const bool pad_y = GetBit(selected_y, gate);
        const bool cross_x =
            pad_x ^ (rho_x & GetBit(cross_correction, 2 * gate));
        const bool cross_y =
            pad_y ^ (rho_y & GetBit(cross_correction, 2 * gate + 1));
        const bool share = (GetShare(x, item) & GetShare(y, item)) ^
                           cross_x ^ cross_y;
        SetBit(output.share, gate, share);
        output.auth[gate] = gates.output_mask.auth[global_gate];
        SetBit(output_correction, gate,
               share ^ GetBit(gates.output_mask.share, global_gate));
      }
    }
    const auto packed = PackBits(output_correction);
    SendBytes(socket, packed.data(), packed.size());
  } else {
    const auto packed = RecvBytes(socket, BitBytes(gate_count));
    output_correction = UnpackBits(packed, gate_count);
    for (size_t pair = 0; pair < pair_count; ++pair) {
      const AuthView& x = current[2 * pair];
      const AuthView& y = current[2 * pair + 1];
      for (size_t item = 0; item < items; ++item) {
        const size_t gate = pair * items + item;
        const bool share =
            (GetShare(x, item) & GetShare(y, item)) ^
            GetBit(local_cross, 2 * gate) ^
            GetBit(local_cross, 2 * gate + 1);
        SetBit(output.share, gate, share);
        block key = gates.output_mask.auth[gate_offset + gate];
        if (GetBit(output_correction, gate)) {
          key = key ^ delta;
        }
        output.auth[gate] = key;
      }
    }
  }
  return output;
}

std::vector<uint8_t> BitsToBytes(const BitVector& bits) {
  std::vector<uint8_t> out(bits.size());
  for (size_t i = 0; i < bits.size(); ++i) {
    out[i] = static_cast<uint8_t>(GetBit(bits, i));
  }
  return out;
}

std::vector<uint8_t> RerandomizeSharedOutput(
    int rank, const AuthVector& root, const AuthVector& mask,
    const block& delta, coproto::Socket& socket) {
  YACL_ENFORCE(root.size() == mask.size(),
               "active GMW output-mask size mismatch");
  AuthVector difference;
  Resize(difference, root.size());
  BitVector p2_difference(root.size());
  for (size_t i = 0; i < root.size(); ++i) {
    SetBit(difference.share, i,
           GetBit(root.share, i) ^ GetBit(mask.share, i));
    difference.auth[i] = root.auth[i] ^ mask.auth[i];
    if (rank == 1) {
      SetBit(p2_difference, i, GetBit(difference.share, i));
    }
  }
  const BitVector opened = OpenToP2(rank, difference, delta, p2_difference,
                                    true, socket);
  BitVector output = mask.share;
  if (rank == 1) {
    output ^= opened;
  }
  return BitsToBytes(output);
}

EqualityResult RunEqualityWithState(ActiveCotSessionState& state,
                                    const uint128_t* local_input,
                                    size_t items, size_t bit_width,
                                    EqualityOutputMode output_mode,
                                    uint64_t batch_id,
                                    const std::string& trace_label) {
  const int rank = state.rank;
  auto& socket = state.socket;
  YACL_ENFORCE(rank == 0 || rank == 1, "active GMW rank must be 0 or 1");
  YACL_ENFORCE(bit_width > 0 && bit_width <= 128,
               "active GMW bit width must be in [1,128]");
  if (items == 0) {
    return {};
  }

  const size_t required_gates = items * (bit_width - 1);
  const size_t output_mask_bits =
      output_mode == EqualityOutputMode::kXorShared ? items : 0;
  debug::LogKv("active_gmw",
               trace_label + " preprocessing items=" +
                   std::to_string(items) + " width=" +
                   std::to_string(bit_width) + " gates=" +
                   std::to_string(required_gates) +
                   " committed_choice_cots=" +
                   std::to_string(3 * required_gates));

  AuthMaterial material = GenerateAuthenticatedMaterial(
      state, items * bit_width, output_mask_bits, required_gates);
  constexpr uint64_t kActiveGmwBatchDomain = 0x4241544348474d57ULL;
  const block batch_session_id =
      state.session_id ^ block(batch_id, kActiveGmwBatchDomain);

  AuthVector current_storage =
      MakeInputWires(rank, local_input, items, bit_width,
                     std::move(material.input_masks), socket);
  auto current = MakeWireViews(current_storage, bit_width, items);

  size_t gate_offset = 0;
  size_t layer = 0;
  while (current.size() > 1) {
    const size_t pair_count = current.size() / 2;
    AuthVector products = AndLayer(rank, current, pair_count, material.gates,
                                   gate_offset, material.delta,
                                   batch_session_id, socket);
    gate_offset += pair_count * items;

    const size_t next_wire_count = pair_count + (current.size() & 1U);
    if ((current.size() & 1U) != 0U) {
      const size_t old_size = products.size();
      Resize(products, next_wire_count * items);
      const AuthView carry = current.back();
      for (size_t item = 0; item < items; ++item) {
        SetBit(products.share, old_size + item, GetShare(carry, item));
        products.auth[old_size + item] = carry.auth[item];
      }
    }
    current_storage = std::move(products);
    current = MakeWireViews(current_storage, next_wire_count, items);
    ++layer;
    debug::LogKv("active_gmw",
                 trace_label + " online_layer=" + std::to_string(layer) +
                     " remaining_wires=" +
                     std::to_string(current.size()));
  }
  YACL_ENFORCE(gate_offset == required_gates,
               "active GMW did not consume the expected gates");
  AuthVector root = Materialize(current.front());

  EqualityResult result;
  if (output_mode == EqualityOutputMode::kXorShared) {
    result.bits = RerandomizeSharedOutput(
        rank, root, material.output_masks, material.delta, socket);
    return result;
  }

  BitVector p2_share;
  if (rank == 1) {
    p2_share = root.share;
  }
  const BitVector opened = OpenToP2(rank, root, material.delta,
                                    p2_share, false, socket);
  if (rank == 1) {
    result.bits = BitsToBytes(opened);
  }
  return result;
}

}  // namespace

struct EqualitySession::Impl {
  Impl(int rank, size_t num_threads, coproto::Socket& socket)
      : state(rank, num_threads, socket) {}

  ActiveCotSessionState state;
};

EqualitySession::EqualitySession(int rank, size_t num_threads,
                                 coproto::Socket& socket)
    : impl_(std::make_unique<Impl>(rank, num_threads, socket)) {}

EqualitySession::~EqualitySession() = default;

EqualityResult EqualitySession::Run(const uint128_t* local_input,
                                    size_t item_count, size_t bit_width,
                                    EqualityOutputMode output_mode,
                                    uint64_t batch_id,
                                    const std::string& trace_label) {
  return RunEqualityWithState(impl_->state, local_input, item_count, bit_width,
                              output_mode, batch_id, trace_label);
}

EqualityResult RunEquality(int rank, const std::vector<uint128_t>& local_input,
                           size_t bit_width, size_t num_threads,
                           EqualityOutputMode output_mode,
                           coproto::Socket& socket,
                           const std::string& trace_label) {
  EqualitySession session(rank, num_threads, socket);
  return session.Run(local_input.data(), local_input.size(), bit_width,
                     output_mode, 0, trace_label);
}

}  // namespace examples::onemalpsu::active_gmw
