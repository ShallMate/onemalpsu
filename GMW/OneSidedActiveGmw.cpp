#include "examples/onemalpsu/GMW/OneSidedActiveGmw.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <utility>

#include "coproto/coproto.h"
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

struct GateBatch {
  // Random physical choices for the two cross-term OTs and a fresh
  // authenticated mask used to commit the resulting P1 output share.
  AuthVector choice_x;
  AuthVector choice_y;
  AuthVector output_mask;

  size_t size() const { return choice_x.size(); }
};

AuthVector Slice(const AuthVector& source, size_t offset, size_t size) {
  YACL_ENFORCE(offset + size <= source.size(), "active GMW slice overflow");
  AuthVector out;
  out.share.resize(size);
  out.auth.resize(size);
  for (size_t i = 0; i < size; ++i) {
    SetBit(out.share, i, GetBit(source.share, offset + i));
    out.auth[i] = source.auth[offset + i];
  }
  return out;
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

block AggregateAuth(const BitVector& values,
                    const std::vector<block>& auth, block seed,
                    block* selected_coefficients) {
  YACL_ENFORCE(values.size() == auth.size(),
               "active GMW aggregate size mismatch");
  oc::PRNG prng(seed);
  block aggregate = oc::ZeroBlock;
  block selected = oc::ZeroBlock;
  for (size_t i = 0; i < auth.size(); ++i) {
    const block coefficient = prng.get<block>();
    aggregate = aggregate ^ coefficient.gf128Mul(auth[i]);
    if (GetBit(values, i)) {
      selected = selected ^ coefficient;
    }
  }
  if (selected_coefficients != nullptr) {
    *selected_coefficients = selected;
  }
  return aggregate;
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
    const block aggregate =
        AggregateAuth(local.share, local.auth, challenge, nullptr);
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
  block selected;
  const block key_aggregate =
      AggregateAuth(p1_share, local.auth, challenge, &selected);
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

GateBatch SliceGates(const GateBatch& source, size_t offset, size_t size) {
  return GateBatch{Slice(source.choice_x, offset, size),
                   Slice(source.choice_y, offset, size),
                   Slice(source.output_mask, offset, size)};
}

struct AuthMaterial {
  AuthVector input_masks;
  AuthVector output_masks;
  GateBatch gates;
  block delta = oc::ZeroBlock;
};

bool ProjectBit(const block& value, size_t index, uint64_t domain) {
  // Coordinate projection is F2-linear, so A=B+c*Delta remains valid after
  // projection. Cycling through all 128 coordinates avoids a GF multiplication
  // per candidate while the receiver's independent COT choices keep the full
  // reconstructed a/b values uniform.
  const size_t bit = (index + static_cast<size_t>(domain)) & 127U;
  return ((value.get<uint8_t>(bit >> 3) >> (bit & 7U)) & 1U) != 0U;
}

AuthMaterial GenerateAuthenticatedMaterial(int rank, size_t input_bits,
                                            size_t output_bits,
                                            size_t gate_count,
                                            size_t num_threads,
                                            oc::PRNG& prng,
                                            coproto::Socket& socket) {
  const size_t mask_bits = input_bits + output_bits;
  const size_t total = mask_bits + 3 * gate_count;
  AuthMaterial material;
  material.input_masks.share.resize(input_bits);
  material.input_masks.auth.resize(input_bits);
  material.output_masks.share.resize(output_bits);
  material.output_masks.auth.resize(output_bits);
  Resize(material.gates, gate_count);

  if (rank == 0) {
    oc::SilentOtExtReceiver receiver;
    receiver.configure(total, 2, std::max<size_t>(1, num_threads),
                       oc::SilentSecType::Malicious,
                       oc::SdNoiseDistribution::Stationary,
                       SilentCompressionCode());
    coproto::sync_wait(receiver.genBaseCors(prng, socket));
    coproto::sync_wait(receiver.silentReceiveInplace(
        total, prng, socket, oc::ChoiceBitPacking::False));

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

  oc::SilentOtExtSender sender;
  material.delta = prng.get<block>();
  if (material.delta == oc::ZeroBlock) {
    material.delta = oc::OneBlock;
  }
  sender.configure(total, 2, std::max<size_t>(1, num_threads),
                   oc::SilentSecType::Malicious,
                   oc::SdNoiseDistribution::Stationary,
                   SilentCompressionCode());
  coproto::sync_wait(sender.genBaseCors(material.delta, prng, socket));
  coproto::sync_wait(
      sender.silentSendInplace(material.delta, total, prng, socket));

  for (size_t i = 0; i < input_bits; ++i) {
    material.input_masks.auth[i] = sender.mB[i];
  }
  for (size_t i = 0; i < output_bits; ++i) {
    // P2's independent share makes the final SSPEQT re-randomization mask
    // unknown to both parties while only P1's share needs authentication.
    SetBit(material.output_masks.share, i, prng.getBit());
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

AuthVector MakeInputWires(int rank, const std::vector<uint128_t>& input,
                          size_t bit_width, AuthVector masks,
                          coproto::Socket& socket) {
  const size_t n = input.size();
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

std::vector<AuthVector> SplitInputWires(AuthVector flat, size_t width,
                                        size_t items) {
  std::vector<AuthVector> wires;
  wires.reserve(width);
  for (size_t bit = 0; bit < width; ++bit) {
    wires.push_back(Slice(flat, bit * items, items));
  }
  return wires;
}

AuthVector AndLayer(int rank, const std::vector<AuthVector>& current,
                    size_t pair_count, const GateBatch& gates,
                    size_t gate_offset, const block& delta, oc::PRNG& prng,
                    coproto::Socket& socket) {
  const size_t items = current.front().size();
  const size_t gate_count = pair_count * items;
  const GateBatch layer_gates = SliceGates(gates, gate_offset, gate_count);

  // Bind the two physical random-OT choices to the already authenticated
  // logical input shares.  P1 fixes every eta before seeing P2's OT tables.
  AuthVector choice_difference;
  Resize(choice_difference, 2 * gate_count);
  BitVector zero_share(2 * gate_count);
  for (size_t pair = 0; pair < pair_count; ++pair) {
    const AuthVector& x = current[2 * pair];
    const AuthVector& y = current[2 * pair + 1];
    for (size_t item = 0; item < items; ++item) {
      const size_t gate = pair * items + item;
      SetBit(choice_difference.share, 2 * gate,
             GetBit(x.share, item) ^
                 GetBit(layer_gates.choice_x.share, gate));
      SetBit(choice_difference.share, 2 * gate + 1,
             GetBit(y.share, item) ^
                 GetBit(layer_gates.choice_y.share, gate));
      choice_difference.auth[2 * gate] =
          x.auth[item] ^ layer_gates.choice_x.auth[gate];
      choice_difference.auth[2 * gate + 1] =
          y.auth[item] ^ layer_gates.choice_y.auth[gate];
    }
  }
  BitVector eta = choice_difference.share;
  if (rank == 1) {
    eta = OpenToP2(rank, choice_difference, delta, zero_share, false, socket);
  } else {
    static_cast<void>(OpenToP2(rank, choice_difference, delta, zero_share,
                               false, socket));
  }

  // Each gate uses two chosen-message OTs derived from malicious Stationary
  // Silent COT.  eta rotates the two physical tables so the random choice rho
  // is interpreted as the authenticated logical wire share.
  BitVector cipher0(2 * gate_count);
  BitVector cipher1(2 * gate_count);
  BitVector sender_cross_share(2 * gate_count);
  if (rank == 1) {
    for (size_t pair = 0; pair < pair_count; ++pair) {
      const AuthVector& x = current[2 * pair];
      const AuthVector& y = current[2 * pair + 1];
      for (size_t item = 0; item < items; ++item) {
        const size_t gate = pair * items + item;
        const bool random_x = prng.getBit();
        const bool random_y = prng.getBit();
        SetBit(sender_cross_share, 2 * gate, random_x);
        SetBit(sender_cross_share, 2 * gate + 1, random_y);

        const bool pad_x0 = ProjectBit(layer_gates.choice_x.auth[gate],
                                       gate_offset + gate, 0xc0010001);
        const bool pad_x1 =
            pad_x0 ^ ProjectBit(delta, gate_offset + gate, 0xc0010001);
        const bool pad_y0 = ProjectBit(layer_gates.choice_y.auth[gate],
                                       gate_offset + gate, 0xc0020002);
        const bool pad_y1 =
            pad_y0 ^ ProjectBit(delta, gate_offset + gate, 0xc0020002);
        const bool eta_x = GetBit(eta, 2 * gate);
        const bool eta_y = GetBit(eta, 2 * gate + 1);
        const bool x_messages[2] = {
            random_x, random_x != GetBit(y.share, item)};
        const bool y_messages[2] = {
            random_y, random_y != GetBit(x.share, item)};
        SetBit(cipher0, 2 * gate, x_messages[eta_x] ^ pad_x0);
        SetBit(cipher1, 2 * gate, x_messages[eta_x ^ true] ^ pad_x1);
        SetBit(cipher0, 2 * gate + 1, y_messages[eta_y] ^ pad_y0);
        SetBit(cipher1, 2 * gate + 1,
               y_messages[eta_y ^ true] ^ pad_y1);
      }
    }
    auto first = PackBits(cipher0);
    auto second = PackBits(cipher1);
    first.insert(first.end(), second.begin(), second.end());
    SendBytes(socket, first.data(), first.size());
  } else {
    const auto payload = RecvBytes(socket, 2 * BitBytes(2 * gate_count));
    std::vector<uint8_t> first(payload.begin(),
                               payload.begin() + BitBytes(2 * gate_count));
    std::vector<uint8_t> second(payload.begin() + BitBytes(2 * gate_count),
                                payload.end());
    cipher0 = UnpackBits(first, 2 * gate_count);
    cipher1 = UnpackBits(second, 2 * gate_count);
  }

  AuthVector output;
  Resize(output, gate_count);
  BitVector output_correction(gate_count);
  if (rank == 0) {
    for (size_t pair = 0; pair < pair_count; ++pair) {
      const AuthVector& x = current[2 * pair];
      const AuthVector& y = current[2 * pair + 1];
      for (size_t item = 0; item < items; ++item) {
        const size_t gate = pair * items + item;
        const bool rho_x = GetBit(layer_gates.choice_x.share, gate);
        const bool rho_y = GetBit(layer_gates.choice_y.share, gate);
        const bool pad_x = ProjectBit(layer_gates.choice_x.auth[gate],
                                      gate_offset + gate, 0xc0010001);
        const bool pad_y = ProjectBit(layer_gates.choice_y.auth[gate],
                                      gate_offset + gate, 0xc0020002);
        const bool cross_x = GetBit(rho_x ? cipher1 : cipher0, 2 * gate) ^
                             pad_x;
        const bool cross_y =
            GetBit(rho_y ? cipher1 : cipher0, 2 * gate + 1) ^ pad_y;
        const bool share = (GetBit(x.share, item) & GetBit(y.share, item)) ^
                           cross_x ^ cross_y;
        SetBit(output.share, gate, share);
        output.auth[gate] = layer_gates.output_mask.auth[gate];
        SetBit(output_correction, gate,
               share ^ GetBit(layer_gates.output_mask.share, gate));
      }
    }
    const auto packed = PackBits(output_correction);
    SendBytes(socket, packed.data(), packed.size());
  } else {
    const auto packed = RecvBytes(socket, BitBytes(gate_count));
    output_correction = UnpackBits(packed, gate_count);
    for (size_t pair = 0; pair < pair_count; ++pair) {
      const AuthVector& x = current[2 * pair];
      const AuthVector& y = current[2 * pair + 1];
      for (size_t item = 0; item < items; ++item) {
        const size_t gate = pair * items + item;
        const bool share =
            (GetBit(x.share, item) & GetBit(y.share, item)) ^
            GetBit(sender_cross_share, 2 * gate) ^
            GetBit(sender_cross_share, 2 * gate + 1);
        SetBit(output.share, gate, share);
        block key = layer_gates.output_mask.auth[gate];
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

}  // namespace

EqualityResult RunEquality(int rank, const std::vector<uint128_t>& local_input,
                           size_t bit_width, size_t num_threads,
                           EqualityOutputMode output_mode,
                           coproto::Socket& socket,
                           const std::string& trace_label) {
  YACL_ENFORCE(rank == 0 || rank == 1, "active GMW rank must be 0 or 1");
  YACL_ENFORCE(bit_width > 0 && bit_width <= 128,
               "active GMW bit width must be in [1,128]");
  const size_t items = local_input.size();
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

  oc::PRNG prng(FreshBlock());
  AuthMaterial material = GenerateAuthenticatedMaterial(
      rank, items * bit_width, output_mask_bits, required_gates,
      num_threads, prng, socket);

  AuthVector flat_input =
      MakeInputWires(rank, local_input, bit_width,
                     std::move(material.input_masks), socket);
  auto current = SplitInputWires(std::move(flat_input), bit_width, items);

  size_t gate_offset = 0;
  size_t layer = 0;
  while (current.size() > 1) {
    const size_t pair_count = current.size() / 2;
    AuthVector products = AndLayer(rank, current, pair_count, material.gates,
                                   gate_offset, material.delta, prng, socket);
    gate_offset += pair_count * items;

    std::vector<AuthVector> next;
    next.reserve(pair_count + (current.size() & 1U));
    for (size_t pair = 0; pair < pair_count; ++pair) {
      next.push_back(Slice(products, pair * items, items));
    }
    if ((current.size() & 1U) != 0U) {
      next.push_back(std::move(current.back()));
    }
    current = std::move(next);
    ++layer;
    debug::LogKv("active_gmw",
                 trace_label + " online_layer=" + std::to_string(layer) +
                     " remaining_wires=" +
                     std::to_string(current.size()));
  }
  YACL_ENFORCE(gate_offset == required_gates,
               "active GMW did not consume the expected gates");

  EqualityResult result;
  if (output_mode == EqualityOutputMode::kXorShared) {
    result.bits = RerandomizeSharedOutput(
        rank, current.front(), material.output_masks, material.delta, socket);
    return result;
  }

  BitVector p2_share;
  if (rank == 1) {
    p2_share = current.front().share;
  }
  const BitVector opened = OpenToP2(rank, current.front(), material.delta,
                                    p2_share, false, socket);
  if (rank == 1) {
    result.bits = BitsToBytes(opened);
  }
  return result;
}

}  // namespace examples::onemalpsu::active_gmw
