#include "examples/onemalpsu/checked_aprr24/packed_f3_matrix.h"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace examples::onemalpsu::checked_aprr24 {
namespace {

using Word = unsigned __int128;

constexpr Word kLaneMask = (Word{1} << F82t::kDegree) - 1;

Word LoadBlock(const oc::block& block) {
  Word word = 0;
  static_assert(sizeof(word) == sizeof(block));
  std::memcpy(&word, &block, sizeof(word));
  return word;
}

void StoreBlock(oc::block& block, Word word) {
  static_assert(sizeof(word) == sizeof(block));
  std::memcpy(&block, &word, sizeof(word));
}

Word Extract82(const oc::block* row, std::size_t cols,
               std::size_t bit_offset) {
  const std::size_t column = bit_offset / 128;
  const std::size_t shift = bit_offset % 128;
  if (column >= cols) {
    return 0;
  }
  Word value = LoadBlock(row[column]) >> shift;
  if (shift > 128 - F82t::kDegree && column + 1 < cols) {
    value |= LoadBlock(row[column + 1]) << (128 - shift);
  }
  return value & kLaneMask;
}

void Insert82(oc::block* row, std::size_t cols, std::size_t bit_offset,
              Word value) {
  value &= kLaneMask;
  const std::size_t column = bit_offset / 128;
  const std::size_t shift = bit_offset % 128;
  if (column >= cols) {
    return;
  }
  StoreBlock(row[column], LoadBlock(row[column]) | (value << shift));
  if (shift > 128 - F82t::kDegree && column + 1 < cols) {
    StoreBlock(row[column + 1],
               LoadBlock(row[column + 1]) | (value >> (128 - shift)));
  }
}

}  // namespace

std::size_t PackedF3Groups(std::size_t item_count) {
  return (item_count + F82t::kDegree - 1) / F82t::kDegree;
}

std::vector<F82t> PackF3Matrix(oc::MatrixView<const oc::block> lsb,
                               oc::MatrixView<const oc::block> msb,
                               std::size_t item_count) {
  if (lsb.rows() != msb.rows() || lsb.cols() != msb.cols() ||
      lsb.cols() != (item_count + 127) / 128) {
    throw std::runtime_error("bad APRR24 matrix shape for F82t packing");
  }
  const std::size_t groups = PackedF3Groups(item_count);
  std::vector<F82t> output(lsb.rows() * groups);
  for (std::size_t row_index = 0; row_index < lsb.rows(); ++row_index) {
    const oc::block* lsb_row = &lsb(row_index, 0);
    const oc::block* msb_row = &msb(row_index, 0);
    F82t* output_row = output.data() + row_index * groups;
    for (std::size_t group = 0; group < groups; ++group) {
      const std::size_t offset = group * F82t::kDegree;
      output_row[group] = F82t{Extract82(msb_row, lsb.cols(), offset),
                               Extract82(lsb_row, lsb.cols(), offset)};
      if (!output_row[group].IsCanonical()) {
        throw std::runtime_error("non-canonical trit in APRR24 matrix");
      }
    }
  }
  return output;
}

void UnpackF3Matrix(const std::vector<F82t>& packed, std::size_t rows,
                    std::size_t item_count,
                    oc::MatrixView<oc::block> lsb,
                    oc::MatrixView<oc::block> msb) {
  const std::size_t groups = PackedF3Groups(item_count);
  const std::size_t cols = (item_count + 127) / 128;
  if (packed.size() != rows * groups || lsb.rows() != rows ||
      msb.rows() != rows || lsb.cols() != cols || msb.cols() != cols) {
    throw std::runtime_error("bad APRR24 matrix shape for F82t unpacking");
  }
  std::fill(lsb.data(), lsb.data() + rows * cols, oc::ZeroBlock);
  std::fill(msb.data(), msb.data() + rows * cols, oc::ZeroBlock);
  for (std::size_t row_index = 0; row_index < rows; ++row_index) {
    oc::block* lsb_row = &lsb(row_index, 0);
    oc::block* msb_row = &msb(row_index, 0);
    const F82t* input_row = packed.data() + row_index * groups;
    for (std::size_t group = 0; group < groups; ++group) {
      if (!input_row[group].IsCanonical()) {
        throw std::runtime_error("non-canonical packed F82t value");
      }
      const std::size_t offset = group * F82t::kDegree;
      Insert82(lsb_row, cols, offset, input_row[group].lsb);
      Insert82(msb_row, cols, offset, input_row[group].msb);
    }
  }
  if (item_count % 128 != 0) {
    const Word mask = (Word{1} << (item_count % 128)) - 1;
    for (std::size_t row_index = 0; row_index < rows; ++row_index) {
      StoreBlock(lsb(row_index, cols - 1),
                 LoadBlock(lsb(row_index, cols - 1)) & mask);
      StoreBlock(msb(row_index, cols - 1),
                 LoadBlock(msb(row_index, cols - 1)) & mask);
    }
  }
}

}  // namespace examples::onemalpsu::checked_aprr24
