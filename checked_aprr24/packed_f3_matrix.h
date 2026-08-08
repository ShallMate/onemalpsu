#pragma once

#include <cstddef>
#include <vector>

#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Common/block.h>

#include "examples/onemalpsu/checked_aprr24/f82t.h"

namespace examples::onemalpsu::checked_aprr24 {

// Number of F82t SIMD groups required per APRR24 row.
std::size_t PackedF3Groups(std::size_t item_count);

// Convert SecureJoin's [row][ceil(n/128)] two-bitplane layout to the checked
// row-major [row][ceil(n/82)] F82t layout.  This is a bulk 82-bit extractor;
// it does not visit individual trits.
std::vector<F82t> PackF3Matrix(
    oc::MatrixView<const oc::block> lsb,
    oc::MatrixView<const oc::block> msb, std::size_t item_count);

// Inverse conversion, used only at the APRR24 hook boundary.
void UnpackF3Matrix(const std::vector<F82t>& packed, std::size_t rows,
                    std::size_t item_count,
                    oc::MatrixView<oc::block> lsb,
                    oc::MatrixView<oc::block> msb);

}  // namespace examples::onemalpsu::checked_aprr24
