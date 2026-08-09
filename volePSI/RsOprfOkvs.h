#pragma once

#include <algorithm>
#include <limits>
#include <stdexcept>

#include "Paxos.h"
#include "examples/onemalpsu/bandokvs/band_okvs.h"

namespace volePSI {

enum class RsOprfOkvsBackend : u8 {
    Rr22Baxos = 0,
    Bpsy23BandOkvs = 1,
};

// The OKVS used by RsOPRF. The VOLE length and the local encode/decode must
// come from the same backend, so the selection lives inside the RsOPRF state.
class RsOprfOkvs {
public:
    RsOprfOkvsBackend mBackend = RsOprfOkvsBackend::Rr22Baxos;

    void init(u64 numItems, u64 binSize, u64 weight, u64 ssp,
              PaxosParam::DenseType denseType, block seed) {
        mNumItems = numItems;
        mBinSize = binSize;
        mWeight = weight;
        mSsp = ssp;
        mDenseType = denseType;
        mSeed = seed;

        if (mBackend == RsOprfOkvsBackend::Rr22Baxos) {
            mRr22.init(numItems, binSize, weight, ssp, denseType, seed);
            mSize = mRr22.size();
            return;
        }

        if (numItems > static_cast<u64>(std::numeric_limits<int>::max())) {
            throw std::length_error("BPSY23 BandOKVS input is too large");
        }
        const int n = static_cast<int>(std::max<u64>(1, numItems));
        const int m = static_cast<int>(
            (103ULL * static_cast<u64>(n) + 99ULL) / 100ULL);
        mBandLength = std::min(180, m);
        mBand.Init(n, m, mBandLength, seed);
        mSize = static_cast<u64>(mBand.Size());
    }

    void setSeed(block seed) {
        mSeed = seed;
        if (mBackend == RsOprfOkvsBackend::Rr22Baxos) {
            mRr22.mSeed = seed;
        } else {
            const int n = static_cast<int>(std::max<u64>(1, mNumItems));
            const int m = static_cast<int>(
                (103ULL * static_cast<u64>(n) + 99ULL) / 100ULL);
            mBand.Init(n, m, mBandLength, seed);
        }
    }

    u64 size() const { return mSize; }

    bool solve(span<const block> inputs, span<const block> values,
               span<block> output, u64 numThreads) {
        if (mBackend == RsOprfOkvsBackend::Rr22Baxos) {
            mRr22.solve<block>(inputs, values, output, nullptr, numThreads);
            return true;
        }
        std::fill(output.begin(), output.end(), oc::ZeroBlock);
        return mBand.Encode(inputs.data(), values.data(), output.data());
    }

    void decode(span<const block> inputs, span<block> values,
                span<const block> encoding, u64 numThreads) {
        if (mBackend == RsOprfOkvsBackend::Rr22Baxos) {
            mRr22.decode<block>(inputs, values, encoding, numThreads);
            return;
        }
        mBand.Decode(inputs.data(), encoding.data(), values.data());
    }

private:
    Baxos mRr22;
    band_okvs::BandOkvs mBand;
    u64 mNumItems = 0;
    u64 mBinSize = 0;
    u64 mWeight = 3;
    u64 mSsp = 40;
    u64 mSize = 0;
    int mBandLength = 180;
    PaxosParam::DenseType mDenseType = PaxosParam::GF128;
    block mSeed = oc::ZeroBlock;
};

}  // namespace volePSI
