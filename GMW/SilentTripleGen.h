#pragma once



















#include "examples/onemalpsu/GMW/Defines.h"
#include "examples/onemalpsu/GMW/config.h"

#ifdef VOLE_PSI_ENABLE_GMW

#include <memory>
#include <vector>

#include "libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h"
#include "libOTe/TwoChooseOne/Silent/SilentOtExtSender.h"

namespace volePSI {

class SilentTripleGen : public oc::TimerAdapter {
 public:
  bool mHasBase = false;
  u64 mN = 0;
  u64 mNumBatches = 0;
  u64 mBatchSize = 0;
  u64 mNumPer = 0;
  Mode mMode = Mode::Sender;
  oc::PRNG mPrng;
  oc::SdNoiseDistribution mNoiseDistribution =
      oc::SdNoiseDistribution::Stationary;

  std::unique_ptr<oc::SilentOtExtSender[]> mBackingSenderOT;
  std::unique_ptr<oc::SilentOtExtReceiver[]> mBackingRecverOT;

  span<oc::SilentOtExtSender> mSenderOT;
  span<oc::SilentOtExtReceiver> mRecverOT;

  void init(u64 n, u64 batchSize, u64 numThreads, Mode mode, block seed,
            oc::SilentSecType securityType =
                oc::SilentSecType::Malicious);

  Proto expand(coproto::Socket& chl);

  bool hasBaseOts() { return mHasBase; }

  Proto generateBaseOts([[maybe_unused]] u64 partyIdx, oc::PRNG& prng,
                        coproto::Socket& chl) {
    setTimePoint("TripleGen::generateBaseOts begin");
    if (mSenderOT.size()) {
      co_await mSenderOT[0].genBaseCors({}, prng, chl);
    } else if (mRecverOT.size()) {
      co_await mRecverOT[0].genBaseCors(prng, chl);
    }
    mHasBase = true;
    setTimePoint("TripleGen::generateBaseOts end");
  }

  span<block> mMult, mAdd;
  std::vector<block> mAVec, mBVec, mDVec;
  oc::BitVector mCBitVec;
};

}  
#endif
