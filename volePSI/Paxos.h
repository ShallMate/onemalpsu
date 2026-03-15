#pragma once







#include <cassert>
#include <vector>
#include <algorithm>
#include <ostream>
#include <memory>
#include <numeric>
#include <iomanip>
#include <cmath>

#include "Defines.h"

#include "cryptoTools/Common/Log.h"
#include "cryptoTools/Common/Timer.h"
#include "cryptoTools/Crypto/AES.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "cryptoTools/Crypto/RandomOracle.h"
#include "libOTe/Tools/LDPC/Mtx.h"
#include "PxUtil.h"

namespace volePSI
{
	struct PaxosParam {

		
		enum DenseType
		{
			Binary,
			GF128
		};

		u64 mSparseSize = 0,
			mDenseSize = 0,
			mWeight = 0,
			mG = 0,
			mSsp = 40;
		DenseType mDt = GF128;

		PaxosParam() = default;
		PaxosParam(const PaxosParam&) = default;
		PaxosParam& operator=(const PaxosParam&) = default;

		PaxosParam(u64 numItems, u64 weight = 3, u64 ssp = 40, DenseType dt = DenseType::GF128)
		{
			init(numItems, weight, ssp, dt);
		}

		
		void init(u64 numItems, u64 weight = 3, u64 ssp = 40, DenseType dt = DenseType::GF128);

		
		u64 size() const
		{
			return mSparseSize + mDenseSize;
		}
	};


	
	
	
	template<typename IdxType>
	class Paxos : public PaxosParam, public oc::TimerAdapter
	{
	public:

		
		IdxType mNumItems = 0;

		
		block mSeed;

		bool mVerbose = false;
		bool mDebug = false;

		
		
		bool mAddToDecode = false;

		
		PaxosHash<IdxType> mHasher;

		
		std::unique_ptr<u8[]> mAllocation;
		u64 mAllocationSize = 0;

		
		span<block> mDense;

		
		MatrixView<IdxType> mRows;

		
		span<span<IdxType>> mCols;

		
		span<IdxType> mColBacking;

		
		WeightData<IdxType> mWeightSets;

		Paxos() = default;
		Paxos(const Paxos&) = default;
		Paxos(Paxos&&) = default;
		Paxos& operator=(const Paxos&) = default;
		Paxos& operator=(Paxos&&) = default;


		
		void init(u64 numItems, u64 weight, u64 ssp, PaxosParam::DenseType dt, block seed)
		{
			PaxosParam p(numItems, weight, ssp, dt);
			init(numItems, p, seed);
		}

		
		void init(u64 numItems, PaxosParam p, block seed);

		
		
		
		
		template<typename ValueType>
		void solve(span<const block> inputs, span<const ValueType> values, span<ValueType> output, oc::PRNG* prng = nullptr)
		{
			setInput(inputs);
			encode<ValueType>(values, output, prng);
		}

		
		
		
		
		
		template<typename ValueType>
		void solve(span<const block> inputs, MatrixView<const ValueType> values, MatrixView<ValueType> output, oc::PRNG* prng = nullptr)
		{
			setInput(inputs);
			encode<ValueType>(values, output, prng);
		}

		
		
		void setInput(span<const block> inputs);

		
		
		
		
		template<typename ValueType>
		void encode(span<const ValueType> values, span<ValueType> output, oc::PRNG* prng = nullptr)
		{
			PxVector<const ValueType> V(values);
			PxVector<ValueType> P(output);
			auto h = P.defaultHelper();
			encode(V, P, h, prng);
		}

		
		
		
		
		
		template<typename ValueType>
		void encode(MatrixView<const ValueType> values, MatrixView<ValueType> output, oc::PRNG* prng = nullptr)
		{
			if (values.cols() != output.cols())
				throw RTE_LOC;

			if (values.cols() == 1)
			{
				
				encode(span<const ValueType>(values), span<ValueType>(output), prng);
			}
			else if (
				values.cols() * sizeof(ValueType) % sizeof(block) == 0 && 
				std::is_same<ValueType, block>::value == false)
			{
				

				auto n = values.rows();
				auto m = values.cols() * sizeof(ValueType) / sizeof(block);

				encode<block>(
					MatrixView<const block>((block*)values.data(), n, m), 
					MatrixView<block>((block*)output.data(), n, m),
					prng);
			}
			else
			{
				PxMatrix<const ValueType> V(values);
				PxMatrix<ValueType> P(output);
				auto h = P.defaultHelper();
				encode(V, P, h, prng);
			}
		}

		
		
		template<typename Vec, typename ConstVec, typename Helper>
		void encode(ConstVec& values, Vec& output, Helper& h, oc::PRNG* prng = nullptr);

		
		
		template<typename ValueType>
		void decode(span<const block> input, span<ValueType> values, span<const ValueType> p);

		
		
		
		template<typename ValueType>
		void decode(span<const block> input, MatrixView<ValueType> values, MatrixView<const ValueType> p);


		
		
		template<typename Helper, typename Vec, typename ConstVec>
		void decode(span<const block> input, Vec& values, ConstVec& p, Helper& h);


		struct Triangulization
		{
			PaxosPermutation<IdxType> mPerm;
			u64 mGap = 0;
			oc::SparseMtx mH;


			oc::SparseMtx getA() const;
			oc::SparseMtx getC() const;
			oc::SparseMtx getB() const;
			oc::SparseMtx getD() const;
			oc::SparseMtx getE() const;
			oc::SparseMtx getF() const;
		};

		
		
		Triangulization getTriangulization();


		
		
		


		
		void allocate();

		
		
		template<typename ValueType, typename Helper, typename Vec>
		void decode32(const IdxType* rows, const block* dense, ValueType* values, Vec& p, Helper& h);

		
		
		template<typename ValueType, typename Helper, typename Vec>
		void decode8(const IdxType* rows, const block* dense, ValueType* values, Vec& p, Helper& h);


		
		
		template<typename ValueType, typename Helper, typename Vec>
		void decode1(
			const IdxType* rows,
			const block* dense,
			ValueType* values,
			Vec& p,
			Helper& h);

		
		void setInput(MatrixView<IdxType> rows, span<block> dense);

		
		
		
		void setInput(
			MatrixView<IdxType> rows,
			span<block> dense,
			span<span<IdxType>> cols,
			span<IdxType> colBacking,
			span<IdxType> colWeights);

		
		
		
		void triangulate(
			std::vector<IdxType>& mainRows,
			std::vector<IdxType>& mainCols,
			std::vector<std::array<IdxType, 2>>& gapRows);

		
		
		template<typename Vec, typename ConstVec, typename Helper>
		void backfill(
			span<IdxType> mainRows,
			span<IdxType> mainCols,
			span<std::array<IdxType, 2>> gapRows,
			ConstVec& values,
			Vec& output,
			Helper& h,
			oc::PRNG* prng);

		
		
		template<typename Vec, typename ConstVec, typename Helper>
		void backfillGf128(
			span<IdxType> mainRows,
			span<IdxType> mainCols,
			span<std::array<IdxType, 2>> gapRows,
			ConstVec& values,
			Vec& output,
			Helper& h,
			oc::PRNG* prng);

		
		
		template<typename Vec, typename ConstVec, typename Helper>
		void backfillBinary(
			span<IdxType> mainRows,
			span<IdxType> mainCols,
			span<std::array<IdxType, 2>> gapRows,
			ConstVec& values,
			Vec& output,
			Helper&h,
			oc::PRNG* prng);

		
		std::pair<PaxosPermutation<IdxType>, u64> computePermutation(
			span<IdxType> mainRows,
			span<IdxType> mainCols,
			span<std::array<IdxType, 2>> gapRows,
			bool withDense);
		
		
		
		oc::SparseMtx getH(PaxosPermutation<IdxType>& perm) const;

		
		
		void rebuildColumns(span<IdxType> colWeights, u64 totalWeight);

		
		struct FCInv
		{
			FCInv(u64 n)
				: mMtx(n)
			{}
			std::vector<std::vector<IdxType>> mMtx;
		};

		
		FCInv getFCInv(
			span<IdxType> mainRows,
			span<IdxType> mainCols,
			span<std::array<IdxType, 2>> gapRows) const;

		
		
		std::vector<u64> getGapCols(
			FCInv& fcinv,
			span<std::array<IdxType, 2>> gapRows) const;

		
		template<typename Vec, typename ConstVec, typename Helper>
		Vec getX2Prime(
			FCInv &fcinv,
			span<std::array<IdxType, 2>> gapRows, 
			span<u64> gapCols,
			const ConstVec& X,
			const Vec& P,
			Helper& h);

		
		oc::DenseMtx getEPrime(
			FCInv &fcinv,
			span<std::array<IdxType, 2>> gapRows,
			span<u64> gapCols);

		template<typename Vec, typename Helper>
		void randomizeDenseCols(Vec&, Helper&, span<u64> gapCols, oc::PRNG* prng);

	};

	
	class Baxos
	{
	public:
		u64 mNumItems = 0, mNumBins = 0, mItemsPerBin = 0, mWeight = 0, mSsp = 0;

		
		PaxosParam mPaxosParam;
		block mSeed;

		
		
		bool mAddToDecode = false;

		
		void init(u64 numItems, u64 binSize, u64 weight, u64 ssp, PaxosParam::DenseType dt, block seed)
		{
			mNumItems = numItems;
			mWeight = weight;
			mNumBins = (numItems + binSize - 1) / binSize;
			mItemsPerBin = getBinSize(mNumBins, mNumItems, ssp + std::log2(mNumBins));
			mSsp = ssp;
			mSeed = seed;
			mPaxosParam.init(mItemsPerBin, weight, ssp, dt);
		}

		
		
		
		
		
		template<typename ValueType>
		void solve(
			span<const block> inputs,
			span<const ValueType> values,
			span<ValueType> output,
			oc::PRNG* prng = nullptr,
			u64 numThreads = 0);


		
		
		
		
		
		template<typename ValueType>
		void solve(
			span<const block> inputs,
			MatrixView<const ValueType> values,
			MatrixView<ValueType> output,
			oc::PRNG* prng = nullptr,
			u64 numThreads = 0);


		
		template<typename Vec, typename ConstVec, typename Helper>
		void solve(
			span<const block> inputs,
			ConstVec& values,
			Vec& output,
			oc::PRNG* prng,
			u64 numThreads,
			Helper& h);


		
		template<typename ValueType>
		ValueType decode(const block& input, span<const ValueType> p)
		{
			ValueType r;
			decode(span<const block>(&input, 1), span<ValueType>(&r, 1), p);
			return r;
		}

		
		
		
		
		template<typename ValueType>
		void decode(span<const block> input, span<ValueType> values, span<const ValueType> p, u64 numThreads = 0);


		
		
		
		
		template<typename ValueType>
		void decode(span<const block> input, MatrixView<ValueType> values, MatrixView<const ValueType> p, u64 numThreads = 0);


		template<typename Vec, typename ConstVec, typename Helper>
		void decode(
			span<const block> inputs,
			Vec& values,
			ConstVec& p,
			Helper& h,
			u64 numThreads);


		
		
		



		
		template<typename IdxType, typename Vec, typename ConstVec, typename Helper>
		void implParSolve(
			span<const block> inputs,
			ConstVec& values,
			Vec& output,
			oc::PRNG* prng,
			u64 numThreads,
			Helper& h);

		
		template<typename IdxType, typename Vec, typename ConstVec, typename Helper>
		void implParDecode(
			span<const block> inputs,
			Vec& values,
			ConstVec& p,
			Helper& h,
			u64 numThreads);


		
		template<typename IdxType, typename Vec, typename ConstVec, typename Helper>
		void implDecodeBatch(span<const block> inputs, Vec& values, ConstVec& p, Helper& h);

		
		
		template<typename IdxType, typename Vec, typename ConstVec, typename Helper>
		void implDecodeBin(
			u64 binIdx,
			span<block> hashes,
			Vec& values,
			Vec& valuesBuff,
			span<u64> inIdxs,
			ConstVec& p,
			Helper& h,
			Paxos<IdxType>& paxos);

		
		u64 size()
		{
			return u64(mNumBins * (mPaxosParam.mSparseSize + mPaxosParam.mDenseSize));
		}

		static u64 getBinSize(u64 numBins, u64 numItems, u64 ssp);

		u64 binIdxCompress(const block& h)
		{
			return (h.get<u64>(0) ^ h.get<u64>(1) ^ h.get<u32>(3));
		}

		u64 modNumBins(const block& h)
		{
			return binIdxCompress(h) % mNumBins;
		}

	};

	
	Matrix<block> gf128Inv(Matrix<block> mtx);

	
	Matrix<block> gf128Mul(const Matrix<block>& m0, const Matrix<block>& m1);

	template<typename IdxType>
	std::ostream& operator<<(std::ostream& o, const Paxos<IdxType>& p);
	
	

}





#ifndef NO_INCLUDE_PAXOS_IMPL
#include "PaxosImpl.h"
#endif 
