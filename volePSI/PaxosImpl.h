
#define NO_INCLUDE_PAXOS_IMPL
#include "Paxos.h"








#include <unordered_set>
#include <numeric>
#include "libOTe/Tools/LDPC/Util.h"
#include "SimpleIndex.h"
#include <immintrin.h>
#include <future>

namespace volePSI
{

	using AES = oc::AES;
	using PRNG = oc::PRNG;
	using SparseMtx = oc::SparseMtx;
	using DenseMtx = oc::DenseMtx;
	using BitIterator = oc::BitIterator;
	using PointList = oc::PointList;
	


	inline block gf128Inv(block x)
	{

		

		   
		block a = x;

		block result = oc::ZeroBlock;
		for (int64_t i = 0; i <= 6; ++i) {
			
			block b = a;
			for (int64_t j = 0; j < (1 << i); ++j) {
				b = b.gf128Mul(b);
			}
			
			a = a.gf128Mul(b);
			

			if (i == 0) {
				result = b;
			}
			else {
				result = result.gf128Mul(b);
			}
		}

		assert(result.gf128Mul(x) == oc::OneBlock);

		
		return result;
	}

	inline Matrix<block> gf128Inv(Matrix<block> mtx)
	{
		assert(mtx.rows() == mtx.cols());

		auto n = mtx.rows();

		auto Inv = Matrix<block>(n, n);
		for (u64 i = 0; i < n; ++i)
			Inv(i, i) = oc::OneBlock;

		
		for (u64 i = 0; i < n; ++i)
		{
			
			
			if (mtx(i, i) == oc::ZeroBlock)
			{
				
				
				for (u64 j = i + 1; j < n; ++j)
				{
					if (mtx(j, i) == oc::OneBlock)
					{
						
						for (u64 k = 0; k < n; ++k)
						{
							std::swap(mtx(i, k), mtx(j, k));
							std::swap(Inv(i, k), Inv(j, k));
						}
						break;
					}
				}

				
				
				
				if (mtx(i, i) == oc::ZeroBlock)
					return {};
			}


			
			
			
			
			auto mtx_ii_inv = gf128Inv(mtx(i, i));
			for (u64 j = 0; j < n; ++j)
			{
				mtx(i, j) = mtx(i, j).gf128Mul(mtx_ii_inv);
				Inv(i, j) = Inv(i, j).gf128Mul(mtx_ii_inv);
			}

			
			
			
			for (u64 j = 0; j < n; ++j)
			{
				if (j != i)
				{
					auto mtx_ji = mtx(j, i);
					for (u64 k = 0; k < n; ++k)
					{
						mtx(j, k) = mtx(j, k) ^ mtx(i, k).gf128Mul(mtx_ji);
						Inv(j, k) = Inv(j, k) ^ Inv(i, k).gf128Mul(mtx_ji);
					}
				}
			}
		}

		return Inv;
	}

	inline Matrix<block> gf128Mul(const Matrix<block>& m0, const Matrix<block>& m1)
	{
		assert(m0.cols() == m1.rows());

		Matrix<block> ret(m0.rows(), m1.cols());

		for (u64 i = 0; i < ret.rows(); ++i)
		{
			for (u64 j = 0; j < ret.cols(); ++j)
			{
				auto& v = ret(i, j);
				for (u64 k = 0; k < m0.cols(); ++k)
				{
					v = v ^ m0(i, k).gf128Mul(m1(k, j));
				}
			}
		}
		return ret;
	}


	
	inline void  PaxosParam::init(u64 numItems, u64 weight, u64 ssp, DenseType dt)
	{
		if (weight < 2)
			throw std::runtime_error("weight must be 2 or greater.");

		mWeight = weight;
		mSsp = ssp;
		mDt = dt;

		double logN = std::log2(numItems);

		if (weight == 2)
		{
			double a = 7.529;
			double b = 0.61;
			double c = 2.556;
			double lambdaVsGap = a / (logN - c) + b;

			
			
			

			mG = static_cast<u64>(std::ceil(ssp / lambdaVsGap + 1.9));

			mDenseSize = mG + (dt == DenseType::Binary) * ssp;
			mSparseSize = 2 * numItems;
		}
		else
		{
			double ee = 0;
			if (weight == 3) ee = 1.223;
			if (weight == 4) ee = 1.293;
			if (weight >= 5) ee = 0.1485 * weight + 0.6845;


			double logW = std::log2(weight);
			double logLambdaVsE = 0.555 * logN + 0.093 * std::pow(logW, 3) - 1.01 * std::pow(logW, 2) + 2.925 * logW - 0.133;
			double lambdaVsE = std::pow(2, logLambdaVsE);

			
			

			double b = -9.2 - lambdaVsE * ee;

			
			

			double e = (ssp - b) / lambdaVsE;
			mG = std::floor(ssp / ((weight - 2) * std::log2(e * numItems)));

			mDenseSize = mG + (dt == DenseType::Binary) * ssp;
			mSparseSize = numItems * e;
		}
	}

#ifdef ENABLE_SSE
	using block256 = __m256i;
	inline block256 my_libdivide_u64_do_vec256(const block256& x, const libdivide::libdivide_u64_t* divider)
	{
		return libdivide::libdivide_u64_do_vec256(x, divider);
	}
#else
	using block256 = std::array<block, 2>;

	inline block256 _mm256_loadu_si256(block256* p) { return *p; }

	inline block256 my_libdivide_u64_do_vec256(const block256& x, const libdivide::libdivide_u64_t* divider)
	{
		block256 y;
		auto x64 = (u64*)&x;
		auto y64 = (u64*)&y;
		for (u64 i = 0; i < 4; ++i)
		{
			y64[i] = libdivide::libdivide_u64_do(x64[i], divider);
		}

		return y;
	}
#endif

	inline void doMod32(u64* vals, const libdivide::libdivide_u64_t* divider, const u64& modVal)
	{



		
		
		{
			u64 i = 0;
			block256 row256a = _mm256_loadu_si256((block256*)&vals[i]);
			block256 row256b = _mm256_loadu_si256((block256*)&vals[i + 4]);
			block256 row256c = _mm256_loadu_si256((block256*)&vals[i + 8]);
			block256 row256d = _mm256_loadu_si256((block256*)&vals[i + 12]);
			block256 row256e = _mm256_loadu_si256((block256*)&vals[i + 16]);
			block256 row256f = _mm256_loadu_si256((block256*)&vals[i + 20]);
			block256 row256g = _mm256_loadu_si256((block256*)&vals[i + 24]);
			block256 row256h = _mm256_loadu_si256((block256*)&vals[i + 28]);
			auto tempa = my_libdivide_u64_do_vec256(row256a, divider);
			auto tempb = my_libdivide_u64_do_vec256(row256b, divider);
			auto tempc = my_libdivide_u64_do_vec256(row256c, divider);
			auto tempd = my_libdivide_u64_do_vec256(row256d, divider);
			auto tempe = my_libdivide_u64_do_vec256(row256e, divider);
			auto tempf = my_libdivide_u64_do_vec256(row256f, divider);
			auto tempg = my_libdivide_u64_do_vec256(row256g, divider);
			auto temph = my_libdivide_u64_do_vec256(row256h, divider);
			
			auto temp64a = (u64*)&tempa;
			auto temp64b = (u64*)&tempb;
			auto temp64c = (u64*)&tempc;
			auto temp64d = (u64*)&tempd;
			auto temp64e = (u64*)&tempe;
			auto temp64f = (u64*)&tempf;
			auto temp64g = (u64*)&tempg;
			auto temp64h = (u64*)&temph;
			vals[i + 0] -= temp64a[0] * modVal;
			vals[i + 1] -= temp64a[1] * modVal;
			vals[i + 2] -= temp64a[2] * modVal;
			vals[i + 3] -= temp64a[3] * modVal;
			vals[i + 4] -= temp64b[0] * modVal;
			vals[i + 5] -= temp64b[1] * modVal;
			vals[i + 6] -= temp64b[2] * modVal;
			vals[i + 7] -= temp64b[3] * modVal;
			vals[i + 8] -= temp64c[0] * modVal;
			vals[i + 9] -= temp64c[1] * modVal;
			vals[i + 10] -= temp64c[2] * modVal;
			vals[i + 11] -= temp64c[3] * modVal;
			vals[i + 12] -= temp64d[0] * modVal;
			vals[i + 13] -= temp64d[1] * modVal;
			vals[i + 14] -= temp64d[2] * modVal;
			vals[i + 15] -= temp64d[3] * modVal;
			vals[i + 16] -= temp64e[0] * modVal;
			vals[i + 17] -= temp64e[1] * modVal;
			vals[i + 18] -= temp64e[2] * modVal;
			vals[i + 19] -= temp64e[3] * modVal;
			vals[i + 20] -= temp64f[0] * modVal;
			vals[i + 21] -= temp64f[1] * modVal;
			vals[i + 22] -= temp64f[2] * modVal;
			vals[i + 23] -= temp64f[3] * modVal;
			vals[i + 24] -= temp64g[0] * modVal;
			vals[i + 25] -= temp64g[1] * modVal;
			vals[i + 26] -= temp64g[2] * modVal;
			vals[i + 27] -= temp64g[3] * modVal;
			vals[i + 28] -= temp64h[0] * modVal;
			vals[i + 29] -= temp64h[1] * modVal;
			vals[i + 30] -= temp64h[2] * modVal;
			vals[i + 31] -= temp64h[3] * modVal;
		}
	}

	
	
	
	
	
	
	
	
	
	
	
	
	
	
	

	template<typename IdxType>
	void PaxosHash<IdxType>::mod32(u64* vals, u64 modIdx) const
	{
		auto divider = &mMods[modIdx];
		auto modVal = mModVals[modIdx];
		doMod32(vals, divider, modVal);
	}

#ifndef ENABLE_SSE


	
	inline block _mm_cmpgt_epi64(const block& a, const block& b)
	{
		std::array<u64, 2> ret;
		ret[0] = a.get<u64>()[0] > b.get<u64>()[0] ? -1ull : 0ull;
		ret[1] = a.get<u64>()[1] > b.get<u64>()[1] ? -1ull : 0ull;

		
		
		

		return ret;
	}

	
	inline  block _mm_cmpeq_epi64(const block& a, const block& b)
	{
		std::array<u64, 2> ret;
		ret[0] = a.get<u64>()[0] == b.get<u64>()[0] ? -1ull : 0ull;
		ret[1] = a.get<u64>()[1] == b.get<u64>()[1] ? -1ull : 0ull;

		
		
		

		return ret;
	}

	
	inline block _mm_sub_epi64(const block& a, const block& b)
	{
		std::array<u64, 2> ret;
		ret[0] = a.get<u64>(0) - b.get<u64>(0);
		ret[1] = a.get<u64>(1) - b.get<u64>(1);

		
		
		

		return ret;
	}



#endif

	template<typename IdxType>
	void PaxosHash<IdxType>::buildRow32(const block* hash, IdxType* row) const
	{
		if (mWeight == 3 )
		{
			const auto weight = 3;
			block row128_[3][16];

			for (u64 i = 0; i < weight; ++i)
			{
				auto ll = (u64*)row128_[i];

				for (u64 j = 0; j < 32; ++j)
				{
					memcpy(&ll[j], hash[j].data() + sizeof(u32) * i, sizeof(u64));
				}
				mod32(ll, i);
			}


			for (u64 i = 0; i < 2; ++i)
			{
				std::array<block, 8> mask, max, min;
				

				std::array<block*, 3> row128{
					row128_[0] + i * 8,
					row128_[1] + i * 8,
					row128_[2] + i * 8 };

				
				
				
				
				
				

				
				mask[0] = _mm_cmpgt_epi64(row128[0][0], row128[1][0]);
				mask[1] = _mm_cmpgt_epi64(row128[0][1], row128[1][1]);
				mask[2] = _mm_cmpgt_epi64(row128[0][2], row128[1][2]);
				mask[3] = _mm_cmpgt_epi64(row128[0][3], row128[1][3]);
				mask[4] = _mm_cmpgt_epi64(row128[0][4], row128[1][4]);
				mask[5] = _mm_cmpgt_epi64(row128[0][5], row128[1][5]);
				mask[6] = _mm_cmpgt_epi64(row128[0][6], row128[1][6]);
				mask[7] = _mm_cmpgt_epi64(row128[0][7], row128[1][7]);


				min[0] = row128[0][0] ^ row128[1][0];
				min[1] = row128[0][1] ^ row128[1][1];
				min[2] = row128[0][2] ^ row128[1][2];
				min[3] = row128[0][3] ^ row128[1][3];
				min[4] = row128[0][4] ^ row128[1][4];
				min[5] = row128[0][5] ^ row128[1][5];
				min[6] = row128[0][6] ^ row128[1][6];
				min[7] = row128[0][7] ^ row128[1][7];


				
				max[0] = (min[0]) & mask[0];
				max[1] = (min[1]) & mask[1];
				max[2] = (min[2]) & mask[2];
				max[3] = (min[3]) & mask[3];
				max[4] = (min[4]) & mask[4];
				max[5] = (min[5]) & mask[5];
				max[6] = (min[6]) & mask[6];
				max[7] = (min[7]) & mask[7];
				max[0] = max[0] ^ row128[1][0];
				max[1] = max[1] ^ row128[1][1];
				max[2] = max[2] ^ row128[1][2];
				max[3] = max[3] ^ row128[1][3];
				max[4] = max[4] ^ row128[1][4];
				max[5] = max[5] ^ row128[1][5];
				max[6] = max[6] ^ row128[1][6];
				max[7] = max[7] ^ row128[1][7];

				
				min[0] = min[0] ^ max[0];
				min[1] = min[1] ^ max[1];
				min[2] = min[2] ^ max[2];
				min[3] = min[3] ^ max[3];
				min[4] = min[4] ^ max[4];
				min[5] = min[5] ^ max[5];
				min[6] = min[6] ^ max[6];
				min[7] = min[7] ^ max[7];

				
				
				
				mask[0] = _mm_cmpeq_epi64(max[0], row128[1][0]);
				mask[1] = _mm_cmpeq_epi64(max[1], row128[1][1]);
				mask[2] = _mm_cmpeq_epi64(max[2], row128[1][2]);
				mask[3] = _mm_cmpeq_epi64(max[3], row128[1][3]);
				mask[4] = _mm_cmpeq_epi64(max[4], row128[1][4]);
				mask[5] = _mm_cmpeq_epi64(max[5], row128[1][5]);
				mask[6] = _mm_cmpeq_epi64(max[6], row128[1][6]);
				mask[7] = _mm_cmpeq_epi64(max[7], row128[1][7]);
				row128[1][0] = _mm_sub_epi64(row128[1][0], mask[0]);
				row128[1][1] = _mm_sub_epi64(row128[1][1], mask[1]);
				row128[1][2] = _mm_sub_epi64(row128[1][2], mask[2]);
				row128[1][3] = _mm_sub_epi64(row128[1][3], mask[3]);
				row128[1][4] = _mm_sub_epi64(row128[1][4], mask[4]);
				row128[1][5] = _mm_sub_epi64(row128[1][5], mask[5]);
				row128[1][6] = _mm_sub_epi64(row128[1][6], mask[6]);
				row128[1][7] = _mm_sub_epi64(row128[1][7], mask[7]);
				max[0] = _mm_sub_epi64(max[0], mask[0]);
				max[1] = _mm_sub_epi64(max[1], mask[1]);
				max[2] = _mm_sub_epi64(max[2], mask[2]);
				max[3] = _mm_sub_epi64(max[3], mask[3]);
				max[4] = _mm_sub_epi64(max[4], mask[4]);
				max[5] = _mm_sub_epi64(max[5], mask[5]);
				max[6] = _mm_sub_epi64(max[6], mask[6]);
				max[7] = _mm_sub_epi64(max[7], mask[7]);

				
				
				mask[0] = _mm_cmpgt_epi64(min[0], row128[2][0]);
				mask[1] = _mm_cmpgt_epi64(min[1], row128[2][1]);
				mask[2] = _mm_cmpgt_epi64(min[2], row128[2][2]);
				mask[3] = _mm_cmpgt_epi64(min[3], row128[2][3]);
				mask[4] = _mm_cmpgt_epi64(min[4], row128[2][4]);
				mask[5] = _mm_cmpgt_epi64(min[5], row128[2][5]);
				mask[6] = _mm_cmpgt_epi64(min[6], row128[2][6]);
				mask[7] = _mm_cmpgt_epi64(min[7], row128[2][7]);
				mask[0] = mask[0] ^ oc::AllOneBlock;
				mask[1] = mask[1] ^ oc::AllOneBlock;
				mask[2] = mask[2] ^ oc::AllOneBlock;
				mask[3] = mask[3] ^ oc::AllOneBlock;
				mask[4] = mask[4] ^ oc::AllOneBlock;
				mask[5] = mask[5] ^ oc::AllOneBlock;
				mask[6] = mask[6] ^ oc::AllOneBlock;
				mask[7] = mask[7] ^ oc::AllOneBlock;
				row128[2][0] = _mm_sub_epi64(row128[2][0], mask[0]);
				row128[2][1] = _mm_sub_epi64(row128[2][1], mask[1]);
				row128[2][2] = _mm_sub_epi64(row128[2][2], mask[2]);
				row128[2][3] = _mm_sub_epi64(row128[2][3], mask[3]);
				row128[2][4] = _mm_sub_epi64(row128[2][4], mask[4]);
				row128[2][5] = _mm_sub_epi64(row128[2][5], mask[5]);
				row128[2][6] = _mm_sub_epi64(row128[2][6], mask[6]);
				row128[2][7] = _mm_sub_epi64(row128[2][7], mask[7]);

				
				
				mask[0] = _mm_cmpgt_epi64(max[0], row128[2][0]);
				mask[1] = _mm_cmpgt_epi64(max[1], row128[2][1]);
				mask[2] = _mm_cmpgt_epi64(max[2], row128[2][2]);
				mask[3] = _mm_cmpgt_epi64(max[3], row128[2][3]);
				mask[4] = _mm_cmpgt_epi64(max[4], row128[2][4]);
				mask[5] = _mm_cmpgt_epi64(max[5], row128[2][5]);
				mask[6] = _mm_cmpgt_epi64(max[6], row128[2][6]);
				mask[7] = _mm_cmpgt_epi64(max[7], row128[2][7]);
				mask[0] = mask[0] ^ oc::AllOneBlock;
				mask[1] = mask[1] ^ oc::AllOneBlock;
				mask[2] = mask[2] ^ oc::AllOneBlock;
				mask[3] = mask[3] ^ oc::AllOneBlock;
				mask[4] = mask[4] ^ oc::AllOneBlock;
				mask[5] = mask[5] ^ oc::AllOneBlock;
				mask[6] = mask[6] ^ oc::AllOneBlock;
				mask[7] = mask[7] ^ oc::AllOneBlock;
				row128[2][0] = _mm_sub_epi64(row128[2][0], mask[0]);
				row128[2][1] = _mm_sub_epi64(row128[2][1], mask[1]);
				row128[2][2] = _mm_sub_epi64(row128[2][2], mask[2]);
				row128[2][3] = _mm_sub_epi64(row128[2][3], mask[3]);
				row128[2][4] = _mm_sub_epi64(row128[2][4], mask[4]);
				row128[2][5] = _mm_sub_epi64(row128[2][5], mask[5]);
				row128[2][6] = _mm_sub_epi64(row128[2][6], mask[6]);
				row128[2][7] = _mm_sub_epi64(row128[2][7], mask[7]);

				
				
				
				
				
				
				

				
				
				
				
				
				
				
				{
					for (u64 j = 0; j < mWeight; ++j)
					{
						IdxType* __restrict rowi = row + mWeight * 16 * i;
						u64* __restrict row64 = (u64*)(row128[j]);
						rowi[mWeight * 0 + j] = row64[0];
						rowi[mWeight * 1 + j] = row64[1];
						rowi[mWeight * 2 + j] = row64[2];
						rowi[mWeight * 3 + j] = row64[3];
						rowi[mWeight * 4 + j] = row64[4];
						rowi[mWeight * 5 + j] = row64[5];
						rowi[mWeight * 6 + j] = row64[6];
						rowi[mWeight * 7 + j] = row64[7];

						rowi += 8 * mWeight;
						row64 += 8;

						rowi[mWeight * 0 + j] = row64[0];
						rowi[mWeight * 1 + j] = row64[1];
						rowi[mWeight * 2 + j] = row64[2];
						rowi[mWeight * 3 + j] = row64[3];
						rowi[mWeight * 4 + j] = row64[4];
						rowi[mWeight * 5 + j] = row64[5];
						rowi[mWeight * 6 + j] = row64[6];
						rowi[mWeight * 7 + j] = row64[7];
					}
				}
				
				
				
				
				
				
				
				
				
				
			}
		}
		else
		{
			for (u64 k = 0; k < 32; ++k)
			{
				buildRow(hash[k], row);
				row += mWeight;
			}
		}
	}


	template<typename IdxType>
	void PaxosHash<IdxType>::buildRow(const block& hash, IdxType* row) const
	{

		
		
		
		
		
		
		
		
		
		

		if (mWeight == 3)
		{
			u32* rr = (u32*)&hash;
			auto rr0 = *(u64*)(&rr[0]);
			auto rr1 = *(u64*)(&rr[1]);
			auto rr2 = *(u64*)(&rr[2]);
			row[0] = (IdxType)(rr0 % mSparseSize);
			row[1] = (IdxType)(rr1 % (mSparseSize - 1));
			row[2] = (IdxType)(rr2 % (mSparseSize - 2));

			assert(row[0] < mSparseSize);
			assert(row[1] < mSparseSize);
			assert(row[2] < mSparseSize);

			auto min = std::min<IdxType>(row[0], row[1]);
			auto max = row[0] + row[1] - min;

			if (max == row[1])
			{
				++row[1];
				++max;
			}

			if (row[2] >= min)
				++row[2];

			if (row[2] >= max)
				++row[2];
		}
		else
		{
			auto hh = hash;
			for (u64 j = 0; j < mWeight; ++j)
			{
				auto modulus = (mSparseSize - j);

				hh = hh.gf128Mul(hh);
				
				auto colIdx = hh.get<u64>(0) % modulus;

				auto iter = row;
				auto end = row + j;
				while (iter != end)
				{
					if (*iter <= colIdx)
						++colIdx;
					else
						break;
					++iter;
				}


				while (iter != end)
				{
					end[0] = end[-1];
					--end;
				}

				*iter = static_cast<IdxType>(colIdx);
			}
		}
	}


	template<typename IdxType>
	void PaxosHash<IdxType>::hashBuildRow32(
		const block* inIter,
		IdxType* rows,
		block* hash) const
	{
		mAes.hashBlocks(span<const block>(inIter, 32), span<block>(hash, 32));
		buildRow32(hash, rows);
	}

	template<typename IdxType>
	void PaxosHash<IdxType>::hashBuildRow1(
		const block* inIter,
		IdxType* rows,
		block* hash) const
	{
		*hash = mAes.hashBlock(inIter[0]);
		buildRow(*hash, rows);
	}



	namespace {
		template<typename T>
		span<T> initSpan(u8*& iter, u64 size)
		{
			auto ret = span<T>((T*)iter, size);
			iter += sizeof(T) * size;
			return ret;
		}
		template<typename T>
		MatrixView<T> initMV(u8*& iter, u64 rows, u64 cols)
		{
			auto ret = MatrixView<T>((T*)iter, rows, cols);
			iter += sizeof(T) * rows * cols;
			return ret;
		}
	}


	template<typename IdxType>
	void Paxos<IdxType>::allocate()
	{
		auto size =
			sizeof(IdxType) * (mNumItems * mWeight) +
			sizeof(span<IdxType>) * mSparseSize +
			sizeof(IdxType) * (mNumItems * mWeight) +
			sizeof(block) * mNumItems
			;

		if (mAllocationSize < size)
		{
			mAllocation = {};
			mAllocation.reset(new u8[size]);
		}

		auto iter = mAllocation.get();

		mDense = initSpan<block>(iter, mNumItems);
		mRows = initMV<IdxType>(iter, mNumItems, mWeight);
		mColBacking = initSpan<IdxType>(iter, mNumItems * mWeight);
		mCols = initSpan<span<IdxType>>(iter, mSparseSize);
		assert(iter == mAllocation.get() + size);
	}

	constexpr u8 gPaxosBuildRowSize = 32;

	template<typename IdxType>
	void Paxos<IdxType>::init(u64 numItems, PaxosParam p, block seed)
	{
		if (p.mSparseSize >= u64(std::numeric_limits<IdxType>::max()))
		{
			std::cout << "the size of the paxos is too large for the index type. "
				<< p.mSparseSize << " vs "
				<< u64(std::numeric_limits<IdxType>::max()) << " " << LOCATION << std::endl;
			throw RTE_LOC;
		}

		if (p.mSparseSize + p.mDenseSize < numItems)
			throw RTE_LOC;

		static_cast<PaxosParam&>(*this) = p;
		mNumItems = static_cast<IdxType>(numItems);
		mSeed = seed;
		mHasher.init(mSeed, mWeight, mSparseSize);
	}

	template<typename IdxType>
	void Paxos<IdxType>::setInput(span<const block> inputs)
	{
		setTimePoint("setInput begin");
		if (inputs.size() != mNumItems)
			throw RTE_LOC;

		allocate();

		std::vector<IdxType> colWeights(mSparseSize);

#ifndef NDEBUG
		{
			std::unordered_set<block> inputSet;
			for (auto i : inputs)
			{
				assert(inputSet.insert(i).second);
			}
	}
#endif
		setTimePoint("setInput alloc");


		{
			auto main = inputs.size() / gPaxosBuildRowSize * gPaxosBuildRowSize;
			auto inIter = inputs.data();

			for (u64 i = 0; i < main; i += gPaxosBuildRowSize, inIter += gPaxosBuildRowSize)
			{
				auto rr = mRows[i].data();

				
				
				
				if (gPaxosBuildRowSize == 32)
					mHasher.hashBuildRow32(inIter, rr, &mDense[i]);
				else
					throw RTE_LOC;

				span<IdxType> cols(rr, gPaxosBuildRowSize * mWeight);
				for (auto c : cols)
				{
					++colWeights[c];
				}
			}

			for (u64 i = main; i < mNumItems; ++i, ++inIter)
			{
				mHasher.hashBuildRow1(inIter, mRows[i].data(), &mDense[i]);
				for (auto c : mRows[i])
				{
					++colWeights[c];
				}
			}
		}
		setTimePoint("setInput buildRow");

		rebuildColumns(colWeights, mWeight * mNumItems);
		setTimePoint("setInput rebuildColumns");

		mWeightSets.init(colWeights);

		setTimePoint("setInput end");

}


	template<typename IdxType>
	void Paxos<IdxType>::setInput(MatrixView<IdxType> rows, span<block> dense)
	{
		if (rows.rows() != mNumItems || dense.size() != mNumItems)
			throw RTE_LOC;
		if (rows.cols() != mWeight)
			throw RTE_LOC;

		allocate();

		std::vector<IdxType> colWeights(mSparseSize);

		std::memcpy(mDense.data(), dense.data(), dense.size_bytes());
		for (u64 i = 0; i < mNumItems; ++i)
		{
			for (u64 j = 0; j < mWeight; ++j)
			{
				auto v = rows(i, j);
				assert(v < mSparseSize);
				mRows(i, j) = v;
				++colWeights[v];
			}
		}

		rebuildColumns(colWeights, mWeight * mNumItems);
		mWeightSets.init(colWeights);
	}


	template<typename IdxType>
	template<typename ValueType>
	void Paxos<IdxType>::decode(span<const block> inputs, span<ValueType> values, span<const ValueType> p)
	{
		PxVector<ValueType> VV(values);
		PxVector<const ValueType> PP(p);
		auto h = PP.defaultHelper();
		decode(inputs, VV, PP, h);
	}


	template<typename IdxType>
	template<typename ValueType>
	void Paxos<IdxType>::decode(span<const block> inputs, MatrixView<ValueType> values, MatrixView<const ValueType> p)
	{
		if (values.cols() != p.cols())
			throw RTE_LOC;

		if (values.cols() == 1)
		{
			decode(inputs, span<ValueType>(values), span<const ValueType>(p));
		}
		else if (
			values.cols() * sizeof(ValueType) % sizeof(block) == 0 &&
			std::is_same<ValueType, block>::value == false)
		{
			

			auto n = values.rows();
			auto m = values.cols() * sizeof(ValueType) / sizeof(block);

			decode<block>(
				inputs,
				MatrixView<block>((block*)values.data(), n, m),
				MatrixView<const block>((block*)p.data(), p.rows(), m));
		}
		else
		{
			PxMatrix<ValueType> VV(values);
			PxMatrix<const ValueType> PP(p);
			auto h = PP.defaultHelper();
			decode(inputs, VV, PP, h);
		}
	}

	template<typename IdxType>
	template<typename Helper, typename Vec, typename ConstVec>
	void Paxos<IdxType>::decode(span<const block> inputs, Vec& values, ConstVec& PP, Helper& h)
	{
		setTimePoint("decode begin");

		if (PP.size() != size())
			throw RTE_LOC;

		auto main = inputs.size() / gPaxosBuildRowSize * gPaxosBuildRowSize;

		auto inIter = inputs.data();

		Matrix<IdxType> rows(gPaxosBuildRowSize, mWeight);
		std::vector<block> dense(gPaxosBuildRowSize);
		if (mAddToDecode)
		{
			auto v = h.newVec(gPaxosBuildRowSize);
			for (u64 i = 0; i < main; i += gPaxosBuildRowSize, inIter += gPaxosBuildRowSize)
			{
				assert(gPaxosBuildRowSize == 32);
				mHasher.hashBuildRow32(inIter, rows.data(), dense.data());
				decode32(rows.data(), dense.data(), v[0], PP, h);
				for (u64 j = 0; j < 32; j += 8)
				{
					h.add(values[i + j + 0], v[j + 0]);
					h.add(values[i + j + 1], v[j + 1]);
					h.add(values[i + j + 2], v[j + 2]);
					h.add(values[i + j + 3], v[j + 3]);
					h.add(values[i + j + 4], v[j + 4]);
					h.add(values[i + j + 5], v[j + 5]);
					h.add(values[i + j + 6], v[j + 6]);
					h.add(values[i + j + 7], v[j + 7]);
				}
			}

			for (u64 i = main; i < inputs.size(); ++i, ++inIter)
			{
				mHasher.hashBuildRow1(inIter, rows.data(), dense.data());
				decode1(rows.data(), dense.data(), v[0], PP, h);
				h.add(values[i], v[0]);
			}
		}
		else
		{

			for (u64 i = 0; i < main; i += gPaxosBuildRowSize, inIter += gPaxosBuildRowSize)
			{
				assert(gPaxosBuildRowSize == 32);
				mHasher.hashBuildRow32(inIter, rows.data(), dense.data());
				decode32(rows.data(), dense.data(), values[i], PP, h);
			}

			for (u64 i = main; i < inputs.size(); ++i, ++inIter)
			{
				mHasher.hashBuildRow1(inIter, rows.data(), dense.data());
				decode1(rows.data(), dense.data(), values[i], PP, h);
			}
		}

		setTimePoint("decode done");
	}



	template<typename IdxType>
	void Paxos<IdxType>::setInput(
		MatrixView<IdxType> rows,
		span<block> dense,
		span<span<IdxType>> cols,
		span<IdxType> colBacking,
		span<IdxType> colWeights)
	{
		if (rows.rows() != mNumItems || dense.size() != mNumItems)
			throw RTE_LOC;
		if (rows.cols() != mWeight)
			throw RTE_LOC;
		if (cols.size() != mSparseSize)
			throw RTE_LOC;
		if (colBacking.size() != mNumItems * mWeight)
			throw RTE_LOC;
		if (colWeights.size() != mSparseSize)
			throw RTE_LOC;

		mRows = (rows);
		mDense = (dense);
		mCols = cols;
		mColBacking = colBacking;

		rebuildColumns(colWeights, mWeight * mNumItems);
		mWeightSets.init(colWeights);
	}



	template<typename IdxType>
	std::pair<PaxosPermutation<IdxType>, u64> Paxos<IdxType>::computePermutation(
		span<IdxType> mainRows,
		span<IdxType> mainCols,
		span<std::array<IdxType, 2>> gapRows,
		bool withDense)
	{
		auto cols = mSparseSize + mDenseSize * withDense;

		std::unordered_set<IdxType> cColSet, gapColSet;
		cColSet.insert(mainCols.begin(), mainCols.end());
		auto fcinv = getFCInv(mainRows, mainCols, gapRows);
		auto gapCols = getGapCols(fcinv, gapRows);

		if (withDense)
			for (auto cc : gapCols)
				gapColSet.insert(cc + mSparseSize);


		std::vector<IdxType> colPerm;

		
		for (u64 i = 0; i < cols; ++i)
		{
			if (cColSet.find(i) == cColSet.end() &&
				gapColSet.find(i) == gapColSet.end())
			{
				colPerm.push_back(i);
			}
		}

		if (withDense)
		{
			for (auto cc : gapCols)
				colPerm.push_back(cc + mSparseSize);
		}

		for (u64 i = mainCols.size() - 1; i != u64(-1); --i)
			colPerm.push_back(mainCols[i]);

		std::vector<IdxType> rowPerm(mainRows.size());
		std::copy(mainRows.rbegin(), mainRows.rend(), rowPerm.begin());

		for (u64 i = 0; i < gapRows.size(); ++i)
			rowPerm.push_back(gapRows[i][0]);

		PaxosPermutation<IdxType> perm;
		perm.mRowPerm.initDst2Src(static_cast<IdxType>(rowPerm.size()), rowPerm);
		perm.mColPerm.initDst2Src(static_cast<IdxType>(colPerm.size()), colPerm);

		return { perm, gapRows.size() };
	}

	template<typename IdxType>
	typename Paxos<IdxType>::Triangulization Paxos<IdxType>::getTriangulization()
	{

		std::vector<IdxType> mainRows;
		std::vector<IdxType> mainCols;
		std::vector<std::array<IdxType, 2>> gapRows;
		triangulate(mainRows, mainCols, gapRows);
		auto permGap = computePermutation(mainRows, mainCols, gapRows, true);

		Triangulization ret;
		ret.mPerm = std::move(permGap.first);
		ret.mGap = std::move(permGap.second);
		ret.mH = getH(ret.mPerm);

		return ret;
	}


	template<typename IdxType>
	void Paxos<IdxType>::triangulate(
		std::vector<IdxType>& mainRows,
		std::vector<IdxType>& mainCols,
		std::vector<std::array<IdxType, 2>>& gapRows)
	{
		setTimePoint("triangulate begin");


		if (mWeightSets.mWeightSets.size() <= 1)
		{
			std::vector<IdxType> colWeights(mSparseSize);
			for (u64 i = 0; i < mCols.size(); ++i)
			{
				colWeights[i] = static_cast<IdxType>(mCols[i].size());
			}
			mWeightSets.init(colWeights);
		}

		std::vector<u8> rowSet(mNumItems);
		while (mWeightSets.mWeightSets.size() > 1)
		{
			auto& col = mWeightSets.getMinWeightNode();

			mWeightSets.popNode(col);
			col.mWeight = 0;
			auto colIdx = mWeightSets.idxOf(col);

			bool first = true;

			
			for (auto rowIdx : mCols[colIdx])
			{
				
				if (rowSet[rowIdx] == 0)
				{
					rowSet[rowIdx] = 1;

					
					for (auto colIdx2 : mRows[rowIdx])
					{
						auto& node = mWeightSets.mNodes[colIdx2];

						
						
						if (node.mWeight)
						{
							assert(node.mWeight);

							
							mWeightSets.popNode(node);
							--node.mWeight;
							mWeightSets.pushNode(node);

							
							
							if (node.mWeight == 1)
							{
								_mm_prefetch((const char*)&mCols[colIdx2], _MM_HINT_T0);
							}
						}
					}

					
					
					
					if (!!(first))
					{
						mainCols.push_back(colIdx);
						mainRows.push_back(rowIdx);
						first = false;
					}
					else
					{
						
						if (mDense[mainRows.back()] == mDense[rowIdx])
						{
							std::cout <<
								"Paxos error, Duplicate keys were detected at idx " << mainRows.back() << " " << rowIdx << ", key="
								<< mDense[mainRows.back()] << std::endl;
							throw RTE_LOC;
						}
						gapRows.emplace_back(
							std::array<IdxType, 2>{ rowIdx, mainRows.back() });
					}
				}
			}

			if (first)
				throw RTE_LOC;
		}

		setTimePoint("triangulate end");

	}

	template<typename IdxType>
	template<typename Vec, typename ConstVec, typename Helper>
	void Paxos<IdxType>::encode(ConstVec& values, Vec& output, Helper& h, PRNG* prng)
	{
		if (static_cast<u64>(output.size()) != size())
			throw RTE_LOC;

		std::vector<IdxType> mainRows, mainCols;
		mainRows.reserve(mNumItems); mainCols.reserve(mNumItems);
		std::vector<std::array<IdxType, 2>> gapRows;

		triangulate(mainRows, mainCols, gapRows);

		output.zerofill();

		if (prng)
		{
			typename WeightData<IdxType>::WeightNode* node = mWeightSets.mWeightSets[0];
			while (node != nullptr)
			{
				auto colIdx = mWeightSets.idxOf(*node);
				
				h.randomize(output[colIdx], *prng);

				if (node->mNextWeightNode == mWeightSets.NullNode)
					node = nullptr;
				else
					node = mWeightSets.mNodes.data() + node->mNextWeightNode;
			}
		}

		backfill(mainRows, mainCols, gapRows, values, output, h, prng);
	}

	template<typename IdxType>
	template<typename Vec, typename ConstVec, typename Helper>
	Vec Paxos<IdxType>::getX2Prime(
		FCInv& fcinv,
		span<std::array<IdxType, 2>> gapRows,
		span<u64> gapCols,
		const ConstVec& X,
		const Vec& P,
		Helper& helper)
	{
		assert(X.size() == mNumItems);
		bool randomized = P.size() != 0;


		auto g = gapRows.size();
		Vec xx2 = helper.newVec(g);

		for (u64 i = 0; i < g; ++i)
		{
			
			helper.assign(xx2[i], X[gapRows[i][0]]);
			for (auto j : fcinv.mMtx[i])
				helper.add(xx2[i], X[j]);
		}

		
		if (randomized)
		{
			assert(P.size() == mDenseSize + mSparseSize);
			auto p2 = P.subspan(mSparseSize);

			
			
			
			for (u64 i = 0; i < mDenseSize; ++i)
			{
				if (std::find(gapCols.begin(), gapCols.end(), i) == gapCols.end())
				{
					for (u64 j = 0; j < g; ++j)
					{
						auto dense = mDense[gapRows[j][0]];
						for (auto k : fcinv.mMtx[j])
							dense = dense ^ mDense[k];

						if (*oc::BitIterator((u8*)&dense, i))
						{
							helper.add(xx2[j], p2[i]);
						}
					}
				}
			}
		}

		return xx2;
	}

	template<typename IdxType>
	oc::DenseMtx Paxos<IdxType>::getEPrime(
		FCInv& fcinv,
		span<std::array<IdxType, 2>> gapRows,
		span<u64> gapCols)
	{
		auto g = gapRows.size();

		
		DenseMtx EE(g, g);

		for (u64 i = 0; i < g; ++i)
		{
			
			block EERow = mDense[gapRows[i][0]];
			for (auto j : fcinv.mMtx[i])
				EERow = EERow ^ mDense[j];

			
			for (u64 j = 0; j < g; ++j)
			{
				EE(i, j) =
					*BitIterator((u8*)&EERow, gapCols[j]);
			}
		}

		return EE;
	}

	template<typename IdxType>
	template<typename Vec, typename Helper>
	void Paxos<IdxType>::randomizeDenseCols(Vec& p2, Helper& h, span<u64> gapCols, PRNG* prng)
	{
		assert(prng);

		
		for (u64 i = 0; i < mDenseSize; ++i)
		{
			if (std::find(gapCols.begin(), gapCols.end(), i) == gapCols.end())
			{
				h.randomize(p2[i], *prng);
				
			}
		}

	}



	template<typename IdxType>
	template<typename Vec, typename ConstVec, typename Helper>
	void Paxos<IdxType>::backfill(
		span<IdxType> mainRows,
		span<IdxType> mainCols,
		span<std::array<IdxType, 2>> gapRows,
		ConstVec& X,
		Vec& P,
		Helper& h,
		PRNG* prng)
	{
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		
		

		setTimePoint("backFill begin");

		
		
		if (mDt == DenseType::GF128)
		{
			backfillGf128(mainRows, mainCols, gapRows, X, P, h, prng);
		}
		else
		{
			backfillBinary(mainRows, mainCols, gapRows, X, P, h, prng);
		}
	}

	template<typename IdxType>
	template<typename Vec, typename ConstVec, typename Helper>
	void Paxos<IdxType>::backfillBinary(
		span<IdxType> mainRows,
		span<IdxType> mainCols,
		span<std::array<IdxType, 2>> gapRows,
		ConstVec& X,
		Vec& P,
		Helper& h,
		oc::PRNG* prng)
	{
		auto g = gapRows.size();

		
		std::vector<u64> gapCols;

		
		
		std::vector<u64> denseMasks(g);

		
		auto p2 = P.subspan(mSparseSize);

		if (g > mG)
			throw RTE_LOC;

		if (g)
		{

			auto fcinv = getFCInv(mainRows, mainCols, gapRows);

			
			
			gapCols = getGapCols(fcinv, gapRows);

			if (prng)
				randomizeDenseCols(p2, h, gapCols, prng);

			
			
			auto xx2 = getX2Prime(fcinv, gapRows, gapCols, X, prng ? P : Vec{}, h);

			
			DenseMtx EE = getEPrime(fcinv, gapRows, gapCols);
			auto EEInv = EE.invert();

			
			
			
			for (u64 i = 0; i < g; ++i)
			{
				auto pp = p2[gapCols[i]];
				
				

				for (u64 j = 0; j < g; ++j)
				{
					if (EEInv(i, j))
					{
						
						h.add(pp, xx2[j]);
					}
				}
			}

			for (u64 i = 0; i < g; ++i)
			{
				denseMasks[i] = 1ull << gapCols[i];
			}

		}
		else if (prng)
		{
			for (u64 i = 0; i < static_cast<u64>(p2.size()); ++i)
				h.randomize(p2[i], *prng);
			
		}

		auto outColIter = mainCols.rbegin();
		auto rowIter = mainRows.rbegin();

		
		auto yy = h.newElement();

		
		auto y = h.asPtr(yy);

		for (u64 k = 0; k < mainRows.size(); ++k)
		{
			auto i = *rowIter;
			auto c = *outColIter;
			++outColIter;
			++rowIter;

			
			h.assign(y, X[i]);

			auto row = &mRows(i, 0);
			for (u64 j = 0; j < mWeight; ++j)
			{
				auto cc = row[j];

				
				h.add(y, P[cc]);
			}

			assert(mDenseSize <= 64);
			
			if (prng)
			{
				auto d = mDense[i].template get<u64>(0);
				for (u64 j = 0; j < mDenseSize; ++j)
				{
					if (d & 1) {
						
						h.add(y, p2[j]);
					}
					d >>= 1;
				}
			}
			else
			{
				for (u64 j = 0; j < g; ++j) {
					assert(mDenseSize <= 64);
					if (mDense[i].template get<u64>(0) & denseMasks[j])
					{
						h.add(y, p2[gapCols[j]]);
					}
				}
			}

			h.assign(P[c], y);
		}
	}


	template<typename IdxType>
	template<typename Vec, typename ConstVec, typename Helper>
	void Paxos<IdxType>::backfillGf128(
		span<IdxType> mainRows,
		span<IdxType> mainCols,
		span<std::array<IdxType, 2>> gapRows,
		ConstVec& X,
		Vec& P,
		Helper& helper,
		PRNG* prng)
	{
		assert(mDt == DenseType::GF128);
		auto g = gapRows.size();
		auto p2 = P.subspan(mSparseSize);

		if (g > mDenseSize)
			throw RTE_LOC;

		if (g)
		{
			auto fcinv = getFCInv(mainRows, mainCols, gapRows);
			auto size = prng ? mDenseSize : g;

			
			
			
			
			
			Matrix<block> EE(size, size);

			
			Vec xx = helper.newVec(size);
			
			std::vector<block> fcb(size);

			for (u64 i = 0; i < g; ++i)
			{
				block e = mDense[gapRows[i][0]];
				block ej = e;
				EE(i, 0) = e;
				for (u64 j = 1; j < size; ++j)
				{
					ej = ej.gf128Mul(e);
					EE(i, j) = ej;
				}


				helper.assign(xx[i], X[gapRows[i][0]]);
				for (auto j : fcinv.mMtx[i])
				{
					helper.add(xx[i], X[j]);
					auto fcb = mDense[j];
					auto fcbk = fcb;
					EE(i, 0) = EE(i, 0) ^ fcbk;
					for (u64 k = 1; k < size; ++k)
					{
						fcbk = fcbk.gf128Mul(fcb);
						EE(i, k) = EE(i, k) ^ fcbk;
					}
				}
			}

			if (prng)
			{
				for (u64 i = g; i < mDenseSize; ++i)
				{
					prng->get<block>(EE[i]);
					helper.randomize(xx[i], *prng);
				}
			}

			EE = gf128Inv(EE);
			if (EE.size() == 0)
				throw std::runtime_error("E' not invertable. " LOCATION);

			
			
			
			for (u64 i = 0; i < size; ++i)
			{
				auto pp = p2[i];
				for (u64 j = 0; j < size; ++j)
				{
					
					helper.multAdd(pp, xx[j], EE(i, j));
				}
			}
		}
		else if (prng)
		{
			for (u64 i = 0; i < static_cast<u64>(p2.size()); ++i)
				helper.randomize(p2[i], *prng);
		}

		auto outColIter = mainCols.rbegin();
		auto rowIter = mainRows.rbegin();
		bool doDense = g || prng;

#define GF128_DENSE_BACKFILL										\
        if(doDense){														\
            block d = mDense[i];								\
            block x = d;										\
            helper.multAdd(y, p2[0], x);						\
                                                                \
            for (u64 i = 1; i < mDenseSize; ++i)				\
            {													\
                x = x.gf128Mul(d);								\
                helper.multAdd(y, p2[i], x);					\
            }													\
        }

		auto yy = helper.newElement();
		auto y = helper.asPtr(yy);

		if (mWeight == 3)
		{
			for (u64 k = 0; k < mainRows.size(); ++k)
			{
				auto i = *rowIter;
				auto c = *outColIter;
				++outColIter;
				++rowIter;

				
				helper.assign(y, X[i]);

				auto row = mRows.data() + i * mWeight;
				auto cc0 = row[0];
				auto cc1 = row[1];
				auto cc2 = row[2];
				
				helper.add(y, P[cc0]);
				helper.add(y, P[cc1]);
				helper.add(y, P[cc2]);

				
				if (doDense) {

					block d = mDense[i];
					block x = d;
					helper.multAdd(y, p2[0], x);

					for (u64 i = 1; i < mDenseSize; ++i)
					{
						x = x.gf128Mul(d);
						helper.multAdd(y, p2[i], x);
					}
				}

				
				helper.assign(P[c], y);
			}
		}
		else
		{
			for (u64 k = 0; k < mainRows.size(); ++k)
			{
				auto i = *rowIter;
				auto c = *outColIter;
				++outColIter;
				++rowIter;

				
				helper.assign(y, X[i]);
				

				auto row = &mRows(i, 0);
				for (u64 j = 0; j < mWeight; ++j)
				{
					auto cc = row[j];
					helper.add(y, P[cc]);
					
				}

				GF128_DENSE_BACKFILL;

				
				helper.assign(P[c], y);
			}
		}

	}


	template<typename IdxType>
	template<typename ValueType, typename Helper, typename Vec>
	void Paxos<IdxType>::decode32(
		const IdxType* rows_,
		const block* dense_,
		ValueType* values_,
		Vec& p_,
		Helper& h)
	{
		
		
		
		
		

		
		
		
		
		
		
		
		
		

		const ValueType* __restrict p = p_[0];

		for (u64 j = 0; j < 4; ++j)
		{
			const IdxType* __restrict rows = rows_ + j * 8 * mWeight;
			ValueType* __restrict values = h.iterPlus(values_, j * 8);


			auto c00 = rows[mWeight * 0 + 0];
			auto c01 = rows[mWeight * 1 + 0];
			auto c02 = rows[mWeight * 2 + 0];
			auto c03 = rows[mWeight * 3 + 0];
			auto c04 = rows[mWeight * 4 + 0];
			auto c05 = rows[mWeight * 5 + 0];
			auto c06 = rows[mWeight * 6 + 0];
			auto c07 = rows[mWeight * 7 + 0];
			
			
			
			
			
			
			
			

			auto v00 = h.iterPlus(values, 0);
			auto v01 = h.iterPlus(values, 1);
			auto v02 = h.iterPlus(values, 2);
			auto v03 = h.iterPlus(values, 3);
			auto v04 = h.iterPlus(values, 4);
			auto v05 = h.iterPlus(values, 5);
			auto v06 = h.iterPlus(values, 6);
			auto v07 = h.iterPlus(values, 7);
			
			
			
			
			
			
			
			

			auto p00 = h.iterPlus(p, c00);
			auto p01 = h.iterPlus(p, c01);
			auto p02 = h.iterPlus(p, c02);
			auto p03 = h.iterPlus(p, c03);
			auto p04 = h.iterPlus(p, c04);
			auto p05 = h.iterPlus(p, c05);
			auto p06 = h.iterPlus(p, c06);
			auto p07 = h.iterPlus(p, c07);
			
			
			
			
			
			
			
			

			h.assign(v00, p00);
			h.assign(v01, p01);
			h.assign(v02, p02);
			h.assign(v03, p03);
			h.assign(v04, p04);
			h.assign(v05, p05);
			h.assign(v06, p06);
			h.assign(v07, p07);
			
			
			
			
			
			
			
			
		}

		for (u64 j = 1; j < mWeight; ++j)
		{

			for (u64 k = 0; k < 4; ++k)
			{
				const IdxType* __restrict rows = rows_ + k * 8 * mWeight;
				ValueType* __restrict values = h.iterPlus(values_, k * 8);

				auto c0 = rows[mWeight * 0 + j];
				auto c1 = rows[mWeight * 1 + j];
				auto c2 = rows[mWeight * 2 + j];
				auto c3 = rows[mWeight * 3 + j];
				auto c4 = rows[mWeight * 4 + j];
				auto c5 = rows[mWeight * 5 + j];
				auto c6 = rows[mWeight * 6 + j];
				auto c7 = rows[mWeight * 7 + j];

				auto v0 = h.iterPlus(values, 0);
				auto v1 = h.iterPlus(values, 1);
				auto v2 = h.iterPlus(values, 2);
				auto v3 = h.iterPlus(values, 3);
				auto v4 = h.iterPlus(values, 4);
				auto v5 = h.iterPlus(values, 5);
				auto v6 = h.iterPlus(values, 6);
				auto v7 = h.iterPlus(values, 7);

				auto p0 = h.iterPlus(p, c0);
				auto p1 = h.iterPlus(p, c1);
				auto p2 = h.iterPlus(p, c2);
				auto p3 = h.iterPlus(p, c3);
				auto p4 = h.iterPlus(p, c4);
				auto p5 = h.iterPlus(p, c5);
				auto p6 = h.iterPlus(p, c6);
				auto p7 = h.iterPlus(p, c7);

				h.add(v0, p0);
				h.add(v1, p1);
				h.add(v2, p2);
				h.add(v3, p3);
				h.add(v4, p4);
				h.add(v5, p5);
				h.add(v6, p6);
				h.add(v7, p7);

				
				
				
				
				
				
				
				
			}
		}


		if (mDt == DenseType::GF128)
		{
			const ValueType* __restrict p2 = h.iterPlus(p, mSparseSize);

			std::array<block, 32> xx;
			memcpy(xx.data(), dense_, sizeof(block) * 32);


			for (u64 k = 0; k < 4; ++k)
			{
				ValueType* __restrict values = h.iterPlus(values_, k * 8);
				auto x = xx.data() + k * 8;

				h.multAdd(h.iterPlus(values, 0), p2, x[0]);
				h.multAdd(h.iterPlus(values, 1), p2, x[1]);
				h.multAdd(h.iterPlus(values, 2), p2, x[2]);
				h.multAdd(h.iterPlus(values, 3), p2, x[3]);
				h.multAdd(h.iterPlus(values, 4), p2, x[4]);
				h.multAdd(h.iterPlus(values, 5), p2, x[5]);
				h.multAdd(h.iterPlus(values, 6), p2, x[6]);
				h.multAdd(h.iterPlus(values, 7), p2, x[7]);
			}

			for (u64 i = 1; i < mDenseSize; ++i)
			{
				p2 = h.iterPlus(p2, 1);

				for (u64 k = 0; k < 4; ++k)
				{
					auto x = xx.data() + k * 8;
					auto dense = dense_ + k * 8;
					ValueType* __restrict values = h.iterPlus(values_, k * 8);

					x[0] = x[0].gf128Mul(dense[0]);
					x[1] = x[1].gf128Mul(dense[1]);
					x[2] = x[2].gf128Mul(dense[2]);
					x[3] = x[3].gf128Mul(dense[3]);
					x[4] = x[4].gf128Mul(dense[4]);
					x[5] = x[5].gf128Mul(dense[5]);
					x[6] = x[6].gf128Mul(dense[6]);
					x[7] = x[7].gf128Mul(dense[7]);


					h.multAdd(h.iterPlus(values, 0), p2, x[0]);
					h.multAdd(h.iterPlus(values, 1), p2, x[1]);
					h.multAdd(h.iterPlus(values, 2), p2, x[2]);
					h.multAdd(h.iterPlus(values, 3), p2, x[3]);
					h.multAdd(h.iterPlus(values, 4), p2, x[4]);
					h.multAdd(h.iterPlus(values, 5), p2, x[5]);
					h.multAdd(h.iterPlus(values, 6), p2, x[6]);
					h.multAdd(h.iterPlus(values, 7), p2, x[7]);
				}
			}
		}
		else
		{

			std::array<u64, 8> d2;
			std::array<u8, 8> b;

			for (u64 k = 0; k < 4; ++k)
			{
				auto values = h.iterPlus(values_, k * 8);
				auto dense = dense_ + k * 8;
				
				
				
				
				

				assert(mDenseSize <= 64);
				for (u64 i = 0; i < 8; ++i)
					d2[i] = dense[i].get<u64>(0);
				
				for (u64 i = 0; i < mDenseSize; ++i)
				{
					b[0] = d2[0] & 1;
					b[1] = d2[1] & 1;
					b[2] = d2[2] & 1;
					b[3] = d2[3] & 1;
					b[4] = d2[4] & 1;
					b[5] = d2[5] & 1;
					b[6] = d2[6] & 1;
					b[7] = d2[7] & 1;

					d2[0] = d2[0] >> 1;
					d2[1] = d2[1] >> 1;
					d2[2] = d2[2] >> 1;
					d2[3] = d2[3] >> 1;
					d2[4] = d2[4] >> 1;
					d2[5] = d2[5] >> 1;
					d2[6] = d2[6] >> 1;
					d2[7] = d2[7] >> 1;

					
					
					
					
					
					
					
					

					
					
					
					
					
					
					
					
					
					auto p2 = h.iterPlus(p, mSparseSize + i);

					h.multAdd(h.iterPlus(values, 0), p2, b[0]);
					h.multAdd(h.iterPlus(values, 1), p2, b[1]);
					h.multAdd(h.iterPlus(values, 2), p2, b[2]);
					h.multAdd(h.iterPlus(values, 3), p2, b[3]);
					h.multAdd(h.iterPlus(values, 4), p2, b[4]);
					h.multAdd(h.iterPlus(values, 5), p2, b[5]);
					h.multAdd(h.iterPlus(values, 6), p2, b[6]);
					h.multAdd(h.iterPlus(values, 7), p2, b[7]);
				}
			}
		}

	}

	template<typename IdxType>
	template<typename ValueType, typename Helper, typename Vec>
	void Paxos<IdxType>::decode8(
		const IdxType* rows_,
		const block* dense_,
		ValueType* values_,
		Vec& p_,
		Helper& h)
	{
		
		const IdxType* __restrict rows = rows_;
		const block* __restrict dense = dense_;
		ValueType* __restrict values = values_;
		const ValueType* __restrict p = p_[0];


		auto c0 = rows[mWeight * 0 + 0];
		auto c1 = rows[mWeight * 1 + 0];
		auto c2 = rows[mWeight * 2 + 0];
		auto c3 = rows[mWeight * 3 + 0];
		auto c4 = rows[mWeight * 4 + 0];
		auto c5 = rows[mWeight * 5 + 0];
		auto c6 = rows[mWeight * 6 + 0];
		auto c7 = rows[mWeight * 7 + 0];

		h.assign(h.iterPlus(values, 0), h.iterPlus(p, c0));
		h.assign(h.iterPlus(values, 1), h.iterPlus(p, c1));
		h.assign(h.iterPlus(values, 2), h.iterPlus(p, c2));
		h.assign(h.iterPlus(values, 3), h.iterPlus(p, c3));
		h.assign(h.iterPlus(values, 4), h.iterPlus(p, c4));
		h.assign(h.iterPlus(values, 5), h.iterPlus(p, c5));
		h.assign(h.iterPlus(values, 6), h.iterPlus(p, c6));
		h.assign(h.iterPlus(values, 7), h.iterPlus(p, c7));

		for (u64 j = 1; j < mWeight; ++j)
		{
			c0 = rows[mWeight * 0 + j];
			c1 = rows[mWeight * 1 + j];
			c2 = rows[mWeight * 2 + j];
			c3 = rows[mWeight * 3 + j];
			c4 = rows[mWeight * 4 + j];
			c5 = rows[mWeight * 5 + j];
			c6 = rows[mWeight * 6 + j];
			c7 = rows[mWeight * 7 + j];

			h.add(h.iterPlus(values, 0), h.iterPlus(p, c0));
			h.add(h.iterPlus(values, 1), h.iterPlus(p, c1));
			h.add(h.iterPlus(values, 2), h.iterPlus(p, c2));
			h.add(h.iterPlus(values, 3), h.iterPlus(p, c3));
			h.add(h.iterPlus(values, 4), h.iterPlus(p, c4));
			h.add(h.iterPlus(values, 5), h.iterPlus(p, c5));
			h.add(h.iterPlus(values, 6), h.iterPlus(p, c6));
			h.add(h.iterPlus(values, 7), h.iterPlus(p, c7));
		}


		if (mDt == DenseType::GF128)
		{
			const ValueType* __restrict p2 = h.iterPlus(p, mSparseSize);

			std::array<block, 8> x;
			memcpy(x.data(), dense, sizeof(block) * 8);
			h.multAdd(h.iterPlus(values, 0), p2, x[0]);
			h.multAdd(h.iterPlus(values, 1), p2, x[1]);
			h.multAdd(h.iterPlus(values, 2), p2, x[2]);
			h.multAdd(h.iterPlus(values, 3), p2, x[3]);
			h.multAdd(h.iterPlus(values, 4), p2, x[4]);
			h.multAdd(h.iterPlus(values, 5), p2, x[5]);
			h.multAdd(h.iterPlus(values, 6), p2, x[6]);
			h.multAdd(h.iterPlus(values, 7), p2, x[7]);

			for (u64 i = 1; i < mDenseSize; ++i)
			{
				p2 = h.iterPlus(p2, 1);

				x[0] = x[0].gf128Mul(dense[0]);
				x[1] = x[1].gf128Mul(dense[1]);
				x[2] = x[2].gf128Mul(dense[2]);
				x[3] = x[3].gf128Mul(dense[3]);
				x[4] = x[4].gf128Mul(dense[4]);
				x[5] = x[5].gf128Mul(dense[5]);
				x[6] = x[6].gf128Mul(dense[6]);
				x[7] = x[7].gf128Mul(dense[7]);

				h.multAdd(h.iterPlus(values, 0), p2, x[0]);
				h.multAdd(h.iterPlus(values, 1), p2, x[1]);
				h.multAdd(h.iterPlus(values, 2), p2, x[2]);
				h.multAdd(h.iterPlus(values, 3), p2, x[3]);
				h.multAdd(h.iterPlus(values, 4), p2, x[4]);
				h.multAdd(h.iterPlus(values, 5), p2, x[5]);
				h.multAdd(h.iterPlus(values, 6), p2, x[6]);
				h.multAdd(h.iterPlus(values, 7), p2, x[7]);
			}
		}
		else
		{

			std::array<u64, 8> d2;
			std::array<u8, 8> b;
			
			
			
			
			

			assert(mDenseSize <= 64);
			for (u64 i = 0; i < 8; ++i)
				d2[i] = dense[i].get<u64>(0);
			
			for (u64 i = 0; i < mDenseSize; ++i)
			{
				b[0] = d2[0] & 1;
				b[1] = d2[1] & 1;
				b[2] = d2[2] & 1;
				b[3] = d2[3] & 1;
				b[4] = d2[4] & 1;
				b[5] = d2[5] & 1;
				b[6] = d2[6] & 1;
				b[7] = d2[7] & 1;

				d2[0] = d2[0] >> 1;
				d2[1] = d2[1] >> 1;
				d2[2] = d2[2] >> 1;
				d2[3] = d2[3] >> 1;
				d2[4] = d2[4] >> 1;
				d2[5] = d2[5] >> 1;
				d2[6] = d2[6] >> 1;
				d2[7] = d2[7] >> 1;

				
				
				
				
				
				
				
				

				
				
				
				
				
				
				
				
				
				auto p2 = h.iterPlus(p, mSparseSize + i);

				h.multAdd(h.iterPlus(values, 0), p2, b[0]);
				h.multAdd(h.iterPlus(values, 1), p2, b[1]);
				h.multAdd(h.iterPlus(values, 2), p2, b[2]);
				h.multAdd(h.iterPlus(values, 3), p2, b[3]);
				h.multAdd(h.iterPlus(values, 4), p2, b[4]);
				h.multAdd(h.iterPlus(values, 5), p2, b[5]);
				h.multAdd(h.iterPlus(values, 6), p2, b[6]);
				h.multAdd(h.iterPlus(values, 7), p2, b[7]);
			}
		}
	}

	template<typename IdxType>
	template<typename ValueType, typename Helper, typename Vec>
	void Paxos<IdxType>::decode1(
		const IdxType* rows,
		const block* dense,
		ValueType* values,
		Vec& p,
		Helper& h)
	{
		h.assign(values, p[rows[0]]);
		for (u64 j = 1; j < mWeight; ++j)
		{

			h.add(values, p[rows[j]]);
		}

		

		if (mDt == DenseType::GF128)
		{
			block x = *dense;
			h.multAdd(values, p[mSparseSize], x);

			for (u64 i = 1; i < mDenseSize; ++i)
			{
				x = x.gf128Mul(dense[0]);
				h.multAdd(values, p[i + mSparseSize], x);
				

			}
		}
		else
		{

			for (u64 i = 0; i < mDenseSize; ++i)
			{
				if (*BitIterator((u8*)dense, i))
				{
					
					h.add(values, p[i + mSparseSize]);
				}
			}
		}
	}

	template<typename IdxType>
	void Paxos<IdxType>::rebuildColumns(span<IdxType> colWeights, u64 totalWeight)
	{
		
		if (mColBacking.size() != totalWeight)
			throw RTE_LOC;

		auto colIter = mColBacking.data();
		for (u64 i = 0; i < mSparseSize; ++i)
		{
			mCols[i] = span<IdxType>(colIter, colIter);
			colIter += colWeights[i];
		}

		if (colIter != mColBacking.data() + mColBacking.size())
			throw RTE_LOC;

		if (mRows.cols() == 3)
		{
			auto iter = mRows.data();
			for (IdxType i = 0; i < mNumItems; ++i)
			{
				auto& c0 = mCols[iter[0]];
				auto& c1 = mCols[iter[1]];
				auto& c2 = mCols[iter[2]];
				iter += 3;

				auto s0 = c0.size();
				auto s1 = c1.size();
				auto s2 = c2.size();

				auto d0 = c0.data();
				auto d1 = c1.data();
				auto d2 = c2.data();

				c0 = span<IdxType>(d0, s0 + 1);
				c1 = span<IdxType>(d1, s1 + 1);
				c2 = span<IdxType>(d2, s2 + 1);

				c0[s0] = i;
				c1[s1] = i;
				c2[s2] = i;
			}
		}
		else
		{

			for (IdxType i = 0; i < mNumItems; ++i)
			{
				for (auto c : mRows[i])
				{
					auto& col = mCols[c];
					auto s = col.size();
					col = span<IdxType>(col.data(), s + 1);
					col[s] = i;
				}
			}
		}
	}

	template<typename IdxType>
	typename Paxos<IdxType>::FCInv Paxos<IdxType>::getFCInv(
		span<IdxType> mainRows,
		span<IdxType> mainCols,
		span<std::array<IdxType, 2>> gapRows) const
	{

		
		std::vector<IdxType> colMapping;
		FCInv ret(gapRows.size());
		auto m = mainRows.size();

		
		
		auto invertRowIdx = [m](auto i) { return m - i - 1; };

		for (u64 i = 0; i < gapRows.size(); ++i)
		{
			if (std::memcmp(
				mRows[gapRows[i][0]].data(),
				mRows[gapRows[i][1]].data(),
				mWeight * sizeof(IdxType)) == 0)
			{
				
				
				
				ret.mMtx[i].push_back(gapRows[i][1]);
			}
			else
			{
				
				
				
				
				
				
				
				if (colMapping.size() == 0)
				{
					colMapping.resize(size(), -1);
					for (u64 i = 0; i < m; ++i)
						colMapping[mainCols[invertRowIdx(i)]] = i;
				}

				
				
				std::set<IdxType, std::greater<IdxType>> row;
				for (u64 j = 0; j < mWeight; ++j)
				{
					auto c1 = mRows(gapRows[i][0], j);
					if (colMapping[c1] != IdxType(-1))
						row.insert(colMapping[c1]);
				}

				while (row.size())
				{
					
					
					
					auto CCol = *row.begin();

					
					auto CRow = CCol;

					
					auto HRow = mainRows[invertRowIdx(CRow)];
					ret.mMtx[i].push_back(HRow);

					for (auto HCol : mRows[HRow])
					{
						auto CCol2 = colMapping[HCol];
						if (CCol2 != IdxType(-1))
						{
							assert(CCol2 <= CCol);

							
							
							auto iter = row.find(CCol2);
							if (iter == row.end())
								row.insert(CCol2);
							else
								row.erase(iter);
						}
					}

					assert(row.size() == 0 || *row.begin() != CCol);
				}
			}
		}

		return ret;
	}

	template<typename IdxType>
	std::vector<u64> Paxos<IdxType>::getGapCols(
		FCInv& fcinv,
		span<std::array<IdxType, 2>> gapRows) const
	{
		if (gapRows.size() == 0)
			return {};

		auto g = gapRows.size();
		u64 ci = 0;
		u64 e = oc::choose(mDenseSize, g);

		
		DenseMtx EE;


		while (true)
		{
			
			auto gapCols = oc::ithCombination(ci, mDenseSize, g);
			++ci;
			if (ci > e)
				throw std::runtime_error("failed to find invertible matrix. " LOCATION);

			EE.resize(g, g);
			for (u64 i = 0; i < g; ++i)
			{
				block FCB = oc::ZeroBlock;
				for (auto c : fcinv.mMtx[i])
					FCB = FCB ^ mDense[c];

				
				block EERow = mDense[gapRows[i][0]] ^ FCB;
				for (u64 j = 0; j < g; ++j)
				{
					EE(i, j) =
						*BitIterator((u8*)&EERow, gapCols[j]);
				}
			}

			auto EEInv = EE.invert();
			if (EEInv.rows())
			{
				
				return gapCols;
			}
		}
	}

	template<typename IdxType>
	SparseMtx Paxos<IdxType>::getH(PaxosPermutation<IdxType>& perm) const
	{
		PointList points(mNumItems, mSparseSize + mDenseSize);

		for (u64 r = 0; r < mRows.rows(); ++r)
		{
			u64 rr = perm.mRowPerm.dst(perm.mRowPerm.src(r)).mIdx;
			for (auto c : mRows[r])
			{
				auto cc = perm.mColPerm.dst(perm.mColPerm.src(c)).mIdx;

				points.push_back({ rr,cc });
			}

			BitIterator iter((u8*)&mDense[r]);
			for (u64 j = 0; j < mDenseSize; ++j)
			{
				if (*iter)
				{
					auto c = j + mSparseSize;
					auto cc = perm.mColPerm.dst(perm.mColPerm.src(c)).mIdx;
					points.push_back({ rr, cc });
				}
				++iter;
			}
		}

		return points;
	}


	template<typename IdxType>
	SparseMtx Paxos<IdxType>::Triangulization::getA() const
	{
		
		IdxType s1 = mH.rows() - mGap;
		
		IdxType s2 = mH.cols() - mH.rows();

		u64 cBegin = 0, cSize = s2;
		u64 rBegin = 0, rSize = s1;

		return mH.subMatrix(rBegin, cBegin, rSize, cSize);
	}

	template<typename IdxType>
	SparseMtx Paxos<IdxType>::Triangulization::getB() const
	{
		
		IdxType s1 = mH.rows() - mGap;
		
		IdxType s2 = mH.cols() - mH.rows();

		u64 cBegin = s2, cSize = mGap;
		u64 rBegin = 0, rSize = s1;

		return mH.subMatrix(rBegin, cBegin, rSize, cSize);
	}


	template<typename IdxType>
	SparseMtx Paxos<IdxType>::Triangulization::getC() const
	{
		
		IdxType s1 = mH.rows() - mGap;
		
		IdxType s2 = mH.cols() - mH.rows();

		u64 cBegin = s2 + mGap, cSize = s1;
		u64 rBegin = 0, rSize = s1;

		return mH.subMatrix(rBegin, cBegin, rSize, cSize);
	}

	template<typename IdxType>
	SparseMtx Paxos<IdxType>::Triangulization::getD() const
	{
		
		IdxType s1 = mH.rows() - mGap;
		
		IdxType s2 = mH.cols() - mH.rows();

		u64 cBegin = 0, cSize = s2;
		u64 rBegin = s1, rSize = mGap;

		return mH.subMatrix(rBegin, cBegin, rSize, cSize);
	}

	template<typename IdxType>
	SparseMtx Paxos<IdxType>::Triangulization::getE() const
	{
		
		IdxType s1 = mH.rows() - mGap;
		
		IdxType s2 = mH.cols() - mH.rows();

		u64 cBegin = s2, cSize = mGap;
		u64 rBegin = s1, rSize = mGap;

		return mH.subMatrix(rBegin, cBegin, rSize, cSize);
	}

	template<typename IdxType>
	SparseMtx Paxos<IdxType>::Triangulization::getF() const
	{
		
		IdxType s1 = mH.rows() - mGap;
		
		IdxType s2 = mH.cols() - mH.rows();

		u64 cBegin = s2 + mGap, cSize = s1;
		u64 rBegin = s1, rSize = mGap;

		return mH.subMatrix(rBegin, cBegin, rSize, cSize);
	}


	template class Paxos<u64>;
	template class Paxos<u32>;
	template class Paxos<u16>;
	template class Paxos<u8>;

	inline u64 Baxos::getBinSize(u64 numBins, u64 numBalls, u64 statSecParam)
	{
		return SimpleIndex::get_bin_size(numBins, numBalls, statSecParam);
	}

	template<typename ValueType>
	void Baxos::solve(span<const block> inputs, span<const ValueType> values, span<ValueType> output, PRNG* prng, u64 numThreads)
	{
		PxVector<const ValueType> V(values);
		PxVector<ValueType> P(output);
		auto h = P.defaultHelper();
		solve(inputs, V, P, prng, numThreads, h);
	}

	template<typename ValueType>
	void Baxos::solve(span<const block> inputs, MatrixView<const ValueType> values, MatrixView<ValueType> output, PRNG* prng, u64 numThreads)
	{
		if (values.cols() != output.cols())
			throw RTE_LOC;

		if (values.cols() == 1)
		{
			solve(inputs, span<const ValueType>(values), span<ValueType>(output), prng, numThreads);
		}
		else if (
			values.cols() * sizeof(ValueType) % sizeof(block) == 0 &&
			std::is_same<ValueType, block>::value == false)
		{
			

			auto n = values.rows();
			auto m = values.cols() * sizeof(ValueType) / sizeof(block);

			solve<block>(
				inputs,
				MatrixView<const block>((block*)values.data(), n, m),
				MatrixView<block>((block*)output.data(), output.rows(), m),
				prng,
				numThreads);
		}
		else
		{
			PxMatrix<const ValueType> V(values);
			PxMatrix<ValueType> P(output);
			auto h = P.defaultHelper();
			solve(inputs, V, P, prng, numThreads, h);
		}
	}

	template<typename Vec, typename ConstVec, typename Helper>
	void Baxos::solve(
		span<const block> inputs,
		ConstVec& V,
		Vec& P,
		PRNG* prng,
		u64 numThreads,
		Helper& h)
	{
		
		auto bitLength = oc::roundUpTo(oc::log2ceil((u64)(mPaxosParam.mSparseSize + 1)), 8);

		if (bitLength <= 8)
			implParSolve<u8>(inputs, V, P, prng, numThreads, h);
		else if (bitLength <= 16)
			implParSolve<u16>(inputs, V, P, prng, numThreads, h);
		else if (bitLength <= 32)
			implParSolve<u32>(inputs, V, P, prng, numThreads, h);
		else
			implParSolve<u64>(inputs, V, P, prng, numThreads, h);
	}

	template<typename IdxType, typename Vec, typename ConstVec, typename Helper>
	void Baxos::implParSolve(
		span<const block> inputs_,
		ConstVec& vals_,
		Vec& p_,
		PRNG* prng,
		u64 numThreads,
		Helper& h)
	{
#ifndef NDEBUG
		{
			std::unordered_set<block> inputSet;
			for (u64 i = 0; i < inputs_.size(); ++i)
			{
				assert(inputSet.insert(inputs_[i]).second);
			}
		}
#endif
		if (p_.size() != size())
			throw RTE_LOC;

		if (mNumBins == 1)
		{
			Paxos<IdxType> paxos;
			paxos.init(mNumItems, mPaxosParam, mSeed);
			paxos.setInput(inputs_);
			paxos.encode(vals_, p_, h, prng);

			
			
			
			
			
			
			return;
		}

		numThreads = std::max<u64>(1, numThreads);

		static constexpr const u64 batchSize = 32;

		
		auto totalNumBins = mNumBins * numThreads;

		auto itemsPerThrd = (mNumItems + numThreads - 1) / numThreads;

		
		auto perThrdMaxBinSize = getBinSize(mNumBins, itemsPerThrd, mSsp);

		
		u64 combinedMaxBinSize = perThrdMaxBinSize * numThreads;

		
		Matrix<u64> thrdBinSizes(numThreads, mNumBins);

		
		std::unique_ptr<u64[]> inputMapping(new u64[totalNumBins * perThrdMaxBinSize]);

		
		
		auto getInputMapping = [&](u64 thrdIdx, u64 binIdx)
		{
			auto binBegin = combinedMaxBinSize * binIdx;
			auto thrdBegin = perThrdMaxBinSize * thrdIdx;
			span<u64> mapping(inputMapping.get() + binBegin + thrdBegin, perThrdMaxBinSize);
			assert(inputMapping.get() + totalNumBins * perThrdMaxBinSize >= mapping.data() + mapping.size());
			return mapping;
		};

		auto valBacking = h.newVec(totalNumBins * perThrdMaxBinSize);

		
		auto getValues = [&](u64 thrdIdx, u64 binIdx)
		{
			auto binBegin = combinedMaxBinSize * binIdx;
			auto thrdBegin = perThrdMaxBinSize * thrdIdx;

			return valBacking.subspan(binBegin + thrdBegin, perThrdMaxBinSize);
		};

		std::unique_ptr<block[]> hashBacking(new block[totalNumBins * perThrdMaxBinSize]);

		
		auto getHashes = [&](u64 thrdIdx, u64 binIdx)
		{
			auto binBegin = combinedMaxBinSize * binIdx;
			auto thrdBegin = perThrdMaxBinSize * thrdIdx;

			return span<block>(hashBacking.get() + binBegin + thrdBegin, perThrdMaxBinSize);
		};


		libdivide::libdivide_u64_t divider = libdivide::libdivide_u64_gen(mNumBins);
		AES hasher(mSeed);

		std::atomic<u64> numDone(0);
		std::promise<void> hashingDoneProm;
		auto hashingDoneFu = hashingDoneProm.get_future().share();

		auto routine = [&](u64 thrdIdx)
		{
			auto begin = (inputs_.size() * thrdIdx) / numThreads;
			auto end = (inputs_.size() * (thrdIdx + 1)) / numThreads;
			auto inputs = inputs_.subspan(begin, end - begin);


			
			
			
			
			{
				auto binSizes = thrdBinSizes[thrdIdx];
				

				auto inIter = inputs.data();
				std::array<block, batchSize> hashes;
				

				auto main = inputs.size() / batchSize * batchSize;
				std::array<u64, batchSize> binIdxs;

				u64 i = 0;
				auto inIdx = begin;
				for (; i < main;
					i += batchSize,
					inIter += batchSize)
				{
					hasher.hashBlocks<8>(inIter + 0, hashes.data() + 0);
					hasher.hashBlocks<8>(inIter + 8, hashes.data() + 8);
					hasher.hashBlocks<8>(inIter + 16, hashes.data() + 16);
					hasher.hashBlocks<8>(inIter + 24, hashes.data() + 24);

					for (u64 k = 0; k < batchSize; ++k)
						binIdxs[k] = binIdxCompress(hashes[k]);

					doMod32(binIdxs.data(), &divider, mNumBins);

					for (u64 k = 0; k < batchSize; ++k, ++inIdx)
					{
						auto binIdx = binIdxs[k];
						auto bs = binSizes[binIdx]++;
						getInputMapping(thrdIdx, binIdx)[bs] = inIdx;
						h.assign(getValues(thrdIdx, binIdx)[bs], vals_[inIdx]);
						getHashes(thrdIdx, binIdx)[bs] = hashes[k];
					}
				}

				for (u64 k = 0; i < inputs.size(); ++i, ++inIter, ++k, ++inIdx)
				{
					hashes[k] = hasher.hashBlock(*inIter);

					auto binIdx = modNumBins(hashes[k]);
					auto bs = binSizes[binIdx]++;
					assert(bs < perThrdMaxBinSize);

					if (inIdx == 9355778)
						std::cout << "in " << inIdx << " -> bin " << binIdx << " @ " << bs << std::endl;
					getInputMapping(thrdIdx, binIdx)[bs] = inIdx;
					h.assign(getValues(thrdIdx, binIdx)[bs], vals_[inIdx]);
					getHashes(thrdIdx, binIdx)[bs] = hashes[k];
				}
			}

			auto paxosSizePer = mPaxosParam.size();
			auto allocSize =
				sizeof(IdxType) * (
					mItemsPerBin * mWeight * 2 +
					mPaxosParam.mSparseSize
					) +
				sizeof(span<IdxType>) * mPaxosParam.mSparseSize 
;

			std::unique_ptr<u8[]> allocation(new u8[allocSize]);


			
			if (++numDone == numThreads)
				hashingDoneProm.set_value();
			else
				hashingDoneFu.get();

			Paxos<IdxType> paxos;


			
			
			
			for (u64 binIdx = thrdIdx; binIdx < mNumBins; binIdx += numThreads)
			{
				
				u64 binSize = 0;
				for (u64 i = 0; i < numThreads; ++i)
					binSize += thrdBinSizes(i, binIdx);

				if (binSize > mItemsPerBin)
					throw RTE_LOC;

				paxos.init(binSize, mPaxosParam, mSeed);

				auto iter = allocation.get();
				
				MatrixView<IdxType> rows = initMV<IdxType>(iter, binSize, mWeight);
				span<IdxType> colBacking = initSpan<IdxType>(iter, binSize * mWeight);
				span<IdxType> colWeights = initSpan<IdxType>(iter, mPaxosParam.mSparseSize);
				span<span<IdxType>> cols = initSpan<span<IdxType>>(iter, mPaxosParam.mSparseSize);

				if (iter > allocation.get() + allocSize)
					throw RTE_LOC;

				auto binBegin = combinedMaxBinSize * binIdx;
				auto values = valBacking.subspan(binBegin, binSize);
				auto hashes = span<block>(hashBacking.get() + binBegin, binSize);
				auto output = p_.subspan(paxosSizePer * binIdx, paxosSizePer);

				
				
				u64 binPos = thrdBinSizes(0, binIdx);
				assert(binPos <= perThrdMaxBinSize);
				assert(hashes.data() == getHashes(0, binIdx).data());

				for (u64 i = 1; i < numThreads; ++i)
				{
					auto size = thrdBinSizes(i, binIdx);
					assert(size <= perThrdMaxBinSize);
					auto thrdHashes = getHashes(i, binIdx);
					auto thrdVals = getValues(i, binIdx);

					
					
					
					

					
					

					
					

					memmove(hashes.data() + binPos, thrdHashes.data(), size * sizeof(block));
					
					for (u64 j = 0; j < size; ++j)
						h.assign(values[binPos + j], thrdVals[j]);

					binPos += size;
					
					
					
					
					
					
					
					
				}

				
				std::memset(colWeights.data(), 0, colWeights.size() * sizeof(IdxType));
				auto rIter = rows.data();
				if (mWeight == 3)
				{
					auto main = binSize / batchSize * batchSize;

					u64 i = 0;
					for (; i < main; i += batchSize)
					{
						paxos.mHasher.buildRow32(&hashes[i], rIter);
						for (u64 j = 0; j < batchSize; ++j)
						{
							++colWeights[rIter[0]];
							++colWeights[rIter[1]];
							++colWeights[rIter[2]];
							rIter += mWeight;
						}
					}
					for (; i < binSize; ++i)
					{
						paxos.mHasher.buildRow(hashes[i], rIter);

						++colWeights[rIter[0]];
						++colWeights[rIter[1]];
						++colWeights[rIter[2]];
						rIter += mWeight;
					}
				}
				else
				{
					for (u64 i = 0; i < binSize; ++i)
					{
						paxos.mHasher.buildRow(hashes[i], rIter);
						for (u64 k = 0; k < mWeight; ++k)
							++colWeights[rIter[k]];
						rIter += mWeight;
					}
				}

				paxos.setInput(rows, hashes, cols, colBacking, colWeights);
				paxos.encode(values, output, h, prng);

			}
		};

		std::vector<std::thread> thrds(numThreads - 1);

		for (u64 i = 0; i < thrds.size(); ++i)
			thrds[i] = std::thread(routine, i);

		routine(thrds.size());

		for (u64 i = 0; i < thrds.size(); ++i)
			thrds[i].join();
	}

	template<typename ValueType>
	void Baxos::decode(span<const block> inputs, span<ValueType> values, span<const ValueType> p, u64 numThreads)
	{
		PxVector<ValueType> V(values);
		PxVector<const ValueType> P(p);
		auto h = V.defaultHelper();

		decode(inputs, V, P, h, numThreads);
	}


	template<typename ValueType>
	void Baxos::decode(span<const block> inputs, MatrixView<ValueType> values, MatrixView<const ValueType> p, u64 numThreads)
	{

		if (values.cols() != p.cols())
			throw RTE_LOC;

		if (values.cols() == 1)
		{
			decode(inputs, span<ValueType>(values), span<const ValueType>(p), numThreads);
		}
		else if (
			values.cols() * sizeof(ValueType) % sizeof(block) == 0 &&
			std::is_same<ValueType, block>::value == false)
		{
			

			auto n = values.rows();
			auto m = values.cols() * sizeof(ValueType) / sizeof(block);

			decode<block>(
				inputs,
				MatrixView<block>((block*)values.data(), n, m),
				MatrixView<const block>((block*)p.data(), p.rows(), m));
		}
		else
		{
			PxMatrix<ValueType> V(values);
			PxMatrix<const ValueType> P(p);
			auto h = V.defaultHelper();

			decode(inputs, V, P, h, numThreads);
		}
	}

	template<typename Vec, typename ConstVec, typename Helper>
	void Baxos::decode(
		span<const block> inputs,
		Vec& V,
		ConstVec& P,
		Helper& h,
		u64 numThreads)
	{
		auto bitLength = oc::roundUpTo(oc::log2ceil((u64)(mPaxosParam.mSparseSize + 1)), 8);
		if (bitLength <= 8)
			implParDecode<u8>(inputs, V, P, h, numThreads);
		else if (bitLength <= 16)
			implParDecode<u16>(inputs, V, P, h, numThreads);
		else if (bitLength <= 32)
			implParDecode<u32>(inputs, V, P, h, numThreads);
		else
			implParDecode<u64>(inputs, V, P, h, numThreads);
	}


	template<typename IdxType, typename Vec, typename ConstVec, typename Helper>
	void Baxos::implDecodeBin(
		u64 binIdx,
		span<block> hashes,
		Vec& values,
		Vec& valuesBuff,
		span<u64> inIdxs,
		ConstVec& PP,
		Helper& h,
		Paxos<IdxType>& paxos)
	{
		constexpr u64 batchSize = 32;
		constexpr u64 maxWeightSize = 20;

		auto main = (hashes.size() / batchSize) * batchSize;

		assert(mWeight <= maxWeightSize);
		std::array<IdxType, maxWeightSize* batchSize> _backing;
		MatrixView<IdxType> row(_backing.data(), batchSize, mWeight);
		assert(valuesBuff.size() >= batchSize);
		

		
		u64 i = 0;
		
		for (; i < main; i += batchSize)
		{
			
			
			paxos.mHasher.buildRow32(&hashes[i], row.data());
			paxos.decode32(row.data(), &hashes[i], valuesBuff[0], PP, h);


			if (mAddToDecode)
			{
				for (u64 k = 0; k < batchSize; ++k)
					h.add(values[inIdxs[i + k]], valuesBuff[k]);
			}
			else
			{
				for (u64 k = 0; k < batchSize; ++k)
					h.assign(values[inIdxs[i + k]], valuesBuff[k]);
			}
		}

		for (; i < hashes.size(); ++i)
		{
			paxos.mHasher.buildRow(hashes[i], row.data());
			auto v = values[inIdxs[i]];

			if (mAddToDecode)
			{
				paxos.decode1(row.data(), &hashes[i], valuesBuff[0], PP, h);
				h.add(v, valuesBuff[0]);
			}
			else
				paxos.decode1(row.data(), &hashes[i], v, PP, h);
		}
	}


	template<typename IdxType, typename Vec, typename ConstVec, typename Helper>
	void Baxos::implDecodeBatch(span<const block> inputs, Vec& values, ConstVec& pp, Helper& h)
	{
		u64 decodeSize = std::min<u64>(512, inputs.size());
		Matrix<block> batches(mNumBins, decodeSize);
		Matrix<u64> inIdxs(mNumBins, decodeSize);
		std::vector<u64> batchSizes(mNumBins);

		AES hasher(mSeed);
		auto inIter = inputs.data();
		Paxos<IdxType> paxos;
		auto sizePer = size() / mNumBins;
		paxos.init(1, mPaxosParam, mSeed);
		auto buff = h.newVec(32);

		
		static const u32 batchSize = 32;
		auto main = inputs.size() / batchSize * batchSize;
		std::array<block, batchSize> buffer;
		std::array<u64, batchSize> binIdxs;
		
		u64 i = 0;
		libdivide::libdivide_u64_t divider = libdivide::libdivide_u64_gen(mNumBins);

		
		for (; i < main; i += batchSize, inIter += batchSize)
		{
			hasher.hashBlocks<8>(inIter, buffer.data());
			hasher.hashBlocks<8>(inIter + 8, buffer.data() + 8);
			hasher.hashBlocks<8>(inIter + 16, buffer.data() + 16);
			hasher.hashBlocks<8>(inIter + 24, buffer.data() + 24);

			for (u64 j = 0; j < batchSize; j += 8)
			{
				binIdxs[j + 0] = binIdxCompress(buffer[j + 0]);
				binIdxs[j + 1] = binIdxCompress(buffer[j + 1]);
				binIdxs[j + 2] = binIdxCompress(buffer[j + 2]);
				binIdxs[j + 3] = binIdxCompress(buffer[j + 3]);
				binIdxs[j + 4] = binIdxCompress(buffer[j + 4]);
				binIdxs[j + 5] = binIdxCompress(buffer[j + 5]);
				binIdxs[j + 6] = binIdxCompress(buffer[j + 6]);
				binIdxs[j + 7] = binIdxCompress(buffer[j + 7]);
			}

			doMod32(binIdxs.data(), &divider, mNumBins);

			for (u64 k = 0; k < batchSize; ++k)
			{
				auto binIdx = binIdxs[k];

				batches(binIdx, batchSizes[binIdx]) = buffer[k];
				inIdxs(binIdx, batchSizes[binIdx]) = i + k;
				++batchSizes[binIdx];

				if (batchSizes[binIdx] == decodeSize)
				{
					auto p = pp.subspan(binIdx * sizePer, sizePer);
					auto idxs = inIdxs[binIdx];
					implDecodeBin(binIdx, batches[binIdx], values, buff, idxs, p, h, paxos);

					batchSizes[binIdx] = 0;
				}
			}
		}

		for (; i < inputs.size(); ++i, ++inIter)
		{
			auto k = 0;
			buffer[k] = hasher.hashBlock(*inIter);

			
			auto binIdx = modNumBins(buffer[k]);

			batches(binIdx, batchSizes[binIdx]) = buffer[k];
			inIdxs(binIdx, batchSizes[binIdx]) = i + k;
			++batchSizes[binIdx];

			
			
			
			

			if (batchSizes[binIdx] == decodeSize)
			{
				auto p = pp.subspan(binIdx * sizePer, sizePer);
				implDecodeBin(binIdx, batches[binIdx], values, buff, inIdxs[binIdx], p, h, paxos);

				batchSizes[binIdx] = 0;
			}
		}

		for (u64 binIdx = 0; binIdx < mNumBins; ++binIdx)
		{
			if (batchSizes[binIdx])
			{
				auto p = pp.subspan(binIdx * sizePer, sizePer);
				auto b = batches[binIdx].subspan(0, batchSizes[binIdx]);
				implDecodeBin(binIdx, b, values, buff, inIdxs[binIdx], p, h, paxos);
			}
		}
	}


	template<typename IdxType, typename Vec, typename ConstVec, typename Helper>
	void Baxos::implParDecode(
		span<const block> inputs,
		Vec& values,
		ConstVec& pp,
		Helper& h,
		u64 numThreads)
	{
		if (mNumBins == 1)
		{
			Paxos<IdxType> paxos;
			paxos.init(1, mPaxosParam, mSeed);
			paxos.mAddToDecode = mAddToDecode;
			paxos.decode(inputs, values, pp, h);
			return;
		}


		numThreads = std::max<u64>(numThreads, 1ull);

		std::vector<std::thread> thrds(numThreads - 1);
		auto routine = [&](u64 i)
		{
			auto begin = (inputs.size() * i) / numThreads;
			auto end = (inputs.size() * (i + 1)) / numThreads;
			span<const block> in(inputs.begin() + begin, inputs.begin() + end);
			auto va = values.subspan(begin, end - begin);
			implDecodeBatch<IdxType>(in, va, pp, h);
		};

		for (u64 i = 0; i < thrds.size(); ++i)
			thrds[i] = std::thread(routine, i);

		routine(thrds.size());

		for (u64 i = 0; i < thrds.size(); ++i)
			thrds[i].join();
	}


}
