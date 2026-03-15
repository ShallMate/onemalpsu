#pragma once







#include <array>
#include <vector>
#include <set>
#include "Defines.h"

#ifdef ENABLE_SSE
#ifndef LIBDIVIDE_AVX2
	#define LIBDIVIDE_AVX2
#endif
#endif

#include "libdivide.h"

namespace volePSI
{

	
	template<typename IdxType>
	struct Permutation
	{
		
		struct SrcIdx
		{
			IdxType mIdx;
		};

		
		struct DstIdx
		{
			IdxType mIdx;

			bool operator>(const DstIdx& o) const
			{
				return (mIdx > o.mIdx);
			}
			bool operator<(const DstIdx& o) const
			{
				return (mIdx < o.mIdx);
			}
			bool operator>=(const DstIdx& o) const
			{
				return (mIdx >= o.mIdx);
			}
			bool operator<=(const DstIdx& o) const
			{
				return (mIdx <= o.mIdx);
			}
			bool operator==(const DstIdx& o) const
			{
				return (mIdx == o.mIdx);
			}
			bool operator!=(const DstIdx& o) const
			{
				return (mIdx != o.mIdx);
			}

			void operator++()
			{
				++mIdx;
			}

			DstIdx operator-(IdxType o) const
			{
				return { mIdx - o };
			}
		};


		
		
		
		std::vector<IdxType> mSrc2Dst;


		
		
		
		std::vector<IdxType> mDst2Src;

		Permutation() = default;
		Permutation(const Permutation&) = default;
		Permutation(Permutation&&) = default;
		Permutation(IdxType n)
		{
			init(n);
		}

		Permutation& operator=(const Permutation&) = default;
		Permutation& operator=(Permutation&&) = default;

		bool operator==(const Permutation& p) const
		{
			return
				mSrc2Dst == p.mSrc2Dst &&
				mDst2Src == p.mDst2Src;
		}

		
		void init(IdxType n)
		{
			mSrc2Dst.resize(n);
			mDst2Src.resize(n);
			std::iota(mSrc2Dst.begin(), mSrc2Dst.end(), IdxType(0));
			std::iota(mDst2Src.begin(), mDst2Src.end(), IdxType(0));
		}

		
		
		void initDst2Src(IdxType n, span<IdxType> dst2Src)
		{
			std::set<IdxType> srcs;
			for (IdxType i = 0; i < n; ++i)
				srcs.insert(i);

			mDst2Src.clear();
			mDst2Src.reserve(n);
			mDst2Src.insert(mDst2Src.end(), dst2Src.begin(), dst2Src.end());

			mSrc2Dst.resize(n);

			for (IdxType dst = 0; dst < dst2Src.size(); ++dst)
			{
				auto src = dst2Src[dst];
				auto iter = srcs.find(src);
				if (iter == srcs.end())
				{
					IdxType d1 = 0;
					while (dst2Src[d1] != src) ++d1;

					std::cout << "duplicates src " << src << " with dst " << d1 << " and " << dst << std::endl;
					throw RTE_LOC;
				}
				srcs.erase(iter);

				mSrc2Dst[src] = dst;
			}

			for (auto src : srcs)
			{
				auto dst = static_cast<IdxType>(mDst2Src.size());

				mDst2Src.push_back(src);
				mSrc2Dst[src] = dst;
			}
		}

		
		SrcIdx src(IdxType i)const
		{
			return SrcIdx{ i };
		}

		
		DstIdx dst(IdxType i)const
		{
			return DstIdx{ i };
		}

		
		SrcIdx src(DstIdx i)const
		{
			return SrcIdx{ mDst2Src[i.mIdx] };
		}

		
		DstIdx dst(SrcIdx i)const
		{
			return DstIdx{ mSrc2Dst[i.mIdx] };
		}

		
		Permutation invert() const
		{
			Permutation p;
			p.mSrc2Dst = mDst2Src;
			p.mDst2Src = mSrc2Dst;
			return p;
		}

		
		void swap(DstIdx& i, DstIdx& j)
		{
			auto si = mDst2Src[i.mIdx];
			auto sj = mDst2Src[j.mIdx];

			std::swap(mSrc2Dst[si], mSrc2Dst[sj]);
			std::swap(mDst2Src[i.mIdx], mDst2Src[j.mIdx]);
		}
	};


	
	
	
	template<typename IdxType>
	struct WeightData
	{
		static constexpr IdxType NullNode = ~IdxType(0);

		struct WeightNode
		{

			
			IdxType mWeight;

			
			IdxType mPrevWeightNode = NullNode;

			
			IdxType mNextWeightNode = NullNode;
		};

		std::vector<WeightNode*> mWeightSets;
		

		span<WeightNode> mNodes;
		std::unique_ptr<u8[]> mNodeBacking;
		u64 mNodeAllocSize = 0;

		
		IdxType idxOf(WeightNode& node)
		{
			return static_cast<IdxType>(&node - mNodes.data());
		}

		
		u64 setSize(u64 w)
		{
			u64 s = 0;
			auto cur = mWeightSets[w];
			while (cur)
			{
				++s;

				if (cur->mNextWeightNode != NullNode)
					cur = &mNodes[cur->mNextWeightNode];
				else
					cur = nullptr;
			}

			return s;
		}

		
		
		void pushNode(WeightNode& node)
		{
			assert(node.mNextWeightNode == NullNode);
			assert(node.mPrevWeightNode == NullNode);

			if (mWeightSets.size() <= node.mWeight)
			{
				mWeightSets.resize(node.mWeight + 1, nullptr);
			}

			if (mWeightSets[node.mWeight] == nullptr)
			{
				mWeightSets[node.mWeight] = &node;
			}
			else
			{
				assert(mWeightSets[node.mWeight]->mPrevWeightNode == NullNode);
				mWeightSets[node.mWeight]->mPrevWeightNode = idxOf(node);
				node.mNextWeightNode = idxOf(*mWeightSets[node.mWeight]);
				mWeightSets[node.mWeight] = &node;
			}
		}

		
		void popNode(WeightNode& node)
		{
			if (node.mPrevWeightNode == NullNode)
			{
				assert(mWeightSets[node.mWeight] == &node);
				if (node.mNextWeightNode == NullNode)
				{
					mWeightSets[node.mWeight] = nullptr;
					while (mWeightSets.back() == nullptr)
						mWeightSets.pop_back();
				}
				else
				{

					mWeightSets[node.mWeight] = &mNodes[node.mNextWeightNode];
					mWeightSets[node.mWeight]->mPrevWeightNode = NullNode;
				}
			}
			else
			{
				auto& prev = mNodes[node.mPrevWeightNode];

				if (node.mNextWeightNode == NullNode)
				{
					prev.mNextWeightNode = NullNode;
				}
				else
				{
					auto& next = mNodes[node.mNextWeightNode];
					prev.mNextWeightNode = idxOf(next);
					next.mPrevWeightNode = idxOf(prev);
				}

			}

			node.mPrevWeightNode = NullNode;
			node.mNextWeightNode = NullNode;
		}

		
		void decementWeight(WeightNode& node)
		{
			assert(node.mWeight);
			popNode(node);
			--node.mWeight;
			pushNode(node);
		}

		
		WeightNode& getMinWeightNode()
		{
			for (u64 i = 1; i < mWeightSets.size(); ++i)
			{
				if (mWeightSets[i])
				{
					auto& node = *mWeightSets[i];
					return node;
				}
			}

			throw RTE_LOC;
		}

		
		
		void init(span<IdxType> weights)
		{
			
			if (mNodeAllocSize < weights.size())
			{
				mNodeBacking.reset(new u8[sizeof(WeightNode) * weights.size()]);
				mNodeAllocSize = weights.size();
				mNodes = span<WeightNode>((WeightNode*)mNodeBacking.get(), mNodeAllocSize);
			}

			mWeightSets.clear();
			mWeightSets.resize(200);
			

			for (IdxType i = 0; i < weights.size(); ++i)
			{
				mNodes[i].mWeight = weights[i];

				{
					auto& node = mNodes[i];
					node.mNextWeightNode = NullNode;
					node.mPrevWeightNode = NullNode;

					
					
					
					
					assert(node.mWeight < mWeightSets.size() && "something went wrong, maybe duplicate inputs.");

					auto& ws = mWeightSets[node.mWeight];
					if (!!(ws != nullptr))
					{
						assert(ws->mPrevWeightNode == NullNode);
						ws->mPrevWeightNode = idxOf(node);
						node.mNextWeightNode = idxOf(*ws);
					}

					ws = &node;
				}
			}

			for (u64 i = mWeightSets.size() - 1; i < mWeightSets.size(); --i)
			{
				if (mWeightSets[i])
				{
					mWeightSets.resize(i + 1);
					break;
				}
			}
#ifndef NDEBUG
			validate();
#endif 
		}



		void validate()
		{
			std::set<u64> nodes;
			for (u64 i = 0; i < mWeightSets.size(); ++i)
			{
				auto node = mWeightSets[i];

				while (node)
				{
					assert(node->mWeight == i);

					assert(nodes.insert(idxOf(*node)).second);

					if (node->mNextWeightNode != NullNode)
					{
						assert(mNodes[node->mNextWeightNode].mPrevWeightNode == idxOf(*node));

						node = &mNodes[node->mNextWeightNode];
					}
					else
						node = nullptr;

				}
			}

			assert(nodes.size() == mNodes.size());

		}

	};

	template<typename IdxType>
	class Paxos;

	
	
	
	
	
	
	
	

	
	
	
	

	
	template<typename IdxType>
	struct PaxosPermutation
	{
		Permutation<IdxType> mColPerm, mRowPerm;
	};


	template<typename IdxType>
	struct PaxosHash
	{
		u64 mWeight, mSparseSize, mIdxSize;
		oc::AES mAes;
		std::vector<libdivide::libdivide_u64_t> mMods;
		
		std::vector<u64> mModVals;
		void init(block seed, u64 weight, u64 paxosSize)
		{
			mWeight = weight;
			mSparseSize = paxosSize;
			mIdxSize = static_cast<IdxType>(oc::roundUpTo(oc::log2ceil(mSparseSize), 8) / 8);
			mAes.setKey(seed);

			mModVals.resize(weight);
			mMods.resize(weight);
			
			for (u64 i = 0; i < weight; ++i)
			{
				mModVals[i] = mSparseSize - i;
				mMods[i] = libdivide::libdivide_u64_gen(mModVals[i]);
				
			}
		}



		void mod32(u64* vals, u64 modIdx) const;

		void hashBuildRow32(const block* input, IdxType* rows, block* hash) const;
		
		void hashBuildRow1(const block* input, IdxType* rows, block* hash) const;

		void buildRow(const block& hash, IdxType* row) const;
		
		void buildRow32(const block* hash, IdxType* row) const;

	};

	
	
	
	
	template<typename T>
	struct PxVector
	{
		using value_type = T;
		using iterator = T*;
		using const_iterator = const T*;

		std::unique_ptr<value_type[]> mOwning;
		span<value_type> mElements;

		PxVector() = default;
		PxVector(const PxVector& v)
			: mElements(v.mElements)
		{}
		PxVector(PxVector&& v)
			: mOwning(std::move(v.mOwning))
			, mElements(std::move(v.mElements))
		{}

		PxVector(span<value_type> e)
			: mElements(e)
		{}

		PxVector(u64 size)
			: mOwning(new value_type[size])
			, mElements(mOwning.get(), size)
		{ }


		
		inline iterator operator[](u64 i) { return &mElements[i]; }

		
		inline const_iterator operator[](u64 i) const { return &mElements[i]; }

		
		inline auto size() const { return mElements.size(); }

		
		
		inline PxVector subspan(u64 offset, u64 count = -1) { return mElements.subspan(offset, count); }

		
		
		inline PxVector<const value_type> subspan(u64 offset, u64 count = -1) const { 
			return PxVector<const value_type>(mElements.subspan(offset, count));
		}

		
		inline void zerofill() { memset(mElements.data(), 0, mElements.size_bytes()); }

		
		
		struct Helper
		{
			
			using mut_value_type = std::remove_const_t<value_type>;
			using mut_iterator = mut_value_type*;

			
			
			std::array<mut_value_type, 2> zeroOneMask;

			Helper() {
				memset(&zeroOneMask[0], 0, sizeof(T));
				memset(&zeroOneMask[1], -1, sizeof(T));
			}

			Helper(const Helper&) = default;

			
			inline static mut_value_type newElement() { return {}; }

			
			mut_iterator asPtr(mut_value_type& t) { return &t; }

			
			inline static PxVector<mut_value_type> newVec(u64 size) { return { size }; }

			
			inline static void assign(mut_iterator dst, const_iterator src) { *dst = *src; }

			
			inline static void add(mut_iterator dst, const_iterator src1) { *dst = *dst ^ *src1; }

			
			inline static void multAdd(mut_iterator dst, const_iterator src1, const block& m) {

				if constexpr (std::is_same<block, mut_value_type>::value)
					*dst = *dst ^ src1->gf128Mul(m);
				else
					throw std::runtime_error("the gf128 dense encoding is only implemented for block type. " LOCATION);
			}

			
			inline void multAdd(mut_iterator dst, const_iterator src1, const u8& bit) {

				assert(bit < 2);
				*dst = *dst ^ (*src1 & zeroOneMask[bit]);
			}

			
			inline static auto iterPlus(const_iterator p, u64 i) { return p + i; }

			
			inline static auto iterPlus(mut_iterator p, u64 i) { return p + i; }

			
			inline static void randomize(mut_iterator p, oc::PRNG& prng)
			{
				prng.get(p, 1);
			}
		};

		
		static Helper defaultHelper()
		{
			return {};
		}
	};



	
	
	
	
	template<typename T>
	struct PxMatrix
	{
		using value_type = T;
		using iterator = T*;
		using const_iterator = const T*;

		std::unique_ptr<value_type[]> mOwning;
		span<T> mElements;
		u64 mRows = 0, mCols = 0;

		PxMatrix() = default;
		PxMatrix(const PxMatrix& v)
			: mElements(v.mElements)
			, mRows(v.mRows)
			, mCols(v.mCols)
		{}

		PxMatrix(PxMatrix&& v) = default;

		PxMatrix(MatrixView<value_type> e)
			: mElements(e.data(), e.size())
			, mRows(e.rows())
			, mCols(e.cols())
		{}

		PxMatrix(u64 rows, u64 cols)
			: mOwning(new value_type[rows * cols])
			, mElements(mOwning.get(), rows * cols)
			, mRows(rows)
			, mCols(cols)
		{}


		PxMatrix(iterator ptr, u64 rows, u64 cols)
			: mElements(ptr, rows* cols)
			, mRows(rows)
			, mCols(cols)
		{}

		
		inline iterator operator[](u64 i) { return &mElements[i * mCols]; }

		
		inline const_iterator operator[](u64 i) const { return &mElements[i * mCols]; }
		
		
		inline auto size() const { return mRows; }

		
		inline PxMatrix subspan(u64 offset) {
			assert(mRows >= offset);
			auto count = mRows - offset;
			return MatrixView<value_type>(mElements.data() + offset * mCols, count, mCols);
		}

		
		inline PxMatrix<const value_type> subspan(u64 offset) const {
			assert(mRows >= offset);
			auto count = mRows - offset;
			return MatrixView<const value_type>(mElements.data() + offset * mCols, count, mCols);
		}
		
		inline PxMatrix subspan(u64 offset, u64 count) {
			assert(mRows >= offset);
			assert(count <= mRows - offset);
			return MatrixView<value_type>(mElements.data() + offset * mCols, count, mCols);
		}

		
		inline PxMatrix<const value_type> subspan(u64 offset, u64 count) const {
			assert(mRows >= offset);
			assert(count <= mRows - offset);
			return MatrixView<const value_type>(mElements.data() + offset * mCols, count, mCols);
		}

		
		inline void zerofill() { memset(mElements.data(), 0, mElements.size_bytes()); }

		
		
		struct Helper
		{
			
			using mut_value_type = std::remove_const_t<value_type>;
			using mut_iterator = mut_value_type*;

			
			u64 mCols = 0;

			
			
			std::array<mut_value_type, 2> zeroOneMask;
			Helper() {
				memset(&zeroOneMask[0], 0, sizeof(T));
				memset(&zeroOneMask[1], -1, sizeof(T));
			}

			Helper(const Helper&) = default;


			
			inline std::vector<value_type> newElement() { return std::vector<value_type>(mCols); }
			
			
			iterator asPtr(std::vector<value_type>& t) { return t.data(); }

			
			inline PxMatrix<mut_value_type> newVec(u64 size) { return { size, mCols }; }

			
			inline void assign(mut_iterator dst, const_iterator src) {
				memcpy(dst, src, sizeof(value_type) * mCols);
			}

			
			inline void add(mut_iterator dst, const_iterator src1) {
				for (u64 i = 0; i < mCols; ++i)
					dst[i] = dst[i] ^ src1[i];
			}

			
			inline void multAdd(mut_iterator dst, const_iterator src1, const block& m) {

				if constexpr (std::is_same<block, mut_value_type>::value)
					for (u64 i = 0; i < mCols; ++i)
						dst[i] = dst[i] ^ src1[i].gf128Mul(m);
				else
					throw std::runtime_error("the gf128 dense encoding is only implemented for block type. " LOCATION);
			}

			
			inline void multAdd(mut_iterator dst, const_iterator src1, const u8& bit) {

				assert(bit < 2);
				for (u64 i = 0; i < mCols; ++i)
					dst[i] = dst[i] ^ (src1[i] & zeroOneMask[bit]);
			}

			
			inline auto iterPlus(const_iterator p, u64 i) { return p + i * mCols; }

			
			inline auto iterPlus(mut_iterator p, u64 i) { return p + i * mCols; }

			
			inline void randomize(mut_iterator p, oc::PRNG& prng)
			{
				prng.get(p, mCols);
			}
		};

		
		Helper defaultHelper() const
		{
			Helper h ;
			h.mCols = mCols;
			return h;
		}
	};

}
