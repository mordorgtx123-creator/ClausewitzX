// SPDX-License-Identifier: MIT
#include "supply_visit_filter.h"
#include <bit>
#include <limits>

namespace turbo::perf_batch {
namespace {
// Tags are private storage; input is a disjoint caller-owned ID range. Keep
// stores in original order (duplicates can straddle lanes). Independent
// accumulators avoid an integer reduction dependency for the whole batch.
#if defined(_MSC_VER)
#define TURBO_VISIT_RESTRICT __restrict
#elif defined(__GNUC__) || defined(__clang__)
#define TURBO_VISIT_RESTRICT __restrict__
#else
#define TURBO_VISIT_RESTRICT
#endif
VisitBatch AddDense(std::uint8_t* TURBO_VISIT_RESTRICT tags,std::uint8_t epoch,
                    const std::uint32_t* TURBO_VISIT_RESTRICT ids,std::size_t n) noexcept {
    std::size_t hit0=0,hit1=0,hit2=0,hit3=0,bad=0;
    auto mark=[&](std::uint32_t id,std::size_t& count) {
        if(id>=SupplyVisitFilter::capacity) { ++bad; return; }
        count+=tags[id]!=epoch;
        tags[id]=epoch;
    };
    std::size_t i=0;
    for(;n-i>=4;i+=4) {
        const auto a=ids[i], b=ids[i+1], c=ids[i+2], d=ids[i+3];
        mark(a,hit0); mark(b,hit1); mark(c,hit2); mark(d,hit3);
    }
    for(;i<n;++i) mark(ids[i],hit0);
    return {hit0+hit1+hit2+hit3,bad};
}
#undef TURBO_VISIT_RESTRICT
}
void SupplyVisitFilter::NextPass() noexcept {
    fresh_=true; dense_=false;
    if(generation_==std::numeric_limits<std::uint8_t>::max()) {
        stamps_.fill(0); generation_=1;
    } else ++generation_;
}
Visit SupplyVisitFilter::Mark(std::uint32_t node) noexcept {
    if(node>=capacity) return Visit::out_of_range;
    fresh_=false;
    if(dense_) {
        auto& tag=(*dense_tags_)[node];
        const bool first=tag!=dense_epoch_; tag=dense_epoch_;
        return first?Visit::first:Visit::duplicate;
    }
    const auto w=std::size_t(node>>6U);
    const auto bit=std::uint64_t{1}<<(node&63U);
    if(stamps_[w]!=generation_) {
        stamps_[w]=generation_; bits_[w]=bit; return Visit::first;
    }
    const auto old=bits_[w]; bits_[w]=old|bit;
    return (old&bit)==0?Visit::first:Visit::duplicate;
}
bool SupplyVisitFilter::Contains(std::uint32_t node) const noexcept {
    if(node>=capacity) return false;
    if(dense_) return (*dense_tags_)[node]==dense_epoch_;
    const auto w=std::size_t(node>>6U);
    return stamps_[w]==generation_ && (bits_[w]&(std::uint64_t{1}<<(node&63U)))!=0;
}
VisitBatch SupplyVisitFilter::Add(std::span<const std::uint32_t> nodes) noexcept {
    if(!dense_ && nodes.size()>sparse_limit) {
        if(!dense_tags_) { dense_tags_.emplace(); dense_epoch_=1; }
        else if(dense_epoch_==std::numeric_limits<std::uint8_t>::max()) {
            dense_tags_->fill(0); dense_epoch_=1;
        } else ++dense_epoch_;
        if(!fresh_) {
            // Conversion is required only if this same pass already marked
            // sparse IDs; mixed API calls must never turn duplicates into firsts.
            for(std::size_t w=0;w<words;++w) if(stamps_[w]==generation_) {
                auto set=bits_[w];
                while(set) {
                    const auto bit=std::countr_zero(set);
                    (*dense_tags_)[w*64+std::size_t(bit)]=dense_epoch_;
                    set&=set-1;
                }
            }
        }
        fresh_=false; dense_=true;
    }
    if(dense_) return AddDense(dense_tags_->data(),dense_epoch_,nodes.data(),nodes.size());
    VisitBatch result;
    for(const auto node:nodes) {
        const auto v=Mark(node);
        result.first+=v==Visit::first; result.invalid+=v==Visit::out_of_range;
    }
    return result;
}
} // namespace turbo::perf_batch
