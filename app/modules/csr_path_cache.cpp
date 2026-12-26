// SPDX-License-Identifier: MIT
#include "csr_path_cache.h"
#include <algorithm>
#include <cassert>
#include <bit>
#include <new>
#include <cstddef>
#include <utility>
namespace turbo::perf_batch {
std::uint64_t CsrPathCache::Manhattan(CsrPoint a, CsrPoint b) noexcept {
    const auto x=std::int64_t(a.x)-b.x, y=std::int64_t(a.y)-b.y;
    return std::uint64_t(x<0?-x:x)+std::uint64_t(y<0?-y:y);
}
bool CsrPathCache::Later(const Item& a,const Item& b) noexcept {
    if(a.key!=b.key) return a.key>b.key;
    if(a.distance!=b.distance) return a.distance<b.distance;
    return a.node>b.node;
}
void CsrPathCache::Push(Side& s, Item i) { s.heap.push_back(i); std::push_heap(s.heap.begin(),s.heap.end(),Later); }
CsrPathCache::Item CsrPathCache::Pop(Side& s) {
    std::pop_heap(s.heap.begin(),s.heap.end(),Later); auto v=s.heap.back(); s.heap.pop_back(); return v;
}
// Four-way heap for the production search. A level touches neighboring
// children and halves the number of dependent parent traversals. Keep the
// independent binary std::heap Dijkstra reference unchanged.
void CsrPathCache::Push4(Side& s, Item value) {
    auto& heap=s.heap; auto i=heap.size(); heap.push_back(value);
    while(i) {
        const auto parent=(i-1)/4;
        if(!Later(heap[parent],value)) break;
        heap[i]=heap[parent]; i=parent;
    }
    heap[i]=value;
}
CsrPathCache::Item CsrPathCache::Pop4(Side& s) {
    auto& heap=s.heap; const auto top=heap.front(), last=heap.back(); heap.pop_back();
    const auto n=heap.size(); if(!n) return top;
    std::size_t i=0;
    while(i*4+1<n) {
        const auto first=i*4+1;
        auto child=first;
        if(first+1<n && Later(heap[child],heap[first+1])) child=first+1;
        if(first+2<n && Later(heap[child],heap[first+2])) child=first+2;
        if(first+3<n && Later(heap[child],heap[first+3])) child=first+3;
        if(!Later(last,heap[child])) break;
        heap[i]=heap[child]; i=child;
    }
    heap[i]=last;
    return top;
}
// Dial-style monotone ring for bounded nonnegative integer reduced costs.
// A 256-bucket window is strictly wider than every admitted edge increment
// (<=4*32 with a consistent balanced Manhattan potential; <=2*32 without).
// Equal-key order need not match the external game's tie-breaking convention.
void CsrPathCache::Side::ResetBuckets(std::uint64_t first_key) noexcept {
    bucket_nodes.clear(); bucket_heads.fill(kNoBucket);
    bucket_min=first_key; bucket_count=0; radix_nonempty=0;
}
template<CsrPathCache::QueueKind Q>
void CsrPathCache::Side::BucketPush(Item item) {
    assert(item.key>=bucket_min && bucket_nodes.size()<bucket_nodes.capacity());
    std::size_t bin;
    if constexpr(Q==QueueKind::radix) {
        bin=std::bit_width(item.key^bucket_min);
        if(bin)radix_nonempty|=std::uint64_t{1}<<(bin-1);
    } else {
        assert(item.key-bucket_min<kBucketSize);
        bin=std::size_t(item.key&(kBucketSize-1));
    }
    const auto index=static_cast<std::uint32_t>(bucket_nodes.size());
    bucket_nodes.push_back({item.key,item.distance,item.node,bucket_heads[bin]});
    bucket_heads[bin]=index; ++bucket_count;
}
template<CsrPathCache::QueueKind Q>
CsrPathCache::Item CsrPathCache::Side::BucketFront() noexcept {
    assert(bucket_count);
    std::size_t bin=0;
    if constexpr(Q==QueueKind::radix) {
        // Monotone radix heap: find the first nonempty differing-bit group,
        // move the floor to its smallest key and redistribute ONLY that group.
        // Every redistributed key moves to a strictly lower bit-width group.
        // Large fixed-point distances do not cause a linear empty-bin scan.
        if(bucket_heads[0]==kNoBucket) {
            assert(radix_nonempty);
            const auto group=std::size_t(std::countr_zero(radix_nonempty))+1;
            radix_nonempty&=radix_nonempty-1;
            auto i=bucket_heads[group];
            bucket_heads[group]=kNoBucket;
            auto minimum=bucket_nodes[i].key;
            for(auto j=bucket_nodes[i].next;j!=kNoBucket;j=bucket_nodes[j].next)
                minimum=std::min(minimum,bucket_nodes[j].key);
            bucket_min=minimum;
            while(i!=kNoBucket) {
                auto& node=bucket_nodes[i]; const auto next=node.next;
                const auto dst=std::size_t(std::bit_width(node.key^bucket_min));
                assert(dst<group);
                node.next=bucket_heads[dst];bucket_heads[dst]=i;
                if(dst)radix_nonempty|=std::uint64_t{1}<<(dst-1);
                i=next;
            }
        }
    } else {
        // No key alias: all queued keys occupy the current bounded window.
        while(bucket_heads[bucket_min&(kBucketSize-1)]==kNoBucket)++bucket_min;
        bin=std::size_t(bucket_min&(kBucketSize-1));
    }
    const auto& entry=bucket_nodes[bucket_heads[bin]];
    assert(entry.key==bucket_min);
    return {entry.key,entry.distance,entry.node};
}
template<CsrPathCache::QueueKind Q>
CsrPathCache::Item CsrPathCache::Side::BucketPop() noexcept {
    // A preceding BucketFront has already selected the current minimum.
    const auto bin=Q==QueueKind::radix?0u:std::size_t(bucket_min&(kBucketSize-1));
    auto& head=bucket_heads[bin];
    const auto entry=bucket_nodes[head];
    head=entry.next; --bucket_count;
    return {entry.key,entry.distance,entry.node};
}
bool CsrPathCache::Build(std::span<const CsrPoint> p,std::span<const CsrLink> edges) noexcept {
    if(p.empty() || p.size()>65536 || edges.size()>4194304) { *this={}; return false; }
    for(const auto e:edges) if(e.from>=p.size() || e.to>=p.size()) { *this={}; return false; }
    try {
    CsrPathCache next;
    next.geometry_=true; next.points_.assign(p.begin(),p.end());
    // Bound extra memory and avoid an unnecessary cold queue on tiny maps.
    const bool can_bucket=p.size()>=2048 && p.size()<=8192 && edges.size()<=32768;
    if(can_bucket)next.queue_kind_=std::all_of(edges.begin(),edges.end(),[](CsrLink e){return e.weight<=32;})
        ?QueueKind::dial:QueueKind::radix;
    for(auto& side:next.side_) {
        side.off.assign(p.size()+1,0); side.d.resize(p.size());
        side.arcs.resize(edges.size()); side.heap.reserve(edges.size()+1); side.parent.resize(p.size());
        if(can_bucket) side.bucket_nodes.reserve(edges.size()+1);
    }
    next.route_nodes_.resize(p.size()*next.routes_.size()); next.positions_.resize(p.size());
    // Geometry with fixed-point edge weights: derive the largest integer
    // multiplier certified by every nonzero geometric edge. Limit it so
    // even disconnected coordinate extremes and both frontier keys fit u64.
    constexpr auto max_geometry_scale=(UINT64_MAX/8)/(2ULL*UINT32_MAX);
    std::uint64_t scale=max_geometry_scale; bool saw_geometry=false;
    for(const auto e:edges) {
        ++next.side_[0].off[e.from+1]; ++next.side_[1].off[e.to+1];
        const auto d=Manhattan(p[e.from],p[e.to]);
        if(e.weight<d)next.geometry_=false;
        else if(d && next.geometry_) {
            scale=std::min<std::uint64_t>(scale,e.weight/d);
            saw_geometry=true;
        }
    }
    if(next.geometry_ && saw_geometry)next.heuristic_scale_=static_cast<std::uint32_t>(scale);
    for(auto& side:next.side_)
        for(std::size_t i=1;i<side.off.size();++i) side.off[i]+=side.off[i-1];
    auto f=next.side_[0].off, r=next.side_[1].off;
    for(const auto e:edges) {
        next.side_[0].arcs[f[e.from]++]={e.to,e.weight,e.move_mask};
        next.side_[1].arcs[r[e.to]++]={e.from,e.weight,e.move_mask};
    }
    *this=std::move(next); return true;
    } catch(const std::bad_alloc&) {
        *this={}; return false; // never retain the previous snapshot after a failed rebuild
    }
}
std::uint64_t CsrPathCache::ReferenceDistance(std::uint32_t src,std::uint32_t dst,std::uint32_t cls) {
    if(src>=points_.size() || dst>=points_.size() || cls>=32) return unreachable;
    auto& a=side_[0]; const auto mask=std::uint32_t{1}<<cls;
    // The independent Dijkstra does not pay for or maintain optimized-path marks.
    // Retire its modified scratch before the next optimized search.
    a.full_reset=true;
    a.heap.clear(); std::fill(a.d.begin(),a.d.end(),unreachable); a.d[src]=0; Push(a,{0,0,src});
    while(!a.heap.empty()) {
        auto q=Pop(a); if(q.distance!=a.d[q.node]) continue;
        if(q.node==dst) return q.distance;
        for(auto i=a.off[q.node];i<a.off[q.node+1];++i) {
            const auto e=a.arcs[i]; if(!(e.mask&mask)) continue;
            const auto nd=q.distance+e.weight;
            if(nd<a.d[e.to]) { a.d[e.to]=nd; Push(a,{nd,nd,e.to}); }
        }
    }
    return unreachable;
}
void CsrPathCache::Side::ResetPartial() noexcept {
    if(full_reset) {
        std::fill(d.begin(),d.end(),unreachable); changed.fill(0); full_reset=false;
        return;
    }
    const auto words=(d.size()+4095U)/4096U;
    for(std::size_t w=0;w<words;++w) {
        auto bits=std::exchange(changed[w],0);
        const auto base=w*4096U;
        if(bits==UINT64_MAX) { // dense pages keep ordinary streaming fills
            std::fill_n(d.data()+base,std::min<std::size_t>(4096U,d.size()-base),unreachable);
            continue;
        }
        while(bits) {
            const auto first=base+std::size_t(std::countr_zero(bits))*64U;
            std::fill_n(d.data()+first,std::min<std::size_t>(64U,d.size()-first),unreachable);
            bits&=bits-1;
        }
    }
}
template<bool WithParents>
std::uint64_t CsrPathCache::Search(std::uint32_t src,std::uint32_t dst,std::uint32_t cls) {
    if constexpr(WithParents) meeting_=src;
    if(src==dst) return 0;
    // Keep an uninstrumented full-clear specialization on small graphs.
    if(queue_kind_==QueueKind::dial)
        return points_.size()>=4096 ? SearchImpl<WithParents,true,QueueKind::dial>(src,dst,cls)
                                    : SearchImpl<WithParents,false,QueueKind::dial>(src,dst,cls);
    if(queue_kind_==QueueKind::radix)
        return points_.size()>=4096 ? SearchImpl<WithParents,true,QueueKind::radix>(src,dst,cls)
                                    : SearchImpl<WithParents,false,QueueKind::radix>(src,dst,cls);
    return points_.size()>=4096 ? SearchImpl<WithParents,true,QueueKind::heap>(src,dst,cls)
                                : SearchImpl<WithParents,false,QueueKind::heap>(src,dst,cls);
}
template<bool WithParents,bool PartialReset,CsrPathCache::QueueKind Q>
std::uint64_t CsrPathCache::SearchImpl(std::uint32_t src,std::uint32_t dst,std::uint32_t cls) {
    for(auto& a:side_) {
        a.heap.clear();
        if constexpr(PartialReset) a.ResetPartial();
        else std::fill(a.d.begin(),a.d.end(),unreachable);
    }
    const auto mask=std::uint32_t{1}<<cls;
    const auto source=points_[src], target=points_[dst];
    const auto scale=heuristic_scale_;
    const auto h=geometry_?Manhattan(source,target)*scale:0;
    if constexpr(Q!=QueueKind::heap) for(auto& a:side_) a.ResetBuckets(2*h);
    auto push=[](Side& a,Item v) {
        if constexpr(Q!=QueueKind::heap) a.BucketPush<Q>(v); else Push4(a,v);
    };
    auto empty=[](const Side& a) {
        if constexpr(Q!=QueueKind::heap) return a.bucket_count==0; else return a.heap.empty();
    };
    auto front=[](Side& a) {
        if constexpr(Q!=QueueKind::heap) return a.BucketFront<Q>(); else return a.heap.front();
    };
    auto pop=[](Side& a) {
        if constexpr(Q!=QueueKind::heap) return a.BucketPop<Q>(); else return Pop4(a);
    };
    auto projected=[](std::int32_t v,std::int32_t from,std::int32_t to) noexcept -> std::uint64_t {
        const auto lo=std::min(from,to), hi=std::max(from,to);
        const auto x=std::clamp(v,lo,hi);
        const auto delta=std::int64_t(x)-from;
        return std::uint64_t(delta<0?-delta:delta);
    };
    auto score=[&](unsigned dir,std::uint32_t v,std::uint64_t d) {
        if(!geometry_) return 2*d;
        // h + (Manhattan(v,target)-Manhattan(source,v)) =
        // 2*(h - progress); reverse uses 2*progress. Clamping each
        // coordinate to the closed source-target interval is exact even
        // for off-box positions and signed coordinate extrema.
        const auto p=points_[v];
        const auto progress=(projected(p.x,source.x,target.x)+projected(p.y,source.y,target.y))*scale;
        return 2*(d+(dir?progress:h-progress));
    };
    if constexpr(PartialReset) { side_[0].Mark(src); side_[1].Mark(dst); }
    side_[0].d[src]=side_[1].d[dst]=0;
    push(side_[0],{2*h,0,src}); push(side_[1],{2*h,0,dst});
    bool tie=false; auto best=unreachable;
    for(;;) {
        std::array<Item,2> heads{};
        for(unsigned dir=0;dir<2;++dir) {
            auto& a=side_[dir];
            while(!empty(a)) {
                const auto q=front(a);
                if(q.distance==a.d[q.node]) {heads[dir]=q; break;}
                (void)pop(a);
            }
        }
        if(empty(side_[0]) || empty(side_[1])) break;
        const auto fk=heads[0].key, bk=heads[1].key;
        if(best!=unreachable && fk+bk>=2*best+2*h) break;
        const unsigned dir=(fk==bk ? (tie=!tie) : bk<fk);
        auto& a=side_[dir]; auto& b=side_[1-dir]; auto q=pop(a);
        for(auto i=a.off[q.node];i<a.off[q.node+1];++i) {
            const auto e=a.arcs[i]; if(!(e.mask&mask)) continue;
            const auto nd=q.distance+e.weight;
            if(nd<a.d[e.to]) {
                if constexpr(PartialReset) a.Mark(e.to);
                if constexpr(WithParents) a.parent[e.to]=q.node;
                a.d[e.to]=nd; push(a,{score(dir,e.to,nd),nd,e.to});
                if(b.d[e.to]!=unreachable && nd+b.d[e.to]<best) {
                    best=nd+b.d[e.to];
                    if constexpr(WithParents) meeting_=e.to;
                }
            }
        }
    }
    return best;
}
CsrDistance CsrPathCache::Distance(std::uint32_t src,std::uint32_t dst,std::uint32_t cls,std::uint64_t epoch) {
    const bool cache=SetEpoch(epoch);
    if(src>=points_.size() || dst>=points_.size() || cls>=32) return {unreachable,false};
    auto& s=cache_[(src*31U+dst*11U+cls) & (cache_.size()-1)];
    if(cache && s.generation==generation_ && s.src==src && s.dst==dst && s.mode==cls) return {s.cost,true};
    const auto cost=Search<false>(src,dst,cls);
    if(cache) s={generation_,cost,src,dst,cls};
    return {cost,false};
}
bool CsrPathCache::SetEpoch(std::uint64_t epoch) noexcept {
    if(epoch!=epoch_) {
        epoch_=epoch;
        if(generation_==unreachable) exhausted_=true; else ++generation_;
    }
    return epoch && !exhausted_;
}
std::uint32_t CsrPathCache::Reconstruct(std::uint32_t src,std::uint32_t dst,
                                       std::span<std::uint32_t> seq) noexcept {
    const auto n=std::uint32_t(points_.size()); std::uint32_t count=0;
    for(auto v=meeting_;;) {
        if(v>=n || count>=n) return 0;
        seq[count++]=v; if(v==src) break;
        v=side_[0].parent[v];
    }
    std::reverse(seq.begin(),seq.begin()+count);
    // A previous call's positions are hints only. Validate the inverse
    // mapping against this call's live prefix; no O(vertices) marker clear.
    for(std::uint32_t i=0;i<count;++i) positions_[seq[i]]=i;
    auto v=meeting_;
    for(std::uint32_t steps=0; v!=dst; ++steps) {
        if(steps>=n || v>=n) return 0;
        v=side_[1].parent[v]; if(v>=n) return 0;
        const auto prev=positions_[v];
        if(prev<count && seq[prev]==v) {
            // The two trees may meet more than once at zero-cost ties.
            // Truncation invalidates the discarded suffix by the same prefix check.
            count=prev+1;
        } else {
            if(count>=n) return 0;
            positions_[v]=count; seq[count++]=v;
        }
    }
    return count;
}
CsrRoute CsrPathCache::Route(std::uint32_t src,std::uint32_t dst,std::uint32_t cls,
                            std::uint64_t epoch,std::span<std::uint32_t> out) {
    const bool cache=SetEpoch(epoch);
    if(src>=points_.size() || dst>=points_.size() || cls>=32) return {unreachable,0,false,false};
    const auto i=(src*31U+dst*11U+cls)&(routes_.size()-1);
    auto& r=routes_[i]; auto& key=r.key;
    const auto n=points_.size(); auto seq=std::span(route_nodes_).subspan(i*n,n);
    const bool hit=cache && key.generation==generation_ && key.src==src && key.dst==dst && key.mode==cls;
    if(!hit) {
        auto cost=Search<true>(src,dst,cls);
        r.count=cost==unreachable?0:Reconstruct(src,dst,seq);
        if(!r.count) cost=unreachable;
        key={cache?generation_:0,cost,src,dst,cls};
    }
    if(!r.count || out.size()<r.count) return {key.cost,r.count,false,hit};
    std::copy_n(seq.begin(),r.count,out.begin()); return {key.cost,r.count,true,hit};
}
} // namespace turbo::perf_batch
