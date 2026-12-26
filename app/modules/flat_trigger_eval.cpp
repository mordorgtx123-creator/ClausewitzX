// SPDX-License-Identifier: MIT
#include "flat_trigger_eval.h"
#include <algorithm>
#include <bit>
#include <limits>
#include <numeric>
#include <new>
#include <utility>
namespace turbo::perf_batch {
namespace {
constexpr auto yes=std::numeric_limits<std::uint32_t>::max(), no=yes-1;
}
bool FlatTriggerEval::Compile(std::span<const BoolNode> nodes,std::uint32_t root) noexcept {
    return CompileImpl(nodes, root, true);
}
bool FlatTriggerEval::CompileOrdered(std::span<const BoolNode> nodes,std::uint32_t root) noexcept {
    return CompileImpl(nodes, root, false);
}
bool FlatTriggerEval::CompileImpl(std::span<const BoolNode> nodes,std::uint32_t root,bool allow_reorder) noexcept {
    code_.clear(); entry_=input_count_=0;
    if(nodes.empty() || nodes.size()>65536 || root>=nodes.size()) return false;
    try {
    std::vector<std::uint8_t> seen(nodes.size());
    code_.reserve(nodes.size()); bool valid=true;
    auto emit=[&](auto&& self,std::uint32_t id,std::uint32_t t,std::uint32_t f,unsigned depth)->std::uint32_t {
        if(!valid || id>=nodes.size() || depth>128 || seen[id]) { valid=false; return no; }
        seen[id]=1; const auto n=nodes[id];
        if(!n.estimated_cost || n.true_permille>1000) { valid=false; return no; }
        if(n.op==BoolOp::leaf) {
            if(n.a>=65536) { valid=false; return no; }
            input_count_=std::max(input_count_,n.a+1);
            code_.push_back({n.a,t,f}); return std::uint32_t(code_.size()-1);
        }
        if(n.op==BoolOp::invert) return self(self,n.a,f,t,depth+1);
        const bool all=n.op==BoolOp::all;
        if((!all && n.op!=BoolOp::any) || n.a>=nodes.size() || n.b>=nodes.size()) { valid=false; return no; }
        auto a=n.a,b=n.b;
        if(allow_reorder) {
            const auto stop=[&](const BoolNode& x)->std::uint32_t { return all?1000U-x.true_permille:x.true_permille; };
            // Choose lower cost per expected short circuit; ties preserve source order.
            if(std::uint32_t(nodes[a].estimated_cost)*stop(nodes[b]) >
               std::uint32_t(nodes[b].estimated_cost)*stop(nodes[a])) std::swap(a,b);
        }
        const auto next=self(self,b,t,f,depth+1);
        return all?self(self,a,next,f,depth+1):self(self,a,t,next,depth+1);
    };
    entry_=emit(emit,root,yes,no,0);
    if(!valid || std::find(seen.begin(),seen.end(),std::uint8_t{0})!=seen.end()) { code_.clear(); input_count_=0; return false; }
    return true;
    } catch(const std::bad_alloc&) {
        code_.clear(); entry_=input_count_=0; return false;
    }
}
bool FlatTriggerEval::Eval(std::span<const std::uint8_t> v,bool& result) const noexcept {
    if(code_.empty() || v.size()<input_count_) return false;
    auto pc=entry_;
    while(pc<no) { const auto& i=code_[pc]; pc=v[i.slot]?i.yes:i.no; }
    result=pc==yes; return true;
}
bool FlatTriggerAdapter::RegisterPureTree(std::uint64_t tree_id, std::span<const BoolNode> nodes,
                                          std::uint32_t root, bool all_leaves_pure, bool order_independent) noexcept {
    if(!tree_id) { ++stats_.flat_bypasses; return false; }
    const std::size_t slot = static_cast<std::size_t>((tree_id ^ (tree_id >> 17U) ^ (tree_id >> 33U)) & (kMaxTrees - 1U));
    auto reject=[&]() noexcept {
        // A failed replacement revokes the previous program of this ID.
        // An unrelated colliding ID is not affected by the failed attempt.
        if(table_[slot].valid && table_[slot].id==tree_id)table_[slot]=Entry{};
        ++stats_.flat_bypasses;
        return false;
    };
    if(!all_leaves_pure || nodes.empty())return reject();
    FlatTriggerEval candidate;
    const bool ok = order_independent ? candidate.Compile(nodes, root) : candidate.CompileOrdered(nodes, root);
    if(!ok)return reject();
    const bool was_new = !table_[slot].valid || table_[slot].id != tree_id;
    table_[slot].id = tree_id;
    table_[slot].valid = true;
    table_[slot].compiled = std::move(candidate);
    if(was_new) ++stats_.flattened_trees;
    return true;
}
bool FlatTriggerAdapter::TryEval(std::uint64_t tree_id, std::span<const std::uint8_t> leaf_values, bool& out_result) noexcept {
    if(!tree_id) { ++stats_.flat_bypasses; return false; }
    const std::size_t slot = static_cast<std::size_t>((tree_id ^ (tree_id >> 17U) ^ (tree_id >> 33U)) & (kMaxTrees - 1U));
    const auto& e = table_[slot];
    if(!e.valid || e.id != tree_id || !e.compiled.Eval(leaf_values, out_result)) {
        ++stats_.flat_bypasses;
        return false;
    }
    ++stats_.flat_evals;
    return true;
}
void FlatTriggerAdapter::Clear() noexcept {
    for(auto& e:table_)e=Entry{}; // Cold reset also releases obsolete compiled storage.
    stats_ = {};
}
bool DirtySupplyComponents::Build(std::size_t nodes,std::span<const SupplyConnection> edges) {
    const auto old_era=era_;
    group_.clear(); states_.clear(); versions_.clear(); member_offsets_.clear(); member_ids_.clear(); head_=tail_=none;
    if(old_era==std::numeric_limits<std::uint64_t>::max()) return false;
    ++era_; // also invalidates all outstanding tickets after a rejected rebuild
    if(nodes>1048576) return false;
    for(const auto e:edges) if(e.a>=nodes || e.b>=nodes) return false;
    try {
    std::vector<std::uint32_t> parent(nodes), sizes(nodes,1), ids(nodes,yes);
    std::iota(parent.begin(),parent.end(),0U);
    auto root=[&](std::uint32_t x) {
        while(x!=parent[x]) { parent[x]=parent[parent[x]]; x=parent[x]; } return x;
    };
    for(const auto e:edges) {
        auto a=root(e.a), b=root(e.b);
        if(a!=b) { if(sizes[a]<sizes[b]) std::swap(a,b); parent[b]=a; sizes[a]+=sizes[b]; }
    }
    group_.resize(nodes); versions_.assign(nodes,0);
    for(std::uint32_t i=0;i<nodes;++i) {
        auto& c=ids[root(i)];
        if(c==yes) { c=std::uint32_t(states_.size()); states_.emplace_back(); }
        group_[i]=c;
    }
    member_offsets_.assign(states_.size()+1,0); member_ids_.resize(nodes);
    for(const auto g:group_) ++member_offsets_[g+1];
    for(std::size_t i=1;i<member_offsets_.size();++i) member_offsets_[i]+=member_offsets_[i-1];
    auto write=member_offsets_;
    for(std::uint32_t node=0;node<nodes;++node) member_ids_[write[group_[node]]++]=node;
    if(!states_.empty()) {
        head_=0; tail_=std::uint32_t(states_.size()-1);
        for(std::uint32_t i=0;i<states_.size();++i) {
            states_[i].prev=i?i-1:none; states_[i].next=(i==tail_)?none:i+1;
        }
    }
    return true;
    } catch(const std::bad_alloc&) {
        group_.clear(); states_.clear(); versions_.clear(); member_offsets_.clear(); member_ids_.clear();
        head_=tail_=none; return false;
    }
}
std::span<const std::uint32_t> DirtySupplyComponents::Members(std::uint32_t id) const noexcept {
    if(member_offsets_.empty() || id>=member_offsets_.size()-1) return {};
    return std::span(member_ids_).subspan(member_offsets_[id],member_offsets_[id+1]-member_offsets_[id]);
}
bool DirtySupplyComponents::Observe(std::uint32_t node,std::uint64_t version) noexcept {
    if(node>=group_.size()) return false;
    auto& old=versions_[node]; if(old==version) return true;
    const auto id=group_[node]; auto& s=states_[id];
    if(!s.dirty) {
        s.prev=tail_; s.next=none;
        if(tail_!=none) states_[tail_].next=id; else head_=id;
        tail_=id;
    }
    // Fingerprint is diagnostic. Dirty admission uses an exact version change,
    // never digest equality, even if a component returns to its former values.
    s.fingerprint^=std::rotl(old^version,int(node%64U)); old=version; s.dirty=true;
    if(s.revision==std::numeric_limits<std::uint64_t>::max()) s.saturated=true;
    else ++s.revision;
    return true;
}
std::size_t DirtySupplyComponents::Collect(std::span<ComponentTicket> out) const noexcept {
    std::size_t n=0;
    for(auto id=head_;id<states_.size() && n<out.size();id=states_[id].next) {
        const auto& s=states_[id]; out[n++]={id,era_,s.revision,s.fingerprint,this};
    }
    return n;
}
bool DirtySupplyComponents::Commit(ComponentTicket t) noexcept {
    if(t.owner!=this || t.id>=states_.size() || t.era!=era_) return false;
    auto& s=states_[t.id];
    if(!s.dirty || s.saturated || t.revision!=s.revision || t.fingerprint!=s.fingerprint) return false;
    if(s.prev!=none) states_[s.prev].next=s.next; else head_=s.next;
    if(s.next!=none) states_[s.next].prev=s.prev; else tail_=s.prev;
    s.prev=s.next=none; s.dirty=false; return true;
}
} // namespace turbo::perf_batch
