// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>
namespace turbo::perf_batch {
enum class BoolOp : std::uint8_t { leaf, all, any, invert };
struct BoolNode {
    BoolOp op; std::uint32_t a{}, b{}; // leaf: a is the input slot; invert: a is the child
    std::uint16_t estimated_cost{1}, true_permille{500};
};
class FlatTriggerEval {
public:
    // Only immutable Boolean inputs. Never reorder effectful callbacks.
    // A real tree is required (no cycles or shared nodes); depth <= 128.
    bool Compile(std::span<const BoolNode>, std::uint32_t root) noexcept;
    // Strict source-order compilation: preserves left-to-right short-circuit
    // evaluation order without cost-based child reordering.
    bool CompileOrdered(std::span<const BoolNode>, std::uint32_t root) noexcept;
    bool Eval(std::span<const std::uint8_t> values, bool& result) const noexcept;
    std::size_t Instructions() const noexcept { return code_.size(); }
    std::uint32_t InputCount() const noexcept { return input_count_; }
private:
    bool CompileImpl(std::span<const BoolNode>, std::uint32_t root, bool allow_reorder) noexcept;
    struct Inst { std::uint32_t slot, yes, no; };
    std::vector<Inst> code_;
    std::uint32_t entry_{}, input_count_{};
};

// Safe flattening adapter with bounded cache, purity gating, and bypass telemetry.
// Any impure, cyclic, over-depth (>128), or unknown node fails closed to bypass.
class FlatTriggerAdapter {
public:
    static constexpr std::size_t kMaxTrees = 128;
    struct Stats {
        std::uint64_t flattened_trees{};
        std::uint64_t flat_evals{};
        std::uint64_t flat_bypasses{};
    };
    bool RegisterPureTree(std::uint64_t tree_id, std::span<const BoolNode> nodes,
                          std::uint32_t root, bool all_leaves_pure, bool order_independent) noexcept;
    bool TryEval(std::uint64_t tree_id, std::span<const std::uint8_t> leaf_values, bool& out_result) noexcept;
    void Clear() noexcept;
    Stats GetStats() const noexcept { return stats_; }
private:
    struct Entry {
        std::uint64_t id{};
        bool valid{};
        FlatTriggerEval compiled;
    };
    std::array<Entry, kMaxTrees> table_{};
    Stats stats_{};
};
struct SupplyConnection { std::uint32_t a,b; };
class DirtySupplyComponents;
struct ComponentTicket {
    std::uint32_t id{}; std::uint64_t era{}, revision{}, fingerprint{};
    const DirtySupplyComponents* owner{}; // completion may only target its originating live graph
};
class DirtySupplyComponents {
public:
    // Tickets identify this live coordinator; replace its topology only through Build().
    DirtySupplyComponents()=default;
    DirtySupplyComponents(const DirtySupplyComponents&)=delete;
    DirtySupplyComponents& operator=(const DirtySupplyComponents&)=delete;
    DirtySupplyComponents(DirtySupplyComponents&&)=delete;
    DirtySupplyComponents& operator=(DirtySupplyComponents&&)=delete;
    // A connection groups its two ends even if flow is one-way. Rebuild when
    // topology changes. Components and tickets are owned by one coordinator.
    bool Build(std::size_t nodes,std::span<const SupplyConnection>);
    bool Observe(std::uint32_t node,std::uint64_t authoritative_version) noexcept;
    // O(number returned), in deterministic first-dirtied order. Unreturned
    // tickets stay dirty if output is small. Tickets belong to this instance.
    std::size_t Collect(std::span<ComponentTicket> out) const noexcept;
    bool Commit(ComponentTicket) noexcept; // stale work cannot clear a newer change
    std::size_t Count() const noexcept { return states_.size(); }
    // Stable ascending members for this component; safe for parallel read-only
    // use until the next Build or destruction. Coordinator owns ticket commits.
    std::span<const std::uint32_t> Members(std::uint32_t component) const noexcept;
private:
    static constexpr std::uint32_t none = UINT32_MAX;
    struct State { std::uint64_t revision{1}, fingerprint{}; std::uint32_t prev{none}, next{none}; bool dirty{true}, saturated{}; };
    std::uint32_t head_{none}, tail_{none};
    std::vector<std::uint32_t> group_, member_offsets_, member_ids_;
    std::vector<std::uint64_t> versions_;
    std::vector<State> states_;
    std::uint64_t era_{};
};
} // namespace turbo::perf_batch

namespace turbo::solo {
// Homogeneous, proven-pure callbacks. One worker, one revision. A direct
// or measure result means call the ORIGINAL batch, exactly once, in order.
// No timing of individual elements, no speculative callbacks. Keep batches
// of 32..256 bounded; larger inputs can be split by the owning caller.
struct TriggerPolicyWorker;
using PureTriggerCallback=std::uint8_t(void*);
// Optional caller-owned permit for consecutive homogeneous blocks, not for
// skipping work. Each admitted call still executes the original callback.
// A permit borrows at most 4096 calls from an already calibrated, bounded
// budget. Present the same live worker, callback and revision at every use;
// discard before destroying the worker. No hot atomics, timers or allocations.
class PureDirectLease {
public:
    PureDirectLease()=default;
    PureDirectLease(const PureDirectLease&)=delete;
    PureDirectLease& operator=(const PureDirectLease&)=delete;
    bool Take(TriggerPolicyWorker* w,std::uint64_t session,std::uint64_t revision,
              PureTriggerCallback& fn,std::uint32_t count) noexcept {
        // A spent permit reads no borrowed state. Check the owner before
        // dereferencing its generation, without an indexed sentinel load.
        if(!remaining_)return false;
        if(w!=owner_) [[unlikely]] {remaining_=0;return false;}
        const auto mismatch=(session^session_) | (revision^revision_) | (*generation_^issued_) |
                            static_cast<std::uint64_t>(&fn!=fn_);
        const bool valid_count=(count-32U<=224U) & (count<=remaining_);
        if((mismatch==0) & valid_count) [[likely]] {remaining_-=count;return true;}
        if(mismatch)remaining_=0; // a bad size alone does not spend or revoke credit
        return false;
    }
private:
    friend std::uint32_t ReservePureDirectLease(TriggerPolicyWorker*,std::uint64_t,std::uint64_t,
                                  PureTriggerCallback&,PureDirectLease&) noexcept;
    TriggerPolicyWorker* owner_{}; PureTriggerCallback* fn_{};
    std::uint64_t session_{},revision_{},issued_{};
    const std::uint64_t* generation_{};
    std::uint32_t remaining_{};
};
std::uint32_t ReservePureDirectLease(TriggerPolicyWorker*,std::uint64_t session,std::uint64_t revision,
                                  PureTriggerCallback&,PureDirectLease&) noexcept;
enum class TriggerBlockRoute : std::uint8_t { policy, direct, measure };
TriggerBlockRoute BeginPureTriggerBlock(TriggerPolicyWorker*, std::uint64_t session,
    std::uint64_t revision, PureTriggerCallback&, std::uint32_t count) noexcept;
void EndPureTriggerBlock(TriggerPolicyWorker*, std::uint64_t session,
    std::uint64_t revision, PureTriggerCallback&, std::uint32_t count, std::uint64_t elapsed_ns) noexcept;
// Pair a failed/throwing direct batch with Cancel instead of reporting a
// fictitious elapsed time. The owner serializes begin/end/cancel.
void CancelPureTriggerBlock(TriggerPolicyWorker*, std::uint64_t session,
    std::uint64_t revision, PureTriggerCallback&) noexcept;
} // namespace turbo::solo
