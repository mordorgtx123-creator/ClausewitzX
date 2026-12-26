// SPDX-License-Identifier: MIT
#include "solo_policy.h"
#include "../flat_trigger_eval.h"
#include <new>
#include <algorithm>
#include <array>
#include <chrono>
#include <limits>

// CPU-only, one opaque worker per caller/worker thread. Nothing here inspects a
// game object, installs a callback, or assigns trust to a binding. The caller
// supplies the original computation and explicit, authoritative data tokens.
namespace turbo::solo {

struct alignas(64) TriggerPolicyWorker {
    EpochMemo<128, 64, 128> memo;
    std::uint64_t session{}, revision{};
    std::uint8_t edits{}, quiet{};
    bool trusted{}, storm{}, inside_original{};

    using Fn=std::uint8_t(void*);
    using Clock=std::chrono::steady_clock;
    Fn* cost_fn{};
    std::uint32_t warm{}, samples{}, direct_credit{};
    std::uint64_t clock_floor{};
    std::array<std::uint32_t,16> costs{};
    bool inexpensive{};
    std::array<std::uint64_t,3> block_costs{};
    std::uint32_t block_samples{}, block_credit{}, pending_block{};
    bool block_cheap{},confirm_direct{};
    std::uint8_t cheap_renewals{};
    // Only the original (never a reused result) runs during a direct lease.
    // Review after 64 Ki calls initially; repeated independent cheap
    // confirmations can extend to 128 Ki then 256 Ki, never indefinitely.
    static constexpr std::uint32_t kBaseBudget=64U*1024U, kCheapNs=64;
    static constexpr std::uint8_t kMaxRenewals=2;
    std::uint64_t lease_generation{1};
    void revoke_leases() noexcept { if(lease_generation!=UINT64_MAX) ++lease_generation; }
    TriggerPolicyWorker() {
        // Clock quantization makes a minimum of adjacent timestamps spuriously
        // zero on Windows. Estimate one read over blocks; preemption can affect
        // one block without permanently inflating the estimate.
        std::array<std::uint64_t,5> samples_ns{};
        for(auto& estimate:samples_ns) {
            const auto begin=Clock::now();
            for(unsigned i=0;i<127;++i) (void)Clock::now();
            const auto end=Clock::now();
            estimate=std::uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(end-begin).count())/128;
        }
        std::sort(samples_ns.begin(),samples_ns.end()); clock_floor=samples_ns[2];
    }
    void reset_scalar(bool warmed) noexcept {
        warm=warmed?256U:0U;samples=direct_credit=0;inexpensive=false;
    }
    void reset_cost() noexcept {
        revoke_leases(); reset_scalar(false);
        block_samples=block_credit=pending_block=0; block_cheap=confirm_direct=false; cheap_renewals=0;
    }
    void bind_cost(Fn& cb) noexcept {
        if(cost_fn==&cb) return;
        if(cost_fn) { memo={}; memo.set_state(session,revision); }
        cost_fn=&cb; reset_cost();
    }
    void record_cost(std::uint64_t elapsed) noexcept {
        const auto net=elapsed>clock_floor?elapsed-clock_floor:0;
        costs[samples++]=static_cast<std::uint32_t>(std::min<std::uint64_t>(net,UINT32_MAX));
        if(samples==costs.size()) {
            auto tmp=costs; std::sort(tmp.begin(),tmp.end());
            // Trim the two highest/lowest observations on each side so one
            // preemption cannot permanently classify a cheap callback as costly.
            std::uint64_t sum=0;
            for(std::size_t i=2;i+2<tmp.size();++i) sum+=tmp[i];
            inexpensive=sum<64U*(tmp.size()-4); direct_credit=8192;
        }
    }
    TriggerPolicyWorker(const TriggerPolicyWorker&)=delete;
    TriggerPolicyWorker& operator=(const TriggerPolicyWorker&)=delete;

    void advance(std::uint64_t s, std::uint64_t r) noexcept {
        if (trusted && s==session && r==revision) return; // identical notices cost no invalidations
        memo.set_state(s,r); // lazy O(1) stamps; never sweep the slot array
        if (!s || s<session) { if(trusted) revoke_leases(); trusted=false; pending_block=0; return; }
        if (s>session) {
            session=s; revision=r; trusted=r!=0; edits=quiet=0; storm=false; reset_cost();
            return;
        }
        if (!r || r<revision) { if(trusted) revoke_leases(); trusted=false; pending_block=0; return; }
        if (r==revision) return;
        revision=r;
        revoke_leases(); pending_block=0; // a measurement from the previous revision is no longer outstanding
        confirm_direct=false; cheap_renewals=0; block_credit=std::min(block_credit,kBaseBudget);
        if(block_samples<block_costs.size())block_samples=0; // never mix partial evidence across revisions
        // A bad/rolled-back token cannot rearm the same session.
        if (!trusted) return;
        quiet=0;
        if (edits<kBurst) ++edits;
        if (edits==kBurst) storm=true;
    }

    bool bypass_this_sample() noexcept {
        const bool skip=storm;
        if (quiet<kQuiet && ++quiet==kQuiet) { edits=0; storm=false; }
        return skip;
    }

private:
    // Repeated changes without 8 stable, admitted outer queries enter bypass.
    // After 8 such queries at the same revision, the ninth can probe again.
    static constexpr std::uint8_t kBurst=8, kQuiet=8;
};
static_assert(sizeof(TriggerPolicyWorker)<=4352, "one worker should fit close to 4 KiB");
static_assert(alignof(TriggerPolicyWorker)>=64);

// Only setup/teardown allocate. A setup failure is an ordinary direct call.
TriggerPolicyWorker* MakeTriggerPolicyWorker() noexcept {
    return new(std::nothrow) TriggerPolicyWorker{};
}
void FreeTriggerPolicyWorker(TriggerPolicyWorker* worker) noexcept { delete worker; }
std::size_t TriggerPolicyWorkerBytes() noexcept { return sizeof(TriggerPolicyWorker); }

void ObserveTriggerRevision(TriggerPolicyWorker* w, std::uint64_t session, std::uint64_t revision) noexcept {
    if (w) w->advance(session,revision);
}

Answer EvaluatePureTrigger(TriggerPolicyWorker* w, std::uint64_t session, std::uint64_t revision,
                           QueryKey k, Admission proof, std::uint8_t (&original)(void*), void* user) {
    if (!w) return {original(user),Route::direct};
    w->advance(session,revision); // even nested changes must invalidate an unfinished outer result
    if (w->inside_original) return {original(user),Route::nested};
    auto guarded_original=[&]() -> std::uint8_t {
        struct Reset { bool& busy; ~Reset(){busy=false;} };
        w->inside_original=true;
        const Reset reset{w->inside_original};
        return original(user);
    };
    if (!w->trusted || proof!=Admission::proven_pure || !k.expression_id || !k.scope_id || !k.kind)
        return {guarded_original(),Route::direct};
    w->bind_cost(original);
    if(w->pending_block)return {guarded_original(),Route::direct}; // keep the caller's measurement outstanding
    if(w->block_cheap && w->block_samples==w->block_costs.size()) {
        // A caller can switch from homogeneous blocks to single queries.
        // Debit their real calls, or an old cheap cost could live forever.
        if(w->block_credit){--w->block_credit;return {guarded_original(),Route::direct};}
        w->reset_cost();w->warm=256; // start measuring the new scalar workload immediately
    }
    if(w->inexpensive && w->direct_credit) {
        --w->direct_credit;
        return {guarded_original(),Route::direct};
    }
    if(w->inexpensive && !w->direct_credit) w->reset_scalar(true);
    if(!w->inexpensive && w->samples==w->costs.size()) {
        if(w->direct_credit) --w->direct_credit;
        else w->reset_scalar(true); // scalar sampling never revokes an independent bulk classification
    }
    if(w->warm<256) ++w->warm;
    else if(w->samples<w->costs.size()) {
        const auto start=TriggerPolicyWorker::Clock::now();
        const auto v=guarded_original();
        const auto end=TriggerPolicyWorker::Clock::now();
        if(w->trusted && w->session==session && w->revision==revision && w->cost_fn==&original)
            w->record_cost(std::uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(end-start).count()));
        return {v,Route::direct};
    }
    if (w->bypass_this_sample()) return {guarded_original(),Route::cooldown};
    // An invertible xor fold preserves complete 32-bit identities, but avoids
    // mapping every 128-spaced expression/scope ID into one direct-map slot.
    k.expression_id ^= k.expression_id >> 7;
    k.scope_id ^= k.scope_id >> 7;
    return w->memo.evaluate(k,proof,guarded_original);
}
std::uint32_t ReservePureDirectLease(TriggerPolicyWorker* w,std::uint64_t session,std::uint64_t revision,
                                    PureTriggerCallback& fn,PureDirectLease& lease) noexcept {
    lease.remaining_=0;
    if(!w || w->inside_original || !w->trusted || w->session!=session || w->revision!=revision ||
       w->cost_fn!=&fn || w->pending_block || w->block_samples!=w->block_costs.size() || !w->block_cheap ||
       w->lease_generation==UINT64_MAX)
        return 0;
    const auto grant=std::min(w->block_credit,4096U);
    if(grant<32) return 0;
    w->block_credit-=grant; lease.remaining_=grant; lease.owner_=w; lease.fn_=&fn;
    lease.session_=session; lease.revision_=revision; lease.generation_=&w->lease_generation; lease.issued_=w->lease_generation;
    return grant;
}
TriggerBlockRoute BeginPureTriggerBlock(TriggerPolicyWorker* w,std::uint64_t session,std::uint64_t revision,
    PureTriggerCallback& fn,std::uint32_t count) noexcept {
    if(!w || w->inside_original || count<32 || count>256) return TriggerBlockRoute::policy;
    // Most calls are already in a confirmed homogeneous batch. A lease is for
    // this exact function + revision and is bounded; do not touch memo/clock.
    if(w->trusted && w->session==session && w->revision==revision && w->cost_fn==&fn &&
       w->block_samples==w->block_costs.size() && w->block_credit>=count) {
        w->block_credit-=count;
        return w->block_cheap?TriggerBlockRoute::direct:TriggerBlockRoute::policy;
    }
    w->advance(session,revision);
    if(!w->trusted) return TriggerBlockRoute::policy;
    w->bind_cost(fn);
    if(w->pending_block) return TriggerBlockRoute::policy;
    if(w->block_samples==w->block_costs.size()) {
        if(w->block_credit>=count) {
            w->block_credit-=count;
            return w->block_cheap ? TriggerBlockRoute::direct : TriggerBlockRoute::policy;
        }
        // A short remaining budget cannot authorize a larger caller batch.
        // Old permits die before we measure; a cancelled test earns no credit.
        w->revoke_leases();w->block_credit=0;w->confirm_direct=w->block_cheap;
        if(!w->confirm_direct)w->block_samples=0;
    }
    w->pending_block=count;
    return TriggerBlockRoute::measure;
}
void EndPureTriggerBlock(TriggerPolicyWorker* w,std::uint64_t session,std::uint64_t revision,
    PureTriggerCallback& fn,std::uint32_t count,std::uint64_t ns) noexcept {
    if(!w || !count || w->cost_fn!=&fn || w->pending_block!=count || w->inside_original ||
       !w->trusted || w->session!=session || w->revision!=revision) return;
    w->pending_block=0;
    const auto average=ns/count;
    if(w->confirm_direct) {
        w->confirm_direct=false;
        if(average<TriggerPolicyWorker::kCheapNs) {
            // Keep the three original observations; this is one new real block,
            // not three manufactured samples. No second/third timer if stable.
            if(w->cheap_renewals<TriggerPolicyWorker::kMaxRenewals)++w->cheap_renewals;
            w->block_credit=TriggerPolicyWorker::kBaseBudget<<w->cheap_renewals;
            return;
        }
        // A slow reading may be preemption. Require two further real blocks
        // before selecting caching; the first real reading goes into slot zero.
        w->block_samples=0;w->block_cheap=false;w->cheap_renewals=0;
    }
    if(w->block_samples>=w->block_costs.size()) return;
    w->block_costs[w->block_samples++]=average;
    if(w->block_samples==w->block_costs.size()) {
        // A pause raises elapsed time; it cannot make a callback look faster.
        // Require all three complete measured blocks to support caching.
        // Smaller inputs and uncertain evidence continue through the original.
        w->block_cheap=*std::min_element(w->block_costs.begin(),w->block_costs.end())<TriggerPolicyWorker::kCheapNs;
        w->block_credit=TriggerPolicyWorker::kBaseBudget;
    }
}
void CancelPureTriggerBlock(TriggerPolicyWorker* w,std::uint64_t session,std::uint64_t revision,
    PureTriggerCallback& fn) noexcept {
    if(w && w->session==session && w->revision==revision && w->cost_fn==&fn) w->pending_block=0;
}
// Cheap homogeneous batches can select the original callback once, rather
// than paying a per-element wrapper. Bounded grants allow fresh cost samples.
// A grant never permits skipping a callback, even when revisions change.
std::uint32_t GrantDirectTriggerCalls(TriggerPolicyWorker* w,std::uint64_t session,std::uint64_t revision,
    std::uint8_t (&fn)(void*),std::uint32_t requested) noexcept {
    if(!w || w->inside_original || !w->trusted || w->session!=session || w->revision!=revision ||
       w->cost_fn!=&fn) return 0;
    if(w->block_samples==w->block_costs.size()) {
        if(!w->block_cheap) return 0;
        const auto grant=std::min({requested,256U,w->block_credit}); w->block_credit-=grant; return grant;
    }
    if(!w->inexpensive || !w->direct_credit) return 0;
    const auto grant=std::min({requested,256U,w->direct_credit});
    w->direct_credit-=grant; return grant;
}
#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
// Deterministic policy transitions only. These durations never enter a benchmark.
bool TestBoundedTriggerLeases() noexcept {
    TriggerPolicyWorker w; PureDirectLease permit;
    auto& cb=*+[](void* p)->std::uint8_t {return *static_cast<std::uint8_t*>(p);};
    auto& other=*+[](void* p)->std::uint8_t {return static_cast<std::uint8_t>(!*static_cast<std::uint8_t*>(p));};
    using R=TriggerBlockRoute;
    const auto begin=[&]{return BeginPureTriggerBlock(&w,2,7,cb,256);};
    const auto end=[&](std::uint64_t ns){EndPureTriggerBlock(&w,2,7,cb,256,256*ns);};
    for(unsigned i=0;i<3;++i){if(begin()!=R::measure)return false;end(12);}
    const auto drain=[&](unsigned budget){
        for(unsigned used=0;used<budget;used+=256)if(begin()!=R::direct)return false;
        return begin()==R::measure;
    };
    if(!drain(65536))return false;
    CancelPureTriggerBlock(&w,2,7,cb);
    if(begin()!=R::measure)return false;
    end(12);
    if(!drain(131072))return false;
    end(12);
    if(!drain(262144))return false;
    end(12);
    if(!drain(262144))return false; // stable does not grow without bound
    end(256);
    for(unsigned i=0;i<2;++i){if(begin()!=R::measure)return false;end(256);}
    if(begin()!=R::policy)return false;
    // A changed callback must start a fresh calibration. Wrong size consumes
    // nothing; wrong owner/callback/session/revision invalidates the whole lease.
    for(unsigned i=0;i<3;++i){
        if(BeginPureTriggerBlock(&w,2,7,other,256)!=R::measure)return false;
        EndPureTriggerBlock(&w,2,7,other,256,256*12);
    }
    const auto grant=[&]{return ReservePureDirectLease(&w,2,7,other,permit)>=256;};
    if(!grant() || permit.Take(&w,2,7,other,31) || permit.Take(&w,2,7,other,257) ||
       !permit.Take(&w,2,7,other,256))return false;
    if(permit.Take(nullptr,2,7,other,64) || permit.Take(&w,2,7,other,64))return false;
    if(!grant() || permit.Take(&w,2,7,cb,64) || permit.Take(&w,2,7,other,64))return false;
    if(!grant() || permit.Take(&w,1,7,other,64) || permit.Take(&w,2,7,other,64))return false;
    if(!grant() || permit.Take(&w,2,6,other,64) || permit.Take(&w,2,7,other,64))return false;
    if(!grant())return false;
    ObserveTriggerRevision(&w,2,8);
    if(permit.Take(&w,2,7,other,64) || permit.Take(&w,2,8,other,64))return false;
    const auto classify=[&](std::uint64_t session,std::uint64_t per_call){
        for(unsigned i=0;i<3;++i){
            if(BeginPureTriggerBlock(&w,session,1,cb,256)!=R::measure)return false;
            EndPureTriggerBlock(&w,session,1,cb,256,256*per_call);
        }
        return true;
    };
    std::uint8_t input=53;
    const auto scalar=[&](std::uint64_t session){return EvaluatePureTrigger(&w,session,1,{1,2,1},Admission::proven_pure,cb,&input);};
    if(!classify(3,12))return false;
    for(unsigned i=0;i<=65536;++i){const auto x=scalar(3);if(x.value!=input||x.route!=Route::direct)return false;}
    if(BeginPureTriggerBlock(&w,3,1,cb,256)!=R::measure)return false; // exhausted by single calls
    CancelPureTriggerBlock(&w,3,1,cb);
    if(!classify(4,256))return false;
    for(unsigned i=0;i<256;++i)if(scalar(4).value!=input)return false;
    const auto real=scalar(4); // heavy batch evidence cannot prevent a real scalar recalibration either
    return real.route==Route::direct && real.value==input;
}
#endif
} // namespace turbo::solo
#include "mod_trigger_v2.inl"
