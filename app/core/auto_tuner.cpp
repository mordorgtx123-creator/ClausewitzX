// SPDX-License-Identifier: MIT
#include "auto_tuner.h"
#include "process_lifetime.h"
#include "auto_repair.h"
#include "json_mini.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <optional>

namespace turbo::tune {
namespace {
using J=json::Value;
using Clock=std::chrono::steady_clock;
bool Bounded(const std::string& s,std::size_t n){return s.size()<=n&&s.find('\0')==s.npos;}
bool Valid(const Status& s){
    const bool known=s.state=="idle"||s.state=="starting"||s.state=="running"||s.state=="completed"||
        s.state=="cancelled"||s.state=="failed"||s.state=="interrupted"||s.state=="incomplete";
    return known&&Bounded(s.state,32)&&Bounded(s.current_case,128)&&Bounded(s.best_preset,64)&&
        Bounded(s.summary,2048)&&Bounded(s.updated_utc,64)&&s.total_stages<=1000&&s.stage<=s.total_stages&&
        s.target_days<=1000000&&s.day<=1000000&&(!s.target_days||s.day<=s.target_days)&&
        s.eta_seconds<=31536000&&s.recommended_batch<=1048576;
}
bool Number(const J& j,const char* key,unsigned& out,bool optional=false){
    auto* a=j.Get(key);if(!a){if(optional){out=0;return true;}return false;}
    if(a->type==J::Type::Int&&a->i>=0&&a->i<=31536000){out=static_cast<unsigned>(a->i);return true;}
    if(a->type==J::Type::Double&&std::isfinite(a->d)&&a->d>=0&&a->d<=31536000&&std::trunc(a->d)==a->d){
        out=static_cast<unsigned>(a->d);return true;}
    return false;
}
bool Text(const J& j,const char* key,std::string& r){const auto* a=j.Get(key);if(!a||!a->IsString())return false;r=a->s;return true;}
#if defined(_MSC_VER)
#define TURBO_NOINLINE __declspec(noinline)
#elif defined(__GNUC__)
#define TURBO_NOINLINE __attribute__((noinline))
#else
#define TURBO_NOINLINE
#endif
// Unsigned arithmetic is intentional. Both routines implement exactly the
// same reduction; the candidate breaks dependency chains into four lanes.
using Kernel=uint32_t(*)(const uint32_t*,unsigned,uint32_t) noexcept;
TURBO_NOINLINE uint32_t Scalar(const uint32_t* a,unsigned n,uint32_t salt) noexcept {
    uint32_t v=0;for(unsigned i=0;i<n;++i)v+=(a[i]^salt)*0x9e3779b1u;return v;
}
TURBO_NOINLINE uint32_t FourLane(const uint32_t* a,unsigned n,uint32_t salt) noexcept {
    uint32_t a0=0,a1=0,a2=0,a3=0;unsigned i=0;
    for(;i+3<n;i+=4){a0+=(a[i]^salt)*0x9e3779b1u;a1+=(a[i+1]^salt)*0x9e3779b1u;
        a2+=(a[i+2]^salt)*0x9e3779b1u;a3+=(a[i+3]^salt)*0x9e3779b1u;}
    for(;i<n;++i)a0+=(a[i]^salt)*0x9e3779b1u;
    return a0+a1+a2+a3;
}
#undef TURBO_NOINLINE
struct Sample{uint64_t check{};double ns{};};
Sample Measure(Kernel kernel,const uint32_t* ptr,unsigned n,uint32_t seed){
    constexpr unsigned reps=128;
    const auto t=Clock::now();uint64_t digest=0;
    std::atomic_signal_fence(std::memory_order_seq_cst);
    for(unsigned i=0;i<reps;++i)digest=digest*131u+kernel(ptr,n,seed+i);
    std::atomic_signal_fence(std::memory_order_seq_cst);
    const auto elapsed=std::chrono::duration<double,std::nano>(Clock::now()-t).count();
    return {digest,elapsed/reps};
}
}
namespace {
bool DecodeStatus(std::string raw,Status& out){
    J j;
    if(raw.starts_with("\xef\xbb\xbf"))raw.erase(0,3);
    if(!health::detail::ParseObject(raw,j))return false;
    Status s;
    if(!Text(j,"state",s.state)||!Text(j,"current_case",s.current_case)||!Text(j,"best_preset",s.best_preset)||
       !Text(j,"summary",s.summary)||!Text(j,"updated_utc",s.updated_utc)||!Number(j,"stage",s.stage)||
       !Number(j,"total_stages",s.total_stages)||!Number(j,"day",s.day)||!Number(j,"target_days",s.target_days)||
       !Number(j,"eta_seconds",s.eta_seconds)||!Number(j,"recommended_batch",s.recommended_batch,true)||!Valid(s))return false;
    out=std::move(s);return true;
}
bool StatusBytes(const Status& s,std::string& bytes){
    if(!Valid(s))return false;
    J j=J::MakeObject();j.Set("state",J::MakeString(s.state));j.Set("stage",J::MakeInt(s.stage));
    j.Set("total_stages",J::MakeInt(s.total_stages));j.Set("current_case",J::MakeString(s.current_case));
    j.Set("day",J::MakeInt(s.day));j.Set("target_days",J::MakeInt(s.target_days));
    j.Set("eta_seconds",J::MakeInt(s.eta_seconds));j.Set("best_preset",J::MakeString(s.best_preset));
    j.Set("summary",J::MakeString(s.summary));j.Set("updated_utc",J::MakeString(s.updated_utc.empty()?health::detail::UtcNow():s.updated_utc));
    j.Set("recommended_batch",J::MakeInt(s.recommended_batch));
    auto encoded=json::Dump(j,false);J checked;
    if(!health::detail::ParseObject(encoded,checked))return false;
    bytes=std::move(encoded);return true;
}
}
bool ReadStatus(const std::filesystem::path& p,Status& out){
    std::string bytes;return health::detail::ReadRegular(p,bytes)&&DecodeStatus(std::move(bytes),out);
}
bool WriteStatus(const std::filesystem::path& path,const Status& s){
    std::string bytes;return !path.empty()&&StatusBytes(s,bytes)&&health::detail::WriteAtomic(path,bytes);
}
struct AutoTuner::StatusFile {
    std::filesystem::path path;
    std::optional<std::string> expected;
    bool published{};
};
AutoTuner::~AutoTuner(){Stop();}
Status AutoTuner::Snapshot() const {std::lock_guard lock(data_);return status_;}
bool AutoTuner::Start(const std::filesystem::path& path,unsigned seconds){
    // Stop can be joining a worker blocked on its last disk flush. A UI click
    // must not queue behind that join; reject it and leave the old job alone.
    std::unique_lock lock(life_,std::try_to_lock);
    if(!lock.owns_lock()||Busy())return false;
    if(thread_.joinable())thread_.join(); // completed worker; no CPU test or open file remains
    Status s;s.state="starting";s.total_stages=4;s.eta_seconds=std::clamp(seconds,5u,10u);
    {std::lock_guard data(data_);status_=s;}
    cancel_.store(false,std::memory_order_relaxed);epoch_.fetch_add(1,std::memory_order_release);
    try{thread_=std::thread(&AutoTuner::Run,this,path,s.eta_seconds);}
    catch(...){
        struct CloseEpoch{std::atomic<std::uint64_t>& e;~CloseEpoch(){e.fetch_add(1,std::memory_order_release);}} close{epoch_};
        std::lock_guard data(data_);status_.state="failed";status_.summary="worker could not be started";return false;
    }
    return true;
}
void AutoTuner::Cancel() noexcept{cancel_.store(true,std::memory_order_release);}
void AutoTuner::Stop() noexcept{
    std::lock_guard lock(life_);Cancel();
    if(thread_.joinable())thread_.join();
}
bool AutoTuner::Publish(Status s,StatusFile* file){
    s.updated_utc=health::detail::UtcNow();
    bool ok=true;
    if(file){ // Worker only. A second writer always wins over our stale snapshot.
        std::string bytes;
        ok=StatusBytes(s,bytes)&&(file->expected ?
            health::detail::WriteIfUnchanged(file->path,*file->expected,bytes) :
            health::detail::WriteNew(file->path,bytes));
        if(ok){file->expected=std::move(bytes);file->published=true;}
    }
    if(!ok){s.state="failed";s.summary="status changed or could not be written; no settings changed";s.eta_seconds=0;}
    std::lock_guard lock(data_);status_=std::move(s);return ok;
}
void AutoTuner::Run(std::filesystem::path path,unsigned seconds) noexcept{
    struct Finished{std::atomic<std::uint64_t>& e;~Finished(){e.fetch_add(1,std::memory_order_release);}} finished{epoch_};
    StatusFile disk{std::move(path),std::nullopt,false};
    auto* out=disk.path.empty()?nullptr:&disk;
    try{
        Status s;s.total_stages=4;s.state="running";s.current_case="cpu_start";s.eta_seconds=seconds;
        if(out){
            // Single-open check eliminates exists() -> ReadRegular() TOCTOU.
            // If file is missing, disk.expected stays nullopt and Publish uses WriteNew().
            std::string bytes;Status prior;
            if(health::detail::ReadRegular(disk.path,bytes)){
                if(!DecodeStatus(bytes,prior) || prior.state=="running"||prior.state=="starting"){
                    s.state="failed";s.eta_seconds=0;s.summary="destination not a status file or owned by another run";
                    Publish(s,nullptr);return;
                }
                disk.expected=std::move(bytes);
            }else{
                std::error_code e;const auto st=std::filesystem::symlink_status(disk.path,e);
                if(e!=std::errc::no_such_file_or_directory && (e || std::filesystem::exists(st))){
                    s.state="failed";s.eta_seconds=0;s.summary="destination unreadable or non-regular";
                    Publish(s,nullptr);return;
                }
            }
        }
        constexpr std::array<unsigned,4> lengths{8,32,128,512};
        std::array<uint32_t,512> input{};uint32_t rng=0x9e3779b9u;
        for(auto& x:input){rng=rng*1664525u+1013904223u;x=rng;}
        const auto begin=Clock::now(),end=begin+std::chrono::seconds(seconds);
        std::array<bool,4> gains{};uint64_t sink=0;uint32_t serial_id=0;
        for(unsigned stage=0;stage<lengths.size();++stage){
            const auto deadline=begin+std::chrono::milliseconds(1000u*seconds*(stage+1u)/lengths.size());
            const unsigned n=lengths[stage];s.stage=stage+1;s.current_case="cpu_reduce_"+std::to_string(n);
            auto remain=std::chrono::duration<double>(end-Clock::now()).count();
            s.eta_seconds=static_cast<unsigned>(std::ceil(std::max(0.0,remain)));
            s.summary="Paired scalar / four-lane samples; no game days or presets are being benchmarked.";
            if(!Publish(s,out))return;
            std::array<double,31> ratios{};unsigned seen=0;auto next_publish=Clock::now()+std::chrono::seconds(1);
            do{
                if(cancel_.load(std::memory_order_acquire)){s.state="cancelled";s.eta_seconds=0;s.summary="Cancelled; no settings changed.";
                    Publish(s,out);return;}
                Sample a,b;const auto seed=++serial_id;
                if(seed&1u){a=Measure(Scalar,input.data(),n,seed);b=Measure(FourLane,input.data(),n,seed);}
                else{b=Measure(FourLane,input.data(),n,seed);a=Measure(Scalar,input.data(),n,seed);}
                if(a.check!=b.check){s.state="failed";s.eta_seconds=0;s.summary="CPU kernel parity failure";Publish(s,out);return;}
                sink=sink*131u+a.check;
                if(a.ns>0&&b.ns>0){ratios[seen%ratios.size()]=b.ns/a.ns;++seen;}
                const auto now=Clock::now();
                if(now>=next_publish&&now<deadline){
                    s.eta_seconds=static_cast<unsigned>(std::ceil(std::max(0.0,std::chrono::duration<double>(end-now).count())));
                    if(!Publish(s,out))return;
                    next_publish=now+std::chrono::seconds(1);
                }
            }while(Clock::now()<deadline);
            const auto count=std::min<std::size_t>(seen,ratios.size());
            if(!EnoughPairedCpuSamples(static_cast<unsigned>(count))){
                s.state="incomplete";s.recommended_batch=0;s.best_preset.clear();s.eta_seconds=0;
                s.summary="Insufficient paired CPU samples (need at least nine per stage); no recommendation.";
                Publish(s,out);return;
            }
            std::sort(ratios.begin(),ratios.begin()+count);
            gains[stage]=ratios[count/2]<0.97;
        }
        if(cancel_.load(std::memory_order_acquire)){s.state="cancelled";s.eta_seconds=0;s.summary="Cancelled; no settings changed.";}
        else{
            unsigned best=0; // smallest measured winning suffix; never extrapolate past a losing larger size
            for(std::size_t k=lengths.size();k>0&&gains[k-1];--k)best=lengths[k-1];
            s.state="completed";s.eta_seconds=0;s.recommended_batch=best;s.best_preset.clear();s.current_case="cpu_done";
            char b[264]{};std::snprintf(b,sizeof(b),"CPU-only crossover=%u (0=no measured gain), checksum=%llx. "
              "Safe is conservative, not a measured game winner. No settings changed.",best,static_cast<unsigned long long>(sink));s.summary=b;
        }
        Publish(s,out);
    }catch(...){try{Status s;s.state="failed";s.summary="CPU worker error; no settings changed";Publish(s,disk.published?out:nullptr);}catch(...){}}
}
AutoTuner& Global() noexcept{static ProcessLifetime<AutoTuner> instance;return instance.get();}

const char* CampaignProfileName(CampaignProfile p) noexcept {
    switch (p) {
        case CampaignProfile::WarHeavy: return "War-Heavy";
        case CampaignProfile::GuiMod:   return "GUI-Mod";
        case CampaignProfile::Vanilla:
        default:                        return "Vanilla";
    }
}

ModTunerState EvaluateCampaignProfile(const ModTunerInput& in) noexcept {
    ModTunerState out{};
    const uint32_t base = std::clamp(in.base_scripted_gui_stale_ms, 50u, 500u);
    const bool war_heavy = (in.pathfind_calls_delta >= 128u || in.supply_calls_delta >= 24u);
    const bool gui_mod = (in.scripted_gui_calls_delta >= 180u ||
                          (in.dir_snap_indexed_entries >= 65000u && in.scripted_gui_calls_delta >= 60u));
    if (gui_mod) {
        out.profile = CampaignProfile::GuiMod;
        out.effective_scripted_gui_stale_ms = std::clamp(std::max(base, 350u), 150u, 500u);
        out.prioritize_war_live = war_heavy;
    } else if (war_heavy) {
        out.profile = CampaignProfile::WarHeavy;
        out.effective_scripted_gui_stale_ms = base;
        out.prioritize_war_live = true;
    } else {
        out.profile = CampaignProfile::Vanilla;
        out.effective_scripted_gui_stale_ms = std::min(base, 180u);
        out.prioritize_war_live = false;
    }
    out.evaluations = 1u;
    return out;
}

namespace {
constexpr uint64_t PackModTuner(const ModTunerState& s) noexcept {
    return (static_cast<uint64_t>(s.profile) & 0x3ULL) |
           ((s.prioritize_war_live ? 1ULL : 0ULL) << 2u) |
           ((static_cast<uint64_t>(s.effective_scripted_gui_stale_ms) & 0xFFFFULL) << 8u) |
           ((static_cast<uint64_t>(s.evaluations) & 0xFFFFFFFFULL) << 24u);
}
constexpr ModTunerState UnpackModTuner(uint64_t v) noexcept {
    ModTunerState s{};
    const uint64_t p = v & 0x3ULL;
    s.profile = (p == 2ULL) ? CampaignProfile::GuiMod
              : (p == 1ULL) ? CampaignProfile::WarHeavy
                            : CampaignProfile::Vanilla;
    s.prioritize_war_live = ((v >> 2u) & 1ULL) != 0ULL;
    const uint32_t stale = static_cast<uint32_t>((v >> 8u) & 0xFFFFULL);
    s.effective_scripted_gui_stale_ms = stale ? stale : 250u;
    s.evaluations = static_cast<uint32_t>((v >> 24u) & 0xFFFFFFFFULL);
    return s;
}
} // namespace

ModTunerState ModAwareAutoTuner::ObserveDay(const ModTunerInput& in) noexcept {
    const uint64_t prev = packed_.load(std::memory_order_relaxed);
    const uint32_t prev_evals = static_cast<uint32_t>((prev >> 24u) & 0xFFFFFFFFULL);
    ModTunerState next = EvaluateCampaignProfile(in);
    next.evaluations = prev_evals + 1u;
    packed_.store(PackModTuner(next), std::memory_order_release);
    return next;
}

ModTunerState ModAwareAutoTuner::Snapshot() const noexcept {
    return UnpackModTuner(packed_.load(std::memory_order_acquire));
}

void ModAwareAutoTuner::Reset() noexcept {
    packed_.store(0ULL, std::memory_order_release);
}

ModAwareAutoTuner& GlobalModTuner() noexcept {
    static ModAwareAutoTuner instance;
    return instance;
}
} // namespace turbo::tune
