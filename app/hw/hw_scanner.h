#pragma once
#include "cpu_policy.h"
#include "../core/json_mini.h"
#include <limits>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>

namespace turbo::hw {

enum class ModWeightClass : uint8_t {
    Unknown = 0,
    Vanilla,
    LightMods,
    HeavyOverhaul
};

enum class ScanStage : uint8_t {
    Idle = 0,
    Cpu,
    Topology,
    Caches,
    Isa,
    Mods,
    RamBench,
    Signatures,
    Done
};

struct ScanProgress {
    ScanStage stage;
    int percent;
    bool profile_ready;
};
// One coherent snapshot for the UI. The hardware worker and the independent
// signature scan may finish in either order; neither can overwrite the other.
class ScanProgressState {
    static constexpr std::uint32_t kProfile=1u<<16, kSignatures=1u<<17;
    std::atomic<std::uint32_t> state_{0};
    static constexpr std::uint32_t Encode(ScanStage phase,unsigned pct) noexcept {
        return (static_cast<std::uint32_t>(phase)<<8)|std::min(pct,100u);
    }
    void Replace(std::uint32_t keep,std::uint32_t value) noexcept {
        auto old=state_.load(std::memory_order_relaxed);
        while(!state_.compare_exchange_weak(old,(old&keep)|value,std::memory_order_acq_rel,
                                             std::memory_order_relaxed)) {}
    }
public:
    // Diagnostic progress only: two missing image IDs never establish continuity.
    static constexpr bool MayCarrySignatureProgress(std::string_view prior_version,std::string_view prior_sha,
                                                    std::string_view next_version,std::string_view next_sha) noexcept {
        return !next_sha.empty() && prior_sha==next_sha && prior_version==next_version;
    }
    void Begin(bool same_image) noexcept { Replace(same_image?kSignatures:0,Encode(ScanStage::Cpu,5)); }
    void SetPhase(ScanStage phase,unsigned pct) noexcept { Replace(kProfile|kSignatures,Encode(phase,pct)); }
    void FinishProfile() noexcept { state_.fetch_or(kProfile,std::memory_order_acq_rel); }
    void FinishSignatures() noexcept { state_.fetch_or(kSignatures,std::memory_order_acq_rel); }
    void Fail() noexcept { Replace(kSignatures,Encode(ScanStage::Idle,0)); }
    ScanProgress Read() const noexcept {
        const auto w=state_.load(std::memory_order_acquire);
        if((w&(kProfile|kSignatures))==(kProfile|kSignatures))return {ScanStage::Done,100,true};
        return {static_cast<ScanStage>((w>>8)&255u),static_cast<int>(w&255u),(w&kProfile)!=0};
    }
};

struct SpeedupRange {
    double lo = 1.0;
    double hi = 1.0;
};

struct AutoTuneRecommendation {
    uint32_t worker_threads = 2;
    uint64_t main_thread_pcore_mask = 0;
    uint64_t worker_affinity_mask = 0;
    uint32_t trigger_cache_budget_mb = 8;
    bool enable_avx2_kernels = false;

    // Honest estimated ranges prior to live in-game benchmark
    SpeedupRange safe_est{1.3, 1.8};
    SpeedupRange balanced_est{1.8, 2.6};
    SpeedupRange turbo_est{2.4, 3.8};
};

struct HardwareProfile {
    std::string cpu_brand;
    std::string cpu_vendor;
    uint32_t physical_cores = 1;
    uint32_t logical_cores = 1;
    uint32_t p_cores = 1;
    uint32_t e_cores = 0;
    uint64_t p_core_mask = 0;
    uint64_t e_core_mask = 0;

    uint32_t l1d_kb = 0;
    uint32_t l2_kb = 0;
    uint32_t l3_kb = 0;

    std::uint32_t l3_domains=0,numa_nodes=0,first_domain_cores=0;
    std::uint16_t preferred_group=0;
    std::uint64_t first_domain_mask=0;
    bool topology_reported=false,amd_x3d=false,has_smt=false,has_pclmul=false;
    CpuPolicy cpu_policy{};

    bool has_sse42 = false;
    bool has_avx = false;
    bool has_avx2 = false;
    bool has_fma = false;
    bool has_bmi2 = false;

    uint64_t total_ram_mb = 0;
    uint64_t avail_ram_mb = 0;
    double ram_seq_gbps = 0.0;
    double ram_latency_ns = 0.0;
    double ram_bench_ms = 0.0;

    std::string gpu_name;
    uint64_t vram_mb = 0;

    ModWeightClass mod_weight = ModWeightClass::Unknown;
    uint32_t active_mod_count = 0;
    double mod_script_mb = 0.0;
    std::string mods_hash;

    std::string exe_version;
    std::string exe_sha256;
    // Syntax-checked *label* received from the caller. For diagnostics only:
    // it says nothing about image support and is not the module-facing ID.
    std::string diagnostic_image_sha256;
    std::string hw_fingerprint;

    AutoTuneRecommendation tune;
    bool from_cache = false;
    // Live, CPU-only; zero if unavailable. Never restored from the RAM cache
    // and never interchangeable with exe_sha256 or the full survey fingerprint.
    std::uint64_t cpu_signature=0;
};

// This fills recommendations only; it performs no thread/process reconfiguration.
constexpr void SetCpuWorkerRecommendations(AutoTuneRecommendation& tune,const CpuTopology& t,
                                           const CpuPolicy& policy,bool observed) noexcept {
    tune.worker_threads=observed?policy.worker_cap:0;
    tune.main_thread_pcore_mask=0;tune.worker_affinity_mask=0;
    const auto mask=observed?policy.preferred_mask:0;
    if(!mask)return;
    const auto main=mask&(~mask+std::uint64_t{1});
    const auto all=policy.cpu_class==CpuClass::HybridPE?(t.p_mask|t.e_mask):mask;
    tune.main_thread_pcore_mask=main;
    tune.worker_affinity_mask=(all&~main)?(all&~main):mask;
}

// Transfers only the synchronous CPU fields; never sets an image identity,
// claims RAM measurements, or marks the asynchronous survey complete.
constexpr void ApplyStartupCpuIdentity(HardwareProfile& p,const StartupCpuIdentity& id) noexcept {
    const auto& o=id.observation;const auto& t=o.topology;const bool valid=id.Ready();
    p.topology_reported=valid;p.cpu_signature=valid?id.signature:0;
    p.physical_cores=valid?t.physical:0;p.logical_cores=t.logical;
    p.p_cores=valid?t.p_cores:0;p.e_cores=valid?t.e_cores:0;
    p.p_core_mask=valid?t.p_mask:0;p.e_core_mask=valid?t.e_mask:0;
    p.preferred_group=valid?t.preferred_group:0;p.has_smt=valid&&o.has_smt;
    p.has_pclmul=o.has_pclmul;p.amd_x3d=t.amd_x3d;
    p.l1d_kb=valid?o.l1d_kb:0;p.l2_kb=valid?o.l2_kb:0;p.l3_kb=valid?t.l3_kb:0;
    p.l3_domains=valid?t.l3_domains:0;p.numa_nodes=valid?t.numa_nodes:0;
    p.first_domain_cores=valid?t.first_domain_cores:0;p.first_domain_mask=valid?t.first_domain_mask:0;
    p.cpu_policy=valid?ClassifyCpu(t):CpuPolicy{};
    SetCpuWorkerRecommendations(p.tune,t,p.cpu_policy,valid);
}

// A caller can supply an image label before the memory survey completes. Never
// let CPU or presentation data populate the separate module-facing image field.
constexpr bool IsDiagnosticImageSha(std::string_view s) noexcept {
    return s.size()==64 && std::all_of(s.begin(),s.end(),[](char c) {
        return (c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F');
    });
}
inline HardwareProfile MakeStartupHardwareProfile(const StartupCpuIdentity& id,
                                                  std::string_view version,std::string_view label) {
    HardwareProfile basic{};ApplyStartupCpuIdentity(basic,id);
    basic.exe_version=version;
    if(IsDiagnosticImageSha(label))basic.diagnostic_image_sha256=label;
    return basic;
}

// Only the module owner's local copy may bind an independently measured PE hash.
inline void BindMeasuredImage(HardwareProfile& p,std::string_view measured) {
    if(!p.topology_reported || !p.cpu_signature || !IsDiagnosticImageSha(measured) ||
       p.diagnostic_image_sha256!=measured || (!p.exe_sha256.empty() && p.exe_sha256!=measured))
        p.exe_sha256.clear();
    else p.exe_sha256=measured;
}

// Do not label an LLC-sized sample as RAM. Aim above 2x the largest
// reported cache; if either the memory-pressure or absolute ceiling prevents
// that, leave the measurements unknown rather than benchmarking cache hits.
constexpr unsigned RamBenchmarkMiB(std::uint32_t cache_kib,std::uint64_t available_mib) noexcept {
    if(!cache_kib || available_mib<128u)return 0;
    const auto budget=std::min<std::uint64_t>(128u,available_mib/8u);
    const auto twice_mib=static_cast<std::uint64_t>(cache_kib)*2u/1024u;
    if(budget<=twice_mib)return 0;
    return static_cast<unsigned>(std::min(budget,std::max<std::uint64_t>(64u,twice_mib+8u)));
}
inline bool HasReusableRamBenchmark(const HardwareProfile& p) noexcept {
    const auto positive=[](double x){return x>0.0 && x<=(std::numeric_limits<double>::max)();};
    return RamBenchmarkMiB(std::max(p.l2_kb,p.l3_kb),p.avail_ram_mb)!=0 &&
           positive(p.ram_seq_gbps)&&positive(p.ram_latency_ns)&&positive(p.ram_bench_ms);
}

inline CpuTopology ToCpuTopology(const HardwareProfile& p) noexcept {
    CpuTopology t{}; t.physical=p.physical_cores;t.logical=p.logical_cores;t.p_cores=p.p_cores;t.e_cores=p.e_cores;
    t.l3_domains=p.l3_domains;t.numa_nodes=p.numa_nodes;t.l3_kb=p.l3_kb;t.first_domain_cores=p.first_domain_cores;
    t.preferred_group=p.preferred_group;t.p_mask=p.p_core_mask;t.e_mask=p.e_core_mask;
    t.first_domain_mask=p.first_domain_mask;t.amd_x3d=p.amd_x3d;return t;
}
// Validate the schema and benchmark numbers before GetInt/GetDouble converts
// them. Zero is a valid unmeasured result; negative, nonfinite, missing or
// incorrectly typed fields must trigger a new survey, not a polluted profile.
inline bool ValidCachedHardwareSamples(const json::Value& root) {
    using Type=json::Value::Type;
    if(!root.IsObject())return false;
    const auto* schema=root.Get("hardware_schema");
    const auto* mods=root.Get("active_mod_count");
    if(!schema||schema->type!=Type::Int||schema->i!=2||!mods||mods->type!=Type::Int||
       mods->i<0||static_cast<std::uint64_t>(mods->i)>(std::numeric_limits<std::uint32_t>::max)())return false;
    for(const char* key:{"ram_seq_gbps","ram_latency_ns","ram_bench_ms","mod_script_mb"}){
        const auto* v=root.Get(key);
        if(!v)return false;
        if(v->type==Type::Int){if(v->i<0)return false;}
        else if(v->type==Type::Double){
            if(!(v->d>=0.0 && v->d<=(std::numeric_limits<double>::max)()))return false;
        }else return false;
    }
    return true;
}

AutoTuneRecommendation ComputeAutoTune(const HardwareProfile& p);
const char* ModWeightToString(ModWeightClass w);

bool SaveHardwareProfile(const std::wstring& path, const HardwareProfile& p);
bool LoadHardwareProfile(const std::wstring& path, const std::string& expected_fp,
                         const std::string& expected_exe_sha, const std::string& expected_mods_hash,
                         HardwareProfile& out);

class HardwareScanner {
public:
    HardwareScanner() = default;
    ~HardwareScanner();

    void StartAsync(const std::string& exe_version, const std::string& exe_sha256,
                    bool force_rescan = false, const std::wstring& cache_path = L"");
    // On an accepted start, publish a basic snapshot before returning or starting
    // optional I/O. IsReady() still means that the full survey has completed.
    void StartAsyncWithCpu(const StartupCpuIdentity&,const std::string& exe_version,
                           const std::string& exe_sha256,bool force_rescan=false,
                           const std::wstring& cache_path=L"");
    void Wait();

    bool IsRunning() const noexcept { return running_.load(std::memory_order_relaxed); }
    ScanProgress GetProgress() const noexcept { return progress_.Read(); }
    bool IsReady() const noexcept { return GetProgress().profile_ready; }
    int ProgressPct() const noexcept { return GetProgress().percent; }
    ScanStage CurrentStage() const noexcept { return GetProgress().stage; }
    void SetSignatureStageDone();

    HardwareProfile GetSnapshot() const;

    // Synchronous helper exposed for unit testing
    static HardwareProfile ScanNow(const std::string& exe_version, const std::string& exe_sha256,
                                   bool force_rescan, const std::wstring& cache_path,
                                   std::atomic<int>* progress = nullptr,
                                   std::atomic<ScanStage>* stage = nullptr);

private:
    std::mutex lifecycle_mu_;
    std::thread worker_;
    mutable std::mutex mu_;
    HardwareProfile profile_;
    std::atomic<bool> running_{false};
    ScanProgressState progress_;
    // Accessed only by StartAsync under lifecycle_mu_.
    std::string scan_version_,scan_sha_;
};

} // namespace turbo::hw
