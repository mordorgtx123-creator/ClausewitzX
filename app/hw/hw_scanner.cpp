#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dxgi.h>
#include "hw_scanner.h"
#include "startup_ram_sample.h"
#include "startup_mod_coverage.h"
#include "../core/json_mini.h"
#include "../core/auto_repair.h"
#include "../core/storage.h"
#include "../modules/simd/simd_dispatch.h"
#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string_view>
#include <vector>

#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif

namespace turbo::hw {

namespace {

void Cpuid(int out[4], int leaf) noexcept {
#if defined(_MSC_VER)
    __cpuid(out, leaf);
#else
    unsigned int a = 0, b = 0, c = 0, d = 0;
    __cpuid(leaf, a, b, c, d);
    out[0] = static_cast<int>(a);
    out[1] = static_cast<int>(b);
    out[2] = static_cast<int>(c);
    out[3] = static_cast<int>(d);
#endif
}

std::string Trim(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\0')) s.pop_back();
    return s;
}

void ProbeCpuIdentity(HardwareProfile& p) {
    int r[4]{};
    Cpuid(r, 0);
    char vendor[13]{};
    std::memcpy(vendor, &r[1], 4);
    std::memcpy(vendor + 4, &r[3], 4);
    std::memcpy(vendor + 8, &r[2], 4);
    p.cpu_vendor = vendor;

    Cpuid(r, static_cast<int>(0x80000000u));
    const unsigned max_ext = static_cast<unsigned>(r[0]);
    if (max_ext >= 0x80000004u) {
        char brand[49]{};
        for (int i = 0; i < 3; ++i) {
            Cpuid(r, static_cast<int>(0x80000002u + i));
            std::memcpy(brand + i * 16, r, 16);
        }
        p.cpu_brand = Trim(brand);
    } else {
        p.cpu_brand = p.cpu_vendor;
    }
}

// CPU-only, no files/GPU/RAM benchmark. A single immutable CPU observation is
// used both for the synchronous snapshot and for the subsequent slow survey.
HardwareProfile PrepareCpuSnapshot(const StartupCpuIdentity& startup,const std::string& version,
                                   const std::string& image_label) {
    auto p=MakeStartupHardwareProfile(startup,version,image_label);
    ProbeCpuIdentity(p);
    const auto isa=simd::DetectIsaCaps();
    p.has_sse42=isa.sse42;p.has_avx=isa.avx;p.has_avx2=isa.avx2;p.has_fma=isa.fma;p.has_bmi2=isa.bmi2;
    return p;
}

void ProbeMemoryAndGpu(HardwareProfile& p) {
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        p.total_ram_mb = ms.ullTotalPhys / (1024ULL * 1024ULL);
        p.avail_ram_mb = ms.ullAvailPhys / (1024ULL * 1024ULL);
    }

    IDXGIFactory1* fac_raw = nullptr;
    const auto hr=CreateDXGIFactory1(__uuidof(IDXGIFactory1),reinterpret_cast<void**>(&fac_raw));
    auto release=[](IUnknown* ptr) noexcept { if(ptr)ptr->Release(); };
    std::unique_ptr<IDXGIFactory1,decltype(release)> fac(fac_raw,release);
    if(SUCCEEDED(hr)&&fac){
        IDXGIAdapter1* ad_raw=nullptr;
        const auto adapter_hr=fac->EnumAdapters1(0,&ad_raw);
        std::unique_ptr<IDXGIAdapter1,decltype(release)> ad(ad_raw,release);
        DXGI_ADAPTER_DESC1 desc{};
        if(SUCCEEDED(adapter_hr)&&ad&&SUCCEEDED(ad->GetDesc1(&desc))){
            p.gpu_name=storage::WideToUtf8(desc.Description);
            p.vram_mb=static_cast<uint64_t>(desc.DedicatedVideoMemory)/(1024ULL*1024ULL);
        }
    }
}

void RunBoundedRamMicrobench(HardwareProfile& p) {
    LARGE_INTEGER freq{}, t0{}, t1{};
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart<=0) return;
    QueryPerformanceCounter(&t0);

    const size_t buf_mb=RamBenchmarkMiB(std::max(p.l2_kb,p.l3_kb),p.avail_ram_mb);
    if(!buf_mb)return;
    const size_t bytes = buf_mb * 1024 * 1024;
    const size_t u64_count = bytes / sizeof(uint64_t);

    auto* mem = static_cast<uint64_t*>(VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!mem) return;

    // Touch pages (bounded inside budget)
    for (size_t i = 0; i < u64_count; i += 512) {
        mem[i] = static_cast<uint64_t>(i);
    }

    auto elapsed_ms = [&]() -> double {
        QueryPerformanceCounter(&t1);
        return static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    };

    // 1. Sequential bandwidth pass (time-bounded <= 180 ms)
    LARGE_INTEGER bs0{}, bs1{};
    QueryPerformanceCounter(&bs0);
    volatile uint64_t sink = 0;
    size_t total_bytes_read = 0;
    for (int pass = 0; pass < 4; ++pass) {
        sink = sink ^ simd::SumMemoryStream64(mem, u64_count);
        total_bytes_read += bytes;
        if (elapsed_ms() > 180.0) break;
    }
    QueryPerformanceCounter(&bs1);
    const double bw_sec = static_cast<double>(bs1.QuadPart - bs0.QuadPart) / static_cast<double>(freq.QuadPart);
    if (bw_sec > 1e-6) {
        p.ram_seq_gbps = (static_cast<double>(total_bytes_read) / (1024.0 * 1024.0 * 1024.0)) / bw_sec;
    }

    // 2. Random pointer-chasing latency (time-bounded <= 340 ms total)
    const size_t nodes = std::min<size_t>(u64_count / 8, 2u * 1024u * 1024u);
    auto* next_idx = reinterpret_cast<uint32_t*>(mem);
    // Sattolo shuffle gives ONE cycle across the entire bounded sample.
    // Random successors alone collapse to a short subcycle and underreport latency.
    constexpr size_t stride=64/sizeof(uint32_t); // visit separate cache lines over the bounded region
    auto exhausted=[&](){if(elapsed_ms()<320.0)return false;VirtualFree(mem,0,MEM_RELEASE);p.ram_bench_ms=elapsed_ms();return true;};
    for(size_t i=0;i<nodes;++i){if((i&16383u)==0&&exhausted())return;next_idx[i*stride]=static_cast<uint32_t>(i);}
    uint32_t x=0x12345678u;
    for(size_t i=nodes;i>1;--i){if((i&16383u)==0&&exhausted())return;x^=x<<13;x^=x>>17;x^=x<<5;
        std::swap(next_idx[(i-1)*stride],next_idx[(static_cast<size_t>(x)%(i-1))*stride]);}

    LARGE_INTEGER lt0{}, lt1{};
    QueryPerformanceCounter(&lt0);
    uint32_t cur = 0;
    size_t hops = 0;
    constexpr size_t kChunk = 250000;
    while (hops < 2000000 && elapsed_ms() < 340.0) {
        for (size_t k = 0; k < kChunk; ++k) {
            cur = next_idx[static_cast<size_t>(cur)*stride];
        }
        hops += kChunk;
    }
    QueryPerformanceCounter(&lt1);
    sink = sink ^ cur;
    (void)sink;

    const double lat_ns = (static_cast<double>(lt1.QuadPart - lt0.QuadPart) * 1e9 / static_cast<double>(freq.QuadPart));
    if (hops > 0) {
        p.ram_latency_ns = lat_ns / static_cast<double>(hops);
    }

    VirtualFree(mem, 0, MEM_RELEASE);
    p.ram_bench_ms = elapsed_ms();
}

constexpr bool Sep(wchar_t c) noexcept {return c==L'/'||c==L'\\';}
constexpr wchar_t LowerAscii(wchar_t c) noexcept {return c>=L'A'&&c<=L'Z'?c+32:c;}
constexpr bool PlainTail(std::wstring_view path) noexcept {
    if(path.empty())return false;
    std::size_t begin=0;
    for(std::size_t i=0;i<=path.size();++i){
        if(i==path.size()||Sep(path[i])){
            // Windows normalizes trailing spaces/dots in a component.
            if(i==begin||path[i-1]==L'.'||path[i-1]==L' ')return false;
            auto leaf=path.substr(begin,i-begin);leaf=leaf.substr(0,leaf.find(L'.'));
            if(leaf.size()==3||leaf.size()==4){
                wchar_t tag[4]{};for(std::size_t j=0;j<leaf.size();++j)tag[j]=LowerAscii(leaf[j]);
                const auto prefix=std::wstring_view(tag,3);
                if((leaf.size()==3&&(prefix==L"con"||prefix==L"prn"||prefix==L"aux"||prefix==L"nul"))||
                   (leaf.size()==4&&(prefix==L"com"||prefix==L"lpt")&&tag[3]>=L'1'&&tag[3]<=L'9'))return false;
            }
            begin=i+1;
        }else if(path[i]<32||std::wstring_view(L":*?\"<>|").find(path[i])!=std::wstring_view::npos)return false;
    }
    return true;
}
constexpr bool RelativeModPath(std::wstring_view x) noexcept {
    return x.size()>4&&LowerAscii(x[0])==L'm'&&LowerAscii(x[1])==L'o'&&LowerAscii(x[2])==L'd'&&
           Sep(x[3])&&PlainTail(x.substr(4));
}
constexpr bool DescriptorRef(std::wstring_view x) noexcept {
    if(!RelativeModPath(x)||x.size()<9)return false;
    const auto tail=x.substr(x.size()-4);
    return tail[0]==L'.'&&LowerAscii(tail[1])==L'm'&&LowerAscii(tail[2])==L'o'&&LowerAscii(tail[3])==L'd';
}
constexpr bool LocalDrivePath(std::wstring_view x) noexcept {
    return x.size()>3&&LowerAscii(x[0])>=L'a'&&LowerAscii(x[0])<=L'z'&&x[1]==L':'&&Sep(x[2])&&PlainTail(x.substr(3));
}
static_assert(DescriptorRef(L"mod/ugc_123.mod")&&DescriptorRef(L"MOD\\part\\Local.MOD")&&
              !DescriptorRef(L"mod/../wrong.mod")&&!DescriptorRef(L"mod/NUL.mod")&&!DescriptorRef(L"x.txt"));
static_assert(LocalDrivePath(L"D:/Steam/my mod")&&!LocalDrivePath(L"//server/share/mod")&&!LocalDrivePath(L"C:relative"));
bool PlainLocalEntry(const std::wstring& path,bool directory) {
    if(!LocalDrivePath(path))return false;
    const wchar_t drive[]={path[0],L':',L'\\',0};
    const UINT type=GetDriveTypeW(drive);
    if(type!=DRIVE_FIXED && type!=DRIVE_REMOVABLE && type!=DRIVE_RAMDISK)return false;
    // Reject redirects in a parent too, before descending into that directory.
    std::wstring prefix=path;
    for(std::size_t i=3;i<path.size();++i)if(Sep(path[i])){
        prefix[i]=0;const DWORD part=GetFileAttributesW(prefix.c_str());prefix[i]=path[i];
        if(part==INVALID_FILE_ATTRIBUTES||!(part&FILE_ATTRIBUTE_DIRECTORY)||(part&FILE_ATTRIBUTE_REPARSE_POINT))return false;
    }
    const DWORD attr=GetFileAttributesW(path.c_str());
    return attr!=INVALID_FILE_ATTRIBUTES && !(attr&FILE_ATTRIBUTE_REPARSE_POINT) &&
           ((attr&FILE_ATTRIBUTE_DIRECTORY)!=0)==directory;
}

bool AccumulateTxtSizeBounded(const std::wstring& dir, uint64_t& out_bytes,
                              uint64_t start_tick, uint64_t max_ms, unsigned depth) {
    if (!CanSurveyModTree(depth, GetTickCount64() - start_tick, max_ms)) return false;
    if (!depth) {
        const DWORD attr = GetFileAttributesW(dir.c_str());
        // common/events/history are optional: an absent leaf under an existing mod
        // directory contributes zero. Denial, disappearing parents and redirects
        // are not evidence that there were no scripts.
        if (attr == INVALID_FILE_ATTRIBUTES) return GetLastError() == ERROR_FILE_NOT_FOUND;
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY) || (attr & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    }
    WIN32_FIND_DATAW fd{};
    const std::wstring pattern = dir + L"\\*";
    HANDLE hf = FindFirstFileW(pattern.c_str(), &fd);
    if (hf == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND; // empty directory
    struct CloseFind { HANDLE value; ~CloseFind(){FindClose(value);} } owner{hf};
    bool complete = true;
    do {
        if (GetTickCount64() - start_tick > max_ms) return false;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || depth == kModSurveyMaxDepth) {
                complete = false;
                continue;
            }
            if (!AccumulateTxtSizeBounded(dir + L"\\" + fd.cFileName, out_bytes, start_tick, max_ms, depth + 1))
                complete = false;
        } else {
            const size_t n = wcslen(fd.cFileName);
            if (n > 4 && _wcsicmp(fd.cFileName + n - 4, L".txt") == 0) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { complete = false; continue; }
                const uint64_t bytes = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
                out_bytes = AddModScriptBytes(out_bytes, bytes);
            }
        }
    } while (FindNextFileW(hf, &fd));
    return GetLastError() == ERROR_NO_MORE_FILES && complete;
}

void ProbeActiveMods(HardwareProfile& p) {
    wchar_t user_prof[1024]{};
    const DWORD profile_length=GetEnvironmentVariableW(L"USERPROFILE",user_prof,1024);
    if (!profile_length || profile_length>=1024) {
        p.mod_weight = ModWeightClass::Unknown;
        p.mods_hash = "unknown";
        return;
    }
    const std::wstring doc_root = std::wstring(user_prof) + L"\\Documents\\Paradox Interactive\\Hearts of Iron IV";
    const std::wstring dlc_load = doc_root + L"\\dlc_load.json";
    std::string raw;
    if (!PlainLocalEntry(dlc_load,false)||!storage::ReadFileBytesW(dlc_load, raw)) {
        // An unavailable/unreadable launcher list is not proof of vanilla.
        p.mod_weight = ModWeightClass::Unknown;
        p.mods_hash = "unknown";
        return;
    }

    p.mods_hash = std::to_string(simd::BatchFnv1aHash64Scalar(
        reinterpret_cast<const uint8_t*>(raw.data()), raw.size(), 14695981039346656037ULL));

    json::Value root;
    if (!json::Parse(raw, root) || !root.IsObject()) {
        p.mod_weight = ModWeightClass::Unknown;
        return;
    }

    const auto* mods = root.Get("enabled_mods");
    if(!mods||!mods->IsArray()||mods->arr.size()>(std::numeric_limits<std::uint32_t>::max)()||
       std::any_of(mods->arr.begin(),mods->arr.end(),[](const auto& m){return !m.IsString()||m.s.empty();})){
        p.mod_weight=ModWeightClass::Unknown;
        return;
    }
    if (mods->arr.empty()) {
        p.mod_weight = ModWeightClass::Vanilla;
        p.active_mod_count = 0;
        return;
    }

    p.active_mod_count = static_cast<uint32_t>(mods->arr.size());
    uint64_t txt_bytes = 0;
    bool complete=true;
    const uint64_t t0 = GetTickCount64();
    for (const auto& m : mods->arr) {
        if ((GetTickCount64() - t0) > 100){complete=false;break;}
        // A declared reference counts, but non-local/non-standard references
        // are never opened as descriptor files or resolved against process cwd.
        const auto ref=storage::Utf8ToWide(m.s);
        if(!DescriptorRef(ref)){complete=false;continue;}
        const std::wstring mod_file=doc_root+L"\\"+ref;
        std::string desc;
        if(!PlainLocalEntry(mod_file,false)||!storage::ReadFileBytesW(mod_file,desc)){complete=false;continue;}
        const size_t pos = desc.find("path=\"");
        if (pos == std::string::npos){complete=false;continue;}
        const size_t end = desc.find('"', pos + 6);
        if (end == std::string::npos){complete=false;continue;}
        std::string path_s = desc.substr(pos + 6, end - (pos + 6));
        std::wstring mdir=storage::Utf8ToWide(path_s);
        while(mdir.size()>3 && Sep(mdir.back()))mdir.pop_back();
        if(RelativeModPath(mdir))mdir=doc_root+L"\\"+mdir;
        if(!PlainLocalEntry(mdir,true)){complete=false;continue;}
        for (const wchar_t* sub : { L"\\common", L"\\events", L"\\history" }) {
            if (!AccumulateTxtSizeBounded(mdir + sub, txt_bytes, t0, 100, 0)) complete = false;
        }
    }

    p.mod_script_mb = static_cast<double>(txt_bytes) / (1024.0 * 1024.0);
    p.mod_weight = WeightFromModSurvey(p.active_mod_count, txt_bytes, complete && GetTickCount64() - t0 <= 100);
}

std::string ComputeHwFingerprint(const HardwareProfile& p) {
    char buf[512]{};
    std::snprintf(buf, sizeof(buf), "%s|%s|%u|%u|%u|%u|%u|%llu|%d%d%d",
                  p.cpu_vendor.c_str(), p.cpu_brand.c_str(),
                  p.physical_cores, p.logical_cores, p.p_cores, p.e_cores, p.l3_kb,
                  static_cast<unsigned long long>(p.total_ram_mb),
                  p.has_avx2 ? 1 : 0, p.has_fma ? 1 : 0, p.has_bmi2 ? 1 : 0);
    const uint64_t h = simd::BatchFnv1aHash64Scalar(
        reinterpret_cast<const uint8_t*>(buf), std::strlen(buf), 14695981039346656037ULL);
    char topology[200]{};
    std::snprintf(topology,sizeof(topology),"v2|%u|%u|%u|%u|%u|%u|%016llx|%016llx|%016llx",
        p.l3_domains,p.numa_nodes,p.first_domain_cores,static_cast<unsigned>(p.preferred_group),
        unsigned(p.has_pclmul),unsigned(p.amd_x3d),static_cast<unsigned long long>(p.p_core_mask),
        static_cast<unsigned long long>(p.e_core_mask),static_cast<unsigned long long>(p.first_domain_mask));
    const auto combined=simd::BatchFnv1aHash64Scalar(reinterpret_cast<const uint8_t*>(topology),std::strlen(topology),h);
    char hex[24]{};
    std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(combined));
    return hex;
}

} // namespace

const char* ModWeightToString(ModWeightClass w) {
    switch (w) {
        case ModWeightClass::Vanilla:       return "vanilla";
        case ModWeightClass::LightMods:     return "light";
        case ModWeightClass::HeavyOverhaul: return "heavy";
        default:                            return "unknown";
    }
}

AutoTuneRecommendation ComputeAutoTune(const HardwareProfile& p) {
    AutoTuneRecommendation t{};
    const auto topology=ToCpuTopology(p);
    SetCpuWorkerRecommendations(t,topology,ClassifyCpu(topology),p.topology_reported);

    // Trigger cache budget scaled to L3, free RAM, and mod weight
    if (p.total_ram_mb >= 24576 && p.mod_weight == ModWeightClass::HeavyOverhaul) {
        t.trigger_cache_budget_mb = 32;
    } else if (p.total_ram_mb >= 12288) {
        t.trigger_cache_budget_mb = 16;
    } else {
        t.trigger_cache_budget_mb = 8;
    }

    t.enable_avx2_kernels = p.has_avx2 && p.has_bmi2;

    // Honest heuristic speedup forecast ranges (clearly labeled as estimates in UI)
    const bool is_ddr3_class = (p.ram_seq_gbps > 0.0 && p.ram_seq_gbps < 22.0) || (p.l3_kb > 0 && p.l3_kb <= 8192);
    const bool is_x3d_class  = (p.l3_kb >= 65536);
    const bool is_heavy_mod  = (p.mod_weight == ModWeightClass::HeavyOverhaul);

    double base_safe = 1.45;
    if (is_heavy_mod) base_safe += 0.25;
    if (is_x3d_class) base_safe += 0.10;
    if (is_ddr3_class) base_safe -= 0.10;

    t.safe_est     = { std::max(1.2, base_safe - 0.15), base_safe + 0.35 };
    t.balanced_est = { t.safe_est.lo + 0.35, t.safe_est.hi + 0.70 };
    t.turbo_est    = { t.balanced_est.lo + 0.45, t.balanced_est.hi + 1.10 };
    return t;
}

bool SaveHardwareProfile(const std::wstring& path, const HardwareProfile& p) {
    json::Value r = json::Value::MakeObject();
    r.Set("hardware_schema",json::Value::MakeInt(2));
    r.Set("l3_domains",json::Value::MakeInt(p.l3_domains));r.Set("numa_nodes",json::Value::MakeInt(p.numa_nodes));
    r.Set("first_domain_cores",json::Value::MakeInt(p.first_domain_cores));r.Set("preferred_group",json::Value::MakeInt(p.preferred_group));
    r.Set("has_smt",json::Value::MakeBool(p.has_smt));r.Set("has_pclmul",json::Value::MakeBool(p.has_pclmul));
    r.Set("amd_x3d",json::Value::MakeBool(p.amd_x3d));r.Set("topology_reported",json::Value::MakeBool(p.topology_reported));
    auto mask_hex=[](uint64_t value){char b[17]{};std::snprintf(b,sizeof(b),"%016llx",static_cast<unsigned long long>(value));return std::string(b);};
    r.Set("p_mask_hex",json::Value::MakeString(mask_hex(p.p_core_mask)));r.Set("e_mask_hex",json::Value::MakeString(mask_hex(p.e_core_mask)));
    r.Set("domain_mask_hex",json::Value::MakeString(mask_hex(p.first_domain_mask)));
    r.Set("cpu_brand", json::Value::MakeString(p.cpu_brand));
    r.Set("cpu_vendor", json::Value::MakeString(p.cpu_vendor));
    r.Set("physical_cores", json::Value::MakeInt(p.physical_cores));
    r.Set("logical_cores", json::Value::MakeInt(p.logical_cores));
    r.Set("p_cores", json::Value::MakeInt(p.p_cores));
    r.Set("e_cores", json::Value::MakeInt(p.e_cores));
    r.Set("p_core_mask", json::Value::MakeInt(static_cast<int64_t>(p.p_core_mask)));
    r.Set("e_core_mask", json::Value::MakeInt(static_cast<int64_t>(p.e_core_mask)));
    r.Set("l1d_kb", json::Value::MakeInt(p.l1d_kb));
    r.Set("l2_kb", json::Value::MakeInt(p.l2_kb));
    r.Set("l3_kb", json::Value::MakeInt(p.l3_kb));
    r.Set("has_sse42", json::Value::MakeBool(p.has_sse42));
    r.Set("has_avx", json::Value::MakeBool(p.has_avx));
    r.Set("has_avx2", json::Value::MakeBool(p.has_avx2));
    r.Set("has_fma", json::Value::MakeBool(p.has_fma));
    r.Set("has_bmi2", json::Value::MakeBool(p.has_bmi2));
    r.Set("total_ram_mb", json::Value::MakeInt(static_cast<int64_t>(p.total_ram_mb)));
    r.Set("avail_ram_mb", json::Value::MakeInt(static_cast<int64_t>(p.avail_ram_mb)));
    r.Set("ram_seq_gbps", json::Value::MakeDouble(p.ram_seq_gbps));
    r.Set("ram_latency_ns", json::Value::MakeDouble(p.ram_latency_ns));
    r.Set("ram_bench_ms", json::Value::MakeDouble(p.ram_bench_ms));
    r.Set("gpu_name", json::Value::MakeString(p.gpu_name));
    r.Set("vram_mb", json::Value::MakeInt(static_cast<int64_t>(p.vram_mb)));
    r.Set("mod_weight", json::Value::MakeString(ModWeightToString(p.mod_weight)));
    r.Set("active_mod_count", json::Value::MakeInt(p.active_mod_count));
    r.Set("mod_script_mb", json::Value::MakeDouble(p.mod_script_mb));
    r.Set("mods_hash", json::Value::MakeString(p.mods_hash));
    r.Set("exe_version", json::Value::MakeString(p.exe_version));
    r.Set("exe_sha256", json::Value::MakeString(p.exe_sha256));
    r.Set("hw_fingerprint", json::Value::MakeString(p.hw_fingerprint));
    return storage::WriteTextAtomicW(path, json::Dump(r, true));
}

static bool ReadHardwareCacheJson(const std::wstring& path, json::Value& root) {
    // Hardware metadata is small. Use the existing regular-file snapshot reader:
    // reject >1 MiB before allocation and do not follow a reparse point at the file.
    try {
        std::string raw;
        return health::detail::ReadRegular(path, raw) && json::Parse(raw, root) && root.IsObject();
    } catch (const std::bad_alloc&) {
        return false;
    }
}

static bool DecodeHardwareProfile(const json::Value& r, const std::string& expected_fp,
                                  const std::string& expected_exe_sha, const std::string& expected_mods_hash,
                                  HardwareProfile& out) {

    const std::string fp = r.GetString("hw_fingerprint");
    const std::string exe = r.GetString("exe_sha256");
    const std::string mods = r.GetString("mods_hash");
    if (fp != expected_fp || exe != expected_exe_sha || mods != expected_mods_hash) return false;

    if(!ValidCachedHardwareSamples(r))return false;
    HardwareProfile tmp{};
    auto checked=[&](const char* k,int64_t upper){const auto* v=r.Get(k);return v&&v->type==json::Value::Type::Int&&v->i>=0&&v->i<=upper;};
    for(auto key:{"physical_cores","logical_cores","p_cores","e_cores","l3_domains","numa_nodes","first_domain_cores"})
        if(!checked(key,65536))return false;
    if(!checked("preferred_group",65535))return false;
    for(auto key:{"l1d_kb","l2_kb","l3_kb"})if(!checked(key,1LL<<30))return false;
    for(auto key:{"total_ram_mb","avail_ram_mb","vram_mb"})if(!checked(key,1LL<<50))return false;
    const auto phys=r.GetInt("physical_cores",0),logical=r.GetInt("logical_cores",0);
    if(logical<phys || r.GetInt("p_cores",0)+r.GetInt("e_cores",0)!=phys||r.GetInt("first_domain_cores",0)>phys)return false;
    auto read_mask=[&](const char* key,uint64_t& value){const auto x=r.GetString(key);if(x.size()!=16)return false;
        const auto q=std::from_chars(x.data(),x.data()+x.size(),value,16);return q.ec==std::errc{}&&q.ptr==x.data()+x.size();};
    if(!read_mask("p_mask_hex",tmp.p_core_mask)||!read_mask("e_mask_hex",tmp.e_core_mask)||!read_mask("domain_mask_hex",tmp.first_domain_mask))return false;
    tmp.l3_domains=static_cast<uint32_t>(r.GetInt("l3_domains",0));tmp.numa_nodes=static_cast<uint32_t>(r.GetInt("numa_nodes",0));
    tmp.first_domain_cores=static_cast<uint32_t>(r.GetInt("first_domain_cores",0));tmp.preferred_group=static_cast<uint16_t>(r.GetInt("preferred_group",0));
    tmp.has_smt=r.GetBool("has_smt",false);tmp.has_pclmul=r.GetBool("has_pclmul",false);tmp.amd_x3d=r.GetBool("amd_x3d",false);
    tmp.topology_reported=r.GetBool("topology_reported",false);
    tmp.cpu_brand = r.GetString("cpu_brand");
    tmp.cpu_vendor = r.GetString("cpu_vendor");
    tmp.physical_cores = static_cast<uint32_t>(r.GetInt("physical_cores", 1));
    tmp.logical_cores = static_cast<uint32_t>(r.GetInt("logical_cores", 1));
    tmp.p_cores = static_cast<uint32_t>(r.GetInt("p_cores", 1));
    tmp.e_cores = static_cast<uint32_t>(r.GetInt("e_cores", 0));

    tmp.l1d_kb = static_cast<uint32_t>(r.GetInt("l1d_kb", 0));
    tmp.l2_kb = static_cast<uint32_t>(r.GetInt("l2_kb", 0));
    tmp.l3_kb = static_cast<uint32_t>(r.GetInt("l3_kb", 0));
    tmp.has_sse42 = r.GetBool("has_sse42", false);
    tmp.has_avx = r.GetBool("has_avx", false);
    tmp.has_avx2 = r.GetBool("has_avx2", false);
    tmp.has_fma = r.GetBool("has_fma", false);
    tmp.has_bmi2 = r.GetBool("has_bmi2", false);
    tmp.total_ram_mb = static_cast<uint64_t>(r.GetInt("total_ram_mb", 0));
    tmp.avail_ram_mb = static_cast<uint64_t>(r.GetInt("avail_ram_mb", 0));
    tmp.ram_seq_gbps = r.GetDouble("ram_seq_gbps", 0.0);
    tmp.ram_latency_ns = r.GetDouble("ram_latency_ns", 0.0);
    tmp.ram_bench_ms = r.GetDouble("ram_bench_ms", 0.0);
    tmp.gpu_name = r.GetString("gpu_name");
    tmp.vram_mb = static_cast<uint64_t>(r.GetInt("vram_mb", 0));
    const std::string mw = r.GetString("mod_weight", "unknown");
    if (mw == "vanilla") tmp.mod_weight = ModWeightClass::Vanilla;
    else if (mw == "light") tmp.mod_weight = ModWeightClass::LightMods;
    else if (mw == "heavy") tmp.mod_weight = ModWeightClass::HeavyOverhaul;
    else tmp.mod_weight = ModWeightClass::Unknown;
    tmp.active_mod_count = static_cast<uint32_t>(r.GetInt("active_mod_count", 0));
    tmp.mod_script_mb = r.GetDouble("mod_script_mb", 0.0);
    tmp.mods_hash = mods;
    tmp.exe_version = r.GetString("exe_version");
    tmp.exe_sha256 = exe;
    if(IsDiagnosticImageSha(exe))tmp.diagnostic_image_sha256=exe;
    tmp.hw_fingerprint = fp;
    tmp.cpu_policy=ClassifyCpu(ToCpuTopology(tmp));
    tmp.tune=ComputeAutoTune(tmp);
    tmp.from_cache = true;
    out=std::move(tmp);
    return true;
}

bool LoadHardwareProfile(const std::wstring& path, const std::string& expected_fp,
                         const std::string& expected_exe_sha, const std::string& expected_mods_hash,
                         HardwareProfile& out) {
    json::Value root;
    return ReadHardwareCacheJson(path, root) &&
        DecodeHardwareProfile(root, expected_fp, expected_exe_sha, expected_mods_hash, out);
}

// Unlike a full-profile restore, only the RAM benchmark is independent of the mod set.
// Decode the complete historical record strictly, then copy only the three RAM numbers.
static StartupRamReuse RestoreRamAtStartup(const std::wstring& path, HardwareProfile& live) {
    json::Value root;
    if (!ReadHardwareCacheJson(path, root)) return StartupRamReuse::Miss;
    const auto* old_mods = root.Get("mods_hash");
    if (!old_mods || !old_mods->IsString() || old_mods->s.empty()) return StartupRamReuse::Miss;
    HardwareProfile stored{};
    if (!DecodeHardwareProfile(root, live.hw_fingerprint, live.exe_sha256, old_mods->s, stored))
        return StartupRamReuse::Miss;
    return RestoreMeasuredRamOnly(stored, live);
}

static HardwareProfile ScanWithProgress(HardwareProfile p,const std::string& exe_sha256,
                                        bool force_rescan,const std::wstring& cache_path,
                                        std::atomic<int>* progress,std::atomic<ScanStage>* stage,
                                        ScanProgressState* state) {
    p.exe_sha256 = exe_sha256; // module-facing field: only published after this survey finishes

    auto set_prog = [&](ScanStage st, int pct) {
        if (state) state->SetPhase(st,static_cast<unsigned>(pct));
        if (stage) stage->store(st, std::memory_order_relaxed);
        if (progress) progress->store(pct, std::memory_order_relaxed);
    };

    set_prog(ScanStage::Caches, 38);
    ProbeMemoryAndGpu(p);

    p.hw_fingerprint = ComputeHwFingerprint(p);

    set_prog(ScanStage::Mods, 62);
    ProbeActiveMods(p);

    const auto reuse = !force_rescan && !cache_path.empty()
        ? RestoreRamAtStartup(cache_path, p) : StartupRamReuse::Miss;
    if (reuse == StartupRamReuse::Miss) {
        set_prog(ScanStage::RamBench, 78);
        RunBoundedRamMicrobench(p);
    }
    p.from_cache = reuse != StartupRamReuse::Miss; // RAM sample provenance, not mod metadata
    p.tune = ComputeAutoTune(p); // based on current CPU/GPU, free RAM and active mods
    if (!cache_path.empty() && ShouldPublishStartupRamProfile(reuse, p))
        SaveHardwareProfile(cache_path, p); // no writes on A/B mod switches or unknown sets
    set_prog(ScanStage::Signatures, p.from_cache ? 90 : 92);
    return p;
}

HardwareProfile HardwareScanner::ScanNow(const std::string& exe_version,const std::string& exe_sha256,
                                         bool force_rescan,const std::wstring& cache_path,
                                         std::atomic<int>* progress,std::atomic<ScanStage>* stage) {
    return ScanWithProgress(PrepareCpuSnapshot(ReadStartupCpuIdentity(),exe_version,exe_sha256),
                            exe_sha256,force_rescan,cache_path,progress,stage,nullptr);
}

HardwareScanner::~HardwareScanner() {
    Wait();
}

void HardwareScanner::StartAsync(const std::string& exe_version,const std::string& exe_sha256,
                                 bool force_rescan,const std::wstring& cache_path) {
    if(running_.load(std::memory_order_acquire))return;
    StartAsyncWithCpu(ReadStartupCpuIdentity(),exe_version,exe_sha256,force_rescan,cache_path);
}

void HardwareScanner::StartAsyncWithCpu(const StartupCpuIdentity& startup,const std::string& exe_version,
                                        const std::string& exe_sha256,bool force_rescan,const std::wstring& cache_path) {
    std::lock_guard<std::mutex> lifecycle(lifecycle_mu_);
    if(running_.load(std::memory_order_acquire))return;
    if(worker_.joinable())worker_.join();
    const bool same=ScanProgressState::MayCarrySignatureProgress(scan_version_,scan_sha_,exe_version,exe_sha256);
    try {
        // A refresh must not advertise its new stage with the old image/RAM
        // still obtainable from GetSnapshot. CPU data alone leaves exe_sha256 empty.
        auto basic=PrepareCpuSnapshot(startup,exe_version,exe_sha256);
        auto worker_copy=basic;
        {
            std::lock_guard<std::mutex> snapshot(mu_);
            profile_=std::move(basic);
            progress_.Begin(same);
            running_.store(true,std::memory_order_release);
        }
        if(!same){scan_version_=exe_version;scan_sha_=exe_sha256;}
        worker_=std::thread([this,exe_sha256,force_rescan,cache_path,cpu=std::move(worker_copy)]() mutable {
        try { HardwareProfile p=ScanWithProgress(std::move(cpu),exe_sha256,force_rescan,cache_path,
                                                 nullptr,nullptr,&progress_);
        {
            std::lock_guard<std::mutex> lk(mu_);
            profile_ = std::move(p);
        }
        progress_.FinishProfile();
        } catch(...) {progress_.Fail();}
        running_.store(false,std::memory_order_release);
    }); } catch(...) {progress_.Fail();running_.store(false,std::memory_order_release);}
}

void HardwareScanner::Wait() {
    std::lock_guard<std::mutex> lifecycle(lifecycle_mu_);
    if (worker_.joinable()) {
        worker_.join();
    }
}

void HardwareScanner::SetSignatureStageDone() {
    progress_.FinishSignatures();
}

HardwareProfile HardwareScanner::GetSnapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return profile_;
}

} // namespace turbo::hw
