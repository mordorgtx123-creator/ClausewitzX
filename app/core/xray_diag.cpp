// SPDX-License-Identifier: MIT
#include "xray_diag.h"
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "logger.h"
#include "../modules/hook_manager.h"
#include "../modules/modules_registry.h"
#include "../modules/render/mod_dx11_state_cache.h"
#include "../sig/hoi4_signatures.h"
#include "../sig/pe_view.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace turbo::xray {
namespace {

// ==============================================================================
// Timing & Atomic State
// ==============================================================================
inline uint64_t QpcNow() noexcept {
    LARGE_INTEGER t{};
    return QueryPerformanceCounter(&t) ? static_cast<uint64_t>(t.QuadPart) : 0ULL;
}

inline int64_t QpcFreq() noexcept {
    static const int64_t f = []() noexcept -> int64_t {
        LARGE_INTEGER li{};
        return (QueryPerformanceFrequency(&li) && li.QuadPart > 0) ? li.QuadPart : 0;
    }();
    return f;
}

inline double TicksToMs(uint64_t ticks) noexcept {
    const int64_t f = QpcFreq();
    return (f > 0) ? (static_cast<double>(ticks) * 1000.0 / static_cast<double>(f)) : 0.0;
}

inline double TicksToSec(uint64_t ticks) noexcept {
    return TicksToMs(ticks) / 1000.0;
}

inline uint32_t FastXrayTid() noexcept {
#if defined(__x86_64__) && defined(__GNUC__)
    uint32_t tid = 0u;
    __asm__("movl %%gs:0x48, %0" : "=r"(tid));
    return tid;
#else
    return static_cast<uint32_t>(GetCurrentThreadId());
#endif
}

std::atomic<bool>     g_active{false};
std::atomic<bool>     g_boot_active{false};
std::atomic<uint64_t> g_t_init_start{0};
std::atomic<uint64_t> g_t_dir_snap_done{0};
std::atomic<uint64_t> g_t_dx11_swapchain{0};
std::atomic<uint64_t> g_t_first_present{0};
std::atomic<uint64_t> g_t_day1_tick{0};
std::atomic<uint64_t> g_dir_snap_entries{0};
std::atomic<double>   g_dir_snap_build_ms{0.0};
std::atomic<uint32_t> g_sim_tid{0};
std::atomic<uint64_t> g_completed_days{0};
std::atomic<bool>     g_boot_dumped{false};
std::atomic<bool>     g_full_dumped{false};
double                g_sum_day_ms = 0.0;
double                g_sum_hour_ms = 0.0;
std::mutex            g_stats_mu;

uintptr_t g_hoi4_base = 0;
uint32_t  g_image_size = 0;

// [XRAY][BOOT][PHASE] dynamic CLoadingScreen::SetStatusText transitions
constexpr size_t kMaxBootPhases = 64u;
struct BootPhaseRec {
    uint64_t qpc = 0u;
    char     label[128]{};
};
BootPhaseRec          g_boot_phases[kMaxBootPhases]{};
std::atomic<uint32_t> g_boot_phase_cnt{0u};
std::mutex            g_boot_phase_mu;
uint32_t              g_rva_set_status_text = 0u;

using FnSetStatusText = void(__fastcall*)(void* self, const void* msvc_str, uint8_t a3, uint8_t a4);
FnSetStatusText g_xr_orig_set_status = nullptr;

bool ReadMsvcStdStringSafe(const void* s, char* out, size_t cap) noexcept {
    if (!s || !out || cap < 2u) return false;
    const auto* b = static_cast<const uint8_t*>(s);
    uint64_t sz = 0u, res = 0u;
    std::memcpy(&sz, b + 0x10, 8);
    std::memcpy(&res, b + 0x18, 8);
    if (sz == 0u || sz > 256u || res < sz || res > 65536u) return false;
    const char* ptr = nullptr;
    if (res >= 16u) {
        std::memcpy(&ptr, b, 8);
    } else {
        ptr = reinterpret_cast<const char*>(b);
    }
    if (!ptr) return false;
    const size_t n = std::min<size_t>(static_cast<size_t>(sz), cap - 1u);
    size_t j = 0u;
    for (size_t i = 0u; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(ptr[i]);
        if (c == 0u) break;
        if (c < 32u || c == 127u) out[j++] = ' ';
        else out[j++] = static_cast<char>(c);
    }
    out[j] = '\0';
    return j > 0u;
}

void __fastcall Xray_SetStatusText(void* self, const void* msvc_str, uint8_t a3, uint8_t a4) {
    if (g_boot_active.load(std::memory_order_relaxed)) {
        char lbl[128]{};
        if (ReadMsvcStdStringSafe(msvc_str, lbl, sizeof(lbl))) {
            const uint64_t now = QpcNow();
            std::lock_guard<std::mutex> lk(g_boot_phase_mu);
            const uint32_t cnt = g_boot_phase_cnt.load(std::memory_order_relaxed);
            if (cnt == 0u || std::strcmp(g_boot_phases[cnt - 1u].label, lbl) != 0) {
                if (cnt < kMaxBootPhases) {
                    g_boot_phases[cnt].qpc = now;
                    std::memcpy(g_boot_phases[cnt].label, lbl, sizeof(lbl));
                    g_boot_phase_cnt.store(cnt + 1u, std::memory_order_release);
                }
            }
        }
    }
    g_xr_orig_set_status(self, msvc_str, a3, a4);
}

// ==============================================================================
// 1. [XRAY][BOOT] Per-Extension Real File I/O + Passthrough Breakdown
// ==============================================================================
enum ExtBucket : size_t {
    ExtTxt = 0, ExtYml, ExtDds, ExtTga, ExtBmp, ExtMesh, ExtGfx, ExtGui,
    ExtAudio, ExtArchive, ExtOther, ExtCount
};
static constexpr const char* kExtNames[ExtCount] = {
    ".txt", ".yml", ".dds", ".tga", ".bmp", ".mesh", ".gfx", ".gui",
    ".ogg/.wav", ".zip/.bin", "other"
};

struct alignas(64) ExtStats {
    std::atomic<uint64_t> open_hits{0};
    std::atomic<uint64_t> read_calls{0};
    std::atomic<uint64_t> read_bytes{0};
    std::atomic<uint64_t> open_ticks{0};
    std::atomic<uint64_t> read_ticks{0};
};
ExtStats g_ext_stats[ExtCount]{};

// Separate PHYSFS_readBytes and zlib inflate boot counters
std::atomic<uint64_t> g_pfs_read_calls{0}, g_pfs_read_bytes{0}, g_pfs_read_ticks{0};
std::atomic<uint64_t> g_zlib_inf_calls{0}, g_zlib_inf_bytes{0}, g_zlib_inf_ticks{0};

constexpr bool CiEq(wchar_t a, char b) noexcept {
    if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a + 32u);
    return a == static_cast<wchar_t>(static_cast<unsigned char>(b));
}

ExtBucket ClassifyExtW(const wchar_t* path) noexcept {
    if (!path || !path[0]) return ExtOther;
    const wchar_t* dot = nullptr;
    for (const wchar_t* p = path; *p; ++p) {
        if (*p == L'.') dot = p;
        else if (*p == L'\\' || *p == L'/') dot = nullptr;
    }
    if (!dot) return ExtOther;
    auto eq = [&](const char* ext) noexcept -> bool {
        size_t i = 0;
        while (ext[i] && dot[i]) {
            if (!CiEq(dot[i], ext[i])) return false;
            ++i;
        }
        return ext[i] == '\0' && dot[i] == L'\0';
    };
    if (eq(".txt"))  return ExtTxt;
    if (eq(".yml") || eq(".yaml")) return ExtYml;
    if (eq(".dds"))  return ExtDds;
    if (eq(".tga"))  return ExtTga;
    if (eq(".bmp"))  return ExtBmp;
    if (eq(".mesh") || eq(".anim") || eq(".asset")) return ExtMesh;
    if (eq(".gfx") || eq(".fxh") || eq(".shader")) return ExtGfx;
    if (eq(".gui"))  return ExtGui;
    if (eq(".ogg") || eq(".wav")) return ExtAudio;
    if (eq(".zip") || eq(".hoi4") || eq(".bin") || eq(".pak")) return ExtArchive;
    return ExtOther;
}

// Striped handle->ext map for real CreateFileW read handles during boot
constexpr size_t kHandleShards = 16;
struct alignas(64) HandleShard {
    std::mutex mu;
    std::unordered_map<uintptr_t, uint8_t> map;
};
HandleShard g_handle_shards[kHandleShards]{};

inline size_t HandleShardIdx(HANDLE h) noexcept {
    const uintptr_t k = reinterpret_cast<uintptr_t>(h);
    return static_cast<size_t>(((k >> 2u) ^ (k >> 7u)) & (kHandleShards - 1u));
}

void TrackOpenHandle(HANDLE h, ExtBucket b) noexcept {
    if (!h || h == INVALID_HANDLE_VALUE) return;
    auto& sh = g_handle_shards[HandleShardIdx(h)];
    std::lock_guard<std::mutex> lk(sh.mu);
    if (sh.map.size() < 4096u) sh.map[reinterpret_cast<uintptr_t>(h)] = static_cast<uint8_t>(b);
}

bool LookupHandle(HANDLE h, ExtBucket& out) noexcept {
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    auto& sh = g_handle_shards[HandleShardIdx(h)];
    std::lock_guard<std::mutex> lk(sh.mu);
    const auto it = sh.map.find(reinterpret_cast<uintptr_t>(h));
    if (it == sh.map.end()) return false;
    out = static_cast<ExtBucket>(it->second);
    return true;
}

void ForgetHandle(HANDLE h) noexcept {
    if (!h || h == INVALID_HANDLE_VALUE) return;
    auto& sh = g_handle_shards[HandleShardIdx(h)];
    std::lock_guard<std::mutex> lk(sh.mu);
    sh.map.erase(reinterpret_cast<uintptr_t>(h));
}

// Passthrough folder/extension histogram (tracks paths that bypass DirectorySnapshot)
std::mutex g_pt_mu;
std::unordered_map<std::string, uint64_t> g_pt_buckets;

std::string MakePassthroughKey(const wchar_t* w) {
    if (!w || !w[0]) return "(null)";
    char buf[260]{};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, buf, sizeof(buf) - 1, nullptr, nullptr);
    if (n <= 1) return "(conv_err)";
    std::string s(buf);
    for (char& c : s) {
        if (c == '/') c = '\\';
        else if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32u);
    }
    // Extract key segment (e.g. "documents\...\save games", "hearts of iron iv\gfx", etc.) + ext
    const char* ext = "";
    const size_t dot = s.find_last_of('.');
    const size_t slash = s.find_last_of('\\');
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
        ext = s.c_str() + dot;
    }
    // Keep top 2 folders after "hearts of iron iv\" if present
    const std::string marker = "hearts of iron iv\\";
    const size_t mp = s.find(marker);
    std::string folder;
    if (mp != std::string::npos) {
        const size_t start = mp + marker.size();
        const size_t s1 = s.find('\\', start);
        const size_t s2 = (s1 != std::string::npos) ? s.find('\\', s1 + 1) : std::string::npos;
        const size_t end = (s2 != std::string::npos) ? s2 : ((s1 != std::string::npos) ? s1 : s.size());
        folder = s.substr(start, std::min<size_t>(end - start, 40u));
    } else if (slash != std::string::npos) {
        folder = s.substr(0, std::min<size_t>(slash, 40u));
    } else {
        folder = s.substr(0, std::min<size_t>(s.size(), 40u));
    }
    return folder + " [" + (ext[0] ? ext : "<dir>") + "]";
}

// Early Boot IAT hooks (installed on hoi4.exe IAT BEFORE SaveZlibModule)
using FnCreateFileW = HANDLE(WINAPI*)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
using FnReadFile    = BOOL(WINAPI*)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
using FnCloseHandle = BOOL(WINAPI*)(HANDLE);

FnCreateFileW g_xr_orig_cfw = nullptr;
FnReadFile    g_xr_orig_rf  = nullptr;
FnCloseHandle g_xr_orig_ch  = nullptr;

struct IatPatch { void** slot; void* orig; };
std::vector<IatPatch> g_xr_iat;

HANDLE WINAPI Xray_CreateFileW(LPCWSTR fn, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                               DWORD disp, DWORD flags, HANDLE tmpl) {
    if (!g_boot_active.load(std::memory_order_relaxed)) {
        return g_xr_orig_cfw(fn, access, share, sa, disp, flags, tmpl);
    }
    const bool is_read = (access & GENERIC_READ) != 0u && (access & GENERIC_WRITE) == 0u;
    const uint64_t t0 = is_read ? QpcNow() : 0u;
    HANDLE h = g_xr_orig_cfw(fn, access, share, sa, disp, flags, tmpl);
    if (is_read && h != INVALID_HANDLE_VALUE) {
        const uint64_t dt = QpcNow() - t0;
        const ExtBucket b = ClassifyExtW(fn);
        g_ext_stats[b].open_hits.fetch_add(1u, std::memory_order_relaxed);
        g_ext_stats[b].open_ticks.fetch_add(dt, std::memory_order_relaxed);
        TrackOpenHandle(h, b);
    }
    return h;
}

BOOL WINAPI Xray_ReadFile(HANDLE h, LPVOID buf, DWORD bytes, LPDWORD read, LPOVERLAPPED ov) {
    if (!g_boot_active.load(std::memory_order_relaxed)) {
        return g_xr_orig_rf(h, buf, bytes, read, ov);
    }
    ExtBucket b = ExtOther;
    if (!LookupHandle(h, b)) {
        return g_xr_orig_rf(h, buf, bytes, read, ov);
    }
    const uint64_t t0 = QpcNow();
    const BOOL ok = g_xr_orig_rf(h, buf, bytes, read, ov);
    const uint64_t dt = QpcNow() - t0;
    g_ext_stats[b].read_calls.fetch_add(1u, std::memory_order_relaxed);
    g_ext_stats[b].read_ticks.fetch_add(dt, std::memory_order_relaxed);
    if (ok && read) g_ext_stats[b].read_bytes.fetch_add(*read, std::memory_order_relaxed);
    return ok;
}

BOOL WINAPI Xray_CloseHandle(HANDLE h) {
    if (g_boot_active.load(std::memory_order_relaxed)) {
        ForgetHandle(h);
    }
    return g_xr_orig_ch(h);
}

bool PatchExeIatSlot(uintptr_t base, const char* dll_name, const char* fn_name, void* detour, void** orig_out) {
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size) return false;
    auto* imp = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; imp->Name; ++imp) {
        if (_stricmp(reinterpret_cast<const char*>(base + imp->Name), dll_name) != 0) continue;
        if (!imp->OriginalFirstThunk || !imp->FirstThunk) continue;
        auto* oft = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + imp->OriginalFirstThunk);
        auto* ft  = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + imp->FirstThunk);
        for (; oft->u1.AddressOfData; ++oft, ++ft) {
            if (IMAGE_SNAP_BY_ORDINAL64(oft->u1.Ordinal)) continue;
            auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + oft->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(ibn->Name), fn_name) != 0) continue;
            void** slot = reinterpret_cast<void**>(&ft->u1.Function);
            void* cur = *slot;
            if (!cur) return false;
            *orig_out = cur;
            std::atomic_thread_fence(std::memory_order_release);
            DWORD old_prot = 0;
            if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) return false;
            InterlockedExchangePointer(slot, detour);
            DWORD dummy = 0;
            VirtualProtect(slot, sizeof(void*), old_prot, &dummy);
            g_xr_iat.push_back({slot, cur});
            return true;
        }
    }
    return false;
}

// PHYSFS_readBytes & zlib inflate boot-phase wrappers
using FnPfsReadBytes = int64_t(__fastcall*)(void*, void*, uint64_t);
using FnZlibInflate  = int(__fastcall*)(void*, int);
FnPfsReadBytes g_xr_orig_pfs_rb = nullptr;
FnZlibInflate  g_xr_orig_inf    = nullptr;

int64_t __fastcall Xray_PfsReadBytes(void* h, void* buf, uint64_t len) {
    if (!g_boot_active.load(std::memory_order_relaxed)) {
        return g_xr_orig_pfs_rb(h, buf, len);
    }
    const uint64_t t0 = QpcNow();
    const int64_t r = g_xr_orig_pfs_rb(h, buf, len);
    const uint64_t dt = QpcNow() - t0;
    g_pfs_read_calls.fetch_add(1u, std::memory_order_relaxed);
    if (r > 0) g_pfs_read_bytes.fetch_add(static_cast<uint64_t>(r), std::memory_order_relaxed);
    g_pfs_read_ticks.fetch_add(dt, std::memory_order_relaxed);
    return r;
}

int __fastcall Xray_Inflate(void* strm, int flush) {
    if (!g_boot_active.load(std::memory_order_relaxed)) {
        return g_xr_orig_inf(strm, flush);
    }
    // z_stream::avail_out sits at offset +0x20 on Win64 (next_in(8), avail_in(4), pad(4), total_in(4), pad(4), next_out(8), avail_out(4))
    const uint32_t av_before = strm ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(strm) + 0x20) : 0u;
    const uint64_t t0 = QpcNow();
    const int rc = g_xr_orig_inf(strm, flush);
    const uint64_t dt = QpcNow() - t0;
    const uint32_t av_after = strm ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(strm) + 0x20) : 0u;
    g_zlib_inf_calls.fetch_add(1u, std::memory_order_relaxed);
    if (av_before >= av_after) g_zlib_inf_bytes.fetch_add(av_before - av_after, std::memory_order_relaxed);
    g_zlib_inf_ticks.fetch_add(dt, std::memory_order_relaxed);
    return rc;
}

// ==============================================================================
// 2. Dynamic 0-RVA Function Timers (Render / Hourly / AI / Daily)
//    Pure SSE2 ABI-preserving shadow-frame stubs (NO hardcoded RVAs!).
// ==============================================================================
enum XraySlot : uint32_t {
    // Render (0..2)
    XrGmapUpdate = 0,
    XrEntityAnimUpdate,
    XrScriptedWinMgrUpd,
    // Hourly 7-stage ParFor + serials (3..22)
    XrParFor_S1_Wall,
    XrParFor_S1_Body,
    XrParFor_S2_Wall,
    XrParFor_S2_Body,
    XrParFor_S3_Wall,
    XrParFor_S3_Body,
    XrSerial_S3_Post,
    XrParFor_S4_Wall,
    XrParFor_S4_Body,
    XrSerial_TradePrep,
    XrUpdateTrade,
    XrSerial_PostS4_0,
    XrSerial_PostS4_1,
    XrParFor_S5_Wall,
    XrParFor_S5_Body,
    XrParFor_S6_Wall,
    XrParFor_S6_Body,
    XrParFor_S7_Wall,
    XrParFor_S7_Body,
    XrHourlyCtryComp,
    // AI (23..39)
    XrCtryAi_v4_Hourly,
    XrCtryAi_v5_Daily,
    XrCtryAi_v6_SubTick,
    XrCAICore_UpdatePar,
    XrCAICore_020DD720,
    XrCAICore_020DD500_Sub, // Timed inside C++ wrapper on ForEachTask (never MinHooked directly!)
    XrCAICore_ForEachTask,
    XrCAICore_ForEachPred,
    XrAI_013C7180,
    XrAI_013C6D60,
    XrAI_013C3B80,
    XrAI_013C16F0,
    XrCAICore_020DD670,
    XrAI_002C3350,
    XrCAICore_020DD6C0,
    XrCAICore_020DDB70,
    XrAI_QueueDrain,
    // Daily (40..43)
    XrDaily_ECA3D0,
    XrDaily_F2BD60,
    XrDaily_F0C0B0,
    XrDaily_1D0670,
    // Render Sub (44..86): entity_anim_sub2 + 32 gmap_update callees + 10 entity_anim_sub2 callees
    XrEntityAnimSub2,
    XrGmapSub00, XrGmapSub01, XrGmapSub02, XrGmapSub03,
    XrGmapSub04, XrGmapSub05, XrGmapSub06, XrGmapSub07,
    XrGmapSub08, XrGmapSub09, XrGmapSub10, XrGmapSub11,
    XrGmapSub12, XrGmapSub13, XrGmapSub14, XrGmapSub15,
    XrGmapSub16, XrGmapSub17, XrGmapSub18, XrGmapSub19,
    XrGmapSub20, XrGmapSub21, XrGmapSub22, XrGmapSub23,
    XrGmapSub24, XrGmapSub25, XrGmapSub26, XrGmapSub27,
    XrGmapSub28, XrGmapSub29, XrGmapSub30, XrGmapSub31,
    XrEanimSub00, XrEanimSub01, XrEanimSub02, XrEanimSub03, XrEanimSub04,
    XrEanimSub05, XrEanimSub06, XrEanimSub07, XrEanimSub08, XrEanimSub09,
    // Pass 5 Strike 2: HOURLY_TOP (gamestate.{hourly,daily,weekly,monthly} + 24 direct callees of gamestate.hourly)
    XrHourlyTop00, XrHourlyTop01, XrHourlyTop02, XrHourlyTop03,
    XrHourlyTop04, XrHourlyTop05, XrHourlyTop06, XrHourlyTop07,
    XrHourlyTop08, XrHourlyTop09, XrHourlyTop10, XrHourlyTop11,
    XrHourlyTop12, XrHourlyTop13, XrHourlyTop14, XrHourlyTop15,
    XrHourlyTop16, XrHourlyTop17, XrHourlyTop18, XrHourlyTop19,
    XrHourlyTop20, XrHourlyTop21, XrHourlyTop22, XrHourlyTop23,
    XrHourlyTop24, XrHourlyTop25, XrHourlyTop26, XrHourlyTop27,
    // Pass 5 Strike 2: BOOT_SUB (Phase 08 x6, Phase 10 x6, Phase 20 x4)
    XrBootSub00, XrBootSub01, XrBootSub02, XrBootSub03,
    XrBootSub04, XrBootSub05, XrBootSub06, XrBootSub07,
    XrBootSub08, XrBootSub09, XrBootSub10, XrBootSub11,
    XrBootSub12, XrBootSub13, XrBootSub14, XrBootSub15,
    XrSlotCount
};
static_assert(XrSlotCount == 131u);

const char* const kSlotNames[XrSlotCount] = {
    "gmap_update", "entity_anim_update", "scripted_win_mgr_upd",
    "ParFor_S1_Wall", "ParFor_S1_Body",
    "ParFor_S2_Wall", "ParFor_S2_Body",
    "ParFor_S3_Wall", "ParFor_S3_Body", "Serial_S3_Post",
    "ParFor_S4_Wall", "ParFor_S4_Body", "Serial_TradePrep", "UpdateTrade", "Serial_PostS4_0", "Serial_PostS4_1",
    "ParFor_S5_Wall", "ParFor_S5_Body",
    "ParFor_S6_Wall", "ParFor_S6_Body",
    "ParFor_S7_Wall", "ParFor_S7_Body", "HourlyCtryComp",
    "CCtryAI_v4_Hourly", "CCtryAI_v5_Daily", "CCtryAI_v6_SubTick", "CAICore_UpdatePar",
    "CAICore_020DD720", "CAICore_020DD500_Sub", "CAICore_ForEachTask", "CAICore_ForEachPred",
    "AI_013C7180", "AI_013C6D60", "AI_013C3B80",
    "AI_013C16F0", "CAICore_020DD670", "AI_002C3350", "CAICore_020DD6C0",
    "CAICore_020DDB70", "AI_QueueDrain",
    "Daily_ECA3D0", "Daily_F2BD60", "Daily_F0C0B0", "Daily_1D0670",
    "entity_anim_sub2",
    "gmap_sub_00", "gmap_sub_01", "gmap_sub_02", "gmap_sub_03",
    "gmap_sub_04", "gmap_sub_05", "gmap_sub_06", "gmap_sub_07",
    "gmap_sub_08", "gmap_sub_09", "gmap_sub_10", "gmap_sub_11",
    "gmap_sub_12", "gmap_sub_13", "gmap_sub_14", "gmap_sub_15",
    "gmap_sub_16", "gmap_sub_17", "gmap_sub_18", "gmap_sub_19",
    "gmap_sub_20", "gmap_sub_21", "gmap_sub_22", "gmap_sub_23",
    "gmap_sub_24", "gmap_sub_25", "gmap_sub_26", "gmap_sub_27",
    "gmap_sub_28", "gmap_sub_29", "gmap_sub_30", "gmap_sub_31",
    "eanim_sub_00", "eanim_sub_01", "eanim_sub_02", "eanim_sub_03", "eanim_sub_04",
    "eanim_sub_05", "eanim_sub_06", "eanim_sub_07", "eanim_sub_08", "eanim_sub_09",
    "htop_00", "htop_01", "htop_02", "htop_03", "htop_04", "htop_05", "htop_06",
    "htop_07", "htop_08", "htop_09", "htop_10", "htop_11", "htop_12", "htop_13",
    "htop_14", "htop_15", "htop_16", "htop_17", "htop_18", "htop_19", "htop_20",
    "htop_21", "htop_22", "htop_23", "htop_24", "htop_25", "htop_26", "htop_27",
    "bsub_00", "bsub_01", "bsub_02", "bsub_03", "bsub_04", "bsub_05", "bsub_06", "bsub_07",
    "bsub_08", "bsub_09", "bsub_10", "bsub_11", "bsub_12", "bsub_13", "bsub_14", "bsub_15"
};

const char* const kSlotGroup[XrSlotCount] = {
    "RENDER","RENDER","RENDER",
    "HOURLY","HOURLY","HOURLY","HOURLY","HOURLY","HOURLY","HOURLY",
    "HOURLY","HOURLY","HOURLY","HOURLY","HOURLY","HOURLY",
    "HOURLY","HOURLY","HOURLY","HOURLY","HOURLY","HOURLY","HOURLY",
    "AI","AI","AI","AI","AI","AI","AI","AI","AI","AI","AI","AI","AI","AI","AI","AI","AI",
    "DAILY","DAILY","DAILY","DAILY",
    "RSUB",
    "RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB",
    "RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB",
    "RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB",
    "RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB",
    "RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB","RSUB",
    "HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP",
    "HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP",
    "HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP","HTOP",
    "BSUB","BSUB","BSUB","BSUB","BSUB","BSUB","BSUB","BSUB",
    "BSUB","BSUB","BSUB","BSUB","BSUB","BSUB","BSUB","BSUB"
};

char g_dynamic_slot_names[XrSlotCount][48]{};
inline const char* GetSlotName(uint32_t s) noexcept {
    if (s < XrSlotCount && g_dynamic_slot_names[s][0] != '\0') return g_dynamic_slot_names[s];
    return (s < XrSlotCount) ? kSlotNames[s] : "?";
}

uint32_t g_resolved_rvas[XrSlotCount]{};
void*    g_orig_targets[XrSlotCount]{};
void*    g_addr_020dd500 = nullptr; // Matches fn pointer passed to CAICore_ForEachTask!

// Per-worker alignas(64) accumulators (zero contention across parallel workers!)
constexpr size_t kXrWorkers = 64u;
struct alignas(64) XrCounterCell {
    uint64_t calls = 0u;
    uint64_t total_ticks = 0u;
    uint64_t main_ticks = 0u; // Subset executed on the main simulation thread
};
struct alignas(64) XrWorker {
    std::atomic<uint32_t> tid{0u};
    XrCounterCell cells[XrSlotCount]{};
};
XrWorker g_xr_workers[kXrWorkers]{};

constexpr size_t kXrShadowDepth = 32u;
struct XrShadowFrame {
    void*    orig_ret = nullptr;
    uint64_t start_ticks = 0u;
    uint32_t slot_idx = 0u;
};
struct alignas(64) XrShadowSlot {
    std::atomic<uint32_t> tid{0u};
    uint32_t depth = 0u;
    XrShadowFrame frames[kXrShadowDepth]{};
};
XrShadowSlot g_xr_shadow[kXrWorkers]{};

inline XrWorker* ClaimWorker(uint32_t tid) noexcept {
    if (!tid) return nullptr;
    size_t i = ((tid >> 2u) ^ (tid >> 11u)) & (kXrWorkers - 1u);
    if (g_xr_workers[i].tid.load(std::memory_order_relaxed) == tid) [[likely]] return &g_xr_workers[i];
    for (size_t n = 0; n < kXrWorkers; ++n, i = (i + 1u) & (kXrWorkers - 1u)) {
        uint32_t cur = g_xr_workers[i].tid.load(std::memory_order_relaxed);
        if (cur == tid) return &g_xr_workers[i];
        if (cur == 0u && g_xr_workers[i].tid.compare_exchange_strong(cur, tid, std::memory_order_relaxed)) {
            return &g_xr_workers[i];
        }
    }
    return nullptr;
}

inline XrShadowSlot* ClaimShadow(uint32_t tid) noexcept {
    if (!tid) return nullptr;
    size_t i = ((tid >> 2u) ^ (tid >> 11u)) & (kXrWorkers - 1u);
    if (g_xr_shadow[i].tid.load(std::memory_order_relaxed) == tid) [[likely]] return &g_xr_shadow[i];
    for (size_t n = 0; n < kXrWorkers; ++n, i = (i + 1u) & (kXrWorkers - 1u)) {
        uint32_t cur = g_xr_shadow[i].tid.load(std::memory_order_relaxed);
        if (cur == tid) return &g_xr_shadow[i];
        if (cur == 0u && g_xr_shadow[i].tid.compare_exchange_strong(cur, tid, std::memory_order_relaxed)) {
            return &g_xr_shadow[i];
        }
    }
    return nullptr;
}

// Record direct C++ timing into worker cell (used by ForEachTask wrapper too).
inline void AddSlotSample(uint32_t tid, uint32_t slot, uint64_t dt) noexcept {
    auto* w = ClaimWorker(tid);
    if (!w || slot >= XrSlotCount) return;
    auto& c = w->cells[slot];
    c.calls += 1u;
    c.total_ticks += dt;
    const uint32_t sim = g_sim_tid.load(std::memory_order_relaxed);
    if (sim != 0u && tid == sim) c.main_ticks += dt;
}

// [XRAY][AI_TASK] Per-thread callback saver + 64-entry atomic vtable histogram (zero __emutls!)
struct alignas(64) XrTaskCbSlot {
    std::atomic<uint32_t> tid{0u};
    void* cur_fn = nullptr;
};
XrTaskCbSlot g_xr_task_cb[kXrWorkers]{};

inline XrTaskCbSlot* ClaimTaskCb(uint32_t tid) noexcept {
    if (!tid) return nullptr;
    size_t i = ((tid >> 2u) ^ (tid >> 11u)) & (kXrWorkers - 1u);
    if (g_xr_task_cb[i].tid.load(std::memory_order_relaxed) == tid) [[likely]] return &g_xr_task_cb[i];
    for (size_t n = 0; n < kXrWorkers; ++n, i = (i + 1u) & (kXrWorkers - 1u)) {
        uint32_t cur = g_xr_task_cb[i].tid.load(std::memory_order_relaxed);
        if (cur == tid) return &g_xr_task_cb[i];
        if (cur == 0u && g_xr_task_cb[i].tid.compare_exchange_strong(cur, tid, std::memory_order_relaxed)) {
            return &g_xr_task_cb[i];
        }
    }
    return nullptr;
}

constexpr size_t kAiTaskHistSize = 64u;
struct alignas(64) AiTaskHistSlot {
    std::atomic<uint32_t> vtbl_rva{0u};
    std::atomic<uint64_t> calls{0u};
    std::atomic<uint64_t> total_ticks{0u};
    std::atomic<uint64_t> main_ticks{0u};
};
AiTaskHistSlot g_ai_task_hist[kAiTaskHistSize]{};

using FnTaskCb = void(__fastcall*)(void* task);
void __fastcall Xray_TaskCallbackProxy(void* task) {
    const uint32_t tid = FastXrayTid();
    auto* slot = ClaimTaskCb(tid);
    void* fn_ptr = slot ? slot->cur_fn : nullptr;
    if (!fn_ptr) return;
    uint32_t vrva = 0xFFFFFFFFu;
    if (task && g_hoi4_base && g_image_size) {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(task);
        if (vt >= g_hoi4_base && (vt - g_hoi4_base) < g_image_size) {
            vrva = static_cast<uint32_t>(vt - g_hoi4_base);
        }
    }
    const uint64_t t0 = QpcNow();
    reinterpret_cast<FnTaskCb>(fn_ptr)(task);
    const uint64_t dt = QpcNow() - t0;
    const uint32_t sim = g_sim_tid.load(std::memory_order_relaxed);
    const bool is_main = (sim != 0u && tid == sim);
    if (vrva != 0u) {
        size_t idx = ((vrva >> 3u) ^ (vrva >> 11u)) & (kAiTaskHistSize - 1u);
        for (size_t p = 0; p < kAiTaskHistSize; ++p, idx = (idx + 1u) & (kAiTaskHistSize - 1u)) {
            uint32_t cur = g_ai_task_hist[idx].vtbl_rva.load(std::memory_order_relaxed);
            if (cur == vrva) {
                g_ai_task_hist[idx].calls.fetch_add(1u, std::memory_order_relaxed);
                g_ai_task_hist[idx].total_ticks.fetch_add(dt, std::memory_order_relaxed);
                if (is_main) g_ai_task_hist[idx].main_ticks.fetch_add(dt, std::memory_order_relaxed);
                break;
            }
            if (cur == 0u && g_ai_task_hist[idx].vtbl_rva.compare_exchange_strong(cur, vrva, std::memory_order_relaxed)) {
                g_ai_task_hist[idx].calls.fetch_add(1u, std::memory_order_relaxed);
                g_ai_task_hist[idx].total_ticks.fetch_add(dt, std::memory_order_relaxed);
                if (is_main) g_ai_task_hist[idx].main_ticks.fetch_add(dt, std::memory_order_relaxed);
                break;
            }
        }
    }
}

// Special wrapper for CAICore::ForEachTask (0x020DE360): times total, callback subset & vtable histogram!
using FnForEachTask = void(__fastcall*)(void* vec, void* fn);
void __fastcall Xray_ForEachTaskWrapper(void* vec, void* fn) {
    auto* orig = reinterpret_cast<FnForEachTask>(g_orig_targets[XrCAICore_ForEachTask]);
    if (!g_active.load(std::memory_order_relaxed) || g_completed_days.load(std::memory_order_relaxed) >= 15u) {
        orig(vec, fn);
        return;
    }
    const uint32_t tid = FastXrayTid();
    auto* cb_slot = fn ? ClaimTaskCb(tid) : nullptr;
    void* prev_fn = nullptr;
    const bool wrap_cb = (cb_slot != nullptr && fn != nullptr);
    if (wrap_cb) {
        prev_fn = cb_slot->cur_fn;
        cb_slot->cur_fn = fn;
    }
    const uint64_t t0 = QpcNow();
    orig(vec, wrap_cb ? reinterpret_cast<void*>(&Xray_TaskCallbackProxy) : fn);
    const uint64_t dt = QpcNow() - t0;
    if (wrap_cb) {
        cb_slot->cur_fn = prev_fn;
    }
    AddSlotSample(tid, XrCAICore_ForEachTask, dt);
    if (g_addr_020dd500 && fn == g_addr_020dd500) {
        AddSlotSample(tid, XrCAICore_020DD500_Sub, dt);
    }
}

// Safe MSVC x64 RTTI name resolver (used only during DumpReport, zero hot-path risk).
std::string ResolveMsvcRttiName(const sig::PeView& pe, uint32_t vtbl_rva) {
    if (vtbl_rva == 0u || vtbl_rva == 0xFFFFFFFFu || vtbl_rva < 8u) return "(non-image)";
    uint32_t col_rva = 0u;
    if (!pe.ReadPtrRva(vtbl_rva - 8u, col_rva) || !pe.IsRdataRva(col_rva, 0x18u)) return "(no-col)";
    uint32_t sig_val = 0u, td_rva = 0u;
    if (!pe.ReadU32(col_rva, sig_val) || sig_val != 1u) return "(bad-col)";
    if (!pe.ReadU32(col_rva + 0x0Cu, td_rva) || !td_rva) return "(no-td)";
    const uint8_t* nm = pe.RvaToPtr(td_rva + 0x10u, 2u);
    if (!nm) return "(bad-td)";
    char buf[96]{};
    size_t j = 0u;
    for (size_t i = 0u; i + 1u < sizeof(buf); ++i) {
        const uint8_t* cp = pe.RvaToPtr(td_rva + 0x10u + static_cast<uint32_t>(i), 1u);
        if (!cp) break;
        const unsigned char c = *cp;
        if (c == 0u) break;
        buf[j++] = (c >= 32u && c < 127u) ? static_cast<char>(c) : '?';
    }
    buf[j] = '\0';
    return (j > 0u) ? std::string(buf) : std::string("(empty-td)");
}

// Dynamic 0-RVA instruction helpers (strictly reads PE image via PeView bounds!)
void ExtractCalls(const sig::PeView& pe, uint32_t fn_rva, uint32_t max_bytes,
                  std::vector<uint32_t>& out_targets, std::vector<uint32_t>* out_sites = nullptr) {
    out_targets.clear();
    if (out_sites) out_sites->clear();
    if (!fn_rva) return;
    uint32_t b = 0, e = 0;
    uint32_t start = fn_rva, len = max_bytes;
    if (pe.LookupFunction(fn_rva, b, e) && e > b) {
        start = b;
        len = std::min<uint32_t>(e - b, max_bytes);
    }
    const uint8_t* p = pe.RvaToPtr(start, len);
    if (!p) return;
    for (uint32_t i = 0; i + 5u <= len; ++i) {
        if (p[i] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, p + i + 1, 4);
            const int64_t tgt = static_cast<int64_t>(start + i + 5u) + rel;
            if (tgt > 0 && tgt < static_cast<int64_t>(pe.Identity().size_of_image) &&
                pe.IsTextRva(static_cast<uint32_t>(tgt), 16u)) {
                out_targets.push_back(static_cast<uint32_t>(tgt));
                if (out_sites) out_sites->push_back(start + i);
                i += 4u;
            }
        }
    }
}

uint32_t FindFirstTailJmp(const sig::PeView& pe, uint32_t fn_rva, uint32_t max_bytes = 0x80u) {
    uint32_t b = 0, e = 0;
    if (!fn_rva || !pe.LookupFunction(fn_rva, b, e) || e <= b) return 0u;
    const uint32_t len = std::min<uint32_t>(e - b, max_bytes);
    const uint8_t* p = pe.RvaToPtr(b, len);
    if (!p) return 0u;
    for (uint32_t i = 0; i + 5u <= len; ++i) {
        if (p[i] == 0xE9u) {
            int32_t rel = 0;
            std::memcpy(&rel, p + i + 1, 4);
            const int64_t tgt = static_cast<int64_t>(b + i + 5u) + rel;
            if (tgt > 0 && (tgt < b || tgt >= e) && pe.IsTextRva(static_cast<uint32_t>(tgt), 16u)) {
                return static_cast<uint32_t>(tgt);
            }
        }
    }
    return 0u;
}

// Raw call extractor that ignores split .pdata ranges and stops at ret;int3 (C3 CC).
void ExtractCallsRaw(const sig::PeView& pe, uint32_t fn_rva, uint32_t max_bytes,
                     std::vector<uint32_t>& out_targets) {
    out_targets.clear();
    if (!fn_rva) return;
    const uint8_t* p = pe.RvaToPtr(fn_rva, 16u);
    if (!p) return;
    const uint32_t text_end = pe.Text().va + pe.Text().SpanSize();
    const uint32_t len = (fn_rva < text_end) ? std::min<uint32_t>(max_bytes, text_end - fn_rva) : 0u;
    if (!len) return;
    p = pe.RvaToPtr(fn_rva, len);
    if (!p) return;
    for (uint32_t i = 0; i + 5u <= len; ++i) {
        if (p[i] == 0xC3u && i + 1u < len && p[i + 1u] == 0xCCu) break;
        if (p[i] == 0xE8u) {
            int32_t rel = 0;
            std::memcpy(&rel, p + i + 1, 4);
            const int64_t tgt = static_cast<int64_t>(fn_rva + i + 5u) + rel;
            if (tgt > 0 && tgt < static_cast<int64_t>(pe.Identity().size_of_image) &&
                pe.IsTextRva(static_cast<uint32_t>(tgt), 16u)) {
                out_targets.push_back(static_cast<uint32_t>(tgt));
                i += 4u;
            }
        }
    }
}

uint32_t FindFirstLeaCodeTarget(const sig::PeView& pe, uint32_t fn_rva, uint32_t max_bytes = 0x60u) {
    uint32_t b = 0, e = 0;
    if (!fn_rva || !pe.LookupFunction(fn_rva, b, e) || e <= b) return 0u;
    const uint32_t len = std::min<uint32_t>(e - b, max_bytes);
    const uint8_t* p = pe.RvaToPtr(b, len);
    if (!p) return 0u;
    for (uint32_t i = 0; i + 7u <= len; ++i) {
        if (p[i] == 0x48u && p[i + 1] == 0x8Du && p[i + 2] == 0x15u) { // lea rdx, [rip+disp32]
            int32_t disp = 0;
            std::memcpy(&disp, p + i + 3, 4);
            const int64_t tgt = static_cast<int64_t>(b + i + 7u) + disp;
            if (tgt > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt), 8u)) {
                return static_cast<uint32_t>(tgt);
            }
        }
    }
    return 0u;
}

bool ReadVtblEntry(const sig::PeView& pe, uint32_t vtbl_rva, size_t idx, uint32_t& out_rva) {
    out_rva = 0u;
    if (!vtbl_rva) return false;
    uint32_t r = 0u;
    if (!pe.ReadPtrRva(vtbl_rva + static_cast<uint32_t>(idx * 8u), r)) return false;
    if (!pe.IsTextRva(r, 8u)) return false;
    out_rva = r;
    return true;
}

// Finds the 1st direct call inside a ParallelFor wrapper (after runtime helper) -> worker body.
uint32_t ExtractParForBody(const sig::PeView& pe, uint32_t wall_rva) {
    std::vector<uint32_t> calls;
    ExtractCalls(pe, wall_rva, 0x100u, calls);
    // In hoi4.exe ParallelFor wrappers: calls[0]=profiler/task helper (high RVA > 0x02400000), calls[1]=worker body!
    for (uint32_t t : calls) {
        if (t < 0x02000000u && t != wall_rva) return t;
    }
    return 0u;
}

// Dynamic resolver for CLoadingScreen::SetStatusText via "LOAD_EVENTS" / "LOADING_GUI" xref.
uint32_t ResolveSetStatusText(const sig::PeView& pe) {
    if (!pe.Rdata().ptr || !pe.Text().ptr) return 0u;
    const uint8_t* rd = pe.Rdata().ptr;
    const uint32_t rd_va = pe.Rdata().va;
    const uint32_t rd_sz = pe.Rdata().SpanSize();
    const uint8_t* tx = pe.Text().ptr;
    const uint32_t tx_va = pe.Text().va;
    const uint32_t tx_sz = pe.Text().SpanSize();

    static const char* const kNeedles[] = { "LOAD_EVENTS", "LOADING_GUI" };
    for (const char* needle : kNeedles) {
        const size_t nlen = std::strlen(needle) + 1u; // include NUL terminator
        uint32_t str_rva = 0u;
        for (uint32_t i = 0u; i + nlen <= rd_sz; ++i) {
            if (rd[i] == static_cast<uint8_t>(needle[0]) && std::memcmp(rd + i, needle, nlen) == 0) {
                str_rva = rd_va + i;
                break;
            }
        }
        if (!str_rva) continue;
        for (uint32_t i = 0u; i + 7u <= tx_sz; ++i) {
            if (tx[i] == 0x48u && tx[i + 1u] == 0x8Du && tx[i + 2u] == 0x15u) {
                int32_t disp = 0;
                std::memcpy(&disp, tx + i + 3u, 4);
                if (static_cast<int64_t>(tx_va + i + 7u) + disp == static_cast<int64_t>(str_rva)) {
                    const uint32_t start = tx_va + i + 7u;
                    const uint32_t win = std::min<uint32_t>(0x41u, tx_sz - (i + 7u));
                    const uint8_t* p = tx + i + 7u;
                    uint32_t call_idx = 0u;
                    for (uint32_t k = 0u; k + 5u <= win; ++k) {
                        if (p[k] == 0xE8u) {
                            int32_t rel = 0;
                            std::memcpy(&rel, p + k + 1u, 4);
                            const int64_t tgt = static_cast<int64_t>(start + k + 5u) + rel;
                            if (tgt > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt), 16u)) {
                                ++call_idx;
                                if (call_idx == 2u) return static_cast<uint32_t>(tgt);
                            }
                            k += 4u;
                        }
                    }
                }
            }
        }
    }
    return 0u;
}

void ResolveDynamicTargets(const sig::PeView& pe, const sig::Hoi4Signatures& sigs) {
    std::memset(g_resolved_rvas, 0, sizeof(g_resolved_rvas));
    std::memset(g_dynamic_slot_names, 0, sizeof(g_dynamic_slot_names));
    g_rva_set_status_text = ResolveSetStatusText(pe);

    // Render targets (directly from existing 0-RVA probes)
    g_resolved_rvas[XrGmapUpdate]        = sigs.rva_gmap_update;
    g_resolved_rvas[XrEntityAnimUpdate]  = sigs.rva_entity_anim_update;
    g_resolved_rvas[XrScriptedWinMgrUpd] = sigs.rva_scripted_win_mgr_upd;

    // 1. parfor_ctry_hourly (all 7 distinct ParFor stages + key serial calls)
    if (sigs.rva_parfor_ctry_hourly) {
        std::vector<uint32_t> calls;
        ExtractCalls(pe, sigs.rva_parfor_ctry_hourly, 0x1600u, calls);

        std::vector<size_t> t_idx;
        if (calls.size() >= 12u) {
            std::unordered_map<uint64_t, uint32_t> pair_counts;
            for (size_t i = 0; i + 2 < calls.size(); ++i) {
                if (calls[i] != calls[i + 1] &&
                    calls[i] > 0x02400000u && calls[i + 1] > 0x02400000u &&
                    calls[i + 2] < 0x01000000u) {
                    const uint64_t key = (static_cast<uint64_t>(calls[i]) << 32u) | calls[i + 1];
                    ++pair_counts[key];
                }
            }
            uint64_t best_key = 0;
            uint32_t best_cnt = 0;
            for (const auto& kv : pair_counts) {
                if (kv.second > best_cnt) {
                    best_cnt = kv.second;
                    best_key = kv.first;
                }
            }
            if (best_cnt >= 4u) {
                const uint32_t hA = static_cast<uint32_t>(best_key >> 32u);
                const uint32_t hB = static_cast<uint32_t>(best_key & 0xFFFFFFFFu);
                for (size_t i = 0; i + 2 < calls.size(); ++i) {
                    if (calls[i] == hA && calls[i + 1] == hB && calls[i + 2] < 0x01000000u) {
                        t_idx.push_back(i + 2);
                    }
                }
            }
        }
        auto set_stage = [&](size_t ti, uint32_t wall_slot, uint32_t body_slot) {
            if (ti < t_idx.size()) {
                const uint32_t w = calls[t_idx[ti]];
                g_resolved_rvas[wall_slot] = w;
                g_resolved_rvas[body_slot] = ExtractParForBody(pe, w);
            }
        };
        set_stage(0, XrParFor_S1_Wall, XrParFor_S1_Body);
        set_stage(1, XrParFor_S2_Wall, XrParFor_S2_Body);
        set_stage(2, XrParFor_S3_Wall, XrParFor_S3_Body);
        set_stage(3, XrParFor_S4_Wall, XrParFor_S4_Body);
        set_stage(4, XrParFor_S5_Wall, XrParFor_S5_Body);
        set_stage(5, XrParFor_S6_Wall, XrParFor_S6_Body);
        set_stage(6, XrParFor_S7_Wall, XrParFor_S7_Body);

        if (t_idx.size() >= 4u) {
            for (size_t i = t_idx[2] + 1; i < t_idx[3]; ++i) {
                if (calls[i] < 0x02000000u) {
                    g_resolved_rvas[XrSerial_S3_Post] = calls[i];
                    break;
                }
            }
        }
        if (t_idx.size() >= 5u) {
            uint32_t trade_prep = 0u, trade_upd = 0u;
            for (size_t i = t_idx[3] + 1; i < t_idx[4]; ++i) {
                const uint32_t t = calls[i];
                if (t >= 0x00700000u && t < 0x00800000u) {
                    if (!trade_prep) trade_prep = t;
                    else if (!trade_upd && t != trade_prep) { trade_upd = t; break; }
                }
            }
            g_resolved_rvas[XrSerial_TradePrep] = trade_prep;
            g_resolved_rvas[XrUpdateTrade]      = trade_upd;

            uint32_t p0 = 0u, p1 = 0u;
            for (size_t i = t_idx[3] + 1; i < t_idx[4]; ++i) {
                const uint32_t t = calls[i];
                if (t >= 0x00700000u && t < 0x01000000u && t != trade_prep && t != trade_upd) {
                    if (!p0) p0 = t;
                    else if (!p1 && t != p0) { p1 = t; break; }
                }
            }
            g_resolved_rvas[XrSerial_PostS4_0] = p0;
            g_resolved_rvas[XrSerial_PostS4_1] = p1;
        }
        if (t_idx.size() >= 7u) {
            const uint32_t ref_body = g_resolved_rvas[XrParFor_S2_Body];
            for (size_t i = t_idx[6] + 1; i < calls.size(); ++i) {
                const uint32_t t = calls[i];
                if (ref_body) {
                    const uint32_t diff = (t > ref_body) ? (t - ref_body) : (ref_body - t);
                    if (diff < 0x4000u) {
                        g_resolved_rvas[XrHourlyCtryComp] = t;
                        break;
                    }
                } else if (t < 0x01000000u) {
                    g_resolved_rvas[XrHourlyCtryComp] = t;
                    break;
                }
            }
        }
    }

    // 2. CCountryAI / CAICore (zero hardcoded RVAs: via vtable & direct E8/E9 decoding)
    uint32_t ai_vtbl = sigs.rva_country_ai_vtbl;
    if (!ai_vtbl && sigs.rva_country_ai_update && pe.Rdata().ptr) {
        const uint32_t r_start = pe.Rdata().va;
        const uint32_t r_end = r_start + pe.Rdata().SpanSize();
        for (uint32_t r = r_start; r + 24u <= r_end; r += 8u) {
            uint32_t entry_rva = 0u;
            if (pe.ReadPtrRva(r, entry_rva) && entry_rva == sigs.rva_country_ai_update && r >= r_start + 16u) {
                ai_vtbl = r - 16u;
                break;
            }
        }
    }
    if (ai_vtbl) {
        ReadVtblEntry(pe, ai_vtbl, 4, g_resolved_rvas[XrCtryAi_v4_Hourly]);
        ReadVtblEntry(pe, ai_vtbl, 5, g_resolved_rvas[XrCtryAi_v5_Daily]);
        ReadVtblEntry(pe, ai_vtbl, 6, g_resolved_rvas[XrCtryAi_v6_SubTick]);
    }
    if (sigs.rva_country_ai_update) {
        std::vector<uint32_t> calls;
        ExtractCalls(pe, sigs.rva_country_ai_update, 0x100u, calls);
        if (calls.size() >= 6u) {
            g_resolved_rvas[XrCAICore_UpdatePar] = calls[4];
            g_resolved_rvas[XrAI_QueueDrain]     = calls[5];
        }
        if (calls.size() >= 10u) {
            g_resolved_rvas[XrAI_013C16F0]       = calls[8];
            g_resolved_rvas[XrCAICore_020DDB70]  = calls[9];
        }
    }
    if (g_resolved_rvas[XrCtryAi_v4_Hourly]) {
        std::vector<uint32_t> calls;
        ExtractCallsRaw(pe, g_resolved_rvas[XrCtryAi_v4_Hourly], 0x240u, calls);
        if (calls.size() >= 2u) {
            g_resolved_rvas[XrCAICore_020DD720] = calls[1];
            const uint32_t cb_rva = FindFirstLeaCodeTarget(pe, calls[1], 0x50u);
            if (cb_rva) {
                g_addr_020dd500 = reinterpret_cast<void*>(g_hoi4_base + cb_rva);
            }
        }
        // Inside CCtryAI_v4_Hourly: find 3 DISTINCT calls after repeated GetComponent helper
        std::vector<uint32_t> comps;
        for (size_t i = 2; i + 1 < calls.size(); ++i) {
            const uint32_t h = calls[i];
            const uint32_t t = calls[i + 1];
            if (h > 0x00100000u && h < 0x00800000u && t > 0x01000000u && t < 0x02000000u) {
                int cnt = 0;
                for (uint32_t c : calls) if (c == h) ++cnt;
                if (cnt >= 3 && std::find(comps.begin(), comps.end(), t) == comps.end()) {
                    comps.push_back(t);
                    if (comps.size() == 3u) break;
                }
            }
        }
        if (comps.size() >= 1u) g_resolved_rvas[XrAI_013C6D60] = comps[0];
        if (comps.size() >= 2u) g_resolved_rvas[XrAI_013C7180] = comps[1];
        if (comps.size() >= 3u) g_resolved_rvas[XrAI_013C3B80] = comps[2];
    }
    if (g_resolved_rvas[XrCtryAi_v5_Daily]) {
        std::vector<uint32_t> calls;
        ExtractCalls(pe, g_resolved_rvas[XrCtryAi_v5_Daily], 0x60u, calls);
        if (calls.size() >= 4u) g_resolved_rvas[XrCAICore_020DD670] = calls[3];
        g_resolved_rvas[XrAI_002C3350] = FindFirstTailJmp(pe, g_resolved_rvas[XrCtryAi_v5_Daily], 0x60u);
    }
    if (g_resolved_rvas[XrCtryAi_v6_SubTick]) {
        std::vector<uint32_t> calls;
        ExtractCalls(pe, g_resolved_rvas[XrCtryAi_v6_SubTick], 0x80u, calls);
        if (calls.size() >= 3u && !g_resolved_rvas[XrAI_013C16F0]) g_resolved_rvas[XrAI_013C16F0] = calls[2];
        if (calls.size() >= 4u) g_resolved_rvas[XrCAICore_020DD6C0] = calls[3];
        if (calls.size() >= 5u && !g_resolved_rvas[XrAI_002C3350]) g_resolved_rvas[XrAI_002C3350] = calls[4];
        // Dynamic 0-RVA resolution of CAICore::ForEachTaskPred (0x020DDC10):
        // CCtryAI_v6_SubTick -> calls[3] (0x020DD6C0) -> calls[1] (0x020DE550) -> calls[0] (0x020DDC10)
        if (g_resolved_rvas[XrCAICore_020DD6C0]) {
            std::vector<uint32_t> c1, c2;
            ExtractCalls(pe, g_resolved_rvas[XrCAICore_020DD6C0], 0x100u, c1);
            if (c1.size() >= 2u) {
                ExtractCalls(pe, c1[1], 0x100u, c2);
                if (!c2.empty()) {
                    g_resolved_rvas[XrCAICore_ForEachPred] = c2[0];
                }
            }
        }
    }
    g_resolved_rvas[XrCAICore_ForEachTask] = sigs.rva_ai_foreach_task;

    // 3. daily_tick internal calls
    if (sigs.rva_daily_tick) {
        std::vector<uint32_t> calls;
        ExtractCalls(pe, sigs.rva_daily_tick, 0x600u, calls);
        if (calls.size() >= 3u && calls[2] < 0x02000000u) {
            g_resolved_rvas[XrDaily_ECA3D0] = calls[2];
        }
        std::vector<uint32_t> after_prep;
        for (size_t i = 0; i + 1 < calls.size(); ++i) {
            if (calls[i] > 0x00180000u && calls[i] < 0x00240000u &&
                calls[i + 1] > 0x00800000u && calls[i + 1] < 0x01800000u) {
                after_prep.push_back(calls[i + 1]);
            }
        }
        if (after_prep.size() >= 2u) {
            g_resolved_rvas[XrDaily_F2BD60] = after_prep[after_prep.size() - 2u];
            g_resolved_rvas[XrDaily_F0C0B0] = after_prep[after_prep.size() - 1u];
        }
        for (size_t i = 0; i + 2 < calls.size(); ++i) {
            if (calls[i] > 0x02500000u && calls[i + 1] > 0x02500000u && calls[i + 2] < 0x01000000u) {
                g_resolved_rvas[XrDaily_1D0670] = calls[i + 2];
                break;
            }
        }
    }

    // 4. [XRAY][RENDER][SUB]: entity_anim_update 2nd callee + all 32 gmap_update callees + 10 entity_anim_sub2 callees
    if (sigs.rva_entity_anim_update) {
        std::vector<uint32_t> calls, uniq;
        ExtractCalls(pe, sigs.rva_entity_anim_update, 0x300u, calls);
        for (uint32_t t : calls) {
            if (t < 0x02500000u && t != sigs.rva_entity_anim_update &&
                std::find(uniq.begin(), uniq.end(), t) == uniq.end()) {
                uniq.push_back(t);
                if (uniq.size() == 2u) break;
            }
        }
        if (uniq.size() >= 2u) g_resolved_rvas[XrEntityAnimSub2] = uniq[1];
    }
    if (sigs.rva_gmap_update) {
        std::vector<uint32_t> calls, uniq;
        ExtractCalls(pe, sigs.rva_gmap_update, 0xE00u, calls);
        for (uint32_t t : calls) {
            if (t < 0x02000000u && t != sigs.rva_gmap_update &&
                std::find(uniq.begin(), uniq.end(), t) == uniq.end()) {
                uniq.push_back(t);
                if (uniq.size() == 32u) break;
            }
        }
        for (size_t i = 0; i < uniq.size(); ++i) {
            g_resolved_rvas[XrGmapSub00 + static_cast<uint32_t>(i)] = uniq[i];
        }
    }
    if (g_resolved_rvas[XrEntityAnimSub2]) {
        std::vector<uint32_t> calls, uniq;
        ExtractCalls(pe, g_resolved_rvas[XrEntityAnimSub2], 0x360u, calls);
        for (uint32_t t : calls) {
            if (t < 0x02500000u && t != g_resolved_rvas[XrEntityAnimSub2] &&
                std::find(uniq.begin(), uniq.end(), t) == uniq.end()) {
                uniq.push_back(t);
                if (uniq.size() == 10u) break;
            }
        }
        for (size_t i = 0; i < uniq.size(); ++i) {
            g_resolved_rvas[XrEanimSub00 + static_cast<uint32_t>(i)] = uniq[i];
        }
    }

    // 5. Pass 5 Strike 2: [XRAY][HOURLY_TOP] — gamestate.{hourly,daily,weekly,monthly} + up to 24 callees of gamestate.hourly
    auto func_refs_string = [&](uint32_t fn_rva, uint32_t max_b, const char* needle) -> bool {
        if (!fn_rva || !needle || !pe.Rdata().ptr) return false;
        uint32_t b = 0, e = 0;
        uint32_t start = fn_rva, len = max_b;
        if (pe.LookupFunction(fn_rva, b, e) && e > b) { start = b; len = std::min<uint32_t>(e - b, max_b); }
        const uint8_t* p = pe.RvaToPtr(start, len);
        if (!p) return false;
        const size_t nlen = std::strlen(needle);
        for (uint32_t i = 0; i + 7u <= len; ++i) {
            if ((p[i] == 0x48u || p[i] == 0x4Cu) && p[i + 1u] == 0x8Du && (p[i + 2u] & 0xC7u) == 0x05u) {
                int32_t disp = 0;
                std::memcpy(&disp, p + i + 3u, 4);
                const int64_t rr = static_cast<int64_t>(start + i + 7u) + disp;
                if (rr > 0 && pe.IsRdataRva(static_cast<uint32_t>(rr), static_cast<uint32_t>(nlen))) {
                    const uint8_t* sp = pe.RvaToPtr(static_cast<uint32_t>(rr), static_cast<uint32_t>(nlen));
                    if (sp && std::memcmp(sp, needle, nlen) == 0) return true;
                }
            }
        }
        return false;
    };
    auto find_tag_string = [&](uint32_t fn_rva, uint32_t max_b, char* out, size_t cap) -> void {
        out[0] = '\0';
        if (!fn_rva || !pe.Rdata().ptr || cap < 8u) return;
        uint32_t b = 0, e = 0;
        uint32_t start = fn_rva, len = max_b;
        if (pe.LookupFunction(fn_rva, b, e) && e > b) { start = b; len = std::min<uint32_t>(e - b, max_b); }
        const uint8_t* p = pe.RvaToPtr(start, len);
        if (!p) return;
        for (uint32_t i = 0; i + 7u <= len; ++i) {
            if ((p[i] == 0x48u || p[i] == 0x4Cu) && p[i + 1u] == 0x8Du && (p[i + 2u] & 0xC7u) == 0x05u) {
                int32_t disp = 0;
                std::memcpy(&disp, p + i + 3u, 4);
                const int64_t rr = static_cast<int64_t>(start + i + 7u) + disp;
                if (rr <= 0 || !pe.IsRdataRva(static_cast<uint32_t>(rr), 4u)) continue;
                const uint8_t* sp = pe.RvaToPtr(static_cast<uint32_t>(rr), 4u);
                if (!sp) continue;
                char tmp[32]{};
                size_t j = 0;
                bool ascii_ok = true;
                for (; j + 1u < sizeof(tmp); ++j) {
                    const uint8_t* cp = pe.RvaToPtr(static_cast<uint32_t>(rr) + static_cast<uint32_t>(j), 1u);
                    if (!cp) { ascii_ok = false; break; }
                    if (*cp == 0u) break;
                    if (*cp < 32u || *cp >= 127u) { ascii_ok = false; break; }
                    tmp[j] = static_cast<char>(*cp);
                }
                tmp[j] = '\0';
                if (!ascii_ok || j < 4u) continue;
                if (std::strstr(tmp, "gamestate") || std::strstr(tmp, "ThreadForbid") ||
                    std::strstr(tmp, "timing") || std::strstr(tmp, "_pInstance") ||
                    std::strstr(tmp, "_pPtr") || std::strstr(tmp, "IsValid") ||
                    std::strstr(tmp, "IsMainThread")) continue;
                // Sanitize spaces/punctuation for compact log name
                size_t o = 0;
                for (size_t k = 0; tmp[k] && o + 1u < cap && o < 16u; ++k) {
                    const char c = tmp[k];
                    out[o++] = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                (c >= '0' && c <= '9') || c == '_' || c == '.') ? c : '_';
                }
                out[o] = '\0';
                return;
            }
        }
    };

    if (sigs.rva_hourly_tick) {
        std::vector<uint32_t> hcalls;
        ExtractCalls(pe, sigs.rva_hourly_tick, 0x1A00u, hcalls);
        uint32_t r_gh = 0u, r_gd = 0u, r_gw = 0u, r_gm = 0u;
        for (uint32_t t : hcalls) {
            if (!r_gh && func_refs_string(t, 0x200u, "gamestate.hourly"))  r_gh = t;
            if (!r_gd && func_refs_string(t, 0x200u, "gamestate.daily"))   r_gd = t;
            if (!r_gw && func_refs_string(t, 0x200u, "gamestate.weekly"))  r_gw = t;
            if (!r_gm && func_refs_string(t, 0x200u, "gamestate.monthly")) r_gm = t;
        }
        g_resolved_rvas[XrHourlyTop00] = r_gh;
        g_resolved_rvas[XrHourlyTop01] = r_gd;
        g_resolved_rvas[XrHourlyTop02] = r_gw;
        g_resolved_rvas[XrHourlyTop03] = r_gm;
        std::snprintf(g_dynamic_slot_names[XrHourlyTop00], 48, "gamestate.hourly");
        std::snprintf(g_dynamic_slot_names[XrHourlyTop01], 48, "gamestate.daily");
        std::snprintf(g_dynamic_slot_names[XrHourlyTop02], 48, "gamestate.weekly");
        std::snprintf(g_dynamic_slot_names[XrHourlyTop03], 48, "gamestate.monthly");

        if (r_gh) {
            std::vector<uint32_t> scalls, suniq;
            ExtractCalls(pe, r_gh, 0x1400u, scalls);
            for (uint32_t t : scalls) {
                if (t >= 0x02500000u || t == r_gh) continue;
                if (std::find(suniq.begin(), suniq.end(), t) != suniq.end()) continue;
                uint32_t b = 0, e = 0;
                if (pe.LookupFunction(t, b, e) && (e - b) < 0x15u) continue;
                if (func_refs_string(t, 0x100u, "timing not initialized") ||
                    func_refs_string(t, 0x100u, "_pPtr") ||
                    func_refs_string(t, 0x100u, "IsValidThreadedAccess") ||
                    func_refs_string(t, 0x100u, "Should not be called") ||
                    func_refs_string(t, 0x100u, "LightRandomLog")) continue;
                suniq.push_back(t);
                if (suniq.size() == 24u) break;
            }
            for (size_t i = 0; i < suniq.size(); ++i) {
                const uint32_t slot = XrHourlyTop04 + static_cast<uint32_t>(i);
                g_resolved_rvas[slot] = suniq[i];
                char tag[24]{};
                find_tag_string(suniq[i], 0x120u, tag, sizeof(tag));
                if (tag[0]) std::snprintf(g_dynamic_slot_names[slot], 48, "htop_%08X_%s", suniq[i], tag);
                else        std::snprintf(g_dynamic_slot_names[slot], 48, "htop_%08X", suniq[i]);
            }
        }
    }

    // 6. Pass 5 Strike 2: [XRAY][BOOT_SUB] — Phase 08 (INIT_GAMESTATE), Phase 10 (CREATING_CHKSUM), Phase 20 (PRECALC_NAVAL_DIST)
    auto find_phase_site = [&](const char* needle) -> uint32_t {
        if (!pe.Rdata().ptr || !pe.Text().ptr || !needle) return 0u;
        const uint8_t* rd = pe.Rdata().ptr;
        const uint32_t rd_va = pe.Rdata().va, rd_sz = pe.Rdata().SpanSize();
        const uint8_t* tx = pe.Text().ptr;
        const uint32_t tx_va = pe.Text().va, tx_sz = pe.Text().SpanSize();
        const size_t nlen = std::strlen(needle) + 1u;
        uint32_t srva = 0u;
        for (uint32_t i = 0; i + nlen <= rd_sz; ++i) {
            if (rd[i] == static_cast<uint8_t>(needle[0]) && std::memcmp(rd + i, needle, nlen) == 0) {
                srva = rd_va + i;
                break;
            }
        }
        if (!srva) return 0u;
        for (uint32_t i = 0; i + 7u <= tx_sz; ++i) {
            if (tx[i] == 0x48u && tx[i + 1u] == 0x8Du && tx[i + 2u] == 0x15u) {
                int32_t disp = 0;
                std::memcpy(&disp, tx + i + 3u, 4);
                if (static_cast<int64_t>(tx_va + i + 7u) + disp == static_cast<int64_t>(srva)) {
                    return tx_va + i + 7u;
                }
            }
        }
        return 0u;
    };
    auto fill_boot_phase = [&](const char* needle, const char* prefix, uint32_t span,
                               uint32_t max_tgt, uint32_t min_sz, uint32_t slot_base, uint32_t count) {
        const uint32_t site = find_phase_site(needle);
        if (!site) return;
        const uint8_t* p = pe.RvaToPtr(site, span);
        if (!p) return;
        std::vector<uint32_t> uniq;
        for (uint32_t i = 0; i + 5u <= span && uniq.size() < count; ++i) {
            if (p[i] == 0xE8u) {
                int32_t rel = 0;
                std::memcpy(&rel, p + i + 1u, 4);
                const int64_t tgt = static_cast<int64_t>(site + i + 5u) + rel;
                if (tgt <= 0 || !pe.IsTextRva(static_cast<uint32_t>(tgt), 16u)) continue;
                const uint32_t t = static_cast<uint32_t>(tgt);
                if (t == g_rva_set_status_text || t >= max_tgt) continue;
                if (std::find(uniq.begin(), uniq.end(), t) != uniq.end()) continue;
                uint32_t b = 0, e = 0;
                if (min_sz > 0u && pe.LookupFunction(t, b, e) && (e - b) < min_sz) continue;
                // Exclude noisy CRT/log/string helpers
                if (t >= 0x02550000u && t < 0x02560000u) continue;
                if (t >= 0x025A0000u) continue;
                if (t >= 0x0229D000u && t < 0x0229E000u) continue;
                if (t >= 0x022D5000u && t < 0x022D6000u) continue;
                if (t >= 0x0011D000u && t < 0x00120000u) continue;
                if (t == 0x00163110u || t == 0x00581590u) continue;
                uniq.push_back(t);
                i += 4u;
            }
        }
        for (size_t i = 0; i < uniq.size(); ++i) {
            const uint32_t sl = slot_base + static_cast<uint32_t>(i);
            g_resolved_rvas[sl] = uniq[i];
            std::snprintf(g_dynamic_slot_names[sl], 48, "%s_%08X", prefix, uniq[i]);
        }
    };
    fill_boot_phase("INIT_GAMESTATE",     "p08", 0x3A0u, 0x02200000u, 0x40u, XrBootSub00, 6u);
    fill_boot_phase("CREATING_CHKSUM",    "p10", 0xE40u, 0x02200000u, 0x40u, XrBootSub06, 6u);
    fill_boot_phase("PRECALC_NAVAL_DIST", "p20", 0x160u, 0x02580000u, 0x20u, XrBootSub12, 4u);
}

// ==============================================================================
// Pure SSE2 x64 ABI-Preserving Shadow-Frame Profiler Stubs (LTO-safe!)
// ==============================================================================
extern "C" __attribute__((used, noinline)) int XrayProf_Enter(uint32_t slot, void* orig_ret) noexcept {
    if (!g_active.load(std::memory_order_relaxed)) return 0;
    if (slot >= XrBootSub00) {
        if (!g_boot_active.load(std::memory_order_relaxed)) return 0;
    } else if (g_completed_days.load(std::memory_order_relaxed) >= 12u) {
        return 0;
    }
    if (slot >= XrSlotCount) return 0;
    const uint32_t tid = FastXrayTid();
    auto* sh = ClaimShadow(tid);
    if (!sh || sh->depth >= kXrShadowDepth) return 0;
    auto& f = sh->frames[sh->depth++];
    f.orig_ret = orig_ret;
    f.slot_idx = slot;
    f.start_ticks = QpcNow();
    return 1;
}

extern "C" __attribute__((used, noinline)) void* XrayProf_Leave() noexcept {
    const uint64_t end_ticks = QpcNow();
    const uint32_t tid = FastXrayTid();
    auto* sh = ClaimShadow(tid);
    if (!sh || sh->depth == 0u) return nullptr;
    const auto& f = sh->frames[--sh->depth];
    if (f.start_ticks > 0u && end_ticks >= f.start_ticks) {
        AddSlotSample(tid, f.slot_idx, end_ticks - f.start_ticks);
    }
    return f.orig_ret;
}

extern "C" __attribute__((used, noinline)) void* XrayProf_GetTarget(uint32_t slot) noexcept {
    return (slot < XrSlotCount) ? g_orig_targets[slot] : nullptr;
}

#if defined(__x86_64__) && defined(__GNUC__)
extern "C" void XrayProf_ExitThunk();
__asm__(
    ".text\n"
    ".globl XrayProf_ExitThunk\n"
    "XrayProf_ExitThunk:\n"
    "subq $0x60, %rsp\n"
    "movq %rax, 0x20(%rsp)\n"
    "movq %rdx, 0x28(%rsp)\n"
    "movdqu %xmm0, 0x30(%rsp)\n"
    "movdqu %xmm1, 0x40(%rsp)\n"
    "call XrayProf_Leave\n"
    "movq %rax, %r11\n"
    "movq 0x20(%rsp), %rax\n"
    "movq 0x28(%rsp), %rdx\n"
    "movdqu 0x30(%rsp), %xmm0\n"
    "movdqu 0x40(%rsp), %xmm1\n"
    "addq $0x60, %rsp\n"
    "jmp *%r11\n"
    ".globl XrayProf_CommonEntry\n"
    "XrayProf_CommonEntry:\n"
    "subq $0x98, %rsp\n"
    "movq %rcx, 0x20(%rsp)\n"
    "movq %rdx, 0x28(%rsp)\n"
    "movq %r8,  0x30(%rsp)\n"
    "movq %r9,  0x38(%rsp)\n"
    "movdqu %xmm0, 0x40(%rsp)\n"
    "movdqu %xmm1, 0x50(%rsp)\n"
    "movdqu %xmm2, 0x60(%rsp)\n"
    "movdqu %xmm3, 0x70(%rsp)\n"
    "movl %eax, 0x80(%rsp)\n"
    "movl %eax, %ecx\n"
    "movq 0x98(%rsp), %rdx\n"
    "call XrayProf_Enter\n"
    "testl %eax, %eax\n"
    "jz 1f\n"
    "leaq XrayProf_ExitThunk(%rip), %r10\n"
    "movq %r10, 0x98(%rsp)\n"
    "1:\n"
    "movl 0x80(%rsp), %ecx\n"
    "call XrayProf_GetTarget\n"
    "movq %rax, %r11\n"
    "movq 0x20(%rsp), %rcx\n"
    "movq 0x28(%rsp), %rdx\n"
    "movq 0x30(%rsp), %r8\n"
    "movq 0x38(%rsp), %r9\n"
    "movdqu 0x40(%rsp), %xmm0\n"
    "movdqu 0x50(%rsp), %xmm1\n"
    "movdqu 0x60(%rsp), %xmm2\n"
    "movdqu 0x70(%rsp), %xmm3\n"
    "addq $0x98, %rsp\n"
    "jmp *%r11\n"
);

#define XR_STUB(NAME, SLOT)            \
    extern "C" void NAME();            \
    __asm__(                           \
        ".text\n"                      \
        ".globl " #NAME "\n"           \
        #NAME ":\n"                    \
        "movl $" #SLOT ", %eax\n"      \
        "jmp XrayProf_CommonEntry\n"   \
    )

XR_STUB(XrStub_0, 0);   XR_STUB(XrStub_1, 1);   XR_STUB(XrStub_2, 2);
XR_STUB(XrStub_3, 3);   XR_STUB(XrStub_4, 4);   XR_STUB(XrStub_5, 5);
XR_STUB(XrStub_6, 6);   XR_STUB(XrStub_7, 7);   XR_STUB(XrStub_8, 8);
XR_STUB(XrStub_9, 9);   XR_STUB(XrStub_10, 10); XR_STUB(XrStub_11, 11);
XR_STUB(XrStub_12, 12); XR_STUB(XrStub_13, 13); XR_STUB(XrStub_14, 14);
XR_STUB(XrStub_15, 15); XR_STUB(XrStub_16, 16); XR_STUB(XrStub_17, 17);
XR_STUB(XrStub_18, 18); XR_STUB(XrStub_19, 19); XR_STUB(XrStub_20, 20);
XR_STUB(XrStub_21, 21); XR_STUB(XrStub_22, 22); XR_STUB(XrStub_23, 23);
XR_STUB(XrStub_24, 24); XR_STUB(XrStub_25, 25); XR_STUB(XrStub_26, 26);
XR_STUB(XrStub_27, 27); XR_STUB(XrStub_28, 28); XR_STUB(XrStub_29, 29);
XR_STUB(XrStub_30, 30); XR_STUB(XrStub_31, 31); XR_STUB(XrStub_32, 32);
XR_STUB(XrStub_33, 33); XR_STUB(XrStub_34, 34); XR_STUB(XrStub_35, 35);
XR_STUB(XrStub_36, 36); XR_STUB(XrStub_37, 37); XR_STUB(XrStub_38, 38);
XR_STUB(XrStub_39, 39); XR_STUB(XrStub_40, 40); XR_STUB(XrStub_41, 41);
XR_STUB(XrStub_42, 42); XR_STUB(XrStub_43, 43); XR_STUB(XrStub_44, 44);
XR_STUB(XrStub_45, 45); XR_STUB(XrStub_46, 46); XR_STUB(XrStub_47, 47);
XR_STUB(XrStub_48, 48); XR_STUB(XrStub_49, 49); XR_STUB(XrStub_50, 50);
XR_STUB(XrStub_51, 51); XR_STUB(XrStub_52, 52); XR_STUB(XrStub_53, 53);
XR_STUB(XrStub_54, 54); XR_STUB(XrStub_55, 55);
XR_STUB(XrStub_56, 56); XR_STUB(XrStub_57, 57); XR_STUB(XrStub_58, 58);
XR_STUB(XrStub_59, 59); XR_STUB(XrStub_60, 60); XR_STUB(XrStub_61, 61);
XR_STUB(XrStub_62, 62); XR_STUB(XrStub_63, 63); XR_STUB(XrStub_64, 64);
XR_STUB(XrStub_65, 65); XR_STUB(XrStub_66, 66); XR_STUB(XrStub_67, 67);
XR_STUB(XrStub_68, 68); XR_STUB(XrStub_69, 69); XR_STUB(XrStub_70, 70);
XR_STUB(XrStub_71, 71); XR_STUB(XrStub_72, 72); XR_STUB(XrStub_73, 73);
XR_STUB(XrStub_74, 74); XR_STUB(XrStub_75, 75); XR_STUB(XrStub_76, 76);
XR_STUB(XrStub_77, 77); XR_STUB(XrStub_78, 78); XR_STUB(XrStub_79, 79);
XR_STUB(XrStub_80, 80); XR_STUB(XrStub_81, 81); XR_STUB(XrStub_82, 82);
XR_STUB(XrStub_83, 83); XR_STUB(XrStub_84, 84); XR_STUB(XrStub_85, 85);
XR_STUB(XrStub_86, 86);
XR_STUB(XrStub_87, 87);   XR_STUB(XrStub_88, 88);   XR_STUB(XrStub_89, 89);
XR_STUB(XrStub_90, 90);   XR_STUB(XrStub_91, 91);   XR_STUB(XrStub_92, 92);
XR_STUB(XrStub_93, 93);   XR_STUB(XrStub_94, 94);   XR_STUB(XrStub_95, 95);
XR_STUB(XrStub_96, 96);   XR_STUB(XrStub_97, 97);   XR_STUB(XrStub_98, 98);
XR_STUB(XrStub_99, 99);   XR_STUB(XrStub_100, 100); XR_STUB(XrStub_101, 101);
XR_STUB(XrStub_102, 102); XR_STUB(XrStub_103, 103); XR_STUB(XrStub_104, 104);
XR_STUB(XrStub_105, 105); XR_STUB(XrStub_106, 106); XR_STUB(XrStub_107, 107);
XR_STUB(XrStub_108, 108); XR_STUB(XrStub_109, 109); XR_STUB(XrStub_110, 110);
XR_STUB(XrStub_111, 111); XR_STUB(XrStub_112, 112); XR_STUB(XrStub_113, 113);
XR_STUB(XrStub_114, 114); XR_STUB(XrStub_115, 115); XR_STUB(XrStub_116, 116);
XR_STUB(XrStub_117, 117); XR_STUB(XrStub_118, 118); XR_STUB(XrStub_119, 119);
XR_STUB(XrStub_120, 120); XR_STUB(XrStub_121, 121); XR_STUB(XrStub_122, 122);
XR_STUB(XrStub_123, 123); XR_STUB(XrStub_124, 124); XR_STUB(XrStub_125, 125);
XR_STUB(XrStub_126, 126); XR_STUB(XrStub_127, 127); XR_STUB(XrStub_128, 128);
XR_STUB(XrStub_129, 129); XR_STUB(XrStub_130, 130);
#undef XR_STUB

void* const kStubPtrs[XrSlotCount] = {
    reinterpret_cast<void*>(&XrStub_0),  reinterpret_cast<void*>(&XrStub_1),
    reinterpret_cast<void*>(&XrStub_2),  reinterpret_cast<void*>(&XrStub_3),
    reinterpret_cast<void*>(&XrStub_4),  reinterpret_cast<void*>(&XrStub_5),
    reinterpret_cast<void*>(&XrStub_6),  reinterpret_cast<void*>(&XrStub_7),
    reinterpret_cast<void*>(&XrStub_8),  reinterpret_cast<void*>(&XrStub_9),
    reinterpret_cast<void*>(&XrStub_10), reinterpret_cast<void*>(&XrStub_11),
    reinterpret_cast<void*>(&XrStub_12), reinterpret_cast<void*>(&XrStub_13),
    reinterpret_cast<void*>(&XrStub_14), reinterpret_cast<void*>(&XrStub_15),
    reinterpret_cast<void*>(&XrStub_16), reinterpret_cast<void*>(&XrStub_17),
    reinterpret_cast<void*>(&XrStub_18), reinterpret_cast<void*>(&XrStub_19),
    reinterpret_cast<void*>(&XrStub_20), reinterpret_cast<void*>(&XrStub_21),
    reinterpret_cast<void*>(&XrStub_22), reinterpret_cast<void*>(&XrStub_23),
    reinterpret_cast<void*>(&XrStub_24), reinterpret_cast<void*>(&XrStub_25),
    reinterpret_cast<void*>(&XrStub_26), reinterpret_cast<void*>(&XrStub_27),
    reinterpret_cast<void*>(&XrStub_28), reinterpret_cast<void*>(&XrStub_29),
    reinterpret_cast<void*>(&XrStub_30), reinterpret_cast<void*>(&XrStub_31),
    reinterpret_cast<void*>(&XrStub_32), reinterpret_cast<void*>(&XrStub_33),
    reinterpret_cast<void*>(&XrStub_34), reinterpret_cast<void*>(&XrStub_35),
    reinterpret_cast<void*>(&XrStub_36), reinterpret_cast<void*>(&XrStub_37),
    reinterpret_cast<void*>(&XrStub_38), reinterpret_cast<void*>(&XrStub_39),
    reinterpret_cast<void*>(&XrStub_40), reinterpret_cast<void*>(&XrStub_41),
    reinterpret_cast<void*>(&XrStub_42), reinterpret_cast<void*>(&XrStub_43),
    reinterpret_cast<void*>(&XrStub_44), reinterpret_cast<void*>(&XrStub_45),
    reinterpret_cast<void*>(&XrStub_46), reinterpret_cast<void*>(&XrStub_47),
    reinterpret_cast<void*>(&XrStub_48), reinterpret_cast<void*>(&XrStub_49),
    reinterpret_cast<void*>(&XrStub_50), reinterpret_cast<void*>(&XrStub_51),
    reinterpret_cast<void*>(&XrStub_52), reinterpret_cast<void*>(&XrStub_53),
    reinterpret_cast<void*>(&XrStub_54), reinterpret_cast<void*>(&XrStub_55),
    reinterpret_cast<void*>(&XrStub_56), reinterpret_cast<void*>(&XrStub_57),
    reinterpret_cast<void*>(&XrStub_58), reinterpret_cast<void*>(&XrStub_59),
    reinterpret_cast<void*>(&XrStub_60), reinterpret_cast<void*>(&XrStub_61),
    reinterpret_cast<void*>(&XrStub_62), reinterpret_cast<void*>(&XrStub_63),
    reinterpret_cast<void*>(&XrStub_64), reinterpret_cast<void*>(&XrStub_65),
    reinterpret_cast<void*>(&XrStub_66), reinterpret_cast<void*>(&XrStub_67),
    reinterpret_cast<void*>(&XrStub_68), reinterpret_cast<void*>(&XrStub_69),
    reinterpret_cast<void*>(&XrStub_70), reinterpret_cast<void*>(&XrStub_71),
    reinterpret_cast<void*>(&XrStub_72), reinterpret_cast<void*>(&XrStub_73),
    reinterpret_cast<void*>(&XrStub_74), reinterpret_cast<void*>(&XrStub_75),
    reinterpret_cast<void*>(&XrStub_76), reinterpret_cast<void*>(&XrStub_77),
    reinterpret_cast<void*>(&XrStub_78), reinterpret_cast<void*>(&XrStub_79),
    reinterpret_cast<void*>(&XrStub_80), reinterpret_cast<void*>(&XrStub_81),
    reinterpret_cast<void*>(&XrStub_82), reinterpret_cast<void*>(&XrStub_83),
    reinterpret_cast<void*>(&XrStub_84), reinterpret_cast<void*>(&XrStub_85),
    reinterpret_cast<void*>(&XrStub_86),
    reinterpret_cast<void*>(&XrStub_87), reinterpret_cast<void*>(&XrStub_88),
    reinterpret_cast<void*>(&XrStub_89), reinterpret_cast<void*>(&XrStub_90),
    reinterpret_cast<void*>(&XrStub_91), reinterpret_cast<void*>(&XrStub_92),
    reinterpret_cast<void*>(&XrStub_93), reinterpret_cast<void*>(&XrStub_94),
    reinterpret_cast<void*>(&XrStub_95), reinterpret_cast<void*>(&XrStub_96),
    reinterpret_cast<void*>(&XrStub_97), reinterpret_cast<void*>(&XrStub_98),
    reinterpret_cast<void*>(&XrStub_99), reinterpret_cast<void*>(&XrStub_100),
    reinterpret_cast<void*>(&XrStub_101), reinterpret_cast<void*>(&XrStub_102),
    reinterpret_cast<void*>(&XrStub_103), reinterpret_cast<void*>(&XrStub_104),
    reinterpret_cast<void*>(&XrStub_105), reinterpret_cast<void*>(&XrStub_106),
    reinterpret_cast<void*>(&XrStub_107), reinterpret_cast<void*>(&XrStub_108),
    reinterpret_cast<void*>(&XrStub_109), reinterpret_cast<void*>(&XrStub_110),
    reinterpret_cast<void*>(&XrStub_111), reinterpret_cast<void*>(&XrStub_112),
    reinterpret_cast<void*>(&XrStub_113), reinterpret_cast<void*>(&XrStub_114),
    reinterpret_cast<void*>(&XrStub_115), reinterpret_cast<void*>(&XrStub_116),
    reinterpret_cast<void*>(&XrStub_117), reinterpret_cast<void*>(&XrStub_118),
    reinterpret_cast<void*>(&XrStub_119), reinterpret_cast<void*>(&XrStub_120),
    reinterpret_cast<void*>(&XrStub_121), reinterpret_cast<void*>(&XrStub_122),
    reinterpret_cast<void*>(&XrStub_123), reinterpret_cast<void*>(&XrStub_124),
    reinterpret_cast<void*>(&XrStub_125), reinterpret_cast<void*>(&XrStub_126),
    reinterpret_cast<void*>(&XrStub_127), reinterpret_cast<void*>(&XrStub_128),
    reinterpret_cast<void*>(&XrStub_129), reinterpret_cast<void*>(&XrStub_130)
};
#endif

struct AggRow {
    uint32_t slot;
    uint64_t calls;
    double   total_ms_h;
    double   main_ms_h;
    double   pct_day;
    double   ms_per_day;
    double   ms_per_frame;
};

std::vector<AggRow> AggregateSlots(uint64_t days, double avg_day_ms, uint64_t frames) {
    std::vector<AggRow> out;
    const double hours = std::max<double>(1.0, static_cast<double>(days) * 24.0);
    const double d_div = std::max<double>(1.0, static_cast<double>(days));
    const double f_div = std::max<double>(1.0, static_cast<double>(frames));
    const double denom_day = (avg_day_ms > 0.0) ? avg_day_ms : 1.0;

    for (uint32_t s = 0; s < XrSlotCount; ++s) {
        uint64_t calls = 0, tot_t = 0, main_t = 0;
        for (const auto& w : g_xr_workers) {
            if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
            calls  += w.cells[s].calls;
            tot_t  += w.cells[s].total_ticks;
            main_t += w.cells[s].main_ticks;
        }
        const double tot_ms  = TicksToMs(tot_t);
        const double main_ms = TicksToMs(main_t);
        const double ms_h = tot_ms / hours;
        const double m_ms_h = main_ms / hours;
        const double ms_d = tot_ms / d_div;
        out.push_back({ s, calls, ms_h, m_ms_h,
                        (avg_day_ms > 0.0) ? (100.0 * (main_ms / d_div) / denom_day) : 0.0,
                        ms_d, tot_ms / f_div });
    }
    return out;
}

} // namespace

void MarkProcessInitStart() noexcept {
    uint64_t expected = 0u;
    g_t_init_start.compare_exchange_strong(expected, QpcNow(), std::memory_order_relaxed);
}

bool InitEarlyBootIat(uintptr_t hoi4_base) {
    if (!hoi4_base) return false;
    g_hoi4_base = hoi4_base;
    g_boot_active.store(true, std::memory_order_release);
    g_active.store(true, std::memory_order_release);
    const bool p1 = PatchExeIatSlot(hoi4_base, "KERNEL32.dll", "CreateFileW",
                                    reinterpret_cast<void*>(&Xray_CreateFileW), reinterpret_cast<void**>(&g_xr_orig_cfw));
    const bool p2 = PatchExeIatSlot(hoi4_base, "KERNEL32.dll", "ReadFile",
                                    reinterpret_cast<void*>(&Xray_ReadFile), reinterpret_cast<void**>(&g_xr_orig_rf));
    const bool p3 = PatchExeIatSlot(hoi4_base, "KERNEL32.dll", "CloseHandle",
                                    reinterpret_cast<void*>(&Xray_CloseHandle), reinterpret_cast<void**>(&g_xr_orig_ch));
    char line[160]{};
    std::snprintf(line, sizeof(line), "[XRAY] early boot IAT active: CFW=%d RF=%d CH=%d", p1?1:0, p2?1:0, p3?1:0);
    log::Info(line);
    return p1 || p2 || p3;
}

bool InitRuntimeHooks(uintptr_t hoi4_base, const sig::PeView& pe, const sig::Hoi4Signatures& sigs) {
    if (!hoi4_base || !g_active.load(std::memory_order_acquire)) return false;
    g_hoi4_base = hoi4_base;
    g_image_size = pe.Identity().size_of_image;
    ResolveDynamicTargets(pe, sigs);

    char line[256]{};
    uint32_t queued = 0;
    uint32_t skipped_dup = 0;
    uint32_t skipped_tiny = 0;
    bool need_apply = false;

    if (sigs.exp_physfs_read_bytes) {
        if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + sigs.exp_physfs_read_bytes),
                                      reinterpret_cast<void*>(&Xray_PfsReadBytes),
                                      reinterpret_cast<void**>(&g_xr_orig_pfs_rb))) {
            need_apply = true;
        }
    }
    if (sigs.rva_zlib_inflate) {
        if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + sigs.rva_zlib_inflate),
                                      reinterpret_cast<void*>(&Xray_Inflate),
                                      reinterpret_cast<void**>(&g_xr_orig_inf))) {
            need_apply = true;
        }
    }
    if (g_rva_set_status_text) {
        if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + g_rva_set_status_text),
                                      reinterpret_cast<void*>(&Xray_SetStatusText),
                                      reinterpret_cast<void**>(&g_xr_orig_set_status))) {
            need_apply = true;
        }
        std::snprintf(line, sizeof(line), "[XRAY][RESOLVE] %-22s rva=0x%08X", "SetStatusText", g_rva_set_status_text);
        log::Info(line);
    }

#if defined(__x86_64__) && defined(__GNUC__)
    std::vector<uint32_t> seen_rvas;
    seen_rvas.reserve(XrSlotCount);
    for (uint32_t s = 0; s < XrSlotCount; ++s) {
        const uint32_t rva = g_resolved_rvas[s];
        std::snprintf(line, sizeof(line), "[XRAY][RESOLVE] %-26s rva=0x%08X", GetSlotName(s), rva);
        log::Info(line);
        if (s == XrCAICore_020DD500_Sub) continue; // Timed inside ForEachTask wrapper!
        if (!rva) continue;
        if (std::find(seen_rvas.begin(), seen_rvas.end(), rva) != seen_rvas.end()) {
            ++skipped_dup;
            continue;
        }
        uint32_t b = 0u, e = 0u;
        if (pe.LookupFunction(rva, b, e) && e > b && (e - b) < 14u) {
            ++skipped_tiny;
            continue;
        }
        void* detour = (s == XrCAICore_ForEachTask)
            ? reinterpret_cast<void*>(&Xray_ForEachTaskWrapper)
            : kStubPtrs[s];
        if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + rva), detour, &g_orig_targets[s])) {
            seen_rvas.push_back(rva);
            ++queued;
            need_apply = true;
        }
    }
#endif
    if (need_apply) {
        if (!hooks::ApplyQueuedHooks()) {
            log::Warn("[XRAY] ApplyQueuedHooks failed!");
            return false;
        }
    }
    std::snprintf(line, sizeof(line),
                  "[XRAY] hooks armed: %u/%u (dup_skip=%u tiny_skip=%u set_status=0x%08X dd500_cb=%p)",
                  queued, XrSlotCount - 1u, skipped_dup, skipped_tiny, g_rva_set_status_text, g_addr_020dd500);
    log::Info(line);
    return true;
}

bool IsActive() noexcept { return g_active.load(std::memory_order_relaxed); }
bool IsBootTrackingActive() noexcept { return g_boot_active.load(std::memory_order_relaxed); }

void MarkDirSnapDone(uint64_t indexed_entries, double build_ms) noexcept {
    if (!g_active.load(std::memory_order_relaxed)) return;
    g_t_dir_snap_done.store(QpcNow(), std::memory_order_relaxed);
    g_dir_snap_entries.store(indexed_entries, std::memory_order_relaxed);
    g_dir_snap_build_ms.store(build_ms, std::memory_order_relaxed);
}

void NoteDirSnapPassthrough(const wchar_t* path) noexcept {
    if (!g_boot_active.load(std::memory_order_relaxed) || !path) return;
    const std::string key = MakePassthroughKey(path);
    std::lock_guard<std::mutex> lk(g_pt_mu);
    if (g_pt_buckets.size() < 2048u || g_pt_buckets.count(key) != 0u) {
        ++g_pt_buckets[key];
    }
}

void MarkDx11Swapchain() noexcept {
    if (!g_active.load(std::memory_order_relaxed)) return;
    uint64_t exp = 0u;
    g_t_dx11_swapchain.compare_exchange_strong(exp, QpcNow(), std::memory_order_relaxed);
}

void MarkFirstPresent() noexcept {
    if (!g_active.load(std::memory_order_relaxed)) return;
    uint64_t exp = 0u;
    g_t_first_present.compare_exchange_strong(exp, QpcNow(), std::memory_order_relaxed);
}

void MarkFirstHourlyTick(uint32_t sim_tid) noexcept {
    if (!g_active.load(std::memory_order_relaxed)) return;
    uint32_t exp_tid = 0u;
    g_sim_tid.compare_exchange_strong(exp_tid, sim_tid, std::memory_order_relaxed);
    uint64_t exp = 0u;
    if (g_t_day1_tick.compare_exchange_strong(exp, QpcNow(), std::memory_order_acq_rel)) {
        g_boot_active.store(false, std::memory_order_release);
    }
}

void OnCompletedDay(uint64_t day, double day_ms, double hour_ms_avg) noexcept {
    if (!g_active.load(std::memory_order_relaxed)) return;
    {
        std::lock_guard<std::mutex> lk(g_stats_mu);
        g_sum_day_ms += day_ms;
        g_sum_hour_ms += hour_ms_avg;
    }
    g_completed_days.store(day, std::memory_order_release);
    if (day == 1u && !g_boot_dumped.exchange(true, std::memory_order_acq_rel)) {
        DumpBootTable("day1");
    } else if (day == 12u && !g_full_dumped.exchange(true, std::memory_order_acq_rel)) {
        DumpReport("day12");
    }
}

void DumpBootTable(const char* reason) {
    char line[320]{};
    const uint64_t t0 = g_t_init_start.load(std::memory_order_relaxed);
    auto rel_s = [&](uint64_t t) -> double { return (t && t0 && t >= t0) ? TicksToSec(t - t0) : -1.0; };
    std::snprintf(line, sizeof(line), "[XRAY][BOOT] === TIMELINE (reason=%s) ===", reason ? reason : "manual");
    log::Info(line);
    std::snprintf(line, sizeof(line),
                  "[XRAY][BOOT] dll_init=0.00s dir_snap_done=%.2fs (entries=%llu build=%.1fms) dx11_swapchain=%.2fs first_present=%.2fs day1_tick=%.2fs",
                  rel_s(g_t_dir_snap_done.load()),
                  static_cast<unsigned long long>(g_dir_snap_entries.load()),
                  g_dir_snap_build_ms.load(),
                  rel_s(g_t_dx11_swapchain.load()),
                  rel_s(g_t_first_present.load()),
                  rel_s(g_t_day1_tick.load()));
    log::Info(line);

    struct ExtRow { size_t idx; uint64_t opens, rcalls, rbytes, ot, rt; };
    std::vector<ExtRow> erows;
    uint64_t sum_ot = 0, sum_rt = 0, sum_bytes = 0, sum_opens = 0;
    for (size_t i = 0; i < ExtCount; ++i) {
        const uint64_t o  = g_ext_stats[i].open_hits.load(std::memory_order_relaxed);
        const uint64_t rc = g_ext_stats[i].read_calls.load(std::memory_order_relaxed);
        const uint64_t rb = g_ext_stats[i].read_bytes.load(std::memory_order_relaxed);
        const uint64_t ot = g_ext_stats[i].open_ticks.load(std::memory_order_relaxed);
        const uint64_t rt = g_ext_stats[i].read_ticks.load(std::memory_order_relaxed);
        if (o || rc) {
            erows.push_back({i, o, rc, rb, ot, rt});
            sum_ot += ot; sum_rt += rt; sum_bytes += rb; sum_opens += o;
        }
    }
    std::sort(erows.begin(), erows.end(), [](const ExtRow& a, const ExtRow& b) {
        return (a.ot + a.rt) > (b.ot + b.rt);
    });
    std::snprintf(line, sizeof(line),
                  "[XRAY][BOOT][IO_SUM] real_opens=%llu read_mb=%.2f open_s=%.3f read_s=%.3f total_io_s=%.3f",
                  static_cast<unsigned long long>(sum_opens),
                  static_cast<double>(sum_bytes) / (1024.0 * 1024.0),
                  TicksToSec(sum_ot), TicksToSec(sum_rt), TicksToSec(sum_ot + sum_rt));
    log::Info(line);
    for (const auto& r : erows) {
        std::snprintf(line, sizeof(line),
                      "[XRAY][BOOT][EXT] %-10s opens=%llu rcalls=%llu mb=%.2f open_ms=%.1f read_ms=%.1f total_ms=%.1f",
                      kExtNames[r.idx],
                      static_cast<unsigned long long>(r.opens),
                      static_cast<unsigned long long>(r.rcalls),
                      static_cast<double>(r.rbytes) / (1024.0 * 1024.0),
                      TicksToMs(r.ot), TicksToMs(r.rt), TicksToMs(r.ot + r.rt));
        log::Info(line);
    }
    std::snprintf(line, sizeof(line),
                  "[XRAY][BOOT][CODEC] PHYSFS_readBytes calls=%llu mb=%.2f time_ms=%.1f | zlib_inflate calls=%llu out_mb=%.2f time_ms=%.1f",
                  static_cast<unsigned long long>(g_pfs_read_calls.load()),
                  static_cast<double>(g_pfs_read_bytes.load()) / (1024.0 * 1024.0),
                  TicksToMs(g_pfs_read_ticks.load()),
                  static_cast<unsigned long long>(g_zlib_inf_calls.load()),
                  static_cast<double>(g_zlib_inf_bytes.load()) / (1024.0 * 1024.0),
                  TicksToMs(g_zlib_inf_ticks.load()));
    log::Info(line);

    std::vector<std::pair<std::string, uint64_t>> pts;
    {
        std::lock_guard<std::mutex> lk(g_pt_mu);
        pts.assign(g_pt_buckets.begin(), g_pt_buckets.end());
    }
    std::sort(pts.begin(), pts.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    const size_t lim = std::min<size_t>(pts.size(), 10u);
    for (size_t i = 0; i < lim; ++i) {
        std::snprintf(line, sizeof(line), "[XRAY][BOOT][PT %02zu] count=%llu path=%s",
                      i + 1u, static_cast<unsigned long long>(pts[i].second), pts[i].first.c_str());
        log::Info(line);
    }

    // [XRAY][BOOT][PHASE] chronological status transitions
    std::vector<BootPhaseRec> phases;
    {
        std::lock_guard<std::mutex> lk(g_boot_phase_mu);
        const uint32_t cnt = std::min<uint32_t>(g_boot_phase_cnt.load(std::memory_order_relaxed), kMaxBootPhases);
        phases.assign(g_boot_phases, g_boot_phases + cnt);
    }
    const uint64_t t_day1 = g_t_day1_tick.load(std::memory_order_relaxed);
    if (!phases.empty()) {
        std::snprintf(line, sizeof(line), "[XRAY][BOOT][PHASE] count=%zu (SetStatusText rva=0x%08X)",
                      phases.size(), g_rva_set_status_text);
        log::Info(line);
        for (size_t i = 0; i < phases.size(); ++i) {
            const uint64_t t_next = (i + 1u < phases.size()) ? phases[i + 1u].qpc : (t_day1 ? t_day1 : phases[i].qpc);
            const double dur_s = (t_next >= phases[i].qpc) ? TicksToSec(t_next - phases[i].qpc) : 0.0;
            std::snprintf(line, sizeof(line), "[XRAY][BOOT][PHASE] %02zu t=%.2fs dur=%.2fs %s",
                          i + 1u, rel_s(phases[i].qpc), dur_s, phases[i].label);
            log::Info(line);
        }
    } else {
        std::snprintf(line, sizeof(line), "[XRAY][BOOT][PHASE] count=0 (SetStatusText rva=0x%08X)",
                      g_rva_set_status_text);
        log::Info(line);
    }

    // [XRAY][BOOT_SUB] Phase 08 / 10 / 20 child timings
    struct BSubRow { uint32_t slot; uint64_t calls; double ms; };
    std::vector<BSubRow> brows;
    for (uint32_t s = XrBootSub00; s <= XrBootSub15; ++s) {
        uint64_t calls = 0, ticks = 0;
        for (const auto& w : g_xr_workers) {
            if (w.tid.load(std::memory_order_relaxed) == 0u) continue;
            calls += w.cells[s].calls;
            ticks += w.cells[s].total_ticks;
        }
        if (calls > 0u) brows.push_back({s, calls, TicksToMs(ticks)});
    }
    std::sort(brows.begin(), brows.end(), [](const BSubRow& a, const BSubRow& b) { return a.ms > b.ms; });
    for (const auto& br : brows) {
        std::snprintf(line, sizeof(line), "[XRAY][BOOT_SUB] %-24s calls=%llu total_ms=%.1f rva=0x%08X",
                      GetSlotName(br.slot), static_cast<unsigned long long>(br.calls),
                      br.ms, g_resolved_rvas[br.slot]);
        log::Info(line);
    }
    log::Flush();
}

void DumpReport(const char* reason) {
    if (!g_active.load(std::memory_order_acquire)) return;
    if (!g_boot_dumped.exchange(true, std::memory_order_acq_rel)) {
        DumpBootTable(reason);
    }
    char line[384]{};
    const uint64_t days = g_completed_days.load(std::memory_order_acquire);
    double avg_day_ms = 0.0, avg_hour_ms = 0.0;
    {
        std::lock_guard<std::mutex> lk(g_stats_mu);
        if (days > 0u) {
            avg_day_ms = g_sum_day_ms / static_cast<double>(days);
            avg_hour_ms = g_sum_hour_ms / static_cast<double>(days);
        }
    }
    std::snprintf(line, sizeof(line), "[XRAY] === FULL REPORT (reason=%s days=%llu avg_day_ms=%.2f avg_hour_ms=%.3f) ===",
                  reason ? reason : "manual", static_cast<unsigned long long>(days), avg_day_ms, avg_hour_ms);
    log::Info(line);

    // [XRAY][RENDER]
    modules::Dx11StateCacheStats dx{};
    modules::ReadDx11StateCacheStats(dx);
    const double f_div = std::max<double>(1.0, static_cast<double>(dx.frames));
    uint64_t tot_draws = 0, tot_sc = 0, tot_skp = 0;
    for (size_t i = 0; i < 4u; ++i) tot_draws += dx.total_draws[i];
    for (size_t i = 0; i < static_cast<size_t>(modules::Dx11Setter::COUNT); ++i) {
        tot_sc += dx.setter_total[i];
        tot_skp += dx.setter_skipped[i];
    }
    const double skip_pct = tot_sc ? (100.0 * static_cast<double>(tot_skp) / static_cast<double>(tot_sc)) : 0.0;
    uint64_t def_draws = 0, tot_trim = 0;
    for (size_t i = 0; i < 4u; ++i) def_draws += dx.def_draws[i];
    for (size_t i = 0; i < static_cast<size_t>(modules::Dx11Setter::COUNT); ++i) tot_trim += dx.setter_trimmed[i];
    std::snprintf(line, sizeof(line),
                  "[XRAY][RENDER] frames=%llu frame_ms=%.3f present_ms=%.3f smart_vsync=%u sync=%u->%u def_ctx=%u draw_calls/f=%.1f (def=%.1f Idx=%.1f Draw=%.1f IdxInst=%.1f Inst=%.1f) state_calls/f=%.1f skipped/f=%.1f (%.2f%%) trimmed/f=%.1f",
                  static_cast<unsigned long long>(dx.frames),
                  dx.sum_frame_ms / f_div, dx.sum_present_ms / f_div,
                  dx.smart_vsync_active ? 1u : 0u, dx.orig_sync_interval, dx.last_sync_interval,
                  dx.deferred_contexts,
                  static_cast<double>(tot_draws) / f_div,
                  static_cast<double>(def_draws) / f_div,
                  static_cast<double>(dx.total_draws[0]) / f_div,
                  static_cast<double>(dx.total_draws[1]) / f_div,
                  static_cast<double>(dx.total_draws[2]) / f_div,
                  static_cast<double>(dx.total_draws[3]) / f_div,
                  static_cast<double>(tot_sc) / f_div,
                  static_cast<double>(tot_skp) / f_div,
                  skip_pct,
                  static_cast<double>(tot_trim) / f_div);
    log::Info(line);
    for (size_t i = 0; i < static_cast<size_t>(modules::Dx11Setter::COUNT); ++i) {
        const uint64_t t = dx.setter_total[i], sk = dx.setter_skipped[i], tr = dx.setter_trimmed[i];
        if (!t) continue;
        std::snprintf(line, sizeof(line),
                      "[XRAY][RENDER][SET] %-5s total=%llu skipped=%llu pct=%.2f%% trimmed=%llu per_f=%.1f",
                      modules::Dx11SetterName(static_cast<modules::Dx11Setter>(i)),
                      static_cast<unsigned long long>(t), static_cast<unsigned long long>(sk),
                      100.0 * static_cast<double>(sk) / static_cast<double>(t),
                      static_cast<unsigned long long>(tr),
                      static_cast<double>(t) / f_div);
        log::Info(line);
    }
    if (dx.deferred_contexts > 0u) {
        for (size_t i = 0; i < static_cast<size_t>(modules::Dx11Setter::COUNT); ++i) {
            const uint64_t t = dx.def_setter_total[i], sk = dx.def_setter_skipped[i], tr = dx.def_setter_trimmed[i];
            if (!t) continue;
            std::snprintf(line, sizeof(line),
                          "[XRAY][RENDER][DEF] %-5s total=%llu skipped=%llu pct=%.2f%% trimmed=%llu per_f=%.1f",
                          modules::Dx11SetterName(static_cast<modules::Dx11Setter>(i)),
                          static_cast<unsigned long long>(t), static_cast<unsigned long long>(sk),
                          100.0 * static_cast<double>(sk) / static_cast<double>(t),
                          static_cast<unsigned long long>(tr),
                          static_cast<double>(t) / f_div);
            log::Info(line);
        }
    }

    auto rows = AggregateSlots(days, avg_day_ms, dx.frames);
    // Print RENDER functions
    for (const auto& r : rows) {
        if (std::strcmp(kSlotGroup[r.slot], "RENDER") != 0) continue;
        std::snprintf(line, sizeof(line),
                      "[XRAY][RENDER][FN] %-22s calls=%llu ms/frame=%.3f ms/day=%.2f",
                      kSlotNames[r.slot], static_cast<unsigned long long>(r.calls), r.ms_per_frame, r.ms_per_day);
        log::Info(line);
    }

    // [XRAY][HOURLY], [XRAY][HOURLY_TOP], [XRAY][AI_DAILY], [XRAY][RENDER][SUB] sorted descending
    std::vector<AggRow> hourly_rows, htop_rows, ai_rows, rsub_rows;
    for (const auto& r : rows) {
        if (std::strcmp(kSlotGroup[r.slot], "HOURLY") == 0) hourly_rows.push_back(r);
        else if (std::strcmp(kSlotGroup[r.slot], "HTOP") == 0 && r.calls > 0u) htop_rows.push_back(r);
        else if (std::strcmp(kSlotGroup[r.slot], "AI") == 0 || std::strcmp(kSlotGroup[r.slot], "DAILY") == 0) ai_rows.push_back(r);
        else if (std::strcmp(kSlotGroup[r.slot], "RSUB") == 0 && r.calls > 0u) rsub_rows.push_back(r);
    }
    std::sort(hourly_rows.begin(), hourly_rows.end(), [](const AggRow& a, const AggRow& b) { return a.total_ms_h > b.total_ms_h; });
    std::sort(htop_rows.begin(), htop_rows.end(), [](const AggRow& a, const AggRow& b) { return a.main_ms_h > b.main_ms_h; });
    std::sort(ai_rows.begin(), ai_rows.end(), [](const AggRow& a, const AggRow& b) { return a.total_ms_h > b.total_ms_h; });
    std::sort(rsub_rows.begin(), rsub_rows.end(), [](const AggRow& a, const AggRow& b) { return a.ms_per_frame > b.ms_per_frame; });

    double gs_hourly_main = 0.0, sum_htop_children = 0.0;
    for (const auto& r : htop_rows) {
        std::snprintf(line, sizeof(line),
                      "[XRAY][HOURLY_TOP] %-28s ms/h=%.3f (main=%.3f) %%day=%.2f%% calls=%llu rva=0x%08X",
                      GetSlotName(r.slot), r.total_ms_h, r.main_ms_h, r.pct_day,
                      static_cast<unsigned long long>(r.calls), g_resolved_rvas[r.slot]);
        log::Info(line);
        if (r.slot == XrHourlyTop00) gs_hourly_main = r.main_ms_h;
        else if (r.slot >= XrHourlyTop04) sum_htop_children += r.main_ms_h;
    }
    if (gs_hourly_main > 0.0) {
        std::snprintf(line, sizeof(line),
                      "[XRAY][HOURLY_TOP] SUM_CHILDREN main_ms_h=%.3f vs gamestate.hourly=%.3f (coverage=%.1f%%)",
                      sum_htop_children, gs_hourly_main, 100.0 * sum_htop_children / gs_hourly_main);
        log::Info(line);
    }

    for (const auto& r : rsub_rows) {
        std::snprintf(line, sizeof(line),
                      "[XRAY][RENDER][SUB] %-22s calls=%llu ms/frame=%.3f ms/day=%.2f rva=0x%08X",
                      kSlotNames[r.slot], static_cast<unsigned long long>(r.calls),
                      r.ms_per_frame, r.ms_per_day, g_resolved_rvas[r.slot]);
        log::Info(line);
    }

    for (const auto& r : hourly_rows) {
        std::snprintf(line, sizeof(line),
                      "[XRAY][HOURLY] %-22s ms/h=%.3f (main=%.3f) %%day=%.2f%% calls=%llu rva=0x%08X",
                      kSlotNames[r.slot], r.total_ms_h, r.main_ms_h, r.pct_day,
                      static_cast<unsigned long long>(r.calls), g_resolved_rvas[r.slot]);
        log::Info(line);
    }
    for (const auto& r : ai_rows) {
        std::snprintf(line, sizeof(line),
                      "[XRAY][AI_DAILY][%-5s] %-22s ms/h=%.3f (main=%.3f) %%day=%.2f%% calls=%llu rva=0x%08X",
                      kSlotGroup[r.slot], kSlotNames[r.slot], r.total_ms_h, r.main_ms_h, r.pct_day,
                      static_cast<unsigned long long>(r.calls), g_resolved_rvas[r.slot]);
        log::Info(line);
    }

    // [XRAY][AI_TASK] Top-15 AI Task vtable histogram with MSVC RTTI names
    struct TaskRow { uint32_t vrva; uint64_t calls, tot_t, main_t; };
    std::vector<TaskRow> tasks;
    for (const auto& sl : g_ai_task_hist) {
        const uint32_t vr = sl.vtbl_rva.load(std::memory_order_relaxed);
        const uint64_t c  = sl.calls.load(std::memory_order_relaxed);
        if (vr && c) {
            tasks.push_back({vr, c,
                             sl.total_ticks.load(std::memory_order_relaxed),
                             sl.main_ticks.load(std::memory_order_relaxed)});
        }
    }
    std::sort(tasks.begin(), tasks.end(), [](const TaskRow& a, const TaskRow& b) { return a.tot_t > b.tot_t; });
    sig::PeView rtti_pe;
    const bool have_pe = (g_hoi4_base != 0u) && rtti_pe.InitFromModule(g_hoi4_base);
    const double hours = std::max<double>(1.0, static_cast<double>(days) * 24.0);
    const double d_div = std::max<double>(1.0, static_cast<double>(days));
    const double denom_day = (avg_day_ms > 0.0) ? avg_day_ms : 1.0;
    const size_t tlim = std::min<size_t>(tasks.size(), 15u);
    for (size_t i = 0; i < tlim; ++i) {
        const auto& tr = tasks[i];
        const double tot_ms = TicksToMs(tr.tot_t);
        const double main_ms = TicksToMs(tr.main_t);
        const std::string name = have_pe ? ResolveMsvcRttiName(rtti_pe, tr.vrva) : std::string("(no-pe)");
        std::snprintf(line, sizeof(line),
                      "[XRAY][AI_TASK] %02zu vtbl=0x%08X ms/h=%.3f (main=%.3f) %%day=%.2f%% calls=%llu %s",
                      i + 1u, tr.vrva, tot_ms / hours, main_ms / hours,
                      (avg_day_ms > 0.0) ? (100.0 * (main_ms / d_div) / denom_day) : 0.0,
                      static_cast<unsigned long long>(tr.calls), name.c_str());
        log::Info(line);
    }
    log::Flush();
}

void Shutdown() noexcept {
    g_boot_active.store(false, std::memory_order_release);
    if (!g_active.exchange(false, std::memory_order_acq_rel)) return;
    for (size_t i = g_xr_iat.size(); i > 0u; --i) {
        const auto& p = g_xr_iat[i - 1u];
        DWORD old_prot = 0;
        if (VirtualProtect(p.slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
            InterlockedExchangePointer(p.slot, p.orig);
            DWORD dummy = 0;
            VirtualProtect(p.slot, sizeof(void*), old_prot, &dummy);
        }
    }
    g_xr_iat.clear();
}

} // namespace turbo::xray
#endif
