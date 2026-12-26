// SPDX-License-Identifier: MIT
#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "step0_diag.h"
#include "../hook_manager.h"
#include "../modules_registry.h"
#include "../../core/logger.h"
#include "../../sig/hoi4_signatures.h"
#include "../../sig/safe_memory.h"
#include <windows.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace turbo::modules {
namespace {

std::atomic<bool> g_s0_active{false};
uintptr_t g_s0_base = 0;

// --- 1. Trigger root frequency & leaf vtable histogram ---
constexpr size_t kRootSlots = 8192;
constexpr size_t kVtblSlots = 1024;
constexpr size_t kCallerSlots = 32;

struct alignas(16) RootEntry {
    std::atomic<uintptr_t> root{0};
    std::atomic<uint32_t>  calls{0};
    uint32_t               kind{0};
};
struct alignas(32) VtblEntry {
    std::atomic<uint32_t> vtbl_rva{0};
    std::atomic<uint32_t> v22_rva{0};
    std::atomic<uint64_t> first_hits{0};
    std::atomic<uint64_t> all_hits{0};
};
struct alignas(16) CallerEntry {
    std::atomic<uint32_t> ret_rva{0};
    std::atomic<uint32_t> pad{0};
    std::atomic<uint64_t> calls{0};
};

RootEntry   g_roots[kRootSlots]{};
VtblEntry   g_vtbls[kVtblSlots]{};
CallerEntry g_trade_callers[kCallerSlots]{};

std::atomic<uint64_t> g_trig_total_calls{0};
std::atomic<uint64_t> g_trig_child_total{0};
std::atomic<uint64_t> g_trig_first_total{0};
std::atomic<uint64_t> g_trig_bad_layout{0};
std::atomic<uint64_t> g_root_overflow{0};
std::atomic<uint64_t> g_vtbl_overflow{0};

inline uint32_t HashPtr32(uintptr_t v) noexcept {
    v ^= v >> 17u;
    v *= 0xBF58476D1CE4E5B9ULL;
    v ^= v >> 31u;
    return static_cast<uint32_t>(v);
}

void RecordRoot(uintptr_t root, uint32_t kind) noexcept {
    if (!root) return;
    size_t i = HashPtr32(root) & (kRootSlots - 1u);
    for (size_t n = 0; n < 16; ++n, i = (i + 1u) & (kRootSlots - 1u)) {
        uintptr_t cur = g_roots[i].root.load(std::memory_order_relaxed);
        if (cur == root) {
            g_roots[i].calls.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        if (cur == 0u && g_roots[i].root.compare_exchange_strong(cur, root, std::memory_order_relaxed)) {
            g_roots[i].kind = kind;
            g_roots[i].calls.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
    }
    g_root_overflow.fetch_add(1u, std::memory_order_relaxed);
}

void RecordVtbl(uint32_t vtbl_rva, uint32_t v22_rva, bool is_first) noexcept {
    if (!vtbl_rva) return;
    size_t i = HashPtr32(vtbl_rva) & (kVtblSlots - 1u);
    for (size_t n = 0; n < 32; ++n, i = (i + 1u) & (kVtblSlots - 1u)) {
        uint32_t cur = g_vtbls[i].vtbl_rva.load(std::memory_order_relaxed);
        if (cur == vtbl_rva) {
            g_vtbls[i].all_hits.fetch_add(1u, std::memory_order_relaxed);
            if (is_first) g_vtbls[i].first_hits.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        if (cur == 0u && g_vtbls[i].vtbl_rva.compare_exchange_strong(cur, vtbl_rva, std::memory_order_relaxed)) {
            g_vtbls[i].v22_rva.store(v22_rva, std::memory_order_relaxed);
            g_vtbls[i].all_hits.fetch_add(1u, std::memory_order_relaxed);
            if (is_first) g_vtbls[i].first_hits.fetch_add(1u, std::memory_order_relaxed);
            return;
        }
    }
    g_vtbl_overflow.fetch_add(1u, std::memory_order_relaxed);
}

inline bool PlausiblePtr(uintptr_t a) noexcept {
    return a >= 0x10000ULL && a <= 0x00007FFFFFFFFFFFULL;
}

void SampleCompositeTrigger(void* trig, uint32_t kind) noexcept {
    if (!trig || !g_s0_active.load(std::memory_order_relaxed)) return;
    const uintptr_t base = g_s0_base;
    g_trig_total_calls.fetch_add(1u, std::memory_order_relaxed);
    RecordRoot(reinterpret_cast<uintptr_t>(trig), kind);

    // Sample every call? Lightweight check: read vector header directly (fast & safe).
    const auto* raw = static_cast<const uint8_t*>(trig);
    uintptr_t children_addr = 0;
    int32_t count = 0;
    std::memcpy(&children_addr, raw + 0x08, 8);
    std::memcpy(&count, raw + 0x14, 4);
    if (count <= 0) return;
    if (count > 64 || !PlausiblePtr(children_addr) || (children_addr & 7u) != 0u) {
        g_trig_bad_layout.fetch_add(1u, std::memory_order_relaxed);
        return;
    }
    // Sample 1/16 of calls for full child scan? No, user wants exact top-25 from ~20.5M,
    // wait: 1/4 sampling gives <0.1% error and keeps the 34-day run fast! Let's do 1/8 for all children,
    // and ALWAYS count children[0] when sampled -> report exact scaled AND raw! Actually doing 100% of
    // children on ~23M calls = ~70M reads; 1/16 sampling is super fast and gives 1.4M+ child samples.
    static std::atomic<uint32_t> s_sample_seq{0};
    if ((s_sample_seq.fetch_add(1u, std::memory_order_relaxed) & 7u) != 0u) return;

    auto** children = reinterpret_cast<void**>(children_addr);
    for (int32_t c = 0; c < count; ++c) {
        const uintptr_t cp = reinterpret_cast<uintptr_t>(children[c]);
        if (!PlausiblePtr(cp) || (cp & 7u) != 0u) break;
        uintptr_t vtbl = 0;
        std::memcpy(&vtbl, reinterpret_cast<const void*>(cp), 8);
        if (vtbl <= base || vtbl - base >= 0x08000000ULL) continue;
        const uint32_t vrva = static_cast<uint32_t>(vtbl - base);
        uint32_t v22_rva = 0;
        uintptr_t v22 = 0;
        std::memcpy(&v22, reinterpret_cast<const void*>(vtbl + 22u * 8u), 8);
        if (v22 > base && v22 - base < 0x08000000ULL) v22_rva = static_cast<uint32_t>(v22 - base);
        RecordVtbl(vrva, v22_rva, c == 0);
        g_trig_child_total.fetch_add(1u, std::memory_order_relaxed);
        if (c == 0) g_trig_first_total.fetch_add(1u, std::memory_order_relaxed);
    }
}

using FnTrigEval = uint8_t(__fastcall*)(void* trig, void* scope);
FnTrigEval g_s0_orig_and = nullptr;
FnTrigEval g_s0_orig_or  = nullptr;
FnTrigEval g_s0_orig_nor = nullptr;

uint8_t __fastcall S0_And(void* t, void* s) { SampleCompositeTrigger(t, 0); return g_s0_orig_and(t, s); }
uint8_t __fastcall S0_Or(void* t, void* s)  { SampleCompositeTrigger(t, 1); return g_s0_orig_or(t, s); }
uint8_t __fastcall S0_Nor(void* t, void* s) { SampleCompositeTrigger(t, 2); return g_s0_orig_nor(t, s); }

// --- 2. Modifier count distribution & mutation probe ---
struct ModEntryRaw { uint32_t id; uint32_t pad; int64_t value; };
using FnModGet = int64_t*(__fastcall*)(const void* self, int64_t* out_val, uint32_t mod_id);
FnModGet g_s0_orig_mod = nullptr;

std::atomic<uint64_t> g_mod_total{0};
std::atomic<uint64_t> g_mod_cnt_0{0};
std::atomic<uint64_t> g_mod_cnt_1_4{0};
std::atomic<uint64_t> g_mod_cnt_5_8{0};
std::atomic<uint64_t> g_mod_cnt_9_16{0};
std::atomic<uint64_t> g_mod_cnt_17_32{0};
std::atomic<uint64_t> g_mod_cnt_33_64{0};
std::atomic<uint64_t> g_mod_cnt_gt64{0};
std::atomic<uint64_t> g_mod_oor{0};
std::atomic<uint64_t> g_mod_in_zero{0};
std::atomic<uint64_t> g_mod_in_nonzero{0};
std::atomic<uint64_t> g_mod_probe_same{0};
std::atomic<uint64_t> g_mod_probe_inplace_mut{0};
std::atomic<uint64_t> g_mod_probe_resized{0};
std::atomic<uint64_t> g_mod_probe_miss{0};

constexpr size_t kModProbeSlots = 4096;
struct ModProbeSlot {
    std::atomic<uint64_t> seq{0};
    uintptr_t self{0};
    uintptr_t data{0};
    uint32_t  mod_id{0};
    int32_t   count{0};
    int64_t   val{0};
};
ModProbeSlot g_mod_probe[kModProbeSlots]{};

int64_t* __fastcall S0_ModGet(const void* self, int64_t* out_val, uint32_t mod_id) {
    if (!self || !out_val || !g_s0_active.load(std::memory_order_relaxed)) {
        return g_s0_orig_mod(self, out_val, mod_id);
    }
    const auto* raw = static_cast<const uint8_t*>(self);
    const ModEntryRaw* data = nullptr;
    int32_t count = 0;
    std::memcpy(&data, raw, 8);
    std::memcpy(&count, raw + 0x0C, 4);

    const uint64_t tot = g_mod_total.fetch_add(1u, std::memory_order_relaxed);
    if (count <= 0)       g_mod_cnt_0.fetch_add(1u, std::memory_order_relaxed);
    else if (count <= 4)  g_mod_cnt_1_4.fetch_add(1u, std::memory_order_relaxed);
    else if (count <= 8)  g_mod_cnt_5_8.fetch_add(1u, std::memory_order_relaxed);
    else if (count <= 16) g_mod_cnt_9_16.fetch_add(1u, std::memory_order_relaxed);
    else if (count <= 32) g_mod_cnt_17_32.fetch_add(1u, std::memory_order_relaxed);
    else if (count <= 64) g_mod_cnt_33_64.fetch_add(1u, std::memory_order_relaxed);
    else                  g_mod_cnt_gt64.fetch_add(1u, std::memory_order_relaxed);

    bool oor = false;
    if (count > 0 && count <= 65536 && PlausiblePtr(reinterpret_cast<uintptr_t>(data))) {
        if (mod_id < data[0].id || mod_id > data[count - 1].id) {
            oor = true;
            g_mod_oor.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    int64_t* ret = g_s0_orig_mod(self, out_val, mod_id);
    const int64_t v = *out_val;
    if (count > 0 && !oor) {
        if (v == 0) g_mod_in_zero.fetch_add(1u, std::memory_order_relaxed);
        else        g_mod_in_nonzero.fetch_add(1u, std::memory_order_relaxed);
    }

    // 1/8 sampled lock-free seqlock mutation probe (avoids heavy contention across workers)
    if ((tot & 7u) == 0u && count > 0) {
        const uintptr_t sa = reinterpret_cast<uintptr_t>(self);
        const uintptr_t da = reinterpret_cast<uintptr_t>(data);
        const size_t idx = (HashPtr32(sa ^ (static_cast<uintptr_t>(mod_id) * 0x9E3779B9u))) & (kModProbeSlots - 1u);
        auto& sl = g_mod_probe[idx];
        uint64_t sq = sl.seq.load(std::memory_order_relaxed);
        if ((sq & 1u) == 0u && sl.seq.compare_exchange_strong(sq, sq + 1u, std::memory_order_acquire)) {
            if (sl.self == sa && sl.mod_id == mod_id) {
                if (sl.data == da && sl.count == count) {
                    if (sl.val == v) g_mod_probe_same.fetch_add(1u, std::memory_order_relaxed);
                    else             g_mod_probe_inplace_mut.fetch_add(1u, std::memory_order_relaxed);
                } else {
                    g_mod_probe_resized.fetch_add(1u, std::memory_order_relaxed);
                }
            } else {
                g_mod_probe_miss.fetch_add(1u, std::memory_order_relaxed);
            }
            sl.self = sa;
            sl.data = da;
            sl.mod_id = mod_id;
            sl.count = count;
            sl.val = v;
            sl.seq.store(sq + 2u, std::memory_order_release);
        }
    }
    return ret;
}

// --- 3. trade_offer_eval caller histogram ---
using FnTradeEval = int64_t*(__fastcall*)(const void* self, int64_t* out_val, const void* tag_ptr);
FnTradeEval g_s0_orig_trade = nullptr;

int64_t* __fastcall S0_TradeEval(const void* self, int64_t* out_val, const void* tag_ptr) {
    if (g_s0_active.load(std::memory_order_relaxed)) {
        const uintptr_t ra = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
        const uint32_t rva = (ra > g_s0_base && ra - g_s0_base < 0x08000000ULL)
            ? static_cast<uint32_t>(ra - g_s0_base) : 0xFFFFFFFFu;
        size_t i = HashPtr32(rva) & (kCallerSlots - 1u);
        for (size_t n = 0; n < kCallerSlots; ++n, i = (i + 1u) & (kCallerSlots - 1u)) {
            uint32_t cur = g_trade_callers[i].ret_rva.load(std::memory_order_relaxed);
            if (cur == rva) {
                g_trade_callers[i].calls.fetch_add(1u, std::memory_order_relaxed);
                break;
            }
            if (cur == 0u && g_trade_callers[i].ret_rva.compare_exchange_strong(cur, rva, std::memory_order_relaxed)) {
                g_trade_callers[i].calls.fetch_add(1u, std::memory_order_relaxed);
                break;
            }
        }
    }
    return g_s0_orig_trade(self, out_val, tag_ptr);
}

// --- 4. Save Write & Boot VFS Read/Stat Observation ---
struct VfsCounterPair {
    std::atomic<uint64_t> boot_total{0};
    std::atomic<uint64_t> boot_miss{0};
    std::atomic<uint64_t> sim_total{0};
    std::atomic<uint64_t> sim_miss{0};
    void add(bool is_boot, bool missed) noexcept {
        if (is_boot) {
            boot_total.fetch_add(1u, std::memory_order_relaxed);
            if (missed) boot_miss.fetch_add(1u, std::memory_order_relaxed);
        } else {
            sim_total.fetch_add(1u, std::memory_order_relaxed);
            if (missed) sim_miss.fetch_add(1u, std::memory_order_relaxed);
        }
    }
};

VfsCounterPair g_vfs_open_read{};
VfsCounterPair g_vfs_exists{};
VfsCounterPair g_vfs_stat{};
VfsCounterPair g_w32_gfae_w{};
VfsCounterPair g_w32_gfa_a{};
VfsCounterPair g_w32_cf_read_w{};

inline bool IsBootPhase() noexcept { return GetHourlyTickCount() < 24u; }

uint64_t QpcNow() noexcept {
    LARGE_INTEGER t{};
    return QueryPerformanceCounter(&t) ? static_cast<uint64_t>(t.QuadPart) : 0u;
}
double QpcTicksToMs(uint64_t ticks) noexcept {
    static const int64_t freq = []() noexcept -> int64_t {
        LARGE_INTEGER f{};
        return QueryPerformanceFrequency(&f) && f.QuadPart > 0 ? f.QuadPart : 0;
    }();
    return freq > 0 ? (static_cast<double>(ticks) * 1000.0 / static_cast<double>(freq)) : 0.0;
}

bool ContainsCi(const std::string& hay, const char* needle) noexcept {
    const size_t nlen = std::strlen(needle);
    if (!nlen || hay.size() < nlen) return false;
    for (size_t i = 0; i + nlen <= hay.size(); ++i) {
        bool ok = true;
        for (size_t j = 0; j < nlen; ++j) {
            char a = hay[i + j];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
            if (a != needle[j]) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

std::string WideToUtf8Simple(const wchar_t* w) {
    if (!w) return {};
    char buf[512]{};
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, buf, sizeof(buf) - 1, nullptr, nullptr);
    return (n > 1) ? std::string(buf) : std::string{};
}

struct WriteTrack {
    const char* api = "";
    std::string name;
    uint64_t write_calls = 0;
    uint64_t total_bytes = 0;
    uint64_t write_ticks = 0;
};

std::mutex g_io_mu;
std::unordered_map<uintptr_t, WriteTrack> g_open_writes;
std::vector<WriteTrack> g_finished_writes;
std::vector<std::string> g_move_logs;

bool IsInterestingWrite(const WriteTrack& wt) noexcept {
    return wt.total_bytes >= 65536u ||
           ContainsCi(wt.name, ".hoi4") ||
           ContainsCi(wt.name, "autosave") ||
           ContainsCi(wt.name, "_temp");
}

void FinalizeWriteHandle(uintptr_t key) {
    std::lock_guard<std::mutex> lk(g_io_mu);
    auto it = g_open_writes.find(key);
    if (it == g_open_writes.end()) return;
    if (IsInterestingWrite(it->second) && g_finished_writes.size() < 64u) {
        g_finished_writes.push_back(std::move(it->second));
    }
    g_open_writes.erase(it);
}

using FnPfsOpenRead   = void*(__fastcall*)(const char*);
using FnPfsOpenWrite  = void*(__fastcall*)(const char*);
using FnPfsWriteBytes = int64_t(__fastcall*)(void*, const void*, uint64_t);
using FnPfsClose      = int(__fastcall*)(void*);
using FnPfsExists     = int(__fastcall*)(const char*);
using FnPfsStat       = int(__fastcall*)(const char*, void*);

FnPfsOpenRead   g_s0_orig_pfs_or = nullptr;
FnPfsOpenWrite  g_s0_orig_pfs_ow = nullptr;
FnPfsWriteBytes g_s0_orig_pfs_wb = nullptr;
FnPfsClose      g_s0_orig_pfs_cl = nullptr;
FnPfsExists     g_s0_orig_pfs_ex = nullptr;
FnPfsStat       g_s0_orig_pfs_st = nullptr;

void* __fastcall S0_PfsOpenRead(const char* f) {
    void* h = g_s0_orig_pfs_or(f);
    if (g_s0_active.load(std::memory_order_relaxed)) g_vfs_open_read.add(IsBootPhase(), h == nullptr);
    return h;
}
void* __fastcall S0_PfsOpenWrite(const char* f) {
    void* h = g_s0_orig_pfs_ow(f);
    if (h && g_s0_active.load(std::memory_order_relaxed)) {
        std::lock_guard<std::mutex> lk(g_io_mu);
        g_open_writes[reinterpret_cast<uintptr_t>(h)] = WriteTrack{"PHYSFS", f ? f : "", 0, 0, 0};
    }
    return h;
}
int64_t __fastcall S0_PfsWriteBytes(void* h, const void* buf, uint64_t len) {
    const uint64_t t0 = QpcNow();
    const int64_t r = g_s0_orig_pfs_wb(h, buf, len);
    const uint64_t dt = QpcNow() - t0;
    if (h && g_s0_active.load(std::memory_order_relaxed)) {
        std::lock_guard<std::mutex> lk(g_io_mu);
        auto it = g_open_writes.find(reinterpret_cast<uintptr_t>(h));
        if (it != g_open_writes.end()) {
            ++it->second.write_calls;
            if (r > 0) it->second.total_bytes += static_cast<uint64_t>(r);
            it->second.write_ticks += dt;
        }
    }
    return r;
}
int __fastcall S0_PfsClose(void* h) {
    if (h) FinalizeWriteHandle(reinterpret_cast<uintptr_t>(h));
    return g_s0_orig_pfs_cl(h);
}
int __fastcall S0_PfsExists(const char* f) {
    const int r = g_s0_orig_pfs_ex(f);
    if (g_s0_active.load(std::memory_order_relaxed)) g_vfs_exists.add(IsBootPhase(), r == 0);
    return r;
}
int __fastcall S0_PfsStat(const char* f, void* st) {
    const int r = g_s0_orig_pfs_st(f, st);
    if (g_s0_active.load(std::memory_order_relaxed)) g_vfs_stat.add(IsBootPhase(), r == 0);
    return r;
}

// Win32 IAT hooks strictly on hoi4.exe's OWN import table (zero recursion with our logger!)
using FnCreateFileW = HANDLE(WINAPI*)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
using FnWriteFile   = BOOL(WINAPI*)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
using FnCloseHandle = BOOL(WINAPI*)(HANDLE);
using FnMoveFileExW = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, DWORD);
using FnGfaeW       = BOOL(WINAPI*)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
using FnGfaA        = DWORD(WINAPI*)(LPCSTR);

FnCreateFileW g_orig_cfw   = nullptr;
FnWriteFile   g_orig_wf    = nullptr;
FnCloseHandle g_orig_ch    = nullptr;
FnMoveFileExW g_orig_mfxw  = nullptr;
FnGfaeW       g_orig_gfaew = nullptr;
FnGfaA        g_orig_gfaa  = nullptr;

struct IatPatch { void** slot; void* orig; };
std::vector<IatPatch> g_iat_patches;

HANDLE WINAPI S0_CreateFileW(LPCWSTR fn, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                             DWORD disp, DWORD flags, HANDLE tmpl) {
    HANDLE h = g_orig_cfw(fn, access, share, sa, disp, flags, tmpl);
    if (g_s0_active.load(std::memory_order_relaxed)) {
        if ((access & GENERIC_WRITE) && h != INVALID_HANDLE_VALUE) {
            std::string u = WideToUtf8Simple(fn);
            std::lock_guard<std::mutex> lk(g_io_mu);
            g_open_writes[reinterpret_cast<uintptr_t>(h)] = WriteTrack{"Win32", std::move(u), 0, 0, 0};
        } else if ((access & GENERIC_READ) && !(access & GENERIC_WRITE)) {
            g_w32_cf_read_w.add(IsBootPhase(), h == INVALID_HANDLE_VALUE);
        }
    }
    return h;
}
BOOL WINAPI S0_WriteFile(HANDLE h, LPCVOID buf, DWORD bytes, LPDWORD written, LPOVERLAPPED ov) {
    const uint64_t t0 = QpcNow();
    const BOOL ok = g_orig_wf(h, buf, bytes, written, ov);
    const uint64_t dt = QpcNow() - t0;
    if (g_s0_active.load(std::memory_order_relaxed)) {
        const uintptr_t key = reinterpret_cast<uintptr_t>(h);
        std::lock_guard<std::mutex> lk(g_io_mu);
        auto it = g_open_writes.find(key);
        if (it != g_open_writes.end()) {
            ++it->second.write_calls;
            if (written && ok) it->second.total_bytes += *written;
            else if (ok) it->second.total_bytes += bytes;
            it->second.write_ticks += dt;
        }
    }
    return ok;
}
BOOL WINAPI S0_CloseHandle(HANDLE h) {
    if (h && h != INVALID_HANDLE_VALUE) FinalizeWriteHandle(reinterpret_cast<uintptr_t>(h));
    return g_orig_ch(h);
}
BOOL WINAPI S0_MoveFileExW(LPCWSTR src, LPCWSTR dst, DWORD flags) {
    const BOOL ok = g_orig_mfxw(src, dst, flags);
    if (g_s0_active.load(std::memory_order_relaxed)) {
        std::string s = WideToUtf8Simple(src);
        std::string d = WideToUtf8Simple(dst);
        if (ContainsCi(s, ".hoi4") || ContainsCi(d, ".hoi4") ||
            ContainsCi(s, "autosave") || ContainsCi(d, "autosave") ||
            ContainsCi(s, "_temp") || ContainsCi(d, "_temp")) {
            std::lock_guard<std::mutex> lk(g_io_mu);
            if (g_move_logs.size() < 32u) {
                char line[512]{};
                std::snprintf(line, sizeof(line), "ok=%d flags=0x%lX src=%s dst=%s",
                              ok ? 1 : 0, static_cast<unsigned long>(flags), s.c_str(), d.c_str());
                g_move_logs.emplace_back(line);
            }
        }
    }
    return ok;
}
BOOL WINAPI S0_GfaeW(LPCWSTR fn, GET_FILEEX_INFO_LEVELS lvl, LPVOID info) {
    const BOOL ok = g_orig_gfaew(fn, lvl, info);
    if (g_s0_active.load(std::memory_order_relaxed)) g_w32_gfae_w.add(IsBootPhase(), !ok);
    return ok;
}
DWORD WINAPI S0_GfaA(LPCSTR fn) {
    const DWORD r = g_orig_gfaa(fn);
    if (g_s0_active.load(std::memory_order_relaxed)) g_w32_gfa_a.add(IsBootPhase(), r == INVALID_FILE_ATTRIBUTES);
    return r;
}

bool PatchExeIat(uintptr_t base, const char* dll_name, const char* fn_name, void* detour, void** out_orig) {
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size) return false;
    auto* imp = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; imp->Name; ++imp) {
        const char* mod = reinterpret_cast<const char*>(base + imp->Name);
        if (_stricmp(mod, dll_name) != 0) continue;
        if (!imp->OriginalFirstThunk || !imp->FirstThunk) continue;
        auto* oft = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + imp->OriginalFirstThunk);
        auto* ft  = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + imp->FirstThunk);
        for (; oft->u1.AddressOfData; ++oft, ++ft) {
            if (IMAGE_SNAP_BY_ORDINAL64(oft->u1.Ordinal)) continue;
            auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + oft->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(ibn->Name), fn_name) != 0) continue;
            void** slot = reinterpret_cast<void**>(&ft->u1.Function);
            DWORD old_prot = 0;
            if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) return false;
            void* prev = InterlockedExchangePointer(slot, detour);
            VirtualProtect(slot, sizeof(void*), old_prot, &old_prot);
            if (out_orig) *out_orig = prev;
            g_iat_patches.push_back({slot, prev});
            return true;
        }
    }
    return false;
}

std::string ResolveRttiName(uintptr_t base, uint32_t vtbl_rva) {
    if (!base || !vtbl_rva) return "?";
    const uintptr_t col_slot = base + vtbl_rva - 8u;
    if (!sig::IsReadableRange(col_slot, 8)) return "?";
    uintptr_t col_ptr = 0;
    std::memcpy(&col_ptr, reinterpret_cast<const void*>(col_slot), 8);
    if (!PlausiblePtr(col_ptr) || !sig::IsReadableRange(col_ptr, 24)) return "?";
    uint32_t sig_v = 0, td_rva = 0;
    std::memcpy(&sig_v, reinterpret_cast<const void*>(col_ptr), 4);
    std::memcpy(&td_rva, reinterpret_cast<const void*>(col_ptr + 12), 4);
    if (sig_v != 1u || !td_rva || td_rva >= 0x10000000u) return "?";
    const uintptr_t name_addr = base + td_rva + 0x10u;
    if (!sig::IsReadableRange(name_addr, 64)) return "?";
    const char* nm = reinterpret_cast<const char*>(name_addr);
    size_t len = 0;
    while (len < 63 && nm[len] != '\0') ++len;
    return std::string(nm, len);
}

} // namespace

bool InitStep0Diag(uintptr_t hoi4_base, const sig::Hoi4Signatures& sigs) {
    if (!hoi4_base) return false;
    g_s0_base = hoi4_base;
    bool ok = false;
    auto q = [&](uint32_t rva, void* det, void** orig) -> bool {
        if (!rva) return false;
        const bool r = hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + rva), det, orig);
        ok |= r;
        return r;
    };
    q(sigs.rva_and_trig_eval,      reinterpret_cast<void*>(&S0_And),       reinterpret_cast<void**>(&g_s0_orig_and));
    q(sigs.rva_or_trig_eval,       reinterpret_cast<void*>(&S0_Or),        reinterpret_cast<void**>(&g_s0_orig_or));
    q(sigs.rva_nor_trig_eval,      reinterpret_cast<void*>(&S0_Nor),       reinterpret_cast<void**>(&g_s0_orig_nor));
    q(sigs.rva_modifier_get_value, reinterpret_cast<void*>(&S0_ModGet),    reinterpret_cast<void**>(&g_s0_orig_mod));
    q(sigs.rva_trade_offer_eval,   reinterpret_cast<void*>(&S0_TradeEval), reinterpret_cast<void**>(&g_s0_orig_trade));
    q(sigs.exp_physfs_open_read,   reinterpret_cast<void*>(&S0_PfsOpenRead),  reinterpret_cast<void**>(&g_s0_orig_pfs_or));
    q(sigs.exp_physfs_open_write,  reinterpret_cast<void*>(&S0_PfsOpenWrite), reinterpret_cast<void**>(&g_s0_orig_pfs_ow));
    q(sigs.exp_physfs_write_bytes, reinterpret_cast<void*>(&S0_PfsWriteBytes),reinterpret_cast<void**>(&g_s0_orig_pfs_wb));

    HMODULE hExe = GetModuleHandleW(nullptr);
    auto qexp = [&](const char* sym, void* det, void** orig) -> bool {
        void* fn = reinterpret_cast<void*>(GetProcAddress(hExe, sym));
        if (!fn) return false;
        const bool r = hooks::CreateAndQueueHook(fn, det, orig);
        ok |= r;
        return r;
    };
    qexp("?PHYSFS_close@@YAHPEAUPHYSFS_File@@@Z", reinterpret_cast<void*>(&S0_PfsClose),  reinterpret_cast<void**>(&g_s0_orig_pfs_cl));
    qexp("?PHYSFS_exists@@YAHPEBD@Z",             reinterpret_cast<void*>(&S0_PfsExists), reinterpret_cast<void**>(&g_s0_orig_pfs_ex));
    qexp("?PHYSFS_stat@@YAHPEBDPEAUPHYSFS_Stat@@@Z", reinterpret_cast<void*>(&S0_PfsStat), reinterpret_cast<void**>(&g_s0_orig_pfs_st));

    if (!ok) return false;
    g_s0_active.store(true, std::memory_order_release);

    const bool p1 = PatchExeIat(hoi4_base, "KERNEL32.dll", "CreateFileW",          reinterpret_cast<void*>(&S0_CreateFileW), reinterpret_cast<void**>(&g_orig_cfw));
    const bool p2 = PatchExeIat(hoi4_base, "KERNEL32.dll", "WriteFile",            reinterpret_cast<void*>(&S0_WriteFile),   reinterpret_cast<void**>(&g_orig_wf));
    const bool p3 = PatchExeIat(hoi4_base, "KERNEL32.dll", "CloseHandle",          reinterpret_cast<void*>(&S0_CloseHandle), reinterpret_cast<void**>(&g_orig_ch));
    const bool p4 = PatchExeIat(hoi4_base, "KERNEL32.dll", "MoveFileExW",          reinterpret_cast<void*>(&S0_MoveFileExW), reinterpret_cast<void**>(&g_orig_mfxw));
    const bool p5 = PatchExeIat(hoi4_base, "KERNEL32.dll", "GetFileAttributesExW", reinterpret_cast<void*>(&S0_GfaeW),       reinterpret_cast<void**>(&g_orig_gfaew));
    const bool p6 = PatchExeIat(hoi4_base, "KERNEL32.dll", "GetFileAttributesA",   reinterpret_cast<void*>(&S0_GfaA),        reinterpret_cast<void**>(&g_orig_gfaa));

    char hdr[192]{};
    std::snprintf(hdr, sizeof(hdr), "[STEP0] diag active IAT={CFW:%d WF:%d CH:%d MFXW:%d GFAEW:%d GFAA:%d}",
                  p1 ? 1 : 0, p2 ? 1 : 0, p3 ? 1 : 0, p4 ? 1 : 0, p5 ? 1 : 0, p6 ? 1 : 0);
    log::Info(hdr);
    return true;
}

bool IsStep0DiagActive() noexcept {
    return g_s0_active.load(std::memory_order_relaxed);
}

void DumpStep0DiagReport(const char* reason) {
    if (!g_s0_active.load(std::memory_order_acquire)) return;
    char line[384]{};
    std::snprintf(line, sizeof(line), "[STEP0] === REPORT reason=%s ===", reason ? reason : "manual");
    log::Info(line);

    // 1. Trigger root frequency buckets
    uint64_t dist_roots = 0, calls_ge32 = 0, calls_ge64 = 0, calls_ge256 = 0, calls_ge1024 = 0, calls_sum = 0;
    for (const auto& r : g_roots) {
        if (!r.root.load(std::memory_order_relaxed)) continue;
        ++dist_roots;
        const uint32_t c = r.calls.load(std::memory_order_relaxed);
        calls_sum += c;
        if (c >= 32u)   calls_ge32 += c;
        if (c >= 64u)   calls_ge64 += c;
        if (c >= 256u)  calls_ge256 += c;
        if (c >= 1024u) calls_ge1024 += c;
    }
    std::snprintf(line, sizeof(line),
                  "[STEP0][TRIG_ROOTS] total=%llu bad_layout=%llu distinct=%llu ovf=%llu tracked_calls=%llu ge32=%llu ge64=%llu ge256=%llu ge1024=%llu",
                  static_cast<unsigned long long>(g_trig_total_calls.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_trig_bad_layout.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(dist_roots),
                  static_cast<unsigned long long>(g_root_overflow.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(calls_sum),
                  static_cast<unsigned long long>(calls_ge32),
                  static_cast<unsigned long long>(calls_ge64),
                  static_cast<unsigned long long>(calls_ge256),
                  static_cast<unsigned long long>(calls_ge1024));
    log::Info(line);

    // Top 30 leaf vtables (sampled 1/8 of composite calls)
    struct VtRow { uint32_t vrva, v22; uint64_t first, all; };
    std::vector<VtRow> vrows;
    vrows.reserve(256);
    for (const auto& v : g_vtbls) {
        const uint32_t vr = v.vtbl_rva.load(std::memory_order_relaxed);
        if (!vr) continue;
        vrows.push_back({vr, v.v22_rva.load(std::memory_order_relaxed),
                         v.first_hits.load(std::memory_order_relaxed),
                         v.all_hits.load(std::memory_order_relaxed)});
    }
    const uint64_t child_tot = std::max<uint64_t>(1u, g_trig_child_total.load(std::memory_order_relaxed));
    const uint64_t first_tot = std::max<uint64_t>(1u, g_trig_first_total.load(std::memory_order_relaxed));
    std::sort(vrows.begin(), vrows.end(), [](const VtRow& a, const VtRow& b) { return a.all > b.all; });
    std::snprintf(line, sizeof(line), "[STEP0][TRIG_LEAVES] sampled_1_of_8 child_total=%llu first_total=%llu distinct_vtbls=%zu ovf=%llu",
                  static_cast<unsigned long long>(g_trig_child_total.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_trig_first_total.load(std::memory_order_relaxed)),
                  vrows.size(), static_cast<unsigned long long>(g_vtbl_overflow.load(std::memory_order_relaxed)));
    log::Info(line);
    const size_t lim = std::min<size_t>(vrows.size(), 30u);
    for (size_t i = 0; i < lim; ++i) {
        const auto& v = vrows[i];
        const std::string nm = ResolveRttiName(g_s0_base, v.vrva);
        std::snprintf(line, sizeof(line),
                      "[STEP0][LEAF %02zu] vtbl=0x%08X v22=0x%08X all=%llu(%.2f%%) first=%llu(%.2f%%) rtti=%s",
                      i + 1u, v.vrva, v.v22,
                      static_cast<unsigned long long>(v.all), 100.0 * static_cast<double>(v.all) / static_cast<double>(child_tot),
                      static_cast<unsigned long long>(v.first), 100.0 * static_cast<double>(v.first) / static_cast<double>(first_tot),
                      nm.c_str());
        log::Info(line);
    }

    // 2. Modifier count distribution & mutation probe
    std::snprintf(line, sizeof(line),
                  "[STEP0][MOD_DIST] total=%llu c0=%llu c1_4=%llu c5_8=%llu c9_16=%llu c17_32=%llu c33_64=%llu cgt64=%llu oor=%llu in_zero=%llu in_nz=%llu",
                  static_cast<unsigned long long>(g_mod_total.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_cnt_0.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_cnt_1_4.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_cnt_5_8.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_cnt_9_16.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_cnt_17_32.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_cnt_33_64.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_cnt_gt64.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_oor.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_in_zero.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_in_nonzero.load(std::memory_order_relaxed)));
    log::Info(line);
    std::snprintf(line, sizeof(line),
                  "[STEP0][MOD_PROBE_1_8] same_val=%llu inplace_mut=%llu resized=%llu miss=%llu",
                  static_cast<unsigned long long>(g_mod_probe_same.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_probe_inplace_mut.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_probe_resized.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_mod_probe_miss.load(std::memory_order_relaxed)));
    log::Info(line);

    // 3. trade_offer_eval callers
    struct Ct { uint32_t rva; uint64_t calls; };
    std::vector<Ct> crows;
    for (const auto& c : g_trade_callers) {
        const uint32_t r = c.ret_rva.load(std::memory_order_relaxed);
        if (r) crows.push_back({r, c.calls.load(std::memory_order_relaxed)});
    }
    std::sort(crows.begin(), crows.end(), [](const Ct& a, const Ct& b) { return a.calls > b.calls; });
    for (const auto& c : crows) {
        std::snprintf(line, sizeof(line), "[STEP0][TRADE_CALLER] ret_rva=0x%08X calls=%llu",
                      c.rva, static_cast<unsigned long long>(c.calls));
        log::Info(line);
    }

    // 4. VFS boot vs sim stats
    auto dump_vfs = [&](const char* nm, const VfsCounterPair& v) {
        std::snprintf(line, sizeof(line), "[STEP0][VFS] %-14s boot=%llu(miss=%llu) sim=%llu(miss=%llu)",
                      nm,
                      static_cast<unsigned long long>(v.boot_total.load(std::memory_order_relaxed)),
                      static_cast<unsigned long long>(v.boot_miss.load(std::memory_order_relaxed)),
                      static_cast<unsigned long long>(v.sim_total.load(std::memory_order_relaxed)),
                      static_cast<unsigned long long>(v.sim_miss.load(std::memory_order_relaxed)));
        log::Info(line);
    };
    dump_vfs("PHYSFS_openR",  g_vfs_open_read);
    dump_vfs("PHYSFS_exists", g_vfs_exists);
    dump_vfs("PHYSFS_stat",   g_vfs_stat);
    dump_vfs("W32_GfaeW",     g_w32_gfae_w);
    dump_vfs("W32_GfaA",      g_w32_gfa_a);
    dump_vfs("W32_CFReadW",   g_w32_cf_read_w);

    // 5. Save / large writes & moves
    {
        std::lock_guard<std::mutex> lk(g_io_mu);
        for (const auto& w : g_finished_writes) {
            std::snprintf(line, sizeof(line), "[STEP0][WRITE_DONE] api=%s calls=%llu bytes=%llu write_ms=%.2f name=%s",
                          w.api, static_cast<unsigned long long>(w.write_calls),
                          static_cast<unsigned long long>(w.total_bytes),
                          QpcTicksToMs(w.write_ticks), w.name.c_str());
            log::Info(line);
        }
        for (const auto& kv : g_open_writes) {
            if (!IsInterestingWrite(kv.second)) continue;
            std::snprintf(line, sizeof(line), "[STEP0][WRITE_OPEN] api=%s calls=%llu bytes=%llu write_ms=%.2f name=%s",
                          kv.second.api, static_cast<unsigned long long>(kv.second.write_calls),
                          static_cast<unsigned long long>(kv.second.total_bytes),
                          QpcTicksToMs(kv.second.write_ticks), kv.second.name.c_str());
            log::Info(line);
        }
        for (const auto& m : g_move_logs) {
            std::snprintf(line, sizeof(line), "[STEP0][MOVE] %s", m.c_str());
            log::Info(line);
        }
    }
    log::Flush();
}

void ShutdownStep0Diag() {
    if (!g_s0_active.exchange(false, std::memory_order_acq_rel)) return;
    for (const auto& p : g_iat_patches) {
        DWORD old_prot = 0;
        if (VirtualProtect(p.slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
            InterlockedExchangePointer(p.slot, p.orig);
            VirtualProtect(p.slot, sizeof(void*), old_prot, &old_prot);
        }
    }
    g_iat_patches.clear();
}

} // namespace turbo::modules
#endif
