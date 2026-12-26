// SPDX-License-Identifier: MIT
// Pass 4 Strike 1: Persistent Boot Cache (Checksum MD5 pair + Naval Distance archive).
// Clean-room MIT. ZERO hardcoded RVAs; ZERO allocator mixing with hoi4.exe.
#include "mod_boot_cache.h"
#include "naval_derived_cache.h"
#include "../modules_registry.h"
#include "../../core/hw_crypto_kernels.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "../hook_manager.h"
#include "../../core/json_mini.h"
#include "../../core/logger.h"
#include "../../core/storage.h"
#include "../../sig/pe_view.h"
#endif

namespace turbo::modules {

namespace {

constexpr uint32_t kChecksumMagic = 0x54424331u;
constexpr uint32_t kCacheVersion  = 1u;

uint64_t HashBytes(uint64_t seed, const uint8_t* data, size_t len) noexcept {
    uint64_t acc = seed ^ static_cast<uint64_t>(len);
    size_t i = 0;
    for (; i + 8u <= len; i += 8u) {
        uint64_t chunk = 0;
        std::memcpy(&chunk, data + i, 8u);
        acc = crypto::HashKey64_Dispatch(acc, chunk);
    }
    if (i < len) {
        uint64_t tail = 0;
        const size_t rem = (len - i < sizeof(tail)) ? (len - i) : sizeof(tail);
        std::memcpy(&tail, data + i, rem);
        acc = crypto::HashKey64_Dispatch(acc, tail);
    }
    return acc;
}

#ifdef _WIN32
bool WriteAllToFile(HANDLE h, const void* buf, size_t len) noexcept {
    const auto* p = static_cast<const uint8_t*>(buf);
    size_t off = 0;
    while (off < len) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - off, 16u * 1024u * 1024u));
        DWORD written = 0;
        if (!WriteFile(h, p + off, chunk, &written, nullptr) || written == 0) return false;
        off += written;
    }
    return true;
}

bool ReadAllFromFile(HANDLE h, void* buf, size_t len) noexcept {
    auto* p = static_cast<uint8_t*>(buf);
    size_t off = 0;
    while (off < len) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - off, 16u * 1024u * 1024u));
        DWORD got = 0;
        if (!ReadFile(h, p + off, chunk, &got, nullptr) || got == 0) return false;
        off += got;
    }
    return true;
}

bool ReadSmallFile(const std::wstring& path, std::vector<uint8_t>& out, size_t max_bytes = 4u * 1024u * 1024u) noexcept {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || static_cast<uint64_t>(sz.QuadPart) > max_bytes) {
        CloseHandle(h);
        return false;
    }
    const size_t n = static_cast<size_t>(sz.QuadPart);
    try {
        out.resize(n);
    } catch (...) {
        CloseHandle(h);
        return false;
    }
    const bool ok = (n == 0) || ReadAllFromFile(h, out.data(), n);
    CloseHandle(h);
    if (!ok) out.clear();
    return ok;
}

// Exclusively create a stage. Never truncate a pre-existing path, and publish
// or remove only the handle we opened. The cache is disposable; no per-start
// FlushFileBuffers. A missing/truncated record must be rejected on next use.
bool WriteFileAtomic(const std::wstring& path, const void* data, size_t len) noexcept {
    try {
        if (path.empty() || path.size()>32700 || path.find(L'\0')!=std::wstring::npos) return false;
        const std::wstring tmp=path+L".tmp";
        const size_t chars=path.size()*sizeof(wchar_t);
        const size_t bytes=std::max(sizeof(FILE_RENAME_INFO),offsetof(FILE_RENAME_INFO,FileName)+chars+sizeof(wchar_t));
        std::vector<std::uintptr_t> mem((bytes+sizeof(std::uintptr_t)-1)/sizeof(std::uintptr_t));
        auto* ri=reinterpret_cast<FILE_RENAME_INFO*>(mem.data());
        ri->ReplaceIfExists=TRUE; ri->RootDirectory=nullptr; ri->FileNameLength=static_cast<DWORD>(chars);
        std::memcpy(ri->FileName,path.c_str(),chars+sizeof(wchar_t));
        HANDLE h=CreateFileW(tmp.c_str(),GENERIC_WRITE|DELETE,0,nullptr,CREATE_NEW,
                             FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(h==INVALID_HANDLE_VALUE) return false;
        const bool ok=WriteAllToFile(h,data,len) &&
                      SetFileInformationByHandle(h,FileRenameInfo,ri,static_cast<DWORD>(bytes));
        if(!ok) {
            FILE_DISPOSITION_INFO del{TRUE};
            (void)SetFileInformationByHandle(h,FileDispositionInfo,&del,sizeof del);
        }
        CloseHandle(h);
        return ok;
    } catch(...) {return false;}
}
#endif

} // namespace

uint64_t ComputeChecksumCacheRecordHash(const ChecksumCacheRecord& rec) noexcept {
    return HashBytes(0xCBF29CE484222325ULL,
                     reinterpret_cast<const uint8_t*>(&rec),
                     offsetof(ChecksumCacheRecord, record_hash));
}

uint64_t ComputeNavalCacheHeaderHash(const NavalCacheHeader& hdr) noexcept {
    return HashBytes(0x9E3779B97F4A7C15ULL,
                     reinterpret_cast<const uint8_t*>(&hdr),
                     offsetof(NavalCacheHeader, header_hash));
}

bool IsValidHex32(const char* s) noexcept {
    if (!s) return false;
    for (int i = 0; i < 32; ++i) {
        const char c = s[i];
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return s[32] == '\0';
}

bool SaveChecksumCacheFile(const std::wstring& path, const ChecksumCacheRecord& rec_in) noexcept {
#ifndef _WIN32
    (void)path; (void)rec_in; return false;
#else
    ChecksumCacheRecord rec = rec_in;
    rec.magic = kChecksumMagic;
    rec.version = kCacheVersion;
    std::memset(rec.pad, 0, sizeof(rec.pad));
    rec.record_hash = ComputeChecksumCacheRecordHash(rec);
    return WriteFileAtomic(path, &rec, sizeof(rec));
#endif
}

bool LoadChecksumCacheFile(const std::wstring& path, uint64_t expect_env_lo,
                           uint64_t expect_env_hi, ChecksumCacheRecord& out_rec) noexcept {
    out_rec = {};
#ifndef _WIN32
    (void)path; (void)expect_env_lo; (void)expect_env_hi; return false;
#else
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    ChecksumCacheRecord rec{};
    const bool ok = GetFileSizeEx(h, &sz) &&
                    sz.QuadPart == static_cast<LONGLONG>(sizeof(rec)) &&
                    ReadAllFromFile(h, &rec, sizeof(rec));
    CloseHandle(h);
    if (!ok) return false;
    if (rec.magic != kChecksumMagic || rec.version != kCacheVersion) return false;
    if (rec.env_lo != expect_env_lo || rec.env_hi != expect_env_hi) return false;
    if (rec.record_hash != ComputeChecksumCacheRecordHash(rec)) return false;
    if (!IsValidHex32(rec.hex32)) return false;
    if (rec.md5_pair[0x68] != 0u || rec.md5_pair[0x6Cu + 0x68] != 0u) return false;
    out_rec = rec;
    return true;
#endif
}

// v1 receives path/size/mtime-derived IDs only. They are *not* full-content
// evidence: never copy or restore a native sidecar/payload pair using them.
// The bounded, independently verified derived-product implementation lives in
// naval_derived_cache.{h,cpp}. Native startup proceeds normally on a miss.
bool SaveNavalCacheFile(const std::wstring& archive_path, uint64_t, uint64_t,
                        const std::wstring&, const std::wstring&, double orig_build_ms) noexcept {
    return naval::Store(archive_path, nullptr, orig_build_ms, {}) == naval::Status::stored;
}
bool RestoreNavalCacheFile(const std::wstring&, uint64_t, uint64_t, const std::wstring&,
                           const std::wstring&, double& out_orig_build_ms, bool& out_already_current) noexcept {
    out_orig_build_ms = 0.0;
    out_already_current = false;
    return false;  // No authoritative current content ID in this legacy ABI.
}

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
namespace {

using FnChecksumCalc     = uint8_t(__fastcall*)(void* self, const void* msvc_manifest_str, void* msvc_err_str);
using FnChecksumFinalize = void(__fastcall*)(void* self);
using FnNavalDistBuild   = void(__fastcall*)(void* map);

FnChecksumCalc     g_orig_csum_calc     = nullptr;
FnChecksumFinalize g_orig_csum_finalize = nullptr;
FnNavalDistBuild   g_orig_naval_build   = nullptr;

std::atomic<bool> g_csum_enabled{false};
std::atomic<bool> g_naval_enabled{false};
bool g_csum_hooked = false;
bool g_naval_hooked = false;

void*   g_capture_self = nullptr;
uint8_t g_captured_md5_pair[216]{};
bool    g_captured_valid = false;

uint64_t g_env_lo = 0, g_env_hi = 0;
uint64_t g_map_lo = 0, g_map_hi = 0;
bool     g_digests_ok = false;

std::wstring g_csum_cache_path;
std::wstring g_naval_cache_path;
std::wstring g_native_naval_csum_path;
std::wstring g_native_naval_data_path;

BootCacheStats g_bc_stats{};

inline double QpcElapsedMs(LARGE_INTEGER t0, LARGE_INTEGER t1) noexcept {
    static const int64_t freq = []() noexcept -> int64_t {
        LARGE_INTEGER li{};
        return (QueryPerformanceFrequency(&li) && li.QuadPart > 0) ? li.QuadPart : 0;
    }();
    return (freq > 0 && t1.QuadPart >= t0.QuadPart)
        ? (static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq))
        : 0.0;
}

bool ReadMsvcStdString(const void* s, std::string& out) noexcept {
    out.clear();
    if (!s) return false;
    const auto* b = static_cast<const uint8_t*>(s);
    uint64_t sz = 0, res = 0;
    std::memcpy(&sz, b + 0x10, 8);
    std::memcpy(&res, b + 0x18, 8);
    if (sz == 0 || sz > 256u || res < sz || res > 65536u) return false;
    const char* ptr = nullptr;
    if (res >= 16u) std::memcpy(&ptr, b, 8);
    else ptr = reinterpret_cast<const char*>(b);
    if (!ptr) return false;
    try {
        out.assign(ptr, static_cast<size_t>(sz));
    } catch (...) {
        return false;
    }
    return true;
}

void __fastcall DetourChecksumFinalize(void* self) {
    if (self && self == g_capture_self) {
        const auto* b = static_cast<const uint8_t*>(self);
        // Verify BOTH CMD5 objects are unfinalized before capturing 216-byte state
        if (b[0x08 + 0x68] == 0u && b[0x74 + 0x68] == 0u) {
            std::memcpy(g_captured_md5_pair, b + 0x08, sizeof(g_captured_md5_pair));
            g_captured_valid = true;
        }
    }
    g_orig_csum_finalize(self);
}

uint8_t __fastcall DetourChecksumCalc(void* self, const void* msvc_manifest_str, void* msvc_err_str) {
    if (!g_csum_enabled.load(std::memory_order_relaxed) || !g_digests_ok || !self || !msvc_manifest_str) {
        return g_orig_csum_calc(self, msvc_manifest_str, msvc_err_str);
    }
    std::string manifest;
    if (!ReadMsvcStdString(msvc_manifest_str, manifest) || manifest != "checksum_manifest.txt") {
        return g_orig_csum_calc(self, msvc_manifest_str, msvc_err_str);
    }
    auto* sb = static_cast<uint8_t*>(self);
    if (sb[0x100] != 0u) {
        return g_orig_csum_calc(self, msvc_manifest_str, msvc_err_str);
    }

    LARGE_INTEGER t0{}, t1{};
    QueryPerformanceCounter(&t0);

    // 1. Warm hit path: restore unfinalized CMD5 pair and invoke HOI4's OWN Finalize()!
    ChecksumCacheRecord rec{};
    if (LoadChecksumCacheFile(g_csum_cache_path, g_env_lo, g_env_hi, rec)) {
        std::memcpy(sb + 0x08, rec.md5_pair, sizeof(rec.md5_pair));
        g_orig_csum_finalize(self);
        std::string got_hex;
        if (ReadMsvcStdString(sb + 0x108, got_hex) && got_hex == rec.hex32) {
            QueryPerformanceCounter(&t1);
            const double ms = QpcElapsedMs(t0, t1);
            g_bc_stats.checksum_hit = true;
            g_bc_stats.checksum_elapsed_ms = ms;
            g_bc_stats.checksum_saved_ms = std::max(0.0, rec.orig_calc_ms - ms);
            std::memcpy(g_bc_stats.checksum_hex, rec.hex32, 33);
            char msg[192]{};
            std::snprintf(msg, sizeof(msg),
                          "[BOOT_CACHE] checksum_hit=1 checksum=%s restore_ms=%.2f saved_ms=%.1f",
                          rec.hex32, ms, g_bc_stats.checksum_saved_ms);
            log::Info(msg);
            return 1u;
        }
        // Unexpected hex mismatch -> delete stale cache and fall through cleanly to full calc
        DeleteFileW(g_csum_cache_path.c_str());
        log::Warn("[BOOT_CACHE] checksum restore mismatch -> recomputing via vanilla");
    }

    // 2. Cold miss path: run vanilla and capture unfinalized CMD5 pair inside Finalize()
    g_capture_self = self;
    g_captured_valid = false;
    QueryPerformanceCounter(&t0);
    const uint8_t ok = g_orig_csum_calc(self, msvc_manifest_str, msvc_err_str);
    QueryPerformanceCounter(&t1);
    g_capture_self = nullptr;

    const double calc_ms = QpcElapsedMs(t0, t1);
    if (ok != 0u) {
        std::string got_hex;
        if (ReadMsvcStdString(sb + 0x108, got_hex) && got_hex.size() == 32u &&
            IsValidHex32(got_hex.c_str()) && g_captured_valid) {
            ChecksumCacheRecord save_rec{};
            save_rec.env_lo = g_env_lo;
            save_rec.env_hi = g_env_hi;
            save_rec.orig_calc_ms = calc_ms;
            std::memcpy(save_rec.md5_pair, g_captured_md5_pair, sizeof(save_rec.md5_pair));
            std::memcpy(save_rec.hex32, got_hex.c_str(), 33);
            const bool saved = SaveChecksumCacheFile(g_csum_cache_path, save_rec);
            g_bc_stats.checksum_hit = false;
            g_bc_stats.checksum_elapsed_ms = calc_ms;
            g_bc_stats.checksum_saved_ms = 0.0;
            std::memcpy(g_bc_stats.checksum_hex, save_rec.hex32, 33);
            char msg[192]{};
            std::snprintf(msg, sizeof(msg),
                          "[BOOT_CACHE] checksum_hit=0 checksum=%s calc_ms=%.1f saved=%u",
                          save_rec.hex32, calc_ms, saved ? 1u : 0u);
            log::Info(msg);
        }
    }
    return ok;
}

void __fastcall DetourNavalDistBuild(void* map) {
    if (!g_naval_enabled.load(std::memory_order_relaxed) || !g_digests_ok) {
        g_orig_naval_build(map);
        return;
    }

    double cached_orig_ms = 0.0;
    bool already_current = false;
    const bool restored = RestoreNavalCacheFile(
        g_naval_cache_path, g_map_lo, g_map_hi,
        g_native_naval_csum_path, g_native_naval_data_path,
        cached_orig_ms, already_current);

    LARGE_INTEGER t0{}, t1{};
    QueryPerformanceCounter(&t0);
    g_orig_naval_build(map);
    QueryPerformanceCounter(&t1);
    const double elapsed_ms = QpcElapsedMs(t0, t1);
    g_bc_stats.naval_elapsed_ms = elapsed_ms;

    if (restored && !already_current) {
        std::strcpy(g_bc_stats.naval_mode, "cache");
        g_bc_stats.naval_saved_ms = std::max(0.0, cached_orig_ms - elapsed_ms);
    } else if (elapsed_ms < 1500.0) {
        std::strcpy(g_bc_stats.naval_mode, "native_cache");
        g_bc_stats.naval_saved_ms = 0.0;
        if (!restored) {
            (void)SaveNavalCacheFile(g_naval_cache_path, g_map_lo, g_map_hi,
                                     g_native_naval_csum_path, g_native_naval_data_path,
                                     elapsed_ms);
        }
    } else {
        std::strcpy(g_bc_stats.naval_mode, "orig");
        g_bc_stats.naval_saved_ms = 0.0;
        (void)SaveNavalCacheFile(g_naval_cache_path, g_map_lo, g_map_hi,
                                 g_native_naval_csum_path, g_native_naval_data_path,
                                 elapsed_ms);
    }

    char msg[192]{};
    std::snprintf(msg, sizeof(msg),
                  "[BOOT_CACHE] naval_mode=%s elapsed_ms=%.1f saved_ms=%.1f",
                  g_bc_stats.naval_mode, elapsed_ms, g_bc_stats.naval_saved_ms);
    log::Info(msg);
}

uint32_t FindRdataStringRva(const sig::PeView& pe, const char* needle) noexcept {
    if (!pe.Rdata().ptr || !needle) return 0u;
    const uint8_t* rd = pe.Rdata().ptr;
    const uint32_t sz = pe.Rdata().SpanSize();
    const size_t nlen = std::strlen(needle) + 1u;
    for (uint32_t i = 0; i + nlen <= sz; ++i) {
        if (rd[i] == static_cast<uint8_t>(needle[0]) && std::memcmp(rd + i, needle, nlen) == 0) {
            return pe.Rdata().va + i;
        }
    }
    return 0u;
}

bool ResolveChecksumRvas(const sig::PeView& pe, uint32_t& out_calc, uint32_t& out_fin) noexcept {
    out_calc = 0u;
    out_fin = 0u;
    const uint32_t str_rva = FindRdataStringRva(pe, "checksum_manifest.txt");
    if (!str_rva || !pe.Text().ptr) return false;
    const uint8_t* tx = pe.Text().ptr;
    const uint32_t tv = pe.Text().va;
    const uint32_t ts = pe.Text().SpanSize();
    for (uint32_t i = 0; i + 7u <= ts; ++i) {
        if (tx[i] == 0x0Fu && tx[i + 1u] == 0x10u && tx[i + 2u] == 0x05u) {
            int32_t disp = 0;
            std::memcpy(&disp, tx + i + 3u, 4);
            if (static_cast<int64_t>(tv + i + 7u) + disp != static_cast<int64_t>(str_rva)) continue;
            // Scan forward +0x10..+0x48 for: 48 8D 8E 60 01 00 00 E8 <rel32>
            for (uint32_t k = 0x10u; k <= 0x48u && i + k + 12u <= ts; ++k) {
                const uint8_t* p = tx + i + k;
                if (p[0] == 0x48u && p[1] == 0x8Du && p[2] == 0x8Eu &&
                    p[3] == 0x60u && p[4] == 0x01u && p[5] == 0x00u && p[6] == 0x00u && p[7] == 0xE8u) {
                    int32_t rel = 0;
                    std::memcpy(&rel, p + 8u, 4);
                    const int64_t calc_rva = static_cast<int64_t>(tv + i + k + 12u) + rel;
                    if (calc_rva <= 0 || !pe.IsTextRva(static_cast<uint32_t>(calc_rva), 0x140u)) continue;
                    const uint32_t cr = static_cast<uint32_t>(calc_rva);
                    const uint8_t* cp = pe.RvaToPtr(cr, 0x140u);
                    if (!cp) continue;
                    // Inside rva_checksum_calc, scan +0xD0..+0x120 for: 48 8B D7 48 8D 4C 24 30 E8 <rel32>
                    for (uint32_t m = 0xD0u; m <= 0x120u && m + 13u <= 0x140u; ++m) {
                        if (cp[m] == 0x48u && cp[m + 1u] == 0x8Bu && cp[m + 2u] == 0xD7u &&
                            cp[m + 3u] == 0x48u && cp[m + 4u] == 0x8Du && cp[m + 5u] == 0x4Cu &&
                            cp[m + 6u] == 0x24u && cp[m + 7u] == 0x30u && cp[m + 8u] == 0xE8u) {
                            int32_t r2 = 0;
                            std::memcpy(&r2, cp + m + 9u, 4);
                            const int64_t helper_rva = static_cast<int64_t>(cr + m + 13u) + r2;
                            if (helper_rva <= 0 || !pe.IsTextRva(static_cast<uint32_t>(helper_rva), 0x2A0u)) continue;
                            const uint32_t hr = static_cast<uint32_t>(helper_rva);
                            const uint8_t* hp = pe.RvaToPtr(hr, 0x2A0u);
                            if (!hp) continue;
                            // Inside helper, scan +0x200..+0x280 for: 49 8B CF E8 <rel32>
                            for (uint32_t q = 0x200u; q <= 0x280u && q + 8u <= 0x2A0u; ++q) {
                                if (hp[q] == 0x49u && hp[q + 1u] == 0x8Bu && hp[q + 2u] == 0xCFu && hp[q + 3u] == 0xE8u) {
                                    int32_t r3 = 0;
                                    std::memcpy(&r3, hp + q + 4u, 4);
                                    const int64_t fin_rva = static_cast<int64_t>(hr + q + 8u) + r3;
                                    if (fin_rva <= 0 || !pe.IsTextRva(static_cast<uint32_t>(fin_rva), 0x270u)) continue;
                                    const uint32_t fr = static_cast<uint32_t>(fin_rva);
                                    const uint8_t* fp = pe.RvaToPtr(fr, 0x270u);
                                    if (!fp) continue;
                                    // Verify mov BYTE PTR [rdi+0x100], 1 inside +0x200..+0x260
                                    for (uint32_t v = 0x200u; v <= 0x260u && v + 7u <= 0x270u; ++v) {
                                        if (fp[v] == 0xC6u && fp[v + 1u] == 0x87u &&
                                            fp[v + 2u] == 0x00u && fp[v + 3u] == 0x01u &&
                                            fp[v + 4u] == 0x00u && fp[v + 5u] == 0x00u && fp[v + 6u] == 0x01u) {
                                            out_calc = cr;
                                            out_fin = fr;
                                            return true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    return false;
}

bool ResolveNavalBuildRva(const sig::PeView& pe, uint32_t& out_build) noexcept {
    out_build = 0u;
    const uint32_t str_rva = FindRdataStringRva(pe, "PRECALC_NAVAL_DIST");
    if (!str_rva || !pe.Text().ptr) return false;
    const uint8_t* tx = pe.Text().ptr;
    const uint32_t tv = pe.Text().va;
    const uint32_t ts = pe.Text().SpanSize();
    for (uint32_t i = 0; i + 7u <= ts; ++i) {
        if (tx[i] == 0x48u && tx[i + 1u] == 0x8Du && tx[i + 2u] == 0x15u) {
            int32_t disp = 0;
            std::memcpy(&disp, tx + i + 3u, 4);
            if (static_cast<int64_t>(tv + i + 7u) + disp != static_cast<int64_t>(str_rva)) continue;
            uint32_t hits = 0;
            for (uint32_t k = 0x60u; k <= 0xC0u && i + k + 8u <= ts; ++k) {
                const uint8_t* p = tx + i + k;
                if (p[0] == 0x48u && p[1] == 0x8Bu && p[2] == 0xCBu && p[3] == 0xE8u) {
                    ++hits;
                    if (hits == 2u) {
                        int32_t rel = 0;
                        std::memcpy(&rel, p + 4u, 4);
                        const int64_t mid_rva = static_cast<int64_t>(tv + i + k + 8u) + rel;
                        if (mid_rva <= 0 || !pe.IsTextRva(static_cast<uint32_t>(mid_rva), 0xA0u)) continue;
                        const uint32_t mr = static_cast<uint32_t>(mid_rva);
                        const uint8_t* mp = pe.RvaToPtr(mr, 0xA0u);
                        if (!mp) continue;
                        for (uint32_t t = 0x40u; t <= 0x90u && t + 5u <= 0xA0u; ++t) {
                            if (mp[t] == 0xE9u) {
                                int32_t r2 = 0;
                                std::memcpy(&r2, mp + t + 1u, 4);
                                const int64_t bld = static_cast<int64_t>(mr + t + 5u) + r2;
                                if (bld <= 0 || !pe.IsTextRva(static_cast<uint32_t>(bld), 0x80u)) continue;
                                const uint32_t br = static_cast<uint32_t>(bld);
                                const uint8_t* bp = pe.RvaToPtr(br, 0x80u);
                                if (!bp) continue;
                                bool has_flag = false, has_cnt = false;
                                for (uint32_t v = 0x20u; v <= 0x60u && v + 7u <= 0x80u; ++v) {
                                    if (bp[v] == 0xC6u && bp[v + 1u] == 0x05u && bp[v + 6u] == 0x01u) has_flag = true;
                                    if (bp[v] == 0x44u && bp[v + 1u] == 0x8Bu && bp[v + 2u] == 0x86u &&
                                        bp[v + 3u] == 0xA0u && bp[v + 4u] == 0x02u && bp[v + 5u] == 0x00u && bp[v + 6u] == 0x00u) {
                                        has_cnt = true;
                                    }
                                }
                                if (has_flag && has_cnt) {
                                    out_build = br;
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    return false;
}

bool NormalizeModPath(std::wstring p, const std::wstring& pdx_dir, std::wstring& out) noexcept {
    if (p.empty()) return false;
    for (wchar_t& c : p) {
        if (c == L'/') c = L'\\';
    }
    const bool is_abs = (p.size() >= 3u && p[1] == L':' && p[2] == L'\\') ||
                        (p.size() >= 2u && p[0] == L'\\' && p[1] == L'\\');
    if (!is_abs) {
        std::wstring base = pdx_dir;
        if (!base.empty() && base.back() != L'\\') base.push_back(L'\\');
        p = base + p;
    }
    while (p.size() > 3u && p.back() == L'\\') p.pop_back();
    out = std::move(p);
    return true;
}

bool IsInsideRootNoCase(const std::wstring& path, const std::wstring& root) noexcept {
    if (path.size() < root.size()) return false;
    if (_wcsnicmp(path.c_str(), root.c_str(), root.size()) != 0) return false;
    return path.size() == root.size() || path[root.size()] == L'\\';
}

bool ExtractQuotedModField(const std::string& text, const char* key, std::string& out) {
    out.clear();
    const size_t klen = std::strlen(key);
    size_t line_start = 0;
    while (line_start < text.size()) {
        size_t line_end = text.find('\n', line_start);
        if (line_end == std::string::npos) line_end = text.size();
        size_t i = line_start;
        while (i < line_end && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r')) ++i;
        if (i < line_end && text[i] != '#' &&
            (line_end - i) > klen &&
            std::memcmp(text.data() + i, key, klen) == 0) {
            size_t j = i + klen;
            while (j < line_end && (text[j] == ' ' || text[j] == '\t')) ++j;
            if (j < line_end && text[j] == '=') {
                ++j;
                while (j < line_end && (text[j] == ' ' || text[j] == '\t')) ++j;
                if (j < line_end && text[j] == '"') {
                    ++j;
                    const size_t close = text.find('"', j);
                    if (close != std::string::npos && close <= line_end) {
                        out.assign(text.data() + j, close - j);
                        return true;
                    }
                }
            }
        }
        line_start = (line_end < text.size()) ? (line_end + 1u) : line_end;
    }
    return false;
}

bool HashExternalDirectoryMetadata(const std::wstring& root_dir, uint64_t& elo, uint64_t& ehi,
                                   uint64_t& mlo, uint64_t& mhi, size_t& file_budget) noexcept {
    WIN32_FILE_ATTRIBUTE_DATA rfad{};
    if (!GetFileAttributesExW(root_dir.c_str(), GetFileExInfoStandard, &rfad) ||
        (rfad.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != FILE_ATTRIBUTE_DIRECTORY) {
        return false;
    }
    std::vector<std::wstring> stack;
    stack.push_back(root_dir);
    while (!stack.empty()) {
        std::wstring dir = std::move(stack.back());
        stack.pop_back();
        std::wstring pat = dir;
        if (!pat.empty() && pat.back() != L'\\') pat.push_back(L'\\');
        pat.push_back(L'*');

        WIN32_FIND_DATAW fd{};
        HANDLE hf = FindFirstFileExW(pat.c_str(), FindExInfoStandard, &fd,
                                     FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (hf == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_FILE_NOT_FOUND) continue;
            return false;
        }
        do {
            const wchar_t* name = fd.cFileName;
            if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) continue;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
                FindClose(hf);
                return false;
            }
            if (++file_budget > 65536u) {
                FindClose(hf);
                return false;
            }
            std::wstring full = dir;
            if (!full.empty() && full.back() != L'\\') full.push_back(L'\\');
            full.append(name);
            const std::wstring rel = (full.size() > root_dir.size() + 1u)
                ? full.substr(root_dir.size() + 1u) : full;
            const uint64_t ph = HashBytes(0x7F4A7C159E3779B9ULL,
                                          reinterpret_cast<const uint8_t*>(rel.data()),
                                          rel.size() * sizeof(wchar_t));
            const uint64_t sz = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32u) | fd.nFileSizeLow;
            const uint64_t mt = (static_cast<uint64_t>(fd.ftLastWriteTime.dwHighDateTime) << 32u) | fd.ftLastWriteTime.dwLowDateTime;
            const uint64_t h1 = crypto::HashKey64_Dispatch(ph, sz ^ mt);
            const uint64_t h2 = crypto::HashKey64_Dispatch(ph ^ 0xA5A5A5A55A5A5A5AULL, mt + sz);
            elo ^= h1; ehi += h2;
            mlo ^= h1; mhi += h2;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u) {
                stack.push_back(std::move(full));
            }
        } while (FindNextFileW(hf, &fd));
        const DWORD last_err = GetLastError();
        FindClose(hf);
        if (last_err != ERROR_NO_MORE_FILES) return false;
    }
    return true;
}

bool MixEnabledExternalModsIntoDigests(const std::wstring& game_dir, const std::wstring& pdx_dir,
                                       uint64_t& elo, uint64_t& ehi,
                                       uint64_t& mlo, uint64_t& mhi) noexcept {
    const std::wstring dlc_load_path = pdx_dir + L"\\dlc_load.json";
    if (GetFileAttributesW(dlc_load_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return true; // No launcher dlc_load.json -> pure vanilla install
    }
    std::vector<uint8_t> raw;
    if (!ReadSmallFile(dlc_load_path, raw, 1024u * 1024u)) return false;
    json::Value root;
    if (!json::Parse(std::string(reinterpret_cast<const char*>(raw.data()), raw.size()), root) ||
        !root.IsObject()) {
        return false; // Malformed dlc_load.json -> fail-closed
    }
    const json::Value* enabled = root.Get("enabled_mods");
    if (!enabled) return true;
    if (!enabled->IsArray()) return false;
    size_t file_budget = 0;
    for (const auto& entry : enabled->arr) {
        if (!entry.IsString() || entry.s.empty()) return false;
        std::wstring desc_path;
        if (!NormalizeModPath(storage::Utf8ToWide(entry.s), pdx_dir, desc_path)) return false;
        std::vector<uint8_t> desc_bytes;
        if (!ReadSmallFile(desc_path, desc_bytes, 512u * 1024u)) return false;
        const uint64_t dh = HashBytes(0x517CC1B727220A95ULL, desc_bytes.data(), desc_bytes.size());
        elo = crypto::HashKey64_Dispatch(elo, dh);
        ehi = crypto::HashKey64_Dispatch(ehi, dh ^ desc_bytes.size());
        mlo = crypto::HashKey64_Dispatch(mlo, dh);
        mhi = crypto::HashKey64_Dispatch(mhi, dh ^ desc_bytes.size());

        const std::string desc_text(reinterpret_cast<const char*>(desc_bytes.data()), desc_bytes.size());
        std::string target_utf8;
        if (ExtractQuotedModField(desc_text, "archive", target_utf8)) {
            std::wstring arc_path;
            if (!NormalizeModPath(storage::Utf8ToWide(target_utf8), pdx_dir, arc_path)) return false;
            if (!IsInsideRootNoCase(arc_path, game_dir) && !IsInsideRootNoCase(arc_path, pdx_dir)) {
                WIN32_FILE_ATTRIBUTE_DATA afad{};
                if (!GetFileAttributesExW(arc_path.c_str(), GetFileExInfoStandard, &afad) ||
                    (afad.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0u) {
                    return false;
                }
                const uint64_t sz = (static_cast<uint64_t>(afad.nFileSizeHigh) << 32u) | afad.nFileSizeLow;
                const uint64_t mt = (static_cast<uint64_t>(afad.ftLastWriteTime.dwHighDateTime) << 32u) | afad.ftLastWriteTime.dwLowDateTime;
                const uint64_t ah = crypto::HashKey64_Dispatch(dh, sz ^ mt);
                elo ^= ah; ehi += ah; mlo ^= ah; mhi += ah;
            }
        } else if (ExtractQuotedModField(desc_text, "path", target_utf8)) {
            std::wstring mod_dir;
            if (!NormalizeModPath(storage::Utf8ToWide(target_utf8), pdx_dir, mod_dir)) return false;
            if (!IsInsideRootNoCase(mod_dir, game_dir) && !IsInsideRootNoCase(mod_dir, pdx_dir)) {
                if (!HashExternalDirectoryMetadata(mod_dir, elo, ehi, mlo, mhi, file_budget)) {
                    return false;
                }
            }
        } else {
            return false; // Unknown descriptor layout -> fail-closed
        }
    }
    return true;
}

bool ComputeEnvAndMapDigests(const sig::PeView& pe) noexcept {
    uint64_t ds_elo = 0, ds_ehi = 0, ds_mlo = 0, ds_mhi = 0;
    bool ds_ready = false;
    ReadDirectorySnapshotDigests(ds_elo, ds_ehi, ds_mlo, ds_mhi, ds_ready);
    if (!ds_ready) return false;

    uint64_t elo = ds_elo ^ 0xCBF29CE484222325ULL;
    uint64_t ehi = ds_ehi + 0x9E3779B97F4A7C15ULL;
    uint64_t mlo = ds_mlo ^ 0x517CC1B727220A95ULL;
    uint64_t mhi = ds_mhi + 0xA5A5A5A55A5A5A5AULL;

    // Mix hoi4.exe PE identity + file size + mtime
    const uint64_t pe_id = (static_cast<uint64_t>(pe.Identity().timestamp) << 32u) ^
                           static_cast<uint64_t>(pe.Identity().size_of_image);
    elo = crypto::HashKey64_Dispatch(elo, pe_id);
    mlo = crypto::HashKey64_Dispatch(mlo, pe_id);

    wchar_t exe_path[1024]{};
    const DWORD en = GetModuleFileNameW(nullptr, exe_path, 1024);
    if (en == 0 || en >= 1024) return false;
    WIN32_FILE_ATTRIBUTE_DATA efad{};
    if (GetFileAttributesExW(exe_path, GetFileExInfoStandard, &efad)) {
        const uint64_t esz = (static_cast<uint64_t>(efad.nFileSizeHigh) << 32u) | efad.nFileSizeLow;
        const uint64_t emt = (static_cast<uint64_t>(efad.ftLastWriteTime.dwHighDateTime) << 32u) | efad.ftLastWriteTime.dwLowDateTime;
        ehi = crypto::HashKey64_Dispatch(ehi, esz ^ emt);
        mhi = crypto::HashKey64_Dispatch(mhi, esz ^ emt);
    }

    std::wstring game_dir(exe_path, en);
    const size_t slash = game_dir.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return false;
    game_dir.resize(slash);

    wchar_t user_prof[512]{};
    const DWORD un = GetEnvironmentVariableW(L"USERPROFILE", user_prof, 512);
    if (un == 0 || un >= 512) return false;
    std::wstring pdx_dir(user_prof, un);
    if (!pdx_dir.empty() && pdx_dir.back() != L'\\') pdx_dir.push_back(L'\\');
    pdx_dir.append(L"Documents\\Paradox Interactive\\Hearts of Iron IV");

    const std::wstring files_to_hash[] = {
        game_dir + L"\\checksum_manifest.txt",
        pdx_dir  + L"\\dlc_load.json",
        pdx_dir  + L"\\mods_registry.json",
        pdx_dir  + L"\\launcher-settings.json",
    };
    for (size_t i = 0; i < 4u; ++i) {
        std::vector<uint8_t> bytes;
        if (ReadSmallFile(files_to_hash[i], bytes)) {
            const uint64_t h = HashBytes(0xD6E8FEB86659FD93ULL + i, bytes.data(), bytes.size());
            elo = crypto::HashKey64_Dispatch(elo, h);
            ehi = crypto::HashKey64_Dispatch(ehi, h ^ bytes.size());
            if (i <= 2u) {
                mlo = crypto::HashKey64_Dispatch(mlo, h);
                mhi = crypto::HashKey64_Dispatch(mhi, h ^ bytes.size());
            }
        }
    }

    // Include external Workshop/local mods referenced by dlc_load.json (fail-closed on any ambiguity).
    if (!MixEnabledExternalModsIntoDigests(game_dir, pdx_dir, elo, ehi, mlo, mhi)) {
        return false;
    }

    const std::wstring cache_dir = storage::GetRootDir() + L"\\boot_cache";
    CreateDirectoryW(cache_dir.c_str(), nullptr);
    g_csum_cache_path        = cache_dir + L"\\checksum_v1.bin";
    g_naval_cache_path       = cache_dir + L"\\naval_dist_v1.bin";
    g_native_naval_csum_path = pdx_dir + L"\\naval_dist_checksum.cache";
    g_native_naval_data_path = pdx_dir + L"\\naval_dist.cache";
    g_env_lo = elo; g_env_hi = ehi;
    g_map_lo = mlo; g_map_hi = mhi;
    g_digests_ok = true;
    return true;
}

} // namespace

bool InitBootCacheHooks(uintptr_t hoi4_base, const sig::PeView& pe,
                        bool want_checksum_cache, bool want_naval_cache) noexcept {
    if (!hoi4_base || (!want_checksum_cache && !want_naval_cache)) return false;
    g_bc_stats = {};
    std::strcpy(g_bc_stats.naval_mode, "off");

    if (!ComputeEnvAndMapDigests(pe)) {
        log::Warn("[BOOT_CACHE] DirectorySnapshot digests unavailable; boot cache disabled fail-closed.");
        return false;
    }

    bool any = false;
    if (want_checksum_cache) {
        uint32_t r_calc = 0, r_fin = 0;
        if (ResolveChecksumRvas(pe, r_calc, r_fin)) {
            if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + r_calc),
                                          reinterpret_cast<void*>(&DetourChecksumCalc),
                                          reinterpret_cast<void**>(&g_orig_csum_calc)) &&
                hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + r_fin),
                                          reinterpret_cast<void*>(&DetourChecksumFinalize),
                                          reinterpret_cast<void**>(&g_orig_csum_finalize))) {
                g_csum_hooked = true;
                g_bc_stats.checksum_hooked = true;
                any = true;
                char msg[160]{};
                std::snprintf(msg, sizeof(msg), "[BOOT_CACHE] checksum hooks resolved: calc=0x%08X fin=0x%08X", r_calc, r_fin);
                log::Info(msg);
            }
        } else {
            log::Warn("[BOOT_CACHE] checksum 0-RVA pattern not found -> fail-closed.");
        }
    }
    if (want_naval_cache) {
        uint32_t r_naval = 0;
        if (ResolveNavalBuildRva(pe, r_naval)) {
            if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(hoi4_base + r_naval),
                                          reinterpret_cast<void*>(&DetourNavalDistBuild),
                                          reinterpret_cast<void**>(&g_orig_naval_build))) {
                g_naval_hooked = true;
                g_bc_stats.naval_hooked = true;
                any = true;
                char msg[160]{};
                std::snprintf(msg, sizeof(msg), "[BOOT_CACHE] naval hook resolved: build=0x%08X", r_naval);
                log::Info(msg);
            }
        } else {
            log::Warn("[BOOT_CACHE] naval_dist 0-RVA pattern not found -> fail-closed.");
        }
    }
    g_csum_enabled.store(g_csum_hooked && want_checksum_cache, std::memory_order_release);
    g_naval_enabled.store(g_naval_hooked && want_naval_cache, std::memory_order_release);
    return any;
}

void SetBootCacheEnabled(bool enable_checksum, bool enable_naval) noexcept {
    g_csum_enabled.store(g_csum_hooked && enable_checksum, std::memory_order_release);
    g_naval_enabled.store(g_naval_hooked && enable_naval, std::memory_order_release);
}

void ShutdownBootCacheHooks() noexcept {
    g_csum_enabled.store(false, std::memory_order_release);
    g_naval_enabled.store(false, std::memory_order_release);
}

void ReadBootCacheStats(BootCacheStats& out) noexcept {
    out = g_bc_stats;
}
#else
void ReadBootCacheStats(BootCacheStats& out) noexcept { out = {}; }
#endif

bool RunBootCacheSelfTest() noexcept {
#ifndef _WIN32
    return true;
#else
    try {
    wchar_t tmp_dir[512]{};
    const DWORD n=GetTempPathW(512,tmp_dir);
    if(n==0 || n>=512) return false;
    LARGE_INTEGER tick{}; if(!QueryPerformanceCounter(&tick)) return false;
    std::wstring base;
    bool created=false;
    for(unsigned i=0;i<32;++i) {
        base=std::wstring(tmp_dir)+L"hoi4_turbo_boot_test_"+std::to_wstring(GetCurrentProcessId())+
             L"_"+std::to_wstring(tick.QuadPart)+L"_"+std::to_wstring(i);
        if(CreateDirectoryW(base.c_str(),nullptr)) { created=true; break; }
        if(GetLastError()!=ERROR_ALREADY_EXISTS) return false;
    }
    if(!created) return false;
    struct DirGuard {const std::wstring& p; ~DirGuard(){RemoveDirectoryW(p.c_str());}} dg{base};
    const std::wstring cp=base+L"\\checksum_v1.bin";
    struct FileGuard {const std::wstring& p; ~FileGuard(){DeleteFileW(p.c_str());}} cg{cp};

    bool ok = true;
    // 1. Checksum cache round-trip, hit, 1-bit env_digest invalidation, corruption rejection
    ChecksumCacheRecord rec{};
    rec.env_lo = 0x1122334455667788ULL;
    rec.env_hi = 0x99AABBCCDDEEFF00ULL;
    rec.orig_calc_ms = 6350.0;
    for (size_t i = 0; i < 216u; ++i) rec.md5_pair[i] = static_cast<uint8_t>((i * 7u + 3u) & 0xFFu);
    rec.md5_pair[0x68] = 0u;
    rec.md5_pair[0x6Cu + 0x68] = 0u;
    std::strcpy(rec.hex32, "a1b2c3d4e5f60718293a4b5c6d7e8f90");

    ok = ok && SaveChecksumCacheFile(cp, rec);
    ChecksumCacheRecord got{};
    ok = ok && LoadChecksumCacheFile(cp, rec.env_lo, rec.env_hi, got) &&
         std::strcmp(got.hex32, rec.hex32) == 0 &&
         std::memcmp(got.md5_pair, rec.md5_pair, 216u) == 0 &&
         got.orig_calc_ms == 6350.0;
    // 1-bit digest change MUST invalidate
    ok = ok && !LoadChecksumCacheFile(cp, rec.env_lo ^ 1ULL, rec.env_hi, got);
    // 1-byte file corruption MUST fail hash verification
    {
        std::vector<uint8_t> raw;
        if (ReadSmallFile(cp, raw) && raw.size() == sizeof(rec)) {
            raw[40] ^= 0x01u;
            ok = ok && WriteFileAtomic(cp, raw.data(), raw.size());
            ok = ok && !LoadChecksumCacheFile(cp, rec.env_lo, rec.env_hi, got);
        } else {
            ok = false;
        }
    }

    // Even when paths exist, an incomplete legacy key must not restore to native files.
    const std::wstring na=base+L"\\legacy.bin";
    const std::wstring nd=base+L"\\native.bin";
    const std::wstring ns=base+L"\\native.side";
    double ms=99.0; bool current=true;
    ok = ok && !SaveNavalCacheFile(na,1,2,ns,nd,35.0) &&
             !SaveNavalCacheFile(na,1,2,ns,nd,5000.0) &&
             !RestoreNavalCacheFile(na,1,2,ns,nd,ms,current) && !current && ms==0.0 &&
             GetFileAttributesW(na.c_str())==INVALID_FILE_ATTRIBUTES &&
             GetFileAttributesW(nd.c_str())==INVALID_FILE_ATTRIBUTES &&
             GetFileAttributesW(ns.c_str())==INVALID_FILE_ATTRIBUTES;
    return ok && naval::SelfTest(base);
    } catch(...) {return false;}
#endif
}

} // namespace turbo::modules
