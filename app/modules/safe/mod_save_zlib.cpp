#ifndef TURBO_PURE_UNIT_TESTS
#define TURBO_PURE_UNIT_TESTS 0
#endif
#include "../modules_registry.h"
#if !TURBO_PURE_UNIT_TESTS
#include "../hook_manager.h"
#include "../../core/config.h"
#include "../../core/logger.h"
#include "../../core/xray_diag.h"
#include "../../sig/hoi4_signatures.h"
#include "../../sig/pe_view.h"
#include <windows.h>
#include <atomic>
#include <cstdio>
#include <memory>
#include <unordered_map>
#include <vector>
#endif
#include "../../core/perf_counters.h"
#include "../../core/process_lifetime.h"
#include "mod_save_vfs_v2.inl"
#include "mod_boot_cache.h"
#include <zlib-ng.h>
#include <algorithm>
#include <cstdio>
#include <chrono>
#include <condition_variable>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <thread>
#include <array>
#include <cstdint>
#include <cstddef>
#include <span>
#include <cstring>
#include <vector>

namespace turbo::modules {

namespace {

// Local legacy descriptor: these asserts check C++ layout on Windows LLP64,
// not runtime compatibility with any particular game build.
static_assert(sizeof(void*) == 8 && sizeof(unsigned long) == 4, "Windows LLP64 required");
struct Hoi4ZStream {
    const uint8_t* next_in;     // +0x00
    uint32_t       avail_in;    // +0x08
    uint32_t       total_in;    // +0x0C (uLong is 32-bit on Windows LLP64)
    uint8_t*       next_out;    // +0x10
    uint32_t       avail_out;   // +0x18
    uint32_t       total_out;   // +0x1C
    const char*    msg;         // +0x20
    void*          state;       // +0x28
    void*          zalloc;      // +0x30
    void*          zfree;       // +0x38
    void*          opaque;      // +0x40
    int32_t        data_type;   // +0x48
    uint32_t       adler;       // +0x4C
    uint32_t       reserved;    // +0x50
    uint32_t       pad_end;     // +0x54 (align to 8 -> 0x58)
};
static_assert(sizeof(Hoi4ZStream) == 0x58u, "Hoi4ZStream must match Windows LLP64 z_stream (88 bytes)");
static_assert(offsetof(Hoi4ZStream, next_out) == 0x10u);
static_assert(offsetof(Hoi4ZStream, avail_out) == 0x18u);
static_assert(offsetof(Hoi4ZStream, state) == 0x28u);

constexpr uint64_t kMaxAdaptiveBuf = 256ULL * 1024;
constexpr uint64_t ClampSaveBuffer(uint64_t requested) noexcept {
    return requested > kMaxAdaptiveBuf ? kMaxAdaptiveBuf : requested;
}
// Adaptive VFS read buffer sizing for faster loading of large assets/saves.
// STRICT INVARIANT: ClampSaveBuffer(0) == 0 — zero request NEVER allocates a buffer!
constexpr uint64_t AdaptiveVfsReadBuffer(uint64_t requested, int64_t file_len) noexcept {
    if (requested == 0) return 0;
    const uint64_t clamped = ClampSaveBuffer(requested);
    if (file_len <= 0) return clamped;
    const uint64_t ulen = static_cast<uint64_t>(file_len);
    const uint64_t fit = (ulen >= kMaxAdaptiveBuf) ? kMaxAdaptiveBuf : (((ulen + 4095ULL) & ~4095ULL) < 4096ULL ? 4096ULL : ((ulen + 4095ULL) & ~4095ULL));
    if (clamped > fit) return fit;
    // Align up to 4 KiB pages for large reads (>= 32 KiB), bounded strictly by 256 KiB.
    if (ulen >= 32ULL * 1024) {
        return fit > clamped ? fit : clamped;
    }
    return clamped;
}
// A zero request must keep buffering disabled, not allocate a default buffer.
static_assert(ClampSaveBuffer(0) == 0 && ClampSaveBuffer(kMaxAdaptiveBuf - 1) == kMaxAdaptiveBuf - 1);
static_assert(ClampSaveBuffer(kMaxAdaptiveBuf) == kMaxAdaptiveBuf);
static_assert(ClampSaveBuffer(kMaxAdaptiveBuf + 1) == kMaxAdaptiveBuf && ClampSaveBuffer(UINT64_MAX) == kMaxAdaptiveBuf);
static_assert(AdaptiveVfsReadBuffer(0, 1024 * 1024) == 0);
static_assert(AdaptiveVfsReadBuffer(4096, 512 * 1024) == kMaxAdaptiveBuf);
static_assert(AdaptiveVfsReadBuffer(4096, 65536) == 65536);
static_assert(AdaptiveVfsReadBuffer(4096, 8192) == 4096);
static_assert(AdaptiveVfsReadBuffer(4096, -1) == 4096);

enum class SaveEvent : size_t { Adler32,Crc32,DeflateInit,Deflate,DeflateReset,DeflateEnd,
                                InflateInit,Inflate,InflateReset,InflateEnd,SetBuffer,Count };
constexpr size_t EventId(SaveEvent e) noexcept {return static_cast<size_t>(e);}
constexpr size_t kSaveEventCount=EventId(SaveEvent::Count);
// Actual increments live in the existing aligned, single-writer per-worker bank.
// Construction is cold. Host call counts and native/test operations never mix.
struct alignas(64) HostSaveCounters {
    std::array<perf::Counter,kSaveEventCount> count{};
    void add(SaveEvent e) noexcept {count[EventId(e)].add();}
    uint64_t get(SaveEvent e) const noexcept {return count[EventId(e)].load();}
};
HostSaveCounters g_host_save;
// This is a cold human-readable view of process counters, not a way to infer
// whether a codec actually processed a save. Missing observation != a real zero.
void FormatSaveSummary(char (&out)[160],unsigned mask,uint64_t crc,uint64_t adler) noexcept {
    auto field=[](char (&buf)[32],bool observed,uint64_t value)->const char* {
        if(!observed)return "n/a";
        std::snprintf(buf,sizeof(buf),"%llu",static_cast<unsigned long long>(value));
        return buf;
    };
    char c[32]{},a[32]{};
    std::snprintf(out,sizeof(out),"host_calls crc32=%s adler32=%s; stream/PhysFS unobserved, native pipeline separate",
                  field(c,(mask&2U)!=0,crc),field(a,(mask&1U)!=0,adler));
}
struct alignas(64) NativeSaveCounters {
    std::array<uint64_t,kSaveEventCount> count{}; // single owner; copied only after completion
    void add(SaveEvent e) noexcept {++count[EventId(e)];}
    uint64_t get(SaveEvent e) const noexcept {return count[EventId(e)];}
};

#if !TURBO_PURE_UNIT_TESTS
using FnAdler32         = uint32_t(__fastcall*)(uint32_t adler, const uint8_t* buf, uint32_t len);
using FnCrc32           = uint32_t(__fastcall*)(uint32_t crc, const uint8_t* buf, uint32_t len);
using FnDeflateInit2    = int(__fastcall*)(Hoi4ZStream* strm, int level, int method, int windowBits, int memLevel, int strategy, const char* version, int stream_size);
using FnDeflate         = int(__fastcall*)(Hoi4ZStream* strm, int flush);
using FnDeflateReset    = int(__fastcall*)(Hoi4ZStream* strm);
using FnDeflateEnd      = int(__fastcall*)(Hoi4ZStream* strm);
using FnInflateInit2    = int(__fastcall*)(Hoi4ZStream* strm, int windowBits, const char* version, int stream_size);
using FnInflate         = int(__fastcall*)(Hoi4ZStream* strm, int flush);
using FnInflateReset    = int(__fastcall*)(Hoi4ZStream* strm);
using FnInflateEnd      = int(__fastcall*)(Hoi4ZStream* strm);
using FnPhysfsSetBuf     = int(__fastcall*)(void* handle, uint64_t bufsize);
using FnPhysfsFileLen    = int64_t(__fastcall*)(void* handle);
using FnPhysfsOpenRead   = void*(__fastcall*)(const char* filename);
using FnPhysfsOpenWrite  = void*(__fastcall*)(const char* filename);
using FnPhysfsOpenAppend = void*(__fastcall*)(const char* filename);
using FnPhysfsWriteBytes = int64_t(__fastcall*)(void* handle, const void* buffer, uint64_t len);
using FnPhysfsFlush      = int(__fastcall*)(void* handle);
using FnPhysfsClose      = int(__fastcall*)(void* handle);
using FnPhysfsDelete     = int(__fastcall*)(const char* filename);
using FnPhysfsExists     = int(__fastcall*)(const char* filename);
using FnPhysfsStat       = int(__fastcall*)(const char* filename, void* stat_buf);
using FnPhysfsMount      = int(__fastcall*)(const char* newDir, const char* mountPoint, int appendToPath);
using FnPhysfsUnmount    = int(__fastcall*)(const char* oldDir);
using FnPhysfsSetWriteDir= int(__fastcall*)(const char* newDir);

FnAdler32           g_orig_adler32        = nullptr;
FnCrc32             g_orig_crc32          = nullptr;
FnDeflateInit2      g_orig_deflate_init2  = nullptr;
FnDeflate           g_orig_deflate        = nullptr;
FnDeflateReset      g_orig_deflate_reset  = nullptr;
FnDeflateEnd        g_orig_deflate_end    = nullptr;
FnInflateInit2      g_orig_inflate_init2  = nullptr;
FnInflate           g_orig_inflate        = nullptr;
FnInflateReset      g_orig_inflate_reset  = nullptr;
FnInflateEnd        g_orig_inflate_end    = nullptr;
FnPhysfsSetBuf      g_orig_set_buffer     = nullptr;
FnPhysfsFileLen     g_fn_file_length      = nullptr;
FnPhysfsOpenRead    g_orig_open_read      = nullptr;
FnPhysfsOpenWrite   g_orig_open_write     = nullptr;
FnPhysfsOpenAppend  g_orig_open_append    = nullptr;
FnPhysfsWriteBytes  g_orig_write_bytes    = nullptr;
FnPhysfsFlush       g_orig_physfs_flush   = nullptr;
FnPhysfsClose       g_orig_physfs_close   = nullptr;
FnPhysfsDelete      g_orig_physfs_delete  = nullptr;
FnPhysfsExists      g_orig_physfs_exists  = nullptr;
FnPhysfsStat        g_orig_physfs_stat    = nullptr;
FnPhysfsMount       g_orig_physfs_mount   = nullptr;
FnPhysfsUnmount     g_orig_physfs_unmount = nullptr;
FnPhysfsSetWriteDir g_orig_physfs_setwdir = nullptr;

std::atomic<bool>     g_save_active{false};
std::atomic<bool>     g_vfs_buf_active{false};
std::atomic<bool>     g_vfs_neg_active{false};
std::atomic<bool>     g_async_write_active{false};
std::atomic<bool>     g_async_write_hooked{false};
std::atomic<bool>     g_vfs_neg_hooked{false};
std::atomic<bool>     g_stream_bridge_active{false};
std::atomic<bool>     g_fast_level_opt{false};
std::atomic<unsigned> g_live_save_mask{0}; // bitmask over all 11 SaveEvents
perf::Counter         g_vfs_boosted{};
perf::Counter         g_vfs_open_boosted{};
VfsNegativeLookupCache g_vfs_neg_cache{};
Win32NegativeLookupCache g_w32_neg_cache{};
DirectorySnapshot g_dir_snap{};
std::atomic<bool> g_dir_snap_active{false};
std::atomic<bool> g_dir_snap_hooked{false};
std::atomic<bool> g_dir_snap_boot_phase{true};
std::atomic<bool> g_boot_read_buf_active{false};
std::atomic<bool> g_boot_read_buf_hooked{false};
std::atomic<bool> g_boot_setbuf_clamp_active{false};
perf::Counter     g_boot_buf_boosted{};
perf::Counter     g_boot_buf_bytes{};
perf::Counter     g_boot_buf_clamped{};
perf::Counter     g_boot_buf_saved_bytes{};
ProcessLifetime<AsyncFileWritePipeline> writer_storage;
auto& g_async_writer = writer_storage.get();

// Win32 KERNEL32 IAT hooks on hoi4.exe ONLY (never touches system DLLs!).
// Eliminates ~1.27M failed boot CreateFileW / GetFileAttributesExW syscalls.
using FnCreateFileW = HANDLE(WINAPI*)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
using FnGetFileAttrsExW = BOOL(WINAPI*)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
using FnMoveFileExW = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, DWORD);
using FnDeleteFileW = BOOL(WINAPI*)(LPCWSTR);

FnCreateFileW     g_orig_w32_cfw   = nullptr;
FnGetFileAttrsExW g_orig_w32_gfaew = nullptr;
FnMoveFileExW     g_orig_w32_mfxw  = nullptr;
FnDeleteFileW     g_orig_w32_dfw   = nullptr;
void**            g_iat_cfw_slot   = nullptr;
void**            g_iat_gfaew_slot = nullptr;
void**            g_iat_mfxw_slot  = nullptr;
void**            g_iat_dfw_slot   = nullptr;
std::atomic<bool> g_w32_neg_active{false};
std::atomic<bool> g_w32_neg_hooked{false};

// Final Pass: sub_safe_engine_debloat (100% MP-Safe / Zero-OOS)
// 1) Suppress PDXSDK::Api telemetry transmission (IAT hook on hoi4.exe only)
// 2) Buffer diagnostic logs/*.log handles (64 KiB) & coalesce PHYSFS_flush (300 ms)
using FnPdxGetTelemetryEnabled = uint8_t(__fastcall*)(const void* self);
FnPdxGetTelemetryEnabled g_orig_pdx_telem_enabled = nullptr;
void**                   g_iat_pdx_telem_slot     = nullptr;
std::atomic<bool>        g_debloat_active{false};
std::atomic<bool>        g_debloat_telem_hooked{false};
std::atomic<bool>        g_debloat_log_hooked{false};
std::atomic<uint64_t>    g_debloat_telem_suppressed{0};
std::atomic<uint64_t>    g_debloat_log_buffered{0};
std::atomic<uint64_t>    g_debloat_log_flushes_coalesced{0};
LogFlushCoalescer        g_log_coalescer{};

uint8_t __fastcall DetourPdxGetTelemetryEnabled(const void* self) {
    if (g_debloat_active.load(std::memory_order_relaxed)) {
        g_debloat_telem_suppressed.fetch_add(1u, std::memory_order_relaxed);
        return 0u;
    }
    return g_orig_pdx_telem_enabled ? g_orig_pdx_telem_enabled(self) : 0u;
}

HANDLE WINAPI DetourW32CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                   LPSECURITY_ATTRIBUTES lpSA, DWORD dwCreationDisposition,
                                   DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) {
    constexpr DWORD kWriteMask = GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA |
                                 DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
    const bool is_write_or_mutate = ((dwDesiredAccess & kWriteMask) != 0u) ||
                                    (dwCreationDisposition != OPEN_EXISTING);
    const bool allow_dir_snap = ((dwFlagsAndAttributes & FILE_FLAG_BACKUP_SEMANTICS) == 0u);
    const bool ds_boot = g_dir_snap_boot_phase.load(std::memory_order_relaxed) &&
                         g_dir_snap_active.load(std::memory_order_relaxed);
    if (ds_boot && (GetHourlyTickCount() >= 1u || (!IsTelemetryHourlyHooked() && IsInMainMenu()))) [[unlikely]] {
        NotifyDirSnapshotSimStarted();
    }
    if (is_write_or_mutate) {
        if (lpFileName) {
            if (g_dir_snap_boot_phase.load(std::memory_order_relaxed) &&
                g_dir_snap_active.load(std::memory_order_relaxed)) g_dir_snap.OnPathMutated(lpFileName);
            if (g_w32_neg_active.load(std::memory_order_relaxed)) g_w32_neg_cache.InvalidateAll();
        }
        return g_orig_w32_cfw(lpFileName, dwDesiredAccess, dwShareMode, lpSA,
                              dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    }
    if (!allow_dir_snap) {
        return g_orig_w32_cfw(lpFileName, dwDesiredAccess, dwShareMode, lpSA,
                              dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    }
    if (g_dir_snap_boot_phase.load(std::memory_order_relaxed) &&
        g_dir_snap_active.load(std::memory_order_relaxed) && lpFileName) {
        const auto verdict = g_dir_snap.Query(lpFileName);
        if (verdict == DirSnapVerdict::MissingWithParent || verdict == DirSnapVerdict::MissingNoParent) {
            if (g_dir_snap.NeedsCanaryCheck()) {
                HANDLE h = g_orig_w32_cfw(lpFileName, dwDesiredAccess, dwShareMode, lpSA,
                                          dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
                if (h != INVALID_HANDLE_VALUE) {
                    g_dir_snap.TripCanary();
                    log::Warn("[SAVE_VFS] DirectorySnapshot CFW canary mismatch -> fail-closed bypass");
                    return h;
                }
                const DWORD err = GetLastError();
                g_dir_snap.RecordCanaryPass();
                g_dir_snap.RecordCfwBlocked();
                SetLastError(err);
                return INVALID_HANDLE_VALUE;
            }
            g_dir_snap.RecordCfwBlocked();
            SetLastError(verdict == DirSnapVerdict::MissingWithParent ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
        g_dir_snap.RecordPassthrough();
        if (xray::IsBootTrackingActive()) xray::NoteDirSnapPassthrough(lpFileName);
    }
    if (g_w32_neg_active.load(std::memory_order_relaxed) && lpFileName) {
        uint32_t cached_err = 0;
        if (g_w32_neg_cache.IsKnownMissing(lpFileName, cached_err)) {
            SetLastError(cached_err);
            return INVALID_HANDLE_VALUE;
        }
        HANDLE h = g_orig_w32_cfw(lpFileName, dwDesiredAccess, dwShareMode, lpSA,
                                  dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
        if (h == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            g_w32_neg_cache.RememberMissing(lpFileName, err);
            SetLastError(err);
        }
        return h;
    }
    return g_orig_w32_cfw(lpFileName, dwDesiredAccess, dwShareMode, lpSA,
                          dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
}

BOOL WINAPI DetourW32GetFileAttributesExW(LPCWSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId,
                                          LPVOID lpFileInformation) {
    if (g_dir_snap_boot_phase.load(std::memory_order_relaxed) &&
        g_dir_snap_active.load(std::memory_order_relaxed) &&
        fInfoLevelId == GetFileExInfoStandard && lpFileName) {
        if (GetHourlyTickCount() >= 1u || (!IsTelemetryHourlyHooked() && IsInMainMenu())) [[unlikely]] {
            NotifyDirSnapshotSimStarted();
        } else {
            DirSnapFileMeta meta{};
            const auto verdict = g_dir_snap.QueryWithMeta(lpFileName, meta);
            if (verdict == DirSnapVerdict::MissingWithParent || verdict == DirSnapVerdict::MissingNoParent) {
                if (g_dir_snap.NeedsCanaryCheck()) {
                    const BOOL ok = g_orig_w32_gfaew(lpFileName, fInfoLevelId, lpFileInformation);
                    if (ok) {
                        g_dir_snap.TripCanary();
                        log::Warn("[SAVE_VFS] DirectorySnapshot GFAE canary mismatch -> fail-closed bypass");
                        return ok;
                    }
                    const DWORD err = GetLastError();
                    g_dir_snap.RecordCanaryPass();
                    g_dir_snap.RecordGfaeBlocked();
                    SetLastError(err);
                    return FALSE;
                }
                g_dir_snap.RecordGfaeBlocked();
                SetLastError(verdict == DirSnapVerdict::MissingWithParent ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND);
                return FALSE;
            }
            if (verdict == DirSnapVerdict::Found && meta.valid && lpFileInformation &&
                (meta.attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0u &&
                !g_dir_snap.IsPosCanaryTripped()) {
                WIN32_FILE_ATTRIBUTE_DATA fad{};
                fad.dwFileAttributes = meta.attrs;
                fad.nFileSizeHigh    = meta.size_hi;
                fad.nFileSizeLow     = meta.size_lo;
                fad.ftCreationTime.dwLowDateTime    = static_cast<DWORD>(meta.ft_create & 0xFFFFFFFFu);
                fad.ftCreationTime.dwHighDateTime   = static_cast<DWORD>(meta.ft_create >> 32u);
                fad.ftLastAccessTime.dwLowDateTime  = static_cast<DWORD>(meta.ft_access & 0xFFFFFFFFu);
                fad.ftLastAccessTime.dwHighDateTime = static_cast<DWORD>(meta.ft_access >> 32u);
                fad.ftLastWriteTime.dwLowDateTime   = static_cast<DWORD>(meta.ft_write & 0xFFFFFFFFu);
                fad.ftLastWriteTime.dwHighDateTime  = static_cast<DWORD>(meta.ft_write >> 32u);
                if (g_dir_snap.NeedsPosCanaryCheck()) {
                    const BOOL ok = g_orig_w32_gfaew(lpFileName, fInfoLevelId, lpFileInformation);
                    if (!ok) {
                        g_dir_snap.TripPosCanary();
                        log::Warn("[SAVE_VFS] DirectorySnapshot GFAE positive-meta canary mismatch (missing) -> fail-closed");
                        return ok;
                    }
                    const auto* real = static_cast<const WIN32_FILE_ATTRIBUTE_DATA*>(lpFileInformation);
                    uint32_t diff_mask = 0u;
                    if (real->dwFileAttributes != fad.dwFileAttributes) diff_mask |= 0x01u;
                    if (real->nFileSizeHigh    != fad.nFileSizeHigh)    diff_mask |= 0x02u;
                    if (real->nFileSizeLow     != fad.nFileSizeLow)     diff_mask |= 0x04u;
                    if (real->ftCreationTime.dwLowDateTime  != fad.ftCreationTime.dwLowDateTime ||
                        real->ftCreationTime.dwHighDateTime != fad.ftCreationTime.dwHighDateTime) diff_mask |= 0x08u;
                    if (real->ftLastWriteTime.dwLowDateTime  != fad.ftLastWriteTime.dwLowDateTime ||
                        real->ftLastWriteTime.dwHighDateTime != fad.ftLastWriteTime.dwHighDateTime) diff_mask |= 0x10u;
                    if (diff_mask != 0u) {
                        g_dir_snap.TripPosCanary();
                        char wbuf[224]{};
                        std::snprintf(wbuf, sizeof(wbuf),
                                      "[SAVE_VFS] DirectorySnapshot GFAE positive-meta canary mismatch diff_mask=0x%02X attr=(0x%lX,0x%lX) sz=(%lu:%lu,%lu:%lu) -> fail-closed",
                                      diff_mask,
                                      static_cast<unsigned long>(fad.dwFileAttributes),
                                      static_cast<unsigned long>(real->dwFileAttributes),
                                      static_cast<unsigned long>(fad.nFileSizeHigh),
                                      static_cast<unsigned long>(fad.nFileSizeLow),
                                      static_cast<unsigned long>(real->nFileSizeHigh),
                                      static_cast<unsigned long>(real->nFileSizeLow));
                        log::Warn(wbuf);
                        return ok;
                    }
                    g_dir_snap.RecordPosCanaryPass();
                    g_dir_snap.RecordGfaePosHit();
                    return ok;
                }
                std::memcpy(lpFileInformation, &fad, sizeof(fad));
                g_dir_snap.RecordGfaePosHit();
                return TRUE;
            }
            g_dir_snap.RecordPassthrough();
            if (xray::IsBootTrackingActive()) xray::NoteDirSnapPassthrough(lpFileName);
        }
    }
    if (g_w32_neg_active.load(std::memory_order_relaxed) &&
        fInfoLevelId == GetFileExInfoStandard && lpFileName) {
        uint32_t cached_err = 0;
        if (g_w32_neg_cache.IsKnownMissing(lpFileName, cached_err)) {
            SetLastError(cached_err);
            return FALSE;
        }
        const BOOL ok = g_orig_w32_gfaew(lpFileName, fInfoLevelId, lpFileInformation);
        if (!ok) {
            const DWORD err = GetLastError();
            g_w32_neg_cache.RememberMissing(lpFileName, err);
            SetLastError(err);
        }
        return ok;
    }
    return g_orig_w32_gfaew(lpFileName, fInfoLevelId, lpFileInformation);
}

BOOL WINAPI DetourW32MoveFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, DWORD dwFlags) {
    if (g_async_writer.HasInFlight()) g_async_writer.FlushAllPending();
    if (g_dir_snap_boot_phase.load(std::memory_order_relaxed) &&
        g_dir_snap_active.load(std::memory_order_relaxed)) {
        g_dir_snap.OnPathMutated(lpExistingFileName);
        g_dir_snap.OnPathMutated(lpNewFileName);
    }
    if (g_w32_neg_active.load(std::memory_order_relaxed)) g_w32_neg_cache.InvalidateAll();
    return g_orig_w32_mfxw(lpExistingFileName, lpNewFileName, dwFlags);
}

BOOL WINAPI DetourW32DeleteFileW(LPCWSTR lpFileName) {
    if (g_async_writer.HasInFlight()) g_async_writer.FlushAllPending();
    if (g_dir_snap_boot_phase.load(std::memory_order_relaxed) &&
        g_dir_snap_active.load(std::memory_order_relaxed)) {
        g_dir_snap.OnPathMutated(lpFileName);
    }
    if (g_w32_neg_active.load(std::memory_order_relaxed)) g_w32_neg_cache.InvalidateAll();
    return g_orig_w32_dfw(lpFileName);
}

static bool PatchIatSlot(void** slot, void* detour, void** out_orig) noexcept {
    if (!slot || !detour || !out_orig) return false;
    void* current = *slot;
    if (!current) return false;
    // Publish original pointer BEFORE exchanging IAT slot so concurrent callers never observe null!
    *out_orig = current;
    MemoryBarrier();
    DWORD old_prot = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) return false;
    InterlockedExchangePointer(slot, detour);
    DWORD dummy = 0;
    VirtualProtect(slot, sizeof(void*), old_prot, &dummy);
    return true;
}

static void RestoreIatSlot(void** slot, void* orig) noexcept {
    if (!slot || !orig) return;
    DWORD old_prot = 0;
    if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
        InterlockedExchangePointer(slot, orig);
        DWORD dummy = 0;
        VirtualProtect(slot, sizeof(void*), old_prot, &dummy);
    }
}

int64_t PhysfsBgWriteCb(void* handle, const uint8_t* data, size_t len, void*) {
    if (!g_orig_write_bytes) return -1;
    return g_orig_write_bytes(handle, data, static_cast<uint64_t>(len));
}
int PhysfsBgCloseCb(void* handle, void*) {
    if (!g_orig_physfs_close) return 0;
    return g_orig_physfs_close(handle);
}

// Lifetime-safe sharded zlib-ng stream bridge (64 striped buckets + shared_ptr + per-entry mutex).
// Fixes AUDIT.md 2.3 UAF: the shared_ptr holds the entry alive across the entire codec call,
// and custom zalloc/zfree streams bypass straight to original host zlib cleanly!
struct BridgedZngEntry {
    std::mutex call_mu;
    zng_stream zs{};
    bool is_deflate{false};
    bool open{false};
};
struct ShardedZngBridge {
    static constexpr size_t kShards = 64;
    struct alignas(64) Shard {
        std::mutex mu;
        std::unordered_map<const Hoi4ZStream*, std::shared_ptr<BridgedZngEntry>> map;
    };
    std::array<Shard, kShards> shards{};

    static size_t ShardIdx(const Hoi4ZStream* s) noexcept {
        const auto k = reinterpret_cast<uintptr_t>(s) >> 4;
        return static_cast<size_t>((k ^ (k >> 7) ^ (k >> 13)) & (kShards - 1u));
    }
    std::shared_ptr<BridgedZngEntry> Find(const Hoi4ZStream* s) {
        if (!s) return nullptr;
        auto& sh = shards[ShardIdx(s)];
        std::lock_guard<std::mutex> lk(sh.mu);
        const auto it = sh.map.find(s);
        return it != sh.map.end() ? it->second : nullptr;
    }
    void Insert(const Hoi4ZStream* s, std::shared_ptr<BridgedZngEntry> e) {
        auto& sh = shards[ShardIdx(s)];
        std::lock_guard<std::mutex> lk(sh.mu);
        sh.map[s] = std::move(e);
    }
    std::shared_ptr<BridgedZngEntry> Erase(const Hoi4ZStream* s) {
        if (!s) return nullptr;
        auto& sh = shards[ShardIdx(s)];
        std::lock_guard<std::mutex> lk(sh.mu);
        const auto it = sh.map.find(s);
        if (it == sh.map.end()) return nullptr;
        auto out = std::move(it->second);
        sh.map.erase(it);
        return out;
    }
};
ShardedZngBridge g_zng_bridge{};

inline void SyncIn(Hoi4ZStream* h, zng_stream& z) noexcept {
    z.next_in = h->next_in;
    z.avail_in = h->avail_in;
    z.next_out = h->next_out;
    z.avail_out = h->avail_out;
}
inline void SyncOut(Hoi4ZStream* h, const zng_stream& z) noexcept {
    h->next_in = z.next_in;
    h->avail_in = z.avail_in;
    h->total_in = static_cast<uint32_t>(z.total_in);
    h->next_out = z.next_out;
    h->avail_out = z.avail_out;
    h->total_out = static_cast<uint32_t>(z.total_out);
    h->msg = z.msg;
    h->data_type = z.data_type;
    h->adler = static_cast<uint32_t>(z.adler);
}

uint32_t __fastcall DetourAdler32(uint32_t adler, const uint8_t* buf, uint32_t len) {
    g_host_save.add(SaveEvent::Adler32);
    if (g_save_active.load(std::memory_order_relaxed)) {
        if (!buf) return 1u;
        return zng_adler32(adler, buf, static_cast<size_t>(len));
    }
    return g_orig_adler32(adler, buf, len);
}

uint32_t __fastcall DetourCrc32(uint32_t crc, const uint8_t* buf, uint32_t len) {
    g_host_save.add(SaveEvent::Crc32);
    if (g_save_active.load(std::memory_order_relaxed)) {
        if (!buf) return 0u;
        return zng_crc32(crc, buf, static_cast<size_t>(len));
    }
    return g_orig_crc32(crc, buf, len);
}

int __fastcall DetourDeflateInit2(Hoi4ZStream* strm, int level, int method, int windowBits,
                                  int memLevel, int strategy, const char* version, int stream_size) {
    g_host_save.add(SaveEvent::DeflateInit);
    // Reject custom allocators or wrong struct size: delegate cleanly to original host zlib!
    if (!g_stream_bridge_active.load(std::memory_order_relaxed) || !strm ||
        stream_size != static_cast<int>(sizeof(Hoi4ZStream)) ||
        strm->zalloc != nullptr || strm->zfree != nullptr) {
        return g_orig_deflate_init2(strm, level, method, windowBits, memLevel, strategy, version, stream_size);
    }
    const int eff_level = (g_fast_level_opt.load(std::memory_order_relaxed) && level > 1) ? 1 : level;
    auto entry = std::make_shared<BridgedZngEntry>();
    entry->is_deflate = true;
    const int rc = zng_deflateInit2(&entry->zs, eff_level, method, windowBits, memLevel, strategy);
    if (rc != Z_OK) {
        return g_orig_deflate_init2(strm, level, method, windowBits, memLevel, strategy, version, stream_size);
    }
    entry->open = true;
    SyncOut(strm, entry->zs);
    strm->state = entry.get();
    g_zng_bridge.Insert(strm, std::move(entry));
    return Z_OK;
}

int __fastcall DetourDeflate(Hoi4ZStream* strm, int flush) {
    g_host_save.add(SaveEvent::Deflate);
    if (auto entry = g_zng_bridge.Find(strm)) {
        std::lock_guard<std::mutex> lk(entry->call_mu);
        if (entry->open && entry->is_deflate) {
            SyncIn(strm, entry->zs);
            const int rc = zng_deflate(&entry->zs, flush);
            SyncOut(strm, entry->zs);
            return rc;
        }
    }
    return g_orig_deflate(strm, flush);
}

int __fastcall DetourDeflateReset(Hoi4ZStream* strm) {
    g_host_save.add(SaveEvent::DeflateReset);
    if (auto entry = g_zng_bridge.Find(strm)) {
        std::lock_guard<std::mutex> lk(entry->call_mu);
        if (entry->open && entry->is_deflate) {
            const int rc = zng_deflateReset(&entry->zs);
            SyncOut(strm, entry->zs);
            return rc;
        }
    }
    return g_orig_deflate_reset(strm);
}

int __fastcall DetourDeflateEnd(Hoi4ZStream* strm) {
    g_host_save.add(SaveEvent::DeflateEnd);
    if (auto entry = g_zng_bridge.Erase(strm)) {
        std::lock_guard<std::mutex> lk(entry->call_mu);
        int rc = Z_OK;
        if (entry->open && entry->is_deflate) {
            rc = zng_deflateEnd(&entry->zs);
            entry->open = false;
        }
        strm->state = nullptr;
        return rc;
    }
    return g_orig_deflate_end(strm);
}

int __fastcall DetourInflateInit2(Hoi4ZStream* strm, int windowBits, const char* version, int stream_size) {
    g_host_save.add(SaveEvent::InflateInit);
    if (!g_stream_bridge_active.load(std::memory_order_relaxed) || !strm ||
        stream_size != static_cast<int>(sizeof(Hoi4ZStream)) ||
        strm->zalloc != nullptr || strm->zfree != nullptr) {
        return g_orig_inflate_init2(strm, windowBits, version, stream_size);
    }
    auto entry = std::make_shared<BridgedZngEntry>();
    entry->is_deflate = false;
    const int rc = zng_inflateInit2(&entry->zs, windowBits);
    if (rc != Z_OK) {
        return g_orig_inflate_init2(strm, windowBits, version, stream_size);
    }
    entry->open = true;
    SyncOut(strm, entry->zs);
    strm->state = entry.get();
    g_zng_bridge.Insert(strm, std::move(entry));
    return Z_OK;
}

int __fastcall DetourInflate(Hoi4ZStream* strm, int flush) {
    g_host_save.add(SaveEvent::Inflate);
    if (auto entry = g_zng_bridge.Find(strm)) {
        std::lock_guard<std::mutex> lk(entry->call_mu);
        if (entry->open && !entry->is_deflate) {
            SyncIn(strm, entry->zs);
            const int rc = zng_inflate(&entry->zs, flush);
            SyncOut(strm, entry->zs);
            return rc;
        }
    }
    return g_orig_inflate(strm, flush);
}

int __fastcall DetourInflateReset(Hoi4ZStream* strm) {
    g_host_save.add(SaveEvent::InflateReset);
    if (auto entry = g_zng_bridge.Find(strm)) {
        std::lock_guard<std::mutex> lk(entry->call_mu);
        if (entry->open && !entry->is_deflate) {
            const int rc = zng_inflateReset(&entry->zs);
            SyncOut(strm, entry->zs);
            return rc;
        }
    }
    return g_orig_inflate_reset(strm);
}

int __fastcall DetourInflateEnd(Hoi4ZStream* strm) {
    g_host_save.add(SaveEvent::InflateEnd);
    if (auto entry = g_zng_bridge.Erase(strm)) {
        std::lock_guard<std::mutex> lk(entry->call_mu);
        int rc = Z_OK;
        if (entry->open && !entry->is_deflate) {
            rc = zng_inflateEnd(&entry->zs);
            entry->open = false;
        }
        strm->state = nullptr;
        return rc;
    }
    return g_orig_inflate_end(strm);
}

int __fastcall DetourPhysfsSetBuffer(void* handle, uint64_t bufsize) {
    g_host_save.add(SaveEvent::SetBuffer);
    if (g_async_writer.IsTracked(handle)) {
        return 1; // Async 256 KiB pipeline owns buffering and serializes real handle access!
    }
    if (!handle || bufsize == 0u) {
        return g_orig_set_buffer(handle, bufsize); // preserves ClampSaveBuffer(0) == 0!
    }
    if (g_boot_read_buf_active.load(std::memory_order_relaxed) && GetHourlyTickCount() == 0u) {
        const int64_t flen = g_fn_file_length ? g_fn_file_length(handle) : -1;
        const uint64_t boot_sz = ComputeBootSetBufferSize(bufsize, flen);
        if (boot_sz > bufsize) {
            g_boot_buf_boosted.add(1u);
            g_boot_buf_bytes.add(boot_sz);
        } else if (boot_sz < bufsize) {
            g_boot_buf_clamped.add(1u);
            g_boot_buf_saved_bytes.add(bufsize - boot_sz);
        }
        return g_orig_set_buffer(handle, boot_sz);
    }
    if (!g_vfs_buf_active.load(std::memory_order_relaxed)) {
        if (g_boot_setbuf_clamp_active.load(std::memory_order_relaxed) && bufsize > 4096u) {
            const int64_t flen = g_fn_file_length ? g_fn_file_length(handle) : -1;
            const uint64_t clamped_sz = AdaptiveVfsReadBuffer(bufsize, flen);
            if (clamped_sz < bufsize) {
                g_boot_buf_clamped.add(1u);
                g_boot_buf_saved_bytes.add(bufsize - clamped_sz);
                return g_orig_set_buffer(handle, clamped_sz);
            }
        }
        return g_orig_set_buffer(handle, bufsize);
    }
    const int64_t flen = g_fn_file_length ? g_fn_file_length(handle) : -1;
    const uint64_t adapted = AdaptiveVfsReadBuffer(bufsize, flen);
    if (adapted < bufsize) {
        g_boot_buf_clamped.add(1u);
        g_boot_buf_saved_bytes.add(bufsize - adapted);
    } else if (adapted != bufsize) {
        g_vfs_boosted.add(1u);
    }
    return g_orig_set_buffer(handle, adapted);
}

void* __fastcall DetourPhysfsOpenRead(const char* filename) {
    if (g_async_writer.HasInFlight()) {
        g_async_writer.FlushAllPending();
    }
    const bool neg_on = g_vfs_neg_active.load(std::memory_order_relaxed);
    if (neg_on && filename && g_vfs_neg_cache.IsKnownMissing(filename)) {
        return nullptr;
    }
    void* handle = g_orig_open_read(filename);
    if (!handle) {
        if (neg_on && filename) g_vfs_neg_cache.RememberMissing(filename);
        return nullptr;
    }
    if (g_boot_read_buf_active.load(std::memory_order_relaxed) &&
        GetHourlyTickCount() == 0u && g_orig_set_buffer && g_fn_file_length) {
        const int64_t flen = g_fn_file_length(handle);
        const uint64_t boot_sz = ComputeBootPhysfsBuffer(flen);
        if (boot_sz > 0u && g_orig_set_buffer(handle, boot_sz) != 0) {
            g_boot_buf_boosted.add(1u);
            g_boot_buf_bytes.add(boot_sz);
        }
        return handle;
    }
    if (g_vfs_buf_active.load(std::memory_order_relaxed) &&
        g_orig_set_buffer && g_fn_file_length) {
        const int64_t flen = g_fn_file_length(handle);
        if (flen >= 32LL * 1024) {
            const uint64_t adapted = AdaptiveVfsReadBuffer(4096u, flen);
            if (adapted > 0 && g_orig_set_buffer(handle, adapted) != 0) {
                g_vfs_open_boosted.add(1u);
            }
        }
    }
    return handle;
}

void* __fastcall DetourPhysfsOpenWrite(const char* filename) {
    if (g_async_writer.HasInFlight()) g_async_writer.FlushAllPending();
    g_vfs_neg_cache.InvalidateAll();
    void* h = g_orig_open_write(filename);
    if (h && g_async_write_active.load(std::memory_order_relaxed) && IsSaveFilePath(filename)) {
        const bool sync_close = IsTempSavePath(filename);
        (void)g_async_writer.TrackHandle(h, sync_close);
    } else if (h && g_debloat_active.load(std::memory_order_relaxed) && IsDiagnosticLogPath(filename)) {
        if (g_orig_set_buffer) (void)g_orig_set_buffer(h, 65536u);
        g_log_coalescer.Track(h, static_cast<uint64_t>(GetTickCount64()));
        g_debloat_log_buffered.fetch_add(1u, std::memory_order_relaxed);
    }
    return h;
}

void* __fastcall DetourPhysfsOpenAppend(const char* filename) {
    if (g_async_writer.HasInFlight()) g_async_writer.FlushAllPending();
    g_vfs_neg_cache.InvalidateAll();
    void* h = g_orig_open_append(filename);
    if (h && g_debloat_active.load(std::memory_order_relaxed) && IsDiagnosticLogPath(filename)) {
        if (g_orig_set_buffer) (void)g_orig_set_buffer(h, 65536u);
        g_log_coalescer.Track(h, static_cast<uint64_t>(GetTickCount64()));
        g_debloat_log_buffered.fetch_add(1u, std::memory_order_relaxed);
    }
    return h;
}

int64_t __fastcall DetourPhysfsWriteBytes(void* handle, const void* buffer, uint64_t len) {
    int64_t out_ret = 0;
    if (g_async_writer.Write(handle, buffer, static_cast<size_t>(len), out_ret)) {
        return out_ret;
    }
    return g_orig_write_bytes(handle, buffer, len);
}

int __fastcall DetourPhysfsFlush(void* handle) {
    int out_ret = 0;
    if (g_async_writer.Flush(handle, out_ret)) {
        return out_ret;
    }
    if (g_debloat_active.load(std::memory_order_relaxed) &&
        g_log_coalescer.ShouldCoalesceFlush(handle, static_cast<uint64_t>(GetTickCount64()), 300u)) {
        g_debloat_log_flushes_coalesced.fetch_add(1u, std::memory_order_relaxed);
        return 1;
    }
    return g_orig_physfs_flush(handle);
}

int __fastcall DetourPhysfsClose(void* handle) {
    g_log_coalescer.Untrack(handle);
    int out_ret = 0;
    if (g_async_writer.Close(handle, out_ret)) {
        return out_ret;
    }
    return g_orig_physfs_close(handle);
}

int __fastcall DetourPhysfsDelete(const char* filename) {
    if (g_async_writer.HasInFlight()) g_async_writer.FlushAllPending();
    g_vfs_neg_cache.InvalidateAll();
    return g_orig_physfs_delete(filename);
}

int __fastcall DetourPhysfsExists(const char* filename) {
    if (g_async_writer.HasInFlight()) g_async_writer.FlushAllPending();
    return g_orig_physfs_exists(filename);
}

int __fastcall DetourPhysfsStat(const char* filename, void* stat_buf) {
    if (g_async_writer.HasInFlight()) g_async_writer.FlushAllPending();
    return g_orig_physfs_stat(filename, stat_buf);
}

int __fastcall DetourPhysfsMount(const char* newDir, const char* mountPoint, int appendToPath) {
    g_vfs_neg_cache.InvalidateAll();
    const int rc = g_orig_physfs_mount(newDir, mountPoint, appendToPath);
    g_vfs_neg_cache.InvalidateAll();
    return rc;
}

int __fastcall DetourPhysfsUnmount(const char* oldDir) {
    g_vfs_neg_cache.InvalidateAll();
    const int rc = g_orig_physfs_unmount(oldDir);
    g_vfs_neg_cache.InvalidateAll();
    return rc;
}

int __fastcall DetourPhysfsSetWriteDir(const char* newDir) {
    if (g_async_writer.HasInFlight()) g_async_writer.FlushAllPending();
    g_vfs_neg_cache.InvalidateAll();
    return g_orig_physfs_setwdir(newDir);
}

class SaveZlibModule final : public ModuleBase {
public:
    SaveZlibModule() : ModuleBase({
        "safe_save_compression_vfs",
        ModuleCategory::Simulation,
        PresetMask::All, // Proven winners: zlib-ng checksums + DirectorySnapshot 2.0
        true,
        true,
        false,
        i18n::TextKey::ModSaveZlibName,
        i18n::TextKey::ModSaveZlibDesc,
        i18n::TextKey::ModSaveZlibGain,
        i18n::TextKey::ModSaveZlibTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.HasSaveZlibSigs();
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.sigs || !probe_signatures(*ctx.sigs) || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch, "Save/zlib/VFS signatures missing");
            return false;
        }
        bool any = false;
        unsigned eligible = 0;
        auto qhook = [&](uint32_t rva, void* detour, void** orig, SaveEvent ev) -> bool {
            if (!rva) return false;
            if (hooks::CreateAndQueueHook(reinterpret_cast<void*>(ctx.hoi4_base + rva), detour, orig)) {
                eligible |= (1u << EventId(ev));
                any = true;
                return true;
            }
            return false;
        };

        // 1. Always-safe checksum hooks (Safe/Balanced/Turbo/Custom)
        qhook(ctx.sigs->rva_zlib_adler32, reinterpret_cast<void*>(&DetourAdler32), reinterpret_cast<void**>(&g_orig_adler32), SaveEvent::Adler32);
        qhook(ctx.sigs->rva_zlib_crc32,   reinterpret_cast<void*>(&DetourCrc32),   reinterpret_cast<void**>(&g_orig_crc32),   SaveEvent::Crc32);

        // 2. Proven DirectorySnapshot 2.0 (VirtualAlloc, auto-release on tick 1) is ON
        // in Safe/Balanced/Turbo. Unproven/experimental VFS & async-write hooks stay
        // locked strictly behind custom + allow_experimental.
        const bool want_vfs       = ctx.cfg && ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_save_vfs_buffer", false);
        const bool want_neg_cache = ctx.cfg && ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_save_vfs_neg_cache", false);
        const bool want_dir_snap  = ctx.cfg && ctx.cfg->SubhookEnabled(desc_, "sub_save_dir_snapshot", true);
        const bool want_boot_buf  = ctx.cfg && ctx.cfg->SubhookEnabled(desc_, "sub_save_boot_read_buf", true);
        const bool want_csum_cache  = ctx.cfg && ctx.cfg->SubhookEnabled(desc_, "sub_boot_checksum_cache", true);
        const bool want_naval_cache = ctx.cfg && ctx.cfg->SubhookEnabled(desc_, "sub_boot_naval_cache", true);
        const bool want_async_wr  = ctx.cfg && ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_save_async_write", false);
        const bool want_zng       = ctx.cfg && ctx.cfg->ExperimentalSubhookEnabled(desc_, "sub_save_async_zlib", false);
        const bool want_debloat   = ctx.cfg && ctx.cfg->SubhookEnabled(desc_, "sub_safe_engine_debloat", true);

        if (want_dir_snap) {
            const bool ds_ok = g_dir_snap.BuildDefaultHoi4Roots();
            xray::MarkDirSnapDone(g_dir_snap.IndexedEntries(), g_dir_snap.BuildMs());
            char msg[192]{};
            std::snprintf(msg, sizeof(msg),
                          "[SAVE_VFS] DirectorySnapshot built=%u entries=%llu build_ms=%.2f",
                          ds_ok ? 1u : 0u,
                          static_cast<unsigned long long>(g_dir_snap.IndexedEntries()),
                          g_dir_snap.BuildMs());
            log::Info(msg);
        }
        if ((want_csum_cache || want_naval_cache) && g_dir_snap.DigestsReady()) {
            sig::PeView bc_pe{};
            if (bc_pe.InitFromModule(ctx.hoi4_base)) {
                if (InitBootCacheHooks(ctx.hoi4_base, bc_pe, want_csum_cache, want_naval_cache)) {
                    any = true;
                }
            }
        }

        bool set_buf_queued = false;
        if ((want_vfs || want_neg_cache || want_async_wr || want_boot_buf) && ctx.sigs->exp_physfs_set_buffer) {
            if (ctx.sigs->exp_physfs_file_length) {
                g_fn_file_length = reinterpret_cast<FnPhysfsFileLen>(ctx.hoi4_base + ctx.sigs->exp_physfs_file_length);
            }
            set_buf_queued = qhook(ctx.sigs->exp_physfs_set_buffer, reinterpret_cast<void*>(&DetourPhysfsSetBuffer),
                                   reinterpret_cast<void**>(&g_orig_set_buffer), SaveEvent::SetBuffer);
        }
        bool open_read_queued = false;
        if ((want_vfs || want_neg_cache || want_boot_buf) && ctx.sigs->exp_physfs_open_read) {
            open_read_queued = hooks::CreateAndQueueHook(
                reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->exp_physfs_open_read),
                reinterpret_cast<void*>(&DetourPhysfsOpenRead),
                reinterpret_cast<void**>(&g_orig_open_read));
            if (open_read_queued) any = true;
        }
        if (want_boot_buf && set_buf_queued && open_read_queued && g_fn_file_length) {
            g_boot_read_buf_hooked.store(true, std::memory_order_release);
        }

        HMODULE hExe = GetModuleHandleW(nullptr);
        auto hook_exp = [&](const char* mangled, void* detour, void** orig) -> bool {
            void* fn = reinterpret_cast<void*>(GetProcAddress(hExe, mangled));
            return fn && hooks::CreateAndQueueHook(fn, detour, orig);
        };

        bool open_write_queued = false;
        bool open_append_queued = false;
        bool flush_queued = false;
        bool close_queued = false;
        if (want_neg_cache || want_async_wr || want_debloat) {
            if (ctx.sigs->exp_physfs_open_write) {
                open_write_queued = hooks::CreateAndQueueHook(
                    reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->exp_physfs_open_write),
                    reinterpret_cast<void*>(&DetourPhysfsOpenWrite),
                    reinterpret_cast<void**>(&g_orig_open_write));
            }
            open_append_queued = hook_exp("?PHYSFS_openAppend@@YAPEAUPHYSFS_File@@PEBD@Z", reinterpret_cast<void*>(&DetourPhysfsOpenAppend), reinterpret_cast<void**>(&g_orig_open_append));
            if (want_neg_cache || want_async_wr) {
                const bool ok_del = hook_exp("?PHYSFS_delete@@YAHPEBD@Z",      reinterpret_cast<void*>(&DetourPhysfsDelete),     reinterpret_cast<void**>(&g_orig_physfs_delete));
                const bool ok_mnt = hook_exp("?PHYSFS_mount@@YAHPEBD0H@Z",     reinterpret_cast<void*>(&DetourPhysfsMount),      reinterpret_cast<void**>(&g_orig_physfs_mount));
                const bool ok_unm = hook_exp("?PHYSFS_unmount@@YAHPEBD@Z",     reinterpret_cast<void*>(&DetourPhysfsUnmount),    reinterpret_cast<void**>(&g_orig_physfs_unmount));
                const bool ok_swd = hook_exp("?PHYSFS_setWriteDir@@YAHPEBD@Z", reinterpret_cast<void*>(&DetourPhysfsSetWriteDir),reinterpret_cast<void**>(&g_orig_physfs_setwdir));
                if (want_neg_cache && open_read_queued && open_write_queued && open_append_queued && ok_del && ok_mnt && ok_unm && ok_swd) {
                    g_vfs_neg_hooked.store(true, std::memory_order_release);
                }
            }
        }
        if (want_debloat) {
            sig::PeView dpe{};
            if (dpe.InitFromModule(ctx.hoi4_base)) {
                const uint32_t rva_pt = dpe.ResolveIatSlotRva(
                    "PDXSDK.dll",
                    "?GetTelemetryEnabled@CacheData@Model@SDK@PDX@@QEBA_NXZ");
                if (rva_pt) {
                    auto* s_pt = reinterpret_cast<void**>(ctx.hoi4_base + rva_pt);
                    if (PatchIatSlot(s_pt, reinterpret_cast<void*>(&DetourPdxGetTelemetryEnabled),
                                     reinterpret_cast<void**>(&g_orig_pdx_telem_enabled))) {
                        g_iat_pdx_telem_slot = s_pt;
                        g_debloat_telem_hooked.store(true, std::memory_order_release);
                        any = true;
                    }
                }
            }
            flush_queued = hook_exp("?PHYSFS_flush@@YAHPEAUPHYSFS_File@@@Z", reinterpret_cast<void*>(&DetourPhysfsFlush), reinterpret_cast<void**>(&g_orig_physfs_flush));
            close_queued = hook_exp("?PHYSFS_close@@YAHPEAUPHYSFS_File@@@Z", reinterpret_cast<void*>(&DetourPhysfsClose), reinterpret_cast<void**>(&g_orig_physfs_close));
            if (open_write_queued && open_append_queued && flush_queued && close_queued) {
                g_debloat_log_hooked.store(true, std::memory_order_release);
                any = true;
            }
        }
        if (want_neg_cache || (want_dir_snap && g_dir_snap.IsBuilt())) {
            sig::PeView pe{};
            if (pe.InitFromModule(ctx.hoi4_base)) {
                const uint32_t rva_cfw   = pe.ResolveIatSlotRva("kernel32.dll", "CreateFileW");
                const uint32_t rva_gfaew = pe.ResolveIatSlotRva("kernel32.dll", "GetFileAttributesExW");
                const uint32_t rva_mfxw  = pe.ResolveIatSlotRva("kernel32.dll", "MoveFileExW");
                const uint32_t rva_dfw   = pe.ResolveIatSlotRva("kernel32.dll", "DeleteFileW");
                if (rva_cfw && rva_gfaew && rva_mfxw && rva_dfw) {
                    auto* s_cfw   = reinterpret_cast<void**>(ctx.hoi4_base + rva_cfw);
                    auto* s_gfaew = reinterpret_cast<void**>(ctx.hoi4_base + rva_gfaew);
                    auto* s_mfxw  = reinterpret_cast<void**>(ctx.hoi4_base + rva_mfxw);
                    auto* s_dfw   = reinterpret_cast<void**>(ctx.hoi4_base + rva_dfw);
                    if (PatchIatSlot(s_mfxw, reinterpret_cast<void*>(&DetourW32MoveFileExW), reinterpret_cast<void**>(&g_orig_w32_mfxw)) &&
                        PatchIatSlot(s_dfw,  reinterpret_cast<void*>(&DetourW32DeleteFileW), reinterpret_cast<void**>(&g_orig_w32_dfw)) &&
                        PatchIatSlot(s_cfw,  reinterpret_cast<void*>(&DetourW32CreateFileW), reinterpret_cast<void**>(&g_orig_w32_cfw)) &&
                        PatchIatSlot(s_gfaew,reinterpret_cast<void*>(&DetourW32GetFileAttributesExW), reinterpret_cast<void**>(&g_orig_w32_gfaew))) {
                        g_iat_cfw_slot = s_cfw;
                        g_iat_gfaew_slot = s_gfaew;
                        g_iat_mfxw_slot = s_mfxw;
                        g_iat_dfw_slot = s_dfw;
                        if (want_neg_cache) g_w32_neg_hooked.store(true, std::memory_order_release);
                        if (want_dir_snap && g_dir_snap.IsBuilt()) g_dir_snap_hooked.store(true, std::memory_order_release);
                        any = true;
                    }
                }
            }
        }
        if (want_async_wr && open_write_queued && ctx.sigs->exp_physfs_write_bytes) {
            const bool ok_wb  = hooks::CreateAndQueueHook(
                reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->exp_physfs_write_bytes),
                reinterpret_cast<void*>(&DetourPhysfsWriteBytes),
                reinterpret_cast<void**>(&g_orig_write_bytes));
            const bool ok_fl  = flush_queued ? true : hook_exp("?PHYSFS_flush@@YAHPEAUPHYSFS_File@@@Z",  reinterpret_cast<void*>(&DetourPhysfsFlush),  reinterpret_cast<void**>(&g_orig_physfs_flush));
            const bool ok_cl  = close_queued ? true : hook_exp("?PHYSFS_close@@YAHPEAUPHYSFS_File@@@Z",  reinterpret_cast<void*>(&DetourPhysfsClose),  reinterpret_cast<void**>(&g_orig_physfs_close));
            (void)hook_exp("?PHYSFS_exists@@YAHPEBD@Z", reinterpret_cast<void*>(&DetourPhysfsExists), reinterpret_cast<void**>(&g_orig_physfs_exists));
            (void)hook_exp("?PHYSFS_stat@@YAHPEBDPEAUPHYSFS_Stat@@@Z", reinterpret_cast<void*>(&DetourPhysfsStat), reinterpret_cast<void**>(&g_orig_physfs_stat));
            if (ok_wb && ok_fl && ok_cl) {
                g_async_writer.BindCallbacks(&PhysfsBgWriteCb, &PhysfsBgCloseCb, nullptr);
                g_async_write_hooked.store(true, std::memory_order_release);
            }
        }
        if (want_zng && ctx.sigs->HasFullZlibSigs()) {
            const bool def_ok =
                qhook(ctx.sigs->rva_zlib_deflate_init2, reinterpret_cast<void*>(&DetourDeflateInit2), reinterpret_cast<void**>(&g_orig_deflate_init2), SaveEvent::DeflateInit) &&
                qhook(ctx.sigs->rva_zlib_deflate,       reinterpret_cast<void*>(&DetourDeflate),      reinterpret_cast<void**>(&g_orig_deflate),       SaveEvent::Deflate) &&
                qhook(ctx.sigs->rva_zlib_deflate_end,   reinterpret_cast<void*>(&DetourDeflateEnd),   reinterpret_cast<void**>(&g_orig_deflate_end),   SaveEvent::DeflateEnd);
            if (def_ok && ctx.sigs->rva_zlib_deflate_reset) {
                qhook(ctx.sigs->rva_zlib_deflate_reset, reinterpret_cast<void*>(&DetourDeflateReset), reinterpret_cast<void**>(&g_orig_deflate_reset), SaveEvent::DeflateReset);
            }
            const bool inf_ok =
                qhook(ctx.sigs->rva_zlib_inflate_init2, reinterpret_cast<void*>(&DetourInflateInit2), reinterpret_cast<void**>(&g_orig_inflate_init2), SaveEvent::InflateInit) &&
                qhook(ctx.sigs->rva_zlib_inflate,       reinterpret_cast<void*>(&DetourInflate),      reinterpret_cast<void**>(&g_orig_inflate),       SaveEvent::Inflate) &&
                qhook(ctx.sigs->rva_zlib_inflate_end,   reinterpret_cast<void*>(&DetourInflateEnd),   reinterpret_cast<void**>(&g_orig_inflate_end),   SaveEvent::InflateEnd);
            if (inf_ok && ctx.sigs->rva_zlib_inflate_reset) {
                qhook(ctx.sigs->rva_zlib_inflate_reset, reinterpret_cast<void*>(&DetourInflateReset), reinterpret_cast<void**>(&g_orig_inflate_reset), SaveEvent::InflateReset);
            }
        }

        if (!any || !hooks::ApplyQueuedHooks()) {
            set_status(ModuleStatus::InitFailed, "Save/zlib hook activation failed");
            return false;
        }
        g_live_save_mask.store(eligible, std::memory_order_release);
        if (ctx.cfg) apply_runtime_config(*ctx.cfg, ctx.hw);
        else g_save_active.store(true, std::memory_order_release);
        set_status(ModuleStatus::Active,
                   g_dir_snap_hooked.load(std::memory_order_relaxed)
                   ? "zlib-ng checksums + DirectorySnapshot 2.0 active"
                   : ((eligible > 3u)
                      ? "zlib-ng checksums + opt-in VFS adaptive buffer / sharded stream bridge active"
                      : "zlib-ng checksums active (VFS/stream bridge opt-in under custom+allow_experimental)"));
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        const unsigned mask = g_live_save_mask.load(std::memory_order_acquire);
        g_save_active.store(cfg.ShouldModuleBeEnabled(desc_), std::memory_order_relaxed);
        g_vfs_buf_active.store((mask & (1u << EventId(SaveEvent::SetBuffer))) != 0 &&
                               cfg.ExperimentalSubhookEnabled(desc_, "sub_save_vfs_buffer", false),
                               std::memory_order_release);
        g_vfs_neg_active.store(g_vfs_neg_hooked.load(std::memory_order_acquire) &&
                               cfg.ExperimentalSubhookEnabled(desc_, "sub_save_vfs_neg_cache", false),
                               std::memory_order_release);
        g_w32_neg_active.store(g_w32_neg_hooked.load(std::memory_order_acquire) &&
                               cfg.ExperimentalSubhookEnabled(desc_, "sub_save_vfs_neg_cache", false),
                               std::memory_order_release);
        g_dir_snap_active.store(g_dir_snap_hooked.load(std::memory_order_acquire) &&
                                cfg.SubhookEnabled(desc_, "sub_save_dir_snapshot", true),
                                std::memory_order_release);
        g_debloat_active.store((g_debloat_telem_hooked.load(std::memory_order_acquire) ||
                                g_debloat_log_hooked.load(std::memory_order_acquire)) &&
                               cfg.SubhookEnabled(desc_, "sub_safe_engine_debloat", true),
                               std::memory_order_release);
        SetBootCacheEnabled(cfg.SubhookEnabled(desc_, "sub_boot_checksum_cache", true),
                            cfg.SubhookEnabled(desc_, "sub_boot_naval_cache", true));
        g_boot_read_buf_active.store(g_boot_read_buf_hooked.load(std::memory_order_acquire) &&
                                     g_dir_snap_boot_phase.load(std::memory_order_relaxed) &&
                                     cfg.SubhookEnabled(desc_, "sub_save_boot_read_buf", true),
                                     std::memory_order_release);
        g_boot_setbuf_clamp_active.store(g_boot_read_buf_hooked.load(std::memory_order_acquire) &&
                                         cfg.SubhookEnabled(desc_, "sub_save_boot_read_buf", true),
                                         std::memory_order_release);
        const bool want_aw = g_async_write_hooked.load(std::memory_order_acquire) &&
                             cfg.ExperimentalSubhookEnabled(desc_, "sub_save_async_write", false);
        if (want_aw) (void)g_async_writer.Start();
        g_async_write_active.store(want_aw, std::memory_order_release);
        const bool zng_ready = (mask & (1u << EventId(SaveEvent::DeflateInit))) != 0 &&
                               (mask & (1u << EventId(SaveEvent::Deflate))) != 0 &&
                               (mask & (1u << EventId(SaveEvent::DeflateEnd))) != 0 &&
                               (mask & (1u << EventId(SaveEvent::InflateInit))) != 0 &&
                               (mask & (1u << EventId(SaveEvent::Inflate))) != 0 &&
                               (mask & (1u << EventId(SaveEvent::InflateEnd))) != 0;
        g_stream_bridge_active.store(zng_ready &&
                                     cfg.ExperimentalSubhookEnabled(desc_, "sub_save_async_zlib", false),
                                     std::memory_order_release);
        g_fast_level_opt.store(cfg.ExperimentalSubhookEnabled(desc_, "sub_save_fast_level", false),
                               std::memory_order_relaxed);
    }

    uint64_t get_hit_count() const noexcept override {
        uint64_t sum=0; for(const auto& event:g_host_save.count) sum+=event.load(); return sum;
    }

    std::vector<HookSample> get_hook_samples() const override {
        static constexpr const char* kNames[kSaveEventCount] = {
            "adler32","crc32","deflateInit2","deflate","deflateReset","deflateEnd",
            "inflateInit2","inflate","inflateReset","inflateEnd","set_buffer"
        };
        const auto mask = g_live_save_mask.load(std::memory_order_acquire);
        std::vector<HookSample> samples;
        samples.reserve(kSaveEventCount + 2);
        for (size_t i = 0; i < kSaveEventCount; ++i) {
            const bool obs = (mask & (1u << i)) != 0;
            samples.push_back({kNames[i], obs ? g_host_save.get(static_cast<SaveEvent>(i)) : 0, {}, obs});
        }
        samples.push_back({"vfs_buf_boosted", g_vfs_boosted.load(), {}, (mask & (1u << EventId(SaveEvent::SetBuffer))) != 0});
        samples.push_back({"vfs_open_boosted", g_vfs_open_boosted.load(), {}, g_orig_open_read != nullptr});
        return samples;
    }

    std::string get_hit_summary() const override {
        char buf[384]{};
        const auto mask = g_live_save_mask.load(std::memory_order_acquire);
        if (mask <= 3u && !g_vfs_neg_hooked.load(std::memory_order_relaxed) &&
            !g_async_write_hooked.load(std::memory_order_relaxed)) {
            char legacy[160]{};
            FormatSaveSummary(legacy, mask, g_host_save.get(SaveEvent::Crc32), g_host_save.get(SaveEvent::Adler32));
            return legacy;
        }
        std::snprintf(buf, sizeof(buf),
                      "crc32=%llu adler32=%llu def=%llu inf=%llu vfs_setbuf=%llu vfs_boost=%llu open_boost=%llu async_files=%llu async_mb=%.2f async_bar=%llu async_err=%llu neg_h=%llu neg_m=%llu neg_inv=%llu w32_neg_h=%llu w32_neg_m=%llu w32_neg_inv=%llu clamp_calls=%llu clamp_saved_mb=%.1f",
                      static_cast<unsigned long long>(g_host_save.get(SaveEvent::Crc32)),
                      static_cast<unsigned long long>(g_host_save.get(SaveEvent::Adler32)),
                      static_cast<unsigned long long>(g_host_save.get(SaveEvent::Deflate)),
                      static_cast<unsigned long long>(g_host_save.get(SaveEvent::Inflate)),
                      static_cast<unsigned long long>(g_host_save.get(SaveEvent::SetBuffer)),
                      static_cast<unsigned long long>(g_vfs_boosted.load()),
                      static_cast<unsigned long long>(g_vfs_open_boosted.load()),
                      static_cast<unsigned long long>(g_async_writer.Files()),
                      static_cast<double>(g_async_writer.Bytes()) / (1024.0 * 1024.0),
                      static_cast<unsigned long long>(g_async_writer.Barriers()),
                      static_cast<unsigned long long>(g_async_writer.Errors()),
                      static_cast<unsigned long long>(g_vfs_neg_cache.Hits()),
                      static_cast<unsigned long long>(g_vfs_neg_cache.Misses()),
                      static_cast<unsigned long long>(g_vfs_neg_cache.Invalidations()),
                      static_cast<unsigned long long>(g_w32_neg_cache.Hits()),
                      static_cast<unsigned long long>(g_w32_neg_cache.Misses()),
                      static_cast<unsigned long long>(g_w32_neg_cache.Invalidations()),
                      static_cast<unsigned long long>(g_boot_buf_clamped.load()),
                      static_cast<double>(g_boot_buf_saved_bytes.load()) / (1024.0 * 1024.0));
        return buf;
    }

    void shutdown() override {
        g_save_active.store(false, std::memory_order_release);
        g_vfs_buf_active.store(false, std::memory_order_release);
        g_vfs_neg_active.store(false, std::memory_order_release);
        g_w32_neg_active.store(false, std::memory_order_release);
        g_dir_snap_active.store(false, std::memory_order_release);
        g_debloat_active.store(false, std::memory_order_release);
        g_boot_setbuf_clamp_active.store(false, std::memory_order_release);
        NotifyDirSnapshotSimStarted();
        ShutdownBootCacheHooks();
        g_async_write_active.store(false, std::memory_order_release);
        g_stream_bridge_active.store(false, std::memory_order_release);
        g_async_writer.StopAndJoin();
        RestoreIatSlot(g_iat_pdx_telem_slot, reinterpret_cast<void*>(g_orig_pdx_telem_enabled));
        RestoreIatSlot(g_iat_cfw_slot, reinterpret_cast<void*>(g_orig_w32_cfw));
        RestoreIatSlot(g_iat_gfaew_slot, reinterpret_cast<void*>(g_orig_w32_gfaew));
        RestoreIatSlot(g_iat_mfxw_slot, reinterpret_cast<void*>(g_orig_w32_mfxw));
        RestoreIatSlot(g_iat_dfw_slot, reinterpret_cast<void*>(g_orig_w32_dfw));
    }
};

#endif // no host module in a pure test object
} // namespace

// Legacy offline-test entry-point name is retained for source compatibility.
// Never enter the retired host stream bridge from a self-test. This verifies
// only the linked zlib-ng codec, not the identity or behavior of any game code.
bool RunZStreamBridgeSelfTest() {
    // Binary data includes an initial/embedded NUL and non-ASCII bytes.
    static constexpr uint8_t input[] = {0, 0x12, 0xff, 0, 0x80, 0x7f, 0x0d, 0x0a, 0x42};
    // Produced independently with stock zlib 1.3.1, level 6 (RFC 1950).
    static constexpr uint8_t stock[] = {0x78,0x9c,0x63,0x10,0xfa,0xcf,0xd0,0x50,0xcf,
                                        0xcb,0xe5,0x04,0x00,0x0c,0x8b,0x02,0x6a};
    uint8_t compressed[128]{}, decoded[sizeof(input)]{};
    size_t written = sizeof(compressed), size = sizeof(decoded);
    if (zng_uncompress(decoded, &size, stock, sizeof(stock)) != Z_OK ||
        size != sizeof(input) || std::memcmp(input, decoded, size) != 0) return false;

    std::memset(decoded, 0xa5, sizeof(decoded));
    size = sizeof(decoded);
    if (zng_compress2(compressed, &written, input, sizeof(input), 6) != Z_OK ||
        zng_uncompress(decoded, &size, compressed, written) != Z_OK ||
        size != sizeof(input) || std::memcmp(input, decoded, size) != 0) return false;

    static constexpr uint8_t digits[] = "123456789";
    const auto crc = zng_crc32(0, digits, 4);
    const auto adler = zng_adler32(1, digits, 4);
    return zng_crc32(crc, digits + 4, 5) == 0xcbf43926u &&
           zng_adler32(adler, digits + 4, 5) == 0x091e01deu;
}

// Owned native codec. Its state is bound to this object, never to a game
// pointer or a process-wide registry. Spans are borrowed for one step only.
namespace {
enum class SaveMode { Closed, Encode, Decode };
struct SaveStep { int code; size_t consumed, produced; };

class NativeSaveStream {
    zng_stream stream_{};
    SaveMode mode_{SaveMode::Closed};
    bool finished_{};
    NativeSaveCounters* counters_{};
    void note(SaveEvent e) noexcept {if(counters_) counters_->add(e);}
    static constexpr uint32_t width(size_t n) noexcept {
        return n > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(n);
    }
public:
    explicit NativeSaveStream(NativeSaveCounters* c=nullptr) noexcept : counters_(c) {}
    NativeSaveStream(const NativeSaveStream&) = delete;
    NativeSaveStream& operator=(const NativeSaveStream&) = delete;
    ~NativeSaveStream() { close(); }

    int open(SaveMode mode, int level=Z_DEFAULT_COMPRESSION) noexcept {
        if (mode_ != SaveMode::Closed || mode == SaveMode::Closed) return Z_STREAM_ERROR;
        stream_ = {};
        note(mode==SaveMode::Encode ? SaveEvent::DeflateInit : SaveEvent::InflateInit);
        const int rc = mode == SaveMode::Encode
            ? zng_deflateInit2(&stream_,level,Z_DEFLATED,15,8,Z_DEFAULT_STRATEGY)
            : zng_inflateInit2(&stream_,15);
        if (rc == Z_OK) { mode_=mode; finished_=false; }
        return rc;
    }

    int reset() noexcept {
        if (mode_ == SaveMode::Closed) return Z_STREAM_ERROR;
        note(mode_==SaveMode::Encode ? SaveEvent::DeflateReset : SaveEvent::InflateReset);
        const int rc = mode_ == SaveMode::Encode ? zng_deflateReset(&stream_) : zng_inflateReset(&stream_);
        if (rc == Z_OK) finished_=false;
        return rc;
    }

    int close() noexcept {
        if (mode_ == SaveMode::Closed) return Z_OK;
        note(mode_==SaveMode::Encode ? SaveEvent::DeflateEnd : SaveEvent::InflateEnd);
        const int rc = mode_ == SaveMode::Encode ? zng_deflateEnd(&stream_) : zng_inflateEnd(&stream_);
        mode_=SaveMode::Closed; finished_=false; stream_={};
        return rc;
    }

    SaveStep step(std::span<const uint8_t> in, std::span<uint8_t> out, int flush) noexcept {
        if (mode_ == SaveMode::Closed) return {Z_STREAM_ERROR,0,0};
        if (finished_) return {Z_STREAM_END,0,0};
        if (out.empty()) return {Z_BUF_ERROR,0,0};
        const uint32_t ni=width(in.size()), no=width(out.size());
        stream_.next_in=in.data(); stream_.avail_in=ni;
        stream_.next_out=out.data(); stream_.avail_out=no;
        // A flush applies after the caller's entire piece, not after its first
        // UINT32_MAX bytes. Never narrow a size or pretend all bytes were used.
        const int effective = in.size() > ni ? Z_NO_FLUSH : flush;
        note(mode_==SaveMode::Encode ? SaveEvent::Deflate : SaveEvent::Inflate);
        const int rc = mode_ == SaveMode::Encode
            ? zng_deflate(&stream_,effective) : zng_inflate(&stream_,effective);
        SaveStep progress{rc,ni-stream_.avail_in,no-stream_.avail_out};
        stream_.next_in=nullptr; stream_.avail_in=0;
        stream_.next_out=nullptr; stream_.avail_out=0;
        if (rc == Z_STREAM_END) finished_=true;
        return progress;
    }
};

struct SaveChecksums {
    uint32_t crc=0, adler=1;
    NativeSaveCounters* counters{};
    void update(std::span<const uint8_t> bytes) noexcept {
        while (!bytes.empty()) {
            const uint32_t n=bytes.size()>UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(bytes.size());
            if (counters) {counters->add(SaveEvent::Crc32);counters->add(SaveEvent::Adler32);}
            crc=zng_crc32(crc,bytes.data(),n);
            adler=zng_adler32(adler,bytes.data(),n);
            bytes=bytes.subspan(n);
        }
    }
};

// Fixed destination policy for the tests and a native single-stream caller.
// Need more space, trailing input, truncation and corruption are failures.
// A one-byte sentinel lets the decoder consume its trailer even when the
// exact-size destination is already full; surplus output is never accepted.
bool PumpNativeSave(NativeSaveStream& codec, std::span<const uint8_t> input,
                    std::span<uint8_t> output, size_t in_piece, size_t out_piece,
                    size_t& written) noexcept {
    size_t read=0,produced=0; written=0; // publish a byte count only after the whole member is valid
    if (!in_piece || !out_piece) return false;
    for (;;) {
        auto src=input.subspan(read); if (src.size()>in_piece) src=src.first(in_piece);
        auto dst=output.subspan(produced); if (dst.size()>out_piece) dst=dst.first(out_piece);
        uint8_t extra{};
        const bool at_limit=dst.empty();
        if (at_limit) dst={&extra,1};
        const bool last=src.size()==input.size()-read;
        const auto step=codec.step(src,dst,last?Z_FINISH:Z_NO_FLUSH);
        if (step.consumed>src.size() || step.produced>dst.size() || (at_limit && step.produced)) return false;
        read+=step.consumed;
        produced+=step.produced;
        if (step.code==Z_STREAM_END) {
            if(read!=input.size())return false;
            written=produced;return true;
        }
        if ((step.code!=Z_OK && step.code!=Z_BUF_ERROR) || (!step.consumed && !step.produced)) return false;
    }
}

void FillNativeSaveData(std::span<uint8_t> out) noexcept {
    uint32_t state=42u;
    for (auto& byte:out) {
        state=state*1664525u+1013904223u;
        byte=static_cast<uint8_t>(state>>24);
    }
}
} // namespace

// The submitter never compresses or waits for the worker/mutex. A Retry is
// backpressure: retain and resubmit the SAME sequence, never drop or reorder it.
// Caller owns destination storage but grants the queue exclusive access until a
// successful wait after the final Accepted submit, or until destruction returns.
// A false wait (including a call before final) NEVER releases that borrow:
// do not inspect, reuse, resize or free the buffer on the strength of false.
// The background writer owns a single ordinary RFC 1950 stream; chunks never imply flush.
enum class SaveSubmit : uint8_t { Accepted, Retry, OutOfOrder, TooLarge, Closed, AliasedOutput };
namespace {
// A worker may already be writing this borrowed destination. Reject intersecting
// input without reading a byte. Subtract ordered addresses to avoid end-pointer wrap.
bool AliasesOutput(std::span<const uint8_t> in,std::span<uint8_t> out) noexcept {
    if(in.empty() || out.empty())return false;
    const auto a=reinterpret_cast<uintptr_t>(in.data()),b=reinterpret_cast<uintptr_t>(out.data());
    return a<=b ? b-a<in.size() : a-b<out.size();
}
}
class SaveChunkQueue {
    static constexpr size_t kSlots=4;
    struct Chunk {std::array<uint8_t,4096> data{};size_t bytes{};bool last{};};
    std::array<Chunk,kSlots> ring_{};
    std::span<uint8_t> dest_;
    int level_;
    std::mutex mu_;
    // Completion waiters must never consume the producer's one wake for the worker.
    std::condition_variable work_ready_, done_;
    std::thread worker_;
    size_t read_{}, count_{}, published_{};
    uint64_t next_{};
    bool started_{}, final_queued_{}, abort_{}, ended_{}, success_{};
    NativeSaveCounters published_counts_{};

    static bool compress_piece(NativeSaveStream& codec,const Chunk& chunk,
                               std::span<uint8_t> output,size_t& pos) noexcept {
        std::span<const uint8_t> in(chunk.data.data(),chunk.bytes);
        if (in.empty() && !chunk.last) return true;
        for (;;) {
            auto out=output.subspan(pos);
            uint8_t sentinel{};
            const bool limit=out.empty();
            if (limit) out={&sentinel,1};
            const auto v=codec.step(in,out,chunk.last ? Z_FINISH : Z_NO_FLUSH);
            if (v.consumed>in.size() || v.produced>out.size() || (limit && v.produced)) return false;
            pos+=v.produced; in=in.subspan(v.consumed);
            if (v.code==Z_STREAM_END) return chunk.last && in.empty();
            if (v.code!=Z_OK && v.code!=Z_BUF_ERROR) return false;
            if (in.empty() && !chunk.last) return true;
            if (!v.produced && !v.consumed) return false;
        }
    }
    void run() noexcept {
        NativeSaveCounters counters{};
        NativeSaveStream codec(&counters);
        size_t pos=0; bool ok=codec.open(SaveMode::Encode,level_)==Z_OK, complete=false;
        while (ok && !complete) {
            Chunk* piece=nullptr;
            {
                std::unique_lock lock(mu_);
                work_ready_.wait(lock,[this]{return abort_ || count_!=0;});
                if (abort_) {ok=false;break;}
                piece=&ring_[read_];
            }
            // In-flight slot remains counted, so producers cannot overwrite it.
            complete=piece->last;
            ok=compress_piece(codec,*piece,dest_,pos);
            { std::lock_guard lock(mu_);read_=(read_+1)%kSlots;--count_; }
        }
        const int close_status=codec.close();
        { std::lock_guard lock(mu_);
          success_=ok && complete && !abort_ && close_status==Z_OK;
          published_=success_ ? pos : 0; published_counts_=counters; ended_=true; }
        done_.notify_all();
    }
public:
    static constexpr size_t MaxChunk=4096;
    explicit SaveChunkQueue(std::span<uint8_t> output,int level):dest_(output),level_(level),
        ended_(!output.data() || output.empty() || level<Z_DEFAULT_COMPRESSION || level>Z_BEST_COMPRESSION){}
    SaveChunkQueue(const SaveChunkQueue&)=delete;
    SaveChunkQueue& operator=(const SaveChunkQueue&)=delete;
    ~SaveChunkQueue(){
        { std::lock_guard lock(mu_);abort_=true; }
        work_ready_.notify_one();
        if (worker_.joinable()) worker_.join();
    }
    bool start() noexcept {
        std::lock_guard lock(mu_);
        if(started_ || ended_) return false;
        try {worker_=std::thread([this]{run();});}
        catch (...) {ended_=true;return false;}
        started_=true;return true;
    }
    SaveSubmit submit(uint64_t seq,std::span<const uint8_t> in,bool last) noexcept {
        if (in.size()>MaxChunk) return SaveSubmit::TooLarge;
        std::unique_lock lock(mu_,std::try_to_lock);
        if(!lock.owns_lock()) return SaveSubmit::Retry;
        if(ended_ || abort_ || final_queued_) return SaveSubmit::Closed;
        if(seq!=next_ || (!last && next_==UINT64_MAX)) return SaveSubmit::OutOfOrder;
        if(AliasesOutput(in,dest_))return SaveSubmit::AliasedOutput;
        if(count_==kSlots) return SaveSubmit::Retry;
        auto& dst=ring_[(read_+count_)%kSlots];
        if(!in.empty()) std::memcpy(dst.data.data(),in.data(),in.size());
        dst.bytes=in.size();dst.last=last;
        ++count_;if(!last)++next_;else final_queued_=true;
        lock.unlock(); work_ready_.notify_one();
        return SaveSubmit::Accepted;
    }
    bool wait(size_t& written, NativeSaveCounters* counters=nullptr) noexcept {
        written=0;
        std::unique_lock lock(mu_);
        if(!started_ || (!final_queued_ && !ended_)) return false; // no unbounded wait for an unsubmitted final
        done_.wait(lock,[this]{return ended_;});
        if(counters) *counters=published_counts_;
        written=published_; return success_;
    }
};

SaveChunkQueue* CreateSaveChunkQueue(std::span<uint8_t> out,int level) noexcept {
    try {
        auto* q=new SaveChunkQueue(out,level);
        if (!q->start()) { delete q;return nullptr; }
        return q;
    } catch(...) {return nullptr;} // covers allocation and OS condition-variable construction
}
SaveSubmit TrySubmitSaveChunk(SaveChunkQueue* q,uint64_t seq,std::span<const uint8_t> in,bool last) noexcept {
    return q ? q->submit(seq,in,last) : SaveSubmit::Closed;
}
// Only true publishes usable bytes. On false, used is zero and the buffer stays
// borrowed: finish the sequence and wait successfully, or destroy and join.
bool WaitSaveChunkQueue(SaveChunkQueue* q,size_t& used) noexcept {
    used=0; return q && q->wait(used);
}
// As with any owning handle, join the caller's producers/waiters before destruction.
void DestroySaveChunkQueue(SaveChunkQueue* q) noexcept { delete q; }

void ReadSaveHostCounters(uint64_t (&calls)[11], unsigned& observed_mask) noexcept {
    static_assert(kSaveEventCount==11);
    for(size_t i=0;i<kSaveEventCount;++i) calls[i]=g_host_save.count[i].load();
#if TURBO_PURE_UNIT_TESTS
    observed_mask=0; // a CPU test has no host callbacks
#else
    observed_mask=g_live_save_mask.load(std::memory_order_acquire)&((1u<<kSaveEventCount)-1u);
#endif
}

namespace {
bool SubmitUntilReady(SaveChunkQueue& q,uint64_t n,std::span<const uint8_t> v,bool last) {
    // Test/bench driver only. A real foreground producer acts on Retry itself.
    const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(10);
    for(;;) {
        const auto rc=q.submit(n,v,last);
        if(rc==SaveSubmit::Accepted) return true;
        if(rc!=SaveSubmit::Retry || std::chrono::steady_clock::now()>=until) return false;
        std::this_thread::yield();
    }
}
}
bool RunSaveChunkQueueTests() {
    // Compare exact compressed bytes with the same serial codec/parameters,
    // not merely with a successful decode. Text, binary, an empty chunk and EOF.
    std::array<uint8_t,32768> input{}, decoded{};
    std::array<uint8_t,33792> serial{}, parallel{};
    FillNativeSaveData(input);std::fill_n(input.begin(),2048,uint8_t{0x41});
    NativeSaveCounters sc{}, dc{};NativeSaveStream enc(&sc),dec(&dc);size_t plain_n=0;
    if(enc.open(SaveMode::Encode,6)!=Z_OK || !PumpNativeSave(enc,input,serial,input.size(),serial.size(),plain_n) ||
       enc.close()!=Z_OK || sc.get(SaveEvent::DeflateInit)!=1 || sc.get(SaveEvent::DeflateEnd)!=1) return false;
    SaveChunkQueue q(parallel,6); size_t used=1;
    if(q.wait(used) || used!=0 || q.submit(1,{},false)!=SaveSubmit::OutOfOrder ||
       q.submit(0,std::span(input).first(4097),false)!=SaveSubmit::TooLarge) return false;
    if(q.submit(0,std::span<const uint8_t>(parallel).last(1),false)!=SaveSubmit::AliasedOutput ||
       q.submit(0,{},false)!=SaveSubmit::Accepted) return false;
    {
        std::array<uint8_t,48> bounds{};
        const auto whole=std::span(bounds);
        const auto segment=whole.subspan(12,12);
        if(AliasesOutput(whole.first(12),segment) || AliasesOutput(whole.last(24),segment) ||
           !AliasesOutput(whole.subspan(11,2),segment) || !AliasesOutput(whole.subspan(23,2),segment) ||
           !AliasesOutput(whole,segment))return false;
        SaveChunkQueue invalid({},6),bad_level(bounds,99);
        if(invalid.submit(0,{},true)!=SaveSubmit::Closed || invalid.start() ||
           bad_level.submit(0,{},true)!=SaveSubmit::Closed || bad_level.start())return false;
    }
    size_t off=0;uint64_t seq=1;
    std::array<uint8_t,2048> temporary{};
    for(size_t n:{size_t(7),size_t(129),size_t(2048)}) {
        std::memcpy(temporary.data(),input.data()+off,n);
        if(q.submit(seq++,std::span(temporary).first(n),false)!=SaveSubmit::Accepted) return false;
        std::fill(temporary.begin(),temporary.end(),uint8_t{0x5a}); // submit must own its copy
        off+=n;
    }
    if(q.submit(seq,{},false)!=SaveSubmit::Retry || !q.start()) return false;
    // The started worker has nonfinal data. Early false is not a completion
    // fence: keep the destination untouched and use the same queue to finish.
    used=123;
    if(WaitSaveChunkQueue(&q,used) || used!=0) return false;
    while(off<input.size()) {
        const auto n=std::min<size_t>(4093,input.size()-off);
        if(!SubmitUntilReady(q,seq++,std::span(input).subspan(off,n),false)) return false;
        off+=n;
    }
    if(!SubmitUntilReady(q,seq,{},true)) return false;
    // Concurrent finishers must not take the worker's final wake; the same
    // immutable size/data become visible to every finisher, including late arrivals.
    bool second_ok=false; size_t second_size=0;
    std::thread finisher([&]{second_ok=q.wait(second_size);});
    NativeSaveCounters bg{};
    const bool first_ok=q.wait(used,&bg);
    finisher.join();
    if(!first_ok || !second_ok || used!=second_size || used!=plain_n ||
       std::memcmp(serial.data(),parallel.data(),used)!=0 ||
       q.submit(seq,{},true)!=SaveSubmit::Closed || !bg.get(SaveEvent::Deflate) ||
       bg.get(SaveEvent::DeflateInit)!=1 || bg.get(SaveEvent::DeflateEnd)!=1) return false;
    size_t produced=0;
    if(dec.open(SaveMode::Decode)!=Z_OK || !PumpNativeSave(dec,std::span(parallel).first(used),decoded,127,241,produced) ||
       produced!=input.size() || decoded!=input || dec.reset()!=Z_OK || dec.close()!=Z_OK ||
       dc.get(SaveEvent::InflateInit)!=1 || dc.get(SaveEvent::InflateReset)!=1 ||
       dc.get(SaveEvent::InflateEnd)!=1 || !dc.get(SaveEvent::Inflate)) return false;
    SaveChecksums sums; sums.counters=&dc;sums.update(input);sums.update({});
    if(dc.get(SaveEvent::Crc32)!=1 || dc.get(SaveEvent::Adler32)!=1 || dc.get(SaveEvent::SetBuffer)!=0) return false;
    std::array<uint8_t,32> empty_plain{},empty_async{};size_t empty_n=0;
    if(enc.open(SaveMode::Encode,6)!=Z_OK || !PumpNativeSave(enc,{},empty_plain,1,1,empty_n) || enc.close()!=Z_OK) return false;
    SaveChunkQueue empty(empty_async,6);
    if(!empty.start() || !SubmitUntilReady(empty,0,{},true) || !empty.wait(used) ||
       used!=empty_n || std::memcmp(empty_async.data(),empty_plain.data(),used)!=0) return false;
    std::array<uint8_t,1> tiny{}; SaveChunkQueue small(tiny,6);
    if(!small.start() || !SubmitUntilReady(small,0,{},true) || small.wait(used) || used!=0) return false;
    // Two producers race for the same sequence: exactly one payload is accepted.
    // Retry means no bytes consumed. OutOfOrder means the other offer already won.
    std::array<uint8_t,64> concurrent_buf{};
    SaveChunkQueue raced(concurrent_buf,6);if(!raced.start()) return false;
    const auto first=std::span<const uint8_t>(input).first(7);
    std::array<SaveSubmit,2> outcome{};
    auto offer=[&](size_t index) {
        const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(10);
        do {outcome[index]=raced.submit(0,first,false);if(outcome[index]!=SaveSubmit::Retry)return;
            std::this_thread::yield();} while(std::chrono::steady_clock::now()<until);
    };
    std::thread other(offer,1);offer(0);other.join();
    if(!((outcome[0]==SaveSubmit::Accepted && outcome[1]==SaveSubmit::OutOfOrder) ||
         (outcome[1]==SaveSubmit::Accepted && outcome[0]==SaveSubmit::OutOfOrder)) ||
       !SubmitUntilReady(raced,1,{},true) || !raced.wait(used)) return false;
    size_t raced_n=decoded.size();
    if(zng_uncompress(decoded.data(),&raced_n,concurrent_buf.data(),used)!=Z_OK ||
       raced_n!=first.size() || std::memcmp(first.data(),decoded.data(),raced_n)!=0) return false;
    // A producer is allowed to cancel without a final chunk. The destructor
    // must wake/join an idle or in-flight writer before its borrowed destination
    // expires. Incomplete bytes are never presented as a completed stream.
    for(const bool queued:{false,true}) {
        std::array<uint8_t,96> guarded; guarded.fill(0xa6);
        {
            SaveChunkQueue abandoned{std::span{guarded}.subspan(1,94),6};
            if(!abandoned.start() || (queued && !SubmitUntilReady(abandoned,0,first,false))) return false;
            size_t incomplete_bytes=17;
            if(abandoned.wait(incomplete_bytes) || incomplete_bytes!=0)return false;
        }
        if(guarded.front()!=0xa6 || guarded.back()!=0xa6)return false;
    }
    return CreateSaveChunkQueue({},6)==nullptr;
}

#if TURBO_PURE_UNIT_TESTS
bool RunSaveDiagnosticCountersTest() {
    const bool manual=(perf::detail::enabled.load(std::memory_order_relaxed)&static_cast<unsigned>(perf::Source::Manual))!=0;
    perf::SetSource(perf::Source::Manual,true);
    uint64_t before[11]{}, after[11]{};unsigned mask=0;ReadSaveHostCounters(before,mask);
    auto test_worker=[]() noexcept {for(size_t e=0;e<kSaveEventCount;++e)
        for(size_t n=0;n<e+1;++n) g_host_save.add(static_cast<SaveEvent>(e));};
    std::thread second(test_worker);test_worker();second.join();
    ReadSaveHostCounters(after,mask);
    perf::SetSource(perf::Source::Manual,manual);
    if(mask!=0) return false;
    char summary[160]{};
    FormatSaveSummary(summary,0,42,17);
    if(!std::strstr(summary,"crc32=n/a adler32=n/a;"))return false;
    FormatSaveSummary(summary,1,42,0);
    if(!std::strstr(summary,"crc32=n/a adler32=0;"))return false;
    FormatSaveSummary(summary,2,UINT64_MAX,17);
    if(!std::strstr(summary,"crc32=18446744073709551615 adler32=n/a;"))return false;
    FormatSaveSummary(summary,3,0,UINT64_MAX);
    if(!std::strstr(summary,"crc32=0 adler32=18446744073709551615;"))return false;
    for(size_t e=0;e<kSaveEventCount;++e) if(after[e]-before[e]!=2u*(e+1)) return false;
    return true;
}
#endif

uint64_t BenchSaveChunkQueue(uint32_t runs) {
    if(!runs) return 0;
    std::array<uint8_t,32768> data{};std::array<uint8_t,33792> packed{};FillNativeSaveData(data);
    uint64_t digest=1;
    for(uint32_t r=0;r<runs;++r){
        data[r%data.size()]^=static_cast<uint8_t>(r+1);
        SaveChunkQueue q(packed,6);if(!q.start()) return 0;
        uint64_t sequence=0;
        for(size_t p=0;p<data.size();p+=4096)
            if(!SubmitUntilReady(q,sequence++,std::span(data).subspan(p,4096),p+4096==data.size())) return 0;
        size_t n=0;if(!q.wait(n) || !n) return 0;
        digest+=zng_crc32(0,packed.data(),static_cast<uint32_t>(n))+static_cast<uint64_t>(n);
    }
    return digest;
}

// Late-game 256 KiB async zlib stream benchmark + bit-exact serial parity check (levels 1 & 6).
uint64_t BenchSaveChunkQueue256K(uint32_t runs, int level) {
    if(!runs || (level!=1 && level!=6)) return 0;
    std::vector<uint8_t> data(262144u);
    std::vector<uint8_t> packed(286720u);
    FillNativeSaveData(data);
    for(size_t i=0;i<data.size();i+=1024) std::fill_n(data.begin()+static_cast<std::ptrdiff_t>(i), 256, uint8_t{0x35});
    uint64_t digest=1;
    for(uint32_t r=0;r<runs;++r){
        data[(r*97u)%data.size()]^=static_cast<uint8_t>(r+1);
        SaveChunkQueue q(packed,level);if(!q.start()) return 0;
        uint64_t seq=0;
        for(size_t p=0;p<data.size();p+=4096)
            if(!SubmitUntilReady(q,seq++,std::span(data).subspan(p,4096),p+4096==data.size())) return 0;
        size_t n=0;if(!q.wait(n) || !n) return 0;
        if(r==0){
            std::vector<uint8_t> serial(packed.size()), decoded(data.size());
            NativeSaveStream enc,dec; size_t sn=0, dn=0;
            // Match the exact 4096-byte streaming cadence for bit-exact serial parity across levels 1 & 6.
            if(enc.open(SaveMode::Encode,level)!=Z_OK || !PumpNativeSave(enc,data,serial,4096,serial.size(),sn) ||
               enc.close()!=Z_OK || sn!=n || std::memcmp(serial.data(),packed.data(),n)!=0) return 0;
            if(dec.open(SaveMode::Decode)!=Z_OK || !PumpNativeSave(dec,std::span(packed).first(n),decoded,4096,4096,dn) ||
               dec.close()!=Z_OK || dn!=data.size() || decoded!=data) return 0;
        }
        digest+=zng_crc32(0,packed.data(),static_cast<uint32_t>(n))+static_cast<uint64_t>(n);
    }
    return digest;
}

bool RunVfsAdaptiveBufferSelfTest() noexcept {
    return ClampSaveBuffer(0) == 0 &&
           AdaptiveVfsReadBuffer(0, 0) == 0 &&
           AdaptiveVfsReadBuffer(0, 1024 * 1024) == 0 &&
           AdaptiveVfsReadBuffer(4096, -1) == 4096 &&
           AdaptiveVfsReadBuffer(4096, 16384) == 4096 &&
           AdaptiveVfsReadBuffer(4096, 40000) == 40960 &&
           AdaptiveVfsReadBuffer(4096, 1024 * 1024) == kMaxAdaptiveBuf &&
           ComputeBootPhysfsBuffer(-1) == 0u &&
           ComputeBootPhysfsBuffer(4096) == 0u &&
           ComputeBootPhysfsBuffer(12000) == 12288u &&
           ComputeBootPhysfsBuffer(500000) == 262144u &&
           ComputeBootSetBufferSize(0u, 65536) == 0u &&
           ComputeBootSetBufferSize(4096u, 65536) == 65536u &&
           ComputeBootSetBufferSize(524288u, 65536) == 65536u &&
           ComputeBootSetBufferSize(1048576u, 1200) == 4096u &&
           ComputeBootSetBufferSize(1048576u, 0) == 262144u &&
           ComputeBootSetBufferSize(65536u, -1) == 65536u &&
           AdaptiveVfsReadBuffer(1048576u, 1200) == 4096u &&
           AdaptiveVfsReadBuffer(524288u, 8192) == 8192u &&
           AdaptiveVfsReadBuffer(512 * 1024, 1024 * 1024) == kMaxAdaptiveBuf;
}

bool RunNativeSaveStreamTests() {
    // All buffers below belong to this function. No executable image is read.
    std::array<uint8_t,4096> input{}, decoded{};
    std::array<uint8_t,4352> packed{};
    FillNativeSaveData(input);
    NativeSaveStream enc,dec;
    size_t used=0, got=0;
    if (enc.reset()!=Z_STREAM_ERROR || enc.step({},{},Z_FINISH).code!=Z_STREAM_ERROR ||
        enc.open(SaveMode::Encode,1)!=Z_OK || enc.open(SaveMode::Decode)!=Z_STREAM_ERROR ||
        dec.open(SaveMode::Decode)!=Z_OK || enc.step({},{},Z_NO_FLUSH).code!=Z_BUF_ERROR) return false;
    if (!PumpNativeSave(enc,input,packed,29,7,used) || !used ||
        !PumpNativeSave(dec,std::span(packed).first(used),decoded,11,13,got) ||
        got!=input.size() || input!=decoded) return false;
    SaveChecksums sums;
    sums.update(std::span(decoded).first(35));
    sums.update({});
    sums.update(std::span(decoded).subspan(35));
    if (sums.crc!=zng_crc32(0,input.data(),static_cast<uint32_t>(input.size())) ||
        sums.adler!=zng_adler32(1,input.data(),static_cast<uint32_t>(input.size()))) return false;
    if (dec.reset()!=Z_OK ||
        PumpNativeSave(dec,std::span(packed).first(used-1),decoded,5,8,got) || got!=0) return false;
    if (dec.reset()!=Z_OK ||
        PumpNativeSave(dec,std::span(packed).first(used+1),decoded,17,127,got) || got!=0) return false;
    packed[used-1]^=1; // break only the checksum of a synthetic stream
    if (dec.reset()!=Z_OK ||
        PumpNativeSave(dec,std::span(packed).first(used),decoded,7,79,got) || got!=0) return false;
    packed[used-1]^=1;
    if (dec.reset()!=Z_OK ||
        PumpNativeSave(dec,std::span(packed).first(used),std::span(decoded).first(decoded.size()-1),31,17,got) || got!=0) return false;

    // Reset and reuse both allocation-owning codec contexts for an empty save.
    if (enc.reset()!=Z_OK || dec.reset()!=Z_OK ||
        !PumpNativeSave(enc,{},packed,1,1,used) ||
        !PumpNativeSave(dec,std::span(packed).first(used),{},1,1,got) || got!=0) return false;
    static constexpr uint8_t plain[]{0,0x12,0xff,0,0x80,0x7f,0x0d,0x0a,0x42};
    static constexpr uint8_t stock[]{0x78,0x9c,0x63,0x10,0xfa,0xcf,0xd0,0x50,0xcf,
                                     0xcb,0xe5,0x04,0x00,0x0c,0x8b,0x02,0x6a};
    if (dec.reset()!=Z_OK || !PumpNativeSave(dec,stock,std::span(decoded).first(sizeof plain),2,1,got) ||
        got!=sizeof plain || std::memcmp(plain,decoded.data(),got)!=0) return false;
    return enc.close()==Z_OK && dec.close()==Z_OK && dec.close()==Z_OK;
}

uint64_t BenchNativeSaveStream(uint32_t passes) {
    if (!passes) return 0;
    std::array<uint8_t,4096> input{}, decoded{};
    std::array<uint8_t,4352> packed{};
    FillNativeSaveData(input);
    NativeSaveStream enc,dec;
    if (enc.open(SaveMode::Encode,1)!=Z_OK || dec.open(SaveMode::Decode)!=Z_OK) return 0;
    uint64_t guard=1;
    for (uint32_t i=0;i<passes;++i) {
        if (i && (enc.reset()!=Z_OK || dec.reset()!=Z_OK)) return 0;
        input[i % input.size()]^=static_cast<uint8_t>(i+1);
        size_t used=0, got=0;
        if (!PumpNativeSave(enc,input,packed,257,509,used) ||
            !PumpNativeSave(dec,std::span(packed).first(used),decoded,127,251,got) ||
            got!=input.size() || decoded!=input) return 0;
        SaveChecksums sums; sums.update(decoded);
        guard+=used+static_cast<uint64_t>(sums.crc)+sums.adler;
    }
    return guard ? guard : 1;
}

#if !TURBO_PURE_UNIT_TESTS
void NotifyDirSnapshotSimStarted() noexcept {
    g_boot_read_buf_active.store(false, std::memory_order_release);
    if (g_dir_snap_boot_phase.exchange(false, std::memory_order_acq_rel)) {
        g_dir_snap.EndBootPhase();
    }
}

void ReadDirectorySnapshotDigests(uint64_t& env_lo, uint64_t& env_hi,
                                  uint64_t& map_lo, uint64_t& map_hi,
                                  bool& ready) noexcept {
    ready = g_dir_snap.ReadPublishedDigests(env_lo, env_hi, map_lo, map_hi);
}

void ReadSaveAsyncAndNegCacheStats(SaveAsyncAndNegCacheStats& out) noexcept {
    out.async_save_files      = g_async_writer.Files();
    out.async_save_bytes      = g_async_writer.Bytes();
    out.async_save_chunks     = g_async_writer.Chunks();
    out.async_save_barriers   = g_async_writer.Barriers();
    out.async_save_errors     = g_async_writer.Errors();
    out.vfs_neg_hits          = g_vfs_neg_cache.Hits();
    out.vfs_neg_misses        = g_vfs_neg_cache.Misses();
    out.vfs_neg_invalidations = g_vfs_neg_cache.Invalidations();
    out.w32_neg_hits          = g_w32_neg_cache.Hits();
    out.w32_neg_misses        = g_w32_neg_cache.Misses();
    out.w32_neg_invalidations = g_w32_neg_cache.Invalidations();
    out.async_write_hooked    = g_async_write_hooked.load(std::memory_order_relaxed);
    out.vfs_neg_hooked        = g_vfs_neg_hooked.load(std::memory_order_relaxed);
    out.w32_neg_hooked        = g_w32_neg_hooked.load(std::memory_order_relaxed);
    out.dir_snap_active       = g_dir_snap_active.load(std::memory_order_relaxed);
    out.dir_snap_canary_tripped = g_dir_snap.IsCanaryTripped();
    out.dir_snap_boot_phase   = g_dir_snap.IsBootPhase();
    out.dir_snap_released     = g_dir_snap.IsReleased();
    out.dir_snap_indexed_entries = g_dir_snap.IndexedEntries();
    out.dir_snap_build_ms     = g_dir_snap.BuildMs();
    out.dir_snap_cfw_blocked  = g_dir_snap.CfwBlocked();
    out.dir_snap_gfae_blocked = g_dir_snap.GfaeBlocked();
    out.dir_snap_gfae_pos_hits = g_dir_snap.GfaePosHits();
    out.dir_snap_passthrough  = g_dir_snap.Passthrough();
    out.boot_read_buf_active  = g_boot_read_buf_active.load(std::memory_order_relaxed);
    out.boot_read_buf_files   = g_boot_buf_boosted.load();
    out.boot_read_buf_bytes   = g_boot_buf_bytes.load();
}

void ReadEngineDebloatStats(EngineDebloatStats& out) noexcept {
    out.active                = g_debloat_active.load(std::memory_order_relaxed);
    out.telemetry_hooked      = g_debloat_telem_hooked.load(std::memory_order_acquire);
    out.log_flush_hooked      = g_debloat_log_hooked.load(std::memory_order_acquire);
    out.telemetry_suppressed  = g_debloat_telem_suppressed.load(std::memory_order_relaxed);
    out.log_handles_buffered  = g_debloat_log_buffered.load(std::memory_order_relaxed);
    out.log_flushes_coalesced = g_debloat_log_flushes_coalesced.load(std::memory_order_relaxed);
}

std::unique_ptr<IModule> CreateSaveZlibModule() {
    return std::make_unique<SaveZlibModule>();
}
#else
void NotifyDirSnapshotSimStarted() noexcept {}
void ReadDirectorySnapshotDigests(uint64_t& env_lo, uint64_t& env_hi,
                                  uint64_t& map_lo, uint64_t& map_hi,
                                  bool& ready) noexcept {
    env_lo = env_hi = map_lo = map_hi = 0;
    ready = false;
}
void ReadSaveAsyncAndNegCacheStats(SaveAsyncAndNegCacheStats& out) noexcept { out = {}; }
void ReadEngineDebloatStats(EngineDebloatStats& out) noexcept { out = {}; }
#endif

bool RunEngineDebloatSelfTest() {
    if (!IsDiagnosticLogPath("logs/game.log")) return false;
    if (!IsDiagnosticLogPath("LOGS\\system.LOG")) return false;
    if (IsDiagnosticLogPath("save games/autosave.hoi4")) return false;
    if (IsDiagnosticLogPath("logs/save_debug.log")) return false;
    if (IsDiagnosticLogPath("logs/random.log")) return false;
    if (IsDiagnosticLogPath("logs/settings.log")) return false;
    if (IsDiagnosticLogPath("game.log")) return false;
    if (IsDiagnosticLogPath(nullptr)) return false;

    LogFlushCoalescer c{};
    void* h1 = reinterpret_cast<void*>(0x1000ULL);
    void* h2 = reinterpret_cast<void*>(0x2000ULL);
    if (c.ShouldCoalesceFlush(h1, 1000u, 300u)) return false; // untracked -> never coalesce
    c.Track(h1, 1000u);
    if (!c.ShouldCoalesceFlush(h1, 1100u, 300u)) return false; // within 300 ms -> coalesce
    if (!c.ShouldCoalesceFlush(h1, 1299u, 300u)) return false;
    if (c.ShouldCoalesceFlush(h1, 1300u, 300u)) return false;  // window expired -> flush
    if (!c.ShouldCoalesceFlush(h1, 1400u, 300u)) return false; // re-armed
    if (c.ShouldCoalesceFlush(h2, 1400u, 300u)) return false;  // untracked handle
    c.Untrack(h1);
    if (c.ShouldCoalesceFlush(h1, 1410u, 300u)) return false;  // after close -> never coalesce
    return true;
}

bool RunAsyncSaveAndVfsNegCacheSelfTest() {
    // 1. VFS Negative Lookup Cache: normalize, hit/miss, dynamic save exclusion, instant invalidation
    char norm[256]{};
    if (NormalizeVfsPath("./gfx//Interface\\Test_Icon.DDS", norm, sizeof(norm)) == 0 ||
        std::strcmp(norm, "gfx/interface/test_icon.dds") != 0) return false;
    if (NormalizeVfsPath("save games/autosave.hoi4", norm, sizeof(norm)) != 0) return false;
    if (NormalizeVfsPath("mysave.HOI4", norm, sizeof(norm)) != 0) return false;
    if (NormalizeVfsPath(nullptr, norm, sizeof(norm)) != 0) return false;

    auto nc = std::make_unique<VfsNegativeLookupCache>();
    if (nc->IsKnownMissing("gfx/missing.dds")) return false;
    nc->RememberMissing("./GFX\\missing.DDS");
    if (!nc->IsKnownMissing("gfx//missing.dds")) return false;
    if (nc->IsKnownMissing("gfx/other.dds")) return false;
    if (nc->Hits() != 1u || nc->Misses() != 1u) return false;
    nc->InvalidateAll();
    if (nc->IsKnownMissing("gfx/missing.dds") || nc->Invalidations() != 1u) return false;
    // Dynamic save paths must never be cached
    nc->RememberMissing("save games/test.hoi4");
    if (nc->IsKnownMissing("save games/test.hoi4")) return false;

    // 2. AsyncFileWritePipeline: multi-MiB fragmented writes -> bit-exact parity + Flush/Join barrier
    struct Sink {
        std::vector<uint8_t> data;
        bool closed{false};
        int writes{0};
    } sink;
    auto wcb = +[](void*, const uint8_t* p, size_t n, void* ctx) -> int64_t {
        auto* s = static_cast<Sink*>(ctx);
        s->data.insert(s->data.end(), p, p + n);
        ++s->writes;
        return static_cast<int64_t>(n);
    };
    auto ccb = +[](void*, void* ctx) -> int {
        static_cast<Sink*>(ctx)->closed = true;
        return 1;
    };

    AsyncFileWritePipeline pipe;
    pipe.BindCallbacks(wcb, ccb, &sink);
    void* fake_h = reinterpret_cast<void*>(0x12345678ULL);
    if (!pipe.TrackHandle(fake_h, false)) return false;

    std::vector<uint8_t> expected;
    expected.reserve(1024u * 1024u + 1337u);
    uint32_t rng = 0xCAFEBABEu;
    size_t pos = 0;
    while (expected.size() < 1024u * 1024u + 1337u) {
        rng = rng * 1664525u + 1013904223u;
        const size_t piece = 1u + (rng % 50000u);
        std::vector<uint8_t> chunk(piece);
        for (size_t i = 0; i < piece; ++i) {
            chunk[i] = static_cast<uint8_t>((pos + i) * 31u + 7u);
        }
        expected.insert(expected.end(), chunk.begin(), chunk.end());
        int64_t wr = 0;
        if (!pipe.Write(fake_h, chunk.data(), chunk.size(), wr) || wr != static_cast<int64_t>(chunk.size())) return false;
        pos += piece;
    }
    int rc = 0;
    if (!pipe.Close(fake_h, rc) || rc != 1) return false;
    // Barrier before reading same file guarantees complete, closed, bit-exact data!
    pipe.FlushAllPending();
    if (!sink.closed || sink.data != expected || pipe.Errors() != 0u || pipe.HasInFlight()) return false;
    // 3. Win32 UTF-16 Boot Negative Lookup Cache: normalize, exclusion, err-code preservation, invalidation
    wchar_t wnorm[260]{};
    if (NormalizeWin32PathW(L"C:/Games//HOI4\\gfx/Missing.DDS", wnorm, 260) == 0 ||
        std::wcscmp(wnorm, L"c:\\games\\hoi4\\gfx\\missing.dds") != 0) return false;
    if (NormalizeWin32PathW(L"C:\\Users\\x\\save games\\autosave.hoi4", wnorm, 260) != 0) return false;
    if (NormalizeWin32PathW(L"C:\\Users\\x\\logs\\error.log", wnorm, 260) != 0) return false;
    auto wnc = std::make_unique<Win32NegativeLookupCache>();
    uint32_t err_out = 0;
    if (wnc->IsKnownMissing(L"C:\\Games\\HOI4\\gfx\\missing.dds", err_out)) return false;
    wnc->RememberMissing(L"C:/Games//HOI4/gfx/MISSING.dds", 2u);
    if (!wnc->IsKnownMissing(L"c:\\games\\hoi4\\gfx\\missing.dds", err_out) || err_out != 2u) return false;
    // Non-2/3 errors (e.g. sharing violation 32) must NOT be cached!
    wnc->RememberMissing(L"C:\\Games\\HOI4\\gfx\\busy.dds", 32u);
    if (wnc->IsKnownMissing(L"C:\\Games\\HOI4\\gfx\\busy.dds", err_out)) return false;
    wnc->InvalidateAll();
    if (wnc->IsKnownMissing(L"c:\\games\\hoi4\\gfx\\missing.dds", err_out) || wnc->Invalidations() != 1u) return false;

    pipe.StopAndJoin();
    return true;
}

bool RunDirectorySnapshotSelfTest() {
#ifndef _WIN32
    return true;
#else
    wchar_t tmp_base[MAX_PATH]{};
    const DWORD tn = GetTempPathW(MAX_PATH, tmp_base);
    if (tn == 0 || tn >= MAX_PATH) return false;
    // Windows frequently spells TEMP with an 8.3 alias. Exercise the ordinary
    // path; short-name requests are specifically tested for passthrough below.
    wchar_t long_base[MAX_PATH]{};
    const DWORD ln = GetLongPathNameW(tmp_base, long_base, MAX_PATH);
    if (ln == 0u || ln >= MAX_PATH) return false;
    std::wstring r(long_base, ln);
    if (!r.empty() && r.back() != L'\\' && r.back() != L'/') r.push_back(L'\\');
    LARGE_INTEGER nonce{};
    if (!QueryPerformanceCounter(&nonce)) return false;
    r += L"hoi4_turbo_dirsnap_test_" + std::to_wstring(GetCurrentProcessId()) +
         L"_" + std::to_wstring(nonce.QuadPart);

    // Never visit or clean up pre-existing trees. Only dispose our own handles,
    // children before parents. No recursive enumeration or path-based deletes.
    struct OwnedFixture {
        std::array<HANDLE, 32> created{};
        size_t used{0};
        bool Close() noexcept {
            bool clean = true;
            while (used != 0u) {
                HANDLE h = created[--used];
                FILE_DISPOSITION_INFO dispose{};
                dispose.DeleteFile = TRUE;
                if (!SetFileInformationByHandle(h, FileDispositionInfo, &dispose, sizeof(dispose))) clean = false;
                if (!CloseHandle(h)) clean = false;
            }
            return clean;
        }
        ~OwnedFixture() { (void)Close(); }
    } fixture;
    auto mkd = [&](const std::wstring& path) {
        if (fixture.used == fixture.created.size() || !CreateDirectoryW(path.c_str(), nullptr)) return false;
        // Hold against rename/replacement throughout. Do not follow a reparse point.
        HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(h, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != FILE_ATTRIBUTE_DIRECTORY) {
            CloseHandle(h);
            return false;
        }
        fixture.created[fixture.used++] = h;
        return true;
    };
    auto mkf = [&](const std::wstring& path) {
        if (fixture.used == fixture.created.size()) return false;
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        const char data[] = "ok";
        DWORD written = 0;
        BY_HANDLE_FILE_INFORMATION original{};
        const bool wrote = WriteFile(h, data, 2u, &written, nullptr) && written == 2u &&
                           GetFileInformationByHandle(h, &original);
        // NTFS directory entries can still report zero bytes until the last
        // writer closes. Do not compare live externally-written metadata.
        if (!wrote) { fixture.created[fixture.used++] = h; return false; }
        if (!CloseHandle(h)) return false;
        HANDLE owned = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (owned == INVALID_HANDLE_VALUE) return false;
        BY_HANDLE_FILE_INFORMATION observed{};
        if (!GetFileInformationByHandle(owned, &observed) ||
            observed.dwVolumeSerialNumber != original.dwVolumeSerialNumber ||
            observed.nFileIndexHigh != original.nFileIndexHigh || observed.nFileIndexLow != original.nFileIndexLow ||
            (observed.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0u) {
            CloseHandle(owned);
            return false; // never dispose a replacement object
        }
        fixture.created[fixture.used++] = owned;
        return true;
    };

    bool ok = mkd(r) &&
              mkd(r + L"\\gfx") &&
              mkd(r + L"\\gfx\\interface") &&
              mkd(r + L"\\save games") &&
              mkf(r + L"\\gfx\\interface\\test.dds") &&
              mkf(r + L"\\gfx\\interface\\\u0422\u0435\u0441\u0442_\u041a\u0438\u0440\u0438\u043b\u043b\u0438\u0446\u0430.txt") &&
              mkf(r + L"\\save games\\autosave.hoi4");
    if (!ok) return false;

    DirectorySnapshot snap;
    if (!snap.BuildFromRoots({r}) || !snap.IsBuilt() || snap.IndexedEntries() < 4u) {
        return false;
    }

    // Ordinary mixed-case paths are indexed. Ambiguous forms fall back to Win32.
    const std::wstring q_ascii = r + L"/GFX//interface\\TEST.dds";
    const std::wstring q_cyr_exact = r + L"\\gfx\\interface\\\u0422\u0435\u0441\u0442_\u041a\u0438\u0440\u0438\u043b\u043b\u0438\u0446\u0430.txt";
    const std::wstring q_cyr   = r + L"\\gfx\\interface\\\u0442\u0435\u0441\u0442_\u043a\u0438\u0440\u0438\u043b\u043b\u0438\u0446\u0430.txt";
    const std::wstring q_dir   = r + L"\\gfx\\interface\\";
    const std::wstring q_miss_file = r + L"\\gfx\\missing.dds";
    const std::wstring q_miss_dir  = r + L"\\gfx\\nope\\missing.dds";
    const std::wstring q_file_parent = q_ascii + L"\\child";
    const std::wstring q_as_dir = q_ascii + L"\\";
    const std::wstring q_parent = r + L"\\gfx\\interface\\sub\\..\\test.dds";
    const std::wstring q_alias = r + L"\\gfx\\Interf~1\\test.dds";
    const std::wstring q_stream = q_ascii + L":stream";
    const std::wstring q_dot = q_ascii + L".";
    const std::wstring q_device = r + L"\\nul.txt";
    const std::wstring q_save  = r + L"\\save games\\new_save.hoi4";
    const std::wstring q_out   = L"Z:\\outside_root\\anything.dds";

    ok = snap.Query(q_ascii.c_str()) == DirSnapVerdict::Found &&
         snap.Query(q_cyr_exact.c_str()) == DirSnapVerdict::Found &&
         snap.Query(q_cyr.c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query((r + L"\\gfx\\interface\\missing.dds").c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query(q_dir.c_str()) == DirSnapVerdict::Found &&
         snap.Query(q_miss_file.c_str()) == DirSnapVerdict::MissingWithParent &&
         snap.Query(q_miss_dir.c_str()) == DirSnapVerdict::MissingNoParent &&
         snap.Query(q_file_parent.c_str()) == DirSnapVerdict::MissingNoParent &&
         snap.Query(q_as_dir.c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query(q_parent.c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query(q_alias.c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query(q_stream.c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query(q_dot.c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query(q_device.c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query(q_save.c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query(q_out.c_str()) == DirSnapVerdict::Passthrough;

    // Pass 3/4: QueryWithMeta positive hit matches Win32 WIN32_FILE_ATTRIBUTE_DATA bit-for-bit
    // for regular files, skips directories (NTFS size:0!=4096), ignores ftLastAccessTime, and
    // produces digests that change when file content/size/mtime changes.
    uint64_t env_lo1 = 0, env_hi1 = 0, map_lo1 = 0, map_hi1 = 0;
    {
        DirSnapFileMeta pm{}, dm{};
        WIN32_FILE_ATTRIBUTE_DATA real_fad{};
        ok = ok && snap.QueryWithMeta(q_ascii.c_str(), pm) == DirSnapVerdict::Found &&
             pm.valid == 1u &&
             (pm.attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0u &&
             GetFileAttributesExW(q_ascii.c_str(), GetFileExInfoStandard, &real_fad) &&
             pm.attrs == real_fad.dwFileAttributes &&
             pm.size_hi == real_fad.nFileSizeHigh &&
             pm.size_lo == real_fad.nFileSizeLow &&
             pm.ft_create == ((static_cast<uint64_t>(real_fad.ftCreationTime.dwHighDateTime) << 32u) | real_fad.ftCreationTime.dwLowDateTime) &&
             pm.ft_write  == ((static_cast<uint64_t>(real_fad.ftLastWriteTime.dwHighDateTime) << 32u) | real_fad.ftLastWriteTime.dwLowDateTime);
        // Directory entry must have FILE_ATTRIBUTE_DIRECTORY set (excluded from positive GFAE cache)
        ok = ok && snap.QueryWithMeta(q_dir.c_str(), dm) == DirSnapVerdict::Found &&
             (dm.attrs & FILE_ATTRIBUTE_DIRECTORY) != 0u;
        ok = ok && snap.DigestsReady();
        snap.EnvDigest(env_lo1, env_hi1);
        snap.MapDigest(map_lo1, map_hi1);
        ok = ok && (env_lo1 != 0u || env_hi1 != 0u);
    }

    // Mutation in excluded save games/ must NOT dirty root!
    snap.OnPathMutated(q_save.c_str());
    ok = ok && !snap.IsRootDirty(0) &&
         snap.Query(q_miss_file.c_str()) == DirSnapVerdict::MissingWithParent;

    // Mutation of a non-excluded path (CreateFileW write / MoveFileExW / DeleteFileW) MUST fail-open immediately!
    snap.OnPathMutated(q_miss_file.c_str());
    ok = ok && snap.IsRootDirty(0) && !snap.DigestsReady() &&
         snap.Query(q_miss_file.c_str()) == DirSnapVerdict::Passthrough;

    // Mega-Pass 2: EndBootPhase() MUST release VirtualAlloc buffers and bypass to Passthrough!
    snap.EndBootPhase();
    ok = ok && !snap.IsBootPhase() && snap.IsReleased() &&
         snap.Query(q_miss_file.c_str()) == DirSnapVerdict::Passthrough &&
         snap.Query(q_ascii.c_str()) == DirSnapVerdict::Passthrough;

    // Rebuild MUST cleanly re-allocate VirtualAlloc buffers and restore lookups.
    ok = ok && snap.BuildFromRoots({r}) && snap.IsBootPhase() && !snap.IsReleased() &&
         snap.Query(q_ascii.c_str()) == DirSnapVerdict::Found &&
         snap.Query(q_miss_file.c_str()) == DirSnapVerdict::MissingWithParent;
    // Digest changes when a file under map\ is added/modified
    {
        ok = ok && mkd(r + L"\\map") && mkf(r + L"\\map\\test.bmp");
        ok = ok && snap.BuildFromRoots({r}) && snap.DigestsReady();
        uint64_t env_lo2 = 0, env_hi2 = 0, map_lo2 = 0, map_hi2 = 0;
        snap.EnvDigest(env_lo2, env_hi2);
        snap.MapDigest(map_lo2, map_hi2);
        ok = ok && (env_lo2 != env_lo1 || env_hi2 != env_hi1) &&
             (map_lo2 != map_lo1 || map_hi2 != map_hi1);

        // Pass 6 Strike 3: Adding/mutating plugin DLL, version.dll, crash.dmp, debug.log
        // MUST preserve env_digest identically (while still indexing them for VFS lookups!),
        // whereas modifying common\defines\00_defines.lua MUST invalidate env_digest!
        ok = ok && mkd(r + L"\\plugins") &&
             mkf(r + L"\\plugins\\snapshot_probe.dat") &&
             DirectorySnapshot::IsExcludedEnvDigestRelPath(L"version.dll", 11u) &&
             mkf(r + L"\\crash.dmp") &&
             mkf(r + L"\\debug.log");
        ok = ok && snap.BuildFromRoots({r}) && snap.DigestsReady();
        uint64_t env_lo3 = 0, env_hi3 = 0;
        snap.EnvDigest(env_lo3, env_hi3);
        ok = ok && env_lo3 == env_lo2 && env_hi3 == env_hi2 &&
             snap.Query((r + L"\\plugins\\snapshot_probe.dat").c_str()) == DirSnapVerdict::Found;

        ok = ok && mkd(r + L"\\common") && mkd(r + L"\\common\\defines") &&
             mkf(r + L"\\common\\defines\\00_defines.lua");
        ok = ok && snap.BuildFromRoots({r}) && snap.DigestsReady();
        uint64_t env_lo4 = 0, env_hi4 = 0;
        snap.EnvDigest(env_lo4, env_hi4);
        ok = ok && (env_lo4 != env_lo3 || env_hi4 != env_hi3);
    }
    snap.OnPathMutated(q_alias.c_str());
    ok = ok && snap.IsRootDirty(0u) && !snap.DigestsReady();
    ok = ok && snap.BuildFromRoots({r});
    snap.OnPathMutated(long_base);
    ok = ok && snap.IsRootDirty(0u) && !snap.DigestsReady();
    // Stress only our test fixture: readers can observe a complete snapshot or
    // passthrough, never a partial/stale negative while the index is retired.
    std::atomic<bool> stop{false}, started{false}, coherent{true};
    std::thread reader([&] {
        do {
            const auto v = snap.Query(q_ascii.c_str());
            if (v != DirSnapVerdict::Found && v != DirSnapVerdict::Passthrough)
                coherent.store(false, std::memory_order_relaxed);
            started.store(true, std::memory_order_release);
        } while (!stop.load(std::memory_order_acquire));
    });
    while (!started.load(std::memory_order_acquire)) std::this_thread::yield();
    for (unsigned i = 0; ok && i < 4u; ++i) {
        snap.EndBootPhase();
        ok = snap.BuildFromRoots({r});
        const auto concurrent = snap.Query(q_ascii.c_str());
        // A nonblocking shared lock may legitimately fall back under contention.
        ok = ok && (concurrent == DirSnapVerdict::Found || concurrent == DirSnapVerdict::Passthrough);
    }
    stop.store(true, std::memory_order_release);
    reader.join();
    ok = ok && coherent.load(std::memory_order_relaxed) &&
         snap.Query(q_ascii.c_str()) == DirSnapVerdict::Found; // quiescent: must genuinely hit
    snap.EndBootPhase();
    ok = ok && snap.IsReleased();
    // Incomplete/overlapping sets of declared roots must not publish metadata.
    ok = ok && !snap.BuildFromRoots({r, r}) && !snap.IsBuilt() && !snap.DigestsReady() &&
         !snap.BuildFromRoots({r, r + L"\\never_created"}) && !snap.IsBuilt() && !snap.DigestsReady();

    return fixture.Close() && ok;
#endif
}

} // namespace turbo::modules
