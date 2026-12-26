// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>

namespace turbo::sig {
class PeView;
struct Hoi4Signatures;
}

namespace turbo::xray {

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS

// Called at start of ClausewitzX_Initialize (single QPC read, ~10 ns).
void MarkProcessInitStart() noexcept;

// Opt-in X-Ray lifecycle (0 hooks, 0 IAT patches, 0 overhead when sub_xray_diag is false).
bool InitEarlyBootIat(uintptr_t hoi4_base);
bool InitRuntimeHooks(uintptr_t hoi4_base, const sig::PeView& pe, const sig::Hoi4Signatures& sigs);
bool IsActive() noexcept;
bool IsBootTrackingActive() noexcept;

// Lightweight timeline & passthrough markers (no-op when inactive).
void MarkDirSnapDone(uint64_t indexed_entries, double build_ms) noexcept;
void NoteDirSnapPassthrough(const wchar_t* path) noexcept;
void MarkDx11Swapchain() noexcept;
void MarkFirstPresent() noexcept;
void MarkFirstHourlyTick(uint32_t sim_tid) noexcept;
void OnCompletedDay(uint64_t day, double day_ms, double hour_ms_avg) noexcept;

void DumpBootTable(const char* reason);
void DumpReport(const char* reason);
void Shutdown() noexcept;

#else

inline void MarkProcessInitStart() noexcept {}
inline bool InitEarlyBootIat(uintptr_t) { return false; }
inline bool InitRuntimeHooks(uintptr_t, const sig::PeView&, const sig::Hoi4Signatures&) { return false; }
inline bool IsActive() noexcept { return false; }
inline bool IsBootTrackingActive() noexcept { return false; }
inline void MarkDirSnapDone(uint64_t, double) noexcept {}
inline void NoteDirSnapPassthrough(const wchar_t*) noexcept {}
inline void MarkDx11Swapchain() noexcept {}
inline void MarkFirstPresent() noexcept {}
inline void MarkFirstHourlyTick(uint32_t) noexcept {}
inline void OnCompletedDay(uint64_t, double, double) noexcept {}
inline void DumpBootTable(const char*) {}
inline void DumpReport(const char*) {}
inline void Shutdown() noexcept {}

#endif

} // namespace turbo::xray
