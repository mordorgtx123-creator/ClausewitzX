// SPDX-License-Identifier: MIT
#pragma once
#include "hw_scanner.h"

namespace turbo::hw {

enum class StartupRamReuse { Miss, SameMods, ChangedMods };

// This decision is for three performance samples only: never copy cached
// topology, image identity, mod metadata, current free RAM, or recommendations.
inline StartupRamReuse RestoreMeasuredRamOnly(const HardwareProfile& stored, HardwareProfile& live) noexcept {
    if (live.hw_fingerprint.empty() || live.exe_sha256.empty() ||
        live.hw_fingerprint != stored.hw_fingerprint || live.exe_sha256 != stored.exe_sha256 ||
        !live.total_ram_mb || live.total_ram_mb != stored.total_ram_mb ||
        live.l2_kb != stored.l2_kb || live.l3_kb != stored.l3_kb ||
        !HasReusableRamBenchmark(stored)) return StartupRamReuse::Miss;
    const auto cache_kib = std::max(live.l2_kb, live.l3_kb);
    const auto current_mib = RamBenchmarkMiB(cache_kib, live.avail_ram_mb);
    if (!current_mib || current_mib != RamBenchmarkMiB(cache_kib, stored.avail_ram_mb))
        return StartupRamReuse::Miss;
    live.ram_seq_gbps = stored.ram_seq_gbps;
    live.ram_latency_ns = stored.ram_latency_ns;
    live.ram_bench_ms = stored.ram_bench_ms;
    return live.mods_hash == stored.mods_hash ? StartupRamReuse::SameMods : StartupRamReuse::ChangedMods;
}

// This file is a historical calibration sample, not the current mod list.
// Mod-only hits need no SSD write. The raw launcher bytes may have a hash
// even when parsing failed; never publish an Unknown set or an incomplete sample.
inline bool ShouldPublishStartupRamProfile(StartupRamReuse reuse, const HardwareProfile& current) noexcept {
    return reuse == StartupRamReuse::Miss && HasReusableRamBenchmark(current) &&
        !current.mods_hash.empty() && current.mods_hash != "unknown" &&
        (current.mod_weight == ModWeightClass::Vanilla || current.mod_weight == ModWeightClass::LightMods ||
         current.mod_weight == ModWeightClass::HeavyOverhaul);
}

} // namespace turbo::hw
