// SPDX-License-Identifier: MIT
#include "solo_policy.h"
#include <tuple>

// CPU-only eligibility for a copied, authoritative snapshot. A stamp is
// (session generation, state revision, stable country ID), not an address.
namespace turbo::solo {
using CountryStamp = std::tuple<std::uint64_t,std::uint64_t,std::uint32_t>;

namespace {
constexpr bool minor_may_defer(const CountryFacts& f, Fact is_player,
                               const CountryStamp& sampled, const CountryStamp& expected,
                               std::uint64_t hour, std::uint64_t last_full_hour,
                               std::uint32_t stride) noexcept {
    const auto& [session, revision, id]=sampled;
    if (!session || !revision || !id || sampled!=expected) return false;
    // Explicit player ownership wins even if some AI assistance is enabled.
    // Unknowns, first observation, clocks at/before last completed work, and
    // large gaps all choose a real update. The caller must report ordered
    // opportunities: last_full alone does not identify a repeated skipped hour.
    if (is_player!=Fact::no || !last_full_hour || hour<=last_full_hour ||
        stride<2 || stride>48 || hour-last_full_hour>=stride) return false;
    if(!CanHibernate(f))return false;
    // Do not defer across an unserved scheduled update, even after a short
    // gap. If a full update at or after the last due phase is documented, the
    // normal cadence safely resumes. No absolute-hour addition can overflow.
    const auto phase=id%stride;
    const auto now=static_cast<std::uint32_t>(hour%stride);
    const auto since_due=now>=phase ? now-phase : now+stride-phase;
    return hour-last_full_hour<=since_due;
}
constexpr CountryFacts kNeutral{Fact::yes,Fact::no,Fact::no,Fact::no,Fact::no,Fact::no,Fact::no,Fact::no};
static_assert(minor_may_defer(kNeutral,Fact::no,{1,1,3},{1,1,3},10,9,4));
static_assert(!minor_may_defer(kNeutral,Fact::yes,{1,1,3},{1,1,3},10,9,4));
static_assert(!minor_may_defer(kNeutral,Fact::no,{1,1,3},{1,1,3},12,10,4)); // phase 11 was missed
static_assert(minor_may_defer(kNeutral,Fact::no,{1,1,3},{1,1,3},13,12,4)); // caught up at 12
static_assert(!minor_may_defer(kNeutral,Fact::no,{1,1,3},{1,1,3},UINT64_MAX,UINT64_MAX-1,4));
static_assert(!minor_may_defer(kNeutral,Fact::no,{1,1,3},{1,2,3},10,9,4));
} // namespace

bool ShouldDeferMinorUpdate(const CountryFacts& f, Fact is_player,
                            const CountryStamp& sampled, const CountryStamp& expected,
                            std::uint64_t hour, std::uint64_t last_full_hour, std::uint32_t stride) noexcept {
    return minor_may_defer(f,is_player,sampled,expected,hour,last_full_hour,stride);
}
} // namespace turbo::solo

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
#include "../modules_registry.h"
#include "../hook_manager.h"
#include "../../core/config.h"
#include "../../core/perf_counters.h"
#include "../../sig/hoi4_signatures.h"
#include "../../sig/safe_memory.h"
#include <atomic>
#include <cstdio>
#include <cstring>

namespace turbo::modules {
namespace {

using FnCountryAiUpdate = void(__fastcall*)(void* country_ai);
using FnGetCountry      = void*(__fastcall*)(void* country_ai);
using FnCountryIsAi     = uint8_t(__fastcall*)(void* country);
using FnDiploHasWar     = uint8_t(__fastcall*)(const void* diplo_mgr, uint8_t flag);

FnCountryAiUpdate g_orig_ai_update   = nullptr;
FnGetCountry      g_fn_get_country   = nullptr;
FnCountryIsAi     g_fn_is_ai         = nullptr;
FnDiploHasWar     g_fn_has_war       = nullptr;
uint32_t          g_off_is_major     = 0;
uint32_t          g_off_diplo_mgr    = 0;
uint32_t          g_off_faction_ptr  = 0;

std::atomic<bool>     g_minor_ai_active{false};
std::atomic<bool>     g_minor_ai_observe_only{false};
std::atomic<uint32_t> g_minor_ai_stride{12};

perf::Counter g_ai_checks{};
perf::Counter g_ai_skips{};
perf::Counter g_ai_bypasses{};

inline uint32_t CountryPhaseHash(const void* country) noexcept {
    uint64_t x = reinterpret_cast<uintptr_t>(country) >> 4;
    x ^= x >> 33;
    x *= 0xFF51AFD7ED558CCDULL;
    x ^= x >> 33;
    return static_cast<uint32_t>(x);
}

// Honest Solo opt-in Minor AI Hibernation on all 7 verified 0-RVA probes:
// 100% preserves Player, Majors, At-War, and In-Faction countries.
// Blocker note (mod_minor_ai_hibernation.cpp:DetourCountryAiUpdate): subject/overlord/
// guarantee flags do not yet have verified 0-RVA offsets, so this module remains
// strictly Solo opt-in (PresetMask::None, custom + allow_experimental only).
void __fastcall DetourCountryAiUpdate(void* country_ai) {
    if (!g_minor_ai_active.load(std::memory_order_relaxed) || !country_ai) {
        g_orig_ai_update(country_ai);
        return;
    }
    const uint32_t stride = g_minor_ai_stride.load(std::memory_order_relaxed);
    if (stride <= 1u) {
        g_ai_bypasses.add(1u);
        g_orig_ai_update(country_ai);
        return;
    }

    void* country = g_fn_get_country(country_ai);
    if (!country) {
        g_ai_bypasses.add(1u);
        g_orig_ai_update(country_ai);
        return;
    }
    // Never touch the human player.
    if (!g_fn_is_ai(country)) {
        g_ai_checks.add(1u);
        g_orig_ai_update(country_ai);
        return;
    }
    const uintptr_t caddr = reinterpret_cast<uintptr_t>(country);
    if (!sig::IsReadableRange(caddr + g_off_is_major, 1) ||
        !sig::IsReadableRange(caddr + g_off_diplo_mgr, sizeof(void*))) {
        g_ai_bypasses.add(1u);
        g_orig_ai_update(country_ai);
        return;
    }
    uint8_t is_major = 1;
    std::memcpy(&is_major, reinterpret_cast<const void*>(caddr + g_off_is_major), 1);
    if (is_major != 0) {
        g_ai_checks.add(1u);
        g_orig_ai_update(country_ai);
        return;
    }
    void* diplo_mgr = nullptr;
    std::memcpy(&diplo_mgr, reinterpret_cast<const void*>(caddr + g_off_diplo_mgr), sizeof(void*));
    if (!diplo_mgr) {
        g_ai_bypasses.add(1u);
        g_orig_ai_update(country_ai);
        return;
    }
    // Never hibernate countries at war.
    if (g_fn_has_war(diplo_mgr, 0u) != 0) {
        g_ai_checks.add(1u);
        g_orig_ai_update(country_ai);
        return;
    }
    const uintptr_t daddr = reinterpret_cast<uintptr_t>(diplo_mgr);
    if (!sig::IsReadableRange(daddr + g_off_faction_ptr, sizeof(void*))) {
        g_ai_bypasses.add(1u);
        g_orig_ai_update(country_ai);
        return;
    }
    void* faction_ptr = nullptr;
    std::memcpy(&faction_ptr, reinterpret_cast<const void*>(daddr + g_off_faction_ptr), sizeof(void*));
    // Never hibernate faction members.
    if (faction_ptr != nullptr) {
        g_ai_checks.add(1u);
        g_orig_ai_update(country_ai);
        return;
    }

    g_ai_checks.add(1u);
    const uint64_t hour = GetHourlyTickCount();
    // Always run full update on first 24 hours (warmup) and on every due phase.
    if (hour < 24u || g_minor_ai_observe_only.load(std::memory_order_relaxed)) {
        g_orig_ai_update(country_ai);
        return;
    }
    const uint32_t phase = CountryPhaseHash(country) % stride;
    if ((hour % stride) != phase) {
        g_ai_skips.add(1u);
        return;
    }
    g_orig_ai_update(country_ai);
}

class MinorAiHibernationModule final : public ModuleBase {
public:
    MinorAiHibernationModule() : ModuleBase({
        "turbo_minor_ai_hibernation", ModuleCategory::AI_Turbo, PresetMask::None,
        false, true, false,
        i18n::TextKey::ModMinorAiName, i18n::TextKey::ModMinorAiDesc,
        i18n::TextKey::ModMinorAiGain, i18n::TextKey::ModMinorAiTradeoff
    }) {}

    bool probe_signatures(const sig::Hoi4Signatures& sigs) override {
        return sigs.HasMinorAiHibernationSigs();
    }

    bool init(const ModuleInitContext& ctx) override {
        if (!ctx.sigs || !ctx.sigs->HasMinorAiHibernationSigs() || !ctx.hoi4_base) {
            set_status(ModuleStatus::UnavailableSigMismatch, "Missing one or more of the 7 CCountryAI/Diplo 0-RVA probes");
            return false;
        }
        g_fn_get_country  = reinterpret_cast<FnGetCountry>(ctx.hoi4_base + ctx.sigs->rva_country_ai_get_country);
        g_fn_is_ai        = reinterpret_cast<FnCountryIsAi>(ctx.hoi4_base + ctx.sigs->rva_country_is_ai);
        g_fn_has_war      = reinterpret_cast<FnDiploHasWar>(ctx.hoi4_base + ctx.sigs->rva_diplo_has_war);
        g_off_is_major    = ctx.sigs->off_country_is_major;
        g_off_diplo_mgr   = ctx.sigs->off_country_diplo_mgr;
        g_off_faction_ptr = ctx.sigs->off_diplo_faction_ptr;

        void* tgt = reinterpret_cast<void*>(ctx.hoi4_base + ctx.sigs->rva_country_ai_update);
        if (!hooks::CreateAndQueueHook(tgt, reinterpret_cast<void*>(&DetourCountryAiUpdate),
                                       reinterpret_cast<void**>(&g_orig_ai_update)) ||
            !hooks::ApplyQueuedHooks()) {
            set_status(ModuleStatus::InitFailed, "CCountryAI::Update hook activation failed");
            return false;
        }
        if (ctx.cfg) apply_runtime_config(*ctx.cfg, ctx.hw);
        set_status(ModuleStatus::Active,
                   "Solo opt-in Minor AI stride (player/major/war/faction protected; subject/guarantee offsets unprobed)");
        return true;
    }

    void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile*) override {
        const bool enabled = is_initialized() && cfg.preset == PresetMode::Custom &&
                             cfg.allow_experimental && cfg.ShouldModuleBeEnabled(desc_);
        g_minor_ai_stride.store(cfg.minor_ai_stride_hours >= 2u ? cfg.minor_ai_stride_hours : 1u,
                                std::memory_order_relaxed);
        // Fail-closed: subject/overlord/guarantee flags and stable country ID do not yet have
        // verified 0-RVA probes, so never defer updates by raw heap address.
        g_minor_ai_observe_only.store(true, std::memory_order_relaxed);
        g_minor_ai_active.store(enabled, std::memory_order_release);
    }

    uint64_t get_hit_count() const noexcept override {
        return g_ai_checks.load() + g_ai_bypasses.load();
    }

    ModuleRates get_rate_counts() const noexcept override {
        return {0, 0, g_ai_skips.load(), g_ai_checks.load()};
    }

    std::vector<HookSample> get_hook_samples() const override {
        const uint64_t c = g_ai_checks.load(), s = g_ai_skips.load();
        return {
            {"country_ai_update", c + g_ai_bypasses.load(), {0, 0, s, c}, is_initialized()}
        };
    }

    std::string get_hit_summary() const override {
        char buf[160]{};
        std::snprintf(buf, sizeof(buf), "stride=%uh skips=%llu checks=%llu bypasses=%llu",
                      g_minor_ai_stride.load(std::memory_order_relaxed),
                      static_cast<unsigned long long>(g_ai_skips.load()),
                      static_cast<unsigned long long>(g_ai_checks.load()),
                      static_cast<unsigned long long>(g_ai_bypasses.load()));
        return buf;
    }

    void shutdown() override {
        g_minor_ai_active.store(false, std::memory_order_release);
    }
};
} // namespace

void ReadMinorAiCounters(uint64_t& skips, uint64_t& checks, uint64_t& bypasses) noexcept {
    skips = g_ai_skips.load();
    checks = g_ai_checks.load();
    bypasses = g_ai_bypasses.load();
}

std::unique_ptr<IModule> CreateMinorAiHibernationModule() {
    return std::make_unique<MinorAiHibernationModule>();
}
} // namespace turbo::modules
#else
namespace turbo::modules {
void ReadMinorAiCounters(uint64_t& skips, uint64_t& checks, uint64_t& bypasses) noexcept {
    skips = checks = bypasses = 0;
}
} // namespace turbo::modules
#endif // game-facing module binding
