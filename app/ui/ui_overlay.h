#pragma once
#include "../core/config.h"
#include "../core/auto_repair.h"
#include "../core/crash_guard.h"
#include "../core/module_interface.h"
#include "../hw/hw_scanner.h"

namespace turbo::ui {

// Guard records describe a policy, not proof that this build ran the module.
enum class UiGuardBadge { Normal, Candidate, Protected, Quarantine, QuarantinePending, Regression, RegressionPending };
constexpr UiGuardBadge UiBadgeFor(ModuleStatus st,bool verified,health::GuardStatus h,bool crash_quarantine) noexcept {
    using M=ModuleStatus; using H=health::GuardStatus; using B=UiGuardBadge;
    if(!verified || st==M::UnverifiedPending) return B::Candidate;
    if(st==M::UnavailableSigMismatch || st==M::InitFailed || st==M::AwaitingHardware) return B::Normal;
    if(crash_quarantine || h==H::Quarantined) return st==M::Active?B::QuarantinePending:B::Quarantine;
    if(h==H::Regressed) return st==M::DisabledByCrashGuard?B::Regression:B::RegressionPending;
    return st==M::DisabledByCrashGuard?B::Protected:B::Normal;
}
constexpr bool TestUiGuardBadges() noexcept {
    using M=ModuleStatus;using H=health::GuardStatus;using B=UiGuardBadge;
    return UiBadgeFor(M::DisabledByCrashGuard,true,H::Normal,false)==B::Protected &&
           UiBadgeFor(M::DisabledByCrashGuard,true,H::Normal,true)==B::Quarantine &&
           UiBadgeFor(M::Active,true,H::Quarantined,false)==B::QuarantinePending &&
           UiBadgeFor(M::Active,true,H::Regressed,false)==B::RegressionPending &&
           UiBadgeFor(M::DisabledByCrashGuard,true,H::Regressed,false)==B::Regression &&
           UiBadgeFor(M::UnavailableSigMismatch,true,H::Regressed,false)==B::Normal &&
           UiBadgeFor(M::InitFailed,true,H::Quarantined,true)==B::Normal &&
           UiBadgeFor(M::AwaitingHardware,true,H::Regressed,true)==B::Normal &&
           UiBadgeFor(M::UnverifiedPending,false,H::Quarantined,true)==B::Candidate;
}
static_assert(TestUiGuardBadges());

struct OverlayContext {
    RuntimeConfig* config = nullptr;
    ModuleRegistry* registry = nullptr;
    CrashGuard* crash_guard = nullptr;
    hw::HardwareScanner* scanner = nullptr;
    std::string exe_version;
    std::string exe_sha256;
    void (*on_apply_config)() = nullptr;
    HealthResetOutcome (*on_reset_health)() = nullptr;
    void (*on_poll_health)() = nullptr;
};

void BindOverlayContext(const OverlayContext& ctx);
void InvalidateOverlayRateWindow() noexcept;
uint32_t GetOverlayHotkey() noexcept;
bool ShouldRenderHud() noexcept;
void UpdateAutoShowState();
void RenderOverlayUi(bool show_main_window);

} // namespace turbo::ui
