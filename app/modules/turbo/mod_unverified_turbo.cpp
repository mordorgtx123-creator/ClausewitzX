#include "../modules_registry.h"
#include "../../core/config.h"

namespace turbo::modules {

// These gameplay-changing operations have no proven mutation contract.
// An RTTI type name is not proof of correct ownership or state transitions.

namespace {

class AiDivisionCapModule final : public ModuleBase {
public:
    AiDivisionCapModule() : ModuleBase({
        "turbo_ai_division_cap",
        ModuleCategory::AI_Turbo,
        PresetMask::None,
        false,
        false, // UNVERIFIED
        false,
        i18n::TextKey::ModDivCapName,
        i18n::TextKey::ModDivCapDesc,
        i18n::TextKey::ModDivCapGain,
        i18n::TextKey::ModDivCapTradeoff
    }) {
        detail_ = "No proven deployment/count/queue ownership contract; left disabled";
    }

    bool probe_signatures(const sig::Hoi4Signatures&) override { return false; }
    bool init(const ModuleInitContext&) override {
        set_status(ModuleStatus::UnverifiedPending, detail_);
        return false;
    }
    void apply_runtime_config(const RuntimeConfig&, const hw::HardwareProfile*) override {}
    void shutdown() override {}
};

class AirWingConsolidationModule final : public ModuleBase {
public:
    AirWingConsolidationModule() : ModuleBase({
        "turbo_air_wing_consolidation",
        ModuleCategory::AI_Turbo,
        PresetMask::None,
        false,
        false, // UNVERIFIED
        false,
        i18n::TextKey::ModAirMergeName,
        i18n::TextKey::ModAirMergeDesc,
        i18n::TextKey::ModAirMergeGain,
        i18n::TextKey::ModAirMergeTradeoff
    }) {
        detail_ = "No proven ownership, capacity or safe split/merge transaction; left disabled";
    }

    bool probe_signatures(const sig::Hoi4Signatures&) override { return false; }
    bool init(const ModuleInitContext&) override {
        set_status(ModuleStatus::UnverifiedPending, detail_);
        return false;
    }
    void apply_runtime_config(const RuntimeConfig&, const hw::HardwareProfile*) override {}
    void shutdown() override {}
};

} // namespace

std::unique_ptr<IModule> CreateAiDivisionCapModule()        { return std::make_unique<AiDivisionCapModule>(); }
std::unique_ptr<IModule> CreateAirWingConsolidationModule() { return std::make_unique<AirWingConsolidationModule>(); }

} // namespace turbo::modules
