#pragma once
#include "i18n.h"
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace turbo::sig {
struct Hoi4Signatures;
class PeView;
}

namespace turbo::hw {
struct HardwareProfile;
}

namespace turbo {

enum class ModuleCategory : uint8_t {
    Memory = 0,
    Threading,
    Scripts,
    Simulation,
    Render,
    AI_Turbo,
    Telemetry
};

namespace PresetMask {
    constexpr uint32_t None     = 0u;
    constexpr uint32_t Safe     = 1u << 0;
    constexpr uint32_t Balanced = 1u << 1;
    constexpr uint32_t Turbo    = 1u << 2;
    constexpr uint32_t All      = Safe | Balanced | Turbo;
}

enum class PresetMode : uint8_t {
    Safe          = 0,
    Balanced      = 1,
    Turbo         = 2,
    Custom        = 3,
    VanillaBypass = 4
};

enum class ModuleStatus : uint8_t {
    Active = 0,
    DisabledByUser,
    UnavailableSigMismatch,
    UnverifiedPending,
    DisabledByCrashGuard,
    InitFailed,
    AwaitingHardware // no validated topology in this session; remains inactive
};

struct ModuleDescriptor {
    const char* id = "";
    ModuleCategory category = ModuleCategory::Simulation;
    uint32_t preset_mask = PresetMask::Safe;
    bool mp_safe = true;
    bool verified = true;
    bool requires_restart = false;
    i18n::TextKey name_key = i18n::TextKey::AppTitle;
    i18n::TextKey desc_key = i18n::TextKey::AppSubtitle;
    i18n::TextKey gain_key = i18n::TextKey::LabelGain;
    i18n::TextKey tradeoff_key = i18n::TextKey::LabelTradeoff;
};

struct RuntimeConfig;

struct ModuleInitContext {
    uintptr_t hoi4_base = 0;
    const sig::Hoi4Signatures* sigs = nullptr;
    const hw::HardwareProfile* hw = nullptr;
    const RuntimeConfig* cfg = nullptr;
};

// Numerators and corresponding eligible denominators. Zero denominators
// are displayed as unavailable; they must never be treated as 0% hits.
struct ModuleRates {
    uint64_t cache_hits=0, cache_checks=0, skips=0, skip_checks=0;
};
struct HookSample {
    const char* name;
    uint64_t calls;
    ModuleRates rates{};
    bool observed=true; // false is unavailable, not a measured zero
};
class IModule {
public:
    virtual ~IModule() = default;
    virtual const ModuleDescriptor& descriptor() const noexcept = 0;
    virtual bool probe_signatures(const sig::Hoi4Signatures& sigs) = 0;
    virtual bool init(const ModuleInitContext& ctx) = 0;
    virtual void apply_runtime_config(const RuntimeConfig& cfg, const hw::HardwareProfile* hw) = 0;
    virtual void shutdown() = 0;
    virtual ModuleStatus get_status() const noexcept = 0;
    virtual std::string get_diagnostic_detail() const = 0;
    virtual bool is_initialized() const noexcept = 0;
    virtual uint64_t get_hit_count() const noexcept { return 0; }
    virtual ModuleRates get_rate_counts() const noexcept { return {}; }
    virtual std::vector<HookSample> get_hook_samples() const { return {}; }
    virtual std::string get_hit_summary() const { return ""; }

    // Optional hooks invoked by core/registry for status management
    virtual void set_status(ModuleStatus st, std::string detail) = 0;
    virtual void set_initialized(bool v) noexcept = 0;
};

class ModuleBase : public IModule {
public:
    explicit ModuleBase(ModuleDescriptor desc) : desc_(desc) {
        if (!desc_.verified) {
            status_ = ModuleStatus::UnverifiedPending;
            detail_ = "Awaiting live hoi4.exe verification";
        }
    }

    const ModuleDescriptor& descriptor() const noexcept override { return desc_; }
    ModuleStatus get_status() const noexcept override { return status_; }
    std::string get_diagnostic_detail() const override { return detail_; }
    bool is_initialized() const noexcept override { return initialized_; }
    void set_initialized(bool v) noexcept override { initialized_ = v; }
    void set_status(ModuleStatus st, std::string detail) override {
        status_ = st;
        detail_ = std::move(detail);
    }

protected:
    ModuleDescriptor desc_;
    ModuleStatus status_ = ModuleStatus::DisabledByUser;
    std::string detail_;
    bool initialized_ = false;
};

class ModuleRegistry {
public:
    void Register(std::unique_ptr<IModule> mod) {
        modules_.push_back(std::move(mod));
    }

    const std::vector<std::unique_ptr<IModule>>& Modules() const noexcept { return modules_; }

    IModule* FindById(const char* id) const {
        if (!id) return nullptr;
        for (const auto& m : modules_) {
            if (std::string(m->descriptor().id) == id) return m.get();
        }
        return nullptr;
    }

    // Fail-closed signature probe: any module missing required sigs gets UnavailableSigMismatch.
    void ProbeAll(const sig::Hoi4Signatures& sigs) {
        for (auto& m : modules_) {
            if (!m->descriptor().verified) {
                m->set_status(ModuleStatus::UnverifiedPending, "Unverified — disabled pending live check");
                continue;
            }
            if (!m->probe_signatures(sigs)) {
                m->set_status(ModuleStatus::UnavailableSigMismatch, "Unavailable (signature mismatch)");
            } else if (m->get_status() == ModuleStatus::UnavailableSigMismatch) {
                m->set_status(ModuleStatus::DisabledByUser, "Signatures verified");
            }
        }
    }

    size_t CountActive() const noexcept {
        size_t c = 0;
        for (const auto& m : modules_) {
            if (m->get_status() == ModuleStatus::Active) ++c;
        }
        return c;
    }

    void ShutdownAll() {
        for (auto it = modules_.rbegin(); it != modules_.rend(); ++it) {
            (*it)->shutdown();
        }
    }

private:
    std::vector<std::unique_ptr<IModule>> modules_;
};

} // namespace turbo
