#pragma once
#include <cstdint>
#include <string>

namespace turbo::i18n {

enum class Language : uint8_t {
    RU = 0,
    EN = 1
};

enum class TextKey : uint32_t {
    // General & Window
    AppTitle = 0,
    AppSubtitle,
    BtnApply,
    BtnRescanHw,
    BtnStartBench,
    BtnStopBench,
    BtnSwitchLang,
    BtnOpenLogs,
    BtnCollapse,
    BtnTryAgain,
    BtnResetSafeFallback,
    BtnContinue,

    // First-run Language Screen
    LangScreenTitle,
    LangScreenSubtitle,
    LangOptionRu,
    LangOptionEn,

    // Calibration Screen
    CalibTitle,
    CalibSubtitle,
    CalibStageCpu,
    CalibStageTopology,
    CalibStageCache,
    CalibStageIsa,
    CalibStageRamBench,
    CalibStageMods,
    CalibStageSigs,
    CalibDone,

    // Hardware Card
    HwCardTitle,
    HwCpuLabel,
    HwCoresLabel,
    HwCacheLabel,
    HwIsaLabel,
    HwRamLabel,
    HwGpuLabel,
    HwModsLabel,
    HwExeBuildLabel,
    HwForecastNote,
    HwModVanilla,
    HwModLight,
    HwModHeavy,
    HwModUnknown,

    // Status & Badges
    StatusSummaryFormat,
    StatusActive,
    StatusDisabledByUser,
    StatusUnavailableSigMismatch,
    StatusUnverifiedPending,
    StatusDisabledByCrashGuard,
    StatusInitFailed,
    BadgeMpSafe,
    BadgeSolo,
    BadgeVerified,
    BadgeUnverified,
    BadgeRestartReq,
    CrashBannerSingle,
    CrashBannerFallback,

    // Presets
    PresetsTitle,
    PresetSafeName,
    PresetSafeDesc,
    PresetSafeTradeoff,
    PresetBalancedName,
    PresetBalancedDesc,
    PresetBalancedTradeoff,
    PresetTurboName,
    PresetTurboDesc,
    PresetTurboTradeoff,
    PresetCustomName,
    PresetCustomDesc,
    PresetVanillaBypassName,
    PresetVanillaBypassDesc,
    PresetVanillaBypassTradeoff,

    // Settings & Labels
    LabelGain,
    LabelTradeoff,
    LabelAutoShowMenu,
    LabelShowHud,
    LabelEnableMinidumps,
    LabelIdleTimeout,
    LabelWeatherStride,
    LabelMinorAiStride,
    LabelLiveHitsTitle,
    LabelHotkeyHint,
    HudPreset,
    HudFps,
    HudOnePctLow,
    HudMsPerHour,
    HudRec,
    HudIdle3dSkip,

    // Categories
    CatMemory,
    CatThreading,
    CatScripts,
    CatSimulation,
    CatRender,
    CatAiTurbo,
    CatTelemetry,

    // Module Strings (13 modules)
    ModMimallocName, ModMimallocDesc, ModMimallocGain, ModMimallocTradeoff,
    ModThreadpoolName, ModThreadpoolDesc, ModThreadpoolGain, ModThreadpoolTradeoff,
    ModLptName, ModLptDesc, ModLptGain, ModLptTradeoff,
    ModScriptsName, ModScriptsDesc, ModScriptsGain, ModScriptsTradeoff,
    ModSimMathName, ModSimMathDesc, ModSimMathGain, ModSimMathTradeoff,
    ModSaveZlibName, ModSaveZlibDesc, ModSaveZlibGain, ModSaveZlibTradeoff,
    ModSpeed5RenderName, ModSpeed5RenderDesc, ModSpeed5RenderGain, ModSpeed5RenderTradeoff,
    ModBgThrottleName, ModBgThrottleDesc, ModBgThrottleGain, ModBgThrottleTradeoff,
    ModTriggerCacheName, ModTriggerCacheDesc, ModTriggerCacheGain, ModTriggerCacheTradeoff,
    ModMinorAiName, ModMinorAiDesc, ModMinorAiGain, ModMinorAiTradeoff,
    ModDivCapName, ModDivCapDesc, ModDivCapGain, ModDivCapTradeoff,
    ModAirMergeName, ModAirMergeDesc, ModAirMergeGain, ModAirMergeTradeoff,
    ModTelemetryName, ModTelemetryDesc, ModTelemetryGain, ModTelemetryTradeoff,

    ConfigRepaired, GuardRegressed, GuardQuarantined,
    COUNT
};

void SetLanguage(Language lang);
Language GetLanguage();
const char* Tr(TextKey key);
const char* TrFor(Language lang, TextKey key);
const char* LanguageCode(Language lang);
Language LanguageFromCode(const std::string& code);

// Returns true if 100% of TextKey entries are non-empty in BOTH RU and EN.
bool ValidateAllKeysComplete(std::string* out_error = nullptr);

} // namespace turbo::i18n
